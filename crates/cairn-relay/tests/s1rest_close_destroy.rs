//! S1-REST: CLOSE and DESTROY at the relay (draft
//! `docs/spec-drafts/v0.4/internet-slice.md` sections 4.2 and 4.3).
//! AI-written, no human review. Experimental.
#![forbid(unsafe_code)]

mod common;

use cairn_mailbox::wire::{self, Response};
use cairn_relay::{CrashPoint, RelayError, Store};
use common::*;

const DAY: u32 = 86_400;

#[test]
fn close_and_destroy_have_the_draft_codes_and_length() {
    assert_eq!(wire::OP_CLOSE, 0x05);
    assert_eq!(wire::OP_DESTROY, 0x06);
    assert_eq!(wire::CLOSE_LEN, 49);
    let close = wire::close_request(&[1; 16], &[2; 32]);
    let destroy = wire::destroy_request(&[1; 16], &[2; 32]);
    assert_eq!(close.len(), 49);
    assert_eq!(destroy.len(), 49);
    assert_eq!(close[0], 0x05);
    assert_eq!(destroy[0], 0x06);
    assert_eq!(&close[1..17], &[1; 16]);
    assert_eq!(&close[17..49], &[2; 32]);
}

#[test]
fn close_of_a_wrong_length_is_size_and_changes_nothing() {
    let mut r = relay();
    let q = create(&mut r, 1, 8, DAY, DAY);
    let mut request = wire::close_request(&q.recv_id, &q.recv_cap);
    request.push(0);
    assert_eq!(answer(&mut r, &request), Response::Size);
    request.truncate(48);
    assert_eq!(answer(&mut r, &request), Response::Size);
    assert_eq!(put(&mut r, &q, 1), Response::Stored { dup: false });
}

#[test]
fn close_with_a_wrong_capability_is_noqueue() {
    let mut r = relay();
    let q = create(&mut r, 1, 8, DAY, DAY);
    // The send capability does not close: only the holder of recv_cap.
    let by_sender = wire::close_request(&q.send_id, &q.send_cap());
    assert_eq!(answer(&mut r, &by_sender), Response::NoQueue);
    let wrong = wire::close_request(&q.recv_id, &[9; 32]);
    assert_eq!(answer(&mut r, &wrong), Response::NoQueue);
    assert_eq!(put(&mut r, &q, 1), Response::Stored { dup: false });
}

#[test]
fn a_closed_queue_refuses_put_but_still_fetches_and_deletes() {
    let mut r = relay();
    let q = create(&mut r, 1, 8, DAY, DAY);
    assert_eq!(put(&mut r, &q, 1), Response::Stored { dup: false });
    let close = wire::close_request(&q.recv_id, &q.recv_cap);
    assert_eq!(answer(&mut r, &close), Response::Done { n: 0 });
    // Idempotent.
    assert_eq!(answer(&mut r, &close), Response::Done { n: 0 });
    assert_eq!(put(&mut r, &q, 2), Response::NoQueue);
    let Response::Cells {
        remaining_s, cells, ..
    } = fetch(&mut r, &q)
    else {
        panic!("not cells");
    };
    assert_eq!(remaining_s, 0, "a closed queue reports remaining_s = 0");
    assert_eq!(cells.len(), 1);
    let digest = cairn_mailbox::cell_digest(&cells[0].1);
    let delete = wire::delete_request(&q.recv_id, &q.recv_cap, &[(cells[0].0, digest)]).unwrap();
    assert_eq!(answer(&mut r, &delete), Response::Done { n: 1 });
}

#[test]
fn destroy_erases_the_queue_and_every_cell() {
    let mut r = relay();
    let q = create(&mut r, 1, 8, DAY, DAY);
    let other = create(&mut r, 2, 8, DAY, DAY);
    assert_eq!(put(&mut r, &q, 1), Response::Stored { dup: false });
    assert_eq!(put(&mut r, &other, 1), Response::Stored { dup: false });
    let by_sender = wire::destroy_request(&q.send_id, &q.send_cap());
    assert_eq!(answer(&mut r, &by_sender), Response::NoQueue);
    let destroy = wire::destroy_request(&q.recv_id, &q.recv_cap);
    assert_eq!(answer(&mut r, &destroy), Response::Done { n: 0 });
    assert!(r.store().find_by_recv_id(&q.recv_id).is_none());
    assert_eq!(fetch(&mut r, &q), Response::NoQueue);
    assert_eq!(put(&mut r, &q, 2), Response::NoQueue);
    // The client treats NOQUEUE after its own DESTROY as done.
    assert_eq!(answer(&mut r, &destroy), Response::NoQueue);
    // The other queue is untouched.
    let Response::Cells { cells, .. } = fetch(&mut r, &other) else {
        panic!("not cells");
    };
    assert_eq!(cells.len(), 1);
}

#[test]
fn close_and_destroy_commit_before_they_answer() {
    for point in [CrashPoint::BeforeCommit, CrashPoint::AfterCommit] {
        let mut r = relay();
        let q = create(&mut r, 1, 8, DAY, DAY);
        r.store_mut().arm_crash(point);
        let close = wire::close_request(&q.recv_id, &q.recv_cap);
        assert_eq!(r.handle(&close), Err(RelayError::Crashed));
        r.restart();
        let expect = if point == CrashPoint::AfterCommit {
            Response::NoQueue
        } else {
            Response::Stored { dup: false }
        };
        assert_eq!(put(&mut r, &q, 1), expect, "{point:?}");

        let mut r = relay();
        let q = create(&mut r, 1, 8, DAY, DAY);
        r.store_mut().arm_crash(point);
        let destroy = wire::destroy_request(&q.recv_id, &q.recv_cap);
        assert_eq!(r.handle(&destroy), Err(RelayError::Crashed));
        r.restart();
        assert_eq!(
            r.store().find_by_recv_id(&q.recv_id).is_none(),
            point == CrashPoint::AfterCommit,
            "{point:?}"
        );
    }
}

#[test]
fn a_store_failure_at_close_or_destroy_is_busy_with_nothing_changed() {
    let mut r = relay();
    let q = create(&mut r, 1, 8, DAY, DAY);
    r.store_mut().fail_next_commit();
    let close = wire::close_request(&q.recv_id, &q.recv_cap);
    assert_eq!(answer(&mut r, &close), Response::Busy);
    assert_eq!(put(&mut r, &q, 1), Response::Stored { dup: false });
    r.store_mut().fail_next_commit();
    let destroy = wire::destroy_request(&q.recv_id, &q.recv_cap);
    assert_eq!(answer(&mut r, &destroy), Response::Busy);
    assert!(r.store().find_by_recv_id(&q.recv_id).is_some());
}

// ---------------------------------------------------------------- the client

use cairn_mailbox::{ClientError, QueueClient, RecvQueue};
use cairn_primitives::SecretBytes;
use cairn_relay::InProcessLink;
use std::sync::{Arc, Mutex};

fn client_for(q: Q) -> QueueClient {
    QueueClient::new(
        RecvQueue {
            session: 1,
            recv_id: q.recv_id,
            recv_cap: SecretBytes::new(q.recv_cap),
            keys: q.keys,
            shape: q.shape,
        },
        16,
    )
}

#[test]
fn the_client_closes_then_destroys_its_queue() {
    let mut r = relay();
    let q = create(&mut r, 1, 8, DAY, DAY);
    let recv_id = q.recv_id;
    let q_send = (q.send_id, q.send_cap());
    let shared = Arc::new(Mutex::new(r));
    let mut link = InProcessLink::new(shared.clone());
    let client = client_for(q);
    assert_eq!(client.close(&mut link), Ok(()));
    // CLOSE again is DONE again.
    assert_eq!(client.close(&mut link), Ok(()));
    let cell = vec![0u8; usize::from(CL)];
    let put = wire::put_request(&q_send.0, &q_send.1, &cell);
    assert_eq!(
        wire::parse_response(&shared.lock().unwrap().handle(&put).unwrap(), CL),
        Ok(Response::NoQueue)
    );
    assert_eq!(client.destroy(&mut link), Ok(()));
    assert!(shared
        .lock()
        .unwrap()
        .store()
        .find_by_recv_id(&recv_id)
        .is_none());
    // NOQUEUE after its own DESTROY is done.
    assert_eq!(client.destroy(&mut link), Ok(()));
    // CLOSE of a queue that is gone is not done.
    assert_eq!(client.close(&mut link), Err(ClientError::BadResponse));
}

#[test]
fn a_lost_close_or_destroy_answer_is_a_link_error() {
    let mut r = relay();
    let q = create(&mut r, 1, 8, DAY, DAY);
    let shared = Arc::new(Mutex::new(r));
    let mut link = InProcessLink::new(shared);
    let client = client_for(q);
    link.lose_next_response();
    assert_eq!(client.close(&mut link), Err(ClientError::Link));
    link.lose_next_request();
    assert_eq!(client.destroy(&mut link), Err(ClientError::Link));
}
