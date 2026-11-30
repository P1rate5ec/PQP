//! S1-REST: the relay's clock, queue lifetime and cell retention (draft
//! `docs/spec-drafts/v0.4/internet-slice.md` sections 4.3 "Retention", 4.4 and
//! 4.5). AI-written, no human review. Experimental.
#![forbid(unsafe_code)]

mod common;

use cairn_mailbox::wire::{self, Response};
use cairn_relay::{CrashPoint, RelayError, Store};
use common::*;

fn cells_of(r: &mut cairn_relay::Relay<cairn_relay::MemStore>, q: &Q) -> (u32, u32, usize) {
    let Response::Cells {
        remaining_s,
        expired_total,
        cells,
    } = fetch(r, q)
    else {
        panic!("not cells");
    };
    (remaining_s, expired_total, cells.len())
}

#[test]
fn remaining_s_counts_down_with_the_relay_clock() {
    let mut r = relay();
    let q = create(&mut r, 1, 8, 50, 100);
    assert_eq!(cells_of(&mut r, &q).0, 100);
    r.advance_to(30).unwrap();
    assert_eq!(cells_of(&mut r, &q).0, 70);
    // A clock that goes back is ignored.
    r.advance_to(10).unwrap();
    assert_eq!(cells_of(&mut r, &q).0, 70);
    r.advance_to(100).unwrap();
    assert_eq!(cells_of(&mut r, &q).0, 0);
}

#[test]
fn a_queue_past_its_lifetime_refuses_put_and_keeps_what_it_stored() {
    let mut r = relay();
    let q = create(&mut r, 1, 8, 500, 100);
    assert_eq!(put(&mut r, &q, 1), Response::Stored { dup: false });
    r.advance_to(99).unwrap();
    assert_eq!(put(&mut r, &q, 2), Response::Stored { dup: false });
    r.advance_to(100).unwrap();
    assert_eq!(put(&mut r, &q, 3), Response::NoQueue);
    // The stored cells stay for their retention, after the lifetime ended.
    assert_eq!(cells_of(&mut r, &q), (0, 0, 2));
}

#[test]
fn a_cell_older_than_retention_is_erased_and_counted() {
    let mut r = relay();
    let q = create(&mut r, 1, 8, 50, 1000);
    assert_eq!(put(&mut r, &q, 1), Response::Stored { dup: false });
    r.advance_to(20).unwrap();
    assert_eq!(put(&mut r, &q, 2), Response::Stored { dup: false });
    // Age 50 is not older than 50.
    r.advance_to(50).unwrap();
    assert_eq!(cells_of(&mut r, &q), (950, 0, 2));
    r.advance_to(51).unwrap();
    assert_eq!(cells_of(&mut r, &q), (949, 1, 1));
    r.advance_to(71).unwrap();
    assert_eq!(cells_of(&mut r, &q), (929, 2, 0));
    // expired_total only rises: a delete is not an expiry.
    assert_eq!(put(&mut r, &q, 3), Response::Stored { dup: false });
    let Response::Cells { cells, .. } = fetch(&mut r, &q) else {
        panic!()
    };
    let digest = cairn_mailbox::cell_digest(&cells[0].1);
    let delete = wire::delete_request(&q.recv_id, &q.recv_cap, &[(cells[0].0, digest)]).unwrap();
    assert_eq!(answer(&mut r, &delete), Response::Done { n: 1 });
    assert_eq!(cells_of(&mut r, &q), (929, 2, 0));
}

#[test]
fn the_erasure_and_its_count_commit_together() {
    // A refused commit: nothing erased, nothing counted; the next sweep does it.
    let mut r = relay();
    let q = create(&mut r, 1, 8, 10, 1000);
    assert_eq!(put(&mut r, &q, 1), Response::Stored { dup: false });
    r.store_mut().fail_next_commit();
    r.advance_to(11).unwrap();
    assert_eq!(cells_of(&mut r, &q), (989, 0, 1));
    r.advance_to(12).unwrap();
    assert_eq!(cells_of(&mut r, &q), (988, 1, 0));

    for point in [CrashPoint::BeforeCommit, CrashPoint::AfterCommit] {
        let mut r = relay();
        let q = create(&mut r, 1, 8, 10, 1000);
        assert_eq!(put(&mut r, &q, 1), Response::Stored { dup: false });
        r.store_mut().arm_crash(point);
        assert_eq!(r.advance_to(11), Err(RelayError::Crashed));
        r.restart();
        let record = r.store().find_by_recv_id(&q.recv_id).unwrap().clone();
        let erased = point == CrashPoint::AfterCommit;
        assert_eq!(record.cells.is_empty(), erased, "{point:?}");
        assert_eq!(record.expired_total, u32::from(erased), "{point:?}");
    }
}

#[test]
fn a_closed_queue_keeps_its_cells_until_retention() {
    let mut r = relay();
    let q = create(&mut r, 1, 8, 10, 1000);
    assert_eq!(put(&mut r, &q, 1), Response::Stored { dup: false });
    let close = wire::close_request(&q.recv_id, &q.recv_cap);
    assert_eq!(answer(&mut r, &close), Response::Done { n: 0 });
    r.advance_to(10).unwrap();
    assert_eq!(cells_of(&mut r, &q), (0, 0, 1));
    r.advance_to(11).unwrap();
    assert_eq!(cells_of(&mut r, &q), (0, 1, 0));
}
