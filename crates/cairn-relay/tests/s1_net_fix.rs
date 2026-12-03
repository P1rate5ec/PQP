//! The fix round of the internet slice review (`stages/03_verify/output/
//! 2026-12-02-s1-net-review.md` findings N-1 to N-11, and the cross-family
//! reviews' items). AI-written, no human review. Experimental: no claim of
//! safety. Each test names the finding it pins.
#![forbid(unsafe_code)]

mod common;

use cairn_mailbox::link::{RECORD_OVERHEAD, STREAM_MAX};
use cairn_mailbox::wire::{self, CreateFields, Response};
use cairn_mailbox::{recv_verifier, send_verifier, CellKeys};
use cairn_primitives::SecretBytes;
use cairn_relay::{MemStore, Relay, Store};
use common::relay;

/// One queue of `cell_len` at `r`: (recv_id, send_id, recv_cap, send_cap).
fn create_at(
    r: &mut Relay<MemStore>,
    tag: u8,
    cell_len: u16,
) -> ([u8; 16], [u8; 16], [u8; 32], [u8; 32]) {
    let recv_cap = [tag; 32];
    let keys = CellKeys::derive(&SecretBytes::new([tag ^ 0xA5; 32])).unwrap();
    let request = wire::create_request(&CreateFields {
        recv_verifier: recv_verifier(&SecretBytes::new(recv_cap)),
        send_verifier: send_verifier(keys.send_cap()),
        cell_len,
        quota_cells: 64,
        retention_s: 86_400,
        lifetime_s: 864_000,
        token: Vec::new(),
    })
    .unwrap();
    let Ok(Response::Created {
        recv_id, send_id, ..
    }) = wire::parse_response(&r.handle(&request).unwrap(), cell_len)
    else {
        panic!("not created");
    };
    (recv_id, send_id, recv_cap, *keys.send_cap().expose())
}

/// A distinct raw cell of `len` bytes (the relay never opens a cell).
fn raw_cell(n: u8, len: usize) -> Vec<u8> {
    let mut c = vec![n; len];
    c[0] = n;
    c[len - 1] = n.wrapping_add(1);
    c
}

/// N-1 (draft 5.3, 4.3 F3): at the largest `cell_len`, a FETCH of 16 returns
/// at most what fits the record limit, 15 cells, against the real relay; the
/// sixteenth comes with the next FETCH. Nothing is lost.
#[test]
fn n1_real_relay_fetch_at_cell_len_65535_returns_15_of_16() {
    let cl = u16::MAX;
    let mut r = relay();
    let (recv_id, send_id, recv_cap, send_cap) = create_at(&mut r, 0x31, cl);
    for n in 0..16u8 {
        let put = wire::put_request(&send_id, &send_cap, &raw_cell(n, usize::from(cl)));
        assert_eq!(
            wire::parse_response(&r.handle(&put).unwrap(), cl),
            Ok(Response::Stored { dup: false })
        );
    }
    let fetch = wire::fetch_request(&recv_id, &recv_cap, 0, wire::MAX_PAGE);
    let answer = r.handle(&fetch).unwrap();
    assert!(
        answer.len() + RECORD_OVERHEAD <= STREAM_MAX,
        "the CELLS answer fits one record"
    );
    let Ok(Response::Cells { cells, .. }) = wire::parse_response(&answer, cl) else {
        panic!("not CELLS");
    };
    assert_eq!(cells.len(), 15);
    let last = cells.last().unwrap().0;
    let next = wire::fetch_request(&recv_id, &recv_cap, last, wire::MAX_PAGE);
    let Ok(Response::Cells { cells, .. }) = wire::parse_response(&r.handle(&next).unwrap(), cl)
    else {
        panic!("not CELLS");
    };
    assert_eq!(cells.len(), 1, "the sixteenth cell comes next");
    assert_eq!(cells[0].1, raw_cell(15, usize::from(cl)));
}

/// N-1: the first `cell_len` at which 16 cells do not fit (65527, the review's
/// figure) is cut to 15, and the last one at which 16 fit is not cut.
#[test]
fn n1_fetch_cut_starts_exactly_where_16_cells_stop_fitting() {
    for (cl, want) in [(65_526u16, 16usize), (65_527, 15)] {
        let mut r = relay();
        let (recv_id, send_id, recv_cap, send_cap) = create_at(&mut r, 0x41, cl);
        for n in 0..16u8 {
            let put = wire::put_request(&send_id, &send_cap, &raw_cell(n, usize::from(cl)));
            r.handle(&put).unwrap();
        }
        let fetch = wire::fetch_request(&recv_id, &recv_cap, 0, wire::MAX_PAGE);
        let answer = r.handle(&fetch).unwrap();
        assert!(
            answer.len() + RECORD_OVERHEAD <= STREAM_MAX,
            "cell_len {cl}"
        );
        let Ok(Response::Cells { cells, .. }) = wire::parse_response(&answer, cl) else {
            panic!("not CELLS");
        };
        assert_eq!(cells.len(), want, "cell_len {cl}");
    }
}

// ------------------------------------------------- Kimi 2: a global budget

use cairn_relay::Budget;

/// Kimi 2: past the relay's queue budget a new CREATE is REFUSED (draft 4.3
/// CREATE step 4); a repeated CREATE of a held queue still gets CREATED; no
/// queue is evicted.
#[test]
fn kimi2_create_past_the_queue_budget_is_refused_never_evicting() {
    let mut r = relay();
    r.set_budget(Budget {
        max_queues: 2,
        max_cell_bytes: 1 << 20,
    });
    let a = create_at(&mut r, 0x51, wire::MIN_CELL_LEN);
    let _b = create_at(&mut r, 0x52, wire::MIN_CELL_LEN);
    let third = wire::create_request(&CreateFields {
        recv_verifier: recv_verifier(&SecretBytes::new([0x53; 32])),
        send_verifier: [0x54; 32],
        cell_len: wire::MIN_CELL_LEN,
        quota_cells: 64,
        retention_s: 86_400,
        lifetime_s: 864_000,
        token: Vec::new(),
    })
    .unwrap();
    assert_eq!(r.handle(&third).unwrap(), vec![wire::ST_REFUSED]);
    assert_eq!(
        r.store().queues().len(),
        2,
        "nothing created, nothing evicted"
    );
    // The held queue `a` is created again with its ids (draft 4.3 step 3).
    let again = create_at(&mut r, 0x51, wire::MIN_CELL_LEN);
    assert_eq!((again.0, again.1), (a.0, a.1));
}

/// Kimi 2: past the relay's byte budget a PUT is QUOTA (draft 4.3 PUT step 4):
/// nothing stored, nothing evicted; once a cell is deleted, a PUT is stored.
#[test]
fn kimi2_put_past_the_byte_budget_is_quota_never_evicting() {
    let cl = wire::MIN_CELL_LEN;
    let mut r = relay();
    r.set_budget(Budget {
        max_queues: 8,
        max_cell_bytes: 3 * u64::from(cl),
    });
    let (recv_id, send_id, recv_cap, send_cap) = create_at(&mut r, 0x61, cl);
    let (_, send_id2, _, send_cap2) = create_at(&mut r, 0x62, cl);
    for n in 0..3u8 {
        let put = wire::put_request(&send_id, &send_cap, &raw_cell(n, usize::from(cl)));
        assert_eq!(r.handle(&put).unwrap(), vec![wire::ST_STORED, 0]);
    }
    // The budget is global: the other queue is refused too.
    for (sid, cap) in [(send_id, send_cap), (send_id2, send_cap2)] {
        let put = wire::put_request(&sid, &cap, &raw_cell(9, usize::from(cl)));
        assert_eq!(r.handle(&put).unwrap(), vec![wire::ST_QUOTA]);
    }
    // A duplicate of a held cell is still STORED dup 1 (step 3 before step 4).
    let dup = wire::put_request(&send_id, &send_cap, &raw_cell(0, usize::from(cl)));
    assert_eq!(r.handle(&dup).unwrap(), vec![wire::ST_STORED, 1]);
    let held: usize = r.store().queues().iter().map(|q| q.cells.len()).sum();
    assert_eq!(held, 3, "nothing evicted");
    // Delete one cell: room for one more.
    let fetch = wire::fetch_request(&recv_id, &recv_cap, 0, 1);
    let Ok(Response::Cells { cells, .. }) = wire::parse_response(&r.handle(&fetch).unwrap(), cl)
    else {
        panic!("not CELLS");
    };
    let del = wire::delete_request(
        &recv_id,
        &recv_cap,
        &[(cells[0].0, cairn_mailbox::cell_digest(&cells[0].1))],
    )
    .unwrap();
    assert_eq!(r.handle(&del).unwrap(), vec![wire::ST_DONE, 1]);
    let put = wire::put_request(&send_id2, &send_cap2, &raw_cell(9, usize::from(cl)));
    assert_eq!(r.handle(&put).unwrap(), vec![wire::ST_STORED, 0]);
}

/// Kimi 2: the default budget is finite.
#[test]
fn kimi2_the_default_budget_is_bounded() {
    let b = Budget::default();
    assert!(b.max_queues > 0 && b.max_queues <= 1 << 16);
    assert!(b.max_cell_bytes > 0 && b.max_cell_bytes <= 1 << 30);
}

// ------------------------------------------------- Grok 4: no answer too long for a record

use cairn_mailbox::{fetch_relay_key, SecureLink};
use cairn_relay::{InProcessStream, RelayKey, SharedRelay};
use common::{draws, CountingEntropy};
use std::sync::{Arc, Mutex};

/// Grok 4 (with N-1): the real relay behind the link server never produces an
/// answer that cannot be sealed, so the server never acts and then closes for
/// that reason. At cell_len 65535 with 16 cells stored, a FETCH of 16 through
/// the link gets 15 cells and the link stays open; the DELETE that follows
/// (a mutating request) is answered on the same link.
#[test]
fn grok4_real_relay_through_the_link_answers_the_largest_fetch_and_stays_open() {
    let cl = u16::MAX;
    let shared: SharedRelay = Arc::new(Mutex::new(relay()));
    let (recv_id, send_id, recv_cap, send_cap) = create_at(&mut shared.lock().unwrap(), 0x71, cl);
    for n in 0..16u8 {
        let put = wire::put_request(&send_id, &send_cap, &raw_cell(n, usize::from(cl)));
        shared.lock().unwrap().handle(&put).unwrap();
    }
    let key = Arc::new(RelayKey::from_seed(SecretBytes::new([0x0B; 32])));
    let pin = key.key_hash();
    let mut key_stream =
        InProcessStream::new(shared.clone(), key.clone(), Box::new(CountingEntropy(1)));
    let ek = fetch_relay_key(&mut key_stream, &pin).unwrap();
    let mut stream = InProcessStream::new(shared.clone(), key, Box::new(CountingEntropy(2)));
    let mut d = draws(9);
    let mut link = SecureLink::open(&mut stream, Some(&pin), &ek, &mut d).unwrap();
    let fetch = wire::fetch_request(&recv_id, &recv_cap, 0, wire::MAX_PAGE);
    let answer = link.request(&fetch).expect("the largest FETCH is answered");
    let Ok(Response::Cells { cells, .. }) = wire::parse_response(&answer, cl) else {
        panic!("not CELLS");
    };
    assert_eq!(cells.len(), 15);
    let entries: Vec<(u64, [u8; 32])> = cells
        .iter()
        .map(|(seq, c)| (*seq, cairn_mailbox::cell_digest(c)))
        .collect();
    let del = wire::delete_request(&recv_id, &recv_cap, &entries).unwrap();
    assert_eq!(link.request(&del).unwrap(), vec![wire::ST_DONE, 15]);
    assert!(!link.is_closed());
}
