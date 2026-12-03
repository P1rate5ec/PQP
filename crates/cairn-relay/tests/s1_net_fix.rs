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
use cairn_relay::{MemStore, Relay};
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
