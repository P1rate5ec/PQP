//! Fix-round review finding F-1 (`stages/03_verify/output/2026-12-02-s1-netfix-review.md`):
//! the queue client bounds a FETCH answer by its own queue's `cell_len`
//! (not by the largest `cell_len` any queue may have), and a record is
//! opened inside the buffer it was read into.
//!
//! AI-written (Claude, review-fixes round of 2026-12-19), no human review.
//! Sizes: the CELLS answer is `10 + n x (8 + cell_len)` (draft
//! `docs/spec-drafts/v0.4/internet-slice.md` §5.3, last paragraph, as
//! `tests/mutants_link.rs` cites it); they are taken from `wire`'s constants.
#![forbid(unsafe_code)]

use cairn_core::node::Disposition;
use cairn_mailbox::link::{max_answer_len, open_record, open_record_in_place, seal_record};
use cairn_mailbox::wire;
use cairn_mailbox::{
    CellKeys, CoreSink, QueueClient, QueueShape, RecvQueue, Transport, TransportError,
};
use cairn_primitives::SecretBytes;

const SHAPE: QueueShape = QueueShape {
    send_id: [0x11; 16],
    cell_len: wire::MIN_CELL_LEN,
};

/// Records the bound each request came with (`None`: through `exchange`).
#[derive(Default)]
struct Bounds(Vec<(u8, Option<usize>)>);

impl Transport for Bounds {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, TransportError> {
        self.0.push((request[0], None));
        Err(TransportError::Lost)
    }
    fn exchange_within(
        &mut self,
        request: &[u8],
        max_answer: usize,
    ) -> Result<Vec<u8>, TransportError> {
        self.0.push((request[0], Some(max_answer)));
        // An empty page.
        Ok(vec![wire::ST_CELLS, 0, 0, 0, 1, 0, 0, 0, 0, 0])
    }
}

struct Serves;

impl CoreSink for Serves {
    fn serves(&self, _session: u32) -> bool {
        true
    }
    fn offer(&mut self, _session: u32, _frame: &[u8]) -> Disposition {
        Disposition::NoTag
    }
}

fn client(max_cells: u8) -> QueueClient {
    QueueClient::new(
        RecvQueue {
            session: 7,
            recv_id: [0x22; 16],
            recv_cap: SecretBytes::new([0x3C; 32]),
            keys: CellKeys::derive(&SecretBytes::new([0x5A; 32])).expect("derive"),
            shape: SHAPE,
        },
        max_cells,
    )
}

#[test]
fn f1_cells_answer_len_is_the_fixed_part_and_the_cells() {
    let cell = wire::SEQ_LEN + usize::from(wire::MIN_CELL_LEN);
    assert_eq!(
        wire::cells_answer_len(0, wire::MIN_CELL_LEN),
        wire::CELLS_FIXED_LEN
    );
    assert_eq!(
        wire::cells_answer_len(1, wire::MIN_CELL_LEN),
        wire::CELLS_FIXED_LEN + cell
    );
    assert_eq!(
        wire::cells_answer_len(wire::MAX_PAGE, wire::MIN_CELL_LEN),
        wire::CELLS_FIXED_LEN + usize::from(wire::MAX_PAGE) * cell
    );
    // Never above a page: a count above MAX_PAGE is not a valid answer.
    assert_eq!(
        wire::cells_answer_len(255, wire::MIN_CELL_LEN),
        wire::cells_answer_len(wire::MAX_PAGE, wire::MIN_CELL_LEN)
    );
    // The generic bound of a FETCH is that of the largest cell_len.
    let fetch = wire::fetch_request(&[1; 16], &[2; 32], 0, 1);
    assert_eq!(max_answer_len(&fetch), wire::cells_answer_len(1, u16::MAX));
}

/// The client's FETCH carries the bound of its own queue.
#[test]
fn f1_the_client_bounds_a_fetch_by_its_queues_cell_len() {
    for max_cells in [1u8, 7, wire::MAX_PAGE] {
        let mut link = Bounds::default();
        client(max_cells)
            .poll(&mut link, &mut Serves)
            .expect("poll");
        assert_eq!(
            link.0,
            vec![(
                wire::OP_FETCH,
                Some(wire::cells_answer_len(max_cells, SHAPE.cell_len))
            )],
            "max_cells {max_cells}"
        );
    }
}

/// A record opens inside the body that was read: the plaintext stands where
/// the body stood, so nothing the size of the answer is allocated again.
#[test]
fn f1_a_record_is_opened_in_the_buffer_it_was_read_into() {
    let key = SecretBytes::new([0x6B; 32]);
    let plain: Vec<u8> = (0..4000u32).map(|i| i as u8).collect();
    let message = seal_record(&key, 3, &plain).unwrap();
    let body = message[4..].to_vec();
    assert_eq!(open_record(&key, 3, &body), Some(plain.clone()));
    let at = body.as_ptr();
    let opened = open_record_in_place(&key, 3, body).expect("opens");
    assert_eq!(opened, plain);
    assert_eq!(opened.as_ptr(), at, "no second copy");
    // What `open_record` refuses, this refuses.
    let body = message[4..].to_vec();
    assert_eq!(open_record_in_place(&key, 4, body), None, "another counter");
    let mut body = message[4..].to_vec();
    body[0] ^= 1;
    assert_eq!(open_record_in_place(&key, 3, body), None, "another kind");
    let mut body = message[4..].to_vec();
    *body.last_mut().unwrap() ^= 1;
    assert_eq!(open_record_in_place(&key, 3, body), None, "a bad tag");
    assert_eq!(open_record_in_place(&key, 3, vec![0x14; 16]), None, "short");
    assert_eq!(open_record_in_place(&key, 3, Vec::new()), None, "empty");
}
