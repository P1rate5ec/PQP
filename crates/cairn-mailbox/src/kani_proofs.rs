//! Bounded model-checking harnesses (`make kani`; compiled only by `cargo kani`).
//! AI-written, no human review, not a security claim: each harness checks its
//! property for every input inside the stated bound and nothing beyond it.

use crate::wire::{parse_response, Response, CELLS_FIXED_LEN, CREATED_LEN, SEQ_LEN, ST_CELLS};

/// Longest CELLS response the harness builds: the fixed part (10) and two
/// cells of `seq` (8) and 2 bytes, so CELLS answers of 0 to 2 cells are
/// reached (3 cells of `cell_len` 0 would need 34 bytes). The other statuses
/// are `parse_response_fixed_statuses`.
const BOUND: usize = CELLS_FIXED_LEN + 2 * (SEQ_LEN + 2);

/// R9 and Q-01 for CELLS: `parse_response` never panics on any CELLS
/// response of up to `BOUND` bytes (any count byte) with any `cell_len` up to
/// 2, and an answer it accepts is exactly `10 + count * (8 + cell_len)` bytes
/// with its first cell `cell_len` long (nothing partial).
#[kani::proof]
#[kani::unwind(4)]
fn parse_response_cells_never_panics() {
    let mut bytes: [u8; BOUND] = kani::any();
    bytes[0] = ST_CELLS;
    let len: usize = kani::any();
    kani::assume(len <= BOUND);
    let cell_len: u16 = kani::any();
    kani::assume(cell_len <= 2);
    if let Ok(Response::Cells { cells, .. }) = parse_response(&bytes[..len], cell_len) {
        assert!(cells.len() <= 2);
        kani::cover!(cells.len() == 2, "a two-cell answer is accepted");
        assert_eq!(
            len,
            CELLS_FIXED_LEN + cells.len() * (SEQ_LEN + usize::from(cell_len))
        );
        // The first cell only: checking every cell (a loop, or first and
        // last) made CBMC pass 6 GB on this box. The total-length assertion
        // above already fixes the sum of the cell lengths.
        if let Some((_, first)) = cells.first() {
            assert_eq!(first.len(), usize::from(cell_len));
        }
    }
}

/// R9 for every status other than CELLS, at every length up to 50 (one more
/// than CREATED's 49): no panic, and an accepted answer has exactly its
/// status's length (draft 4.4).
#[kani::proof]
#[kani::unwind(4)]
fn parse_response_fixed_statuses() {
    const TOP: usize = CREATED_LEN + 1;
    let bytes: [u8; TOP] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= TOP);
    kani::assume(len == 0 || bytes[0] != ST_CELLS);
    let cell_len: u16 = kani::any();
    let input = &bytes[..len];
    if let Ok(response) = parse_response(input, cell_len) {
        let expected = match response {
            Response::Created { .. } => CREATED_LEN,
            Response::Stored { .. } | Response::Done { .. } => 2,
            Response::Rate { .. } => 5,
            Response::Cells { .. } => unreachable!(),
            _ => 1,
        };
        assert_eq!(len, expected);
        kani::cover!(len == CREATED_LEN, "a CREATED answer is accepted");
    }
}
