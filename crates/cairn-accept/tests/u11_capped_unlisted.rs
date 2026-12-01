//! U11 ruling (fail closed): a never-read case of the capped cell fails the
//! cell. Since D-BOOT (owner's ruling of 2026-11-30, afternoon, item 1) no
//! cell has a known list: every case of every cell is exit 1, and the capped
//! cell's lines name it.
#![forbid(unsafe_code)]

use cairn_accept::{unread_outcome, UnreadCase, UnreadClass};

const CASE: UnreadCase = UnreadCase {
    seed: 1,
    from: 0,
    class: UnreadClass::DeadDirection,
    count: 3,
};

const OTHER_SIDE: UnreadCase = UnreadCase {
    seed: 1,
    from: 1,
    class: UnreadClass::OvertakenResync,
    count: 2,
};

fn owned(lines: &[&str]) -> Vec<String> {
    lines.iter().map(|l| (*l).to_string()).collect()
}

/// Every case of the capped cell is exit 1 and named `cell=capped`, with or
/// without another violation.
#[test]
fn every_case_of_the_capped_cell_is_new() {
    for other in [false, true] {
        assert_eq!(
            unread_outcome(&[CASE, OTHER_SIDE], other, "cell=capped"),
            (
                1,
                owned(&[
                    "UNREAD cell=capped seed=1 from=I class=dead-direction count=3",
                    "UNREAD cell=capped seed=1 from=R class=overtaken-resync count=2",
                ])
            )
        );
    }
}

/// With no case: 0 when clean, 1 with another violation, and no line.
#[test]
fn the_capped_cell_without_a_case() {
    assert_eq!(unread_outcome(&[], false, "cell=capped"), (0, Vec::new()));
    assert_eq!(unread_outcome(&[], true, "cell=capped"), (1, Vec::new()));
}
