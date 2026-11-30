//! U11 (review of the capped cell's ruling): the decision on a cell with no
//! known list, `unread_outcome_unlisted`, through the library.
//!
//! Not reachable here: that the runner's capped cell calls it (no capped
//! conversation loses a message), which is by reading.
#![forbid(unsafe_code)]

use cairn_accept::{unread_outcome, unread_outcome_unlisted, UnreadCase, UnreadClass};

const CASE: UnreadCase = UnreadCase {
    seed: 1,
    from: 0,
    class: UnreadClass::DeadDirection,
    count: 3,
};

const OTHER_SIDE: UnreadCase = UnreadCase {
    seed: 2,
    from: 1,
    class: UnreadClass::OvertakenResync,
    count: 1,
};

fn owned(lines: &[&str]) -> Vec<String> {
    lines.iter().map(|line| (*line).to_string()).collect()
}

/// The same case, on a list for loss 0 independent with every field equal:
/// known (exit 3) for a lossy cell, NEW and exit 1 for the capped cell.
#[test]
fn a_case_listed_for_loss_0_is_new_in_the_capped_cell() {
    let list = "loss=0 model=independent seed=1 from=I class=dead-direction count=3\n";
    assert_eq!(
        unread_outcome(&[CASE], false, list, 0, false, 1..2),
        (
            3,
            owned(&["UNREAD loss=0% model=independent seed=1 from=I \
                     class=dead-direction count=3 known"])
        )
    );
    assert_eq!(
        unread_outcome_unlisted(&[CASE], false, "capped"),
        (
            1,
            owned(&["UNREAD cell=capped seed=1 from=I class=dead-direction count=3 NEW"])
        )
    );
}

/// Every case is NEW, each on its own line in the order given, with or without
/// another violation. Exit 3 is never the answer.
#[test]
fn every_case_of_the_capped_cell_is_new() {
    let want = owned(&[
        "UNREAD cell=capped seed=1 from=I class=dead-direction count=3 NEW",
        "UNREAD cell=capped seed=2 from=R class=overtaken-resync count=1 NEW",
    ]);
    for other in [false, true] {
        assert_eq!(
            unread_outcome_unlisted(&[CASE, OTHER_SIDE], other, "capped"),
            (1, want.clone()),
            "other violations: {other}"
        );
    }
}

/// No case: exit 0 when nothing else is wrong, exit 1 when something is, and
/// no line either way.
#[test]
fn the_capped_cell_without_a_case() {
    assert_eq!(
        unread_outcome_unlisted(&[], false, "capped"),
        (0, Vec::new())
    );
    assert_eq!(
        unread_outcome_unlisted(&[], true, "capped"),
        (1, Vec::new())
    );
}

/// A capped cell's line put into the list, as printed or turned into a list
/// line by the regeneration recipe, is a list error for every lossy cell, even
/// one with no case of its own.
#[test]
fn a_capped_line_in_the_list_is_a_list_error() {
    let (_, lines) = unread_outcome_unlisted(&[CASE], false, "capped");
    let printed = lines[0].as_str();
    let converted = printed
        .strip_prefix("UNREAD ")
        .and_then(|rest| rest.strip_suffix(" NEW"))
        .expect("the printed form");
    for pasted in [printed, converted] {
        for (loss, bursty) in [(0, false), (20, false), (20, true), (40, false), (40, true)] {
            assert_eq!(
                unread_outcome(&[], false, pasted, loss, bursty, 1..2),
                (1, vec![format!("KNOWN LIST ERROR: {pasted}")]),
                "loss {loss}, bursty {bursty}"
            );
        }
    }
}
