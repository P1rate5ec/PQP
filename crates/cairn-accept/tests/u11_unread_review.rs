//! U11-STRICT review: edge cases of the runner's decision and of one cell.
//! D-BOOT (owner's ruling of 2026-11-30, afternoon, item 1) retired the known
//! list and exit 3: the list's edge cases are gone with it, and the seeds
//! this file ran as known cases are clean.
#![forbid(unsafe_code)]

use std::process::{Command, Output};

use cairn_accept::{unread_outcome, UnreadCase, UnreadClass};

/// Any other violation is exit 1, with a case and with none; a case alone is
/// exit 1 too.
#[test]
fn another_violation_beats_a_known_list() {
    let case = UnreadCase {
        seed: 10,
        from: 0,
        class: UnreadClass::DeadDirection,
        count: 5,
    };
    let label = "loss=40% model=bursty";
    assert_eq!(unread_outcome(&[case], true, label).0, 1);
    assert_eq!(unread_outcome(&[], true, label).0, 1);
    assert_eq!(unread_outcome(&[case], false, label).0, 1);
}

fn accept(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_accept"))
        .args(args)
        .output()
        .expect("run accept")
}

fn bursty_40(base: &str, conversations: &str) -> (Option<i32>, Vec<String>) {
    let output = accept(&[
        "--conversations",
        conversations,
        "--base-seed",
        base,
        "--loss",
        "40",
        "--model",
        "bursty",
    ]);
    let lines = String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::to_string)
        .collect();
    (output.status.code(), lines)
}

/// D-BOOT: the range 4008 to 4011, which held the known seed 4011, is clean:
/// exit 0, no case line, no open-ruling line, the lines in the order cell,
/// arrived unread, ratchet, probe wait.
#[test]
fn a_known_seed_among_clean_ones_exits_3() {
    let (code, lines) = bursty_40("4008", "4");
    assert_eq!(code, Some(0), "{lines:?}");
    let at = |head: &str| {
        lines
            .iter()
            .position(|l| l.starts_with(head))
            .unwrap_or_else(|| panic!("no {head:?}: {lines:?}"))
    };
    let order = [
        at("cell loss=40% model=bursty: 4 conversations"),
        at("  arrived unread: 0 messages in 0 conversations"),
        at("  ratchet: "),
        at("  probe wait: "),
    ];
    assert!(order.windows(2).all(|w| w[0] < w[1]), "{lines:?}");
    for absent in ["UNREAD ", "OPEN OWNER RULING"] {
        assert!(!lines.iter().any(|l| l.contains(absent)), "{lines:?}");
    }
}

/// One seed short of the former listed one: exit 0, no case line.
#[test]
fn a_range_that_stops_before_a_listed_seed_is_clean() {
    let (code, lines) = bursty_40("4008", "3");
    assert_eq!(code, Some(0), "{lines:?}");
    for absent in ["UNREAD ", "OPEN OWNER RULING"] {
        assert!(!lines.iter().any(|l| l.contains(absent)), "{lines:?}");
    }
}

/// D-BOOT: seed 4016, once a listed seed with 29 messages, is clean.
#[test]
fn a_listed_seed_first_in_the_range_is_known() {
    let (code, lines) = bursty_40("4016", "1");
    assert_eq!(code, Some(0), "{lines:?}");
    assert!(!lines.iter().any(|l| l.starts_with("UNREAD ")), "{lines:?}");
}

/// D-BOOT: seed 4011 at 20% bursty loss, once an exit-1 run with two `NEW`
/// cases, is clean, and no run prints the retired open-ruling lines.
#[test]
fn an_exit_1_run_does_not_end_on_the_open_ruling() {
    let output = accept(&[
        "--conversations",
        "1",
        "--base-seed",
        "4011",
        "--loss",
        "20",
        "--model",
        "bursty",
    ]);
    let text = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(0), "{text}");
    for absent in ["UNREAD ", "OPEN OWNER RULING", "NOT THE OPEN RULING"] {
        assert!(!text.contains(absent), "{text}");
    }
}

/// The mailbox cell takes no count: exit 0, its own line, no case.
#[test]
fn the_mailbox_cell_is_unchanged() {
    let output = accept(&[
        "--cell",
        "internet-basic",
        "--conversations",
        "2",
        "--base-seed",
        "1",
    ]);
    let text = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(0), "{text}");
    assert!(text
        .lines()
        .any(|l| l == "  arrived unread: not counted on the mailbox carrier"));
    assert!(!text.contains("UNREAD ") && !text.contains("OPEN OWNER"));
}

/// Anything that is not exactly one cell or one suite is a usage error; there
/// is no argument that leaves the class out.
#[test]
fn mixed_or_incomplete_arguments_are_usage_errors() {
    for args in [
        &["--suite"][..],
        &["--suite", "smoke", "--conversations", "1"],
        &["--conversations", "1", "--suite", "smoke"],
        &["--suite", "smoke", "--suite", "accept"],
        &["--cell", "internet-basic", "--conversations", "1"],
        &[
            "--conversations",
            "1",
            "--base-seed",
            "4011",
            "--loss",
            "40",
            "--model",
            "bursty",
            "--strict-unread",
        ],
    ] {
        let output = accept(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
    }
}
