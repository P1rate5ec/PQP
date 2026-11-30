//! U11 (RED): the last merged figure is printed beside each new suite run
//! (the CTO's ruling of 2026-11-30 on the second candidate).
//!
//! The figure is data, `last_merged.txt`, one line per suite:
//! `NAME MESSAGES CONVERSATIONS DATE`. `last_merged_report(suite, messages,
//! conversations, file)` gives the lines a suite run prints before its
//! `accept suite NAME: exit N` line, or the error lines of a faulty file, on
//! which the run exits 1.
//!
//! Not reachable here: that a suite run calls the function and where it
//! prints (a suite is too slow for a test), and that a file error makes the
//! run exit 1.
#![forbid(unsafe_code)]

use std::process::Command;

use cairn_accept::last_merged_report;

/// The file the runner compiles in.
const COMPILED: &str = include_str!("../last_merged.txt");

const FILE: &str = "smoke 846 38 2026-11-30\naccept 7102 275 2026-11-30\n";

const SMOKE_LINE: &str =
    "LAST MERGED FIGURE: silent loss, 846 messages in 38 conversations (2026-11-30)";
const ACCEPT_LINE: &str =
    "LAST MERGED FIGURE: silent loss, 7102 messages in 275 conversations (2026-11-30)";

fn ok(lines: &[&str]) -> Result<Vec<String>, Vec<String>> {
    Ok(lines.iter().map(|line| (*line).to_string()).collect())
}

/// The error lines of a faulty file; every one starts with the same words.
fn errors(suite: &str, file: &str) -> Vec<String> {
    let lines = last_merged_report(suite, 0, 0, file)
        .expect_err(&format!("faulty file for {suite}: {file:?}"));
    assert!(!lines.is_empty(), "{file:?}");
    for line in &lines {
        assert!(line.starts_with("LAST MERGED FILE ERROR: "), "{line:?}");
    }
    lines
}

/// Each suite gets its own line, word for word, and nothing else when the run
/// is at the figure.
#[test]
fn each_suite_prints_its_last_merged_figure() {
    assert_eq!(
        last_merged_report("smoke", 846, 38, FILE),
        ok(&[SMOKE_LINE])
    );
    assert_eq!(
        last_merged_report("accept", 7102, 275, FILE),
        ok(&[ACCEPT_LINE])
    );
}

/// Below the figure, in either number or both, and at no loss at all: the
/// figure only.
#[test]
fn no_rise_line_at_or_below_the_figure() {
    for (messages, conversations) in [(0, 0), (845, 38), (846, 37), (1, 1)] {
        assert_eq!(
            last_merged_report("smoke", messages, conversations, FILE),
            ok(&[SMOKE_LINE]),
            "{messages} in {conversations}"
        );
    }
}

/// Above in messages or in conversations, even when the other fell: a second
/// line with this run's figures.
#[test]
fn a_rise_in_either_number_adds_a_line() {
    for (messages, conversations) in [(847, 38), (846, 39), (900, 40), (900, 30), (800, 39)] {
        let rise = format!(
            "RISE OVER THE LAST MERGED FIGURE: {messages} messages in {conversations} conversations"
        );
        assert_eq!(
            last_merged_report("smoke", messages, conversations, FILE),
            ok(&[SMOKE_LINE, &rise]),
            "{messages} in {conversations}"
        );
    }
}

/// Each suite is held against its own line, not the other's.
#[test]
fn a_rise_is_judged_against_the_suites_own_line() {
    assert_eq!(
        last_merged_report("accept", 900, 40, FILE),
        ok(&[ACCEPT_LINE])
    );
}

/// The order of the lines, blank lines, `#` comments and surrounding spaces do
/// not matter (as in the known list).
#[test]
fn comments_blank_lines_and_order_are_accepted() {
    let file = "# figures\n\n  accept 7102 275 2026-11-30  \n# smoke\nsmoke 846 38 2026-11-30\n";
    assert_eq!(
        last_merged_report("smoke", 846, 38, file),
        ok(&[SMOKE_LINE])
    );
}

/// Fail closed: a file that lacks either suite is faulty for both, and the
/// error names the missing suite. A suite the file cannot hold is an error.
#[test]
fn a_missing_suite_is_an_error() {
    for (file, missing) in [
        ("accept 7102 275 2026-11-30\n", "smoke"),
        ("smoke 846 38 2026-11-30\n", "accept"),
        (
            "# smoke 846 38 2026-11-30\naccept 7102 275 2026-11-30\n",
            "smoke",
        ),
    ] {
        for asked in ["smoke", "accept"] {
            let lines = errors(asked, file);
            assert!(
                lines.iter().any(|line| line.contains(missing)),
                "{asked}: {lines:?}"
            );
        }
    }
    errors("smoke", "");
    errors("nightly", FILE);
}

/// A line that does not parse is an error that quotes it, though both suites
/// have good lines, and for either suite asked.
#[test]
fn a_line_that_does_not_parse_is_an_error() {
    for bad in [
        "smoke 846 38",
        "smoke 846 38 2026-11-30 extra",
        "smoke 846 2026-11-30",
        "smoke many 38 2026-11-30",
        "smoke 846 -1 2026-11-30",
        "smoke 18446744073709551616 38 2026-11-30",
        "smoke 846 38 today",
        "nightly 846 38 2026-11-30",
        "Smoke 846 38 2026-11-30",
    ] {
        let file = format!("{FILE}{bad}\n");
        for asked in ["smoke", "accept"] {
            let lines = errors(asked, &file);
            assert!(
                lines.contains(&format!("LAST MERGED FILE ERROR: {bad}")),
                "{asked}: {lines:?}"
            );
        }
    }
}

/// A second line for a suite is an error that quotes the later line, whether
/// or not its figures are the same.
#[test]
fn a_suite_given_twice_is_an_error() {
    for again in ["smoke 846 38 2026-11-30", "smoke 9000 400 2026-12-01"] {
        let file = format!("{FILE}{again}\n");
        for asked in ["smoke", "accept"] {
            let lines = errors(asked, &file);
            assert!(
                lines.contains(&format!("LAST MERGED FILE ERROR: {again}")),
                "{asked}: {lines:?}"
            );
        }
    }
}

/// The file in the repository is well formed for both suites. Its figures are
/// not pinned: they change at a merge.
#[test]
fn the_compiled_file_is_good_for_both_suites() {
    for suite in ["smoke", "accept"] {
        let lines = last_merged_report(suite, 0, 0, COMPILED).expect("a good file");
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].starts_with("LAST MERGED FIGURE: silent loss, "),
            "{lines:?}"
        );
    }
}

/// A single-cell run is no suite: it prints neither line.
#[test]
fn a_single_cell_run_prints_no_last_merged_line() {
    for cell in [
        &["--loss", "20", "--model", "independent"][..],
        &["--cell", "internet-basic"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_accept"))
            .args(["--conversations", "1", "--base-seed", "1000"])
            .args(cell)
            .output()
            .expect("run accept");
        let text = String::from_utf8_lossy(&output.stdout);
        assert_eq!(output.status.code(), Some(0), "{text}");
        assert!(text.contains("conversations with violations"), "{text}");
        for absent in ["LAST MERGED", "RISE OVER"] {
            assert!(!text.contains(absent), "{absent}:\n{text}");
        }
    }
}

/// Edge-case review: what a file edited by another hand may hold. A Windows
/// line ending and tabs between fields are accepted.
#[test]
fn windows_line_endings_and_tabs_are_accepted() {
    for file in [
        "smoke 846 38 2026-11-30\r\naccept 7102 275 2026-11-30\r\n",
        "smoke\t846\t38\t2026-11-30\naccept\t7102\t275\t2026-11-30\n",
    ] {
        assert_eq!(
            last_merged_report("smoke", 846, 38, file),
            ok(&[SMOKE_LINE]),
            "{file:?}"
        );
    }
}

/// Fail closed: nothing but comments, a mark before the first line, a comment
/// after the fields, a signed number, a punctuated name, and a date with a
/// character that is no ASCII digit are errors, none a panic.
#[test]
fn edge_forms_are_errors() {
    errors("smoke", "# smoke 846 38 2026-11-30\n# accept\n\n");
    errors("smoke", &format!("\u{feff}{FILE}"));
    for bad in [
        "smoke 846 38 2026-11-30 # merged",
        "smoke +846 38 2026-11-30",
        "smoke: 846 38 2026-11-30",
        "smoke 846 38 2026-11-30,",
        "smoke 846 38 2026-1\u{e9}-30",
        "smoke 846 38 2026\u{2013}1-30",
        "smoke 846 38 2026-13-30",
        "smoke 846 38 2026-11-00",
    ] {
        let file = format!("accept 7102 275 2026-11-30\n{bad}\n");
        let lines = errors("smoke", &file);
        assert!(
            lines.contains(&format!("LAST MERGED FILE ERROR: {bad}")),
            "{lines:?}"
        );
    }
    errors("Smoke", FILE);
}

/// The ends of the range: no run rises over the largest figure, and any
/// never-read message rises over a figure of none.
#[test]
fn the_ends_of_the_range() {
    let max = u64::MAX;
    let file = format!("smoke {max} {max} 2026-11-30\naccept 0 0 2026-11-30\n");
    let smoke = format!(
        "LAST MERGED FIGURE: silent loss, {max} messages in {max} conversations (2026-11-30)"
    );
    assert_eq!(last_merged_report("smoke", max, max, &file), ok(&[&smoke]));
    let none = "LAST MERGED FIGURE: silent loss, 0 messages in 0 conversations (2026-11-30)";
    assert_eq!(last_merged_report("accept", 0, 0, &file), ok(&[none]));
    assert_eq!(
        last_merged_report("accept", 1, 1, &file),
        ok(&[
            none,
            "RISE OVER THE LAST MERGED FIGURE: 1 messages in 1 conversations"
        ])
    );
}
