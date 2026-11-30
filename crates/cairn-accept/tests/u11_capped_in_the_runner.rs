//! U11 (RED): the capped cell runs in the runner, so `make accept-smoke` and
//! `make accept` exercise the send cap and not only the crate's tests (the
//! owner's reviewer: "add the capped cell to accept-smoke and accept, not only
//! the crate tests"). `accept --cell capped --conversations N --base-seed S`
//! runs `generate_capped` for the N seeds from S with `run`.
//!
//! That the cap was reached is told as the crate tells it: `Stats::capped`,
//! the sends refused at the send cap, is above 0.
//!
//! Not reachable here: a capped conversation that does not reach the cap (the
//! runner generates every conversation itself), and the suites' list of cells
//! (the runner exposes none as data).
#![forbid(unsafe_code)]

use std::process::{Command, Output};
use std::sync::OnceLock;

use cairn_accept::{generate_capped, run, summarize_waits, Stats};

/// The library's stats of seeds 1 and 2, each run once: one capped
/// conversation sends about 8,000 messages.
fn library(seed: u64) -> Stats {
    static RUNS: [OnceLock<Stats>; 2] = [OnceLock::new(), OnceLock::new()];
    *RUNS[usize::try_from(seed - 1).expect("seed 1 or 2")].get_or_init(|| {
        let outcome = run(&generate_capped(seed), false);
        assert_eq!(outcome.violations, vec![], "premise: seed {seed}");
        assert!(outcome.stats.capped > 0, "premise: seed {seed} is capped");
        outcome.stats
    })
}

fn accept(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_accept"))
        .args(args)
        .output()
        .expect("run accept")
}

fn capped_cell(conversations: &str, extra: &[&str]) -> Output {
    let mut args = vec![
        "--cell",
        "capped",
        "--conversations",
        conversations,
        "--base-seed",
        "1",
    ];
    args.extend_from_slice(extra);
    accept(&args)
}

/// The cell, the arrived-unread and the probe-wait lines the runner must print
/// for the seeds from 1, built from the library's runs.
fn expected_lines(seeds: &[u64]) -> [String; 3] {
    let stats: Vec<Stats> = seeds.iter().map(|&seed| library(seed)).collect();
    let sum = |f: fn(&Stats) -> u64| stats.iter().map(f).sum::<u64>();
    let n = seeds.len() as u64;
    let cell = format!(
        "cell capped: {n} conversations (seeds 1..{}), {} messages sent, {} delivered, \
         {} sends refused at the send cap, {n} conversations reached the cap, \
         0 conversations with violations",
        1 + n,
        sum(|s| s.sent),
        sum(|s| s.delivered),
        sum(|s| s.capped),
    );
    let unread = "  arrived unread: 0 messages in 0 conversations (send returned Ok, the frame \
                  reached the peer, never delivered; a violation)"
        .to_string();
    let w = summarize_waits(&stats);
    let wait = format!(
        "  probe wait: longest {} ms; {} conversations over 60 s; {} at the bound; \
         {} did not reach the probe phase",
        w.longest_ms, w.over_minute, w.at_bound, w.not_reached
    );
    [cell, unread, wait]
}

/// Exit 0, each expected line once and in this order, and no violation, no
/// never-read case and no open ruling.
fn assert_capped(output: &Output, want: &[String; 3]) {
    let text = String::from_utf8_lossy(&output.stdout);
    let errors = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "{text}{errors}");
    let lines: Vec<&str> = text.lines().collect();
    let at: Vec<usize> = want
        .iter()
        .map(|w| {
            let found: Vec<usize> = (0..lines.len()).filter(|&i| lines[i] == w).collect();
            assert_eq!(found.len(), 1, "expected {w:?} once in:\n{text}");
            found[0]
        })
        .collect();
    assert!(at[0] < at[1] && at[1] < at[2], "order:\n{text}");
    for absent in ["VIOLATION", "UNREAD ", "OPEN OWNER RULING"] {
        assert!(!text.contains(absent), "{absent}:\n{text}");
    }
}

/// Pins the new cell: one capped conversation, exit 0, the cell line with the
/// library's figures for seed 1 (sent, delivered, refused at the cap, one
/// reached, none with violations), then the arrived-unread and probe-wait
/// lines.
/// Fails today: `--cell capped` is a usage error (exit 2).
#[test]
fn the_runner_runs_a_capped_cell() {
    assert_capped(&capped_cell("1", &[]), &expected_lines(&[1]));
}

/// Pins that the figures are summed over the cell: seeds 1 and 2.
/// Fails today for the same reason.
#[test]
fn the_capped_cell_matches_the_library() {
    assert_capped(&capped_cell("2", &[]), &expected_lines(&[1, 2]));
}

/// Pins the cell's seed range and per-seed figures away from seed 1: base seed
/// 3, one conversation. Exit 0, the range printed, the capped figures of the
/// library's run of that seed, and no never-read case, violation or ruling
/// line.
#[test]
fn a_capped_cell_from_another_base_seed() {
    let outcome = run(&generate_capped(3), false);
    assert_eq!(outcome.violations, vec![], "premise");
    assert!(outcome.stats.capped > 0, "premise: capped");
    let output = accept(&[
        "--cell",
        "capped",
        "--conversations",
        "1",
        "--base-seed",
        "3",
    ]);
    let text = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(0), "{text}");
    let want = format!(
        "cell capped: 1 conversations (seeds 3..4), {} messages sent, {} delivered, \
         {} sends refused at the send cap, 1 conversations reached the cap, \
         0 conversations with violations",
        outcome.stats.sent, outcome.stats.delivered, outcome.stats.capped
    );
    assert!(text.lines().any(|l| l == want), "{text}");
    for absent in ["VIOLATION", "UNREAD ", "OPEN OWNER RULING", "NOT THE OPEN"] {
        assert!(!text.contains(absent), "{absent}:\n{text}");
    }
}

/// A `--cell` name the runner does not know is a usage error.
#[test]
fn an_unknown_cell_name_is_a_usage_error() {
    for name in ["Capped", "capped ", "cap", ""] {
        let output = accept(&["--cell", name, "--conversations", "1", "--base-seed", "1"]);
        assert_eq!(output.status.code(), Some(2), "{name:?}");
        assert!(output.stdout.is_empty(), "{name:?}");
    }
}

/// The cell exists to exercise the send cap, so a run of no conversations must
/// not read as a pass: it is a usage error, exit 2, with the usage lines and
/// no cell line. (That one conversation still exits 0 is pinned by
/// `the_runner_runs_a_capped_cell`.)
#[test]
fn a_capped_cell_of_no_conversations_is_a_usage_error() {
    let output = capped_cell("0", &[]);
    let errors = String::from_utf8_lossy(&output.stderr);
    let text = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(2), "{text}{errors}");
    assert!(errors.contains("usage: accept"), "{errors}");
    assert!(!text.contains("cell capped:"), "{text}");
}

/// Pins that the cell takes no loss arguments, as the mailbox cell takes none:
/// each is a usage error, exit 2.
#[test]
fn a_capped_cell_takes_no_loss_arguments() {
    for extra in [
        &["--loss", "20"][..],
        &["--model", "bursty"],
        &["--loss", "0", "--model", "independent"],
    ] {
        let output = capped_cell("1", extra);
        let errors = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{extra:?}: {errors}");
        assert!(errors.contains("usage: accept"), "{extra:?}: {errors}");
    }
}
