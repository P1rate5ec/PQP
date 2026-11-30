//! U11: every run of the runner reports the probe wait.
//!
//! The drain gives the probe phase up to 45 minutes of node time
//! (`Stats::probe_wait_ms`), so a conversation that needed most of that time
//! would otherwise show as clean. Pins `summarize_waits`, `WaitSummary`, the
//! exported `PROBE_BOUND_MS` and the one line in the summary of every cell of
//! `src/bin/accept.rs`.
#![forbid(unsafe_code)]

use std::process::{Command, Output};

use cairn_accept::{
    generate, run, run_carrier, run_with, summarize_waits, Carrier, Cell, Drain, DrainFault,
    Scenario, Stats, WaitSummary, PROBE_BOUND_MS,
};
use cairn_sim::LossModel;

/// Loss 40%, bursty. Seeds 1000 to 1019 of this cell hold seed 1007, which
/// waited past a minute (1,760 s) until D-BOOT (owner's ruling 2026-11-30);
/// it now waits 1 s, as none of the first 200 seeds of a lossy smoke cell,
/// from its own base seed, waits past 1 s.
const CELL: Cell = Cell {
    loss_pct: 40,
    bursty: true,
};
const BASE: u64 = 1_000;
const CONVERSATIONS: u64 = 20;

/// The line the runner must print for a cell with these figures.
fn line(longest_ms: u64, over_minute: usize, at_bound: usize, not_reached: usize) -> String {
    format!(
        "  probe wait: longest {longest_ms} ms; {over_minute} conversations over 60 s; \
         {at_bound} at the bound; {not_reached} did not reach the probe phase"
    )
}

fn waiting(probe_wait_ms: u64) -> Stats {
    Stats {
        probe_wait_ms,
        ..Stats::default()
    }
}

/// The stats of the test range, from the library.
fn range_stats() -> Vec<Stats> {
    (BASE..BASE + CONVERSATIONS)
        .map(|seed| run(&generate(seed, CELL), false).stats)
        .collect()
}

fn accept(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_accept"))
        .args(args)
        .output()
        .expect("run accept")
}

/// Exactly one line starts with "  probe wait: ", it is `want`, it comes
/// after the cell's existing lines, those lines are still there, and the run
/// exits 0.
fn assert_report(output: &Output, cell: &str, want: &str) {
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{text}");
    let lines: Vec<&str> = text.lines().collect();
    let at = |what: &str, found: &dyn Fn(&str) -> bool| {
        lines
            .iter()
            .position(|l| found(l))
            .unwrap_or_else(|| panic!("no {what} line in:\n{text}"))
    };
    let summary = at("cell summary", &|l| {
        l.starts_with(&format!("cell {cell}: ")) && l.contains("0 conversations with violations")
    });
    let ratchet = at("ratchet", &|l| l.starts_with("  ratchet: "));
    let waits: Vec<(usize, &str)> = lines
        .iter()
        .copied()
        .enumerate()
        .filter(|(_, l)| l.starts_with("  probe wait: "))
        .collect();
    assert_eq!(waits.len(), 1, "one probe wait line in:\n{text}");
    assert_eq!(waits[0].1, want);
    assert!(
        summary < ratchet && ratchet < waits[0].0,
        "the new line follows the existing ones:\n{text}"
    );
}

/// Pins each field of `WaitSummary`: the longest wait; "over a minute" is
/// strictly above 60,000 ms (so 60,000 is not and 60,001 is, and a wait at
/// the bound is); "at the bound" is equality with `PROBE_BOUND_MS` (one below
/// is not); "not reached" counts the zeros. The order of the input does not
/// matter.
#[test]
fn summarize_waits_counts_each_class() {
    assert_eq!(PROBE_BOUND_MS, 45 * 60_000);
    let stats: Vec<Stats> = [
        0,
        1_000,
        60_000,
        60_001,
        PROBE_BOUND_MS,
        1_760_000,
        PROBE_BOUND_MS - 1,
        PROBE_BOUND_MS,
        0,
        0,
    ]
    .into_iter()
    .map(waiting)
    .collect();
    let want = WaitSummary {
        longest_ms: PROBE_BOUND_MS,
        over_minute: 5,
        at_bound: 2,
        not_reached: 3,
    };
    assert_eq!(summarize_waits(&stats), want);
    assert_eq!(summarize_waits(stats.iter().rev()), want);

    // Without a wait at the bound, the longest is the largest there is.
    let below: Vec<Stats> = [60_000, 1_000].into_iter().map(waiting).collect();
    assert_eq!(
        summarize_waits(&below),
        WaitSummary {
            longest_ms: 60_000,
            over_minute: 0,
            at_bound: 0,
            not_reached: 0,
        }
    );
}

/// Pins the empty cell: all zero, not the bound and not a panic.
#[test]
fn summarize_waits_of_nothing_is_default() {
    let none: [Stats; 0] = [];
    assert_eq!(summarize_waits(&none), WaitSummary::default());
}

/// Pins the summary against real runs: over a range with a long wait, it
/// equals the figures counted here from each run's stats. D-BOOT (owner's
/// ruling 2026-11-30): no honest run of the range waits past a minute any
/// more, so the long wait is planted: the run of seed 6 with `DropFrom(0)`
/// (nothing is ever sent in its drain) waits to the bound, and its stats join
/// the range's.
#[test]
fn the_summary_matches_the_runs() {
    let mut stats = range_stats();
    let planted = run_with(
        &Scenario {
            seed: 6,
            loss: LossModel::Independent { loss_ppm: 0 },
            duplicate_ppm: 0,
            steps: Vec::new(),
        },
        false,
        Drain {
            fault: Some(DrainFault::DropFrom(0)),
        },
    );
    stats.push(planted.stats);
    let waits: Vec<u64> = stats.iter().map(|s| s.probe_wait_ms).collect();
    let want = WaitSummary {
        longest_ms: waits.iter().copied().max().unwrap_or(0),
        over_minute: waits.iter().filter(|w| **w > 60_000).count(),
        at_bound: waits.iter().filter(|w| **w == PROBE_BOUND_MS).count(),
        not_reached: waits.iter().filter(|w| **w == 0).count(),
    };
    assert!(
        want.over_minute > 0 && want.at_bound > 0,
        "premise: the stats hold a wait past a minute: {waits:?}"
    );
    assert_eq!(summarize_waits(&stats), want);
}

/// Pins the runner's line on a lossy cell: one line, with the library's
/// figures for the same seeds, after the existing lines; exit status 0.
#[test]
fn the_runner_prints_the_probe_wait_line() {
    let waits = summarize_waits(&range_stats());
    let output = accept(&[
        "--conversations",
        &CONVERSATIONS.to_string(),
        "--base-seed",
        &BASE.to_string(),
        "--loss",
        &CELL.loss_pct.to_string(),
        "--model",
        "bursty",
    ]);
    assert_report(
        &output,
        "loss=40% model=bursty",
        &line(
            waits.longest_ms,
            waits.over_minute,
            waits.at_bound,
            waits.not_reached,
        ),
    );
}

/// Pins the same line on the mailbox cell. The figures are counted here from
/// the library's runs of the same three seeds.
#[test]
fn the_mailbox_cell_prints_it_too() {
    let cell = Cell {
        loss_pct: 0,
        bursty: false,
    };
    let waits: Vec<u64> = (1..=3)
        .map(|seed| {
            run_carrier(&generate(seed, cell), false, Carrier::Mailbox)
                .stats
                .probe_wait_ms
        })
        .collect();
    let output = accept(&[
        "--cell",
        "internet-basic",
        "--conversations",
        "3",
        "--base-seed",
        "1",
    ]);
    assert_report(
        &output,
        "internet-basic",
        &line(
            waits.iter().copied().max().unwrap_or(0),
            waits.iter().filter(|w| **w > 60_000).count(),
            waits.iter().filter(|w| **w == 45 * 60_000).count(),
            waits.iter().filter(|w| **w == 0).count(),
        ),
    );
}
