//! U11-WAIT review: what `u11_wait_report.rs` leaves unpinned. No existing
//! test is edited.
#![forbid(unsafe_code)]

use std::process::{Command, Output};

use cairn_accept::{
    generate, run, run_with, summarize_waits, Cell, Drain, DrainFault, Outcome, Scenario,
    Violation, PROBE_BOUND_MS,
};
use cairn_sim::LossModel;

const BURSTY_40: Cell = Cell {
    loss_pct: 40,
    bursty: true,
};

fn accept(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_accept"))
        .args(args)
        .output()
        .expect("run accept")
}

fn cell_args<'a>(conversations: &'a str, extra: &[&'a str]) -> Vec<&'a str> {
    let mut args = vec![
        "--conversations",
        conversations,
        "--base-seed",
        "4000",
        "--loss",
        "40",
        "--model",
        "bursty",
    ];
    args.extend_from_slice(extra);
    args
}

fn probe_lines(output: &Output) -> Vec<String> {
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|l| l.starts_with("  probe wait: "))
        .map(str::to_string)
        .collect()
}

/// The line is printed once, and its figures are over every conversation.
/// Base seed 4000, 12 conversations, held seed 4011, a never-read case
/// before D-BOOT (owner's ruling of 2026-11-30), which made the cell exit 3;
/// it is clean now: exit 0.
#[test]
fn a_failing_cell_prints_the_same_line() {
    let output = accept(&cell_args("12", &[]));
    assert_eq!(output.status.code(), Some(0));
    let stats: Vec<_> = (4000..4012u64)
        .map(|seed| run(&generate(seed, BURSTY_40), false).stats)
        .collect();
    let w = summarize_waits(&stats);
    let want = vec![format!(
        "  probe wait: longest {} ms; {} conversations over 60 s; {} at the bound; \
         {} did not reach the probe phase",
        w.longest_ms, w.over_minute, w.at_bound, w.not_reached
    )];
    assert_eq!(probe_lines(&output), want);
}

/// A cell of no conversations prints the line with zeros.
#[test]
fn a_cell_of_nothing_prints_zeros() {
    let output = accept(&cell_args("0", &[]));
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        probe_lines(&output),
        vec![
            "  probe wait: longest 0 ms; 0 conversations over 60 s; 0 at the bound; \
             0 did not reach the probe phase"
        ]
    );
}

/// A real run whose probes are never sent counts at the bound and over a
/// minute, as reached, and carries `ProbeUnsent`. (The set-up is that of
/// `u11_drain_probe_wait.rs`.)
#[test]
fn an_unsent_probe_is_counted_at_the_bound() {
    let outcome = run_with(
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
    assert!(outcome
        .violations
        .iter()
        .any(|v| matches!(v, Violation::ProbeUnsent { .. })));
    let w = summarize_waits([&outcome.stats]);
    assert_eq!(
        (w.longest_ms, w.over_minute, w.at_bound, w.not_reached),
        (PROBE_BOUND_MS, 1, 1, 0)
    );
}

/// A wait of 0 or of the bound does not happen in the first ten seeds of each
/// lossy smoke cell: each reaches the phase and sends both probes inside the
/// bound. Their only violations may be never-read ones.
#[test]
fn a_clean_conversation_is_neither_unreached_nor_at_the_bound() {
    for (loss_pct, bursty, base) in [
        (20u32, false, 1000u64),
        (20, true, 2000),
        (40, false, 3000),
        (40, true, 4000),
    ] {
        for seed in base..base + 10 {
            let outcome: Outcome = run(&generate(seed, Cell { loss_pct, bursty }), false);
            assert!(
                outcome
                    .violations
                    .iter()
                    .all(|v| matches!(v, Violation::ArrivedUnread { .. })),
                "seed {seed}: {:?}",
                outcome.violations
            );
            let wait = outcome.stats.probe_wait_ms;
            assert!(0 < wait && wait < PROBE_BOUND_MS, "seed {seed}: {wait}");
        }
    }
}

/// "At the bound" and "did not reach the probe phase" are 0 in every cell the
/// runner can be asked for, so no run can tell them apart. This reads the
/// runner's source instead: the figures are passed in the line's order. It is
/// a tripwire on the text, not on behaviour.
#[test]
fn the_runner_passes_the_figures_in_the_lines_order() {
    let source = include_str!("../src/bin/accept.rs");
    assert!(source.contains(
        "{} at the bound; {} did not reach the probe phase\",\n        \
         w.longest_ms, w.over_minute, w.at_bound, w.not_reached"
    ));
}
