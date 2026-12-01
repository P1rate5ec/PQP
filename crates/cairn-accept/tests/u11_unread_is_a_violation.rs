//! U11: a message that reached the peer and was never read is a
//! violation of every run, not only of `run_strict`, and the runner never
//! passes it. Owner's reviewer, 2026-11-30: "No flag turns this off". Since
//! D-BOOT (owner's ruling of 2026-11-30, afternoon, item 1) the lost boot
//! RESYNC loses nothing, the conversations this file pinned as failures are
//! clean, and a never-read message is an ordinary violation: exit 1; the
//! outcome exit 3 and its known list are retired.
//!
//! Library: `run`, `run_with` and `run_faulted` report
//! `Violation::ArrivedUnread { from, class, count }` after every other
//! violation, side 0 first, dead direction before overtaken RESYNC. Also
//! pinned: `UnreadClass`, the `class` field,
//! `Stats::arrived_unread_overtaken`, `UnreadCase`, `unread_outcome` and
//! `DrainFault::LoseBootResync`.
#![forbid(unsafe_code)]

use std::process::{Command, Output};

use cairn_accept::scenario::Step;
use cairn_accept::{
    generate, generate_capped, generate_lost_boot_resync, run, run_faulted, run_strict, run_with,
    unread_outcome, Cell, Drain, DrainFault, Outcome, Scenario, UnreadCase, UnreadClass, Violation,
};

fn cell(loss_pct: u32, bursty: bool) -> Cell {
    Cell { loss_pct, bursty }
}

fn run_seed(seed: u64, loss_pct: u32, bursty: bool) -> Outcome {
    run(&generate(seed, cell(loss_pct, bursty)), false)
}

/// No channel loss, no duplicates, no power loss, with these steps.
fn lossless(seed: u64, steps: Vec<Step>) -> Scenario {
    let mut scenario = generate_capped(seed);
    scenario.duplicate_ppm = 0;
    scenario.steps = steps;
    scenario
}

fn send(side: u8) -> Step {
    Step::Send { side, len: 16 }
}

/// D-BOOT: the planted lost boot RESYNC loses nothing any more. `run`,
/// `run_with`, `run_faulted` and `run_strict` report no violation and count
/// no never-read message, also when both directions lose a boot RESYNC.
/// Before D-BOOT these were seeds 1 to 3 with 53, 51 and 47 dead-direction
/// messages from R.
#[test]
fn run_reports_a_planted_lost_boot_resync() {
    for seed in [1u64, 2, 3] {
        let scenario = generate_lost_boot_resync(seed);
        let outcome = run(&scenario, false);
        assert_eq!(outcome.stats.arrived_unread, 0, "seed {seed}");
        assert_eq!(outcome.violations, vec![], "seed {seed}: run");
        let with = run_with(&scenario, false, Drain::default());
        assert_eq!(with.violations, vec![], "seed {seed}: run_with");
        let faulted = run_faulted(&scenario, false, Drain::default(), None);
        assert_eq!(faulted.violations, vec![], "seed {seed}: run_faulted");
        let strict = run_strict(&scenario, false);
        assert_eq!(strict.violations, vec![], "seed {seed}: run_strict");
    }

    // Both directions lose a boot RESYNC.
    let mut steps = vec![send(0), send(1), send(0), send(1)];
    for side in [1u8, 0] {
        steps.push(Step::Reboot {
            side,
            lose_boot_resync: false,
        });
        steps.push(Step::Reboot {
            side,
            lose_boot_resync: true,
        });
        steps.extend((0..6).map(|_| send(side)));
    }
    let outcome = run(&lossless(33, steps), false);
    assert_eq!(outcome.stats.arrived_unread, 0, "{:?}", outcome.violations);
    assert_eq!(outcome.violations, vec![]);
}

/// D-BOOT: the never-read cases of the first 50 conversations of each lossy
/// smoke cell, pinned here before as known failures (4011, 4016, 4020, 4021
/// at 40% bursty loss, 2018 and 2027 at 20% bursty, 1045 at 20%
/// independent), and 4079, 4086, 4127 and 2058, are all clean.
#[test]
fn the_known_failures_of_the_smoke_cells() {
    for (seed, loss_pct, bursty) in [
        (4011u64, 40u32, true),
        (4016, 40, true),
        (4020, 40, true),
        (4021, 40, true),
        (4079, 40, true),
        (4086, 40, true),
        (4127, 40, true),
        (2018, 20, true),
        (2027, 20, true),
        (2058, 20, true),
        (1045, 20, false),
    ] {
        let outcome = run_seed(seed, loss_pct, bursty);
        assert_eq!(outcome.stats.arrived_unread, 0, "seed {seed}");
        assert_eq!(outcome.violations, vec![], "seed {seed}");
    }
}

/// Pins that nothing is reported where the count is 0: two lossless
/// conversations and three lossy ones.
#[test]
fn a_clean_conversation_stays_clean() {
    let outcomes = [
        run(
            &lossless(21, vec![send(0), send(1), send(0), send(1)]),
            false,
        ),
        run(&lossless(23, vec![send(1), send(0), send(1)]), false),
        run_seed(1000, 20, false),
        run_seed(3000, 40, false),
        run_seed(4008, 40, true),
    ];
    for (n, outcome) in outcomes.iter().enumerate() {
        assert_eq!(outcome.stats.arrived_unread, 0, "case {n}");
        assert_eq!(outcome.stats.arrived_unread_overtaken, 0, "case {n}");
        assert_eq!(outcome.violations, vec![], "case {n}");
    }
}

/// The two conversations of the 10,000-per-cell run, 1005047 (loss 20,
/// independent) and 3002023 (loss 40, independent), under
/// `DrainFault::LoseBootResync`, which loses the boot RESYNC of the drain's
/// own reboot of an armed node. Before D-BOOT that was 78 and 83
/// dead-direction messages from R with `ProbeNotDelivered`; now R's sends
/// wait for the acknowledgement of its boot, and no message is lost.
/// Without the fault both are clean too.
#[test]
fn the_two_seeds_of_the_10_000_run_are_reported() {
    for (seed, loss_pct) in [(1005047u64, 20u32), (3002023, 40)] {
        let scenario = generate(seed, cell(loss_pct, false));
        let drain = Drain {
            fault: Some(DrainFault::LoseBootResync),
        };
        let with = run_with(&scenario, false, drain);
        assert_eq!(with.stats.arrived_unread, 0, "seed {seed}: run_with");
        assert!(
            !with
                .violations
                .iter()
                .any(|v| matches!(v, Violation::ArrivedUnread { .. })),
            "seed {seed}: {:?}",
            with.violations
        );
        let faulted = run_faulted(&scenario, false, drain, None);
        assert_eq!(faulted.stats.arrived_unread, 0, "seed {seed}: run_faulted");
        assert_eq!(run(&scenario, false).violations, vec![], "seed {seed}");
    }
}

fn accept(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_accept"))
        .args(args)
        .output()
        .expect("run accept")
}

fn one_conversation(seed: &str, extra: &[&str]) -> Output {
    let mut args = vec![
        "--conversations",
        "1",
        "--base-seed",
        seed,
        "--loss",
        "40",
        "--model",
        "bursty",
    ];
    args.extend_from_slice(extra);
    accept(&args)
}

fn unread_line(messages: usize, conversations: usize) -> String {
    format!(
        "  arrived unread: {messages} messages in {conversations} conversations (send returned Ok, \
         the frame reached the peer, never delivered; a violation)"
    )
}

/// D-BOOT: seed 4011, the runner's former known case, is clean: exit 0, no
/// `UNREAD` line, and no open-ruling line (retired).
#[test]
fn the_runner_exits_3_on_a_known_case() {
    let output = one_conversation("4011", &[]);
    let text = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(0), "{text}");
    assert!(!text.contains("UNREAD "), "{text}");
    assert!(text.lines().any(|l| l == unread_line(0, 0)), "{text}");
    assert!(text.contains("0 conversations with violations"), "{text}");
    assert!(!text.contains("OPEN OWNER RULING"), "{text}");
}

fn case(seed: u64, from: u8, class: UnreadClass, count: usize) -> UnreadCase {
    UnreadCase {
        seed,
        from,
        class,
        count,
    }
}

/// The decision (D-BOOT): any never-read case is exit 1, with one `UNREAD`
/// line per case in the order given; any other violation is exit 1; nothing
/// at all is 0. There is no known list.
#[test]
fn the_runner_exits_1_on_an_unknown_case() {
    let label = "loss=40% model=bursty";
    let cases = [
        case(4011, 0, UnreadClass::DeadDirection, 65),
        case(4021, 1, UnreadClass::OvertakenResync, 1),
    ];
    let want = vec![
        "UNREAD loss=40% model=bursty seed=4011 from=I class=dead-direction count=65".to_string(),
        "UNREAD loss=40% model=bursty seed=4021 from=R class=overtaken-resync count=1".to_string(),
    ];
    assert_eq!(unread_outcome(&cases, false, label), (1, want.clone()));
    assert_eq!(unread_outcome(&cases, true, label), (1, want));
    assert_eq!(
        unread_outcome(&cases[..1], false, "cell=capped"),
        (
            1,
            vec!["UNREAD cell=capped seed=4011 from=I class=dead-direction count=65".to_string()]
        )
    );
    assert_eq!(unread_outcome(&[], true, label), (1, Vec::new()));
    assert_eq!(unread_outcome(&[], false, label), (0, Vec::new()));
}

/// Pins a clean cell: exit 0, no case line and no open-ruling line, and the
/// arrived-unread line at 0.
#[test]
fn a_clean_cell_exits_0() {
    let output = one_conversation("4008", &[]);
    let text = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(0), "{text}");
    assert!(!text.contains("UNREAD "), "{text}");
    assert!(!text.contains("KNOWN CASE NOT SEEN"), "{text}");
    assert!(!text.contains("OPEN OWNER RULING"), "{text}");
    assert!(text.lines().any(|l| l == unread_line(0, 0)), "{text}");
}

/// Pins that there is no flag: `--strict-unread` is a usage error, exit 2,
/// like any unknown argument.
#[test]
fn strict_unread_is_no_longer_a_flag() {
    for seed in ["4008", "4011"] {
        let output = one_conversation(seed, &["--strict-unread"]);
        let errors = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "seed {seed}: {errors}");
        assert!(errors.contains("usage: accept"), "{errors}");
        assert!(!errors.contains("--strict-unread"), "{errors}");
    }
}

/// Pins that an unknown suite is a usage error. No real suite runs in a test.
#[test]
fn the_suite_exit_line() {
    let output = accept(&["--suite", "nothing-like-this"]);
    let errors = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2), "{errors}");
    assert!(errors.contains("usage: accept"), "{errors}");
}
