//! U11-EXIT-PREP (RED): the held-out seed set of the Stage 0 exit gate. AI-written,
//! no human review.
//!
//! `heldout_seeds.txt` holds six base seeds, one per cell of `accept --suite
//! accept`, drawn with `secrets` on 2026-11-30 and never run by an implementer.
//! `heldout_seeds(file)` reads it: exactly the six cell names in order, each with
//! a decimal seed, no seed twice. `accept --suite heldout` runs those cells with
//! no known list and no last merged figure, so any violation, a never-read case
//! included, is exit 1.
//!
//! Not reachable here, on purpose: running the suite. These seeds are held out
//! until the exit gate's run; no test may run them.
#![forbid(unsafe_code)]

use std::process::Command;

use cairn_accept::heldout_seeds;

const COMPILED: &str = include_str!("../heldout_seeds.txt");

/// Every base seed an implementer has run with is below this: the suites'
/// seeds (1 to 42,000), the 10,000-per-cell run (1,000,000 to 4,010,000) and
/// the review runs (900,000 and up, below 1,000,000).
const RUN_BEFORE_BELOW: u64 = 1 << 32;

#[test]
fn the_committed_file_holds_six_distinct_unrun_seeds() {
    let seeds = heldout_seeds(COMPILED).expect("the committed file parses");
    for (at, seed) in seeds.iter().enumerate() {
        assert!(
            *seed >= RUN_BEFORE_BELOW,
            "seed {at} lies among seeds already run"
        );
        // 10,000 conversations from it never wrap.
        assert!(*seed < 1 << 62, "seed {at} is too large");
        assert!(!seeds[..at].contains(seed), "seed {at} is a repeat");
    }
}

const GOOD: &str = "loss20-independent 5000000000\nloss20-bursty 5000000001\nloss40-independent 5000000002\nloss40-bursty 5000000003\ncapped 5000000004\ninternet-basic 5000000005\n";

#[test]
fn a_well_formed_file_parses_in_cell_order() {
    assert_eq!(
        heldout_seeds(&format!("# comment\n\n{GOOD}")),
        Ok([
            5_000_000_000,
            5_000_000_001,
            5_000_000_002,
            5_000_000_003,
            5_000_000_004,
            5_000_000_005
        ])
    );
}

#[test]
fn a_faulty_file_is_refused() {
    let swapped = GOOD
        .replace("loss20-independent", "X")
        .replace("loss20-bursty", "loss20-independent")
        .replace('X', "loss20-bursty");
    let repeated = GOOD.replace("5000000005", "5000000004");
    let missing: String = GOOD.lines().take(5).map(|l| format!("{l}\n")).collect();
    let extra = format!("{GOOD}capped 7\n");
    let not_a_number = GOOD.replace("5000000003", "5e9");
    let three_fields = GOOD.replace("capped 5000000004", "capped 5000000004 x");
    for (name, file) in [
        ("swapped", swapped.as_str()),
        ("repeated", repeated.as_str()),
        ("missing", missing.as_str()),
        ("extra", extra.as_str()),
        ("not a number", not_a_number.as_str()),
        ("three fields", three_fields.as_str()),
        ("empty", ""),
    ] {
        assert!(heldout_seeds(file).is_err(), "{name} was accepted");
    }
}

/// The runner knows the suite: its usage line names it (running it here would
/// spend the held-out seeds).
#[test]
fn the_runner_names_the_heldout_suite() {
    let out = Command::new(env!("CARGO_BIN_EXE_accept"))
        .args(["--suite", "no-such-suite"])
        .output()
        .expect("run accept");
    assert_eq!(out.status.code(), Some(2));
    let usage = String::from_utf8_lossy(&out.stderr);
    assert!(
        usage.contains("--suite {smoke,accept,heldout}"),
        "usage: {usage}"
    );
}
