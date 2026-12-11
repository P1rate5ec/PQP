//! accept-scale (AI-written, no human review): the runner `accept_scale`
//! prints its base seed and one table row per cell, sorts every
//! non-delivery, gives the same figures for the same seeds whatever the
//! number of jobs, and refuses a bad command line with exit 2. Written
//! before the runner exists, so this fails until it does.
#![forbid(unsafe_code)]

use std::process::Command;

fn scale(args: &[&str]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_accept_scale"))
        .args(args)
        .output()
        .expect("run accept_scale");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

/// The table rows, without the CPU columns (they differ run to run).
fn rows(text: &str) -> Vec<String> {
    text.lines()
        .filter(|l| l.contains(" | "))
        .map(|l| l.rsplitn(2, " | ").nth(1).unwrap_or("").to_string())
        .collect()
}

#[test]
fn the_table_is_printed_and_the_jobs_change_nothing() {
    let args = [
        "--conversations",
        "6",
        "--base-seed",
        "424242",
        "--cells",
        "loss20i,internet-basic",
    ];
    let (code1, one) = scale(&[&args[..], &["--jobs", "1"]].concat());
    let (code2, two) = scale(&[&args[..], &["--jobs", "2"]].concat());
    assert!(one.contains("base seed 424242 (given)"), "{one}");
    assert_eq!(code1, code2);
    let r1 = rows(&one);
    assert_eq!(r1.len(), 3, "{one}");
    assert!(r1[1].starts_with("loss20i "), "{one}");
    assert!(r1[2].starts_with("internet-basic "), "{one}");
    assert_eq!(r1, rows(&two));
    assert!(one.contains("sent - delivered"), "{one}");
}

#[test]
fn a_fresh_seed_is_drawn_and_printed() {
    let (_, out) = scale(&["--conversations", "1", "--cells", "loss0"]);
    assert!(out.contains("(fresh from /dev/urandom)"), "{out}");
}

#[test]
fn a_bad_command_line_is_a_usage_error() {
    for args in [
        &["--conversations", "0"][..],
        &["--conversations", "3", "--cells", "nope"][..],
        &["--conversations", "3", "--cells", "pq,pq"][..],
        &["--conversations", "3", "--jobs", "0"][..],
        &["--bogus"][..],
    ] {
        assert_eq!(scale(args).0, 2, "{args:?}");
    }
}
