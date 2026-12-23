# cairn-conformance

Conformance tests for the frozen wire specification (`docs/spec/cairn-wire-v0.3.md`).
This package is outside the repository's cargo workspace, because a milestone's
tests fail until that milestone is built and must not break `cargo test --workspace`.
It has its own `Cargo.lock`, and path dependencies on workspace crates (cairn-contacts added for the C-M2 heap scan, 2026-12-22).

There are tests for the state store (`tests/m1.rs`), the message chain
(`tests/m2.rs`), the foundation of the rebuild (`tests/f0.rs`), resync
(`tests/m3.rs`), the classical ratchet's state machine (`tests/m4a.rs`) and the
ratchet in the session (`tests/m4b.rs`). The Braid has none on this branch. The
last four were written by separate AI sessions from the ones that wrote the
code they test; the mutation runs are in
`stages/03_verify/output/rebuild_m3_review.md` and `rebuild_m4b_review.md`. `m1.rs` and `m2.rs` were
written by the same session as the code they test, and the 2026-11-21 reviews
found that they constrain it weakly: 14 of 25 deliberate mutations of the store pass `m1`, and four `m1` tests pass under a mutation of
the property they are named for (`stages/03_verify/output/m1_store_review.md`,
`m2_message_chain_review.md`). A passing run here is therefore weak evidence
until those tests are replaced.

The oracles of three rulings are also here, each written before its code by a session that did not write the code: the overtaken RESYNC (`tests/c7.rs`, R7-C7), per-session capabilities (`tests/c8.rs`, with the API target `tests/c8_api.rs`, R7-C8; 25 units) and the persistent outbox (`tests/c9.rs`, R7-C9; 23 units after its re-freeze for R7-C8). Separate AI sessions reviewed the C7 and C9 oracles and rounds 1 and 2 of the C8 oracle; the round-3 C8 oracle and the C9 re-freeze are not reviewed.

## Constants come from the specification

A test never types a size, label or failure ID. It reads it through
`src/spec.rs`, which parses the specification file (embedded with `include_str!`)
and panics, naming what was asked for, on anything unexpected: an unknown title,
a missing table, a Bytes cell that is not a number, an absent `Total:` line.
`tests/spec_reader.rs` tests the reader itself. State tables are counted from 0:
`state_rows("10.3", 1)` is the second state table of §10.3. A section the reader takes "the" table from must hold exactly that table, or the reader panics.

## Layout rule

One integration test file per milestone, `tests/<m>.rs`, so `cargo test --test <m>`
selects exactly one milestone. Every test file starts with `#![forbid(unsafe_code)]`.

Each unit's `#[test]` function is defined at the **root** of `tests/<m>.rs`, under
exactly the unit's test name (the `test` field of the checklist, which
`scripts/gen_checklist.py` makes), as a one-line wrapper that calls a plain `pub fn`
of the same name in a module under `tests/<m>/`:

```rust
#![forbid(unsafe_code)]
mod ratchet; // tests/m4/ratchet.rs holds `pub fn m4_s9_2_ratchet_01()`
#[test]
fn m4_s9_2_ratchet_01() { ratchet::m4_s9_2_ratchet_01() }
```

Why: libtest's `--exact` matches the test's full path, and a test is registered
where it is defined (a `pub use` does not move it). A test defined inside a module
has the path `ratchet::m4_s9_2_ratchet_01`, which the bare name does not select, so
the loop runner and `make conformance-done` would see "did not run", and
`make conformance-list` reports such a unit as `missing`. Bare names stay the
contract everywhere (runner config, checklist, these scripts).

## Make targets

- `make conformance`: all conformance tests; `make conformance MILESTONE=m1`: one milestone. The exit status is cargo's. `MILESTONE` is validated by `scripts/conformance_done.py --all` and never reaches a shell command.
- `make conformance-done`: the reader's tests, then, by exact name, every checklist unit whose status is `done`. A named test that did not run and pass is a failure.
- `make conformance-list MILESTONE=m1`: one line per unit of the milestone (`pass`, `not-implemented`, `fail`, `missing`) and the counts; exit 0 only if no unit is missing.

`make verify` runs the formatting check, `--test spec_reader`, `--test m2_heap_scan` in the test and the release profile (M7 slice review, M7S-2), and the store's suites `--test m1 --test m1_rulings --test m1_rulings_reads` (M1-F15, ruling 7 of 2026-11-26). The other milestone units run with `make conformance-done`.
