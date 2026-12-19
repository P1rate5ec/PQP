# 2026-12-11: three skills, unit B (mutants and fuzzing)

AI-written (agent on branch `work/mutants`), no human review.

Unit "B: no surviving mutant on the decision paths, and real fuzzing", from
the outside evaluation's "no cargo-mutants and no real fuzzing"
(`docs/sessions/2026-12-02-fable-eval-triage.md`). Results and the argued
equivalent mutants: `stages/03_verify/output/2026-12-11-mutants.md`.

## Installs

Owner's standing permission of 2026-11-21 (development tools). All on the
shared build machine, as root, through the agent proxy.

| Tool | Version | Command |
|---|---|---|
| cargo-mutants | 27.1.0 | `cargo +stable install --locked -j 2 cargo-mutants` |
| nightly toolchain | `rustc 1.102.0-nightly (e25a27c33 2026-12-10)`, `cargo 1.102.0-nightly (17f7fa48a 2026-12-05)` | `rustup toolchain install nightly --profile minimal` (it worked, so cargo-fuzz was installed) |
| cargo-fuzz | 0.13.2 | `cargo +stable install --locked -j 2 cargo-fuzz` |

No crate entered the workspace dependency tree. The fuzz package (not a
workspace member) gained path dependencies on `cairn-chunk`, `cairn-mailbox`
and `cairn-relay`; its third-party crates (`libfuzzer-sys`, `arbitrary`) were
already its dependencies.

## Runs

Every mutation and fuzz run took `/tmp/agent-gate.lock` (one job per hold),
two jobs, `--test-threads=2`. Two exceptions, both short and stopped by hand:
a `make -n mutants` listing that started a run for about a minute without the
lock (make executes recipe lines that mention `$(MAKE)` even under `-n`), and
10 to 15 second fuzz smoke runs while writing the targets.

- `make mutants GROUP=<g>` for rekey, frame, chunk, resync, link, ratchet,
  store, in that order (store moved last after its first run was found to
  build none of its tests: it needs `--features test-util`). Then
  `MUTANTS_ARGS=--iterate` per group after the new tests.
- Waiting for the lock behind other agents' jobs took about two hours of
  wall time; the first mutation runs themselves about four hours.
- Fuzz: `cargo +nightly fuzz run <t> -- -max_total_time=1200`, two targets at
  a time. Results in `stages/03_verify/output/2026-12-11-mutants.md`.

## Found on the way

- `fuzz/` had never built (`cargo fuzz build`: "current package believes it's
  in a workspace when it's not"). Fixed with an empty `[workspace]` table.
- On the base `2d9cfb9`, `cargo fmt --check` reports diffs in
  `crates/cairn-core/tests/refmodel_emit.rs` (from the refmodel merge). Not
  touched here; the gate's first line would fail on it.
- `cargo clippy -p cairn-core --all-targets` alone (no workspace feature
  unification) fails with six dead-code errors in `node/rows.rs`; the
  workspace line of the gate does not. Not touched.

## Gate after the work

Under the lock: `cargo clippy --workspace --all-targets --locked -- -D warnings` exit 0;
`cargo test --workspace --locked -- --test-threads=2` exit 0 (228 test binaries ok);
`cargo test -p cairn-core --features pairing` on the four `mutants_*` targets exit 0.
`cargo fmt --check` fails only on the base file `crates/cairn-core/tests/refmodel_emit.rs` (not touched).

## Lead's log (2026-12-11)

- Owner's instruction (thread, 2026-12-10 21:57 EST): "Do everything. Just make sure it's perfect by the time I'm up", meaning every prompt of the three-skill proposal. Base `origin/P=QP` `f5d501e`; work branch `claude/project-thread-d8gyhl`; draft PR P1rate5ec/PQP#1 into `P=QP`.
- The CI gate on `P=QP` had been red since 2026-12-03 (`wiring_outputs_keep_no_stale_stack_at_any_offset`). Reproduced here on x86_64 Linux: the 416-byte `Vec<Output>` buffer freed after PAIR_START held the planted stack in the unwritten tail of an `Output::PairingLink` slot (HSR-1). Fixed in `9932a07`; 7/7 in default, release and non-incremental builds. The six helpers are `cfg(feature = "pairing")` so the crate's own clippy without features is clean.
- `make push-check` would fail CI after verify: 14 known false positives under the new commit ids. Recorded in `.gitleaksignore` with the reason.
- Units merged: A findings map (485 IDs), reference model (0 disagreements on 1,000,000 inputs per function), B mutants and fuzzing (58 tests, 0 crashes), C accept-scale (25,000 per cell), claims map (171 claims) and IMPOSSIBLE.md. CI gained a `conformance-done` job.
- Not done tonight: Kani harnesses and the Tamarin port (not attempted), the D cut (IMPOSSIBLE.md), 1,000,000 per cell (IMPOSSIBLE.md), `make planted-faults`, `make model`.
- Root caveat: this machine runs as root, so 3 permission tests in `scripts/run_py_tests.py` fail here; CI runs as a normal user.
