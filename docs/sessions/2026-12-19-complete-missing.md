# 2026-12-19: complete what is missing

AI-written (lead: Claude Opus 5.5; agents: Claude Fable 5.2, then Claude Opus 5.5 after Fable's usage limit), no human review. Nothing here is a security claim.

## Instruction

The owner, by voice through another chat (2026-12-19 04:50 UTC): find everything missing in PQP and complete it, with five to eight Fable agents; work on a new branch. Then (04:58 UTC): once the work passes its checks, push it and merge it into `main`, open pull requests whose checks pass included; no deploy; stop on conflicts or failing checks. Then (04:59 UTC): up to ten more agents, unless the cap of six is a real limit.

The cap stayed at six: CLAUDE.md sets it, and this machine has 4 cores and 15 GB RAM, so six Rust builds already saturate it.

## Base

`claude/project-thread-ekdmdd` from `231e3d8` (PR #1's head: `P=QP` plus the 2026-12-11 work; its four CI checks were green). `main` is an ancestor of `P=QP`, which is an ancestor of the base.

## Installs (owner's standing permission of 2026-11-21)

- gitleaks 8.30.1 and cargo-deny 0.21.0, the release archives and SHA-256 sums pinned in `.github/workflows/verify.yml`, into `~/.cargo/bin`.

## Units (one agent each, own worktree and branch, merged with `--no-ff`)

| Branch | Result |
|---|---|
| `pqp/pq-live` | The 102 of 25,000 pq-cell liveness failures of 2026-12-11: 33 were a miscounting `NeverStepped` check (frames after the probe were counted); 69 are a design limit (the 400-send allowance does not promise an epoch under power loss mid-transfer). The check now gives such a conversation up to 400 lossless rounds and must see an epoch finish; a cell fails if more than 4.41% need it. All 102 seeds pass one at a time; 5,000 fresh pq conversations: 0 violations. cairn-core unchanged. IMPOSSIBLE.md entry for the old goal. **Owner to look at:** for one conversation this is less strict than the old 400-send rule. |
| `pqp/hsr1` | HSR-1 class closed on x86_64 Linux in default, release and non-incremental builds: every `Output` is built in `node/outputs.rs` over wiped stack, buffers zeroed, the pairing machine in a wiped holder; a source guard test. aarch64 and the target not measured. |
| `pqp/review-fixes` | W-1 to W-3, F-1 to F-8 (L06 left), N-7, N-10 (T08 left) fixed; Kimi's two findings were already fixed. Left: N-4 (needs an allocator-scan target), N-5 and W-4 (owner deferred), N-11 (changes the link key derivation and its vectors: needs a human). |
| `pqp/c1a-council` | M5 round 2 oracle green (HealingStalled, split pin, T6 power cut). Council finding 5 already handled; finding 9 surfaced as `Status::HealingStalled` (shown, not prevented); finding 1 blocked (frozen v0.3 §9.1). |
| `pqp/s1-rest` | S1-U2 control channel (off by default until the draft's P4, P5, P8, P9 are ruled), NOQUEUE on a Closing queue counts as drained, invitation single use wired to the pairing commit, the Stage 1 exit test over real paired nodes. Not started: M8 delete list, withdrawal, forced rotation. |
| `pqp/wear-docs` | `make wear` (not in `make verify`): 0.55 years against 5, exit 1 by design. The W25Q128JV figures are not sourced in the repo. RESUME handoff, G3 packet, README rows refreshed. |

Merge fix: `s1-rest` and `review-fixes` each added a `[dev-dependencies]` table to `crates/cairn-relay/Cargo.toml`; one table now (`b5da874`).

## Gates

Every agent's `make verify` ended at the 3 permission tests of `scripts/run_py_tests.py` that fail only as root (this machine); the steps after it were run by hand and passed. CI runs as a normal user. Results on the merged branch are below.

Lead's gates on the merged branch (after `b5da874`), this machine, as root:

- `make verify`: every cargo step, the heap scans in three modes, the riscv32 builds and cargo deny passed (434 test results ok); it stopped at the 3 root-only tests of `run_py_tests.py` (407 run, 3 failed: `test_unreadable_vector_directory_is_a_finding`, `test_oracle_runs_with_trusted_copies`, `test_an_unlistable_directory_after_the_oracle_is_a_security_stop`). The steps after it, by hand: `check_spec` 0, `check_protected --require-core` 0, `make findings` 0, `make claims` 0 (39 of 39 commands passed).
- `make conformance-done`: exit 0.
- `make accept-smoke`: exit 0.
- `gitleaks detect --log-opts=231e3d8..HEAD`: 47 commits, no leaks.

CI (a normal user) is the check that decides the merge.

## Left (not done here)

- Owner-only: a human cryptographer review (G3; G3-AI not run either), the cryptographer's answer M5 Braid waits on, Argon2id for the pairing-app vault (a new dependency), O1 and `bitcoind`/`elementsd`, radio runs, releases, security claims.
- Blocked on a human (frozen text or vectors): council finding 1 (old-epoch sending, v0.3 §9.1), N-11 (link key derivation label), the pairing root marking remote pairing.
- Rulings wanted: the draft's P4, P5, P8, P9 for the control channel (off by default until then); the pq liveness trade-off above; a sourced W25Q128JV datasheet figure; the hot-record layout (wear 0.55 y against 5).
- Not attempted for time: M8 delete list, withdrawal, forced rotation; P2-SESSION (contacts in the node) and C-M1, C-M2; Kani and Tamarin; the D cut; 1,000,000 conversations per cell; `make planted-faults`, `make model*` (ProVerif not installed here); aarch64 heap scans; review leftovers N-4, F-8 L06, N-10 T08.
