# IMPOSSIBLE

Empirical log of ambitious tasks the agent tried and failed to pass under real verification. Re-run entries as checks, prompts, and models improve.

AI-written (Claude, unit "harness: no page may say more than a passing command", 2026-12-11), no human review. Each entry is seeded from a file already in the repository, named under Context; nothing here is a security claim. "Failing check" is the check that did not pass, as the cited file records it; it was not re-run for this page unless the entry says so.

Diagnosis is one of: **underspecified** (the target or the specification does not allow a pass as written), **missing-check** (no automated check could show a pass or a failure where it mattered), **model-ceiling** (the target was clear and checkable, and the agent did not reach it).

---

## M7-F1: deliver every message of seed 4008 under the frozen specification's window rule

- **Date:** 2026-11-25 (found), ruled the same day.
- **Status:** closed by changing the rule, not by passing it. Under the frozen v0.3 text the target cannot be met; ruling R7-C7 (adopted before any cryptographer's answer, reversible) changed the receiver window to w = max(b, r + 1), and the test `seed_4008_delivers_under_strict` pins delivery under that ruling (the test exists and is not ignored; not re-run for this page).
- **Diagnosis:** underspecified. The frozen specification's line 604 makes a RESYNC that is overtaken by data of its own block unrecognisable; no implementation that follows line 604 delivers that conversation.
- **Model / Harness:** Claude sessions (implementer, then an independent reviewer of the M7 slice); harness `make accept-smoke` (800 simulated conversations, `cairn-accept`).
- **Goal:** every conversation of `make accept-smoke` delivers its probe; none is a violation.
- **Prompt used:** the M7 slice brief (node on the classical ratchet, acceptance run must pass); the exact prompt text is not in the repository.
- **Context:** `stages/03_verify/output/m7_node_review.md` ("M7-F1 is a limit of the frozen specification"); `stages/00_design/output/decisions.md`, "2026-11-25: the M7 review, and M7-F1", item 4 (measured: one relay that always swaps, no recovery in 12,000 rounds; costs delivery time, not safety); ruling R7-C7 in `stages/00_design/output/revision7_rulings.md`.
- **Failing check:** `make accept-smoke`, seed 4008: 1 of 800 conversations failed the delivery probe.
- **Next time try:** treat a single failing seed that survives two fixes as a possible specification limit early: swap the one change in both directions (as the reviewer did) before more implementation. Re-run: `cargo test -p cairn-accept --test c7_delivers` and `make accept-smoke`; if the frozen text is ever re-read without R7-C7, the seed fails again.

---

## Hot-record flash wear: a 5-year life on the target flash part

- **Date:** 2026-12-02 (design round approved by the owner that day).
- **Status:** open. Not met by the current design; the split proposed to meet it is not adopted (the council's first member advised against adopting it this round). Nothing adopted until the owner rules.
- **Diagnosis:** underspecified. Specification §8 rewrites the whole hot record on every frame, so the wear target cannot be met by implementation alone; it needs a change to the store layout (a v0.4 decision).
- **Model / Harness:** a Claude (Opus) design author, then an AI council (an Opus member; Kimi and Grok as cross-family members); harness: arithmetic in the design draft, no flash measured.
- **Goal:** at least 5 years of flash life at 1,000 frames a day on a W25Q128JV Rev F (100K erase cycles, 4 KB sectors).
- **Prompt used:** the owner's approval of a design round "on putting the message position on the air and on splitting the hot record for flash wear" (`stages/00_design/output/decisions.md`, "2026-12-02", item 4); the author's brief is not in the repository.
- **Context:** `docs/sessions/2026-12-02-fable-eval-triage.md`: "Hot record: 10,394 B programmed per frame at worst; W25Q128JV Rev F (100K cycles, 4 KB sectors) gives 0.46 y at 1,000 frames/day, 10.9× short of 5 years; the split gives 7 to 14 y"; the Opus council member: "do NOT adopt the hot-record split this round", and "C6 slot rotation already gives 7.3 y with no crypto change". The draft itself (`docs/spec-drafts/v0.4/position-and-hot-record.md` on `pqp/design-position`, `ab91004`) is not in this tree or on `origin`, so those figures cannot be re-derived from the repository today.
- **Failing check:** the design draft's wear arithmetic: 0.46 years against a 5-year target. There is no automated check; this is a missing-check as well.
- **Next time try:** land the design draft on a tracked branch first; then turn the wear figure into a script that reads the store's write sizes from a measured run on the simulated NOR part (`crates/cairn-flash`) and fails under 5 years, so each layout option is judged by the same command.

---

## HSR-1: no stale secret bytes in freed heap after any `Output` push

- **Date:** 2026-11-28 (found at boot), 2026-11-29 (other pushes measured on aarch64, not reproduced), 2026-12-03 (reproduced in CI on x86_64 Linux at the pairing wiring), 2026-12-11 (fixed at the pairing wiring, commit `9932a07`).
- **Status:** open as a class. The boot instance (pull request 68) and the pairing-wiring instance (`9932a07`, not yet in `P=QP`) are fixed; the other `Output` pushes (`on_carrier`, `tick`, `send`, `install_scrubbed`) pass their guard units but are not shown free of it.
- **Diagnosis:** missing-check. The defect shows only for some compiler frame layouts; the heap scan sees it on one host and build mode and not another, so a pass on one machine was not evidence (the aarch64 measurement passed 5 of 5 units in 3 modes while x86_64 failed one of them). The scan also cannot see a piece shorter than its 16-byte needle.
- **Model / Harness:** Claude sessions (debugging, measurement, fix); harness: the heap-scan allocator of `conformance/tests/m2_heap_scan.rs` and `conformance-pairing/tests/pairing_heap_scan.rs`, run in the default, `--release` and `CARGO_INCREMENTAL=0` builds.
- **Goal:** no freed heap block holds stack bytes that held a secret, at any `Output` push.
- **Prompt used:** the L3 measurement brief ("measure the HSR-1 pattern at the other pushes"); its text is not in the repository beyond the measurement page.
- **Context:** `stages/03_verify/output/heap_scan_rows_finding.md` (the boot case); `stages/03_verify/output/l3_output_push_measure.md` (aarch64, 2026-11-29: "Not reproduced" for all five units in all three modes); commit message of `9932a07` (x86_64: "The CI gate on P=QP has been red since 2026-12-03 at `wiring_outputs_keep_no_stale_stack_at_any_offset`"; CI run 47023748222 on `P=QP`, checked with `gh` on 2026-12-11, shows that unit failing); `stages/00_design/output/decisions.md`, "2026-11-29 (night): INB-R-1 / R68-1".
- **Failing check:** `cargo test --manifest-path conformance-pairing/Cargo.toml --locked --test pairing_heap_scan` on x86_64 Linux before `9932a07` (`wiring_outputs_keep_no_stale_stack_at_any_offset`).
- **Next time try:** run every heap-scan unit on both aarch64 and x86_64 in all three build modes before calling a stale-stack case "not reproduced"; prefer a construction that cannot leave stale bytes (an `Output` that zeroizes, or building every push over wiped stack as `rows.rs` now does) to measurement, and add a guard that fails if a push bypasses the scrub-then-build helpers.
