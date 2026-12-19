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
- **Status:** open. Not met by the current design; the split proposed to meet it is not adopted (the council's first member advised against adopting it this round). Nothing adopted until the owner rules. The missing check now exists (2026-12-19): `make wear` fails with 0.55 years on a measured lossless workload (`stages/03_verify/output/flash_wear.md`).
- **Diagnosis:** underspecified. Specification §8 rewrites the whole hot record on every frame, so the wear target cannot be met by implementation alone; it needs a change to the store layout (a v0.4 decision).
- **Model / Harness:** a Claude (Opus) design author, then an AI council (an Opus member; Kimi and Grok as cross-family members); harness: arithmetic in the design draft, no flash measured.
- **Goal:** at least 5 years of flash life at 1,000 frames a day on a W25Q128JV Rev F (100K erase cycles, 4 KB sectors).
- **Prompt used:** the owner's approval of a design round "on putting the message position on the air and on splitting the hot record for flash wear" (`stages/00_design/output/decisions.md`, "2026-12-02", item 4); the author's brief is not in the repository.
- **Context:** `docs/sessions/2026-12-02-fable-eval-triage.md`: "Hot record: 10,394 B programmed per frame at worst; W25Q128JV Rev F (100K cycles, 4 KB sectors) gives 0.46 y at 1,000 frames/day, 10.9× short of 5 years; the split gives 7 to 14 y"; the Opus council member: "do NOT adopt the hot-record split this round", and "C6 slot rotation already gives 7.3 y with no crypto change". The draft itself (`docs/spec-drafts/v0.4/position-and-hot-record.md` on `pqp/design-position`, `ab91004`) is not in this tree or on `origin`, so those figures cannot be re-derived from the repository today.
- **Failing check:** `make wear` (since 2026-12-19; `scripts/flash_wear.py` over `crates/cairn-flash/tests/wear.rs`, outside `make verify`): exit 1, 0.55 years against the 5-year target, the hot record's slot erased once every two frames on the simulated NOR part. Before that the only check was the design draft's wear arithmetic (0.46 years, worst case), with no automated check: a missing-check as well. The part's figures are copied from this entry and the session log, not from a datasheet: no page in the repository cites the part's datasheet, and `docs/spec/proposals/v0.4-simplification.md` (wear inputs) says sector size and endurance are "**not sourced**" and "must be read from the part's datasheet".
- **Next time try:** land the design draft on a tracked branch first (still open). The script half is done: `make wear` reads the bytes programmed and sectors erased per frame from a measured run on the simulated NOR part and fails under 5 years, so each layout option is judged by the same command. Still to add: a lossy and a worst-case workload, and the datasheet citation beside the two part figures.

---

## HSR-1: no stale secret bytes in freed heap after any `Output` push

- **Date:** 2026-11-28 (found at boot), 2026-11-29 (other pushes measured on aarch64, not reproduced), 2026-12-03 (reproduced in CI on x86_64 Linux at the pairing wiring), 2026-12-11 (fixed at the pairing wiring, commit `9932a07`), 2026-12-19 (closed by construction at every `Output` push, branch `pqp/hsr1`; AI-written, no human review).
- **Status:** closed as a class on x86_64 Linux only; aarch64 not run, and no target (riscv32) measurement. On 2026-12-19 five new planted-stack units (`boot_resync_` and `oversize_outputs_keep_no_stale_stack_at_any_offset` in `m2_heap_scan.rs`; `controller_refusal_`, `optical_ceremony_` and `sas_ceremony_outputs_keep_no_stale_stack_at_any_offset` in `pairing_heap_scan.rs`, commit `9d8f75a`) were red in all three build modes on x86_64. The fix (`c852bb4`) builds every `Output` in `crates/cairn-core/src/node/outputs.rs` only (scrub, then an `#[inline(never)]` builder; a `None` peer is built in that frame), zeroes every internal outputs buffer before it is freed and never grows one by `realloc`, and holds the pairing machine in a block zeroed on drop (I's 176-byte machine block was the one non-`Output` hit). After it, `m2_heap_scan` 32/32 and `pairing_heap_scan` 10/10 pass in the default, `--release` and `CARGO_INCREMENTAL=0` builds on x86_64 Linux, and `crates/cairn-core/tests/hsr1_push_guard.rs` (red on the base, `e93cfc4`) fails if node source builds an `Output` or holds a `Vec<Output>` outside `outputs.rs`. Left: the returned `Vec<Output>` is freed by the caller unwiped (its slots are clean, its payloads are not zeroized on drop); a `Status` argument is still built by the caller (at most its one unwritten byte, below the scan's 16-byte needle); the guard is a source scan, not a type proof.
- **Diagnosis:** missing-check. The defect shows only for some compiler frame layouts; the heap scan sees it on one host and build mode and not another, so a pass on one machine was not evidence (the aarch64 measurement passed 5 of 5 units in 3 modes while x86_64 failed one of them). The scan also cannot see a piece shorter than its 16-byte needle.
- **Model / Harness:** Claude sessions (debugging, measurement, fix); harness: the heap-scan allocator of `conformance/tests/m2_heap_scan.rs` and `conformance-pairing/tests/pairing_heap_scan.rs`, run in the default, `--release` and `CARGO_INCREMENTAL=0` builds.
- **Goal:** no freed heap block holds stack bytes that held a secret, at any `Output` push.
- **Prompt used:** the L3 measurement brief ("measure the HSR-1 pattern at the other pushes"); its text is not in the repository beyond the measurement page.
- **Context:** `stages/03_verify/output/heap_scan_rows_finding.md` (the boot case); `stages/03_verify/output/l3_output_push_measure.md` (aarch64, 2026-11-29: "Not reproduced" for all five units in all three modes); commit message of `9932a07` (x86_64: "The CI gate on P=QP has been red since 2026-12-03 at `wiring_outputs_keep_no_stale_stack_at_any_offset`"; CI run 47023748222 on `P=QP`, checked with `gh` on 2026-12-11, shows that unit failing); `stages/00_design/output/decisions.md`, "2026-11-29 (night): INB-R-1 / R68-1".
- **Failing check:** `cargo test --manifest-path conformance-pairing/Cargo.toml --locked --test pairing_heap_scan` on x86_64 Linux before `9932a07` (`wiring_outputs_keep_no_stale_stack_at_any_offset`); on 2026-12-19 before `c852bb4`, the five units above (both heap-scan files, three build modes).
- **Next time try:** run every heap-scan unit on both aarch64 and x86_64 in all three build modes before calling a stale-stack case "not reproduced"; prefer a construction that cannot leave stale bytes (an `Output` that zeroizes, or building every push over wiped stack as `rows.rs` now does) to measurement, and add a guard that fails if a push bypasses the scrub-then-build helpers.

---

## 1,000,000 simulated conversations per acceptance cell

- **Date:** 2026-12-11.
- **Status:** OPEN.
- **Diagnosis:** compute ceiling (none of the three labels fits exactly; closest is model-ceiling in the sense that the goal and check are clear and the run did not reach them). The harness is not the cost: a perf profile puts about 70% of a lossy conversation's CPU in pairing (FrodoKEM-1344 key generation and SHAKE) and under 2% in harness code.
- **Model / Harness:** Claude Opus 5.5 (unit C); `make accept-scale N=25000 JOBS=2` on a 4-core Linux machine.
- **Goal:** 1,000,000 conversations in each cell (loss0, loss20i, loss20b, loss40i, loss40b, internet-basic, internet-tcp, pq), fresh seeds, 0 violations, every non-delivery sorted to a spec reason; planted faults A03 and A16 caught.
- **Prompt used:**
  > Make the acceptance run 1,000,000 conversations per cell across every carrier profile and loss model, fresh seeds, zero safety violations, every non-delivery classified; profile and speed up the harness only; prove the ceiling if it does not fit.
- **Context:** commit `c89f767` (branch `work/scale`, merged into `claude/project-thread-d8gyhl`); raw output `stages/03_verify/output/2026-12-11-accept-scale/`.
- **Failing check:** throughput, measured: about 19 to 20 conversations per CPU second in the lossy cells, 17.6 internet-basic, 8.35 internet-tcp, 5.28 pq. 1,000,000 in every cell is about 630,000 CPU seconds (about 175 CPU hours). Reached: 25,000 per cell (200,000 conversations). Results at that size: 0 safety violations and 0 unclassified non-deliveries in every cell; **102 of 25,000 pq conversations fail a liveness check** (a long conversation with no completed C1a epoch, or `NeverStepped`), the same class also present in the clean 2,000-run used as the planted-fault baseline. Planted fault A16 is caught (ArrivedUnread lines appear that the clean run does not have); **A03 is not distinguishable from the clean run at 2,000 conversations** (identical violation lines), so at this size the scale run does not catch A03 (`make planted-faults`, the assertion-based classifier, was not re-run tonight).
- **Next time try:** run the cells on more cores (the run is embarrassingly parallel: 175 CPU hours is about 3.5 hours on 50 cores); cache one pairing per seed class or add a cell that starts from a stored paired state, so the per-conversation cost is the messaging, not FrodoKEM key generation. Triage the pq liveness class first: it is a new finding at this scale (0.41%).

---

## Halve cairn-core with every gate unchanged (prompt D)

- **Date:** 2026-12-11.
- **Status:** OPEN, not attempted.
- **Diagnosis:** missing-check. `cairn-core/src` is 18,208 lines (tests 25,764). The independent reference model (`model/reference/`) covers frames, the chunker, chain tags and resync entry derivation, not the session, ratchet, C1a re-key or node wiring, which hold most of the lines. Mutation testing tonight still left about 58 survivors on those paths. Deleting half of the code checked only by its own tests would trade a verified state for an unverified one overnight.
- **Model / Harness:** lead session (Claude Opus 5.5); judged before any edit.
- **Goal:** `git diff --stat` on crates/cairn-core shows at least 50% net deletion, with `make verify`, `make conformance-done`, `make accept-smoke` and the heap scans identical before and after, and mutation survivors not rising.
- **Prompt used:** prompt D of the proposal "Be delusional, ambitious, superintelligent: applied to PQP" (2026-12-10).
- **Context:** branch `claude/project-thread-d8gyhl`, after the merges of 2026-12-11.
- **Failing check:** none run; the precondition (an oracle independent of the code for the parts to be cut) is missing.
- **Next time try:** extend the reference model to the session layer (§7.3 to §7.7, §9) and the differential run to whole transcripts; kill the remaining survivors; then cut, one module at a time, with the differential run and the gates as the judge.

---

## PQ-LIVE: every long `pq` conversation completes a C1a epoch inside its 1,000-message script

- **Date:** 2026-12-19. AI-written (Claude Opus 5.5, after an interrupted Claude Fable 5.2 session), no human review.
- **Status:** closed by making the check state what the draft promises, not by passing the old check. No cairn-core behaviour changed.
- **Diagnosis:** underspecified. `PQ_LONG_SENDS = 400` is one DUE (200 user-body frames, draft `docs/spec-drafts/v0.4/pq-rekey-c1a.md` §8, line 174) plus one REFILL (T11, 200 more). The draft does not promise an epoch inside that: §12 (line 243) gives one pair of allowances 0.9559 at 20% independent loss "with instant lossless ACKs; burst loss and ACK loss need more"; the reassembler is RAM only, empty after every load (line 147); no CHUNK is sealed behind the boot gate (line 230). A power loss while an object is in flight, or a second failed allowance, needs a second REFILL that the script may not reach. Draft SHA-256 `726d273bd09fdc3a87ff93026d6f3b9256d3c6c4475ba2bd4b9cb03ac7850062`.
- **Model / Harness:** `make accept-scale N=25000 JOBS=2`, cell `pq` (`cairn-accept`).
- **Goal:** 0 of 25,000 `pq` conversations with "long enough for a PQ epoch, none completed".
- **Prompt used:** the PQ-LIVE card of 2026-12-19 ("decide per failing kind: implementation bug, harness judgement bug, or design limit"); its full text is not in the repository.
- **Context:** `stages/03_verify/output/2026-12-11-accept-scale/main-25000.txt` (69 such lines and 33 `NeverStepped`; the 33 were a checker miscount, fixed in `9ee7339`). Tests `crates/cairn-accept/tests/pq_live_tail.rs` and `pq_live_never_stepped.rs`.
- **Failing check:** the old `pq_missed` read at the end of the script: 69 of 25,000. With a lossless tail (at most 400 rounds, one message a side) all 69 complete an epoch, the longest after 174 rounds (single-seed reruns, 2026-12-19); none is stuck.
- **Next time try:** the check now has two parts: each long conversation must complete an epoch on the tail (`pq_missed`), and at most 4.41% (1 − 0.9559) of a cell's long conversations may need the tail (`pq_slow_allowed`). The measured share is about 0.28%, so the bound is loose; a tighter bound needs a draft figure that includes power losses and ACK loss, which is a design question for the owner.
