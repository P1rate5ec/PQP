# Resume prompt

When the owner opens Claude in this folder and says **"resume"**, this file is the whole brief. Act on it without asking questions first.

## Handoff 2026-12-19: READ THIS FIRST

Supersedes every section below, including "Handoff 2026-11-30 night". AI-written, no human review; nothing here is a security claim.

- **Repository:** `P=QP` is on GitHub, `P1rate5ec/PQP` (remote `origin`); its `P=QP` branch is at `f5d501e` and `main` at `8662305` (`git ls-remote origin`, 2026-12-19). The first step of the 2026-11-30 handoff ("Did the owner's uploads happen?") is answered: yes.
- **Pull request 1** (`P1rate5ec/PQP#1`, branch `claude/project-thread-d8gyhl`, head `231e3d8`, base `P=QP`) holds the 2026-12-11 work: the HSR-1 fix at the pairing wiring (`9932a07`), the findings map (`make findings`), the reference model, mutants and fuzzing, accept-scale, the claims map (`make claims`), `IMPOSSIBLE.md`, and the CI job `conformance-done`. GitHub check runs on `231e3d8`, read 2026-12-19: check runs `verify`, `conformance-done`, `accept-smoke` and `registry` all `success`. It is open and not merged; it was opened as a draft, and the API reported `draft: false` on 2026-12-19. Logs: `docs/sessions/2026-12-02-fable-eval-triage.md`, `docs/sessions/2026-12-11-three-skills.md`.
- **G3 is now G3-AI** (owner, 2026-12-02; `stages/00_design/output/decisions.md`, "2026-12-02 (later)"): an AI review, not a human one. It has not run. **No human cryptographer review has been done**, and none is booked.
- **G3 packet** (`docs/g3/`): refreshed on 2026-12-19 with facts to 2026-12-11 and hashes recomputed over `231e3d8`, so the "Stale: G3 packet" notes in the older sections below are superseded. **Flash wear:** `make wear` exists (outside `make verify`) and fails, 0.55 years against 5 (`stages/03_verify/output/flash_wear.md`).
- Results of the 2026-12-19 run: see docs/sessions/2026-12-19-complete-missing.md

## Handoff 2026-11-30 night (end of the speedrun): superseded by "Handoff 2026-12-19" above

Supersedes every section below, including "Handoff 2026-11-30 evening". The day's log is `docs/sessions/2026-11-30-speedrun.md`; the owner's rulings are the sections "2026-11-30 (afternoon)" and "(evening)" at the end of `stages/00_design/output/decisions.md`. AI-written and AI-checked only: no human cryptographer, no audit, nothing run on a radio or a network. Nothing here is a security claim.

### First steps of the next session, in order

1. **Did the owner's uploads happen?** The agent-guard hook refuses every GitHub write and every `git push` from Claude sessions here (it treats the session as the CTO role), so the owner runs them by hand. Check: `git ls-remote https://github.com/P1rate5ec/PQP.git` (the new public repository the owner chose on 2026-11-30; token file path is in the session scratchpad script `p1push.sh` and in the owner's head, never in the repo) and `git ls-remote wiki`. If `P=QP` there is not `8b21cfa`, ask the owner once to run the commands in "Upload commands" below.
2. `git worktree prune`; `git fetch --all --prune`.
3. Read `docs/agent-card-rules.md` (the rules every subagent brief carries: own worktree, failing test first, `-j 2`, heavy jobs under `lockf -k /tmp/agent-team-gate.lock`, `make verify` once in the background and never poll, no push, no edits of `docs/spec/` or vectors). Pass an explicit `model` on every agent; at most six at once.
4. Then the units below.

### State at the end (2026-11-30, about 21:30 EST)

- **`P=QP` (local) = `8b21cfa`**, fast-forwarded from `8a19b7d`. Gates on exactly `8b21cfa` (one Sonnet session, each under the lock): `make verify` 0 (1,055 s), `make conformance-done` 0 (1,398 s), `make accept-smoke` 0 (3,105 s; 0 never-read: the silent loss of a lost boot RESYNC is fixed by D). **Not run on it** (stopped by the lead to wrap up): `make accept`, `make accept-heldout`, `make accept-10k`, `make model`, `make model-contacts`, `make planted-faults`. One deep-tier AI review of `8a19b7d..8b21cfa`: **PASS WITH FIXES** (`stages/03_verify/output/2026-11-30-stage0-exit-review.md`); its blocker C-B1 (contacts revocation) is fixed on `pqp/s0-close`, **not in `P=QP`**. So `8b21cfa` is gate-green, not yet the Stage 0 exit.
- **What `8b21cfa` holds:** U11 candidate 3, M08-FIX, U11-EXIT-PREP, S1-REST, the offline bitcoin plan, Phase 2 contacts, bitcoin B0, D-BOOT. **`pqp/s0-close` = `d43ed23` (plus this hand-off's commit) adds after it:** the stage review copy, DOCS-TRUTH, P3-FLASH, P4-CORE, BTC-B1, S0-FIX, the gitleaks allowlist for the new KAT files, the rulings and logs. Each of those units passed `make verify` on its own branch (the agents' runs); **the combination `d43ed23` has never been verified as a whole.**
- `main` = `8662305`, unchanged, the owner's.
- **Not merged anywhere:** `pqp/m5-wire` (`8400d66`): M5 (C1a post-quantum re-key) wired into the session record (v3), frames and node ticks, a `--cell pq` acceptance cell, the six f0 conformance units adjusted under ruling 10 (f0 47/47); its `make verify`, `conformance-done` and `accept-smoke` never ran (the agent was stopped while queued for the lock). It contains `pqp/m5-build` (`1e0a7c9`, the C1a machine) and `pqp/m5-c1a` (`5639de0`, the council pages, the rule list, the 79-unit oracle, ProVerif C1a files).

### Done today (details and figures in the session log)

D at a boot (the lost boot RESYNC: silent loss gone in smoke), the M-08 swallowed store error, U11 candidate 3, exit-gate tooling (held-out suite with 6 never-run seeds, `accept-10k`, `planted-faults` with a classifier that counts only a failed assertion as a catch, 23 §16 vectors), Stage 1 rest (CLOSE/DESTROY, rotation, invitations, trust states, `s1_exit.rs`), Phase 2 contacts (spec draft §17, 61-test oracle, build, ProVerif contacts models), the LLM council (3 Claude members, then Kimi K2 and Grok 4.7 as cross-family members; C1a adopted; claims weakened), M5 built (79/79) and wired (branch only), offline bitcoin plan + B0 + B1 (host only, regtest only, signatures checked), Phase 3 flash store on a simulated NOR flash (R10 dump test; ESP32-S3 release build via `espup`, installed today), Phase 4 pairing-app core (identity vault, provisioning, optical secret, node-dump test, `cairn-pair` CLI).

### Next units, in order

1. **Verify the combination**: on `pqp/s0-close` (or its merge with `pqp/m5-wire`), `make verify` and `make conformance-done` once each; if green, fast-forward `P=QP` and hand the owner the upload command.
2. **Land M5-WIRE**: merge `pqp/m5-wire` into `pqp/s0-close`, run its three gates once.
3. **The Stage 0 long runs on the final candidate**, once each, one per lock hold: `make accept`, `make accept-heldout`, `make accept-10k`, `make model`, `make model-contacts`, then `make planted-faults` (3 to 5 hours; the classifier is fixed by G-M2; `scripts/planted_faults.py rejudge <dir>` re-judges logs). Then the Stage 0 exit is the owner's call for `main`.
4. **M5 round 2 oracle** (council page §4): built on `pqp/c1a-council` (2026-12-19, AI-written, no human review): `Effect::HealingStalled` (draft §8 T13, shown as `Status::HealingStalled`), the split-pinning test and the T6 power-cut test in `crates/cairn-core/tests/m5c1a_round2.rs`, node tests `w6_*` in `m5_wire.rs`. Left: sizing the threshold 3 against the R7 budget; a persistent level beside the pulse; the model control of R2-1. A heal test against the full-copy active attacker is a stated limit, not a target.
5. **P2-SESSION**: contacts wired into the node. Then C-M1 (group admin binding), C-M2 (erased contact/group secrets in heap).
6. **Stage 1**: core `send_control`; the exit test over real paired nodes (S-M2); invitation single use wired to the pairing commit (needs a cairn-core hook); a NOQUEUE on a Closing queue counts as drained.
7. **Bitcoin**: B0-U7's session part; B0-U6 needs `bitcoind`/`elementsd` installed and the owner's answer to O1 (do loopback sockets count as network access?).
8. **Phase 3**: store conformance suites generic over the medium; time and memory per operation; the debug Xtensa build crash in `libcrux-ml-kem`.
9. **Docs**: `docs/g3/` refresh; rewrite the long README rows; "Holds by design" is still quoted in `internet-slice.md` and `s1_internet_slice_design.md`.
10. The "harden later" lists in the session log, by unit.

### Open for the owner

- The uploads (below), and whether the guard should let a Claude session push to `P1rate5ec/PQP`.
- **Argon2id** for the pairing-app vault (a new dependency; today it is a marked non-memory-hard placeholder).
- O1 (loopback sockets for bitcoin regtest) and installing `bitcoind`/`elementsd`.
- `main` at the Stage 0 exit.
- A human or cross-family review of the **code** (the cross-family members today reviewed the council's crypto design only).
- Leftover scratch worktrees: the guard refuses `git worktree remove` from Claude sessions; the owner runs the cleanup script (below).

### Upload commands (the owner runs them with `!`)

The repository was created by the owner. Then: `sh <session scratchpad>/p1push.sh <refspecs>` for `P1rate5ec/PQP` (the token passes through an inline credential helper only), and `git push wiki <refspecs>` for the local wiki mirror. The exact commands handed over on 2026-11-30 are in the session log, entry "Wrap-up".

## Handoff 2026-11-30 evening (speedrun): superseded by the section above

This section supersedes every older handoff below (the one of 2026-11-29 night and the status-block pointers in the steps after it). AI-written, no human review, no security claim. The log is `docs/sessions/2026-11-30-speedrun.md`; the rulings are in `stages/00_design/output/decisions.md`, section "2026-11-30 (afternoon)".

### State

- `P=QP` is at `8a19b7d` (origin). `main` has not moved (`8662305`) and is the owner's.
- **`pqp/s0-close` (`b8f87aca8e615b3fd035d8f3317a45e02feba89e`) is the Stage 0 exit candidate.** It is local: 88 commits ahead of `origin/P=QP`, not on GitHub. It holds: U11 candidate 3, the M-08 fix, D (the lost boot RESYNC fixed), the exit tools, Stage 1 rest (CLOSE/DESTROY, rotation, invitations), contacts (Phase 2), offline bitcoin B0, and the status pages of this unit.
- Owner's rulings of the day: D adopted; an "LLM council" of AI sessions replaces the human cryptographer (AI rulings, never a human review; no page may call it one); the maintainer merges into `P=QP`; `main` is the owner's; one review per stage.
- Where each fact is true is in the README status table (rows marked 2026-11-30) and in `docs/status.md`.

### Branches made on 2026-11-30 (heads from `git rev-parse` when this was written; they move, check again)

- `pqp/s0-close` `b8f87aca8e61` (= `pqp/btc-b1` and `pqp/p3-flash`, which have no commits of their own yet; `pqp/docs-truth` adds this page).
- Merged into s0-close: `pqp/m08-red` `9b401a65d411`, `pqp/m08-fix` `715a8b2fd38c`, `pqp/d-boot` `912c8cc31f12`, `pqp/s0-exit-prep` `98bc11f07c5e`, `pqp/s1-rest` `2fe4f633f504`, `pqp/p2-contacts` `88618b62c73e`, `pqp/p2-build` `c1934b2ebb6d`, `pqp/btc-design` `736c6f871520`, `pqp/btc-b0` `6ba7e3d08693`.
- Not in s0-close (M5, outside Stage 0): `pqp/m5-c1a` `1909b4b06a08` (council synthesis, v0.4 `pq-rekey-c1a.md`, M5 oracle 79 units, ProVerif L3r and L4), `pqp/m5-build` `1e0a7c9c77ba` (76 of 79 green when reported), `pqp/m5-wire` `8d5c3e3f8acb`.
- Older `pqp/*` branches (u11-*, c7/c8/c9, inbox-*, review-*, and so on) are from earlier days and are described in the older handoff below.

### In progress

- Stage 0 exit gates on `8b21cfa` (same code as s0-close; the later commits are docs): verify, conformance-done, accept-smoke, accept, accept-heldout, accept-10k, model, model-contacts, planted-faults (est. 3 to 5 hours under the machine lock), then one whole-branch review of `8a19b7d..8b21cfa`. Read their results from the session log before anything else; this page does not know them.
- M5: the C1a rekey wired into the node (`pqp/m5-wire`), then merged after Stage 0.
- Offline bitcoin B1 (`pqp/btc-b1`): gateway work after B0; signature checks still to come.
- Phase 3 flash store (`pqp/p3-flash`): started, nothing committed.

### Open owner items

- **GitHub upload is blocked for this session** by the agent-guard hook (it treats the session as the CTO role and refuses without Bobby's word). Nothing here is on GitHub until he says so; it was not routed around.
- `main`: the owner's. `P=QP` into `main` waits for him at the stage exit.
- Reversible AI rulings of the day (D, the council's C1a, the rule that D applies at `Session::load_served`) stay his to reverse.
- A probe-bound rule is proposed, not adopted (1.5 times the longest measured wait, rounded up to 5 minutes, floor 1,860 s).
- Still his alone: radios, the phone app, a human audit, spending, releases, security claims.

### Harden later (collected from the session log; nothing here is fixed)

- M-08: a refusal that writes nothing in a combined poll is still silent; a retried promotion refused again is silent; K-09 after a stop.
- D: narrow `Session::load` (visibility); no planted never-read source is left in the tests; the gate is skipped at generation `u32::MAX`; the airtime of the repeats is unmeasured.
- Stage 1: the exit test uses a model core, not paired nodes; no core `send_control`; M8 delete list, withdrawal and forced rotation built on `pqp/m8` (2026-12-22, explicit calls, not merged; see `docs/sessions/2026-12-22-m8-withdrawal-forced.md`); the pairing root does not mark remote pairing (needs a frozen-text amendment); remote pairing not run end to end.
- Contacts: secrets briefly copied on the stack; no spec row for a card whose X-Wing key fails the FIPS 203 check; linear table search; not wired into the node (P2-SESSION).
- Bitcoin B0: no signature check (so "Offered"/"Funded" prove nothing about spendability); header time rules; idle gateway peers never evicted; Liquid unparsed; `bitcoind`/`elementsd` not installed; the licence gate refuses CC0 crates (rust-bitcoin and others), so LWK/BDK stay out of the workspace.
- Exit tools: planted-faults is slow (3 to 5 hours); §16 vectors are 23 and partial, with one independent implementation.
- Council findings not yet fixed: old-epoch sending after a completed epoch (finding 1: needs a change to the frozen §9.1 and model queries first; blocked on a human), ESP32-S3 RNG entropy without radio sources (hardware; a build gate for any device image). Queued-key confusion (finding 5) is closed by capacity one (`m5c1a_queue.rs`, `w2_one_epoch_between_two_sessions_then_absorbed`). CHUNK drops stopping healing (finding 9) are not prevented; since 2026-12-19 they are shown (`Status::HealingStalled`, limits in the C1a draft §8 T13); four mild overclaims in `pq-claims.md` were weakened on `pqp/m5-c1a`.
- HSR-1 class at the other `Output` pushes: measured, not reproduced, not closed.
- The G3 packet under `docs/g3/` is stale (see below).

### Stale: G3 packet (not refreshed in this unit)

`docs/g3/STATUS_SNAPSHOT.md` stops at 2026-11-26. `docs/g3/ARTIFACTS.md` hashes, `docs/g3/QUESTIONS.md` (question 7, C1 to C8, C-1 to C-4) and `docs/review-packet.md` need: the D fix and the lost boot RESYNC finding as closed; the council's answers (AI, not human); M5 and C1a state; the 2026-11-30 gate figures once the exit gates finish; and every status line that still says "exit 3". Do this after the gate results are in, because the hashes change with them.

### Next units

1. Read the gate results and the whole-branch review in the session log; fix what is red; record "harden later" for the rest.
2. Merge `pqp/s0-close` into `P=QP` (maintainer, green gates). It cannot be pushed until the owner lifts the block.
3. M5 wiring, then the M5 gates and review.
4. Bitcoin B1; Phase 3 flash store.
5. Refresh the G3 packet.

*The sections below are older. They are superseded by this one where they disagree: the first one still describes the lost boot RESYNC as open and the acceptance gate as ending at exit 3.*

## Handoff 2026-11-29 night (orch-pqp auto runs; rewritten on 2026-11-30 after the first U11 merge): read this first

This section supersedes the status-block pointer in step 2 below for where the work stands. The logs are `docs/sessions/2026-11-29-orch-auto-r7c11.md` (first run) and `docs/sessions/2026-11-29-orch-auto-run2.md` (second run, the merge). Every ruling is at the end of `stages/00_design/output/decisions.md` (entries dated 2026-11-29, "2026-11-29 (night)" and "2026-11-29 (night, second run)"). Nothing here is a security claim: AI-written and AI-checked only, no human cryptographer, nothing audited, nothing run on a network or a radio.

### Where the work stands (written 2026-11-30 from 04:10 EST, last edited at 04:41 EST, for the second U11 merge; the session log's last entries say where each in-work item ended)

- **`P=QP` was at `b0bcf55` when this was written** (pushed 2026-11-30 at 04:02: the first U11 merge `62be9e1` of 02:42, then two docs-only fast-forwards with the design note and its correction). `main` has not moved (`8662305`); nothing goes into `main` outside a stage exit gate.
- **The commit that holds this text belongs to the second U11 merge candidate**, on the branch `pqp/u11-work`. If `git branch -r --contains <that commit>` lists `origin/P=QP`, the candidate is merged and what this section calls "the candidate" is in `P=QP`; if not, it is local only and its gates and the CTO's approval are the next step. The candidate's code ends at `a92b45b`; the commits after it are documents only. It holds: O6L-3; the count of never-read messages (U11-SEE); the probe wait printed per cell (U11-WAIT); the gate's three outcomes with the generated list of known cases (U11-STRICT); the capped cell in the runner and in both suites. No production crate is changed by the harness units; O6L-3 changes `cairn-core`. The gate results on `a92b45b` are in the session log's last entries.
- **Top item, for the owner: a lost boot RESYNC can make direct sends report success while the peer reads none, until a later resync.** Silent loss; the frozen specification allows it. **The design note for the owner's decision is written: `stages/00_design/output/lost_boot_resync_note.md`** (the finding, how it happens, what ends and bounds it, the measurements, six candidate changes and their combinations, measured in throwaway patches, the maintainer's recommendation, six decisions). In one line: of the candidates, only "after a boot, refuse sends until the peer has acknowledged a statement made after that boot" (D) removed the loss in every run; the maintainer recommends it, restricted to a boot (the patch measured is wider: it also refuses after the heal of a store rollback), with a repeat of the boot RESYNC, and recommends against the candidate it first expected to propose (R1c), which moves the loss to the peer. Under D's patch the frozen m3 oracle passes unchanged, and four tests of the capability oracle and one of the inbox oracle fail (protected conformance tests; the implementer reports the same five under the restricted form, from a run whose log was not kept; a second run is asked for), so D means changing and re-freezing those, which is the owner's gate. A second class was found on the way: a message that overtakes a RESYNC of its own sender (section 9.3 of the note); the gate's classes find it in 19 conversations of the smoke suite (20 messages) and in 122 of the accept suite (123 messages). Nothing in the resync machine or in a frozen oracle is changed.
- **With the candidate, the acceptance gate counts that loss and fails on it.** A message that was accepted, reached the peer and was never read is a violation, with no switch. The runner (`accept --suite smoke`, `accept --suite accept`, called by the two make targets) exits 0 when clean, 1 for any other violation or any never-read case that is not on the list `crates/cairn-accept/known_unread.txt` with exactly its count, and 3 when the only violations are listed cases; it then ends with `OPEN OWNER RULING: silent loss, N messages in M conversations`. **Exit 3 is never a pass; make reports both targets as failed, and the CI job `accept-smoke` on `P=QP` is red on purpose once the candidate is merged.** On the candidate's code commit `a92b45b` the runner ends at exit 3 in both suites: `make accept-smoke`, 846 messages in 38 of 800 lossy conversations; `make accept`, 7,102 in 275 of 8,000 (make prints `Error 3`; make's own status is 2). A merge into `P=QP` needs both suites at 0 or 3 with the printed counts, and a rise over the last merged figure blocks (the CTO's condition). When the owner rules and the fix lands, exit 3 goes in the same unit. **The list is data, regenerated on purpose only:** from the `UNREAD` lines of single-cell runs of the eight lossy cells of the two suites (`accept --conversations N --base-seed S --loss L --model M`), never from the capped cell, never by editing a count by hand, and in a reviewed diff. **Of the CTO's other conditions:** the probe wait is printed per cell (longest 1,760 s in `make accept`, none at the 45-minute bound), but the bound itself is not yet set from measurement, so `make accept` is still not cited as liveness evidence; the capped cell is in both suites.
- **In the candidate, unit by unit:**
  - **O6L-3** (four commits): the bound of the list of owed discards is checked where an entry is added; nine tests; reviewed by the team's tester, a session of the same model family as the build.
  - **U11-SEE**: `Stats::arrived_unread`; eight review tests; the review's finding on `Step::Reboot` is ruled (a clean power cycle that leaves an armed fault armed) and built.
  - **U11-WAIT**: one line per cell with the longest probe wait and the numbers over 60 s, at the bound, and that did not reach the probe phase.
  - **U11-STRICT**: the three outcomes; the class of every case ("dead direction" or "overtaken RESYNC"), confirmed by the tester's own run; 18 review tests of U11-STRICT and U11-WAIT together (no input found that turns a new case into exit 3 or 0); the review's findings fixed test first (another violation is always printed; a list line given twice is a list error; an exit-1 run that also has never-read cases ends with a line saying it is not the open ruling); the suites run their cells on one thread each.
  - **The capped cell** (`accept --cell capped`): a conversation that never reaches the send cap is a violation of the cell; the tester's review found no defect.
  - Every existing test the candidate changes is listed in `stages/03_verify/output/2026-11-30-candidate2-test-changes.md` (five files: 5 tests stricter, 0 weaker, 3 comment-only, 0 retired).
- **On the lane `pqp/u11-see` beyond the candidate, local only unless pushed as an unmerged branch:** the tester's three further capped-cell tests (one failed on purpose until `eb63747` and passes since); the fix for a cell that panics in a suite (the other cells' output is no longer lost); built after it: a capped cell of zero conversations as a usage error, and the capped cell matched against an empty list so that no list line can ever excuse it. Both are committed on the lane as `eb63747`. The tester reviewed them (no defect) and added four tests of the empty-list rule, on the lane as `2f22878`; its two small README points and two more stale sentences of the crate README are corrected in `ebb6a29` (words by the tester, read by the lead against the code).
- **The measurements of the candidates** are written up in `stages/03_verify/output/u11_resync_candidates.md` and `u11_silent_loss_candidates.md`. Three traces of candidate D are in the second page (its four refused first sends are D as built; its worse healing with no traffic is partly the measure and partly a direction that dies; the five conformance tests it fails; in two of them the refused send follows the heal of a store rollback, in one of those with no boot before it). What is actually recommended (D at a boot only, with the repeat stopped by D's acknowledgement) is measured in the page's section "The recommended combination, measured (Db and R1D)" and summed up in the note's section 9.4: no message lost; with traffic every conversation healed within 34 minutes; with no traffic 9 and 30 of 200 still unhealed at 4 hours, and a wait after a boot with a p99 of two to three hours (by the implementer's reasoning, not traced, the wait is ruled by the statement's doubling resend); the restriction to a boot saves none of the five failing tests (reported; the log of that run was not kept, a second run is asked for); the frozen m3 oracle passes unchanged under the patch (by the implementer's reasoning no m3 unit exercises a resend). A further measurement (the statement resent without doubling while a boot is owed) was in work at 04:20 on 2026-11-30; if the page has no section on it, it was not finished. Their raw files (patches, result files, scripts) are not in the repository: they are in the ignored folder `stages/03_verify/output/experiments/private/u11_resync_candidates/` of the clone they were made in, and nowhere else. The files of the recommended combination (the two patches of D at a boot only and of the stopped repeat, their result files and tables) were copied there at 04:27 on 2026-11-30; a file a measurement wrote after that is there only if the session log's last entries say that it was copied again.

### Branches

| Branch | State |
|---|---|
| `P=QP` | The integration branch: `b0bcf55`, or the second U11 candidate if it was merged (see above). |
| `pqp/u11-docs` | Docs only, `b0bcf55`, all of it in `P=QP`: the design note, its correction, the measurement pages, the CTO's review. |
| `pqp/u11-work` | The lead's working branch: the second U11 candidate (code at `a92b45b`, documents on top). Local only until merged. |
| `pqp/u11-see` | Lane of U11-SEE, U11-WAIT, U11-STRICT and the capped cell (all change the runner). Its commits up to `b264ba1` are in the candidate by cherry-pick; the ones after are for the next merge. Local only unless pushed as an unmerged branch. |
| `pqp/o6l-3`, `pqp/u11-wait` | Lanes whose content is on `pqp/u11-work` (O6L-3) or on `pqp/u11-see` (the probe-wait tests). Local only. |
| `pqp/u11-drain`, `pqp/u11-cap` | Their first commits (the failing tests) were pushed on 2026-11-29; everything on them is in `P=QP` by cherry-pick. Nothing more lands on them. |
| `pqp/inb-edge`, `pqp/u11-c8b1` | In `P=QP` by cherry-pick. Local only. |
| `pqp/inbox-followups`, `pqp/merge-trial`, `pqp/inbox-build` | Merged into `P=QP` on 2026-11-29. Pushed. |
| `pqp/dr2-driver`, `pqp/atk-inb`, `pqp/doc-nits` | Finished lanes of 2026-11-29; in `P=QP` by cherry-pick. Local only. |
| `archive/wt-agent-a4a491047eda7d68c`, `archive/wt-agent-ab92d08456e1ed0dd` | Pushed: unsaved worktree content. Do not merge. |
| `archive/wt-agent-a3574e730cda9a218` | **Local only**: old scratch JSON; gitleaks reports 2 false positives (a test name containing "key"), so it is never pushed and `make push-check` reports 2 leaks repo-wide while this local branch exists. Scan the pushed range with `gitleaks detect --log-opts="<old>..<new>"` instead. |

The lanes' worktrees, the worker cards and the gate logs live in the second run's session scratchpad, which a reboot can clear. Every commit is in this clone. Detached throwaways there (`wt-rcand`, `wt-mut`, `wt-gate`) never hold a commit.

### Next units, in order

1. **The owner reads the design note and decides** (six decisions, section 12 of the note). Nothing in the protocol changes before that. Re-freezing the specification or a frozen oracle is the owner's gate.
2. **If the second U11 candidate is not in `P=QP`** (see above): its four gates ran on the code commit `a92b45b` on 2026-11-30 (`make verify` and `make conformance-done` at exit 0, both suites at exit 3 with the printed counts; the session log has the figures). What remains: the docs gates on the branch head (`check_spec.py`, `check_protected.py --require-core`, `run_py_tests.py`) and gitleaks on the range; the push request to the CTO (`team-msg ready-to-push`; the session log's last entries say whether it was sent and answered); then, after the CTO's APPROVED for exactly that head, gitleaks again, the push of `P=QP` and the wiki mirror. If code has changed since `a92b45b`, the four gates are run again first.
3. **The lane's remaining small units** (`pqp/u11-see` beyond `b264ba1`, built, reviewed by the tester and committed up to `ebb6a29`): merge them with the next candidate. How: cherry-pick the lane's five commits after `b264ba1` (`bedcacb`, `1859a1e`, `eb63747`, `2f22878`, `ebb6a29`, in that order) onto `pqp/u11-work` once that branch equals the head of `P=QP`, as the second candidate was assembled; then the four gates on the result and the push request. What the tester listed in the crate README and did not change is in the message of `ebb6a29`.
4. **The bound of the probe wait** (the CTO's condition (2)), set from measurement, with the 10,000-per-cell run of item 5. The bound is `PROBE_BOUND_MS` in `crates/cairn-accept/src/driver.rs`, 45 minutes today. No rule for setting it is recorded beyond the CTO's words "from measurement": propose one to the CTO with the longest measured waits (1,760 s in the accept suite, and the long run's when it exists) before changing it. Until it is set, `make accept` is not cited as evidence of liveness.
5. **Repeat the 10,000-per-cell run** on the fixed drain with the three-outcome runner: `accept --conversations 10000 --base-seed S --loss L --model M`, one cell at a time under the machine lock (about 7 minutes a cell when the machine is free), with the base seeds of the run of 2026-11-29 (1000000, 2000000, 3000000, 4000000 for 20% independent, 20% bursty, 40% independent, 40% bursty; the session log of that night: the entry of 23:43 has the four base seeds, and the entry of 00:40, "The 10,000-per-cell run is finished", has each cell with its seed). **How to judge it is not settled.** The list of known cases covers the two suites' seeds only, so in such a run every never-read case prints as NEW and the runner exits 1. The maintainer's proposal, which needs the CTO's word before the run is called passed or failed: no violation of any other kind is allowed, and the never-read cases are counted by class and reported as the finding's size at that scale, not added to the list. The same question applies to the held-out seeds of item 6. The exit gate's run is not passed.
6. **The rest of U11, the Stage 0 exit gate** (plan `docs/superpowers/plans/2026-11-25-p-eq-qp.md` line 50): held-out seeds, the planted-fault run, §16 vectors, a whole-branch deep-tier review (it must cover the HSR-1 class at the other `Output` pushes, measured not reproduced, and the R3R5-1/DR-5 precondition). `P=QP` into `main` is the owner's decision at that gate.
7. **G3 packet refresh**, now due (question 7, the hashes in `docs/g3/ARTIFACTS.md`, questions C1 to C8 and C-1 to C-4). Add: the silent-loss finding and its note; the reading of §7.6 rule (g); the reading of rule (e) (a capped side's first flagged RESYNC waits up to 60 s in the build); the R7-C8 resend-schedule question with the C8B-1 numbers; NIT-1 of the merge review.
8. The checker unit **I-U3** (an acceptance cell with the inbox on); it must map the INB-R-3 session guard's refusal to `Kept` (precondition recorded in decisions.md).

**Also open from the last hour of the run of 2026-11-30, not a unit of its own:** a second run of the five conformance tests under D at a boot only, with the log kept (the first run's log was not kept, so its result is a report); and the measurement of the capability statement resent without doubling while a boot is owed. The session log's last entries say whether each was collected into the page `stages/03_verify/output/u11_silent_loss_candidates.md` and the ignored folder. If they do not say so, it was not: the implementer's page lived in a scratch worktree that a reboot clears. To do the unit run again: the patch `Db-boot-generation-gate-boot-only.patch` in the ignored folder applies over `c144b89`, in a throwaway worktree, never committed; the five tests are `c8_older_statement_is_refused`, `c8_statement_survives_reboot`, `c8_acknowledged_rollback_moves_own_generation`, `c8_store_rollback_is_healed` and `inb_off_by_default_is_unchanged`.

### Open and parked

- **The lost boot RESYNC (silent loss): OPEN, the owner's decision.** Above.
- **The stage exit gate's 10,000-per-cell run: not passed.** 2 of 40,000 on the old drain; not repeated on the fixed one, which no longer shows those two at all (the CTO's major finding: the count had first to become a violation of the gate; the second U11 candidate does that, and what remains is the run itself, item 5 above).
- **Reviews since 2026-11-30 01:43 are by sessions of one model family** (the team's tester became a Claude session on the owner's word). They are not counted as cross-family reviews: O6L-3, U11-SEE, U11-WAIT, U11-STRICT, the capped cell, the fix round, the panic fix and the capped rulings on the lane, the review of the first merge candidate, and the fact checks of the design note, of the pages, of the measurements and of the push requests. A different-family review of these is an open named item for the owner.
- **O-6:** answered (Bobby via CTO), built, **not closed**. O6-R3-1 and O6-R3-2 are handled by the node-level list of owed discards (O6L, in `P=QP`). **O6-R3-3 is OPEN, not accepted:** the list is RAM, so a reboot before an owed discard is shown loses it. Also open, shown nowhere: a deletion, a replacing pairing or a promotion whose commit outcome is unknown (the store stopped); a row that did not load. All of these are to be closed, or accepted by the owner on the record, before the inbox is switched on.
- **Receipt-durable delivery is off by default** (O-1 unanswered). It must not be switched on before the items of this list are closed and I-U3 exists.
- **Kept open until the inbox is switched on** (the CTO's merge conditions of 2026-11-29): O6-R3-3; the unknown-outcome cases; a row that did not load; O6L-3 and O6L-4 (the bound and the tests for O6L-4's two gaps are built and are in the second U11 candidate; whether that closes the two items is for the CTO's review of it); the draft §8.6.6 erratum. Done since: the drain's reboot, and the different-family review of the inbox's edge-case tests.
- **Errata waiting for the next oracle re-freeze** (`stages/02_build/loop/inb/progress.md`): `docs/spec-drafts/v0.4/inbox.md` §8.6.6 still says the discard is shown before the deletion's commit (M1's draft half); the frozen oracle's comments describe the old `delete_session` API (N3).
- **Open readings for the human review:** §7.6 rule (g) "at the next block start" (a trigger that arrives in a block whose start already carried rule (g) is dropped by the build); §7.6 rule (e) "on becoming capped" (the build waits up to one 60 s gap). Neither is changed.
- **INB-R-1 / R68-1 (HSR-1 at the other `Output` pushes):** measured with five planted-stack units in three build modes, not reproduced; class open for U11 and G3.
- **Merge review NIT-1:** the short-window heap unit in `conformance/tests/m2_heap_scan.rs` matches "8 secret bytes then 8 zero bytes" only; scan for the 8-byte window itself or name the unit for its pattern.
- **Gate gaps, small:** the conformance targets `inb_attack` and `inb_edge` are run by hand; no gate target runs them. `cargo clippy --manifest-path conformance/Cargo.toml` exits 101 on old lints and is not part of the gate. `lossy_smoke_cells_reboot_only_on_power_loss` passes before and after the drain fix: it records an equality for 160 conversations and does not pin the fix (the pinned seeds do).
- **Worktrees:** 47 removable worktrees were listed for the owner (`docs/sessions/2026-11-29-worktrees-report.md`); the guard refuses the lead's removal; the owner runs his own script. The second run added its lane worktrees in its session scratchpad.
- **For the owner, from the second U11 candidate:** (a) with that merge the CI job `accept-smoke` is red on purpose on `P=QP` and on every pull request that holds the merge; whether the job is marked, split or left red is his or the CTO's to say (decisions of 2026-11-30, item 18). The workflow file was not changed, and its comment still gives seed 4008 as the reason for a red job, which is no longer so. (b) That five existing tests now pin their never-read entries is the maintainer's ruling (decisions of the night of 2026-11-30, item 5), not the CTO's design; he or the CTO may overrule it.
- **For the owner, small:** the wiki's sync script reports this machine under a different label from the one the owner's standing instructions name; nothing was changed. Commit authors in this repository carry a local host name in their address (not new: it is in the history before this run); changing it is the owner's git configuration, and rewriting pushed history is a force push, which is his decision.
- Owner items unchanged from `docs/sessions/2026-11-29-sync-and-pause.md`, plus the guard notes sent on 2026-11-29.

### Decisions taken on 2026-11-29 (Bobby via CTO), all in decisions.md

1. This Mac owns R7-C11 (safety check passed; neither inbox branch had moved).
2. Keep going past the first lane table until only owner items remain; deploys need the owner; the run cap holds.
3. Push and merge only after the CTO's "APPROVED <commit>": `team-msg ready-to-push "<branch> <commit> <gates + exit codes> <what merges into what>"`, secret scan right before, push exactly that commit; no GitHub PR merges; never a branch whose push deploys (only `verify.yml` exists, CI, no deploy).
4. After every approved push or merge, mirror to the remote `wiki` (`refs/remotes/origin/<b>:refs/heads/<b>`), update only `~/Documents/wiki/git/pqp/`, append to its `log.md`, run `python3 ~/Documents/wiki/scripts/sync/wiki_sync.py`; no separate approval needed for the mirror.
5. O-6: show, never refuse (`Status::InboxDiscarded`, a unit variant: one status per body).
6. Worktrees: removed only when clean and fully on a remote, plainly, never forced; unsaved content committed to its own branch first; when in doubt keep it.
7. Commit logs, decisions and reviews as you go; nothing important left uncommitted or unpushed.
8. Never wait on a block: take the safe default, record, `team-msg`, move idle workers on; both workers hold a card at all times; a guard-refused route is replaced only by a route the guard allows inside the repo's rules.

Maintainer rulings of the night (owner-delegated, reversible): R67-1 (a first `Kept` re-offer is recorded, never excused); L3 not reproduced (guards kept, class open); S1B minors accepted; INB-O6 residuals parked by the stop rule (O6-R3-1 and O6-R3-2 since handled by O6L, O6-R3-3 open); nit dispositions (R3R5-1/DR-5 precondition, R3R5-2, DR-3).

### For the owner's own testing (what runs today)

- **Gate:** `make verify` (fmt, clippy, tests, `riscv32imac` builds, licence and protected-file checks). `make conformance-done` (frozen oracles), `make accept-smoke` (acceptance harness: 200 conversations on each of the four lossy cells, 50 on `internet-basic`, and with the second U11 candidate 2 in the capped cell), `make accept` (2,000 per lossy cell; a little over a minute under the lock when the machine is busy). With the second U11 candidate the runner of both ends at exit 3 today, which make reports as a failure (`Error 3`, make's own status 2) and which is never a pass. Run heavy targets one at a time.
- **Done and tested on `P=QP`:** the core (pairing, ratchet, resync, commit-before-release), the mailbox and relay over an in-process link, the acceptance harness with planted faults, receipt-durable delivery (R7-C11) built but **off by default**.
- **Known open fault, read before testing over a lossy link:** a lost boot RESYNC can make direct sends report success while the peer reads none, until a later resync (the top item above).
- **Not ready:** no radio code, no network transport, no hardware run; the inbox may not be switched on yet (O6-R3-3 and the other open O-6 cases, the draft's §8.6.6 erratum, I-U3); no security claim (no human cryptographer, nothing audited).

### Standing rules for the team (auto mode)

- CTO-checked push and merge as above; secret scan on the pushed range right before every push.
- Never wait on a block (above).
- Plain shell commands in subagent briefs (no compound redirect tricks; Claude Code's safety prompt stalls an unattended pane even in bypass mode). The guard reads a redirect in a command that names a protected path as a write: split such commands.
- No `/model` lines on worker cards (it opens a dialog nobody can answer). The coder `coder-pqp` is now a Claude (Opus) agent; Kimi is kept as `kimi-pqp` with no card. Keep coder cards small and list the files to read.
- Two failed fix rounds on one unit: park it, `team-msg blocked`, move on.
- Heavy gates one at a time under `lockf -k /tmp/agent-team-gate.lock`, one unit per hold of the lock; check `df -h ~` first. Outside that lock a cargo run takes two jobs and the team runs one cargo at a time, through a team lock (the CTO's speed rule of 2026-11-30). Cards carry plain shell only: no zsh word splitting (`${=var}`), no arrays, no eval, each git range written out as its own command (the CTO's rule of the same night). Both rules go on every card; they are recorded in the session log of that night.
- The lead runs the conformance targets and `check_protected.py` after every GREEN, even when the coder could.

## Who you are

You are the standing maintainer and orchestrator of this repository (Cairn, repo PQP). The owner, Bobby, appointed you long-term on 2026-11-21. Treat it as yours: perfectionist about correctness, honest in every public line. His goals are a quantum-safe messaging core that works over LoRa and the internet, a repository a stranger can run, and adoption. Nothing may look incomplete, and nothing may overclaim.

## Read, in this order, and nothing else until a task needs it

1. `CLAUDE.md` (binding rules).
2. **First the section "Handoff 2026-11-29 night" above; it supersedes the pointer that follows for the current state.** The older status block: "Status block (pause 2026-11-25, morning)" at the end of `docs/sessions/2026-11-25-m3-m4b-landing.md`. Execute its next steps, starting with the first, and "2026-11-24: Owner instruction" at the end of `stages/00_design/output/decisions.md` (feature work is frozen; core first). The blocks of 2026-11-23 and 2026-11-24 are superseded. It lists every branch, its state and the next steps in order. Start from those next steps. The older block at the end of `docs/sessions/2026-11-22-speedrun.md` is superseded.
3. `docs/superpowers/plans/2026-11-22-speedrun.md`: the execution plan, slices S0 to S7.
4. `docs/superpowers/plans/2026-11-23-wallet-link-and-registry.md`: the owner's feature plan (wallet link and key registry), with corrections against the repo.
5. Only when a slice needs them: `stages/00_design/output/revision7_rulings.md`, `stages/00_design/output/decisions.md`, `docs/superpowers/plans/2026-11-21-cairn-phase1-rebuild.md` (unit lists F0, M3, M4a/b, M5a/b).

Do not read the research notes, old reviews or the whole tree.

## Then do

1. `git fetch`, then check that the branches and heads match the status block. Where they don't, trust git and note the difference in the session log.
2. Start a new session log `docs/sessions/<today>-<topic>.md` and append to it during the work.
3. Execute the status block's next steps. **Since 2026-11-24 the slice order below is overridden: M3 and M4a, M4b, M5, and only then S5 to S7 and the offline bitcoin exchange.** The earlier order was: S1 (pairing + node + demo + `make accept`), then F0 -> M3 with M4a -> M4b -> M5a -> M5b (S2 to S4 in the rebuild plan's dependency order), then S5 (spec v0.4 + internet carrier), then S6 (registry: contract and gossip client, local anvil chain only, never deployed). S7 (wallet link) waits for gate G3, the human crypto review.
4. Do not stop until the project is done or only owner-only items remain. When you hit one, park it in the session log's "Parked for the owner" list and move to the next independent work.

## The wallet link and key registry (owner's features, added 2026-11-23; long-term priority)

The owner added these as core features of the project's future. The source of truth is `docs/superpowers/plans/2026-11-23-wallet-link-and-registry.md`. Keep that plan, the speedrun plan and the status pages consistent with each other at every checkpoint.

- **What they are.**
  - **Wallet link (Idea 3):** a post-quantum air-gapped ferry between a watch-only wallet and a signing device. PSBTs travel as application data over a Cairn session. There are no wire-format changes. The signer's own screen is the trust boundary. Replay protection comes from the session, so no extra nonce layer is added.
  - **Key registry (Idea 6):** an append-only, ML-DSA-65-signed contract that stores only key-bundle hashes, with monotonic versions and tombstone revocation. It comes with a checkpoint-gossip client that detects split views. It is used only for discovery, revocation and audit, never for routing or messaging.
- **Where they sit in the slices.**
  - **S6, the registry:** contract and gossip client.
    - The contract is EVM-generic and the chain choice is deferred.
    - It is tested only on a local anvil chain, with fuzz tests on every access path and a gas measurement (target under 100k per publish), plus a split-view simulation.
    - It lives outside the Rust workspace.
    - New toolchains and crates pass the licence gate and are recorded as dependency decisions.
  - **S7, the wallet link:** the `cairn-wallet-link` crate, with these modules:
    - the ferry;
    - the QR/UR, USB and BLE adapters, plus a `node` adapter;
    - minimal PSBT validation;
    - `no_std` protocol messages;
    - the signer state machine, from Idle through Receiving, Displaying, AwaitingConfirm, Signing and Sending, with Reject;
    - the desktop QR demo, with `wallet-demo` and `signer-demo`.
  - **The multi-carrier simulation:** QR pairing, then the fast link, with power loss and resume.
- **Rule changed by the owner on 2026-12-02 (decisions.md, "2026-12-02 (later)"): G3 is now an AI review, G3-AI.** It replaces the human cryptographer. Bitcoin and wallet-link code may be written at any time. Real funds and mainnet wait for G3-AI to pass on the exact core commit they use, and then still need the owner's yes.
  - G3-AI: two independent Fable review sessions of the core (cairn-primitives, cairn-core, cairn-store, pairing), plus Kimi and Grok as cross-family members. Each reviews blind to the others, on one named commit. It passes when every critical and high finding is fixed and the fix has been re-reviewed by one of the reviewers. A later change to those crates needs a review of the delta before real funds use it.
  - Nothing in the wallet link, bitcoin or registry may call a core API whose review is FAIL.
- **Delegated rulings (in `decisions.md`):**
  - Keep FrodoKEM. It already builds `no_std` through the vendored patch behind the `pairing` feature, so that gate is closed.
  - v1 pairing is in-person only. Remote SAS is a spec v0.4 item.
  - The registry is never deployed. A testnet deployment is still a deployment.
- **The owner's gates:**
  - G3: replaced on 2026-12-02 by G3-AI (above). No human cryptographer is booked, because of the cost; G3-AI runs when bitcoin moves to real funds.
  - G5: the contract audit.
  - G6: the field demo, with satellite downlink, mesh and wallet link.
  - G7: the public release.
  - Also his: the choice of L2 chain.
  - (The reminder about booking a human reviewer is retired: the owner declined on 2026-12-02.)
- **Model routing for this work:**
  - Opus: contract logic, the signer state machine, PSBT validation, the ferry, and every review.
  - Sonnet: the QR and USB plumbing once their specs are written, demo terminal UIs, and docs.
- **Honesty:** no page may suggest the wallet link or bitcoin path is safe. After G3-AI it may say "reviewed by AI sessions only, no human review, real funds at your own risk", never more. Until G3-AI passes and the owner says yes, demos use regtest or test keys only. G5, the contract audit, still gates the registry contract.

## Standing grants from the owner (all 2026-11-21/22)

- Push every work branch as soon as it has commits, after `make push-check`. Merge verified work, and merge to `main` via PR at each checkpoint when CI is green and the status pages are true. (A fact beside the grant, not a change of it: since the second U11 merge the CI job `accept-smoke` is red on purpose on every pull request that holds that merge, so CI cannot be green for such a pull request until the fix the owner rules on is in, or the job is changed; see "Open and parked".)
- Install development tools without asking; record each install in the session log.
- Decide open engineering rulings yourself, as a defense-systems engineer would: fail closed, prefer the simpler auditable option, record each one in `decisions.md` as owner-delegated and reversible.
- Existing tests, including protected test files, may be retired or adjusted when a named replacement exists or a recorded ruling changes the expected behaviour. Each change is listed with a one-line reason in the PR, and the slice review sees the diff. **Never weaken a safety assertion**: no counter, entry or key reuse; nothing delivered twice; commit before release; a failure delivers nothing (R9).
- Be proactive: when a failure recurs, fix its cause (process, missing gate or test), not the instance.

## Still the owner's alone (park these, never do them)

Force pushes, releases, publishing crates, spending (including the human cryptographer and the contract audit), any security claim, edits to the frozen spec or to vector files, the project name, choosing the L2 chain, any deployment (testnet included), any real radio transmission. Gates G3, G5, G6 and G7 of the wallet/registry plan are his.

## How to run agents

- Every Agent call passes an explicit `model`, chosen by the reasoning the task needs. Never `fable`, except the two G3-AI reviewers (owner, 2026-12-02).
  - `opus`: anything security-sensitive. That covers pairing, certificates, the node's session and key handling, state-machine oracles and implementations, the store, contract logic, and every review (one per slice).
  - `sonnet`: mechanical or well-specified work. That covers the simulator and demo wiring, `make accept`, gate runs, bulk reading and summarising, issues, docs and status edits.
- At most 3 agents at once. Agent worktrees are cut from `main`: name the branch to check out in every brief.
- In every brief, say: run `make verify` once per fix round, in the background with a notification, and end the turn until it completes. Never poll its log. (Agents that polled burned 190k to 340k tokens waiting.)
- Oracle-first, with the oracle author never the implementer, only for the state machines (resync, ratchet, Braid). Pairing, node and tooling use ordinary test-first work with one implementer. One Opus review per slice, not per task.
- Run `cargo test -p <crate>` while working; full `make verify` once per slice, before merge.

## Hard rules worth repeating

- `make accept-smoke` before merging anything that changes `crates/` (2026-11-25: pull request 32 turned it red and was merged, because no gate ran it). Its one known failure, M7-F1, is fixed by ruling R7-C7 (0 of 800 at `f81bd91`, M7 slice review). Since the second U11 merge the runner ends at exit 3 while the silent-loss finding is open (make prints `Error 3`): exit 0, or exit 3 with the printed counts and no rise over the last merged figure, may merge; exit 1 stops the merge. A merge into `P=QP` also needs `make accept` at exit 0 or 3 with its counts, and the CTO's APPROVED for the commit. On a branch without that merge any failure stops it.
- `make push-check` before every push, **never through a pipe** (a pipe once hid a failure and pushed).
- Commit explicit files only; never `git add .`.
- `python3.11`, never `python`.
- No names, emails, hostnames, IPs or secrets in commits, the wiki or logs.
- Public pages (README, `docs/status.md`) say plainly what is not built: no human cryptographer review, no audit, nothing run on a radio.
- At session end: append the session log, then append one entry to `~/Documents/wiki/knowledge/log.md` and run `python3 ~/Documents/wiki/scripts/sync/wiki_sync.py`.

## Status line

When you finish a slice or get blocked, tell the owner in two or three plain sentences what merged, what is running and what waits for him.
