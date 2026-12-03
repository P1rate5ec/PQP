# 2026-12-02: triage of the outside evaluation ("PQP / Cairn deep evaluation", AI-written)

## Context
- The owner pasted an AI evaluation of branch `P=QP` at `8a19b7d` (2026-11-30, before the speedrun) and asked for analysis and a way forward. Discussion only; no code changed.
- Checked against the repo at `pqp/s0-close` (`3a2ed99`): 134 commits after `8a19b7d`.

## What the evaluation missed (it predates the speedrun)
- C1a was adopted by the council (`council_2026-11-30.md`). It is built on `pqp/m5-build` and wired on `pqp/m5-wire` (`8400d66`). Neither is merged and M5-WIRE has had no gate run. The C1a draft already has CONF key confirmation in the ACK and treats implicit rejection as a halt (eval recs 2, 3 and 9, and its deviation-3 finding).
- The silent loss was fixed by D at a boot, a repeat of the boot RESYNC and the statement resent without doubling. Merged as `8b21cfa`, and exit 3 is retired. On idle links the p99 wait after a boot is still 2 to 3 h (decisions.md, 2026-11-30, item 21).
- Cross-family review is back for crypto reviews (Kimi and Grok in council round 2). `pq-claims.md` was weakened twice.
- Scope grew after the evaluation: cairn-btc, cairn-btc-gateway (BTC-B1 merged), cairn-contacts, cairn-pairing-app, cairn-flash.

## Still open, per the evaluation, not re-verified line by line
- No position on the air (root of §7.6). The hot record rewrites about 12 KB per frame. ML-KEM-1024 is still in pairing. The Output enum is not zeroized. The milestone conformance tests are not in CI and are chosen by checklist status. There is no cargo-mutants and no real fuzzing. Nothing has run on a radio. G3 (a human cryptographer) is not booked.

## Outcome
- Analysis given to the owner, with four decisions for him (see chat). Nothing merged, pushed or deleted.

## The owner's answers and the work started (later the same day)
- Direction recorded in decisions.md, "2026-12-02" (`94a6fe3`): internet, then radio, then bitcoin; no G3 for now; harden later; design round approved; pairing suite unchanged; O1 read as loopback-only; disk budget.
- The owner reported that an earlier session used about 175 GB. Measured: 201 GB free; the main checkout's `target/` is 72 GB; old scratchpads from other sessions hold about 21 GB (worktrees wt-rcand, wt-red and one of 8 GB). Not deleted; the owner was asked. New agent rules: incremental off, line-tables-only debug info, delete `target/` at the end, at most 3 agents, stop under 150 GB free.
- Agents (background): Sonnet gate runner on `pqp/s0-m5`. The merge of `pqp/m5-wire` into `pqp/s0-close` conflicted on one import list in `crates/cairn-accept/src/bin/accept.rs`. The maintainer resolved it as the union minus the unused `Violation`; clippy is clean. Merge commit `18d1250`, then three gates. Opus S1-U4 link oracle on `pqp/s1-u4-oracle`. Sonnet S1-U9 loopback TCP transport on `pqp/s1-u9-loopback`.
- Queued: the design round on position on the air and the hot-record split (Opus author, then council with Kimi and Grok); S1-U2 (core control channel); S1-U4 implementation.
- Disk cleanup on the owner's yes: deleted the main checkout's `target/` (72 GB) and every cargo cache folder (marked by `CACHEDIR.TAG`) in three old scratchpads from earlier sessions. Free space went from 195 to 290 GB. The worktrees themselves were kept: `wt-red` holds uncommitted source changes, and `wt-rcand`'s two notes are already committed in `38d7b84`.
- `make verify` on `18d1250` exited 2 at `scripts/check_entropy_sites.py`: M5-WIRE added a second `impl Entropy` (`NoDraw` in `session/heal.rs`). Ruled fail closed: the gate stays unchanged and the code changes. Handed to an Opus agent, which then reruns the three gates. The Sonnet runner had read its background task's exit 0 (the status of its `echo`) as a pass; briefs now say to read the `exit=` line in the log.
- S1-U4 oracle frozen on `pqp/s1-u4-oracle` (`fa78e12`, oracle commit `70122b0`): 44 units, all red by assertion; 3 heap scans; vectors in `crates/cairn-relay/tests/vectors/` (X-Wing from the crate under test, an open gap in SOURCE.md); Q1 to Q12 in `stages/02_build/loop/s1-u4/questions.md`. A throwaway reference implementation outside the repo passed every unit; 27 of 29 planted faults were caught. Then an Opus implementer, a separate session, started on `pqp/s1-u4-build`.
- `pqp/s0-m5` at `0c7d3e9`: `NoDraw` removed (the non-drawing events take the node's own `E` with `None`, as `ratchet_frame` already does), `make verify` exit 0 (745 s). `make conformance-done` exit 2: `s1a_chunk_and_ack` and `s1a_no_tag_and_kept_change_nothing` (a CHUNK is now Accepted, not NoTag), and `inb_off_by_default_is_unchanged` (transcript digest `9456d9dd…` → `056e42da…`). Ruled: adjust under the standing test grant only with evidence that C1a alone causes it. The NoTag property stays asserted for an untagged CHUNK; the digest is re-recorded only if every transcript difference is rekey traffic. Otherwise stop.
