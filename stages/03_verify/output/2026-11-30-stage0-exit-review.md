# Stage 0 exit review, `8a19b7d..8b21cfa` (branch `pqp/s0-close`)

**AI review, one session, same model family as the builders (Claude Opus), no human review.**

Who read what:
- The deep-tier reviewer read D-BOOT, M-08, the protected-test changes and the HSR-1 / R3R5-1 items itself.
- Four sub-readers of the same family each read one slice: cairn-contacts, S1-REST, cairn-btc and the gate tooling.
- The reviewer checked each of their blockers and majors against the code before listing it. The places checked are marked "(confirmed)".

Limits:
- Read-only: nothing was built, run or edited.
- Every finding comes from reading the code and the `git` history. None was run or measured.
- This is not a security claim. No human cryptographer has reviewed any of this work.

Size of the range: 87 commits, 145 files, +21,628 / -1,544 lines.

## Verdict: PASS WITH FIXES

**One fix is required before this candidate counts as the Stage 0 exit: C-B1.** cairn-contacts revocation can remove the wrong contact, so the revoked device stays trusted. The fix is a few lines and one test. The crate is not wired into the node, so no product path reaches the bug today. It is still new crypto code merged under a "61 of 61" label.

**Two gate fixes should land before the exit gate's figures are cited:**
- G-M1: the never-read detector has no test that makes it fire.
- G-M2: the planted-fault run counts any non-zero exit as a catch.

**Everything else is "harden later" under the owner's ruling of 2026-11-30, item 5.**

**Core (priority 1): no blocker.**
- D-BOOT matches rulings 1, 6, 7, 8 and 9:
  - The boot gate applies at `load_served` only.
  - The K-06 handover works.
  - The R1D repeat is byte-identical: nothing is sealed or written.
  - Statement resends are not doubled while a boot is owed.
  - Exit 3 is retired.
- No safety property is weakened in `cairn-core/src`:
  - No key, counter or tag is reused. The repeat is the same committed ciphertext.
  - Nothing is delivered twice.
  - Commit before release holds.
  - Deliver-nothing holds: the new K-09 refusal is the last check in `send_check` and comes before any change.
- M-08 is correct on both arms.

## Counts

| Slice | Blocker | Major | Minor | Nit |
|---|---|---|---|---|
| Core: D-BOOT, M-08, protected tests | 0 | 1 | 7 | 4 |
| cairn-contacts | 1 | 2 | 4 | 5 |
| S1-REST (mailbox, relay) | 0 | 3 | 8 | 5 |
| cairn-btc, cairn-btc-gateway | 0 | 3 | 7 | 4 |
| Gate tooling | 0 | 2 | 3 | 5 |

---

## 1. Core: D-BOOT and M-08 (read in full by the reviewer)

### Checked and found sound

- **Gate placement** (`session/send.rs:56-58`). D's K-09 comes after every other refusal and before any change. `max_user_body` agrees with it (`statement.rs:120-124`). The only production load is `node/rows.rs:92` → `load_served` (gate on). No other crate calls `Session::load` in production code.
- **Generation at a boot** (`statement.rs:327-346`).
  - The new generation is written by the boot RESYNC's commit, or at the latest by the statement's seal.
  - A reboot before that commit derives the same generation and fields again. No generation is sent twice with different fields.
- **K-06 during an owed boot** (`receive.rs:334-354`, `statement.rs:271-279`). `boot_owed` is read before the statement's state is applied. A K-06 restatement then becomes the boot generation, so an acknowledgement of a statement from before the boot cannot open the gate. `d_boot.rs` pins this, together with a control (K-06 alone shuts no gate).
- **R1D** (`statement.rs:139-164`, `compose.rs:150-162`).
  - It re-releases `send_resync.last`, which was committed when first released. No entry, nonce or counter is used.
  - It runs only while the boot is owed, never while capped, and only when the poll releases no other RESYNC.
  - The pacing lives in its own RAM `ReplyLimiter`.
  - `rule_b.rs:500-509` relaxes "one tag, one frame" to "one tag, one *byte-identical* frame". That is the correct invariant for a retransmission: two different frames under one tag still fail.
- **M-08.**
  - Statement arm (`compose.rs:117-123`): the RESYNCs released earlier are returned with `ShowError(CommitFailed)` only for `Reject(M08)`. A refusal, or a store that was already stopped, adds nothing.
  - Promotion arm (`node/carrier.rs:478-484`): `StoreError` is shown only when this tick stopped the store. The next tick is silent.
  - No double show; no latch.
- **Protected conformance changes:**
  - Every c8, inb and c9 change is either a helper that ticks until the post-boot statement is acknowledged, or one of the five owner-allowed edits.
  - The c9 retirement has a named replacement (`..._keeps_the_core_resync`), and `checklist.json` points at it.
  - The old state (a held boot RESYNC with an open gate) is indeed unreachable for node sessions: `load_served` requires a braid, so every node session is full and gated.
  - The m4b oracle is unchanged net. `a108a18` loosened `m4b_review.rs`, `10d858e` tightened it, and `6c702c1` reverted it to the base.
  - `m2_heap_scan.rs` changes only its driver (`reopen_after_boot`); the allocator and every assertion are unchanged.
  - The sub-reader checked all 41 oracle hashes against the files at `8b21cfa`; they match.
- **R3R5-1 / DR-5 precondition** (`decisions.md:1036`).
  - Nothing in the range adds a receive path that bypasses the node:
    - cairn-mailbox uses cairn-core for pairing and control only.
    - cairn-contacts is not wired into the node.
    - cairn-btc does not depend on cairn-core.
  - I-U3 is not built.
  - The precondition stays open and is not broken.

### Major

**D-M1. While a boot is owed, the statement is resent every 60 s for as long as the peer stays unreachable.**
- Where: `crates/cairn-core/src/session/statement.rs:428-437` (`resend && boot_owed` resets the gap to the base); draft `capabilities.md` §7.8.5 "After a boot" (1).
- Scenario: a node reboots while a contact's device is off or out of range for a day. Before D, resends doubled up to the 1-hour ceiling. Now there is one statement frame a minute per such session, without limit (`MAX_SESSIONS` = 64), plus the R1D RESYNC repeats.
- Meshtastic EU_868 allows 360 s of airtime an hour (v0.3 §12, N4). A few offline contacts can use a large share of that. This is not computed with the repo's airtime calculator.
- The measurement page costed statement airtime only for conversations whose peer is reachable. `lost_boot_resync_note.md:228` says nobody has set the repeats against a duty-cycle limit.
- Not a safety issue, and there is no radio yet. It must be settled before Phase 3's airtime target (roadmap: within 15% of budget).
- Suggested fix: N base-interval resends, then doubling again; or tie the statement to R1D's doubling pacing.
- Suggested test: `an_unreachable_peer_after_a_boot_costs_bounded_statements`. Reboot with the peer silent for 24 h and assert the number of statement frames is at most a stated bound.

### Minor

**D-m1. HSR-1 class: one more unscrubbed `Output` push, and R1D makes a tick-path push recurrent.**
- `node/carrier.rs:481`: `outputs.push(shown(peer, Status::StoreError))` runs right after `finish_promotion`'s commit, which encodes the session's secret state. It does not go through `rows::push_shown`.
- R1D's repeats go through `release` → `carrier.rs:323` on every repeat.
- Unscrubbed push sites in `carrier.rs` / `wiring.rs` / `rows.rs` (by `grep`, excluding `push_built`): 23 at the base, 24 now.
- The class stays open, as recorded in INB-R-1, measured and not reproduced. This review measured nothing.
- Fix: `push_shown` at `:481`. A planted-stack unit for the tick's promotion-failure path, and for a tick that repeats the boot RESYNC, in `m2_heap_scan.rs`, run in the three build modes.

**D-m2. Four changed c8 units no longer test that the peer's statement survives a reboot.**
- Where:
  - `conformance/tests/c8/units.rs:1224-1232` (`c8_older_statement_is_refused`)
  - `:1313-1328` (`c8_statement_survives_reboot`)
  - `:2143-2150` (`c8_acknowledged_rollback_moves_own_generation`)
  - `:2274, 2304` (`c8_store_rollback_is_healed`, "R's authentic fields are taken" from a K-06 statement)
- Each limit check now runs only after the peer's acknowledgement, and that statement supplies the same fields again.
- Scenario: a regression where the peer's fields are not persisted, or not taken from a K-06 statement, still passes all four units.
- The edits are owner-allowed, and the K-03, K-06 and generation assertions are kept.
- Fix, with no gating issue:
  - Assert `node.capabilities(&fp).peer` (ungated, `node.rs:443`) before the acknowledgement.
  - In `c8_older_statement_is_refused`, feed generation 1 (K-03) and generation 2 with other fields (K-03) *before* the acknowledgement.

**D-m3. `node_refusals.rs:226-235` loosens "the refused body was not kept".**
- The old check was "every tick frame is a RESYNC". The new one is "at most one non-RESYNC frame per tick, and it is DATA".
- Scenario: a body kept by mistake goes out in a tick that carries no statement, and the test passes.
- This is an R9 / Q-1 assertion. CLAUDE.md's standing grant says such an assertion may not be weakened.
- Fix: open the DATA frame with the twin and require application type 0x01 (a statement), or carry the frames to R and assert no `Deliver`.

**D-m4. The boot gate fails open at generation 2^32 - 1.**
- `statement.rs:337-339` returns before `boot_gen` is set, so no gate applies after a boot and the silent loss is back.
- An authenticated peer can drive the own generation there with `ack_generation = 2^32 - 2` (`caps.rs:417-424`).
- In practice this is the peer disabling its own protection, so it is low risk. It still fails open where the rest of D fails closed.
- Fix: gate (shut) at K-08. Test: a load at `own_generation = u32::MAX` with a boot owed answers K-09.

**D-m5. After a store rollback, a statement acknowledgement from before the boot can open the boot gate.**
- `restate_at_load` states stored + 1. If the store went back, that generation may equal one stated and acknowledged before the rollback, and a delayed peer statement acknowledging it opens the gate.
- The draft's sentence "An acknowledgement of that generation can only come from a peer that read a frame sealed after the boot" is then untrue.
- Outside ruling 1's scope ("D at a boot only"); state it in the draft.
- Test (documenting): roll the store back past one acknowledged generation, reboot, feed the old acknowledgement, and pin the outcome.

**D-m6. `max_user_body() == None` now also means "boot owed".**
- `cairn-delivery/src/outbox.rs:422-427` skips the peer-limit check when it is `None`.
- After a boot, the outbox accepts a body above the peer's known limit. It is refused `BodyTooLong` only at send.
- Fix: separate "the limit" from "the gate is open".
- Test: an outbox accept just after a reboot, with a body above the peer's stated limit, is `BodyTooLong`.

**D-m7. Process: no single list of the changed and retired protected tests with a one-line reason for each.**
- CLAUDE.md's standing grant of 2026-11-22 requires that list.
- Merge `8b21cfa` has an empty body. The reasons are spread over the bodies of `71a9143`, `3f0d1f0`, `dcfaeca`, `912c8cc`, `a108a18` and `10d858e`.
- Fix: a page like `2026-11-30-candidate2-test-changes.md`, before the `P=QP` merge and the stage-exit pull request.

### Nits

- `rule_b.rs:483`: every heal round now also ticks both nodes (R1D repeats and statements). The heal bound no longer tests rules (b) and (g) on their own.
- The wallet-link gate-opening helpers (`node_reboot.rs`, `node_ids.rs`) drop `Deliver` outputs, so a duplicate delivery in that window would not be seen. c9's helper returns them, which is better.
- `Session::load` is `pub` and has no boot gate (ruling 8; narrowing its visibility is harden-later).
- K-08 at load (`own_generation == u32::MAX`) leaves the old c9 state reachable: a held boot RESYNC with an open gate. This is the case the retired test covered.

---

## 2. cairn-contacts (sub-reader; B1 confirmed by the reviewer)

### Blocker

**C-B1. Revocation removes the first card whose hash matches, so the revoked device can stay a contact.** (confirmed)
- Where: `crates/cairn-contacts/src/contacts.rs:524-553`; draft `contacts.md` §17.5 step 5 ("a card").
- The code uses `find` to take the first matching card, in the order entries, then `pending_out`, then `pending_in`. It removes only that fingerprint and records `(h, fp)`. Every later rebroadcast is `AlreadyRecorded`.
- Any party controls its own card's `revocation_hash`:
  - A cold card is unsigned.
  - A certificate is signed by its own identity.
- So M can copy X's public hash.
- Scenario:
  1. M becomes a contact, by cold contact or pairing, with X's `revocation_hash` on its card.
  2. Later the node pairs with X.
  3. X is stolen, and X's owner broadcasts REVOKE.
  4. The node removes M and keeps X, along with X's IntroducerCanRead entries.
- It never heals, because CT-06 is not re-checked on held entries.
- Fix: remove every held entry and pending contact whose hash matches, and record each one. Change the draft to "every card".
- Test: `a_revocation_removes_every_holder_of_the_hash`. Cold-complete a card that carries X's hash, `add_paired(X)`, then `on_revocation(X's preimage)`, and assert `contact(X)` is `None`.

### Major

**C-M1. Joining a group: the first distribution to arrive wins.**
- Where: `group.rs:203-228, 295-297`; draft §17.9.2.
- Over a mesh, a member's own redistribution can reach a third member before the admin's distribution. The third member then records that member as admin, so removing that member from the group does not re-key the third member. GR-05 refuses the admin's epoch 2.
- Fix: name and bind the admin in the frame or at creation.
- Test: three members, M1's distribution delivered to M2 first, then `remove_member(M1)` at the admin. Assert M2 re-keys and M1 cannot open M2's next frame.

**C-M2. Erased secrets stay in heap memory.**
- `Vec::remove` / `insert` / growth leave copies, in the spare capacity or in freed blocks, of:
  - the medium-term key seed (`erase_mtk` `:445`, `:941`, `:950-952`)
  - `pending_*` `ss1` (`:992, 1074, 1188, 1235`)
  - group chain keys (`group.rs:338`)
- Someone who captures the device (the threat revocation exists for) can recover "erased" keys. This defeats §17.6's rotation.
- The stack copies listed under "harden later" are much less serious.
- Fix: boxed elements, or fixed `Option` slots.
- Test: a heap scan modelled on `m2_heap_scan.rs`: install three medium-term keys, then scan for key 1's seed.

### Minor and nits

Minor:
- **m1. A peer key that fails the FIPS 203 check:**
  - `encaps` failures map to CT-01, which those functions do not list.
  - CC-04 accepts such a card, and the slot stays held until it is evicted.
- **m2.** Eight unauthenticated COLD_FIRSTs can evict a Replied handshake.
- **m3.** An introduced entry still waiting for a card (`AwaitCard`) survives the revocation of its introducer.
- **m4.** A cold card's `identity_fp`, `not_after` and `revocation_hash` are not authenticated. The draft should say so; it is also what enables B1.

Nits:
- State is changed before errors that cannot happen (`on_h3` `:880`, `on_cold_confirm`).
- A revocation of the own device keeps `own_dk`.
- GROUP frames have no upper length bound.
- `FP_LEN` and four size constants have no compile-time assertion or source SHA-256.
- `subtle = "2"` is not pinned exactly.

### Checked clean

- **Nonces:** each key seals once; group positions are unique and `u32::MAX` is refused.
  - Caveat: group sender state is not persisted (§17.13), so a reboot would reuse positions. Not built.
- **Check order:** matches the draft for every operation.
- **Comparisons:** all are `ct_eq`.
- **Panics:** none: no `unwrap` and no unchecked index.
- **KAT generator:** independent of the crate, but it covers formulas only, with no whole-frame vectors.
- **ProVerif models:** they match the frames. Revocation and groups are outside the models.

---

## 3. S1-REST: cairn-mailbox and cairn-relay (sub-reader; M1 confirmed)

### Major

**S-M1. One queue's error stops the whole mailbox poll, so receiving can stop for good.** (confirmed)
- Where: `crates/cairn-mailbox/src/layer.rs:868-874` (`client.poll(link, core)?` inside the loop over queues); `client.rs:180-186` (NOQUEUE → `BadResponse`).
- Draft §4.3 lets a relay erase a closed, empty queue. The record lists the old queue first.
- Scenario:
  1. The relay erases the `Closing` queue.
  2. From then on, every poll ends at that queue with an error.
  3. The `Live` queue is never fetched, and rotation is blocked because no queue is `Live`.
- The same happens with an `Overlap` queue that expired while the device was offline.
- Nothing is lost or delivered twice. It is liveness only.
- Fix: treat NOQUEUE on a `Closing` queue as drained, and keep each queue's errors from stopping the others.
- Test: a relay variant that erases a closed, empty queue; assert `Live` is still fetched.

**S-M2. The Stage 1 exit test's "no duplication" check cannot fail.**
- Where: `relay/tests/common/mod.rs:220-222` (`ModelCore` answers `NoTag` for any repeat); `s1_exit.rs:1-4, 492-503`.
- The sender's outbox and the receiver's delivered list are test RAM that survives power loss.
- The header claims "no loss, no duplication and no rollback". The READMEs do say "model core", but the claim should be worded plainly.
- Fix: count `NoTag` re-offers and assert where they come from, or run the real-core sink of S1-U1a.

**S-M3. Invitation single use, and "remote is not in-person", are promises the caller must keep.**
- `invite.rs:268-275` (`consume`) is connected to no code that runs it before the responder's commit.
- The core records `Mode::Optical`, which `trust.rs:63` would map to `Verified`.
- The README says "single use committed before the new session" as if it were built.
- Fix the README wording now. Test: drive the real responder through `Committing` with `consume` failing, and assert `CommitFailed` and that no session exists.

### Minor and nits

Minor:
- **Expiry:** a relay can set the advertised expiry (`create_queue` `:778-787, 821`: `remaining_s` is not bounded by `lifetime_s`).
- **Overlap:** the 72-hour overlap resets at every boot (`:441-447, 912`).
- **Relay address:**
  - A bad relay address is committed before it is checked (`begin_rotation` `:663-670`).
  - `control.rs:154` writes length 0 for a name over 255 bytes, so that mailbox becomes Unreadable for good.
- **Peer acknowledgement:**
  - A peer acknowledgement can push `own_gen` to the maximum.
  - A wrong digest forces a commit, which wears flash.
- **Heap copies:** `Record::encode` reserves 512 bytes but a record is about 577, so the buffer is reallocated and freed blocks keep copies of `recv_cap` and `queue_secret` (`layer.rs:252`, `control.rs:108-111, 244, 262`). The heap scan does not cover the mailbox.
- **Invitations:** they never expire without a working clock.
- **Relay store:**
  - Growth is unbounded and each commit clones the whole store (documented).
  - DESTROY does not wipe; the store holds only ciphertext.
- **Closing queue:** a copy the core took and answered `NoTag` keeps a `Closing` queue open for 14 days (documented).

Nits:
- DESTROY with a wrong capability has no test.
- A replayed CREATE after DESTROY creates the queue again.
- `QueueConfig: Debug` prints the creation token.
- An all-zero invitation secret is accepted at boot.
- `confirmed` is set on D-03.

### Checked clean

- **CLOSE and DESTROY:** constant-time verifier check before any change, the same NOQUEUE for an unknown queue and a wrong capability, DONE only after the commit, BUSY with a rollback on a store failure.
- **Clock:** never goes back; the sums saturate.
- **Parsers:** every read is bounds-checked and the sizes are capped. No panic was found.
- **Order:** commit before act.
- **Rotation:** the steps follow the draft in order.
- **Tests:** no test that existed before the range was changed.

---

## 4. cairn-btc and cairn-btc-gateway (sub-reader; M1 and M2 confirmed)

### Major

**B-M1. The offer check ignores `lock_time` and `sequence`.** (confirmed: `lock_time` is parsed at `tx.rs:144` and never read)
- Scenario: a payer signs a transaction with `nLockTime` far in the future, or with a BIP-68 relative lock. Nodes refuse it as non-final, but the payee is shown "Offered" and then "Funded at h". The payer spends the coins elsewhere. This is the classic offline-IOU trap.
- Fix: refuse a non-final locktime against the payee's tip, and refuse enabled relative locks.
- Test: an offer with `lock_time = tip + 1000` and sequence `0xfffffffd` is refused; the same offer at `lock_time = tip` is accepted.

**B-M2. The gateway's word alone moves a payment from Offered to Relayed, which ranks above Funded and never drops back.** (confirmed: `ladder.rs:171-173, 260-261`)
- A lying gateway reports "accepted", so evidence is skipped. The plan (`:236`) and the draft (`btc-app.md:101`) both forbid that.
- A later Conflict report only sets a note.
- `tests/ladder.rs:174-198` codifies the behaviour.
- Fix: Relayed only after Funded, or show it as a side note; clear it on Conflict.

**B-M3. The status text shown to the payee overstates the evidence.**
- Funded does not say that signatures are unchecked (`ladder.rs:65-67`).
- No step says regtest. The draft (`btc-app.md:103`) requires it, and `ChainParams::work_is_security()` (`chain.rs:332`) is never read.
- On regtest, a cheap heavier chain gives "Final … treated as settled" (`ladder.rs:70`).
- Every test uses `min_work = 0`.
- Fix the wording before anyone sees the text.

### Minor and nits

Minor:
- **Gateway:** it reports AlreadyKnown for a transaction its node has evicted; its peer table never evicts (a permanent DoS once full); a refused network gets a 95-byte reply before the rate limit.
- **Merkle:** branch depth is not tied to the transaction count. Regtest-moot; list it before any real network.
- **Coinbase:** maturity is ignored.
- **Memory:** hostile witness items inflate memory about 24x (about 0.4 to 0.8 MB at the cap).
- **Mock:** `MockChain` ships in the public no_std library without a feature and passes the genesis check.

Nits:
- `MAX_MONEY` is typed as an expression and not checked against a vector.
- Ladder records are never removed.
- Conflicted is not undone by a reorganisation.
- The codec accepts Liquid (0x02), which nothing downstream handles.

### Checked clean

- **Codec:** strict, with lengths checked before any allocation, trailing bytes refused and minimal CompactSize.
- **Transactions:** segwit marker and flag rules, txid and wtxid, weight, value sums bounded by `MAX_MONEY`, duplicate inputs refused.
- **Proof of work:** `target_from_compact` matches Core.
- **Merkle:** the 64-byte transaction and CVE-2012-2459 duplicate checks run at every level.
- **Ladder:** a height comes only from the payee's own chain.
- **Vectors:** the generator is independent.
- **Crate rules:** both crates are `no_std`, have `forbid(unsafe_code)` and add no new third-party crate.
- **READMEs:** they say AI-written, unreviewed, regtest only.

---

## 5. Gate tooling (sub-reader; M1 and M2 confirmed)

Nothing in the range makes a *known* violation exit 0. Two changes let a future fault go unseen.

### Major

**G-M1. The never-read detector no longer has any test that makes it fire.** (confirmed: `grep ArrivedUnread crates/cairn-accept/tests` finds only "is absent" assertions and synthetic print-rule values)
- D removed the planted case, so every former positive case now asserts 0:
  - `u11_arrived_unread.rs:124, 149`
  - `u11_unread_is_a_violation.rs:135-155`
  - `smoke.rs`, `c7_delivers.rs` and others
- The consistency checks left (`u11_arrived_unread.rs:241`) pass at 0 = 0.
- Scenario: a later change breaks the arrival marking (`driver.rs` ~624, `tracked[index].arrived`) or `arrived_unread_violations`. Every suite still exits 0, and `last_merged.txt` (0 0) shows no rise. Silent loss becomes invisible again.
- Test: a harness `LinkFault` that lets a frame arrive but makes it unreadable (corrupt it after it is marked arrived). Assert the exact `ArrivedUnread{from, class, count}` and that the runner exits 1 with an `UNREAD` line.

**G-M2. `scripts/planted_faults.py:153-171` counts any non-zero exit as CAUGHT.**
- This includes a kill by signal (-9), a panic (101), a usage error (2), a compile error and a timeout.
- `scripts/tests/test_planted_faults.py:53` writes "-9 counts as a catch" into the tests.
- Scenario: on this saturated machine, an out-of-memory kill or a full disk during an uncaught fault is reported "CAUGHT by smoke".
- Fix:
  - Smoke counts only at exit exactly 1 with a violation line.
  - Core counts only at 101 with `test result: FAILED` and no `error[E`.
  - Anything else is INCONCLUSIVE, and counts as bad.

### Minor and nits

Minor:
- **First-send check:**
  - `checker.rs:516, 617-632`: a boot excuses `LinkFirstSendRefused`. `mem::take` clears the shared flag even when the refusal is excused, so an exchange-gate refusal of the *other* node's first send then goes unreported.
  - `link_exchange.rs:68` has no upper bound after a reboot.
  - Test: the events `[StayedConnected, Booted{1}, SendRefusedK09{1}, SendRefusedK09{0}]` must give `LinkFirstSendRefused{0}`.
- **`checker_sensitivity.rs:277-281`:** asserts the opposite of its name. The case "dropping the healing RESYNCs is caught" is lost.
- **`protocol_vectors.rs:37`:** checks only that each file is non-empty: no count, no SHA-256. `conformance/protocol-vectors/` is outside the owner-only rule. The R-03 vector checks only `is_err()`.

Nits:
- Several test names now say the opposite of what they assert (`the_runner_exits_3_on_a_known_case` asserts exit 0).
- A single lossy cell with `--conversations 0` exits 0; no make target reaches it.
- The held-out "never run" claim rests on the session log.
- In `s7_message_entry`, `bk_j` at j = 0 compares the vector with itself.
- `m2_heap_scan.rs` is protected but covered by no oracle hash.

### Checked clean

- **Exit outcomes:** `unread_outcome` exits 1 for any never-read case. Exit 3 and the known list are gone. The suite combines its cells with `any_one |= code != 0`.
- **Last merged figures:** a rise, a faulty file or a missing suite all give exit 1.
- **Held-out seeds:** the parser fails closed.
- **Capped cell:** its zero is refused and it always runs.
- **Panics:** a panicking cell gives 101.
- **Makefile:** `accept-10k` captures `$$?` with no pipes and no `|| true`.
- **`planted_faults.py`:** "NOT APPLIED" and "DOES NOT BUILD" count as failures, and the files are restored.
- **Vector generator:** independent of the crate.
- **Oracle hashes:** all 41 entries match.

---

## Harden later (everything above except C-B1)

The owner's ruling of 2026-11-30, item 5 covers these, together with the speedrun log's own "harden later" items:
- M-08: a refusal that writes nothing in a combined poll; a retried promotion that is refused again; K-09 after a stop.
- `Session::load` visibility.
- cairn-contacts stack copies and P2-SESSION.
- S1-REST: the model core, `send_control`, the M8 delete list, the pairing root.

The order the reviewer suggests: G-M1 and G-M2 (before citing the gate), then the HSR-1 push at `carrier.rs:481`, then the airtime item D-M1 (before Phase 3), then D-m3 (an R9 assertion).
