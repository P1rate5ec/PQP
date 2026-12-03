# M5-WIRE slice review: `pqp/s0-m5` at a7e8a39

**AI review, same model family, no human review.** One deep-tier session, 2026-12-02. No cryptographer has seen this code or this review, and nothing here is a security claim.

- Candidate: `pqp/s0-m5` = `a7e8a395cfcd105c76d907d7d91b095a8dad2ffb`.
- Scope: `git diff pqp/s0-close...pqp/s0-m5`. That is the M5-WIRE wiring (session record v3, `session/heal.rs`, the receive, send, ratchet and poll hooks, and the node), plus 0c7d3e9, d5bdd2a and a7e8a39, plus `crates/cairn-core/src/rekey/` wherever the wiring calls it.
- Rule list: `docs/spec-drafts/v0.4/pq-rekey-c1a.md` (as on `pqp/m5-wire`). Rulings: `stages/00_design/output/decisions.md`, 2026-11-30 item 10 and "2026-12-02 (later)" item 5 (the latter is uncommitted in the main checkout).
- Worktree: detached, at a7e8a39. I wrote none of this code. I fixed no code and pushed nothing.

## Verdict: APPROVED WITH FIXES (none blocking)

On every path I traced, the commit order holds: the record is committed before any frame it produces is released, and before a key reaches the ratchet. The key-handling invariants hold. The v3 record decoder refuses every S-02 item in the rule list. Fuzzing found no panic on hostile CHUNK, ACK or record bytes.

The findings below are a wiring gap on a halt path that honest or attacker inputs cannot reach (W-1), a hardening item the owner has already deferred (W-4), and test gaps. The mutation pass shows the tests do not pin several of the session-level gates (W-2, W-3, W-6). The code is right on each of those gates today, but a regression would not be caught. None of these findings needs to block the fast-forward of `P=QP`. W-1 to W-3 should be fixed before Stage 1 builds on this wiring.

## What was run (all on a7e8a39, in the worktree)

| Command | Result |
|---|---|
| `cargo test -j 2 -p cairn-core --test m5_wire --test m5c1a_{routing,queue,epochs,chunks,power,secrets,ekcheck,kdf} --test node_refusals --test decode_fuzz -- --test-threads=2` | all pass: m5_wire 7, m5c1a 79 (19+8+10+11+10+7+5+9), node_refusals 8, decode_fuzz 1 |
| `cargo test -j 2 --manifest-path conformance/Cargo.toml --locked --test f0 --test s1a -- --test-threads=2` | f0 47 passed, s1a 27 passed |
| Reviewer probes `tests/zz_review_probe.rs` (3 tests) and `tests/zz_review_node_probe.rs` (1 test), scratch, deleted afterwards | all 4 pass on the clean tree; see check 5 and check 6 |
| Hand mutation pass, 45 one-line mutants against the cairn-core targets above plus the probes; then the 7 session or record survivors re-run against conformance f0 (all under `lockf -k /tmp/agent-team-gate.lock`) | see the table at the end |

Environment: `CARGO_INCREMENTAL=0`, line-tables-only debug info, `-j 2`, `--test-threads=2`. Free disk stayed at about 287 GB.

## Checks requested

### 1. Commit order (rule list §8 "Each row that changes the record commits it before any frame it produces is released and before a key is handed to the ratchet")

Traced row by row:

| Row | Where the record is committed | Where the frame or key goes | Holds? |
|---|---|---|---|
| T1 DUE | `heal.rs:drive_rekey` → `commit_rekey` → `commit_and_release` (no frame) | none | yes |
| T2, T6b SLOT | `commit_rekey_inner` (heal.rs:256-281): `apply_rekey_step`, then `seal_rekey_frame`, then `stage_hot(frames)`, then `commit_and_release` | released only by `commit_and_release`, after the store commit | yes |
| T3, T5, T7 | `receive.rs:376-385` applies the step; the receipt commit is at `receive.rs:405` | no frame | yes |
| T4 | the receipt commit (receive.rs:405) holds A(e+1), the confirmed `(e, K_pq)` and CONF(e) | the ACK is sealed afterwards in its own emission commit (`session.rs:522` → `heal.rs:443 emit_rekey_ack`) | yes; a lost ACK is recovered by Late (§7) |
| T6 SLOT | `commit_rekey`: A(e+1), the unconfirmed K_pq and the CT object are committed in the same commit as CT chunk 0 | chunk 0 is released after the commit | yes |
| T8, T9 PEER_ABSORB | `apply_ratchet` → `pop_rekey_key` (ratchet.rs:250-257), in the same receipt commit as the ratchet's accept step | the ratchet uses only the copy in `absorb_view` inside the pure `on_event`; nothing leaves before the commit | yes |
| T10 PROPOSE | `ratchet_send` → `apply_ratchet` → pop, in the same send commit as the DATA_RK | the DATA_RK is released after that commit | yes |
| T11 REFILL | `commit_rekey` (no frame) | none | yes |
| Late CT(e−1) in AwaitEk | the record is unchanged | the stored ACK is re-sent in its own commit | yes |
| Halt | `halt_receipt` (receive.rs:467) or `halt_rekey` (heal.rs:285); hot halt flag and Halted record in one commit | nothing is sent | yes (but see W-1 for the tick path) |

### 2. Key handling

- **K_pq reaches the ratchet exactly once.** The ratchet absorbs from `absorb_view()` (heal.rs:92). This is a copy, wiped on drop. The pop goes only through T10 (when `proposes`) or T8/T9 (`ratchet.rs:250-257`). The hook queue `cold.queue` is popped only when it is non-empty, and it is written only under `test-hooks`, so there is no double pop (mutant P2 is equivalent in production). Repeated proposals carry `pop = false` (ratchet/machine.rs `only()`), so a repeat absorbs nothing.
- **Erased in the commit that pops it.** `on_propose` and `on_peer_absorb` `take()` the key into `AbsorbedKey`. `apply_rekey_step` drops it, and `place::put` drops the old `Rekey` (`SecretBytes` zeroizes on drop).
- **Never reused across a reboot.** For T4, T6, T7 and T8, power loss before the commit loses the draw and releases nothing. Power loss after the commit re-emits byte-identical objects: the EK object is rebuilt from the stored seed, and the CT object is stored. `m5_wire::w5` checks "one tag, two frames" at every medium mutation, plain and torn, on both sides. `m5c1a_power` sweeps every commit at machine level. My probe `probe_random_reboots_keys_agree` (5 seeds, 20% loss, random reboots, 4 epochs) ends with the keys agreeing and no halt.
- **Seed, dk, ss and m erased.** The seed lives in `Body::Seed` and is dropped by `moved()` at T4. dk is a `DecapsKey` (ml-kem built with `zeroize`) and is dropped at once. `ss` and `m` are `SecretBytes`, dropped right after use.
- **"No secret moved by value after derivation": does NOT hold strictly.** See W-4.

### 3. 0c7d3e9: no second `impl Entropy`

Verified. `machine::on_event` passes `rng` only to `on_due` (T1) and `on_slot`. Within `on_slot`, only `encapsulate` (T6) draws; `emit` (T2/T6b) draws nothing. `on_refill`, `on_chunk`, `on_ack`, `on_propose` and `on_peer_absorb` take no rng parameter at all. Every call site of a non-drawing event passes `None`: receive.rs:338, `pop_rekey_key` (heal.rs:125), and the REFILL call (heal.rs:402). DUE and SLOT get the node's `Option<&mut CheckedEntropy<E>>` from `Node::proposal_rng`. The parameter type is `CheckedEntropy<E>`, so a drawing row cannot accept any other source.

### 4. s1a reclassification (a7e8a39)

Sound. To produce an authentic CHUNK or ACK, a sender needs the sending chain's message keys: the peer, or the K1 state-copy holder. That holder can already spend entries with any authentic frame, so the erasing refusal gives nobody a new way to burn entries. A forger without keys fails the AEAD trial (NoTag or M-04, entry kept). A replay finds its entry erased (NoTag); the updated test asserts this. Nothing is delivered: `Plain::Chunk { chunk: [] }` stands in for the parse, so `app` is never `User` and `body` is `None`. My node probe (60 hostile authentic CHUNKs, a third of them aimed at EK(1)) found no delivery, the session still Paired, and every entry consumed. The test edit keeps every safety assertion and adds "nothing output" and "not halted".

### 5. Session record v3

- `codec/cold.rs:rekey` reads a u16 length, then `input.take(len)` (bounds-checked), then `Rekey::decode`, then a role check. `input.end()` refuses trailing bytes.
- `record.rs:decode_inner` implements every S-02 item of rule list §6: the length per phase, the version, the role, e = 0, the phase code, role parity, halt_id outside and inside Halted, the zero tail in Halted, the queue_len, zero and confirmed rules, no queue in EkSending or CtReceiving, exactly `(e, unconfirmed)` in CtSending, otherwise `(e−1, confirmed)`, the conf rules, and emit_index 255.
- A v2 record is refused on the version byte (S-02), as ruling 10 says (`m5_wire::w1_a_version_2...`, `f0_cold_v2_record_is_s02`).
- Byte flips (`probe_flip_every_byte_of_every_record`): 28 committed records covering 13 phase values (all six phases plus Halted with each of the 7 codes), every byte XOR 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80 and 0xFF. That is 104,472 decodes: 21,638 refused and 82,834 accepted. Every accepted record re-encodes to identical bytes and keeps role and phase parity, and a sample of them was driven through every event without a panic. Every truncation and the record plus one byte are refused. No panic.

### 6. R9 on hostile CHUNK and ACK

`machine.rs:header` checks `c.len() >= 6 + 32` and `<= 6 + 249` before it indexes `c[0..6]`. `on_ack` checks `len == 34` before it reads `a[0..2]` and `a[2..]`. `split_at(EK_LEN)` and `split_at(CT_LEN)` act only on objects whose length C-06 fixed. `probe_hostile_chunk_and_ack_bytes` sent 400 inputs × 2 events into each of the 28 states; half of them had a plausible header for e or e−1. There was no panic, and every accepted step's next record decodes. The `cairn-chunk` reassembler applies the same header rules as `header()`, so a set of authentic chunks cannot reach `Internal` and stall completion.

### 7. Liveness

- A lost CHUNK is replaced by rateless emission. A lost T4 ACK is replaced by Late CT(e) → re-ACK, or by T8 (ABS) when the former ek sender proposes. W4 covers this over 20% loss in both directions.
- A reboot mid-epoch: the reassembler is RAM-only, the EK object is rebuilt, and emission resumes from the stored emit_index (W5, m5c1a_power).
- HealingStalled is not present (rule list K7, §16). Liveness depends on user traffic: REFILL counts only this party's own user frames, so a quiet ek receiver can hold an epoch indefinitely. This is a v0.3 §10.5 property and is documented (K7). Not a finding against this slice.

## Findings

### W-1 (Medium): a rekey halt during a tick is not reported and has no test

- **Files:** `crates/cairn-core/src/session/heal.rs:285-315` (`halt_rekey`), `crates/cairn-core/src/session/compose.rs:117-127`, `crates/cairn-core/src/node/carrier.rs:508-532` (`polled`).
- **What happens:** a halting row driven by `poll` (B-05 at DUE with e = 2^64 − 1; B-03 when T6's `encaps_derand` refuses the stored ek) commits Halted and returns `HaltedBy`. `Node::polled` then hits `Err(_) => {}`. No `RePairInPerson` is shown and `report_halt` does not mirror the halt into the table (Q-10), as the frame path does at carrier.rs:155. If `poll_resync` or `poll_statement` released frames in the same poll, `compose.rs:126` drops the error as well. Mutant H8 shows the gap: `halt_rekey` can skip setting the hot halt flag, and no behavioural test fails. Only f0's text scan for `halted = false` catches it, so a differently worded regression would leave the halt out of the hot record unnoticed.
- **Failure scenario:** flash corruption of the stored EkReceived ek. `decode_inner` does not re-run the FIPS 203 §7.2 check. The next tick halts B-03, the user is told nothing until the next boot, and the halt never reaches the user as "possible key compromise: re-pair in person" (§10).
- **Reachability:** no honest or attacker input reaches this, hence not blocking.
- **Fix:** in `polled`, handle `Err(CoreError::HaltedBy(_))` with `report_halt`. In `poll`, surface a rekey `HaltedBy` even when other frames were released. Add two node tests that edit the stored record between boots, as `node_refusals` does: Idle at e = 2^64 − 1 with DUE, and EkReceived with an out-of-range ek. Each should assert `RePairInPerson`, the hot halt flag, and a Halted rekey record.

### W-2 (Medium, test gap): the gates on sealing rekey frames are not pinned (D-BOOT, the resync gate, Paired)

- **Files:** `heal.rs:183-196` (`may_seal_rekey`), `heal.rs:421` (SLOT), `heal.rs:450` (ACK).
- **Evidence:** mutants H5 (drop `!self.boot_owed()`), H14 (`emit_rekey_ack` ignores the gate) and H15 (SLOT ignores the gate) all survive.
- **Failure scenario, if the code regressed:** a node that rebooted mid-epoch seals CHUNK or ACK frames before the peer has acknowledged its post-boot statement. That breaks the owner's ruling D of 2026-11-30, which rule list §11 applies to CHUNK and ACK, and it brings back the "lost boot RESYNC leaves one direction dead" case that D closed.
- **Fix:** two tests. (a) Reboot a node in EkSending (and one that owes a T4 ACK), tick, and assert no CHUNK or ACK until the post-boot statement is acknowledged, then that emission resumes. (b) A capped or closed resync gate means no SLOT frame.

### W-3 (Medium, test gap): a refused rekey commit without a reboot is untested

- **File:** `heal.rs:247-252`.
- **Evidence:** mutant H7 (no `roll_back` on a failed `commit_rekey`) survives, because W5 reboots after every failure. Mutant R2 also survives: the receipt-halt path at `receive.rs:363-365` can skip writing the Halted rekey record (session halted, but A, the seed and the queued key left in the stored cold record) with no test failing.
- **Failure scenario, if the code regressed:** the store refuses the T6 commit with nothing written (1.4a: the store goes on). RAM would then hold CtSending, K_pq and a CT object that are not in the store. Later CT chunks would be sealed from RAM, and after a reboot T6 would run again with a fresh m. That gives two different CT objects under `object_id(e, CT)`, which breaks §11 "one object per identifier for life".
- **Fix:** (a) a session test with a refused (not power-lost) commit at T1, T2, T6 and the T4 ACK, asserting RAM equals the store afterwards. (b) For B-02, B-04 and B-06 reached through `on_frame`, assert that the stored cold record holds a Halted C1a record with zero A, queue and conf.

### W-4 (Medium, hardening, already deferred by the owner): secrets are moved by value, leaving copies on the stack

- **Files:**
  - `rekey/mod.rs:179-190, 203-211`: `Step`, `Queued` and `Body::Seed` hold `SecretBytes` inline. `SecretBytes` is `[u8; N]` with `Drop`.
  - `rekey/kdf.rs:131-148`: `derive` returns its tuple by value.
  - `machine.rs:159, 236-241, 485-490`: secrets are moved into the next state.
  - `heal.rs:140-147`: `Step` is destructured, then `place::put` moves the whole `Rekey`.
  - Pre-existing: `mlkem_impl.rs` `keygen_derand` and `encaps_to` use `(*seed.expose()).into()` temporaries.
- **Why it matters:** each move is a memcpy, and nothing wipes the source. Copies of the seed, A(e+1) and K_pq stay in dead stack frames until they are overwritten. This contradicts "no secret moved by value after derivation". The heap is fine, because the final state lives inside the boxed `SessionState`.
- **Failure scenario:** a later memory disclosure, such as a stack dump on a fault, recovers K_pq or the seed of a completed epoch.
- **Fix (harden later, as the owner's ruling 3 of 2026-12-02 already places zeroizing):** box the secret-bearing fields (`Box<kdf::Auth>`, `Box<Queued>`, `Body::Seed(Box<SecretBytes<64>>)`, and `AbsorbedKey.key` boxed) so that moves copy pointers. Add the C1a state to the conformance heap and stack scan (rule list §16).

### W-5 (Low): refused rekey frames skip the ratchet row, and honest refusals count as invalid plaintexts

- **File:** `receive.rs:332-352`.
- **What happens:** an authentic CHUNK or ACK that the rekey refuses (B-01, C-0x) has its entry erased and committed, and `row` and `advance_recv_epoch` are never applied. Honest B-01s do occur. Several Late CT(e) chunks each make the former ek sender re-send its ACK, and every ACK after the first reaches the peer in Idle(e+1). Reordered chunks of a completed epoch do the same.
- **Effects:** (a) if such a frame is the proposer's first frame under c+1, the proposer's switch to c+1 waits for the next accepted frame, which slightly prolongs the §15 window. (b) `diagnostics.invalid_plaintexts` counts honest traffic.
- **Fix:** rule on whether an authentic, non-delivering rekey refusal should still apply the ratchet row and advance the receive epoch. Either way, count rekey drops separately from M-06.

### W-6 (Low, test gap): cadence, pacing and counters are not pinned

- **Evidence:** mutants H3 (no DUE-count reset at epoch completion), H11 (`heal_requested` never cleared), H12 (no REFILL-count reset), H13 (no `chunk_gap_ms` pacing), H6 (rekey frames skip `note_message_sealed`, so they do not count toward cadence (a) or the resync m) and S2 (counts not restored after an empty send) all survive.
- **Effect:** each mutant changes airtime or duty cycle, for example back-to-back epochs at about 30% more airtime each (council finding 16), or chunks without the 900 ms gap. Nothing catches it.
- **Fix:** extend W3. Assert no EK(e+2) before 200 more user frames, no second REFILL without 200 more frames, consecutive CHUNKs at least `chunk_gap_ms` apart, and that a rekey frame advances `cadence_a`.

### W-7 (Low, test gap): S-02 items pinned only by f0, and one pinned by nothing

- **Evidence:** mutants D2 (CtSending accepts any queued key), D3 (any older confirmed epoch accepted) and D4 (conf accepted outside AwaitEk) survive the cairn-core oracle (`m5c1a_inconsistent_record_fails_load_s02`); only conformance f0 (`f0_cold_braid_parity`, `f0_cold_v3_strict`) kills them. C1 survives both suites: `codec/cold.rs:162`, the check that the C1a record's role equals the session's role, can be removed with no test failing. Failure scenario, if that check regressed: a cold record whose rekey part carries the other role passes the parity check under the wrong role, so the party would act as the wrong ek sender. This needs store corruption.
- **Fix:** add D2 to D4 to `m5c1a_inconsistent_record_fails_load_s02`. Add a cold record whose rekey role differs from the session role to `m5_wire::w1` or `f0_cold_v3_strict`.

### W-8 (Info): the rekey step is computed before the ratchet row and applied after it

- **File:** `receive.rs:332` versus `receive.rs:373-385`.
- **Why it is fragile:** this is correct only because a CHUNK or ACK frame's ratchet row (`RxData`) never pops. If a future row popped on RxData, `step.next` (built from the pre-pop record) would bring back the popped key, and it would be absorbed twice.
- **Fix:** `debug_assert!(!row.pop)` for rekey frames, or compute the rekey step after `apply_ratchet`.

### W-9 (Info): unchanged records are rewritten to flash

`apply_rekey_step` sets `cold_dirty` for every authentic CHUNK, including a non-completing push, C-08 and Late (`heal.rs:147-148`). The cold record (up to 1,659 bytes) is rewritten even when no stored byte changed. This is small next to the hot record's wear, but it belongs to the approved hot-record wear design round. `drive_rekey` already compares the encodings, and the receive path could do the same.

### W-10 (Info): a failing RNG produces a notice on every tick

While the RNG check fails, every tick with DUE pending (Idle) or in EkReceived pushes `ShowError::Braid*RngFailed`. No once-only latch exists, unlike `refusal_shown`.

## Mutation table (45 one-line mutants; sources restored, `git status` clean afterwards)

Killing tests are in crates/cairn-core/tests unless prefixed `f0::` (conformance). "probe" means my scratch probe, which is not in the suite.

| Id | File | Mutant | Result | Killed by / note |
|---|---|---|---|---|
| H1 | session/heal.rs:130 | drop the `absorbed.is_none()` guard in `pop_rekey_key` | equivalent | defensive: unreachable while the ratchet absorbs only confirmed keys at T10 |
| H2 | heal.rs:148 | `cold_dirty = false` after a rekey step | killed | m5_wire::w5_power_loss_at_every_commit_boundary_of_one_epoch |
| H3 | heal.rs:154 | no `user_frames = 0` at epoch completion | survived | W-6 |
| H4 | heal.rs:169 | `>=` → `>` (allowance spent) | killed | m5_wire::w5 |
| H5 | heal.rs:187 | drop `!boot_owed()` from `may_seal_rekey` | survived | W-2 |
| H6 | heal.rs:234 | drop `note_message_sealed()` | survived | W-6 |
| H7 | heal.rs:251 | no `roll_back` on a failed rekey commit | survived | W-3 |
| H8 | heal.rs:299 | `halted = false` in `halt_rekey` | killed (source scan only) | f0::f0_halted_never_cleared (a text scan for `halted = false`); no behavioural test reaches `halt_rekey` (W-1) |
| H9 | heal.rs:354 | `if !sends` (never commit change-only rows) | killed | m5_wire::w2_one_epoch_between_two_sessions_then_absorbed |
| H10 | heal.rs:384 | DUE `>=` → `>` | killed | m5_wire::w3_node_ticks_drive_an_epoch_after_200_user_frames |
| H11 | heal.rs:394 | never clear `heal_requested` | survived | W-6 |
| H12 | heal.rs:398 | no REFILL-count reset | survived | W-6 |
| H13 | heal.rs:420 | no pacing | survived | W-6 |
| H14 | heal.rs:450 | `emit_rekey_ack` ignores the gate | survived | W-2 |
| H15 | heal.rs:421 | SLOT ignores `may_seal_rekey` | survived | W-2 |
| H16 | heal.rs:377 | `poll_rekey` drops the Paired check | survived | partly equivalent (SLOT still gated by `may_seal_rekey`); DUE could commit T1 in Pending, untested |
| R1 | session/receive.rs:382 | never set `rekey_ack` | killed | m5_wire::w2_one_epoch... |
| R2 | receive.rs:363 | halt path skips applying the Halted record | survived | also survives f0; W-3 |
| R3 | receive.rs:347 | refused rekey frame keeps its entry | killed | node_refusals::malformed_chunk_and_ack_frames_deliver_nothing |
| R4 | receive.rs:279 | ACK not routed to the rekey | killed | m5_wire::w2_malformed_chunks_and_acks_deliver_nothing |
| P1 | session/ratchet.rs:250 | `rekey_pop = false` | killed | m5_wire::w2_one_epoch... |
| P2 | ratchet.rs:251 | `if pop` (pop the hook queue too) | equivalent | `cold.queue` is empty outside `test-hooks` |
| P3 | ratchet.rs:207 | invert `proposes` | killed | m5_wire::w5 |
| C1 | codec/cold.rs:162 | skip the rekey role check | survived | also survives f0; W-7 |
| S1 | session/send.rs:152 | no `note_user_frame` | killed | m5_wire::w3 |
| S2 | send.rs:158 | no count restore on an empty send | survived | W-6 |
| S3 | session/compose.rs:117 | `poll` never runs the rekey | killed | m5_wire::w2_one_epoch... |
| D1 | rekey/record.rs:173 | skip role parity | killed | m5c1a_routing::m5c1a_inconsistent_record_fails_load_s02 |
| D2 | record.rs:197 | CtSending accepts any queued key | killed | f0::f0_cold_braid_parity (survives the cairn-core oracle) |
| D3 | record.rs:199 | any older confirmed epoch accepted | killed | f0::f0_cold_v3_strict (survives the cairn-core oracle) |
| D4 | record.rs:211 | conf accepted outside AwaitEk | killed | f0::f0_cold_braid_parity, f0::f0_cold_v3_strict (survives the cairn-core oracle) |
| D5 | record.rs:216 | emit_index 255 accepted | killed | m5c1a_routing::m5c1a_inconsistent_record_fails_load_s02 |
| D6 | record.rs:152 | Halted tail checked only to byte 76 | killed (probe only) | zz_review_probe::probe_flip_every_byte_of_every_record |
| D7 | record.rs:179 | empty-queue zero check only to byte 86 | killed (probe only) | zz_review_probe::probe_flip_every_byte_of_every_record |
| X1 | rekey/machine.rs:335 | drop `e > 1` (wrapping e−1) | survived (also f0) | at e = 1 a CT chunk with field 0 in EkReceived(1) becomes Late instead of B-01; no state change either way |
| X2 | machine.rs:508 | ACK id not checked | killed | m5c1a_routing::m5c1a_stale_or_foreign_ack_does_not_confirm |
| X3 | machine.rs:462 | drop the R-05 backstop | equivalent | decode forbids a queue in EkSending and CtReceiving, and T1 waits |
| X4 | machine.rs:210 | T6 does not wait on a queued key | killed | m5c1a_queue::m5c1a_ek_receiver_does_not_encapsulate_while_a_key_is_queued |
| X5 | machine.rs:526 | T7 does not confirm | killed | m5c1a_routing::m5c1a_duplicate_conf_after_completion_is_b01_never_verified |
| X6 | machine.rs:564 | no T8 (ABS) branch | killed | m5c1a_queue::m5c1a_abs_confirms_the_single_key_and_stops_ct |
| X7 | machine.rs:543 | T10 pops an unconfirmed key | killed | m5c1a_queue::m5c1a_propose_never_absorbs_an_unconfirmed_key |
| X8 | machine.rs:491 | T4 stores no CONF | killed | m5c1a_routing::m5c1a_late_ct_after_reboot_resends_the_stored_conf_without_verifying |
| X9 | machine.rs:396 | drop C-07 | equivalent | only one object id can be pushed per phase, and RAM is reset on every move |
| X10 | machine.rs:284 | drop the 32-byte payload minimum | killed | m5c1a_routing::m5c1a_chunk_header_rows_c01_to_c06_change_nothing |
| X11 | machine.rs:244 | T6 `emit_index = 0` | killed | m5c1a_epochs::m5c1a_lossless_epoch_uses_twelve_data_chunks_on_meshtastic |

**Counts: 45 mutants. 27 killed: 21 by the existing cairn-core tests, 3 only by conformance f0 (D2, D3, D4), 1 only by an f0 source scan (H8), 2 only by my probe (D6, D7). 4 equivalent (H1, P2, X3, X9). 14 survived (H3, H5, H6, H7, H11, H12, H13, H14, H15, H16, R2, C1, S2, X1).** Every survivor is in session wiring or record cross-checks, not in the machine's routing or key schedule. Every machine-level mutant in the rekey routing, queue and transitions was killed by the m5c1a oracle.

## Cleanup

The worktree's `target/` and `conformance/target/` were deleted and the worktree removed (`git worktree remove`). The reviewer's probe files existed only in that worktree.
