# Cairn wire specification v0.4, draft: the post-quantum rekey C1a (replaces §10)

**Status: DRAFT, not frozen. AI-written on 2026-11-30 by the chair of the LLM council; no human review, no cryptographer has seen it. Nothing here is a security claim.** It is the buildable rule list for milestone M5, adopted by the council's ruling on Q5 (`stages/00_design/output/council_2026-11-30.md`) under the owner's ruling 3 of 2026-11-30 (`stages/00_design/output/decisions.md`). It replaces the ML-KEM Braid of the frozen §10 (`docs/spec/cairn-wire-v0.3.md`, SHA-256 `24c5da1cfc63bf0143a427385de54cbe8d01ad7e75f95f7a19009cc9de11a894`), which is not edited. The M5 oracle `crates/cairn-core/tests/m5c1a_*.rs` tests this file; the stub it compiles against is `crates/cairn-core/src/rekey/`.

"v0.3 §N" cites the frozen file. Everything not named here (frames §7, the classical ratchet §9, the chunk header §11, the store §8, failure rows outside this file) is unchanged.

## 1. What changes against v0.3 §10

- Two objects instead of four: the ek sender sends a standard FIPS 203 ML-KEM-768 encapsulation key with a MAC; the ek receiver sends back a standard ciphertext with a MAC. Standard `KeyGen`, `Encaps`, `Decaps` (RustCrypto `ml-kem`, already a dependency through X-Wing); the incremental interface and `libcrux-ml-kem` are not used.
- The Braid's authenticator is kept (`Update`, an HMAC per object) with new labels, so no Braid MAC verifies as a C1a MAC.
- `K_pq` is bound to SHA-256(ek), SHA-256(ct) and the epoch; a separate key `K_auth` feeds the authenticator.
- The ciphertext MAC is keyed with the authenticator already updated by the decapsulated key (explicit key confirmation; ML-KEM's implicit rejection becomes a halt).
- The ek receiver's confirmation is a MAC (`CONF`) inside the ACK, not a bare ACK under chain keys.
- The absorb queue holds at most one key (capacity one).
- The role is a function of the epoch, never stored.
- The ek sender stores its decapsulation key as the 64-byte FIPS 203 seed.
- The FIPS 203 §7.2 encapsulation-key check runs before encapsulation and halts on failure.

## 2. Constants

| Name | Value | Source |
|---|---|---|
| `EK_LEN` | 1184 | FIPS 203, Table 3, ML-KEM-768 encapsulation key |
| `DK_LEN` (not stored; for reference) | 2400 | FIPS 203, Table 3, ML-KEM-768 decapsulation key |
| `CT_LEN` | 1088 | FIPS 203, Table 3, ML-KEM-768 ciphertext |
| `SS_LEN` | 32 | FIPS 203, Table 3, shared secret |
| `SEED_LEN` | 64 | FIPS 203 key generation seed `d ‖ z` (two 32-byte values; §3.3 permits storing the seed instead of the expanded key) |
| `MAC_LEN` | 32 | HMAC-SHA-256 output (as v0.3 §10.1, MAC_SIZE 32) |
| `EK_OBJECT_LEN` | 1216 = 1184 + 32 | this file, §3 |
| `CT_OBJECT_LEN` | 1120 = 1088 + 32 | this file, §3 |
| `ACK_LEN` | 34 = 2 + 32 | this file, §3 |
| `PI` | `cairn/v1/rekey_mlkem768_hmac-sha256` | this file, §4 |

FIPS 203: <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf>, SHA-256 of the PDF `fe1f12f32a7e44ec9fdebbf400cda843a40b506dee676725234dc6f7923b6cac`, as recorded in `crates/cairn-primitives/tests/vectors/SOURCE.md` ("Sizes quoted from primary documents"; the post-quantum council member re-fetched the PDF on 2026-11-30 and found the same hash and the same Table 3 row). In code the sizes come from the `ml-kem` crate's type-level constants (`cairn_primitives::mlkem768::{PK_LEN, CT_LEN, KEYGEN_SEED_LEN}`), and the oracle asserts that they equal this table.

## 3. Objects and frames

#### Frame: rekey EK object

| Field | Bytes | Description |
|---|---|---|
| ek | 1184 | ML-KEM-768 encapsulation key of epoch e, FIPS 203 byte order |
| mac | 32 | `MAC_ek(e)` (§4) |

Total: 1216

#### Frame: rekey CT object

| Field | Bytes | Description |
|---|---|---|
| ct | 1088 | ML-KEM-768 ciphertext to that ek |
| mac | 32 | `MAC_ct(e)` (§4), keyed by the updated authenticator |

Total: 1120

#### Frame: rekey ACK plaintext (replaces v0.3 "Frame: ACK plaintext" for full sessions)

| Field | Bytes | Description |
|---|---|---|
| object_id | 2 | u16 big-endian, `object_id(e, CT)` of the CT object being confirmed |
| conf | 32 | `CONF(e)` (§4) |

Total: 34

- **Object identifier.** `object_id(e, kind) = (e mod 2^14) · 4 + kind`, kind 0 = EK, 1 = CT. Kinds 2 and 3 are invalid (C-06). Only epochs e and e − 1 are ever live (§5), so 14 bits are unambiguous; the receiver maps the field back to the full epoch e or e − 1 and to nothing else (§7).
- **CHUNK frames** carry the objects with the unchanged v0.3 §11 header (object_id 2, k 1, index 1, object_len 2). `object_len` must be 1216 for kind 0 and 1120 for kind 1, and `k` must equal `ceil(object_len / payload)` where `payload` is the chunk's payload length (v0.3 §11 "Braid object checks", with the new lengths); otherwise C-06.
- **ACK frames** carry only the rekey ACK above. The EK object has no ACK: the first accepted CT chunk is its acknowledgement. An ACK plaintext of any length other than 34, or naming kind 0, is B-01.
- On air (v0.3 §7.1, 21 bytes of overhead): an ACK frame is 55 bytes (v0.3: 23).

## 4. Key schedule

HKDF-SHA-256 (RFC 5869) and HMAC-SHA-256. `u64(e)` is 8 bytes big-endian. `H` is SHA-256. `‖` is concatenation. All labels start with `PI`; the suffixes are `:auth-update`, `:ek`, `:key`, `:auth-input`, `:ct`, `:confirm`, none a prefix of another, and none of them appears in the v0.3 §3 registry (the v0.3 Braid label is `cairn/v1/braid_mlkem768_hmac-sha256`, a different string).

```
A = (root, mac)                                   two 32-byte keys

Update(A, e, k):
  okm      = HKDF-Expand(HKDF-Extract(salt = A.root, IKM = k), PI ‖ ":auth-update" ‖ u64(e), 64)
  return (root = okm[0..32], mac = okm[32..64])

A(1)       = Update((root = 0^32, mac = 0^32), 1, B_init)          B_init of v0.3 §6.3, consumed

MAC_ek(e)  = HMAC(A(e).mac,   PI ‖ ":ek"      ‖ u64(e) ‖ ek)

prk        = HKDF-Extract(salt = 0^32, IKM = ss)
K_pq(e)    = HKDF-Expand(prk, PI ‖ ":key"        ‖ u64(e) ‖ H(ek) ‖ H(ct), 32)
K_auth(e)  = HKDF-Expand(prk, PI ‖ ":auth-input" ‖ u64(e) ‖ H(ek) ‖ H(ct), 32)
A(e+1)     = Update(A(e), e, K_auth(e))

MAC_ct(e)  = HMAC(A(e+1).mac, PI ‖ ":ct"      ‖ u64(e) ‖ ct)       the UPDATED authenticator
CONF(e)    = HMAC(A(e+1).mac, PI ‖ ":confirm" ‖ u64(e) ‖ H(ct))
```

- Under the key `A(e+1).mac` three kinds of message are MACed: `:ct` of epoch e, `:confirm` of epoch e and `:ek` of epoch e + 1. The suffixes are prefix-free, so no message of one kind parses as another.
- Independent known-answer values for fixed inputs: `scripts/m5c1a_kat.py` (Python standard library only; its HKDF matches the three RFC 5869 cases in `crates/cairn-primitives/tests/vectors/hkdf_sha256_rfc5869.json`), pinned in `crates/cairn-core/tests/m5c1a_kdf.rs`.
- **What the root key absorbs, and when.** Unchanged from v0.3 §9.1 except for the key: the classical step c+1 whose proposal has `absorb = 0x01` absorbs the queued key as the component `("braid", K_pq(e_abs), "", "")` with `ctx = u32(c+1) ‖ u64(e_abs)`. The component name stays `"braid"` so that the built §9 step is unchanged (council ruling; a rename is cosmetic and is left to the v0.4 text). ek and ct are already bound inside `K_pq`. `RK_c` absorbs nothing at any other time. `K_auth` is never absorbed and never leaves the authenticator. `K_pq(e)` is erased in the commit that pops it.

## 5. Epochs and roles

- The rekey epoch e is a u64, starting at 1 for both parties at session creation.
- **Role.** The ek sender of epoch e is I when e is odd and R when e is even. A party computes its role for e from e and its own pairing role; no role flag is stored (M5-F1).
- A party is in exactly one of six phases (§6). The ek sender of e moves Idle(e) → EkSending(e) → CtReceiving(e) → AwaitEk(e+1). The ek receiver of e moves AwaitEk(e) → EkReceived(e) → CtSending(e) → Idle(e+1). So after each completed epoch the two parties swap roles.
- **Epoch limit.** e = 2^64 − 1 is never started: DUE at that epoch, and an EK object of that epoch completing at the ek receiver, halt with B-05 before any draw.
- At most one rekey epoch is in flight. Only objects of e and e − 1 can be live.

## 6. State

#### Phases

| Code | Phase | Role for e | Holds |
|---|---|---|---|
| 0x00 | Idle(e) | ek sender | nothing secret but A |
| 0x01 | EkSending(e) | ek sender | seed `d ‖ z` of epoch e; emits EK(e) |
| 0x02 | CtReceiving(e) | ek sender | the seed; EK emission stopped |
| 0x03 | AwaitEk(e) | ek receiver | `CONF(e−1)` if this party was the ek sender of e − 1 |
| 0x04 | EkReceived(e) | ek receiver | ek of epoch e (verified) |
| 0x05 | CtSending(e) | ek receiver | the CT object of e; emits it; `K_pq(e)` queued unconfirmed |
| 0x06 | Halted | either | nothing |

Initial state: I in Idle(1), R in AwaitEk(1), each with `A(1)`; `B_init` is consumed by value and erased in the commit that stores this state.

#### Frame: rekey cold record (inside the session's cold record, v0.3 §8)

| Field | Bytes | Description |
|---|---|---|
| version | 1 | 0x01 |
| role | 1 | pairing role: 0x00 I, 0x01 R |
| epoch | 8 | e, u64 big-endian, at least 1 |
| phase | 1 | phase code, table above |
| halt_id | 1 | 0x00 unless Halted; then the code of the first halting row (§10) |
| auth_root | 32 | A.root |
| auth_mac | 32 | A.mac |
| queue_len | 1 | 0x00 or 0x01 |
| queue_epoch | 8 | u64 big-endian epoch of the queued key; zero when empty |
| queue_confirmed | 1 | 0x00 or 0x01; zero when empty |
| queue_key | 32 | the queued `K_pq`; zero when empty |
| conf_present | 1 | 0x00 or 0x01 |
| conf | 32 | `CONF(e−1)`; zero when absent |
| allowance_used | 2 | u16 big-endian: chunks of the current object sent since its emission started or was refilled |
| emit_index | 1 | the next chunk index to send, 0 to 254 |
| body | 0 | variable: EkSending and CtReceiving: the 64-byte seed; EkReceived: ek (1184); CtSending: the CT object (1120); other phases: empty |

Total: 154

A record is **inconsistent** (S-02) when: its length is not 154 plus the body length of its phase; the version is not 0x01; the role is above 0x01; e = 0; the phase code is above 0x06; the phase does not match the role for e (Idle, EkSending, CtReceiving need this party to be the ek sender of e; AwaitEk, EkReceived, CtSending need the other); halt_id is non-zero outside Halted, or not a listed code in Halted; Halted with any non-zero byte after halt_id; queue_len above 0x01, or a non-zero queue field with queue_len 0x00, or queue_confirmed above 0x01; EkSending or CtReceiving with a queued key; CtSending without exactly (e, unconfirmed) queued; any other phase with a queued key that is not (e − 1, confirmed); conf_present above 0x01, conf non-zero while absent, or conf present outside AwaitEk; emit_index 255.

The reassembler (v0.3 §11) is RAM only: one per session, `max_objects = 2`, empty after every load.

## 7. Routing before verification (closes M5-F3, M5-F4, M5-F5)

Every CHUNK first passes C-01 to C-04 and C-06 on its header alone. Then **one classifier** maps (phase, kind, epoch field) to exactly one class, from the persisted state only (never from the reassembler's in-memory completed set, v0.3 §11 item 5). The epoch field matches e if it equals e mod 2^14, e − 1 if it equals (e − 1) mod 2^14 and e > 1, and otherwise nothing.

| Phase | Chunk of | Class | Effect |
|---|---|---|---|
| EkSending(e) | CT(e) | C or C* | the first accepted chunk stops EK emission (→ CtReceiving); push |
| CtReceiving(e) | CT(e) | C or C* | push |
| AwaitEk(e) | EK(e) | C or C* | push |
| AwaitEk(e) | CT(e−1), conf present | Late | re-send the stored ACK `object_id(e−1, CT) ‖ CONF(e−1)`; no push; no state change (C-08) |
| EkReceived(e), CtSending(e) | EK(e) | Late | no effect (C-08); the CT chunks this party sends are the acknowledgement |
| EkReceived(e) | CT(e−1) | Late | no effect (C-08) |
| any other | any | Other | **B-01**: dropped, entry consumed, nothing pushed, no MAC or hash computed, state unchanged |

A chunk classified C or C* is pushed to the reassembler, which applies C-05 and C-07; a rejected push changes no state (M5-F6). A chunk whose index the pending object already holds is C-08: accepted without effect, state unchanged. Only a complete object (C*) reaches a MAC check, and only in the phase that expects it.

Every ACK: length 34 and kind CT, else B-01. Then:

| Phase | ACK object_id | Effect |
|---|---|---|
| CtSending(e) | `object_id(e, CT)` | verify `CONF(e)` under the stored A (which is A(e+1)): pass → §8 row T7; fail → **halt B-06** |
| any other, or any other object_id | | **B-01**, no MAC computed (a duplicate CONF after the epoch completed, or after a reboot, is dropped, never verified) |

## 8. Transitions

Events: **DUE** (a condition the session evaluates, not a pulse: 200 frames carrying a user body sent since this party's last completed epoch, or a user request, v0.3 §10.5), **SLOT** (the session may seal a message-chain frame and offers a chunk slot), **REFILL** (200 more user-body frames sent since the allowance ran out), **CHUNK**, **ACK**, **PROPOSE** (this party is about to make a §9 proposal), **PEER_ABSORB** (this party accepted a peer proposal with `absorb = 0x01`). Each row that changes the record commits it before any frame it produces is released and before a key is handed to the ratchet.

| # | Phase | Event | Guard (in this order; the first failure decides) | Action, one commit | Next |
|---|---|---|---|---|---|
| T1 | Idle(e) | DUE | e < 2^64 − 1 else halt B-05; queue empty else nothing (DUE stays pending); RNG passes else ShowError, nothing else | draw seed (64); `KeyGen_internal(d, z)`; EK object = ek ‖ MAC_ek(e); store seed; allowance_used = 0; emit_index = 0 | EkSending(e) |
| T2 | EkSending(e) | SLOT | allowance left | emit EK chunk at emit_index (data 0..k−1, parity k..254, then 0); emit_index += 1 mod 255; allowance_used += 1 | same |
| T3 | EkSending(e) | first accepted CT(e) chunk | | stop EK; push | CtReceiving(e) |
| T4 | EkSending(e) or CtReceiving(e) | CT(e) completes | queue empty else halt R-05; then `Decaps(dk(seed), ct)` (ct length is fixed by C-06, the FIPS 203 §7.3 type check); derive K_pq, K_auth, A(e+1) into temporaries; verify MAC_ct under A(e+1), fail → halt B-04 | A := A(e+1); queue (e, K_pq, confirmed); erase seed and ss; store CONF(e) as conf; e := e + 1; then send ACK `object_id(e_old, CT) ‖ CONF(e_old)` | AwaitEk(e+1) |
| T5 | AwaitEk(e) | EK(e) completes | e < 2^64 − 1 else halt B-05; MAC_ek under A(e), fail → halt B-02; FIPS 203 §7.2 check of ek (type and modulus), fail → halt B-03 | store ek; erase conf | EkReceived(e) |
| T6 | EkReceived(e) | SLOT | queue empty else nothing (no draw, no allowance used); RNG passes else ShowError, nothing else | draw m (32); `Encaps(ek, m)` → (ss, ct); derive K_pq, K_auth, A(e+1), MAC_ct; A := A(e+1); queue (e, K_pq, unconfirmed); store CT object; erase ss, m and ek; allowance_used = 1; emit_index = 1; then send CT chunk 0 | CtSending(e) |
| T6b | CtSending(e) | SLOT | allowance left | emit the next CT chunk as T2 | same |
| T7 | CtSending(e) | ACK of `object_id(e, CT)` with valid CONF(e) | | queue entry confirmed; erase the CT object; e := e + 1 | Idle(e+1) |
| T8 | CtSending(e) | PEER_ABSORB | (the queued key is K_pq(e)) | pop it and hand it to the ratchet; erase the CT object; e := e + 1 (ABS(e)) | Idle(e+1) |
| T9 | any but CtSending, Halted | PEER_ABSORB | queue non-empty else halt R-02 (v0.3 §9.2) | pop the key and hand it to the ratchet | same |
| T10 | any but Halted | PROPOSE | queue holds a confirmed key | pop it and hand it to the ratchet with `absorb = 0x01`; otherwise `absorb = 0x00` and nothing changes | same |
| T11 | EkSending, CtSending | REFILL | allowance used up | allowance_used = 0 | same |
| T12 | Halted | any | | rejected; nothing sent | Halted |

- SLOT, DUE, REFILL in a phase with no row: nothing.
- **T13, OVERDUE (added 2026-12-19; AI-written, no human review, not a security claim; council page §4, findings 3 and 9).** Event **OVERDUE(periods, seen)**: `periods` is the number of whole DUE periods (200 user-body frames each) this party has sent since its epoch last advanced, and `seen` the count the session reported last (zero after a boot or an epoch advance). In any phase but Halted, when a multiple of 3 lies in `(seen, periods]` the row emits `Effect::HealingStalled` once; otherwise nothing. It commits nothing, draws nothing and sends nothing; in Halted it is rejected as T12. The count is not in the §6 record (still 154 bytes): the session already commits its user-frame count with every user frame and resets it when the epoch advances, which differs from the council's proposal of a counter in the record. The node shows `Status::HealingStalled` for the peer, at 600, 1,200, ... user frames without a completed epoch, and once more after a boot past the threshold. Limits: the threshold 3 is the council's proposal, not sized against the R7 budget; the count is of this party's own user frames, so a party that sends nothing shows nothing, and a party whose quiet peer is the ek sender shows it with no fault present; it is not authenticated and names no cause; it does not see the substitution of K1 and K2, where both sides complete. Oracle: `crates/cairn-core/tests/m5c1a_round2.rs`, `m5_wire.rs` (`w6_*`).
- **Capacity one.** T1 and T6 wait while the queue holds a key; T4 halts R-05 if it would append a second (unreachable by honest inputs; a backstop). With one key at most, "absorb the oldest" (v0.3 §9.1) names the only key, and ABS(e) (T8) is unambiguous.
- **Encapsulation-key check before encapsulation.** T5 runs the FIPS 203 §7.2 check when the EK object completes, before any randomness is drawn and before the T6 encapsulation (FIPS 203 §7.2: Encaps "shall not be run with an encapsulation key that has not been checked").
- **Deliver nothing on failure.** A rejected event (B-01, C-01 to C-08, ShowError) changes no byte of the record; the frame's entry was already consumed by the frame layer. A halting row commits Halted (§10) and nothing else.

## 9. The absorb queue and the classical step

- Each party holds at most one rekey key, tagged with its epoch and a confirmed bit.
- Confirmed: for the ek sender at T4 (MAC_ct verified under the updated authenticator); for the ek receiver at T7 (CONF verified) or T8 (ABS).
- The §9.1 cadence (b) "oldest unabsorbed key confirmed" now reads "the queued key is confirmed". The proposer pops at proposal time (T10); the receiver pops when it accepts (T8, T9). Both pops happen at the same step of the total order, as in v0.3. T8, T9 and T10 **replace** the v0.3 §9.2 pop ("if absorb = 1 pop the queue" and the receiver's pop on accept); they are not an additional pop. An implementation that wires both would pop twice and halt R-02 on an honest absorb (council round 2, R2-7).
- A forged `absorb = 0x00` (only a holder of chain keys can forge it) leaves one party holding the key; that party then cannot start or answer a new epoch (T1, T6 wait), and in the rekey machine its own next absorbing proposal meets an empty queue at the peer: R-02. This is a backstop, not detection (council round 2, R2-3): the forged flag already split the classical step (the receiver computed `S_(c+1)` without the key, v0.3 §9.1), so that later proposal reaches the peer only if it still crosses the split chains, and an attacker who rewrites every proposal meets no halt. See §17 K3.

## 10. Failure behaviour

| Id | Code | Condition | Action |
|---|---|---|---|
| B-01 | – | CHUNK or ACK classified Other (§7); ACK not 34 bytes or of kind EK | Drop; entry consumed; state unchanged; no MAC or hash computed |
| B-02 | 0x02 | MAC_ek fails (T5) | Halt |
| B-03 | 0x03 | ek fails the FIPS 203 §7.2 check (T5, after B-02 passed) | Halt; no randomness drawn |
| B-04 | 0x04 | MAC_ct fails under the updated authenticator (T4) | Halt; the temporary A(e+1) is discarded |
| B-05 | 0x05 | an epoch would start or complete at e = 2^64 − 1 (T1, T5) | Halt |
| B-06 | 0x06 | CONF(e) fails in CtSending(e) (new row) | Halt |
| R-02 | 0x12 | PEER_ABSORB with an empty queue (v0.3 §9.2) | Halt |
| R-05 | 0x15 | an append to a queue that already holds a key (backstop) | Halt |
| C-01 to C-08 | – | v0.3 §11 rows; C-06 with this file's lengths and kinds | As v0.3 |
| S-02 | – | the rekey cold record is inconsistent (§6) | As v0.3 (session lost) |

**Halt.** One function: it records the first id; erases the seed, ek, the CT object, A, the queued key and conf; discards the reassembler; commits Halted before anything else happens. No frame is sent afterwards; every later event is rejected with the first id. Every halting path goes through it (M5-F13). The user is told "possible key compromise: re-pair in person", distinct from an internal error (council Q5 (c)).

**Order at a transition that appends a key or increments e** (R7-35, unchanged in spirit): B-05, then R-05, then the row's own guard.

## 11. Power loss, reboot and resync

- **Commit boundaries of one epoch** (each is one store commit; a power cut leaves exactly the record before or after it): T1 (seed stored), each T2/T6b emission (emit_index and allowance, in the same commit as the CHUNK frame's entry), T3, T4, T5, T6, T7 or T8, T10 or T9, and a halt.
- **Commit before release.** The seed is in the record before the first EK chunk leaves; the CT object, A(e+1) and the queued key are in the record before the first CT chunk leaves; A(e+1), the confirmed key and CONF(e) are in the record before the ACK leaves. A frame produced by a row is lost if power fails after the commit and before release; nothing else is lost.
- **One object per identifier for life.** The EK object is a function of the stored seed and A(e); the CT object is stored. Re-emission after any reboot is byte-identical, so the peer never receives chunks of two different objects under one identifier.
- **Recovery.** A lost EK or CT chunk is replaced by rateless emission. A lost CONF ACK is replaced by T-Late: the ek receiver keeps sending CT(e) chunks, which reach the former ek sender in AwaitEk(e+1) as Late(CT, e) and make it re-send the stored ACK byte-identically. A lost absorbing proposal is repeated by v0.3 §9.1.
- **Reboot.** The reassembler is empty after a load (v0.3 §11 item 5); routing is by the persisted phase, so a duplicate EK or CONF after a reboot is Late or B-01, never verified (council finding 4; M5 review e16).
- **Resync and the boot gate.** CHUNK and ACK frames are message-chain frames: they use entries of the current sending chain, count toward the send cap (v0.3 §7.6) and obey the owner's ruling D of 2026-11-30 (no message-chain frame after a boot until the peer has acknowledged a statement made after that boot; `docs/spec-drafts/v0.4/capabilities.md`). The session offers SLOT, and sends a T4 or Late ACK, only when it may seal a message-chain frame; otherwise the rekey row waits, and its committed state already holds what it would send. A RESYNC never carries rekey content, and the rekey epoch is independent of the classical epoch and of resync blocks.

## 12. Chunking under the R7 budget

Payload length `min(P, max(32, object_len))` = P on every profile (both objects exceed 249 bytes). Recomputed with the frozen v0.3 §10.5 formula and allowance rule (`scripts/m5c1a_budget.py`, which reproduces the frozen Braid table exactly when given its K_A and K_B):

| Profile | P | k: EK, CT | K | 20% loss: R7 budget n, P(n), P(n−1) | 20%: allowances n_A + n_B, product | 40% loss: n, P(n), P(n−1) | 40%: n_A + n_B, product |
|---|---|---|---|---|---|---|---|
| Meshtastic | 206 | 6, 6 | 12 | 19, 0.9767, 0.9487 | 10 + 11 = 21, 0.9559 | 27, 0.9663, 0.9482 | 16 + 16 = 32, 0.9621 |
| Meshtastic, PKC overhead inside | 194 | 7, 6 | 13 | 20, 0.9679, 0.9324 | 12 + 11 = 23, 0.9692 | 28, 0.9501, 0.9257 | 17 + 17 = 34, 0.9550 |
| MeshCore | 155 | 8, 8 | 16 | 24, 0.9638, 0.9285 | 13 + 14 = 27, 0.9587 | 34, 0.9556, 0.9355 | 20 + 20 = 40, 0.9584 |
| Reticulum, fast link, QR or text | 249 | 5, 5 | 10 | 16, 0.9733, 0.9389 | 9 + 9 = 18, 0.9612 | 23, 0.9651, 0.9449 | 13 + 14 = 27, 0.9510 |

n_A is the ek sender's allowance and n_B the ek receiver's. With K_A = K_B the tie between 10 + 11 and 11 + 10 has equal products; the ek receiver takes the larger (its first chunk is sent at T6). Same assumptions as v0.3 (independent loss, instant lossless ACKs); burst loss and ACK loss need more. ACK frames do not count against the allowance (v0.3 §10.5). Refill as v0.3 §10.5.

## 13. Airtime

From the v0.4 simplification proposal (`docs/spec/proposals/v0.4-simplification.md`, C1a column, computed with `cairn-airtime`, Long Fast SF11/250 kHz, 16-byte carrier header): 40.2 s at the 20% budget and 57.1 s at the 40% budget per epoch per hop, every chunk charged as a 233-byte frame; 25.4 s with no loss. One epoch moves 2,336 bytes of objects (v0.3 Braid: 2,368). The ACK frame grows from 23 to 55 bytes; by the same proposal's table its airtime lies between the 20-byte and the 40-byte DATA frames (681 and 804 ms; not recomputed for 55 bytes). At the 200-frame cadence this is about 30% more airtime per hop (council finding 16); every relay of a flooding mesh spends it again.

## 14. The five critical findings of the M5 review

| Finding (`stages/03_verify/output/m5_braid_review.md`) | Closed by | Oracle |
|---|---|---|
| M5-F1 roles never alternate | §5: role = f(e parity, pairing role), never stored; S-02 for a record whose phase belongs to the wrong role | `m5c1a_epochs.rs` (four epochs, roles I, R, I, R), `m5c1a_routing.rs` (inconsistent record) |
| M5-F2 only data chunks sent | §8 T2/T6b: data, parity, wrap after 254, stopped only by T3/T7/T8 and the allowance | `m5c1a_chunks.rs` |
| M5-F3 chunks pushed whatever the epoch, kind or state | §7: one classifier before any push; Other is B-01 with no push and no MAC | `m5c1a_routing.rs` |
| M5-F4 a stale ACK confirms | §7: an ACK counts only as CONF of `object_id(e, CT)` in CtSending(e) with a valid MAC; anything else B-01; a bad CONF halts B-06 | `m5c1a_routing.rs` |
| M5-F5 no re-ACK, no ABS | §7 Late(CT, e−1) re-sends the stored CONF byte-identically; §8 T8 is ABS(e) | `m5c1a_power.rs`, `m5c1a_queue.rs` |

The important findings are closed as well: F6 (T3 on the first accepted chunk of any index, after validation), F7 (B-05), F8 (T6 at SLOT, ShowError, retry), F9 (capacity one), F10 (payload rule), F11 (`B_init` by value), F12 (two objects, unexpected chunks take no slot), F13 (one halt function), F14 (§6 record, §11 commits).

## 15. The proposer keeps sending under the old epoch after completion (council finding 1)

**Not fixed in this rule list; stated instead.** After an epoch completes and is confirmed, the turn holder proposes c+1 absorbing the key, but by v0.3 §9.1 "Repetition" keeps sending under epoch c until a frame of c+1 reaches it. An attacker who copied the state before the epoch began and only drops the peer-to-proposer direction can read the proposer's frames under c up to the send cap (about 7,680 frames). v0.3's H1a/H1b remain true as worded (they ask about the absorbing epoch's entries), but a user reading "healing completed" would expect otherwise.

Why not here: the fix belongs to §9, not to the rekey. The direction the council recorded is to let a party holding a confirmed key move its own sending chain at once to a chain stepped by `K_pq(e)` (derived from the current epoch secret and the key, which both parties hold without the proposal), with the peer keeping tags for both chains until the first frame on the stepped chain arrives. That changes the built and reviewed classical ratchet (M4) and its frozen oracle, and it needs a model query first (council ranked list, finding 1). C1a neither causes nor worsens the gap. Council round 2 (R2-6) widened the gate: the fix also touches the §7.6 send cap, blocks and RESYNC, the §7.4 tag tables (the peer holds tags for two chains), the skipped-key cap and M2 across an abandoned chain; before any v0.4 text it needs the secrecy query, an authentication query, a §7.6 reconciliation, and a check against the substitution attacker of §17 K2, against whom it must not be argued as healing. Until v0.4 settles it, `docs/pq-claims.md` P5 states the limit.

## 16. Not covered

- The merged model (`rekey_auth.pv` in the `healing_queue.pv` shape, two epochs, the queue) and the new queries L3r and L4 (council section 3).
- ACVP decapsulation vectors with modified ciphertexts driven through this machine (implicit rejection reaching B-04): the primitive-level ACVP tests exist in `cairn-primitives`; the machine-level test is listed as harden later in the oracle.
- Heap and stack scans of the seed, ss, m and the old authenticator (the conformance heap-scan idiom needs `unsafe` and lives outside the workspace); the oracle checks the stored record instead.
- The session wiring (sealing, the boot gate, the cadence counter): M5's build step.
- Diagnostics: a "healing stalled" indicator after repeated refills (council finding 9). *(2026-12-19, AI-written: built as §8 T13, counted in DUE periods, not refills.)*

## 17. Known limits

Matches `docs/pq-claims.md` P5, P5i, P5a and P9 (council round 2, 2026-11-30; AI rulings, no human review). None of these is fixed by this rule list.

- **K1. A full state copy is not healed against while it stays on the path.** A copy taken while its chain keys still open frames holds A(e) and the chain keys of both directions, so it reads the EK object and can act as the ek receiver: the ek sender accepts a key the honest receiver never made, for any MAC keying (`S_NEW_PUB` false, `model/proposals/results.txt`; the oracle pins it in `m5c1a_full_copy_attacker_ct_is_accepted_as_p5i_says`). L4 (true) assumes the attacker holds A(e) and **cannot read ek**; L3r (true) assumes chain keys only. Neither covers a full copy. As with ratchets generally, healing needs one exchange the attacker leaves unmodified.
- **K2. The split is not detected.** By hand, not modelled (R2-2, R2-4): the copy holder can act as the ek receiver toward one party and the ek sender toward the other, so each side's MAC_ek, MAC_ct and CONF verify and each queues a different key the attacker knows. T8's guard checks the epoch, not the key bytes, so a forged `absorb = 0x01` pops the receiver's own key with both queues non-empty: no R-02. Classically, the absorbing step's fresh X25519 still hides `S_(c+1)` from an attacker who leaves the proposals unchanged; a quantum attacker computes both sides and can relay while on path. After it leaves the session does not heal; it stops working (frames under the split epochs do not open; a later rekey fails MAC_ek, B-02).
- **K3. A forged absorb flag is not detected by the session** (R2-3). §9's R-02 is a backstop of the rekey machine; a stripped flag splits the classical step at once, and an attacker who rewrites every proposal meets no halt.
- **K4. What CONF shows.** CONF(e) is keyed by A(e+1).mac, which anyone who knows ss can derive: it shows that some holder of that ss sent it, not that the honest peer did (R2-15). L3r is single-epoch, non-injective agreement against L1. H1a/H1b have not been run for C1a+ (K_auth as the update input), even at one epoch (R2-16). K_pq binds e, H(ek) and H(ct) but not the session transcript; this is deliberate, since ss is fresh per epoch, as v0.3's KDF_OK (R2-17).
- **K5. One leaked block key kills the session** (R2-8). A single well-sealed CT chunk carrying garbage passes C-01 to C-06, spoils the reassembly, fails MAC_ct and halts B-04. Fail-closed by design (P9). Harden later: an RS consistency check before the MAC when more than k chunks are held.
- **K6. Rollback replays healing** (finding 18, R2-5). A flash image written back restores A, the queue, and mid-epoch the 64-byte seed, so a healing epoch's known steps run again for whoever holds the image (P7; needs a counter outside the flash, Phase 3).
- **K7. Healing can stop with nothing shown** (finding 9, R2-10). Dropping only CHUNK frames, a forged flag (K3), or a peer rolled back to firmware without the rekey stops healing; refills repeat and no indicator exists. A "healing stalled" effect after three DUE events with no epoch advance is proposed in the council page (section 4) for the next round. *(2026-12-19, AI-written, no human review: built as §8 T13 with the limits stated there. "Nothing shown" now holds for a party that sends no user frames, and for the first 600 user frames of one that does; a level that persists on screen is not built.)*
- **K8. Entropy** (finding 2, R2-19). Every draw in T1 and T6 must come from a hardware source confirmed on; on the named target this is a build gate for any device image, not a later note.
