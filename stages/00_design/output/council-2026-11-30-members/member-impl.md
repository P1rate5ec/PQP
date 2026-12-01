# LLM council, member "implementation and real-world attacks"

Written 2026-11-30 by one AI council member (Claude Opus 5.5). This is an AI ruling input, not human review. The repository was read only: no edits, no cargo runs.

Read: `docs/review-packet.md`, `docs/g3/QUESTIONS.md`, `docs/spec/proposals/v0.4-simplification.md`, `docs/spec/cairn-wire-v0.3.md` (§1 to §13), `stages/03_verify/output/m5_braid_review.md`, `docs/pq-claims.md`, `stages/00_design/output/threat_model.md`, `stages/00_design/output/revision7_rulings.md` (parts 3 and 5, R7-C8). Code sampled: `crates/cairn-core/src/braid/{mod,auth}.rs`, `crates/cairn-core/src/resync/receiver.rs`, `crates/cairn-primitives/src/{xwing,mlkem768_inc}.rs`, `crates/cairn-primitives/README.md` and `Cargo.toml`, and the pinned sources `x-wing-0.1.1/src/lib.rs` and `ml-kem-0.3.4/src/compress.rs` in `~/.cargo/registry`.
Primary sources fetched: the datatracker page for draft-connolly-cfrg-xwing-kem (rev 11, 2026-09-23); the Espressif ESP-IDF "Random Number Generation" page for the ESP32-S3; OSV/RustSec entries for libcrux (RUSTSEC-2025-0133 / GHSA-2cgv-28vr-rv6j, RUSTSEC-2026-0207, RUSTSEC-2026-0208). No Signal code was read.

Confidence labels are high, medium or low. "Shown wrong by" names the test or evidence that would refute the verdict.

---

## 1. Review-packet §8 questions (G3 QUESTIONS.md uses the same numbers 1 to 8)

### Q1. Does carrying the Braid in chunks, each in its own authenticated frame, keep the Braid's properties?

**Verdict: yes for secrecy and authenticity, under three conditions the code does not meet today. Liveness is a different matter: the chunked form adds failure modes that the Braid text does not have, and those are where the real risk lies.**

Reasoning:
- Wrapping each chunk in an AEAD frame under chain keys is strictly stronger than the Braid's own transport for outsiders: an outsider cannot inject, change or replay a chunk (the frame entry is erased on accept). The Braid MACs still guard against an attacker who holds chain keys (L1). Secrecy of `K_pq` comes from ML-KEM and is unaffected by framing.
- **Condition (a): one object_id must never name two different objects.** The reassembler takes any k distinct chunks. If chunks of two different CT1 values for the same `(epoch, kind)` ever leave a node, the peer rebuilds garbage, gets an implicit-rejection key, and VfyCt halts the session. Honest ways to reach that state: emitting before the commit of the KeyGen or Encaps1 state, a power loss followed by a fresh draw, or a flash rollback (P7). Commit-before-transmit has to cover the Braid's random draws, not only the message entries. M5-F14 says nothing is committed today.
- **Condition (b): routing comes before verification.** An honest late or duplicate object (an HDR after a reboot, a stale ACK, a CT2 of e-1) must be classified as Late or Other before any MAC or hash check. Otherwise it is checked under the wrong authenticator and halts an honest session (M5-F3 e16, M5-F4). That is an outsider-triggerable halt, because reordering and delay are free on a mesh.
- **Condition (c): the epoch is checked on every chunk and ACK.** `object_id` keeps only 14 epoch bits. That is safe only because frames of erased classical epochs have no tag; the state machine itself must still compare the full `(epoch, kind)`.
- What the chunked form loses compared with the Braid: the Braid's "any message of epoch+1 ends transition 13" becomes an ACK under chain keys. An L1 attacker can forge it. The result is a confirmed key the peer does not hold, then R-02, then a halt: DoS, not disclosure (the packet already says this for L3).
- The Braid's published analysis does not carry over to Cairn's variant (eight deviations). Only the model does.

Confidence: high on secrecy and authenticity; high that (a) to (c) are required.
Shown wrong by: an exhaustive small-schedule search (drop, delay, reorder, duplicate, reboot at any point) over the rebuilt machine that finds no halt between honest parties and no queue divergence, *without* conditions (a) to (c) enforced. I expect it to find halts.

### Q2. The absorb flag: is stating the limit enough? Is C2b the right direction?

**Verdict: stating the limit is honest but not enough for the product. C2b is the right direction. The cheapest real fix, though, is detection out of band, not a wire rule.**

Reasoning:
- An attacker with a full state copy who stays active can man-in-the-middle the classical ratchet indefinitely. It holds the chain keys, so it can rewrite every DATA_RK with its own X25519 keys. No wire rule closes that. Forging the flag is a cheaper, quieter version of the same capability. So P5i "not provided" is correct, and C2 cannot fix it, as the model found.
- C2b, mandatory absorption of a confirmed key in the next proposal, changes "one forged byte silently stops healing forever" into "the attacker must keep rewriting every proposal for the life of the session". That moves the attack from fire-and-forget to permanently online, which matters on a LoRa mesh: the attacker must stay in radio range or own a relay. Worth doing, with the in-flight caveat the proposal already notes. Combine it with C2 (`e_abs` on the wire, already in `ctx`) so that a mismatch between honest parties is an immediate halt and not a silent stall.
- Recommended addition (my own): a user-visible **epoch fingerprint**, for example 6 to 8 digits from `Expand(RK_c, "…/verify", …)` over the latest step that absorbed a Braid key. It can be compared in person or by voice. Under any MITM of the ratchet, the two sides hold different `RK_c`, so the digits differ. This is the only measure that detects the full-copy-active attacker at all.
- UI: show "post-quantum healing last completed: epoch N, M messages ago". A stalled queue is then visible even when nothing halts.

Confidence: medium.
Shown wrong by: a model run of `healing_queue.pv` with C2+C2b in which the forged-flag divergence is reachable with the attacker passive after one forgery. I expect it unreachable.

### Q3. The resync ruling (R7-01, single use of a resync entry). Is it right?

**Verdict: yes. Sealing a RESYNC commits `send_lease`, the announced block and the sealed frame in one commit before transmission, and a block at or below the last announced one is never sealed again. That is the correct fix. Add one hardening on the receive side.**

Reasoning:
- The double-use path came from deciding "which block" from volatile state. R7-01 makes "announced" persistent and monotone and ties it to the seal. That is the standard counter-lease pattern, and it is right.
- Hardening: `resync/receiver.rs` `on_resync` re-opens the **kept** entry for *any* plaintext that authenticates under it with matching epoch and block (`ReopenedKept`). It does not check that the ciphertext is byte-identical to the one first accepted. An honest sender never seals two plaintexts under one resync entry, but after a sender-side rollback (P7) or a future bug it could. The receiver would then act (rule (f)) on a second plaintext under the same key and nonce. AES-GCM-SIV keeps that from leaking more than equality, but the spec's own claim is "a byte-identical retransmission". Store a 32-byte hash of the accepted frame with the kept block, and reject (M-07) a kept-entry hit whose bytes differ. Cost: 32 bytes in the hot record.
- The ruling fails under flash rollback, as P7 already states. Nothing on the same flash can fix that.

Confidence: high on the ruling; medium that the hardening is needed (it matters only under rollback or a bug).
Shown wrong by: a property test (`m3-resync-entry-single-use` with reboot injection at every flash step) that finds two distinct plaintexts sealed under one resync entry without a rollback.

### Q4. SAS pairing (§6.3): is the argument sound, and is the mode worth keeping?

**Verdict: the commit-then-reveal argument is sound. It is the MA-DH / ZRTP / Bluetooth numeric-comparison pattern, and steps 1 to 4 of §6.3 hold as I trace them. Keep the mode, labelled as weaker.**

Reasoning:
- The MITM must fix `n_R''` toward I before I reveals `n_I`, and must fix its commitment toward R before R draws `n_R`. Every SAS input is fixed by flights 1 and 2, so grinding in flights 3 and 4 is useless. The success probability is about 10^-6 per visible failed attempt. `ct_s_R` is outside `th12`, but it is inside `th` and `conf_I`, and an attacker who did not hold the ephemeral `ss_ee` cannot produce `conf_I`.
- Real-world weak points are outside the cryptography: users who click "match" without comparing (well documented for numeric comparison), and a phone UI that shows the digits before both sides have them. The protocol cannot fix either. The trust label "sas" shown per session is the right mitigation.
- Keep it: without it, two people who cannot exchange a QR code have no in-person option. Its secrecy against a recorder (P1s) still rests on three KEM families. Only the active-at-pairing bound is weaker.
- Small point: R must compute and display the SAS only after the commitment opens. The state table does this (WaitF3 guard). Test that SAS_SHOW is never sent on a failed opening.

Confidence: medium-high.
Shown wrong by: a computational argument or a tool (for example a Tamarin model with a 20-bit SAS as a guessable value) that finds a MITM strategy better than 1 in 10^6 per attempt.

### Q5. Is C1a sound?

**(a) A property beyond L1 to L3 that C1a loses?** None I can find that matters for security. What C1a gives up: parallel EK/CT1 transfer (latency only), and conformance to a published design. Cairn's eight deviations had already given up the latter. What C1a *gains*, in my lens: it drops `libcrux-ml-kem` 0.0.11's non-standard incremental API. It removes the 2,080-byte Encaps1 secret state held across a lossy, possibly days-long exchange (that state yields `K_pq` if captured, and must be committed, wiped and heap-scanned). It removes the documentation contradiction below. It uses `ml-kem` 0.3.4, which is already ACVP-tested. It also halves the state table, which is where every critical M5 finding lived.
- Contradiction found: `crates/cairn-primitives/README.md` says the caller "must not use [encaps1's] shared secret before `encaps2` returns `Ok`". §10.3 transition 7 uses it at once (Update, append to the queue). Cryptographically the Braid use is safe: K depends only on `m` and `hek`, the header is MAC'd, and nothing derived from K or the updated authenticator is *transmitted* before transitions 11 and 12 validate the vector. Either the contract or the code is wrong as written. The rebuild must pin the precise invariant: "no byte on air, and no absorption, depends on K before `encaps2` returns Ok".

**(b) Keying the CT MAC with the authenticator already updated by the decapsulated key?** Keep it (it matches the Braid). It gives explicit key confirmation of K, not only authentication of ct: under implicit rejection, a ct that decapsulates to a different K' fails the MAC deterministically. Against the attackers in scope the two choices are equivalent: a full-copy holder can encapsulate to the visible ek itself, and an L1 attacker has neither authenticator. That is why the model cannot tell them apart. The updated form also catches an ML-KEM decryption failure (about 2^-164) or a library miscomputation as a halt and not a silent split. That last point is the practical one, given a pre-1.0 library.

**(c) Should a failed MAC halt, when someone with chain keys can cause it?** Yes. An attacker with chain keys can already halt the session in several ways (R-01 to R-03). The MAC halt adds no new DoS capability, and an outsider cannot reach it. Two conditions: (1) the halt must be committed before any further frame is processed, and must survive reboot; (2) the UI must say "possible key compromise: re-pair in person", distinct from "bug". The real risk is halts caused by honest reordering (Q1 (b)), not by attackers. The test that matters is "no honest schedule halts".

Confidence: medium on (a), medium-high on (b) and (c).
Shown wrong by: (a) a model query or a concrete attack in which C1a's attacker obtains `K_pq(e)` or a confirmed divergent key that the Braid's attacker does not, under L1 to L3 or a capture in the window between Encaps1 and Encaps2.

### Q6. C7 (w = max(b, r + 1)): is it sound? Does acting on an older report open anything?

**Verdict: sound. I find nothing that items 1 to 5 of the ruling leave open, given two implementation conditions.**

Reasoning:
- Each resync entry is still accepted at most once: r is raised to b on accept, and R7-08 (ii) raises the floor on a drop as well. No message position moves, so no erased key is re-derived. `on_resync` in `resync/receiver.rs` already implements the `max(b, r+1)` floor and the equality checks of R7-08.
- Acting on old reports: A rises only (`max`), so an old `ack_block` is inert. An old *flagged* RESYNC accepted late produces one rule (f) reply. A fresh accept is not covered by the kept-entry limiter, so an attacker who holds back every RESYNC and releases them late gets at most one reply per announced block. That amplification is bounded by the peer's own sending rate, which is acceptable.
- Condition 1: the accept (r = b, the kept entry, A) is committed before any reply leaves (commit before transmit). Otherwise a power loss replays the accept. That case is harmless, since RESYNC carries no body, but it is untested.
- Condition 2: the extra tag at block b stays in the tag table until used. It is one more random-frame match target per chain: negligible.

Confidence: medium-high.
Shown wrong by: the liveness search with a reorder-and-delay move finding either a duplicate acceptance of one resync entry, or an unbounded reply stream from a bounded number of peer frames.

### Q7. Capabilities: pairing transcript or control message? What downgrade does each allow? Is "smallest profile until a statement" right?

**Verdict: control message after pairing (as R7-C8 adopted), with the smallest-profile default. Right choice. Bind only invariants (the suite and the minimum floor) in the pairing transcript.**

Reasoning:
- Transcript binding freezes the limits for the life of the pairing, which conflicts with carrier changes. The only gain is resistance to an L1 attacker, who can halt or desynchronise the session anyway (P9).
- What an outsider can do to the control message: drop it, which keeps the peer at the smallest profile. That costs throughput, not secrecy, and is the correct fail-safe direction. What an L1 attacker can do: claim a larger `max_frame` than the peer's carrier carries, so frames are silently dropped by the carrier. This is a quiet stall. Mitigation: the sender uses `min(own profile, stated)`, never the stated value alone, and a frame refused or lost at the carrier must surface at the node as an error, not silence.
- The rule that keeps this safe: **a capability statement must never select or disable any cryptographic mechanism** (no suite, no Braid on/off, no padding policy that changes the AEAD input). "Carrier features" must stay non-cryptographic, or the statement becomes a downgrade channel (TM-3).
- Rollback: generations live in the hot record, so P7 rolls them back too. K-06 is a symptom, not detection, as the claims page says.

Confidence: medium-high.
Shown wrong by: a field in the statement whose value changes any key derivation, AEAD input or Braid behaviour.

### Q8. Split trust: sound under non-collusion? Is the "post-quantum or symmetric" rule right, and is the list complete?

**Verdict: the rule is necessary but not sufficient, and one listed item is misplaced.**

Reasoning:
- Missing: **forward secrecy of each layer against the relay's own long-term key**. A hybrid PQ layer encrypted to a static hop key that is never rotated loses its separation if that key is later seized or subpoenaed ("harvest now, seize later"). It does not need a quantum computer. Rule: the layers counted must be PQ-or-symmetric *and* keyed so that a later compromise of a hop's long-term key does not open recorded cells (rotating, erased hop keys).
- Misplaced: relay authentication does not need to be PQ for a harvest-now-decrypt-later claim. Authentication cannot be broken retroactively from a recording. It needs to be PQ only against an active quantum attacker at the time. List it under "active", not under HNDL.
- Missing layers: the queue capability (a bearer token; if it is ever derived through a classical exchange, a recorder later links retrievals to the queue); how the mailbox descriptor is distributed; and the recipient's retrieval path (if not through an entry relay, the mailbox alone learns the recipient's address and the queue).
- In practice the timing side outweighs the cryptography: constant-rate cells at 10 s and 4.4 MB/day will be turned off by users on battery or metered links, and a schedule that varies with use leaks activity. Specify what happens when the constant rate cannot be held: stop, or degrade visibly.

Confidence: medium on the rule; low on the overall construction (no byte format exists to check).
Shown wrong by: a protocol text in which every hop key is ephemeral per epoch and erased, which would make my first point moot.

### Smaller questions

- **Combiner with zero salt and all inputs in IKM.** Acceptable. It is the same shape as the TLS hybrid-design concatenate-then-HKDF, and LP framing removes ambiguity. It rests on HMAC-SHA-256 as a PRF/extractor with a fixed key (the dual-PRF or random-oracle view). That is standard and widely accepted, and binding the full ct and pk exceeds what X-Wing alone binds. Cost: about 43 KB hashed for the FrodoKEM component, fine at pairing. Confidence: high. Shown wrong by: a dual-PRF counterexample for HMAC-SHA-256 with a zero key.
- **4-byte tag, at most four trials.** Acceptable. Authenticity comes from the AEAD. A random frame costs at most four AES-GCM-SIV trials with probability about 1.5×10^-5. An attacker who replays the *observed* tag of the kept RESYNC with garbage costs one AEAD trial per frame, and an outsider cannot raise that above one per frame received, which LoRa rates cap. Two notes: entries must be kept on M-04 (they are), and the tag of a retransmitted RESYNC is a stable linkable identifier for its lifetime (minor, metadata). Confidence: high.

---

## 2. M5, the ML-KEM rekey rebuild

**Recommendation: build C1a (standard ML-KEM-768, two objects, authenticator kept), test-first, behind the same transport oracle. Do not rebuild §10 as written. Do not build plain C1.** Confidence: medium. The other members may weigh conformance to the published Braid more; in my lens the deciding facts are that all five critical findings are transport and routing bugs common to both designs, while C1a removes the non-standard library, the long-lived Encaps1 secret, half the state table and a contract contradiction. Before any code: the spec text (labels in §3, the KDF, the transcript, the state table) and a `rekey_auth.pv` run in the `healing_queue.pv` shape.

### What a test-first rebuild must guarantee (either design)

1. **No honest schedule halts.** No sequence of drop, delay, duplicate, reorder, replay-of-authentic-frames and power loss between honest parties ever reaches B-02 to B-05, R-02 or R-05.
2. **One object per identifier for life.** Every random draw (KeyGen, Encaps) is committed before any byte that depends on it leaves the node. After any reboot, re-emission is byte-identical.
3. **Atomic transitions.** Each transition that changes the authenticator, the queue, the epoch or a secret slot is one store commit. Power loss at any flash step yields exactly the before-state or the after-state.
4. **Routing before verification.** Every chunk and ACK is classified from `(state, kind, full epoch)` after C-01 to C-06 and before any push, MAC or hash. Late events are re-ACKed and never pushed.
5. **Deliver nothing on failure.** A reject changes no store byte except the consumed entry. A halt is committed first, persists across reboot, and wipes dk, the encaps state and both authenticator keys.
6. **Secret lifetime.** dk, the Encaps state, ss, K before absorption, the *old* authenticator after Update, and `B_init` exist in no RAM block (heap scan) and no loadable store generation after their erasure point. The old authenticator matters most: property L2 depends on it.
7. **Bounded resources.** Two reassembly objects per session, 128 in total. Unexpected objects take no slot. Allowances per party with refill; ACKs not counted.

### Oracle tests I would require (name: one-line assertion)

Power loss:
- `m5-pl-every-flash-step`: crash injected at each of slot write, cold write, hot write and destroy, for every transition; reboot yields before-state or after-state, never a mix (for example auth updated but key not queued, or dk wiped but key not queued).
- `m5-pl-draw-committed-before-emit`: crash after the first HDR, EK, CT1 or CT2 chunk is handed to the carrier; after reboot every chunk of that object_id is byte-identical to the pre-crash chunks.
- `m5-pl-ack-after-commit`: ACK(CT2,e) and ACK(CT1,e) are never handed to the carrier before the commit that records the transition they report.
- `m5-pl-reassembler-empty-after-reboot`: partial objects are gone after reboot, and rateless re-emission completes the epoch.
- `m5-pl-halt-survives-reboot`: a halt followed by a reboot is still halted, with the first failure id kept.

Chunk loss (R7):
- `m5-loss-iid-{20,40}-{profile}`: 10,000 epochs with i.i.d. loss of chunks *and* ACKs; completion within the allowances meets at least 0.95 (with a confidence interval); zero halts; queues equal.
- `m5-loss-burst-gilbert`: bursty loss; zero halts; completion rate recorded and compared with R7 (expected to miss; that is a reported number, not a pass).
- `m5-any-k-distinct-indices`: the object is rebuilt from every k-subset of indices, parity-only included, and across the 254→0 wrap.
- `m5-emission-wraps-after-254`: emission continues past index 254 at index 0 until stopped by a table event or the allowance.
- `m5-refill-after-200-user-frames`: an exhausted allowance resumes only after 200 frames that carry a user body.

Replay and reorder:
- `m5-reorder-exhaustive-small`: every interleaving of a two-epoch run (reduced chunk counts), with duplicates and late frames: both queues end equal, no halt, no key confirmed that the peer lacks.
- `m5-stale-ack-ignored`: an ACK of epoch e-1, e+1 or e±2^14 changes nothing (B-01).
- `m5-late-object-never-verified`: an honest duplicate HDR, CT1 or CT2 of the current or previous epoch, after completion or after reboot, never reaches VfyHdr, VfyCt or the ek hash check.
- `m5-ack-abs-race`: ACK(CT2,e) and ABS(e) in either order give the same final state, with exactly one epoch advance.
- `m5-roles-alternate-n-epochs`: five consecutive epochs alternate roles and each yields equal confirmed keys.
- `m5-mixed-object-chunks-halt` (test hook, L1): chunks of two different objects under one id lead to a halt (B-03 or B-04), no key appended, nothing delivered.

KEM secret memory:
- `m5-heap-scan-{dk,encaps,ss,kpq,old-auth,b-init}`: planted-needle freed-block scans in all three build modes find none of these after their erasure point.
- `m5-store-scan-old-auth`: no loadable store generation, the boot commit included, contains the pre-Update authenticator after the transition commits.
- `m5-k-unused-before-ek-valid` (Braid only): no transmitted byte and no absorbable queue entry depends on K before `encaps2` returns Ok; on B-03, K and the updated authenticator are wiped.

Failure deliver-nothing:
- `m5-reject-rows-change-nothing`: for each B-01 to B-05 and C-01 to C-08 row, the store bytes before and after differ only by the consumed entry; the asserted id is the one R7-18 orders.
- `m5-halt-wipes-secrets`: after a halt by each cause, dk, the encaps state and the authenticator keys are absent from RAM and from the next store generation.
- `m5-mutants-killed`: all 17 mutations of the M5 review's table, plus "MAC under the old authenticator", are killed.
- `m5-external-kat-authenticator`: KDF_AUTH, KDF_OK, MacHdr and MacCt against values computed by an independent Python script and pinned with their source hash.
- `m5-fuzz-on-event-and-cold-codec`: structured fuzzing of `on_event` and of the cold-record decoder produces no panic, and every inconsistent slot set is S-02.
- `m5-no-outsider-halt-search`: a bounded model-checking search over outsider moves (no keys) on the full session, Braid plus ratchet plus resync, finds no reachable halt. This is the most important single test.

---

## 3. The X-Wing pin (plan U8)

**Verdict: `x-wing` 0.1.1 matches draft-connolly-cfrg-xwing-kem-11 for the combiner, the label, the key expansion and the encodings. Confidence high for the honest path. Three gaps are not about the combiner.**

Evidence:
- Draft 11 (datatracker, rev 11, 2026-09-23; fetched today): `ss = SHA3-256(ss_M || ss_X || ct_X || pk_X || XWingLabel)`, label `5c2e2f2f5e5c`, `expanded = SHAKE256(sk, 96)` split as d (0..32), z (32..64), sk_X (64..96); ML-KEM part first in pk and ct.
- The crate (`x-wing-0.1.1/src/lib.rs`, read in the pinned registry copy): `combiner` hashes `ss_m, ss_x, ct_x, pk_x, X_WING_LABEL` in that order, with `X_WING_LABEL = br"\.//^\"` (= 5c2e2f2f5e5c); `expand_key` squeezes SHAKE256, reads 64 bytes into `MlKem768::from_seed` then 32 bytes for the X25519 scalar; pk = `pk_m(1184) || pk_x(32)`, ct = `ct_m(1088) || ct_x(32)`; `EncapsulationKey::new` runs the ML-KEM modulus check. The crate *describes* itself as "draft 06". The computations are unchanged between 06 and 11 for everything the vectors exercise.
- End to end: the three Appendix C vectors of draft 11 (`tests/vectors/xwing_draft11.json`, hashed against the draft text in `SOURCE.md`) pass keygen-from-seed, derandomised encapsulation and decapsulation in `tests/kat.rs` and `tests/phase1_kat.rs`. That exercises the combiner, the label, the order and the expansion together.

What is missing or worth pinning:
1. **Non-contributory X25519.** Draft 11, as fetched, imposes no all-zero check, and Cairn's wrapper uses the default `DecapsulationKey`, which accepts. So the pin matches today. The crate notes that CFRG has decided to pick one behaviour for the RFC and that the default type "will be altered to match it". Add a test pinning the current behaviour: a low-order `ct_X` decapsulates without error to the combiner with `ss_X = 0`. A future crate bump would then fail loudly, not change the protocol silently. This is not a security issue for Cairn, since ML-KEM carries the secret and §4.2 binds ct and pk; it is an interoperability and freeze issue.
2. **No negative vectors** for X-Wing: an ek whose ML-KEM part fails the modulus check (it should be refused), and a modified `ct_M` (it should give the implicit-rejection secret, not an error). The ML-KEM modules have such tests; the X-Wing wrapper should too.
3. **Memory hygiene of static keys (finding).** At every `decaps`, `expand_key` re-derives the 64-byte ML-KEM seed (d‖z) and the 32-byte X25519 scalar into plain stack arrays (`read_from` returns `[u8; N]`). Neither is zeroized, and the SHAKE reader state is not wiped. `x_wing::DecapsulationKey` also derives `Clone`. These are the device's *static* X-Wing secrets, the longest-lived keys on the node. It is the HSR-1 class: best-effort RAM only, but it should be covered by a planted-needle stack and heap scan around `xwing::decaps`, and by a wrapper that decapsulates from a pre-expanded, zeroizing key, or by an upstream fix.

---

## 4. Breaks and likely breaks, ranked

None of these is a break of the cryptographic design under its stated assumptions. They are ranked by how likely they are to defeat a stated claim in deployment.

1. **The ESP32-S3 hardware RNG is only pseudo-random in a LoRa-only node (likely break of P4 and P5 at port time).** Espressif's ESP-IDF documentation for the ESP32-S3 states the RNG gives true random numbers only while Wi-Fi or Bluetooth is on, while the SAR-ADC source is enabled with `bootloader_random_enable()`, or during the second-stage bootloader; "If none of the above conditions are true, the output of the RNG should be considered as pseudo-random only." After pairing, every draw comes from the node alone: ratchet secrets `x_(c+1)`, Braid KeyGen and Encaps1, store `wk_0` and the reseeds. Healing after capture (P4, P5) is exactly the claim that those draws are unknown to someone who copied the state. `CheckedEntropy` cannot tell a PRNG from a TRNG. Nothing in the repository mentions this (searched: no hit for `bootloader_random`, SAR ADC or pseudo-random). Requirement: an entropy source that is on whenever a draw is made (the SAR ADC conflicts with an app that reads battery voltage via ADC), a stated health test, and a test that blocks draws when the source is off. Confidence: high on the vendor fact, medium that the port would otherwise ship this way.
2. **Outsider-triggered halts from honest reordering in the rekey (likely, if the rebuild misses Q1 (b) or (c)).** M5-F3 and M5-F4 showed authentic late objects and stale ACKs halting or desynchronising sessions. On a mesh, delay and reorder are free. A halt means re-pairing in person, the worst availability outcome this design has. Guarded by `m5-no-outsider-halt-search`.
3. **Silent suppression of PQ healing by an outsider who drops CHUNK frames (claim scope, high likelihood).** The type byte is clear, and chunks are full-size frames, so a relay operator or an MQTT bridge can drop only chunks. Messages keep flowing, epochs never complete, and refills repeat forever. P5 is conditional on completion, so it is not falsified, but the user is told nothing. C4a hides the type but not the length. Requirement: a "healing stalled" indicator after N refills (TM-3 already promises "whether post-quantum healing is running"), and the claims page should name this outsider.
4. **Flash rollback (P7), known and stated.** It reuses message entries on send (AES-GCM-SIV limits that to equality leakage) and re-accepts frames on receive. For the rekey it also rolls back the authenticator, which undoes L2 for an attacker who captured earlier. No fix without an external counter.
5. **Build-target mismatch.** The threat model and §8 are about the ESP32-S3, which is an Xtensa LX7 core. Every bare-metal build here is `riscv32imac-unknown-none-elf` (the ESP32-C3/C6 family). No compile or timing evidence exists for the ISA named in the threat model. Constant-time behaviour of the soft AES and POLYVAL, X25519 and ML-KEM is unexamined on either core (side channels are out of scope, but the target choice is not). Confidence: high on the fact.
6. **Static X-Wing seed copies on the stack at each decapsulation** (§3 item 3). Low to medium; the RAM-only, best-effort class.
7. **Incremental ML-KEM contract contradiction** (Q5 (a)). The documented wrapper contract forbids what §10.3 transition 7 does. Safe today by argument, but the precise invariant is untested. Moot under C1a.

Dependency notes: no open advisory affects the pinned `libcrux-ml-kem` 0.0.11. GHSA-2cgv-28vr-rv6j / RUSTSEC-2025-0133 (aarch64 SHA-3 miscalculation) affected 0.0.3 and was fixed in 0.0.4. RUSTSEC-2026-0207 and 0208 (`libcrux-sha3` incremental squeeze and an AVX2 panic) are fixed in 0.0.10, the lock has `libcrux-sha3` 0.0.11, and both advisories state ML-KEM is not affected. RustCrypto `ml-kem` 0.3.4 compresses by multiply-and-shift, not division (`compress.rs`), so the KyberSlash class does not apply.

Sources: [draft-connolly-cfrg-xwing-kem (datatracker)](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/), [ESP-IDF ESP32-S3 Random Number Generation](https://docs.espressif.com/projects/esp-idf/en/stable/esp32s3/api-reference/system/random.html), [GHSA-2cgv-28vr-rv6j](https://osv.dev/vulnerability/GHSA-2cgv-28vr-rv6j), [RUSTSEC-2026-0207](https://osv.dev/vulnerability/RUSTSEC-2026-0207), [RUSTSEC-2026-0208](https://rustsec.org/advisories/RUSTSEC-2026-0208).
