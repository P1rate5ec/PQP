# Council member: post-quantum standards and the skeptic's view

**AI ruling, not human review.** Written 2026-11-30 by one AI member of a three-member LLM council standing in for a human cryptographer, by the owner's ruling of the same day. No human cryptographer has seen it. Read-only: nothing in the repository was edited, committed or built.

Repository at `988be4b` (branch `pqp/s0-close`). Frozen specification `docs/spec/cairn-wire-v0.3.md`, SHA-256 `24c5da1c…` (matches the review packet). No Signal code was read.

## Primary sources checked today

| Source | What I took from it | Integrity |
|---|---|---|
| FIPS 203, <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf>, text extracted with macOS PDFKit | Table 3: ML-KEM-768 ek 1184, dk 2400, ct 1088, ss 32; ML-KEM-1024 1568 / 3168 / 1568 / 32; ML-KEM-512 800 / 1632 / 768 / 32. Table 1: decapsulation failure 2^-164.8 for ML-KEM-768. §7.2: "ML-KEM.Encaps shall not be run with an encapsulation key that has not been checked" (type check, modulus check). §7.3: "Ciphertext checking shall be performed with every execution of ML-KEM.Decaps". §3.3: the seed (d, z) "can be stored for later expansion", with the safeguards of a decapsulation key | SHA-256 of the PDF bytes `fe1f12f32a7e44ec9fdebbf400cda843a40b506dee676725234dc6f7923b6cac`, **equal** to the value in `crates/cairn-primitives/tests/vectors/SOURCE.md` |
| X-Wing, <https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/> | Latest revision -11, 2026-09-23. **An individual Independent Submission, not a CFRG-adopted document and not an RFC.** ek 1216, ct 1120, dk 32 (seed), ss 32; label `5c2e2f2f5e5c` | Page fetched, not hashed |
| FrodoKEM sizes, liboqs table <https://openquantumsafe.org/liboqs/algorithms/kem/frodokem> and my own arithmetic (n = 1344, n̄ = 8, 16-bit entries, 64-byte salt) | FrodoKEM-1344: pk 21520, sk 43088, ct 21696, ss 32. The ephemeral variant eFrodoKEM-1344 has ct 21632. The §2 row matches salted FrodoKEM | Secondary source. The spec cites the research note `pq_primitives.md:32`, not a primary source, which breaks the project's own rule. Primary: `draft-longa-cfrg-frodokem` |
| Signal, "Signal Protocol and Post-Quantum Ratchets", <https://signal.org/blog/spqr/> (2025-10-02) | Why the Braid exists: so that "far more of our sending capacity is actually used", because the ek and ct transfers overlap inside messages that both sides are already sending. SPQR and Double Ratchet keys go into a KDF **per message**. Epochs are deliberately not made as fast as possible | Page fetched |
| Apple, "iMessage with PQ3", <https://security.apple.com/blog/imessage-pq3/> | Re-keying is a **plain** Kyber-768 public key plus an encapsulated secret, more than 2 KB, about every 50 messages and at least every 7 days. It is authenticated by the classical per-message ECDSA signature. The initial key is Kyber-1024 | Page fetched |

Not re-checked today, so stated from memory and marked as such: Reticulum uses X25519 with no post-quantum KEM. The MLS post-quantum work adds ML-KEM and X-Wing cipher suites, and gets post-compromise security from commits, not from a separate KEM ratchet.

## The skeptic's frame (read this first)

1. **Harvest-now-decrypt-later against content is already handled by pairing.** Every chain key descends from `RK0`, through `RK_c`, which a recorder never sees. `RK0` is post-quantum (X-Wing, ML-KEM-1024, FrodoKEM, and the optical secret). The X25519 ratchet steps add nothing a quantum recorder can use, and take nothing away. So the Braid (M5) does **not** protect against the project's headline threat. It provides one property, P5: post-compromise security against an attacker who copies a device once, stays passive, records, and later has a quantum computer.
2. **Signal ran from 2023 to 2025 with post-quantum keys only at the handshake (PQXDH)**, and said post-quantum post-compromise security was future work. Cairn without M5 is in that position, and that is a respectable one.
3. **Signal's reason for the incremental Braid does not hold on LoRa.** The overlap is useful when each side already sends messages and the post-quantum pieces ride along in them. On a half-duplex, shared, duty-cycled channel with dedicated CHUNK frames, airtime is the sum of the bytes whatever the overlap. C1a also has fewer one-way phases (2 against 3).
4. **The cost is real.** About 20 to 28 CHUNK frames per epoch on Meshtastic, which is roughly 42 to 59 s of Long Fast airtime per hop, per 200 user frames. Each 20-byte DATA frame is about 0.68 s, so that is about 30% more airtime before ACKs and overshoot, and every relay pays it again. Under the EU 10% sub-band one epoch takes about 12% of an hour's airtime per hop. The spec also has 13 Braid states and a pre-1.0 "non-standard API" dependency, and the first build failed review with 5 critical findings, every one of them in event routing, not in the cryptography.

## 1. Answers to review-packet §8 (same numbers in `docs/g3/QUESTIONS.md`)

### Q1. Does the chunked Braid keep the properties the Braid text argues for?

**Verdict: confidentiality and authenticity of the objects, yes. The published analysis does not carry over, and Cairn has to stand on its own model.** Confidence: medium.

- Carrying chunks inside AEAD frames under chain keys only makes the channel stronger than the adversarial channel the Braid assumes. The erasure code cannot introduce a forgery. A mixed or inconsistent set of chunks from someone holding the session keys rebuilds garbage, which then fails a MAC or hash check and halts. That is a denial of service by an insider, and an insider can already halt the session (P9).
- Deviations 3 (confirmation by ACK or ABS), 4 (halt), 5 (update into a temporary) and 6 (keys used only through absorption) change what "confirmed" means and when a key is used. SPQR mixes every key into every message key. Cairn absorbs a key into a later classical step. That is a different composition, and only `healing.pv` and `healing_queue.pv` cover it (one or two epochs). Deviation 8 (hek order) is correct and needed for FIPS 203 compatibility.
- **FIPS 203 conformance gap that is inherent to the Braid:** transition 7 runs Encaps1 and derives and queues `K_pq(e)` from the 64-byte header **before the ek vector exists**, so the §7.2 modulus check cannot precede encapsulation. The code checks the range at Encaps2 (`crates/cairn-primitives/tests/phase1_encaps2.rs:55-67`), but §10.3's guard names only the hek hash. FIPS 203 §7.2 says Encaps "shall not be run" on an unchecked key. In practice the risk is low, because the header is MAC'd and only an insider can supply it. It is still a deviation from the standard that C1a does not have.
- **Shown wrong by:** a model of two or more chunked epochs, with chunks the attacker reorders and duplicates across epochs, finding a secrecy or agreement failure that the unchunked Braid does not have.

### Q2. The absorb flag: is stating the limit enough? Is C2b the right direction?

**Verdict: stating the limit is enough. Do not adopt C2b. Cut the queue capacity to one.** Confidence: medium-high.

- The attacker who can forge the flag holds a full state copy and **injects**. Under P5i, P5a and P9 nothing is promised against that attacker, and no deployed protocol promises anything either: Signal's and Apple's post-compromise security assumes the attacker goes passive. A state-copy holder can already man-in-the-middle the classical ratchet. Forging one byte adds no new capability. C2b adds a liveness rule (proposals in flight that legitimately repeat `e_abs = 0`) that needs a model and a liveness search, and it buys detection of an attack outside every claim.
- **Simplification I recommend instead:** do not start a post-quantum epoch while this party's absorb queue is non-empty, so the queue never holds more than one key. Then "absorb the oldest" names the only key, ABS(e) cannot be misread (see break B2 below), and a forged flag leaves the queues unequal, so the next push, or the next proposal with absorb = 1, halts (R-02). That turns a silent divergence into a halt at no wire cost. The cost is that epochs are serialised behind absorption, which is cheap because cadence (b) of §9.1 absorbs at the first opportunity.
- **Shown wrong by:** an honest schedule, with loss and reordering only, in which capacity one deadlocks. I could not construct one: the turn holder absorbs once confirmed, and CT emission continues until ACKed.

### Q3. Resync: is the ruling (R7-01) right, and should the spec text change?

**Verdict: yes, and yes.** Confidence: medium-high.

The invariant that matters is I3: in each sending chain the announced block strictly increases, `send_lease = j + 1` is committed with the sealed frame before release, and the only RESYNC ever sent twice is F, byte-identically. Since `resync_entry(j)` is a function of j alone, this gives "one plaintext per resync entry" across power loss. That is the standard counter-mode discipline, and it is correct. AES-GCM-SIV would contain the damage of a slip (it would leak only plaintext equality), but the ruling does not rely on that. Put R7-01's proposed wording into v0.4 verbatim, because the frozen line 600 permits the double use.

**Shown wrong by:** a power-loss schedule in which a RESYNC is sealed at a block not larger than the last stored `a`. That would be a test failure of `m3-resync-entry-single-use` under reboot injection.

### Q4. SAS pairing: is the argument sound, and is the mode worth keeping?

**Verdict: the argument is sound. It is the standard commit-then-reveal short-string pattern (ZRTP, Bluetooth numeric comparison, Vaudenay-style SAS). Its single-attempt bound is about 10^-6. Defer the mode unless a real no-camera user exists.** Confidence: high on soundness, low on the product call.

- I checked both orders of a man in the middle. Toward I, M must send flight 2' (with `n_R'`) before I reveals `n_I`, so SAS_I is uniform to M. Toward R, M is bound by its flight-1' commitment before R draws `n_R`, so SAS_R is uniform to M. Flight 3 (`ct_s_R`) lies outside `th12`, but tampering with it changes RK0 and `conf_I` fails. The modulus bias of 5.4 x 10^-14 is negligible.
- Weak points are outside the cryptography. Users rubber-stamp numeric comparisons. Each attempt is a visible failure, but nothing limits how many attempts there are. P1s and P2s stay "argued".
- **Skeptic's point:** the pairing app runs on a phone, and practically every phone has a camera. SAS adds a mode, the WaitSas rows, a commitment, two claims that are argued only, and a 2^-20 bound against optical's 2^-256. Keeping it costs review surface for an edge case. If kept, label it "sas" everywhere, as the spec already does.
- **Shown wrong by:** a schedule giving M a grinding degree of freedom after both nonces are fixed. I found none.

### Q5. Is C1a sound?

**Verdict: yes. C1a is sound and is the right replacement.** Confidence: medium-high. Sub-answers:

- **(a) A property beyond L1 to L3 that C1a loses?** None that bears on security in this setting. Losses:
  1. The ct1 and ek overlap. This is worthless on a half-duplex shared channel, and C1a has fewer phases.
  2. The Braid's published analysis. Its eight deviations already void that.
  3. Early rejection on a 96-byte header. Trivial.

  Gains:
  1. Standard FIPS 203 `Encaps` and `Decaps`, with §7.2 and §7.3 input checks run *before* use.
  2. The pre-1.0 `libcrux-ml-kem` incremental API is dropped (RustCrypto `ml-kem` is already a dependency).
  3. The 2,080-byte Encaps1 state goes away.
  4. Deviations 7 and 8 go away.
  5. 4 objects become 2, and about 13 states become 4.

  This is the shape Apple PQ3 runs in production. PQ3 has a classical signature where C1a has an authenticator MAC.
- **(b) Key the CT MAC with the authenticator updated by the decapsulated key?** **Yes, keep it.** Under the old authenticator the MAC proves only origin. Under the updated one it proves origin **and** agreement on `K_pq(e)`, which is explicit key confirmation, at no cost. Implicit rejection makes this matter: a substituted or corrupted `ct` yields a pseudorandom K' = J(z ‖ c), the updated MAC key differs, and verification fails, instead of the two sides queueing different keys. Honest decapsulation failure is 2^-164.8 (FIPS 203 Table 1). Leakage: the halt reveals one bit ("decapsulation and MAC did not agree"), once, and IND-CCA2 tolerates far more than that. No query distinguishes the two choices, because the symbolic model has perfect decapsulation and no implicit rejection. The argument for the updated key is computational, not symbolic.
- **(c) Halt on a failed MAC when someone holding chain keys can cause it?** **Yes, halt.** An attacker holding chain keys can already halt the session with an invalid DATA_RK (§9.2), so halting adds no new denial of service. Every chunk is inside an authentic frame, so a MAC failure is proof of a key leak or a bug, which is exactly what L1 is meant to detect. The alternative, restarting the epoch, gives an L1 attacker an unbounded airtime drain on a duty-cycled channel. The UI must say "possible key compromise, re-pair in person", not "error".
- **Shown wrong by:** a computational argument that K' under implicit rejection can collide usefully with K under the updated-authenticator MAC (it cannot without breaking HKDF), or a model of C1a over two epochs with a queue that loses a property the Braid model keeps.

### Q6. C7: is holding the current block's resync entry sound? Does acting on an older report open anything?

**Verdict: sound.** Confidence: medium-high.

- No new secret is held, since `RSK` is held for the epoch anyway.
- No entry opens two plaintexts, because the sender seals each entry once (Q3).
- Position does not regress, because `j' = b` moves nothing.
- A is a running maximum, so an older report cannot lower it.
- Rule (g), on a late RESYNC carrying an older report, can fire once per block. That is a bounded airtime cost, and the 2026-11-26 amendment (only a strictly older report is ignored by the reply rules) keeps (g) live in the usual case.
- The replay surface is the same as the kept entry's, under the same limiter.
- What it does not fix: a RESYNC delayed past its own block (item 5). Ask that liveness be shown in the simulator with a reordering relay, not only in the scratch harness.
- **Shown wrong by:** a reordering schedule in the liveness search that delivers a body twice, or leaves a sender capped for ever, with the change in place.

### Q7. Capabilities: where to bind, and what downgrade does each allow?

**Verdict: bind it as a control message after pairing (as R7-C8 built). "Smallest profile until a statement arrives" is the right default, so the K-09 wait (no user message until the exchange) is unnecessary.** Confidence: medium.

- The statement carries no cryptographic choice. The suite is fixed by the card and bound into every key, so a forged statement can only change sizes. An outsider can only drop it, which costs throughput. An L1 holder can lower limits (throughput) or raise them (the receiver silently discards: a black hole). Both are denial of service, already conceded by P9.
- Binding in the pairing transcript fixes the statement for the session's life and forces a re-pairing in person to change carrier. That is a high cost for no security gain.
- **Hard rule to write down:** the statement may never name an algorithm, suite, KEM or MAC. Otherwise it becomes a negotiation, which is TM-3's downgrade.
- The K-09 wait is a liveness cost the default makes unnecessary. A sender at the smallest profile never exceeds any peer's limit.
- **Shown wrong by:** a field of the statement that changes a derivation or a check.

### Q8. Split trust: sound under non-collusion? Is the "post-quantum or symmetric" rule right?

**Verdict: sound for the narrow property it claims. The rule is right, and the list is missing three items.** Confidence: medium.

- The construction is two-hop onion routing with fixed cells, like SimpleX private routing or Oblivious HTTP. Under non-collusion and no global observer it gives the stated separation.
- For harvest-now-decrypt-later, both onion layers must be post-quantum. A recorder of the client-to-entry link who later breaks a classical entry layer sees the mailbox-layer ciphertext and its destination, and so links the sender to the mailbox.
- **Missing from the list:**
  1. The recipient's retrieval path. Undecided, and direct retrieval links the recipient's IP address to the queue at the mailbox.
  2. How queue identifiers and capabilities are created and rotated.
  3. The relay-to-relay transport, if the entry layer does not cover what it carries.
- Relay authentication only needs to be sound *at the time of use*. Retroactive breaks do not apply to it, so a classical signature there does not endanger the harvest-now-decrypt-later claim. Keeping it in the rule is policy, not necessity.
- **Skeptic's point:** use an existing system (Tor, Nym, SimpleX-style routing) before building one. Two relays and fifty users hide little.
- **Shown wrong by:** a layer whose classical break after the fact links sender to queue while every listed layer is post-quantum.

### Smaller questions

- **Combiner (zero salt, everything in IKM, HMAC-SHA-256 as a random function):** acceptable. It is the concatenation combiner of the TLS hybrid design, with length prefixes and every ciphertext and public key included, which also covers ML-KEM not binding the ciphertext. Confidence: high.
- **4-byte tag, up to 4 trials:** acceptable. 1.5 x 10^-5 false matches per random frame, entries kept on AEAD failure, no linkability. Confidence: high.

## 2. M5: recommendation

**Do not rebuild the published Braid. Adopt C1a, tightened as below. If C1a cannot be built, reviewed and modelled before Phase 3, ship with no in-band post-quantum re-key (P5 "not provided", healing by re-pairing in person), as Signal did with PQXDH, rather than ship a half-built Braid.** Confidence: medium-high.

### Concrete specification (test-first ready; labels to be registered in §3)

**Constants**, copied from FIPS 203 Table 3 (source and SHA-256 above): ML-KEM-768 ek **1184**, dk **2400** (stored instead as the 64-byte seed (d, z), as FIPS 203 §3.3 permits), ct **1088**, ss **32**. MAC is HMAC-SHA-256, **32** bytes (RFC 2104 / RFC 5869). Epoch is u64 big-endian, starting at 1.

**Objects** (chunk header unchanged; `object_id = (e mod 2^14)·4 + kind`; kinds 2 and 3 are invalid and give C-06):

| Kind | Object | Bytes | Content |
|---|---|---|---|
| 0 | EK(e) | 1216 | `ek (1184) ‖ MAC(A(e).mac_key, INFO ‖ ":ek" ‖ u64(e) ‖ ek)` |
| 1 | CT(e) | 1120 | `ct (1088) ‖ MAC(A'(e).mac_key, INFO ‖ ":ct" ‖ u64(e) ‖ ct)` |

On Meshtastic (P = 206): 6 + 6 = 12 data chunks per epoch. The R7 budget is 19 at 20% loss and 27 at 40%, against 20 and 28 for the Braid (C1a table, which the `cairn-airtime` and §10.5 formula should regenerate). Allowances are recomputed with K_A = K_B = 6.

**Key schedule.** Reuse the authenticator functions that M5 already checked against the Braid text (KDF_AUTH, Update), with a new `INFO = "cairn/v1/rekey_mlkem768_hmac-sha256"` so that no Braid MAC can verify as a C1a MAC.

```
A(1)      = Authenticator.Init(1, B_init)                  B_init consumed and erased in that commit
K_pq(e)   = HKDF-Expand(HKDF-Extract(0^32, ss), INFO ‖ ":key" ‖ u64(e) ‖ SHA-256(ek ‖ ct), 32)
A'(e)     = Update(A(e), e, K_pq(e));   A(e+1) = A'(e)
```

**Roles.** I is the ek sender in odd epochs and R in even ones, **derived from e, never stored as a flag**. That removes M5-F1 by construction.

**State machine** (four states plus Halted, against about thirteen):

| Role | State | Event | Guard | Action | Next |
|---|---|---|---|---|---|
| ek sender | Idle(e) | DUE | absorb queue **empty**; 200 user-body frames since the last completion, or user request; RNG ok; e < 2^64 − 1 | (d, z) ← RNG; ek = KeyGen_internal(d, z); commit seed and A; then emit EK(e), rateless (data then parity, wrapping after index 254) | SendEK(e) |
| ek sender | SendEK(e) | C*(CT, e) | length 1088 (§7.3 type check); Decaps; K, A' into a temporary; MAC verifies under A' | commit A := A', queue K_pq(e) confirmed, erase the seed; then ACK(CT, e); e := e + 1 | WaitEK(e+1) |
| ek sender | SendEK(e) | C*(CT, e) | MAC fails | discard the temporary | **Halted** (B-04) |
| ek receiver | WaitEK(e) | C*(EK, e) | §7.2 modulus check on ek; MAC verifies under A(e); queue empty; RNG ok | Encaps(ek); K, A'; commit A := A', K_pq(e) unconfirmed, CT(e) object (public); erase ss and m; then emit CT(e) | SendCT(e) |
| ek receiver | WaitEK(e) | C*(EK, e) | modulus check or MAC fails | — | **Halted** (B-03 / B-02) |
| ek receiver | WaitEK(e) | C*(EK, e) | RNG failed | keep the EK object, show the error, retry at SLOT | WaitEK(e) |
| ek receiver | SendCT(e) | A(CT, e) **with this exact object_id**, or ABS of the single queued key | — | mark confirmed; e := e + 1 | Idle(e+1) |
| any | any | Late(CT, e−1) while the peer may lack the ACK | — | re-send ACK(CT, e−1); not pushed | same |
| any | any | any other chunk or ACK (other epoch, other kind, wrong length) | — | drop (B-01 / C-06); **never pushed to the reassembler** | same |

**Epoch rule.** At most one post-quantum epoch is in flight, and none starts while this party holds an unabsorbed key, so only objects of e and e−1 can be live. Absorption is unchanged in §9 (flag byte, cadence (b)). With capacity one the flag is unambiguous.

**Failure behaviour (R9).** Every check runs before any commit. A failed MAC, modulus check or hash check halts the whole session (§9.2 Halted) and changes nothing else. The reassembler is discarded on halt and on each e := e + 1. Commit before release: the seed or CT object is in the cold record before its first chunk leaves, and A' and the key are committed before the ACK leaves. An epoch at u64 max halts before KeyGen (B-05).

**Tests to write first** (each a named reproduction of an M5 finding or a FIPS 203 item):
- Two epochs with alternating roles (F1).
- One lost chunk recovered by parity (F2).
- A chunk or ACK of epoch e±k or of a wrong kind is dropped and not pushed (F3, F4).
- A late CT chunk is re-ACKed (F5).
- The NIST ACVP `encapsulationKeyCheck` cases (already vendored) are refused before Encaps.
- The ACVP implicit-rejection decapsulation cases produce K' and the MAC then halts.
- One mutation per MAC check, per input check and per halt.
- `B_init` is consumed.
- Power loss between commit and release.
- The seed reloads to the same ek.

**Lost relative to the Braid:** ct1 and ek overlap (no airtime value here), conformance to a published protocol (already voided by the eight deviations), and the 80-unit frozen M5a oracle. **Kept:** L1, L2 and L3 (per `model/proposals/`). **Gained:** FIPS 203-conformant input checks before use, one dependency fewer, about 4.4 KB less cold record (seed instead of dk, no Encaps1 state), and a third of the state machine. Before adoption, re-run `rekey_auth.pv` in the `healing_queue.pv` shape with two epochs.

**Optional, lower priority (C1b):** a PQ3-shaped single-object ratchet, `REKEY(e) = ct to the peer's ek(e−1) ‖ new ek(e) ‖ MAC`. Bytes per key are the same, there is one object kind, and the next REKEY's MAC gives the sender key confirmation through the authenticator. It has not been modelled, so I do not recommend it over C1a now.

**Cadence (skeptic's note).** 200 user frames per epoch costs about 30% extra airtime per hop. Make it a per-contact parameter, and measure in Phase 3 before fixing it. Classical healing (33 bytes) already runs every 32 frames.

## 3. Audit of `docs/pq-claims.md`

No line is false. Four are worded more strongly than their evidence:

| Row | Verdict | Why / fix |
|---|---|---|
| **The status word "Holds by design"** | Overclaim risk across the table | It reads as a security claim. Rename it to "Model-supported, bounded" |
| P1 | **Mild overclaim** | The status covers the root and epoch 0. Later epochs have no recorder query and the composition RK0 → S_0 is by hand. Split the row: "model-supported for RK0 and epoch 0; argued for later epochs" |
| P2 | **Mild overclaim** | The property covers every frame type and epoch, but the evidence is DATA in epoch 0. "Once" holds only without a flash rollback (P7). State the scope in the status cell and cross-reference P7 |
| P2s | **Overclaim in the label** | The property that distinguishes SAS, the 10^-6 bound, is outside the model. The status should be "Argued (bound); model-supported with an ideal comparison" |
| P5 | **Mild overclaim** | "Holds by design" for a construction that is unbuilt, proposed for replacement and modelled for one or two epochs with perfect KEMs (no implicit rejection, no incremental split, no FIPS 203 input checks). It should say the evidence is for the Braid as modelled, and will be re-run for C1a |
| P1s, P1f, P2p, P2k, P3, P4, P5k, P5s | Defensible as written | P1f rests on an AI-patched vendored crate, which the row discloses |
| P5i, P5a, P6, P6c, P7, P8, P9, P10 | Defensible | Honest "not provided" rows |

Outside pq-claims:
- **Roadmap R2** says every session key depends "at pairing also on an optical secret". This is false in SAS mode.
- **The §2 FrodoKEM row** is sourced from a research note. The values are right, but the citation breaks the project's sourcing rule.
- **X-Wing** should never be called a standard: it is an individual ISE draft.

## 4. Breaks and likely breaks, ranked

No cryptographic break of confidentiality or authentication against the stated attackers was found. Ranked findings:

1. **B1 (certain, scope): P5 does not exist in code, and the Braid as specified invites the M5 class of failure.** All five critical findings were in event routing, which is a property of the 13-state design and not of the coder. It is not a protocol break, but rebuilding the same design is the likeliest way to ship a broken healing path. Remedy: C1a (§2).
2. **B2 (likely implementation break, liveness): ABS(e) under a two-key queue.** When the ek sender of e starts e while K(e−1) is still queued (allowed: the ruling forbids only length two), the ek receiver in Ct2Sampled holds [K(e−1), K(e)]. A proposal with absorb = 1 then pops **K(e−1)**. An implementation that treats "absorb = 1 accepted in Ct2Sampled" as ABS(e) marks K(e) confirmed, stops emitting CT2, and moves on. If CT2 chunks were lost, the ek sender never completes e: healing stalls silently, or the receiver's later absorb of K(e) meets a peer without it and halts (R-02). The spec text ("absorbs K_pq(e)") is correct only if every queue entry carries its epoch and ABS compares it. Nothing in §10.3 says so explicitly. Remedy: capacity one (Q2), or an explicit guard. Confidence: medium.
3. **B3 (standards non-conformance): Braid Encaps1 runs before the FIPS 203 §7.2 check of the encapsulation key, and §10.3 names no modulus check.** The code checks at Encaps2, but `K_pq(e)` is already derived and queued. Low security impact (an insider only). Disappears under C1a.
4. **B4 (claims): "Holds by design" wording** (§3 above), and R2 contradicted by SAS mode.
5. **B5 (operational): the airtime of healing epochs** on duty-cycled flooding meshes (about 30% per hop at the 200-frame cadence; the R7 formula assumes instant, lossless ACKs). This is not a security break, but it could make the feature unusable. Measure it in Phase 3.

## 5. Brief view on C3 (pairing suite 2), since it concerns post-quantum parameters

Drop **ML-KEM-1024**. It is the same MLWE family as the ML-KEM-768 inside X-Wing, so it hedges only a parameter-specific attack. **FrodoKEM** is the only real hedge against a module-lattice break, so keep it in optical mode **only if** the AI-made patch to the vendored crate gets an independent diff review and KATs against the reference implementation. Otherwise take suite 2, state the lost P1f, and plan HQC once its standard is final. Confidence: medium.

## What would most change my mind overall

- A measured Phase 3 airtime figure showing the Braid's overlap saves real time on the target mesh. That would need full-duplex or non-shared links.
- A model or computational result showing that C1a loses something the Braid keeps under two epochs and a queue.
- Evidence that captured-device-then-quantum adversaries are the primary threat for the users, which would argue for a *more* frequent post-quantum re-key, not a simpler one.
