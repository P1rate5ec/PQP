Grok 4.7

Read-only. I did not re-run ProVerif or the oracle. Recorded results and the rule list are the evidence. Nothing here is a security claim.

## A. The rulings

**Q1. Agree, with a gap. Confidence: medium.** Secrecy and object authenticity survive chunking only under the stated routing rules, and the published analysis does not transfer. Gap: a chain-key holder who finishes one well-sized object with a bad MAC halts the whole session (B-02 or B-04). That is P9, and it is louder than an unchunked Braid failure because Cairn chose halt-the-session. Disprove me: an honest loss, reorder, duplicate or reboot schedule that MAC-checks a stale object.

**Q2. Disagree in part. Confidence: high on the disagreement.** Stating the limit in P5 is required. Rejecting C2b is right: a party who can rewrite proposals can keep `absorb = 0` forever. Capacity one does fix the two-key misread and, for one shared key, turns a stripped flag into a later R-02 (`m5c1a_forged_absorb_flag_ends_in_r02_not_silent_divergence`). It does not turn "divergence" into a halt once the two queues hold different keys of the same epoch. T8's guard is only "(the queued key is K_pq(e))"; the proposal carries a flag, so the check can see the epoch and not the key bytes. Q's dissent is right that flag forgery is outside every positive claim, and wrong that the flag is the only divergence. Disprove me: after the sender has accepted a substituted ciphertext, `PeerAbsorb` in the receiver's `CtSending` either halts or pops the same key bytes.

**Q3. Agree. Confidence: medium.** R7-01 matches the double use the literal §7.6 text allows. Counting a dropped entry in `r` is availability. I did not re-prove the rest of resync. Disprove me: an honest sender, flash not rolled back, sealing two plaintexts under one resync entry.

**Q4. Agree on soundness. Confidence: medium.** SAS over `th12` and `n_I || n_R`, opened after the commitment, closes the flight-3 grinding break in §6.3. About `10^-6` per attempt is the right size and sits outside the model. Keeping the mode is a product choice; Q's extra review surface is real. Disprove me: a MITM who fixes both SAS inputs after seeing the other side's nonce, or Done with matching digits and a different `th`.

**Q5. Agree that C1a is the design to build. Disagree with how far (a) and (b) are claimed. Confidence: high.** Updated CT-MAC keying is required: `S_OLD` is false, and that attacker never needs `ek`. CONF is required: L3r's control is false. Separate `K_auth`, the FIPS 203 check before Encaps, the 64-byte seed, role-from-parity, and route-before-verify are the right amendments. I checked the six suffixes against each other and against `cairn/v1/braid_mlkem768_hmac-sha256`: no prefix collision. Gap: "implicit rejection becomes explicit rejection" is true for an attacker who cannot encapsulate to `ek`. It is false for one who can. The Braid fails the same way once its header and vector are visible, so C1a does not lose a modelled property the Braid had; both simply do not have active post-compromise security. The chair's "none" should have said that. Halt-on-bad-MAC (c) is right, and the reason is "whoever can open frames", which includes L1, not only an authenticator thief. Disprove me: L4 on `S_NEW_PUB` comes out true, or a CT MAC under `A(e)` rejects every ciphertext the attacker can build without `ek`.

**Q6. Agree. Confidence: medium.** Holding `resync_entry(b)` adds no secret (`RSK` is already kept). The five safety items are the right ones. Liveness is still an argument. Disprove me: an accepted late RESYNC(b) that moves a message cursor backwards or re-derives an erased block key.

**Q7. Agree. Confidence: medium.** A post-pairing control message is the binding that can track the carrier, and the three v0.4 rules keep it out of the key schedule. Gap the ruling skips: a chain-key holder forges the statement and pins the peer at the smallest profile. Throughput only. The K-09 wait is the owner's ruling. Disprove me: a statement byte that changes a label, a combiner input, or a suite id and still passes those rules.

**Q8. Agree. Confidence: medium on the rule, low on the construction.** "Post-quantum or symmetric" filters a harvest-now claim and says nothing about what a hop stores after decryption. Non-collusion is operational. The added list is the minimum surface, and there is still no object. Disprove me: one operator, alone, later opening a recorded cell with a quantum computer, every listed layer having met the rule.

**S1. Agree. Confidence: high.** §6.3 passes each X-Wing secret with its ciphertext and encapsulation key into `Combine`, which is the binding X-Wing's own combiner omits. Zero salt with every secret in the IKM matches the pairing root. Gap: the classical component is still `("braid", K_pq, "", "")`, so absorbing raw `ss` still type-checks against §9. Disprove me: a second preimage on `H(ek)` or `H(ct)` that leaves `K_pq` unchanged, cheaper than rebuilding ML-KEM.

**S2. Agree. Confidence: medium.** Four-byte tag, at most four opens, at the §7.4 table sizes. Under C4a the cap has to span message and resync entries. A five-way collision in a ~2^16-tag table is not the availability problem. Disprove me: a measured table where an honest frame is the fifth match often enough to matter.

**Ranked findings.** Agree with 1, 2, 4, 6, 7, 8, 9, 11, 13, 16, 17. Finding 1 is the right top item. Finding 3 overclaims what capacity one closes (see B). Finding 18 is right that whole-image rollback is already P7; a mid-epoch image also restores the decapsulation seed, which is H2b, still inside a stated limit.

## B. The C1a rule list

**Key schedule.** Separate `K_auth` is more than hygiene: the queue holds `K_pq`, and if that value were the update input, an older copy of `A(e)` plus a leaked queue key would recompute `A(e+1)`. `Update(A(e), e, K_auth)` really does produce `A(e+1)`; the KAT pins that epoch. Three MACs share `A(e+1).mac` (`:ct` and `:confirm` of e, `:ek` of e+1). Suffixes are prefix-free and each message carries the epoch word. I found no cross-parse. `K_pq` binds epoch, `H(ek)` and `H(ct)`. Against L1 that is enough.

**CONF.** Against L1, L3r is true and the bare-ACK control is false. A chain-key holder can forge the ACK frame and cannot forge the 32-byte CONF. A duplicate after the epoch moves is B-01 and is not verified. Gap: CONF is not a second authenticator. Anyone who knows `ss` knows `A(e+1).mac` and can mint CONF. The receiver's check shows that some holder of that `ss` sent it.

**The false query, and whether it is real.** `S_NEW_PUB` is false: given `A(e)` and `ek`, the attacker encapsulates, derives `A(e+1)`, and the sender accepts a key the honest receiver did not make. No MAC-key choice fixes it. The file's true L4 result hides `ek` on a private table.

That case is reachable for a full state copy taken while the copied chain keys still open frames. Those keys are exactly the keys that carry EK and CT until a later step replaces them. The copy holds `A(e)`. EK is inside AEAD, so the same keys reveal `ek`. CT injection is the other direction of the same epoch. The oracle already accepts this ciphertext (`m5c1a_full_copy_attacker_ct_is_accepted_as_p5i_says`) and then stops. The heal tests do not cover it: `m5c1a_heals_after_copy_of_the_ek_sender_before_its_epoch` generates a new ek from the copied Idle state and feeds it the honest CT, which fails B-04. That is a different attack.

It is not reachable from chain keys alone. That is L1, and updated keying is what makes `S_NEW` true. It is not reachable from a cold record alone, except as a prepared ciphertext: `EkReceived` stores `ek` next to `A(e)`, and the ciphertext becomes deliverable only once a CT-direction key leaks. A full copy does not need that second leak.

Cost, which the rulings do not state:

- One-sided. The sender confirms the attacker's key. If the honest CONF arrives, the receiver halts B-06. If the attacker delivers `absorb = 1` first and drops the ACK, T8 pops the receiver's different key. Same epoch, different bytes, no R-02, because both queues were non-empty. Capacity one does not see it.
- Two-sided. The attacker also MACs a fresh ek toward the receiver under the stolen `A(e)`, decapsulates the return ciphertext with the decryption key they just chose, and forges that side's CONF. Each side's MAC and CONF succeed. The keys differ and the attacker knows both.
- A classical attacker still does not learn `S_(c+1)`. The step mixes a fresh X25519 secret drawn after the copy. Knowing `K_pq` does not remove it. Classical post-compromise recovery (P4) stands.
- A quantum attacker does learn `S_(c+1)`: the copy holds `RK_c`, the public ratchet key reveals the new X25519 secret, and `K_pq` is the attacker's. They can relay, decrypting one side and re-encrypting to the other, for as long as they stay on path. If they leave, the two authenticators no longer match and the next epoch halts. One copied state is enough; they do not need a second. They must be on path before an honest rekey completes, because that epoch would move `A` with a `K_auth` they do not know.

The healing tests would not catch this. A query that would: attacker given `A(e)`, both chain keys, and the EK frames; "the key I accepts equals the key R confirms, and is secret" should be false.

**Epochs, replay, loss.** Role from epoch parity, checked at load, closes M5-F1. An `object_id` alias every `2^14` epochs fails the MAC, whose input has the full `u64`; re-wrapping the old object under a live entry halts, which L1 can already do with a random object. The classifier closes M5-F3, F4 and F5 on paper (stale ACK is B-01, late CT re-sends stored CONF, one lost chunk is parity). I did not execute the oracle. Dropping only CHUNK frames still stalls healing with no signal.

**Power loss, rollback, downgrade.** Commit-before-release is the right boundary. T6 commits `emit_index = 1` with chunk 0, so a cut before release skips index 0; parity still rebuilds. A restored image is a state copy the device also runs (P7); rolling back to `EkSending` restores the seed (H2b). I found no third rollback path. The MAC cannot be stripped: object lengths are fixed and nothing negotiates the suite. The downgrade that matters is `absorb = 0`, or dropping chunks so the PQ epoch never finishes.

**Composition.** Frozen §9.2 pops on accept, and T8, T9 and T10 pop too. The draft says the new rows are that pop. Wiring both will R-02 on an honest absorb. The oracle sim pops once.

## C. Ranked

1. **Quantum active holder of one state copy runs the rekey** (high). Two-sided MITM above. Both sides see a valid MAC and a valid CONF. Healing "succeeds" into keys the capturer knows, and they relay. Literal H1 stays true because its attacker injects nothing. P5i is the claim that survives, and its text describes a weaker attack. Disprove: the sender rejects `m5c1a_full_copy_attacker_ct_is_accepted_as_p5i_says`, or the resulting `S_(c+1)` stays secret from an attacker who has `RK_c`, the X25519 public key, and `K_pq`.
2. **T8 installs that split with no halt** (high). One-sided substitution plus a forged absorb and a dropped ACK. Council finding 3 says capacity one removed silent divergence. It removed one case. Disprove: the test named under Q2.
3. **Finding 1, the send-cap window** (high). Already ruled. The sketched fix (move the sending chain as soon as a confirmed `K_pq` is held) makes (1) worse: the sender would switch onto the attacker's key at T4, before any shared check. Disprove: the finding-1 query in `healing.pv` comes out true.
4. **Predictable ESP32-S3 RNG** (high as a shipping gate, low as a protocol bug). Every post-pairing draw is load-bearing. "Harden later" is the wrong shelf if a device image is built with the Wi-Fi/BT/ADC source off. Disprove: the part's hardware RNG produces the draws with the radios off.
5. **CHUNK drops stall healing forever, type byte in the clear** (medium). Availability. Already in P5. A quantum capturer who only drops chunks never needs the MITM.

## D. Overclaims still in `docs/pq-claims.md`

The status word "Holds by design" is still defined as a model result and still reads as a claim. Leaving the rename as "harden later" (finding 10) keeps the problem.

- **P5i understates the attack.** "Suppress absorption without a halt" is the flag game. The copy holder can be the ek receiver toward the sender and the ek sender toward the receiver, and both CONF checks pass. "Not provided" is right; the mechanism sentence is not.
- **P5's property column** says secrecy returns after a one-time capture. The attacker column's "injects nothing" is the whole theorem. H1 was proved for the v0.3 Braid with perfect KEMs, no implicit rejection, and no `S_NEW_PUB` attacker. The cell says the model is not C1a. The property sentence does not.
- **P3** is "Holds by design" while the same cell says RAM erasure is best effort and flash is unproved.
- **P1f** is "Holds by design" for a FrodoKEM the vendor has not seen the patch of. The code cell admits the patch; the status word does not.
- **P1 and P2** property sentences are still the full properties. The status column correctly cuts them down to epoch 0 and, for P2, DATA frames. Screenshots of the property column will not show the cut.

## Summary

C1a is sound against the chain-key attacker the model calls L1, and updated CT-MAC keying plus CONF are the right reasons.
A full state copy that can still open frames is the `S_NEW_PUB` attacker, which the true L4 query assumes away, and the oracle already accepts that ciphertext.
Classically the fresh X25519 still hides the next epoch; a quantum capturer who stays on path learns both sides and can relay.
Capacity one does not stop that split: T8 pops whatever key is queued for the epoch.
P5i calls this "suppress the flag"; that sentence is the overclaim to fix before anyone quotes the row.
