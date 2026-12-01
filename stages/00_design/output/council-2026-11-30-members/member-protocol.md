# LLM council: protocol design and formal security member

AI ruling input, 2026-11-30. This is not a human review. Written by one AI session through the protocol-design lens: key agreement, ratchet composition, what the ProVerif model shows, PCS/FS arguments, transcript binding and domain separation. Read: `docs/review-packet.md`, `docs/g3/QUESTIONS.md`, `docs/spec/proposals/v0.4-simplification.md`, spec v0.3 §1 to §4, §6.3, §7, §9 to §11 and §13 B/R rows, `stages/03_verify/output/m5_braid_review.md`, `stages/00_design/output/revision7_rulings.md` (Part 5, R7-01 to R7-08, R7-C7, R7-C8), `model/README.md` (healing, absorb queue, "does not show"), `model/proposals/README.md` and the threat model's residual risk 4. I fetched one primary source: the Signal ML-KEM Braid page, <https://signal.org/docs/specifications/mlkembraid/>, on 2026-11-30, to check the authenticator definitions and the stated rationale. I read no Signal code. I ran no cargo and no ProVerif, so every claim about model results below is cited from the repository's own records.

The numbering follows review-packet §8. `docs/g3/QUESTIONS.md` uses the same numbers 1 to 8, so each answer covers both. The two "smaller questions" are answered as S1 and S2.

---

## Part 0. Headline

- **M5: build C1a, amended (named "C1a+" here), and keep the published Braid as a reference document only.** The rule list is in Part 2. Confidence: medium.
- **Most important finding (Part 3, #1).** Sender-side healing needs a round trip. After a Braid epoch completes without interference, the proposer keeps sending under the old, compromised classical epoch until a frame of epoch c+1 reaches it (§9.1 "Repetition"). An attacker who holds the state copy and **only drops** the peer-to-proposer direction can therefore read up to about 240 blocks (≈7,680 frames) of the proposer's traffic after the "heal". Dropping is inside the H1a/H1b attacker class. H1a/H1b stay true because they query the keys of the absorbing epoch, not the entries a party actually sends with. In my judgment this is a likely break of the recovery promise as users will read it, though not of the claim as literally worded. Confidence: medium-high, from reading §9.1 and §9.2. The query that would show me wrong is in Part 3.
- Questions answered: 8 numbered plus 2 smaller, so 10.

---

## Part 1. The questions

### Q1. The chunked Braid: does carrying it in chunks inside authenticated frames keep the Braid's properties?

**Verdict.** Yes for secrecy and for the authentication the authenticator gives, provided four routing conditions hold (below). Two of the eight declared deviations change what is claimed. Deviation 3 makes the ek receiver's confirmation rest on chain keys only. Deviation 6 makes healing depend on a later classical step that the Braid's own analysis does not cover.

**Reasoning.**
- Chunking only changes how an object is delivered. The object MACs (MacHdr, MacCt) are checked on the reassembled object, so per-chunk authenticity is extra, not required. A poisoned chunk needs chain keys, makes the RS-reconstructed object fail its MAC, and halts. That is detection, not a secrecy loss.
- The Braid page itself says its internal authentication "could be removed" when a higher layer authenticates. Cairn's frame layer does authenticate, but it does not heal authenticity until absorption (§9.1). So the authenticator still earns its keep for an attacker holding chain keys but not the authenticator (L1), and in the window between completion and absorption (L2). The C1 model results agree.
- The conditions under which chunking is neutral:
  1. Classify every chunk and ACK by (state, kind, epoch) before any push.
  2. Verify a MAC only on a complete object that the current state expects.
  3. Let unauthenticated-by-MAC chunks trigger only "stop emitting" transitions (transitions 2 and 4), never key use.
  4. Never re-verify a duplicate object under an authenticator that has since been updated.

  The failed M5 build violated all four (M5-F3, F4, F6, and e16, the honest halt after a reboot).
- Deviation 3 (transition 13 on ACK(CT2) or ABS) means that "the ek receiver's key is confirmed" is forgeable by anyone holding chain keys. The repository's scratch query already shows this. The consequence is a desync that ends in an R-02 halt, not a secrecy loss, but it is a weaker property than the Braid's own epoch-agreement claim.
- Deviation 6: the Braid's PCS result (ProVerif, Opp-UniKEM-CKA lineage) covers the SCKA output. Cairn's healing also depends on §9's proposal and absorb flag, which the Braid analysis does not cover. That is where the real gaps are (Part 3, #1 and #2).

**Confidence.** Medium-high.

**What would show me wrong.** `healing_queue.pv` extended so the attacker may inject chunk-level objects that reassemble into mixed-epoch objects (object_id aliasing mod 2^14), with any H1 or L query flipping. Or a conformance search over (state, kind, epoch ∈ {e-2..e+1}) × reboot that finds an honest schedule that halts.

### Q2. The absorb flag: is stating the limit enough? Is C2b the right direction?

**Verdict.** Stating the limit is not enough, because it quietly cancels the L2 property that was used to justify keeping the authenticator over C1. C2b points the right way but does not suffice: an attacker who holds chain keys can turn a DATA_RK into a plain DATA, removing the proposal entirely rather than forging its flag. The real fix is structural (Part 3, #1): healing that does not depend on a step the peer must accept. Short of that, the second-best fix is authenticated, mandatory absorption keyed by the healed secret.

**Reasoning.**
- In the L2 window the authenticator has healed, so both parties share K_pq(e) and A(e+1) and the attacker knows neither. The attacker still holds chain keys until absorption. Forging absorb = 0, or stripping the proposal, keeps both sides on keys the attacker knows. The model's own note confirms it: H1a/H1b become vacuous in R's view, and no §9.2 row halts.
- Detection needs a check keyed by a secret the attacker lacks. Naming e_abs (C2) does not do it, because the attacker can rewrite it. A tag over (c+1, X_(c+1), e_abs) under a key derived from K_pq(e_abs) proves the proposer holds the key, but it does not stop omission.
- Omission can only be refused by the party that knows the peer has the key confirmed. With the amended CONF of Part 2 (a MAC'd ACK of CT under A(e+1)), the ek receiver learns this authentically. It could then refuse any later proposal from the peer that does not absorb e, and halt after a bounded number of the peer's old-epoch frames without one.
- This still leaves the drop-only attack of #1, so the root fix is the one in Part 3.

**Confidence.** High that stating the limit is not enough. Medium on the C2b+MAC design.

**What would show me wrong.** A `healing_queue.pv` variant in which, after epoch 2 completes passively, the attacker may forge flags and convert DATA_RK to DATA, with the query "every entry each party uses to send after its own completion of epoch 2 is secret, or that party halts". I expect it false for v0.3 and true for the structural fix.

### Q3. The resync ruling (an entry usable twice under the literal text)

**Verdict.** R7-01 is right and the spec text should change in v0.4. One interaction needs a sentence (below).

**Reasoning.**
- Single use follows from a monotone invariant: a sender never seals a RESYNC for a block that is not above its last announced block. The seal commits lease, announced block and frame in one commit before release.
- A byte-identical retransmission is the same (key, nonce, plaintext), so it is not reuse under AES-GCM-SIV or any AEAD.
- On the receiver side, R7-08 ("entry erased" for a resync entry means raising the floor, and the plaintext must match the opening entry) closes the twin problem.
- **Interaction.** R7-C7 defines r as "the last RESYNC block *accepted*". R7-08(ii) raises the floor for a resync entry that opened a frame "accepted *or dropped*". v0.4 should read r as "the largest block of a resync entry that opened a frame, accepted or dropped". Otherwise a dropped RESYNC(b) is re-dropped on every replay, at one AEAD trial and one commit each. Only a key holder can create that frame, so this is availability and flash wear, not secrecy.

**Confidence.** High.

**What would show me wrong.** The `m3-resync-entry-single-use` property test with reboots and power cuts at every commit point finds two distinct ciphertexts under one resync entry.

### Q4. SAS pairing: is the argument sound, and is the mode worth keeping?

**Verdict.** The argument is sound in the standard commit-then-reveal shape (ZRTP, Bluetooth numeric comparison). Keep the mode, but label it plainly as weaker.

**Reasoning.**
- Each side's SAS inputs are fixed before the other side's last random contribution is revealed. I's n_I is hidden by a commitment until after n_R. R's n_R is fresh after M's commitment. th12 covers only flights 1 and 2.
- Whichever session a man in the middle completes first, the other side's SAS depends on 256 bits M could not see when it fixed its inputs, so the match probability is about 10^-6 per attempt.
- Point 4 (equal th12, so equal ephemerals, so M lacks RK0, so conf fails) is correct because th12 covers every key-exchange public value except ct_s_R. ct_s_R is in th and the conf codes catch it.
- The worth of the mode: secrecy of a recorded SAS pairing rests on X-Wing (both halves), ML-KEM-1024 and FrodoKEM, with no optical secret. That is the same footing as every deployed post-quantum messenger, so the mode is worth keeping.
- Two conditions:
  1. A failed SAS must be visible and counted. M gets one 10^-6 try per user-visible failure, so the node should warn after repeated failures with the same claimed peer.
  2. Under C3 (suite 2), SAS pairings rest on X-Wing alone. That is acceptable for SAS, but should be stated, as C3's own text already suggests.
- The model treats the SAS as an authentic channel. The 20-bit bound is out of ProVerif's reach. Tamarin, with a bounded-guess oracle, could check the ordering argument.

**Confidence.** High on the argument. Medium on "keep".

**What would show me wrong.** A trace in which any input to either SAS can be chosen after the other party's nonce is revealed. For example, an implementation computing the SAS after flight 3 is processed over a th12 that includes flight-3 bytes, or n_I not being uniformly random (§6.5).

### Q5. Is C1a sound?

**(a) Is there a property beyond L1 to L3 that C1a loses?**

**Verdict.** No security property that I can identify, provided C1a keeps the epoch inside every MAC and KDF, the authenticator chain from B_init, ek validation, halting and erasure.

**Reasoning.**
- The Braid's split (header with hek, then ek_vector, ct1 before ek_vector) is a latency optimisation. Its security content is that MacHdr authenticates hek, which commits to ek. A MAC over the whole ek gives the same binding.
- What C1a does lose:
  - Parallel transfer, which is irrelevant on half-duplex LoRa.
  - Lineage to the Braid's published ProVerif analysis. That lineage is already broken by deviations 3 to 8.
  - The frozen M5a oracle.
- What it gains: half the objects and states, no pre-1.0 non-standard `libcrux` incremental API, and no 2,080-byte Encaps1 state in the cold record. It also builds on the standard ML-KEM in RustCrypto `ml-kem` that the code already uses for X-Wing, which is testable against ACVP.
- **Confidence.** Medium.

**(b) Should the CT MAC be keyed with the authenticator already updated by the decapsulated key?**

**Verdict.** Yes. It is the right choice even though no current query tells the two apart.

**Reasoning.**
- Keying with A' = Update(A, K) makes the CT MAC an explicit key-confirmation tag. It proves the sender of ct knew the K that the ek sender's dk yields from that ct.
- Under implicit rejection, a ct not made for ek yields K* = J(z‖ct). Nobody without dk knows K*, so nobody without dk can produce a MAC under Update(A, K*).
- With the old authenticator, the MAC proves only knowledge of A(e). An attacker who learned A(e) but not dk (a partial leak of the cold record, or an authenticator leaked before a fresh KeyGen) could substitute a malformed ct. The ek sender would queue a K* the peer does not hold: silent divergence. With the updated authenticator, the same substitution halts.
- Updated keying therefore turns ML-KEM's implicit rejection into explicit rejection.
- **Confidence.** High.

**What would show me wrong.** Query L4: the attacker is given A(e) only (no dk, no chain keys, but able to inject ct). Non-injective agreement for the ek sender on K. Expected true with updated keying and false with old keying. If both come out true, my argument is wrong or the model abstracts implicit rejection too strongly.

**(c) Should a failed MAC halt, when a chain-key holder can cause it?**

**Verdict.** Yes, halt, on one condition: no honest schedule may ever reach a MAC verification on a stale or duplicate object.

**Reasoning.**
- A chain-key holder can already halt the session (an invalid DATA_RK gives R-02), and can do worse: forge DATA frames that are delivered as user messages.
- Halting turns a silent compromise into a visible one. It is the fail-closed rule §9.2 already applies.
- The real risk is honest halts. M5's e16 (a duplicate HDR after reboot, verified under the updated authenticator) shows the danger. Routing must drop any object not expected in the current (state, epoch) before any verification.
- **Confidence.** High.

**What would show me wrong.** An exhaustive small-schedule search (loss, reorder, duplicate, reboot at every commit) that finds an honest run reaching B-02, B-03 or B-04.

### Q6. C7: is holding resync_entry(b) until RESYNC(b) is accepted sound, and does acting on an older report open anything?

**Verdict.** Sound. Items 1 to 5 plus the 2026-11-26 amendments close what I can see. One sentence should be added (Q3's r definition).

**Reasoning.**
- **Secrecy.** No new secret is held. RSK is held for the epoch anyway, and M1 already lists resync entries as an exception. One more tag in RAM.
- **Uniqueness.** After acceptance r = b and w = b+1, so the entry opens again only as the kept entry (byte-identical, no new plaintext). Item 1 means no message position moves, so no erased message key is re-derived.
- **Order.** Item 2 makes the acknowledgement state monotone (max-merge). A late or replayed old report cannot lower A or rewind L, and the reply rules (item 3) act only on reports that are ahead or equal.
- **Held-back frame.** An attacker can withhold an honest RESYNC(b) and release it later while the receiver is still in block b. The effect is at most one rule (f) or (g) reply, bounded by the limiter. That is the same capability as delaying it, which is already allowed.
- **Remaining point.** If a sender seals RESYNC(j), reboots and seals RESYNC(j+1), a late RESYNC(j) delivered while the receiver's b = j is accepted under C7. It moves nothing (item 1), and its report is older, so it is ignored (item 2). Fine.

**Confidence.** High on safety. Liveness rests on the scratch harness and the planned `c7_cap_liveness_reorder_small` search, not on proof.

**What would show me wrong.** The reorder-move liveness search finding a reachable state where A decreases, where a message entry is derived after erasure, or where a sender is capped forever while frames are delivered in some order.

### Q7. Capabilities: bound in the pairing transcript or in a control message?

**Verdict.** In a control message after pairing (as R7-C8 adopted), plus two rules:
1. The statement may never carry anything that changes keys, algorithms, labels or framing that affects metadata hiding.
2. Any privacy-relevant setting (C4b padding, if it is ever per-session) is monotone. It may be turned on by either side and never turned off within a session, or else it is fixed at pairing.

"Smallest profile until a statement arrives" is the right default.

**Reasoning.**
- **Transcript binding:** no downgrade, but the limits are frozen for the life of the pairing, which is wrong for a node that moves between carriers.
- **Control message:** an outsider can only drop it, which holds the sender at the floor (a throughput cost). An L1 attacker can lower limits to the floor, or raise them up to the sender's own profile, which causes K-04 drops (denial of service). It can already do worse.
- The downgrade that would matter is a security or metadata one. That is excluded only if the statement cannot express one. If padding ever became a capability, an L1 attacker could switch it off for the peer. Hence the monotone rule.
- The version of the statement envelope itself (R7-C8's mixed-build residue) is best bound once at pairing in v0.4, as the owner option in R7-C8 notes, so that a pre-envelope reading can never be induced.

**Confidence.** Medium-high.

**What would show me wrong.** A field in the 18-byte statement whose value changes any derivation, label or padding decision.

### Q8. Split trust: sound under non-collusion, and is the "PQ or symmetric" rule right?

**Verdict.** The rule is right for confidentiality layers but mis-scoped and incomplete. The claimed separation is plausible under non-collusion and no global observer, provided cells are re-encrypted per hop (unlinkable bytes) and fixed-rate on both legs. Nothing is specified, so this is an opinion, not a review.

**Reasoning.**
- **Scope.** Harvest-now-decrypt-later threatens secrecy, not authentication done at the time. Signature-only relay authentication need not be post-quantum for the HNDL claim, though it must be for an active quantum attacker later. Any authentication done by KEM is a secrecy layer and must be post-quantum.
- **Missing from the list:**
  - the entry-to-mailbox link (if it is classical TLS, a recording later links entry arrivals to mailbox queues by content or size, which undoes the separation);
  - the recipient's retrieval channel (it links the recipient's address to the queue);
  - descriptor distribution and pinning (how the mailbox key reaches the sender);
  - any bootstrap or DNS lookup that names the mailbox;
  - the cover-traffic schedule's own key material, if any.
- **Construction requirements:**
  - The layer stripped at the entry must change every byte of the cell (onion re-randomisation), or the entry's input and output cells link.
  - Replay protection per hop.
  - The constant rate must apply on the entry-to-mailbox leg too, or the mailbox sees bursts that correlate with the sender's activity known to the entry.

**Confidence.** Medium on the rule. Low on the construction (it does not exist yet).

**What would show me wrong.** A Tamarin or ProVerif unlinkability (observational equivalence) model of the two-hop path, with one compromised operator, that shows the separation.

### S1. Combiner: every secret in IKM, zero salt, HMAC-SHA-256 as a random function of the whole input

**Verdict.** Acceptable.

**Reasoning.**
- It is the same shape as PQXDH (HKDF with a fixed salt, all DH and KEM secrets concatenated into IKM) and as TLS 1.3's zero-salt extract.
- The LP encoding makes the parse unique, and the label appears in both IKM and info.
- The standard-model footing (HMAC as a dual-PRF with the key in the message) is weaker than the random-oracle argument the spec states. The spec states the random-oracle argument honestly, which is fine.
- Hygiene: the ratchet step passes K_pq with empty ct and pk (`("braid", K_pq, "", "")`). For C1a, bind ek and ct into K_pq itself (Part 2). ML-KEM is not MAL-BIND-K-CT or MAL-BIND-K-PK (Schmieg, 2024, "Unbindable Kemmy Schmidt"; from memory, not re-fetched). Binding ek and ct costs one hash and removes the question.

**Confidence.** High.

### S2. A 4-byte derived tag, looked up before decryption, with at most four trials

**Verdict.** Acceptable.

**Reasoning.**
- Tags come from independent HKDF output bytes, unlinkable without the chain key. A collision costs at most 4 AEAD trials. Replay finds no tag because the entry is erased.
- The only cost is the false-match rate already computed (~1.5×10^-5), which is availability only.
- Under C4a the lookup must search message and resync entries without the type. Keep the four-trial cap across both.

**Confidence.** High.

---

## Part 2. M5: what to build

### Recommendation

**Build C1a+ (C1a with the amendments below) as M5.** Keep the published Braid as the reference text for the authenticator and for the epoch and role discipline, but do not build its four-object machine.

The council stands in for the human review that ruling 3 of 2026-11-25 was waiting for. My vote ends the "experiment" status of C1a, provided:
- the merged model (rekey_auth into the healing_queue shape) reproduces L1 to L3 and H1/H2 at two epochs;
- the new queries L3r and L4 come out as predicted.

**Why not rebuild the Braid as specified:**
- All five critical findings are state-machine failures. Four objects and 11 states (5 for the ek sender, 6 for the ek receiver) give more such surface than two objects and 6 states (3 per role).
- The incremental interface is a pre-1.0 "non-standard API", checked only through what reduces to standard ML-KEM.
- No property the model can distinguish favours it.

**Why not something simpler (C1):** it loses L1 to L3 for 64 bytes per epoch saved.

**Confidence.** Medium.

**What would show me wrong.** Any merged-model query where C1a+ differs from the Braid. Or a liveness simulation in which the serial EK-then-CT exchange misses the R7 budget where the Braid meets it. The proposal's arithmetic says no: 19/27 against 20/28 on Meshtastic.

### Rule list (buildable)

**Constants and labels** (register all of these in §3 for v0.4; none reuse a v0.3 label):
- `PI = "cairn/v1/rekey_mlkem768_hmac-sha256"`.
- Suffixes: `":auth-init"`, `":auth-update"`, `":ek"`, `":ct"`, `":confirm"`, `":key"`, `":auth-input"`. No suffix is a prefix of another.
- The epoch e is u64 big-endian and starts at 1. Object kinds: 0 = EK (1,216 bytes = ek 1,184 ‖ mac 32) and 1 = CT (1,120 bytes = ct 1,088 ‖ mac 32). Kinds 2 and 3 are C-06.
- `object_id = (e mod 2^14)·4 + kind`.

**Key schedule** (HKDF-SHA-256; `H` = SHA3-256):
```
Update(A, e, k):   (root', mac') = HKDF(salt = A.root, IKM = k, info = PI‖":auth-update"‖u64(e), L = 64)
A(1)             = Update({root = 0^32}, 1, B_init)            B_init consumed by value, erased in the same commit
MAC_ek(e)        = HMAC(A(e).mac,   PI‖":ek"‖u64(e)‖ek)
prk              = HKDF-Extract(salt = 0^32, IKM = ss)
K_pq(e)          = Expand(prk, PI‖":key"‖u64(e)‖H(ek)‖H(ct), 32)
K_auth(e)        = Expand(prk, PI‖":auth-input"‖u64(e)‖H(ek)‖H(ct), 32)
A(e+1)           = Update(A(e), e, K_auth(e))
MAC_ct(e)        = HMAC(A(e+1).mac, PI‖":ct"‖u64(e)‖ct)        keyed by the UPDATED authenticator (Q5b)
CONF(e)          = HMAC(A(e+1).mac, PI‖":confirm"‖u64(e)‖H(ct))
```
Separating K_pq from K_auth keeps the absorbed key from also being the authenticator's input, a hygiene change from the Braid. The Braid uses one K for both.

**Root absorption.** This is unchanged from §9.1 for M5. The classical step absorbs the oldest confirmed key as the component `("mlkem768-rekey", K_pq(e_abs), "", "")` with `ctx = u32(c+1)‖u64(e_abs)`. ek and ct are already bound inside K_pq. RK_c absorbs only at that step. K_pq(e) is erased when popped. Part 3, #1 proposes changing *when* absorption happens in v0.4. M5 does not wait for that.

**Roles.**
- The ek sender of epoch e is I when e is odd and R when e is even. The role is derived from (e, own pairing role), never stored as a separate flag (M5-F1).
- A stored state whose machine state belongs to the wrong role for e fails to load (S-02).

**State, ek sender of e:**

| State | Event | Guard | Action | Next |
|---|---|---|---|---|
| Idle(e) | DUE (a condition that holds until taken) | queue = 2 | none | Idle |
| Idle(e) | DUE | queue < 2, RNG fails | ShowError | Idle |
| Idle(e) | DUE | queue < 2, RNG ok | KeyGen (store dk as the 64-byte FIPS 203 seed); EK object = ek‖MAC_ek(e); commit | EkSending |
| Idle(e) | Late(CT, e−1) | this party was the ek sender of e−1 | resend the stored CONF(e−1) bytes; no push | Idle |
| EkSending(e) | SLOT | allowance left | next EK chunk: data 0..k−1, parity k..254, then wrap to 0 | EkSending |
| EkSending(e) | C(CT, e) (first accepted chunk, any index) | header checks passed | buffer; stop EK (the implicit EK ack) | CtReceiving |
| EkSending(e) / CtReceiving(e) | C*(CT, e) | ordered checks (below) pass | Decaps; derive K_pq, K_auth, A(e+1); verify MAC_ct; commit {A := A(e+1), push (e, K_pq, confirmed), erase dk and ss, store CONF(e), e := e+1}; then send CONF(e) as ACK | Idle-as-receiver(e+1) = AwaitEk(e+1) |
| any | C*(CT, e), MAC_ct fails | | Halt B-04; the temporary A(e+1) is discarded | Halted |

**State, ek receiver of e:**

| State | Event | Guard | Action | Next |
|---|---|---|---|---|
| AwaitEk(e) | C*(EK, e) | MAC_ek verifies under A(e), then the FIPS 203 §7.2 ek check passes | store ek; commit | EkReceived |
| AwaitEk(e) | C*(EK, e) | MAC fails / ek check fails | Halt B-02 / B-03 | Halted |
| AwaitEk(e), EkReceived(e) | Late(CT, e−1) | this party was the ek sender of e−1 | resend CONF(e−1); no push | same |
| EkReceived(e) | SLOT | queue = 2 | none (no draw, no allowance used) | EkReceived |
| EkReceived(e) | SLOT | queue < 2, RNG fails | ShowError | EkReceived |
| EkReceived(e) | SLOT | queue < 2, RNG ok | Encaps(ek) → (ss, ct); derive K_pq, K_auth, A(e+1), MAC_ct; commit {A := A(e+1), push (e, K_pq, unconfirmed), CT object, erase ss and randomness}; send first CT chunk | CtSending |
| CtSending(e) | SLOT | allowance left | next CT chunk (data, parity, wrap) | CtSending |
| CtSending(e) | ACK with object_id = id(e, CT) | CONF(e) verifies under the stored A(e+1) | check B-05 first; mark K_pq(e) confirmed; e := e+1; commit | Idle(e+1) (now ek sender) |
| CtSending(e) | the same ACK, CONF fails | | Halt B-06 (new) | Halted |
| CtSending(e) | ABS(e) (the peer's accepted proposal popped K_pq(e)) | | as the CONF row, without a MAC check | Idle(e+1) |
| any | Other (any CHUNK or ACK not given its own row, including epochs other than e and e−1) | | B-01: entry consumed; no push; no state change; **no MAC verified** | same |

**Ordered checks at any transition that appends a key or increments e** (R7-35 order): B-05 (e+1 would wrap), then R-05 (queue already holds 2), then the row's own guard. For CT: length (C-06), then Decaps, then MAC_ct. The first failure decides the identifier, and nothing else of the row happens.

**Routing (closes F3, F4, F5, F6).**
- One function classifies every accepted CHUNK or ACK after the C-01 to C-04 and C-06 header checks: (state, kind, epoch from object_id) maps to exactly one of C, C*, Late, A, ABS or Other.
- The reassembler sees a chunk only if it is classified C or C*.
- Late is decided from the persisted state, never from the reassembler's 16-entry in-memory set (§11 item 5).
- EK chunks of epoch e arriving in EkReceived or CtSending are C-08 (no effect). The CT chunks the receiver is sending already act as the acknowledgement.

**Emission (closes F2).**
- Payload length = min(P, max(32, object_len)).
- Data chunks, then parity chunks, then wrap after index 254.
- Stopped only by the table's events and the per-party allowance (§10.5 recomputed for K_A = k_EK and K_B = k_CT).
- ACK/CONF frames are not counted against the allowance. Refill as in §10.5.

**Failure behaviour.** One `halt(id)` function:
1. Records the first id.
2. Erases dk, the encapsulation secrets, A, every queued key and the stored CONF.
3. Discards the reassembler.
4. Commits Halted before anything else.

No frame is sent afterwards. No code path returns an error without passing through `halt` (F13). FIPS 203 implicit rejection must be closed against ACVP decapsulation vectors that include modified ciphertexts before M5 is called done (§15.2).

**Storage.** The cold record holds e, the machine state, the dk seed, the stored ek or ct object for re-emission, A, the stored CONF(e−1), the queue (≤ 2) and allowance counters. Commit before any chunk or ACK is released and before a key enters the queue (F14).

### The five critical findings, one by one

| Finding | How C1a+ closes it |
|---|---|
| F1 roles never alternate | Role = f(e parity, pairing role), no flag. Unit `m5-roles-alternate-four-epochs`, with load rejecting an inconsistent role |
| F2 data chunks only | Rateless emission with parity and wrap. Units `m5-emission-order-data-parity-wrap`, `m5-one-lost-chunk-recovered`, `m5-any-k-distinct-chunks-complete` |
| F3 pushed whatever the epoch, kind or state | One classifier before any push; Other is B-01 with no push and no MAC check. Units `m5-route-before-push-exhaustive`, `m5-stale-object-after-reboot-no-halt` |
| F4 stale ACK confirms | An ACK counts only as CONF of id(e, CT) in CtSending with a valid MAC under A(e+1). A stale or foreign ACK is B-01. Units `m5-stale-ack-does-not-confirm`, `m5-forged-conf-halts` |
| F5 no re-ACK, no ABS | Late(CT, e−1) re-sends the stored CONF; ABS(e) advances. Units `m5-late-ct-reconfirms-identical-bytes`, `m5-lost-conf-recovers`, `m5-abs-confirms` |

### Oracle units (test-first; each line is the assertion)

1. `m5-kdf-mac-vectors-independent`: K_pq, K_auth, A(1), Update, MAC_ek, MAC_ct and CONF equal a python3.11 recomputation for fixed inputs.
2. `m5-mlkem-acvp-keygen-encaps-decaps`: ek, ct and ss equal the ACVP vectors, including implicit-rejection cases (modified ct gives the ACVP-specified K̄).
3. `m5-roles-alternate-four-epochs`: over four epochs the ek sender is I, R, I, R, and both queues pop identical (e, K) sequences.
4. `m5-role-inconsistent-state-fails-load`: a stored state with the wrong role for e gives S-02 on load.
5. `m5-emission-order-data-parity-wrap`: emitted indices are 0..k−1, k..254, 0, … until the stop event.
6. `m5-one-lost-chunk-recovered`: dropping any single chunk still completes the epoch.
7. `m5-any-k-distinct-chunks-complete`: every k-subset of indices reconstructs the object.
8. `m5-chunk-payload-length-rule`: EK and CT chunks have length min(P, max(32, len)) on every profile.
9. `m5-route-before-push-exhaustive`: for every state, kind ∈ {0..3} and epoch ∈ {e−2, e−1, e, e+1, e+2^14}, the classification matches the table; on Other the reassembler and the stored state are byte-identical.
10. `m5-stale-object-after-reboot-no-halt`: a duplicate EK(e) or CT(e−1) delivered after a reboot never reaches a MAC check and never halts.
11. `m5-first-ct-chunk-any-index-stops-ek`: CT completing without index 0 still stops EK.
12. `m5-rejected-chunk-changes-nothing`: a chunk failing C-01 to C-06 leaves the state byte-identical.
13. `m5-bad-ek-mac-halts-before-encaps`: B-02; no RNG drawn, no key queued, state Halted committed.
14. `m5-ek-modulus-check-halts`: an ek with a coefficient ≥ q under a valid MAC gives B-03.
15. `m5-bad-ct-mac-halts-erases-dk`: B-04; the stored authenticator is unchanged from before; dk is gone.
16. `m5-substituted-ct-under-old-auth-mac-halts`: a test-built ct* MAC'd under A(e) (the old authenticator) halts. This distinguishes updated keying from old.
17. `m5-stale-ack-does-not-confirm`: an ACK of id(e−1, CT), or any id other than id(e, CT), in CtSending gives B-01, no confirmation, e unchanged.
18. `m5-forged-conf-halts`: an ACK of id(e, CT) with a wrong CONF gives B-06.
19. `m5-late-ct-reconfirms-identical-bytes`: a Late CT(e−1) chunk yields exactly one CONF frame whose plaintext equals the first.
20. `m5-lost-conf-recovers`: with the first CONF dropped, the epoch completes within the allowance.
21. `m5-abs-confirms`: an accepted absorbing proposal popping K_pq(e) in CtSending gives confirmed, e+1.
22. `m5-epoch-wrap-halts` and `m5-epoch-wrap-changes-nothing-else`: at e = 2^64−1, B-05 is raised before any push or send.
23. The R7-16 units: `m5-no-new-epoch-at-queue-length-two`, `m5-due-stays-pending-at-queue-length-two`, `m5-transition-7-waits-at-queue-length-two` (renamed `m5-encaps-waits-at-queue-length-two`), `m5-lost-absorbing-proposal-does-not-halt`, `m5-third-key-halts-before-any-change`.
24. `m5-b-init-consumed`: `init` takes B_init by value; no copy remains in the store or the caller.
25. `m5-secrets-erased`: after each transition dk, ss and the randomness are absent from the encoded state and from RAM (wipe-on-drop test).
26. `m5-commit-before-release-power-cut`: with a power cut at every commit point, no CONF or chunk is released before its state is committed, no key is queued twice and no epoch completes twice.
27. `m5-halt-is-session-halt`: any B-0x or R-05 sets the session Halted, keeps the first id, erases secrets and drops the reassembler.
28. `m5-absorbed-keys-agree`: after absorption both parties' S_(c+1) are equal over 4 epochs with random loss and reordering.
29. `m5-mutation-suite`: each of the 17 M5-F15 mutations, plus "MAC_ct keyed by the old A" and "K_pq without H(ek)‖H(ct)", is killed by at least one unit above.
30. `m5-liveness-small-exhaustive`: two epochs, chunks k ≤ 2, moves {send, drop, reorder, duplicate, reboot}; from every state, fair delivery completes the epoch with no halt.

**Model queries** (`rekey_auth.pv` merged into the healing_queue shape: two epochs, the queue, attacker-chosen flags):
- H1a, H1b, H2, H2b, L1_S, L1_R, L1_STEP, L2_S, L2_R and L3 match the Braid column.
- **L3r** (new): the ek receiver's confirmation implies the ek sender accepted the same K. Expected **true** with CONF, and false without it.
- **L4** (new): leak of A(e) only. Agreement for the ek sender is true with updated keying and false with old keying.

---

## Part 3. Breaks and likely breaks, ranked

### 1. Likely break: a drop-only attacker defeats sender-side healing

**The issue.**
1. After a state copy at t, a Braid epoch begun after t completes with no injection.
2. The turn holder P proposes c+1 with absorb = 1 and, by §9.1 "Repetition", keeps sending under epoch c until it receives a frame under c+1.
3. Q accepts and moves to c+1.
4. An attacker who **only drops** Q→P frames, a move the H1a/H1b attacker class allows, keeps P in Proposing. P's subsequent user messages are sealed under epoch c, whose chains the attacker derives from the copy and the X25519 secrets. A quantum-later attacker can record now and decrypt later.
5. P is bounded only by the send cap: A + 240 blocks, about 7,680 frames.

H1a/H1b stay true because they ask about entries of the absorbing epoch, not the entries P actually uses. In Signal's SPQR a party mixes the new epoch key into its own sending as soon as it holds it. In Cairn the proposer needs one more inbound frame, which is exactly the frame the attacker drops.

**Fix direction (v0.4, not M5).** Decouple PQ absorption from the DH proposal.
- A party holding a confirmed key moves its **own sending chain** at once to a PQ-stepped chain, derived from the current epoch secret and K_pq(e).
- The peer, which holds K_pq(e) confirmed or not, precomputes and holds tags for the stepped receive chain beside the old one.
- After the first frame accepted on the stepped chain, the peer retires the old chain under the existing retention rule.

This also removes the forgeable absorb flag (#2): nothing remains for an attacker to strip.

**Confidence.** Medium-high, by reading. No model run.

**What would show me wrong.** In `healing.pv`, with H1a's attacker (drop allowed), query the secrecy of the message entry I uses for its first user frame after it has completed Braid epoch 1 and proposed. I expect it false. If it is true, I have misread the proposer's sending epoch.

### 2. Design gap, disclosed: absorption can be suppressed by a chain-key holder in the L2 window

This is residual risk 4. It nullifies L2, the property used to prefer the Braid or C1a over C1, for session healing. It is disclosed, but its consequence for the C1 versus C1a argument is not stated. The fix is #1, or failing that the C2b plus authenticated-absorption design of Q2. Confidence: high.

### 3. Weakness: the ek receiver's confirmation rests on chain keys only (deviation 3)

A forged ACK(CT2) makes the ek receiver propose absorbing a key the ek sender does not hold, giving an R-02 halt. This is denial of service by an L1 attacker and no secrecy loss. Fixed by CONF in Part 2 (query L3r). Confidence: high.

### 4. Implementation-class risk with protocol consequence: honest paths to a MAC failure

The M5 e16 case (a duplicate after a reboot verified under the updated authenticator) turns fail-closed into self-inflicted dead sessions. The rule "route before verify" must be a stated invariant in v0.4 text, not only in code. Confidence: high.

### 5. Minor: R7-C7's r must include dropped resync entries (R7-08 ii)

Otherwise a key holder's dropped RESYNC can be replayed for repeated AEAD trials and flash commits. Availability only. Confidence: medium.

### 6. Hygiene: K_pq is not bound to ek or ct in the absorbed component

ML-KEM is not MAL-BIND-K-CT or MAL-BIND-K-PK. The MACs prevent an attack in this two-party setting, so I know of no exploit. Bind them anyway (Part 2). Confidence that there is no exploit: medium-high.

### 7. Watch item: the capability statement must never express a privacy downgrade

This matters if padding (C4b) or anything else with metadata effect becomes per-session (Q7). Confidence: medium.

I found nothing I would call a break in pairing (P1 to P3 and SAS as argued), the frame layer, the combiner or the label registry.
