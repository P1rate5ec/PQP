# Review packet for an outside cryptographer

> **Update 2026-12-19 (AI-written, no human review).** This page is dated 2026-11-25 and is not refreshed below this note. Since then: the AI "LLM council" gave AI rulings on questions 1 to 8 (2026-11-30, `stages/00_design/output/council_2026-11-30.md`; C1a adopted as M5), and the owner replaced gate G3 by G3-AI, an AI review (2026-12-02), which has not run. No human cryptographer has reviewed the project. The dated state is in [docs/g3/STATUS_SNAPSHOT.md](g3/STATUS_SNAPSHOT.md); the live state is the README status table.

Written 2026-11-24, updated 2026-11-25 on the integration branch `P=QP`. Design only, no code walkthrough. Cairn is research code, written largely by AI sessions under one person's direction; no human cryptographer has looked at any of it. Every "checked" below means checked by another AI session. Please assume the authors share blind spots.

What would help most is finding what is wrong. Short answers are welcome. How to send them: [CONTRIBUTING.md](../CONTRIBUTING.md). Questions 1 to 6 (section 8) are about the radio core and matter most; questions 7 and 8 are about the planned extension to the internet, which is not specified or built.

## 1. What it is

Two people meet, their nodes pair over USB or Bluetooth, and afterwards exchange short messages over links that carry about 200 bytes at a time (LoRa meshes), with loss, reordering and no server. The aim is content secrecy against an attacker who records now and has a quantum computer later, and recovery after a device is copied once.

```
Pairing (§6)   RK0 = Combine( optical secret, X-Wing to each static key, X-Wing ephemeral,
                              ML-KEM-1024 ephemeral, FrodoKEM-1344 ephemeral ; transcript )
               conf_I, conf_R = HMAC under a key from RK0
Epoch c (§9)   S_(c+1) = Combine( RK_c, X25519(x_(c+1), X_c) [, K_pq(e) ] );  RK, two chains, two resync keys from S
Chain (§7)     BK_(j+1) = Expand(BK_j);  32 entries (key, nonce, 4-byte tag) per block; one entry per frame
Frame (§7.1)   type(1) || tag(4) || AES-256-GCM-SIV(key, nonce, AAD = type || tag)
Re-key (§10)   ML-KEM Braid, its four objects erasure-coded into CHUNK frames, each inside an ordinary frame
               K_pq(e) enters the session only when a later classical step absorbs it
Store (§8)     every commit re-encrypts state under a one-way-ratcheted wrapping key; the old key is destroyed
```

In v0.3 there is no per-message signature, no server and no negotiation. Ed25519 and ML-DSA-65 sign device certificates only. Section 7.1 proposes the first negotiated item.

Frozen text: [cairn-wire-v0.3.md](spec/cairn-wire-v0.3.md), SHA-256 `24c5da1cfc63bf0143a427385de54cbe8d01ad7e75f95f7a19009cc9de11a894`. Rulings on points it leaves open: [revision7_rulings.md](../stages/00_design/output/revision7_rulings.md).

## 2. Threat model in one page

Full text: [threat_model.md](../stages/00_design/output/threat_model.md).

| Adversary | Meant to resist | Not resisted |
|---|---|---|
| Records everything, quantum computer later | Reading content | Knowing a transmission happened |
| Active on the radio, now | Forgery, replay, downgrade | Jamming, dropping |
| Traffic analyst | Cairn's bytes carry no sender, counter or epoch | Type byte, length, timing, carrier headers: who talks to whom is visible |
| Copies a device once, then leaves | Erased messages; messages after a healing epoch has been *absorbed* | Up to 64 skipped keys per contact, one retained epoch, stored history |
| Copies a device and then injects | Nothing is promised | Can suppress healing with no halt |
| Breaks one algorithm family | A recorded optical pairing holds while X25519, ML-KEM, FrodoKEM or the unseen optical secret holds | Someone active at pairing who has the optical secret and has broken X25519 and ML-KEM-768 |

Outside scope: side channels, fault injection, flash image rollback (no monotonic counter), compromised phones, anonymity. The internet privacy layer of section 7.2 would add a metadata claim of its own; none is made today.

## 3. Claims

[pq-claims.md](pq-claims.md) has one row per property, with the model query it rests on and the state of the code. In short:

- Rest on a model query, within bounds: content secrecy of a recorded optical pairing (P1), authentication of DATA frames in classical epoch 0, given that the pairing gave both peers one secret root (P2), forward secrecy in epoch 0 (P3), pairing agreement with X25519 broken (P2p while the optical secret is unseen; P2s with the six-digit comparison taken as ideal), recovery against a passive attacker, classical (P4) or quantum (P5).
- Argued only: secrecy of a recorded SAS pairing (P1s), the six-digit bound itself (P2s), certificates (P2k).
- Not provided: metadata (P6, P6c), recovery against an attacker who injects (P5i), rollback detection (P7).

**A gap we found while writing the claims, and closed within bounds.** The agreement query P3 had only been run with X25519 sound and the lattice schemes broken, the opposite of the attacker the project is about. On 2026-11-24 it was run with ML-KEM as the only sound family: true with the optical secret unseen, true in SAS mode with an ideal comparison. With the optical secret seen, an attacker who controls the link can complete a pairing under its **own** identity, with no primitive broken (by argument from the trace of `P3_pq_known_any`, which was run with X25519 and FrodoKEM broken; the threat model states the man-in-the-middle case), but not under the intended peer's device key (`P3_pq_known_peer` is true). Only the identity shown to the user tells the two apart, and that rests on certificates (P2k). A classical-only healing query was added as well. Files, bounds and results: [model/README.md](../model/README.md), "Post-quantum agreement and classical-only healing".

## 4. Where the work stands (2026-11-25)

The status table in [README.md](../README.md) is the one record; this is its summary. Every review named here is by a separate AI session.

- **Merged:** the resync rebuild (M3) and the classical ratchet's state machine (M4a), pull request 32; the ratchet connected to the session (M4b), pull request 40. Reviews: pass with fixes, test-only.
- **In progress, not merged:** M7, the node opening sessions that ratchet (branch `pqp/u2-m7`). Its first review failed (copies of `S_0`, `B_init` and a spent `x_0` stayed in live state); fixes are under way. Until M7 lands, the node opens epoch-0 sessions only, so recovery after capture runs only in the core's own tests, not in the node or the simulated demo.
- **Not rebuilt:** the ML-KEM Braid (M5). Its first review failed with five critical findings. M5 waits for this review. The published Braid stays the reference design; C1a (section 6) is an experiment until a human has reviewed it (ruling 3 of 2026-11-25 in [decisions.md](../stages/00_design/output/decisions.md)).
- **Simulated conversations:** `make accept-smoke` fails 1 of 800 conversations (seed 4008), traced to the case C7 addresses. The 10,000-per-cell run, the §16 vectors and the held-out suite are not built. Nothing has run on a radio.
- **Internet:** a plan and research notes only; no specification text, no model, no code.

## 5. The symbolic model and its bounds

ProVerif 2.05. [model/README.md](../model/README.md) states every abstraction. The ones most likely to matter:

- Perfect primitives. X25519 as a KEM in the pairing files. X-Wing modelled internally.
- Pairing: unbounded sessions, but certificates abstracted, SAS comparison an authentic channel (the 10^-6 bound is argued in §6.3), attacker-device attempts in one orientation and optical mode only, no SAS secrecy query. In the agreement files of section 3: A always initiator, and no attacker-device attempts in the SAS and stolen-key files.
- Messages: classical epoch 0 only, three blocks of two entries, distinct tags, no power loss, no resync (§7.6).
- Healing: one session per scenario, fixed schedules, at most two epochs and three classical steps, no injection of re-key objects until the epoch completes.
- Absorb queue: modelled with the one-byte flag and attacker-chosen flags (`healing_queue.pv`), capacity two.
- Liveness is not in the model. Chunking and loss are an attacker-controlled network.
- Not modelled at all: C7, the capability statement, the internet privacy layer.

Controls that must come out false (H2, H2b, X_P2c_plain, X_M1_lazy, reachability) do.

## 6. The v0.4 proposal

Full text: [v0.4-simplification.md](spec/proposals/v0.4-simplification.md). Nothing in it is adopted into a specification; C7 alone is adopted as a ruling, ahead of your answer.

| Item | Change | Our view |
|---|---|---|
| C1 | Plain ML-KEM-768 rekey instead of the Braid | Stopped: loses defence in depth and key confirmation, not healing itself (below) |
| C1a | C1 with the Braid's authenticator kept | Looks simpler at the same model results; an experiment, not the reference; question 5 |
| C2 | Name the absorbed epoch in the proposal (7 bytes) | Withdrawn: a state-copy holder rewrites it, and the divergent state stays reachable |
| C3 | Pairing without FrodoKEM and ML-KEM-1024 (18 KB instead of 64 KB) | Undecided: drops the only unstructured-lattice KEM |
| C4 | Frame type inside the ciphertext; optional padding | Adopt the first; padding costs about 25% airtime on an assumed message mix |
| C5 | State that carriers reveal who talks | Adopt |
| C6 | Rotate flash slots | The present layout lasts about half a year at 1,000 frames a day, under assumed endurance |
| C7 | Keep the resync tag of the current block | Adopted by ruling R7-C7 on 2026-11-25; question 6 |

**C1 and C1a.** Re-key objects already travel inside frames whose keys descend from the post-quantum pairing root, so an outsider cannot inject them, and an attacker with a full state copy holds the authenticator too. From that, C1 argued the Braid's MACs add nothing. Our models say otherwise: for an attacker who holds chain keys but not the cold state (L1), in the window after an epoch completes and before it is absorbed (L2), and for the ek sender's agreement on the key (L3, implicit rejection means a wrong ciphertext still yields a key). How serious: healing (H1a, H1b) is true for C1 as well; under L1 the absorbing epoch stays secret because `RK` is not a chain key; under L2 the session stays secret if `K_pq(1)` is absorbed, and if absorption is suppressed the Braid does not heal either. The ek receiver's confirmation is an ACK under chain keys, forgeable by this attacker in all three variants. Results: [model/proposals/README.md](../model/proposals/README.md). C1a sends `ek || MAC` and `ct || MAC`, the second under the authenticator updated with the new key, and gives the same model results as the Braid at 2,336 bytes instead of 2,368, with two objects instead of four and a standard ML-KEM interface. Its KDF labels, transcript and state machine are not written; it is not implementable as it stands.

**C7, adopted by ruling ahead of your answer.** §7.6 line 604 holds the receiver's resync tags from w = 1 + max(b, r), where b is the receive block of the chain and r the last RESYNC block accepted from the peer. If a message (j, 0) arrives before the RESYNC that announced block j, b is already j, the RESYNC finds no tag, and rule (g), which acts only on an accepted RESYNC, never fires. A sender held at its cap by a peer it cannot hear then stays there. A channel that only reorders, and loses nothing, is enough. This is the cause the M7 review gave for the one failing simulated conversation (seed 4008).

The ruling (R7-C7) reads line 604 with **w = max(b, r + 1)**: the tag of `resync_entry(b)` is held until a RESYNC at block b is accepted. Accepting such a late RESYNC(j) with j = b:

1. moves no message position: b, the next expected entry of block b, the look-ahead blocks and the skipped keys stay as they were, and no erased key is derived again;
2. acts on its acknowledgement fields only where they are ahead of what the receiver already acted on; an older report is accepted as a frame (entry used once, plaintext not delivered twice) and changes nothing;
3. lets rule (g) and the other reply rules act as on any accepted RESYNC, still bounded by the reply limiter;
4. sets r = b and w = b + 1, so the entry is not recognised again except as the kept entry of line 604 (a byte-identical retransmission);
5. does not extend to a RESYNC delayed beyond its own block (j < b): that one is still not recognised.

Cost: one more 4-byte tag per live chain; no new secret held, since `RSK` is held for the epoch anyway; the sender's view of the receiver can be older than it could be, and item 2 keeps that from moving anything backwards. Measured in one scratch harness (proposal C7), not by the repository's tests, at one message a minute with every pair swapped: before, 32 hours to 5.2 days to recover; after, 0 of 1,200 conversations fail and recovery takes 29 messages. State: the ruling is written on branch `pqp/u2-m7` (`1a2391a`), not yet merged; the code still opens the window at 1 + max(b, r) (`resync/receiver.rs`, checked on `P=QP` at `2424082` and on `pqp/u2-m7`); the ruling names nine conformance units, to be written before the code, none merged. The frozen v0.3 text is not edited; v0.4 would carry the line. Reversal is one ruling and one function.

## 7. Two additions planned for the internet

The plan ([2026-11-25-p-eq-qp.md](superpowers/plans/2026-11-25-p-eq-qp.md)) follows an outside assessment of the same day ([kimi-assessment-2026-11-25.md](../research_notes/Internet%20privacy%20reimagining/kimi-assessment-2026-11-25.md), by an AI model, which did not run the tests). Neither item below has specification text, a model or code.

### 7.1 Authenticated per-session capabilities (plan U5, assessment F3)

Today each side checks frames only against its own carrier profile: the sender refuses a frame longer than its profile's `max_frame` (`session/send.rs`), and the receiver discards one longer than its own, before any lookup, returning nothing and no error (`session/receive.rs`). The profiles range from 182 to 65,535 bytes, and the largest still uses 249-byte chunks (`profile.rs`). Two peers on different profiles can therefore lose frames with no error at the session's interface. Whether the node reports it is not checked.

The proposal: each side states its maximum frame, maximum body, fragmentation and carrier features inside the authenticated session. The sender obeys the peer's statement. Before one arrives, it uses the smallest profile. An older or replayed statement is refused. Incompatible versions fail with an explicit error and send nothing. As proposed, the statement names no algorithm and changes no key; whether "carrier features" must stay free of any cryptographic choice is part of question 7.

Two places to bind it, as we read them (not modelled):

- **In the pairing transcript**, under `conf_I` and `conf_R`. Altering it means breaking pairing agreement; but it is fixed for the life of the pairing, so a move between LoRa and the internet needs either a statement made in advance for every carrier or a new pairing.
- **As a control message after pairing**, inside DATA under chain keys, with a monotonic generation. It can change per carrier. An outsider who drops it holds the sender at the smallest profile, a cost in throughput, not a disclosure. An attacker holding chain keys (L1 in section 6) could forge it, and so set the peer's limits.

### 7.2 Split-trust internet privacy (Tier B of the [2026-11-25 proposal](../research_notes/Internet%20privacy%20reimagining/proposal-2026-11-25.md), section 3)

Two hops run by different operators. The sender wraps each fixed-size cell for the mailbox and then for an entry relay, each layer a hybrid classical and post-quantum encryption to that hop's key (no byte format yet; the mailbox key would be pinned in a descriptor carried inside the session). Cells go out at a constant rate, so automatic replies such as RESYNC and acknowledgements ride the schedule. One 512-byte cell every 10 seconds is about 4.4 MB a day. Not yet decided: whether the recipient also retrieves through an entry relay.

**Claimed property, under the assumption that the two operators do not collude:** the entry learns the sender's address, connection times and the next hop, not the queue; the mailbox learns the queue capability, arrival and retrieval times, cell counts and the entry path, not the sender's address; neither learns content, type or length; and a recording of the traffic does not let a later quantum attacker undo that separation, provided every layer counted toward that claim is post-quantum or symmetric. The rule we propose is exactly that: a layer counts toward a harvest-now-decrypt-later claim only if it is post-quantum or symmetric (message ratchet, client-to-relay link, relay authentication, queue envelope, invitation).

**Not claimed:** anything if the two operators collude; anything against a global observer, or a local observer watching both ends; anonymity in a small user set (fifty users hide little); resistance to intersection over time (who is online when) or to confirmation attacks (an observer who suspects a pair and tests it by delaying or dropping cells). Two relays are not a mixnet. Fixed-size cells remove length, not timing at the edges.

## 8. Questions

1. **The chunked Braid.** Does carrying the Braid in chunks, each inside its own authenticated frame, keep the properties the Braid text argues for? Cairn departs from it in eight declared places (§10, start). ([§10](spec/cairn-wire-v0.3.md#10-ml-kem-braid), [§11](spec/cairn-wire-v0.3.md#11-chunk-header))
2. **The absorb flag.** A holder of a full state copy can forge the one-byte flag and leave the two queues naming different keys, with no MAC failure and no halt. Is stating that limit enough? We first thought naming the epoch (C2) would help; our model says not. Is C2b (mandatory absorption once a key is confirmed) the right direction?
3. **The resync rules (§7.6).** One reviewer found a path in which the literal text permits a resync entry to be used twice. The rebuild follows a recorded ruling. Is the ruling right?
4. **SAS pairing (§6.3).** Commit-then-reveal, six digits, salt over flights 1 and 2. Is the argument sound? Is the SAS mode worth keeping, given that it has no optical secret?
5. **Is C1a sound?** Specifically: (a) is there a property of the Braid, beyond L1 to L3, that a plain rekey with an authenticator loses in this setting; (b) is it right to key the ciphertext MAC with the authenticator already updated by the decapsulated key, given implicit rejection; (c) should a failed MAC halt the session, when someone holding chain keys can cause it? On (b): none of our queries distinguishes the updated authenticator from the old one.
6. **C7, the resync window under reordering (§7.6, section 6).** Adopted by ruling before your answer. Is holding the entry of the current block until a RESYNC at that block is accepted sound? Does accepting a RESYNC after messages of its own block, and acting on an acknowledgement report older than one already applied, open anything that items 1 to 5 of the ruling do not close?
7. **Capabilities (section 7.1).** Where should the statement be bound: the pairing transcript, or a control message after it? What downgrade does each allow, and is "smallest profile until a statement arrives" the right default?
8. **Split trust (section 7.2).** Is the construction sound for the property it claims, under non-collusion? Is "every layer counted toward a harvest-now-decrypt-later claim must be post-quantum or symmetric" the right rule, and is the list of layers complete?

Smaller questions: the combiner (§4.2) puts every secret into IKM with a zero salt and relies on HMAC-SHA-256 as a random function of the whole input; is that acceptable? Is a 4-byte derived tag per frame, looked up before decryption with at most four trials, acceptable?

## 9. What not to spend time on

Code. The primitives are third-party crates with known-answer tests; two facts matter at design level: the vendored FrodoKEM crate was changed by an AI agent and its author has not seen the change, and the Braid uses `libcrux-ml-kem` 0.0.11, a pre-1.0 release with a non-standard interface. The pinned `x-wing` crate is being compared with draft 11 of X-Wing (plan U8); the result is not in this packet. The wallet link and the key registry are parked and out of scope.

The dated record of every review so far, including five that failed, is in [REVIEW_RECORD.md](g3/REVIEW_RECORD.md).
