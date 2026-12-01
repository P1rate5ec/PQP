# Model of proposal C1 (specification v0.4)

Three ProVerif files that differ only in the post-quantum exchange (and, with it, in decapsulation: partial in the Braid file, total in the other two; a total variant of the Braid file gave the same results). They are evidence for [the v0.4 proposal](../../docs/spec/proposals/v0.4-simplification.md), not part of `make model`, and have not been reviewed by a human cryptographer.

| File | Exchange |
|---|---|
| `rekey_braid.pv` | The ML-KEM Braid of specification §10 (reference) |
| `rekey_bare.pv` | C1 as proposed: standard ML-KEM-768 ek and ct, `K_pq = KDF(ss, epoch, SHA-256(ek, ct))`, no MAC |
| `rekey_auth.pv` | C1a: the same, with the Braid's authenticator kept (a MAC on ek under the authenticator, a MAC on ct under the updated authenticator) |

Run one with `proverif model/proposals/rekey_auth.pv`. The recorded run is `results.txt`.

## Results

| Query | Meaning | Braid | C1 | C1a |
|---|---|---|---|---|
| H1a, H1b (4) | Healing, as §10.6 | true | true | true |
| H2, H2b | Controls, must be false | false | false | false |
| L1_S | Attacker holds all epoch-0 chain and resync keys, not `RK_0` and not the authenticator, and injects: the key the ek sender accepts is secret | true | **false** | true |
| L1_R | The same for the ek receiver | true | **not proved** | true |
| L1_STEP | The same attacker: the classical epoch that absorbs the ek sender's key is secret | true | true | true |
| L2_S | Full state copy at t; epoch 1 completes without injection and is not yet absorbed; epoch 2 runs with injection: the key its ek sender accepts is secret | true | **false** | true |
| L2_R | The same for the ek receiver | true | **not proved** | true |
| L3 | With L1's attacker, a key the ek sender accepts was made by the ek receiver | true | **false** | true |
| X_reach (7) | Sanity: the schedules are reachable, must be false | false | false | false |

"Not proved" is ProVerif's "cannot be proved". The attack is immediate by hand (the attacker sends an ek it made), but ProVerif did not rebuild a trace, so it is recorded as not proved and not as false.

## Bounds

As `healing.pv`: perfect primitives, one session per scenario, one schedule, no absorb queue, chunking and loss abstracted, first entry of each chain. ML-KEM decapsulation in `rekey_bare.pv` and `rekey_auth.pv` is total, as implicit rejection requires: a ciphertext not made for the key yields a value only the key holder knows. ML-KEM is otherwise ideal. In `S_CHAIN` and `S_LATE` every injected object comes straight from the attacker, which covers an attacker able to forge any CHUNK frame. The attacker of `S_CHAIN` gets no classical `RK_0`; that is why L1_STEP is true even for C1. L3 is non-injective agreement on the key for one epoch, for the ek sender only. The reverse ("if the ek receiver confirms, the ek sender accepted") is false in the Braid and in C1a, because the confirming ACK is protected only by chain keys. An independent AI reviewer reproduced all 57 results on 2026-11-24 and mutated the files: dropping the CT MAC check turns L1_S, L2_S and L3 false; dropping the ek MAC check turns L1_R and L2_R "cannot be proved"; keying the CT MAC with the old authenticator changes nothing. Nothing here says anything about availability: a failed MAC halts the session, which an attacker holding chain keys can cause in the Braid and in C1a.

## Item C2 (withdrawn)

`absorb_v03.pv` and `absorb_c2.pv` are cut down from `healing_queue.pv` by the independent reviewer: queue contents given directly, `RK_0` and the first queued key known to the attacker. The single query asks whether, at step 2, I can absorb epoch 2 while R absorbs epoch 1. It is reachable (the query is false) with the flag and with `e_abs` on the wire. The header of each file states the reductions.

## C1a+ (2026-11-30)

AI-written, no human review. Two small files for the C1a+ rule list the council adopted: K_pq and K_auth are separate KDF outputs of ss; the authenticator is a pair (root, mac) updated as `Update(A, e, K_auth)`; MAC_ct is keyed by the updated authenticator A(e+1); and the ek sender returns `CONF = MAC(A(e+1).mac, "confirm", e, H(ct))` in its ACK. Each file is cut down from `rekey_auth.pv` and keeps its primitives and total decapsulation. It covers one post-quantum epoch only: no classical ratchet, no healing schedule, one session per scenario, perfect primitives, chunking abstracted. Run times: ProVerif itself took 0.01 s on the old-key file. The CONF file's ProVerif time was not measured apart from its wall time of 1045 s, nearly all of which was spent waiting for the shared gate lock (another agent's gate run held it). The old-key file's wall time was 204 s, also mostly lock wait. Verbatim lines are in `results.txt`.

| Query | File | Meaning | Expected | Result |
|---|---|---|---|---|
| L3r | `rekey_c1a_conf.pv` | Attacker L1 (all chain keys; not the authenticator, not dk; injects any EK, CT or ACK): if the ek receiver marks K confirmed at E1, the ek sender accepted the same K at E1 | true | true |
| L3r control | same file, scenario `S_NOCONF` | The ek receiver confirms on a bare ACK, with no CONF check | false | false |
| L3 | same file | Kept from `rekey_auth.pv`: a key the ek sender accepts was made by the ek receiver | true | true |
| L1_S, L1_R | same file | The K_pq accepted (sender) and confirmed (receiver) stays secret from L1 | true | true |
| L4 | `rekey_c1a_oldkey.pv`, scenario `S_NEW` | Attacker given A(E1) in full (root and mac), not dk. It reads and injects CT but cannot read ek. MAC_ct is keyed by A(e+1). Claim: the ek sender accepts K for ek only if the ek receiver made K for that ek | true | true |
| L4 control | same file, `S_OLD` | MAC_ct keyed by the old A(e).mac | false | false |
| L4 ek-public | same file, `S_NEW_PUB` | As in `S_NEW`, but the attacker also reads ek | false | false |
| X_reach | both files | Sanity: confirmation and acceptance are reachable in every scenario (must be false) | false | false |

What the results show:
- CONF closes the gap noted under Bounds above, where a confirming ACK was protected only by chain keys. Against L1 the receiver's confirmation now implies agreement on K. This is non-injective agreement for a single epoch.
- In the `S_OLD` trace, the attacker sends an arbitrary ciphertext x and MACs it under the known A(e).mac. Implicit rejection then makes the ek sender accept `KDF(reject_ss(dk, x), ...)`, a key the ek receiver never made.
- Keying MAC_ct with A(e+1) blocks this attack, because forging the MAC then needs the decapsulated secret.

What the results do not show:
- **L4 depends on ek being hidden.** An attacker that holds A(e) and can read ek can play the ek receiver: it encapsulates to ek, derives A(e+1) and MACs its own ct. That is the `S_NEW_PUB` result, and no choice of MAC key prevents it. So L4 protects only against an attacker who holds A(e) and the CT-direction chain keys, but not the EK-direction chain keys. That is how `S_NEW` is modelled: EK travels on a private table.
- Nothing here covers availability, replay across epochs, more than one session or epoch, or the byte encoding.

How ML-KEM decapsulation is modelled, in both files and in `rekey_auth.pv`:
- `kdec(dk, kct(ek(dk), r)) = kss(ek(dk), r)`.
- Any other ciphertext x gives `reject_ss(dk, x)`, which only the holder of dk can compute. A ciphertext not made for ek therefore yields a fresh value the attacker does not know, not a failure.

Process note: the first run of `rekey_c1a_oldkey.pv` had a scoping bug. Because of how `if ... then out(...); P` parses, the ek sender stopped in `S_NEW` and `S_OLD`, so L4 came out vacuously true. The X_reach sanity queries caught it. The file was fixed, and only the second run is recorded.
