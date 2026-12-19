# The open questions

> **Update 2026-12-19 (AI-written, no human review).** None of these
> questions has a human answer. The "LLM council" of AI sessions gave AI
> rulings on questions 1 to 8 on 2026-11-30
> (`stages/00_design/output/council_2026-11-30.md`); among them, C1a was
> adopted as M5 (question 5). They are rulings reversible by the owner,
> not a cryptographer's review. The gate is now G3-AI (an AI review,
> owner's rule of 2026-12-02), which has not run.

Restated from the repository README on 2026-11-24, with the pointers a
reviewer needs; questions 5 to 8 added on 2026-11-25 to match
[the review packet](../review-packet.md), section 8, which is the
fuller text and keeps the same numbers. These are the focus of the gate
G3 review; answers about the code rather than the design are welcome but
secondary.

1. **The chunked Braid.** Does carrying the Braid in chunks, each inside
   its own authenticated frame, keep the properties the Braid text argues
   for? ([§10](../../docs/spec/cairn-wire-v0.3.md#10-ml-kem-braid),
   [§11](../../docs/spec/cairn-wire-v0.3.md#11-chunk-header))

2. **The absorb flag.** A holder of a full state copy can forge the
   one-byte absorb flag and leave the two absorb queues naming different
   keys, with no MAC failure and no halt (threat model, residual risk
   4). Is stating that limit enough, or does the proposal have to name
   the Braid epoch?

3. **The resync rules.** One reviewer found a path in which the literal
   text of §7.6 permits a resync entry to be used twice. The rebuild
   follows the ruling recorded in `revision7_rulings.md`; is the ruling
   right, and should the spec text change to match it?

4. **SAS pairing.** The short-authentication-string pairing mode rests
   on an argument in §6.3 that the model does not prove
   ([§6.3](../../docs/spec/cairn-wire-v0.3.md#63-sas-verification)).

5. **C1a.** Is a plain ML-KEM-768 rekey that keeps the Braid's
   authenticator sound as a replacement for the Braid? The published
   Braid stays the reference design until a human answers.

6. **C7.** Adopted by ruling R7-C7 before the answer: the receiver holds
   the resync entry of its current block until a RESYNC at that block is
   accepted. Is that sound, and does acting on an older acknowledgement
   report open anything?

7. **Capabilities.** Should each side's authenticated statement of frame
   and body limits be bound in the pairing transcript or in a control
   message after it, and what downgrade does each allow?

8. **Split trust.** Is the two-operator internet construction sound for
   the property it claims under non-collusion, and is "every layer
   counted toward a harvest-now-decrypt-later claim must be post-quantum
   or symmetric" the right rule?
