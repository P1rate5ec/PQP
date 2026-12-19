# Gate G3: package for the human cryptographer

> **Update 2026-12-19 (AI-written, no human review).** On 2026-12-02 the
> owner replaced gate G3 by **G3-AI**, an AI review: two independent AI
> review sessions of the core plus two cross-family AI members, each blind
> to the others, on one named commit (`stages/00_design/output/decisions.md`,
> "2026-12-02 (later)"). **G3-AI has not run. No human cryptographer has
> reviewed this project and none is booked.** G3-AI would not be a human
> review either. The packet below is kept as the reading list; its dated
> state is in [STATUS_SNAPSHOT.md](STATUS_SNAPSHOT.md) (latest update
> 2026-12-11) and the hashes in [ARTIFACTS.md](ARTIFACTS.md) were
> recomputed over `231e3d8`.

Prepared 2026-11-24 by the project's AI sessions for the owner (Bobby,
`DreadpiratePickles`) to hand to a human cryptographer. No human
cryptographer was engaged; the gate is now G3-AI (above). Gate G3 of the
wallet/registry plan was "a human cryptographer reviews spec v0.3 (or
v0.4) and the four open questions".

## The review that is asked for

A **cryptographic design review of the specification and the symbolic
model, before any more review of code**. The project does not ask the
reviewer to audit the implementation. The README's "How this was built"
section states the same, and states what "reviewed" has meant so far:
every review to date was done by an AI model session separate from the
session that wrote the work. There has been no human cryptographer review
and no audit.

## Reading order

1. [../../README.md](../../README.md) — the status table, "How this was
   built" (what AI review is and is not), and the open questions in
   the owner's words. The short entry point is
   [the review packet](../review-packet.md) (updated 2026-11-25): at most
   ten pages, eight questions, the state of the work, ruling R7-C7, and
   the two internet additions (capabilities, split trust).
2. [The wire specification](../../docs/spec/cairn-wire-v0.3.md) —
   revision 6, the frozen text. Revision 5 was ratified by the owner's
   merge of Phase 0; revision 6 was adopted under a provisional ruling
   and **the owner has not read or ratified it** (`decisions.md`). One
   reviewer found a path in which the literal text of §7.6 permits a
   resync entry to be used twice; the rulings record the interpretation
   the rebuild follows.
3. [The threat model](../../stages/00_design/output/threat_model.md) —
   what must not be claimed, including the residual risk behind open
   question 2.
4. [Revision 7 rulings](../../stages/00_design/output/revision7_rulings.md)
   and [decisions.md](../../stages/00_design/output/decisions.md) — the
   normative interpretation record, including which decisions an AI
   session took on the owner's behalf and he may reverse.
5. [The open questions](QUESTIONS.md) — restated with their spec
   pointers, as the review's focus.
6. [The symbolic model](../../model/README.md) — ProVerif 2.05 models,
   expected results (controls that must come out false included), and
   what the results do and do not show.
7. [REVIEW_RECORD.md](REVIEW_RECORD.md) — every review verdict to date,
   including the five FAILs of 2026-11-21 that started the rebuild.
8. [The live status page](../../docs/status.md) — what is on `main`,
   what is in flight, what is not built.

[ARTIFACTS.md](ARTIFACTS.md) holds SHA-256 hashes of everything above so
the reviewer can confirm the text they read is the text the project
means, and [STATUS_SNAPSHOT.md](STATUS_SNAPSHOT.md) is the dated picture
of the rebuild at packaging time.

## What is proven and what is not

Proven, mechanically: the known-answer tests, the specification lint,
the conformance tests (every constant read from the specification file),
the ProVerif runs against their expected results, `forbid(unsafe_code)`
in every workspace crate, the licence and advisory check, and the hash
manifest of protected files. Each rebuild milestone additionally passes
a mutation-testing review (deliberate source edits that the test suite
must catch) run by an AI session separate from the builder.

Not proven, and not claimed: timing or any other side channel;
anonymity; post-quantum authentication of anything other than in-person
pairing; healing against an attacker who injects frames during the
healing epoch; that flash really forgets a destroyed key (a hardware
question); any property of code that has not yet passed its review
gate. Nothing has run on a radio. Nothing has been audited.

Two implementation facts a reviewer should know before going further:

- The vendored FrodoKEM crate was modified in this repository by an AI
  agent, including a rewrite of its SHAKE output path from `unsafe`
  pointer casts to safe Rust. The upstream author has not seen the
  change ([vendor/README.md](../../vendor/README.md)).
- The Braid depends on `libcrux-ml-kem` 0.0.11, a pre-1.0 release,
  because it was the only maintained library found with the incremental
  ML-KEM-768 interface
  ([crates/cairn-primitives/README.md](../../crates/cairn-primitives/README.md)).

## How to send a finding

[CONTRIBUTING.md](../../CONTRIBUTING.md). Findings about the
specification text are the most wanted; findings about the models are
next. The owner reads everything sent to the repository.
