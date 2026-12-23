# Cairn symbolic model (ProVerif)

A ProVerif model of the security claims of the wire specification
`docs/spec/cairn-wire-v0.3.md`: pairing (§4, §6), the message layer (§7) and
healing (§9 classical ratchet, §10 ML-KEM Braid). Run it with `make model`.

## Specification revision

The model was written against revision 2 of the specification (SHA-256
`43cc01056ddf23110707d8dbf61217871bb83df7f0fe9c77a23ba4eb57cafcb1`), checked
against revision 4 (commit `000dcf2`, SHA-256
`362afc08a2de94d3c55cb86d732a2ef455cef91d84625e50a66521c5de615ceb`), and its
query statements are those of **revision 5** (commit `69c80d4`, SHA-256
`7dabdba89f5b9027a43c025f38df182abec2756a2fbcef8e68c3397ef007a5d9`).

Revision 5 changed wording only, after this model's first results:

- P2c (§6.6) now claims secrecy only for an RK0 that the honest I and the
  honest R derived together. That is what query P2c checks. The revision 4
  statement (each party's RK0 is secret) is false; it is recorded as finding
  F1 in `stages/03_verify/output/model_findings.md` and kept in every run as
  the control `X_P2c_plain`, expected false.
- P2a and P2b begin "In optical mode"; the model checks them in optical mode.
- M1, H1a and H1b say the key and nonce of an entry are secret and the tag is
  public. The model queries secrecy of the whole entry, from which key, nonce
  and tag are one-way functions, and sends the tag in clear.

Between revisions 2 and 4 the statements of P1 to P3 (§6.6), M1 and M2
(§7.7) and H1a, H1b, H2 and H2b (§10.6) did not change.

Where revision 3 changed the steps, the model follows revision 3 and 4, not
revision 2:

- `pairing_lib.pvl`: the responder records its Pending session (event `RPending`)
  **before** it sends flight 4 (§6.4, revision 3). In revision 2's order
  flight 4 went out first, so a run in which R stops between sending flight 4
  and saving would give a Done of I with no Pending save of R, against P3's
  first half. The model was not run in revision 2's order.
- `pairing_lib.pvl`: the SAS transcript hash uses the label `cairn/v1/pair/th12`
  (constant `L_th12`), revision 3's name.
- `pairing_lib.pvl`: the hello frame is under the resync entry of block 1
  (`BLOCK1` in `hello_key`), as revision 3 names it.
- `messages.pv` and `healing.pv`: no step of these files changed between
  revisions 2 and 4.

No step of the model follows revision 2's order where revision 4 differs.
Revision 4 changed §6.4's handling of an unconfirmed Pending session (the user
is asked instead of automatic deletion); the model never deletes a Pending
session, so the change does not touch it.

Specification revision 6 (2026-11-18) changes the input order of the Braid
header hash `hek` (§10.2, §10.3): SHA3-256 of ek_vector followed by ek_seed.
`healing.pv` represents `hek` only abstractly: the header is the constructor
`hdr(dk)`, the ek vector is `ekv(dk)`, and the check of §10.3 Ct1Sampled is the
reduction `hek_ok(hdr(dk), ekv(dk)) = true` (`healing.pv:30-32`), which names
no hash function and no input order, so the change does not reach the model.
The comment on that reduction still writes revision 5's order and was not
edited. No other model file mentions `hek`. No query changed, and the model
was not re-run for revision 6.

## Installing ProVerif

ProVerif 2.05, installed through opam:

```
brew install opam
opam init
opam install proverif
eval $(opam env)
proverif --help    # first line: "Proverif 2.05"
```

`make model` runs `proverif` from the path; give another binary with
`make model PROVERIF=/path/to/proverif`. If ProVerif is missing, the target
stops with a one-line message.

## Files and what `make model` does

| File | Covers | Queries |
|---|---|---|
| `pairing_lib.pvl` | §4, §6.1 to §6.5: primitives, roles I and R, scenario process | none (library) |
| `pairing_p1.pv` | scenario S_P1 | P1, X_reach_pairing |
| `pairing_p2a.pv` | scenario S_P2a | P2a, X_reach_pairing |
| `pairing_p2b.pv` | scenario S_P2b | P2b, X_reach_pairing |
| `pairing_p2c.pv` | scenario S_P2c | P2c, X_reach_pairing, X_P2c_plain |
| `pairing_p3_optical.pv` | scenario S_H, optical mode | P3, X_reach_pairing |
| `pairing_p3_sas.pv` | scenario S_H, sas mode | P3, X_reach_pairing |
| `pairing_p3_roles.pv` | scenario S_H, optical mode, each device in both roles | P3, X_reach_pairing |
| `messages.pv` | §7.1 to §7.5, §7.7, §9.1 epoch 0 | M1, M2, X_M1_lazy, X_reach_messages |
| `healing.pv` | §9.1, §9.2, §10.1 to §10.6 | H1a, H1b, H2, H2b, X_reach_healing |
| `contacts_intro.pv` | draft v0.4 contacts §17.7 (introduction); `make model-contacts` | IN1, IN2, IN3, X_reach_intro |
| `contacts_cold.pv` | draft v0.4 contacts §17.6, §17.8 (cold contact); `make model-contacts` | CC1 to CC7, X_reach_cold |
| `expected.json` | per query ID: the expected result and how many sub-queries each file has | |
| `results.txt` | written by `make model`: one line per file and query ID with results and seconds | |

Pairing is split into one file per scenario that share `pairing_lib.pvl`.
A single file with all five scenarios was stopped unfinished after 400
seconds; split, no run takes more than about 6 minutes (table below). A
model file names its library on a line `(* LIB pairing_lib.pvl *)`, and the
checker passes it to ProVerif as `-lib`. Query IDs that span files (P3, X_reach_pairing) match only if every
sub-query in every file gives the expected result.

`scripts/check_model.py run` runs ProVerif on each file in turn, writes the
run log to `target/model/run.log` and the results to `model/results.txt`, and
compares every result with `expected.json`. Each entry there has the form
`{"expect": true|false, "count": {"<file>.pv": n}}`; a missing, unreadable,
failed or timed-out model file, or a file whose number of sub-queries for an
ID differs from `count`, is a finding and makes `make model` fail. Each query in a model is preceded by a comment
`(* QUERY <ID> *)` and a one-line plain statement; an ID that labels several
sub-queries matches only if all of them give the expected result.
"cannot be proved" never matches, whatever is expected. All queries of a file
are in one `query` declaration, so ProVerif saturates once per file.

Query IDs are those of the specification (§6.6, §7.7, §10.6, §14). The IDs
starting with `X_` are model sanity checks added here, not specification
queries:

- `X_reach_pairing`, `X_reach_messages`, `X_reach_healing` are reachability
  checks, expected **false** (`not event(...)` is false means the event is
  reachable). They show that the honest runs the secrecy and agreement
  queries talk about actually happen, so that a "true" is not vacuous.
- `X_P2c_plain` is the revision 4 statement of P2c (each party's own RK0
  with its intended peer is secret). It must be false: finding F1.
- `X_M1_lazy` is a control for M1: the same reveal plus the block key of the
  target's block, which a careless implementation would still hold. It must
  be false (the attacker derives the entry), showing that M1's reveal is
  strong enough to matter.

H2 and H2b are the specification's own controls; both must be false.

## Results of the last run

`model/results.txt` is written by `make model` (one line per model file and
query ID: results in order and seconds for the file). It is the record of
the last clean run:

- run on commit `71f9e33` (all model, checker and expected files as
  committed there; nothing else changed), started 2026-11-18 01:05 UTC;
- ProVerif 2.05, files run one after another on one core of an 8-core Mac;
- `make model` exit 0, 1014 s in all; checker verdict MATCH.

| File | Seconds |
|---|---:|
| `pairing_p1.pv` | 9.7 |
| `pairing_p2a.pv` | 157.3 |
| `pairing_p2b.pv` | 76.6 |
| `pairing_p2c.pv` | 19.3 |
| `pairing_p3_optical.pv` | 210.3 |
| `pairing_p3_sas.pv` | 179.9 |
| `pairing_p3_roles.pv` | 360.2 |
| `messages.pv` | 0.2 |
| `healing.pv` | 0.6 |

ProVerif prints "Termination warning: Selecting an hypothesis matching the
conclusion" for four pairing files (advice in case saturation does not stop;
it did stop) and "identifier sid rebound" for `messages.pv` (a shadowed name).
No other warning.

## What the results may be claimed to show

One sentence per query ID, with its bounds. A "true" is a ProVerif proof
for the symbolic model described below, under perfect cryptography;
nothing more. The session bound differs by file: unboundedly many sessions
in the pairing files; unboundedly many sessions but a bounded number of
message positions in `messages.pv`; and one session per scenario in
`healing.pv`.

- **P1.** In optical mode, with every key-exchange secret broken but `os`
  secret, the RK0 that each honest device computes in a run where it
  received its intended peer's key is secret, with each device in both roles
  and no attempts with attacker devices.
- **P2a.** In optical mode, with `os` known and every family broken except
  X25519 (modelled as a KEM), the RK0 each honest device computes with its
  intended peer is secret; A is always initiator, no attacker devices.
- **P2b.** As P2a with ML-KEM the only sound family.
- **P2c.** In optical mode, with `os` known and every family broken except
  FrodoKEM, an RK0 that the honest I and the honest R derived together in
  one attempt is secret (matched session, revision 5 wording); each device
  plays both roles. Per-party secrecy is false (`X_P2c_plain`, finding F1).
- **P3.** Injective agreement on mode, th, fp_I, fp_R and RK0, both ways
  (Done of I to R's Pending save; R's promotion to Done of I), checked for
  every in-person attempt whatever key arrived, against an attacker who also
  holds every ML-KEM and FrodoKEM secret:
  - in optical mode with attempts of A (initiator) and B (responder) with
    attacker devices (`pairing_p3_optical.pv`);
  - in optical mode with each device in both roles, in-person attempts only
    (`pairing_p3_roles.pv`);
  - in sas mode with the comparison as an authentic channel, in-person
    attempts only, A always initiator (`pairing_p3_sas.pv`).
  Promotion is "R accepts the hello"; the 20-bit SAS bound is not shown.
- **M1.** In classical epoch 0, for six target frames within three blocks of
  two entries (five i2r positions and one r2i), the accepted frame's message
  entry, and so its key and nonce, stays secret when both full states (a
  superset of the §7.7 list) are revealed after acceptance; the tag is sent
  in clear.
- **M2.** In classical epoch 0, every DATA frame a party delivers was sent by
  the peer in the same session with the same direction, position, type, tag
  and plaintext, and is delivered at most once (injective), with tag
  collisions and power-loss ordering out of the model.
- **H1a.** For one session and one schedule (I is the ek sender of the single Braid epoch 1,
  which begins after the reveal; I absorbs it in classical epoch 1; R starts
  epoch 2), with the absorb queue not modelled (one key), the first i2r
  message entry of epochs 1 and 2, in both parties' views, is secret against
  an attacker who got both full states at t, holds every X25519 secret,
  cannot inject or modify frames until a party has completed the Braid
  epoch, and may inject freely after that.
- **H1b.** As H1a (one session) for the r2i direction.
- **H2, H2b.** Controls: the model finds the attack with no healing epoch
  after the reveal (H2) and with an absorbed epoch that began before the
  reveal (H2b). They are evidence that the model can express the attack, not
  claims.
- **X_P2c_plain.** Control recording finding F1: per-party secrecy in the P2c
  scenario is false. Not a claim.
- **X_M1_lazy, X_reach_\*.** Sanity checks: the M1 reveal is strong enough to
  matter, and every event a query talks about is reachable. Not claims.

## Modelling conventions

- **Secrecy of a key** `k` is written with a ghost output
  `out(c, senc(k, SEC))` and the query `attacker(SEC)`: SEC is derivable
  exactly when k is.
- **Algorithm break.** Every KEM family has a sound form, where decapsulation
  is a destructor that needs the secret key, and a broken form, a public
  function `brk_*(ct, pk)` that returns the shared secret of any ciphertext:
  "the attacker is handed that primitive's secrets". Each scenario of
  `pairing_lib.pvl` fixes which families are broken:

  | Scenario | Sound | Broken | os | Queries |
  |---|---|---|---|---|
  | S_P1 | none | X25519, ML-KEM, FrodoKEM | secret | P1 |
  | S_P2a | X25519 | ML-KEM, FrodoKEM | given to the attacker | P2a |
  | S_P2b | ML-KEM | X25519, FrodoKEM | given to the attacker | P2b |
  | S_P2c | FrodoKEM | X25519, ML-KEM | given to the attacker | P2c |
  | S_H | X25519 | ML-KEM, FrodoKEM | secret (optical) | P3 |

  Each scenario runs in its own file with its own two honest devices. P3 is
  shown in S_H, against an attacker who also holds every ML-KEM and FrodoKEM
  secret: a stronger attacker than §6.6's "all roles honest". The broken form
  gives the attacker every value the sound form gives and more, so the
  result is meant to cover the honest case; a variant with every family
  sound was tried and did not finish in 5 minutes, so that is an argument,
  not a run.
- **X-Wing** is modelled internally (§6.6 note on P2a and P2b): a key pair is
  an ML-KEM-768 secret and an X25519 secret, and the combiner `xw_comb`
  hashes ss_M, ss_X, ct_X and pk_X.
- **X25519 as a KEM.** X25519 appears only inside X-Wing and in the ratchet
  step. In `pairing_lib.pvl` it is the DH-as-KEM abstraction: the shared
  value `dh_ss(pk_X, e)` is computable from (pk_X, e) or, through the
  destructor `dh_dec`, from (x, exp(g, e)). With the commutation equation
  `exp(exp(g,x),y) = exp(exp(g,y),x)` the pairing model did not finish in
  5 minutes. Stated weakening: a received point that is not of the form
  exp(g, e) makes decapsulation fail (the run ends), where X25519 would
  return a value, so attacks that rely on sending such a point are not
  covered. `healing.pv` keeps the equation, since every X25519 secret is
  given to the attacker there anyway.
- **RK0's Combine inputs.** §4.2 feeds each component's ciphertext and public
  key into Combine. `pairing_lib.pvl` omits them: th already hashes all of them
  (flights 1 and 2 and ct_s_R) and they are public, so dropping them changes
  neither who can compute RK0 nor which runs agree on it.
- **Selection hints.** `pairing_lib.pvl` declares
  `nounif x: bitstring; attacker(mlkem_pk(x))` and the same for `frodo_pk`.
  These change only the order in which ProVerif resolves clauses; they never
  add or remove an attack, and a "true" stays sound. Without them P2b did not
  finish in 5 minutes.
- **No axioms, no restrictions, no lemmas** are used in any file.

## Abstractions and bounds

These are stated weakenings. Each one narrows what a "true" means.

### Network and devices

- The network (pairing link and every carrier) is the attacker: it reads,
  drops, delays, reorders, replays and injects any frame it can build.
- Erasure coding, chunking and reassembly (§10.5, §11) are abstracted away:
  an object is one message.
- The controller link (§6.1) and the phones are outside the attacker's reach,
  as §6.6 says. The optical secret `os` is a fresh name per in-person attempt,
  carried to both devices over that private link; in the P2 scenarios it is
  then handed to the attacker.
- **sas mode.** The commit-then-reveal is modelled as §6.3 writes it (the
  commitment in flight 1, the opening in flight 3). The users' comparison is
  an authentic, non-confidential out-of-band channel: in each attempt, each
  device shows `(th12, n_I, n_R)` (it is also sent to the attacker) and
  continues only if the other device of the same attempt showed the same
  triple (a table keyed by the attempt). In an attempt with an attacker
  device, the attacker is the other user and approves any triple.
  The 1-in-a-million (20-bit) guessing bound of §6.3 cannot be expressed in a
  symbolic model and is not shown.
- Certificates (§5) are abstracted: a device certificate is its X-Wing key,
  the attacker may present any key it likes, and the phone's expiry verdict
  (PEER_OK) is always accept. The two honest devices of a scenario know each
  other's key. Secrecy (P1, P2a, P2b) is claimed for the RK0 a device
  computes in a run where it received its intended peer's key. Agreement (P3)
  is checked for every in-person attempt of scenario H, whatever key
  arrived, so a run that reaches Done or promotion with a different
  fingerprint is a counterexample.
- Every attempt draws its randomness when it starts (`new` moved to the top
  of each role). A fresh value drawn earlier is the same fresh value.

### Pairing (`pairing_lib.pvl` and the `pairing_*.pv` files)

- Unbounded sessions: unboundedly many in-person attempts between the two
  honest devices of each scenario.
- P3 in optical mode (`pairing_p3_optical.pv`) also has unboundedly many
  optical attempts of each honest device (A as initiator, B as responder)
  with an attacker device, for which the attacker knows `os`.
- P3 in sas mode (`pairing_p3_sas.pv`) has in-person sas attempts only,
  **without attempts against attacker devices**: with them, saturation did
  not finish in 5 minutes. This is a bound on the sas result: it does not
  cover an attacker who also runs sas pairings with the same two devices
  under its own identity. Attempts of the honest devices with an attacker
  device are covered in optical mode only.
- P1 and the P2 queries are checked in optical mode only, and without
  attempts against attacker devices. sas mode differs only in the os
  component, which P2 already gives to the attacker, and in the SAS
  comparison, which is authentication, not key secrecy. Attempts against an
  attacker device give the attacker keys of those attempts only; they are
  covered for P3 in S_H.
- P2c is **matched-session** secrecy: the RK0 that an honest I and an honest
  R both derived in the same attempt is secret. With both halves of X-Wing
  and ML-KEM-1024 broken and `os` known, an active attacker can play R
  towards I in optical mode (nothing in the flights authenticates R once
  every KEM but FrodoKEM is broken; FrodoKEM is ephemeral), so unilateral
  secrecy of I's RK0 is false in that scenario and is not what P2c means.
  P1, P2a and P2b are shown unilaterally: each party's RK0 is secret.
- P3's promotion is "the first frame from I that R accepts" (the hello
  under `hello_key(RK0)`), not the whole §7 receive path.
- Role confusion and reflection (§6.3). In `pairing_p1.pv`,
  `pairing_p2c.pv` and `pairing_p3_roles.pv`, each honest device plays both
  roles in separate in-person attempts with the same static keys (A as
  initiator towards B, and B as initiator towards A). **Bound:** in
  `pairing_p2a.pv`, `pairing_p2b.pv`, `pairing_p3_optical.pv` and
  `pairing_p3_sas.pv`, A is always the initiator and B the responder, and
  attempts with attacker devices are never role-mixed. With both roles,
  one-off runs (5 in parallel, not part of `make model`) gave: P2a true in
  1359 s, P3 optical with attacker devices true in 1427 s, P3 sas true in
  1240 s, and P2b unfinished after 1500 s. Those are over the 10-minute run
  budget, so `make model` keeps the single-orientation files and adds
  `pairing_p3_roles.pv`.
  Three limits on that evidence. In `pairing_p1.pv` and `pairing_p3_roles.pv`
  the optical secret is fresh and secret in every attempt and there are no
  attacker devices, so any splice across attempts or roles fails on the
  optical secret whatever the role labels are; these two files therefore add
  little evidence about role confusion. Inside `make model`, role confusion
  with the optical secret known to the attacker is exercised only by
  `pairing_p2c.pv`, which is a secrecy query, not an agreement query. The
  one-off role-mixed runs listed above (P2a, P3 optical with attacker
  devices, P3 sas, and the unfinished P2b) have no committed log or results
  line; they are the implementer's report, not evidence, until they are
  re-run and recorded. (Re-run and recorded on 2026-11-18: see "Role-mixed
  runs" below.)
- The flight-4-loss run (I Failed, R Pending, never promoted) is in the
  model: R records Pending and may never be promoted, and P3 holds with no
  Done of I matching that run. The model's R sends nothing under a Pending
  session, so "R must never send under it" holds by construction; it is not
  checked as a separate query.
- §6.4 timeouts, the CANCEL and failure branches, and the controller message
  formats are not modelled: a failed check simply ends the role.

### Role-mixed runs (2026-11-18)

Four files repeat a single-orientation file with each honest device in both
roles: `pairing_p2a_roles.pv`, `pairing_p2b_roles.pv`,
`pairing_p3_optical_roles.pv` and `pairing_p3_sas_roles.pv`. Each differs from
its counterpart (`pairing_p2a.pv` and so on) in one line, the `with_reverse`
argument of the scenario process (`diff` shows nothing else); **no query was
changed**, and `pairing_lib.pvl` is unchanged. They are not part of
`make model` because of their run time; `make model-roles` runs them one after
another with a budget of 10,800 s per file and writes
`model/results_roles.txt`, checked against `model/expected_roles.json`.

The recorded run: commit `5194bc1` plus the four new files, started
2026-11-18 04:53 UTC, ProVerif 2.05, budget 10,800 s per file, the four files
in parallel on an 8-core Mac (one `scripts/check_model.py run` per file; the
logs were then combined and checked by `model/collect_roles.py`, which uses
the checker's own functions). `model/roles_run_summary.log` holds each file's
verification summary, its run time and the SHA-256 of its full log; the full
logs (250 to 450 KB each) are under `target/model/roles/` and are not
committed.

| File | Queries | Result | Seconds |
|---|---|---|---:|
| `pairing_p2a_roles.pv` | P2a (I and R), X_reach_pairing | true, true; reachability false, false as expected | 630.5 |
| `pairing_p3_optical_roles.pv` | P3 (two sub-queries), X_reach_pairing | true, true; false as expected | 717.4 |
| `pairing_p3_sas_roles.pv` | P3 (two sub-queries), X_reach_pairing | true, true; false as expected | 568.5 |
| `pairing_p2b_roles.pv` | P2b (I and R), X_reach_pairing | true, true; reachability false, false as expected | 1364.6 |

The whole run took 23 minutes (04:53 to 05:16 UTC) and the checker's verdict
against `model/expected_roles.json` is MATCH. P2b, which an earlier one-off
run had left unfinished after 1,500 s with five files in parallel, finished
in 1,364.6 s with four.

What this adds and what it does not. P2a, P2b and P3 (optical and sas) now
hold with each honest device in both roles, on a committed record. As the library
comment says, attempts with attacker devices are in the first orientation
only: `pairing_p3_optical_roles.pv` has attacker-device attempts with A as
initiator and B as responder, and reversed attempts between the honest devices
only. `pairing_p3_sas_roles.pv` still has no attempts against attacker devices
(the bound stated above for `pairing_p3_sas.pv` is unchanged). P1 and P2c were
already role-mixed inside `make model`.

### Message layer (`messages.pv`)

- One classical epoch (c = 0) from an S_0 that pairing left secret and shared
  by exactly I and R (P1 to P3).
- Bounded unrolling: 3 blocks (j = 0, 1, 2) of each chain and 2 entries
  (i = 0, 1) of each block, so 6 frames per direction; unboundedly many
  sessions.
- Each receiving position runs once and every position is recognisable at
  once: a superset of the §7.5 window, so loss and reordering are attacker
  moves.
- M1's reveal is one worst-case state per session, given in phase 1 after
  the target frame was sent and accepted: every entry except the target, the
  block keys of every later block, RK_0, both resync keys (the stated §7.7
  exception) and the whole other chain. M1 is checked for targets
  (j, i) = (0,0), (0,1), (1,0), (1,1), (2,0) in i2r and (1,1) in r2i.
- M2 abstracts tag collisions between different entries (tags are a one-way
  function of distinct entries) and the commit ordering of §7.6 and §8 under
  power loss; "at most once" is injectivity of `Delivered` over `Sent`.
- Resync (§7.6) and its liveness claims are not modelled.

### Healing (`healing.pv`)

- One session per scenario (H1, H2, H2b), from a pairing root that is secret
  before t.
- The reveal at time t is one full state of each party (§7.7 list), in
  phase 1. From t the attacker holds every X25519 secret (each new ratchet
  secret is output). Until a party has completed Braid epoch 1, it reads
  frames only from a table of honest frames, so the attacker may drop, delay,
  reorder and replay but not inject or modify, as §10.6 conditions H1a and
  H1b. Once a party has completed the epoch (I: K_pq(1) confirmed and ACK(CT2)
  sent; R: ACK(CT2) received), it reads from the attacker's channel, so the
  attacker may inject any frame from then on. Secrecy is claimed for the
  entries of both parties' views of epochs 1 and 2.
- One schedule: I is the ek sender of Braid epoch 1, the epoch completes, I
  proposes classical epoch 1 with absorb = 1 (cadence (b)), and R proposes
  epoch 2 with absorb = 0. The schedule where R is the ek sender, and later
  Braid epochs, are not modelled; by the symmetry of §10 they would be the
  mirror image.
- **Stated weakening (§10.6 modelling note):** the §9.1 absorb flag is
  modelled as the one-byte flag in DATA_RK, but the absorb **queue is not
  modelled**: there is one Braid epoch, so the queue only ever holds K_pq(1),
  and the step names (E1, K_pq(1)) directly. Oldest-first popping, a queue of
  two or more keys, and a flag that refers to the wrong queue entry are not
  exercised. A two-entry queue needs a second Braid epoch (with its own ek
  sender and state machine run); it was not built in this round.
- The responder completes the Braid epoch only on receiving the
  acknowledgement of the second ciphertext part (`ACK_CT2_T` in `HealR`).
  The other route the specification allows, the responder confirming the key
  through the initiator's absorbing proposal, is not modelled.
- Secrecy is checked for the first message entry of each chain of epochs 1
  and 2 (H1a: i2r, H1b: r2i); every other entry of those chains is a hash of
  the same chain key.

## What this model does not show

- Anything about real cryptography: primitives are perfect (hashes have no
  collisions and no inverse, AEAD and MAC cannot be forged, KEMs are either
  perfect or fully broken). No computational bound is shown.
- The 20-bit SAS guessing bound and grinding resistance (§6.3).
- Liveness (§7.6), timeouts, resynchronisation and any availability claim.
- Erasure from storage, power-loss commit ordering, flash remanence (§8,
  R10): the model's "erased" means "not in the revealed state".
- Side channels, timing, implementation bugs, the encodings of §2, §3 and
  §5, and the chunk layer (§11).
- Certificates, revocation and the identity layer (§5), and the controller
  link's own security, which is a precondition.
- Healing when the attacker injects or modifies frames before a party has
  completed the Braid epoch, healing schedules other than the one above,
  more than one Braid epoch, and the absorb queue with more than one key.
- Messages beyond 3 blocks of 2 entries per direction, and classical epochs
  other than 0 in `messages.pv`.

## Absorb queue, two Braid epochs (Phase 1)

`healing_queue.pv` answers the Phase 0 review's follow-up to `healing.pv`
(stated weakening "the absorb queue is not modelled"): it models the §9.1
absorb queue as a queue, across two consecutive Braid epochs, with the
one-byte "absorb the oldest" flag on the wire and no epoch number (§10.6
modelling note). Run it with `make model-phase1` (ProVerif from the path, or
`PROVERIF=/path/to/proverif`). It is not part of `make model` or
`make verify`; it has a budget of 10,800 s, the same per-file mechanism as
`make model-roles` (`--timeout-s`). The target writes `target/model/phase1/`
and, only on MATCH, `model/results_phase1.txt`, checked against
`model/expected_phase1.json`.

### What is modelled

- **The queue.** Each party holds an ordered list of entries
  (Braid epoch, key, confirmed flag), built with the data constructor
  `qcons`; the head is the oldest key. A key is appended at the tail when
  the Braid emits it (§10.3: transition 5 for the ek sender, "confirmed";
  transition 7 for the ek receiver, "unconfirmed") and marked confirmed by
  `qconfirm` when the ek receiver gets A(CT2, e) (§10.4).
- **Bound (decision 2026-11-20).** `qpush` already refuses a third key: the tail pattern matches only an empty or one-element queue, and a longer queue fails that `let`. The ruling makes the implementation's action for that failure a session halt, and forbids starting a Braid epoch while two keys are unabsorbed. This file's reduction did not change. Re-run on 2026-11-20 with ProVerif 2.05: `make model` MATCH (`model/results.txt`) and `make model-phase1` MATCH (`healing_queue.pv` in 430.9 s, `model/results_phase1.txt`). Every query kept its previous true or false value, so `expected.json` and `expected_phase1.json` were not edited. The threat-model correction is wording and is not an input to these files. The refusal does not detect a forged absorb flag; that gap is stated in the threat model, residual risk 4.
- **The flag.** A proposer's flag is computed from its own queue (`tx_pop`):
  absorb = 1 exactly when the head exists and is confirmed for it (§9.1 "The
  proposer sets it only if that key is confirmed for the proposer";
  cadence (b)); then it pops the head. A receiver (`rx_pop`) pops its head
  when the received flag is 1 and halts when the flag is 1 and its queue is
  empty, or the flag is neither 0 nor 1 (§9.2 Wait, RX_P guards). It does
  not check the confirmed flag (§9.1 "The receiver must hold that key
  (confirmed or not)").
- **e_abs** in the step's ctx is the epoch stored in the popped entry
  (§9.1 "e_abs = the Braid epoch of the absorbed key"); it is never sent.
  The `e_abs` fallback of the brief was **not** needed: the model with the
  queue terminated (times below).
- **Two Braid epochs.** Epoch 1 with I as ek sender, epoch 2 with R as ek
  sender (§10.1 "roles then alternate every epoch"), each the healing.pv
  state-machine run, with epoch 2's MACs under the authenticator after
  epoch 1. Each object names its epoch (§10.2 object identifier).
- **Three classical steps per party**: I proposes epochs 1 and 3 and
  receives 2; R receives 1 and 3 and proposes 2 (§9.1 turn rule).
- **The attacker's absorb flags.** In S_Q and S_Q2b every classical step
  comes after both parties have completed Braid epoch 2, so (as healing.pv
  allows after completion) the attacker may inject any proposal, with any X
  and **any absorb flag**. healing.pv pinned the received flag to the
  schedule's value; here a forged flag 0 or 1 is processed through the
  receiver's queue, so the attacker can make the two queues disagree. In
  S_Q this is a real capability, not only a modelling convenience: the chain
  keys of classical epochs 0 and 1 are derivable there (S_0 from the reveal,
  S_1 absorbs the compromised K_pq(1)), so the attacker can forge frames
  under them.

Scenarios (one session each, from a pairing root secret before t; reveal at
t of each party's full state, in phase 1; every X25519 secret given to the
attacker, as healing.pv):

| Scenario | Braid epoch 1 | Braid epoch 2 | Queries |
|---|---|---|---|
| S_Q | began before t (dk1 in I's state at t), completes after t | begins after t, completes before the first proposal: the queue holds two keys at the first pop | H1a, H1b, H2b sub-query 1 |
| S_Q2b | completed before t: K_pq(1) unabsorbed in both queues at t | began before t (dk2 in R's state at t), completes after t | H2b sub-query 2 |
| S_H2 | as S_Q | begins after t; R sends HDR(2) and I takes transition 7 (K_pq(2) in I's queue, unconfirmed); nothing more | H2 |

### Queries

All in one `query` declaration (one saturation). IDs match `healing.pv`'s.

- **H1a** (2 sub-queries, expected true). S_Q: the first i2r entry of the
  classical epoch whose step absorbed K_pq(2), in either party's view, is
  secret; and that of every later classical epoch up to epoch 3. "Whose step
  absorbed K_pq(2)" is decided in each party's view by the epoch of the
  entry its queue popped (§10.6 H1a "every classical epoch whose step
  absorbed K_pq(e), and in every later epoch"), not by a fixed epoch number,
  because forged flags can move the absorption.
- **H1b** (2, expected true). As H1a for the r2i direction.
- **H2** (2, control, expected false). S_H2: the i2r entry of classical
  epoch 2 (R's queue is empty after it popped K_pq(1), so absorb = 0), and of
  classical epoch 3 (I's oldest key K_pq(2) is unconfirmed, so absorb = 0),
  are secret. What makes them false: the attacker has RK_0 and the epoch-0
  chains (the reveal), dk1 (the reveal) and so K_pq(1) from the public
  CT1(1) and CT2(1), and every X25519 secret; so it computes S_1, and with no
  key absorbed after it, S_2 and S_3. Sub-query 2 is also a control on the
  confirmation rule: if the proposer absorbed an unconfirmed key, I's epoch 3
  would contain the secret K_pq(2) and the sub-query would come out true
  (checked by a mutation, below).
- **H2b** (2, control, expected false). Sub-query 1, S_Q: the i2r entry of
  the classical epoch whose step absorbed K_pq(1), which began before t,
  in I's view. False because dk1 is in the reveal (as for H2). It is also a
  control on the queue's order: if the queue popped the newest key, I's
  first step would absorb K_pq(2) and the sub-query would come out true
  (checked by a mutation, below). Sub-query 2, S_Q2b: the i2r entry of the
  classical epoch whose step absorbed K_pq(2), which began before t. False
  because K_pq(1) is in the revealed queues (so S_1 is derivable) and dk2 is
  in R's revealed state (so K_pq(2) is derivable from the public CT1(2) and
  CT2(2)).
- **X_reach_healing** (3, sanity check, expected false). In each scenario
  there is a run in which both parties finish their three classical steps
  with the same epoch-3 entry; in S_Q and S_Q2b both parties popped
  K_pq(2) at classical step 2 in that run, in S_H2 neither popped anything
  there. This shows the honest schedule happens, so a "true" for H1a or
  H1b is not vacuous, and that in the honest run the two queues name the
  same key ("oldest unabsorbed" lines up on both sides).

### Abstractions and bounds

Each one narrows what a "true" means. Those shared with `healing.pv`
(perfect primitives, erasure coding and chunking abstracted, the network is
the attacker, the reveal is one full state in phase 1, no injection or
modification of Braid objects until a party has completed the epoch, one
session per scenario, first entry of each chain) hold here unchanged.

- **One schedule for the claim.** In S_Q both Braid epochs complete before
  the first classical proposal. The schedule in which I proposes epoch 1
  between the two Braid epochs is not run. Argument, not a run: Braid
  objects and classical proposals are independent in the model except
  through the queue; in that schedule I's first pop still takes K_pq(1)
  (the only key), and R's first receive is from the honest table instead of
  the attacker, a subset of what S_Q allows; so it yields no term S_Q does
  not. The schedule in which R is ek sender of epoch 1 is not modelled (the
  mirror image, §10.1 fixes I as first ek sender).
- **Classical steps are bounded at epoch 3.** A run in which forged flags
  delay a party's absorption of K_pq(2) to epoch 3 has only its absorbing
  epoch checked (no later epoch exists in the model); a run that delays it
  beyond epoch 3 is not covered.
- **Queue capacity 2.** Pushing a third key fails; no schedule here pushes
  one. A queue of three or more keys is not exercised. The specification
  does not bound the queue either (§9.1; §10.3 transitions 5 and 7; §8 sizes
  the record for two keys), so behaviour on a third key is open in the
  specification, not only unmodelled.
- **Ek-receiver confirmation through ABS(e)** (§10.3 transition 13 "A(CT2,e)
  or ABS(e)") is not modelled; the ek receiver confirms only by A(CT2, e),
  as in healing.pv.
- **Epoch 1 before t in S_Q2b** is not run step by step: its key is computed
  from fresh values and reaches the attacker through the revealed queues,
  which gives the attacker at least what the step-by-step run would.
- **Classical proposals in S_H2** travel on a private channel `hon_H2` that
  only the honest parties write (each frame is also given to the attacker):
  no Braid epoch begun after t completes there, so injection is never
  allowed. This is the same "honest frames only" as healing.pv's table,
  written as a channel so the classical steps share one process.
- **Frame markers.** A proposal carries its direction and the classical
  epoch it is "under" (§9.2 "Frame under c"), standing for which chain's tag
  matched; the attacker can forge both once injection is allowed.
- **H2b sub-query 1 in I's view only.** In R's view ProVerif finds a
  derivation (R accepts an injected proposal with absorb = 1 and pops
  K_pq(1)) but reconstructs no trace for it, which gives "cannot be
  proved"; the R-view emission was removed so the control reports a found
  attack. This narrows the control, not any claim.
- **Mutation checks** (one-off scratch runs, not committed and not part of
  `make model-phase1`): the file with the queue turned into a stack (push at
  the head), and the file with the proposer's confirmation check removed,
  were run once each; results below.

### Results

The recorded run: `make model-phase1` on commit `7afb3f9` plus this task's
files (uncommitted at run time, identical to the committed ones), started
2026-11-18 06:52:59 UTC, ProVerif 2.05, one file on one core of an 8-core
Mac (two one-off mutation runs were running beside it); exit 0, wall time
454.3 s (`/usr/bin/time -p`), checker verdict MATCH against
`model/expected_phase1.json`. An earlier run of the same file before the
H2b change described above took 352.8 s alone and gave the same results
except "cannot be proved" for H2b sub-query 1. ProVerif printed no warning.
The full run log (`target/model/phase1/run.log`, SHA-256
`7c2e0266e46fd669797cd60740f78114d5984dfafc648dd24a6ea734f15d5fbc`) is not
committed; `model/results_phase1.txt` is.

| Query ID | Sub-queries | Expected | Result | Seconds (file) |
|---|---:|---|---|---:|
| H1a | 2 | true | true, true | 454.2 |
| H1b | 2 | true | true, true | 454.2 |
| H2 | 2 | false | false, false | 454.2 |
| H2b | 2 | false | false, false | 454.2 |
| X_reach_healing | 3 | false | false, false, false | 454.2 |

The controls can fail. Re-checking the same run log against a copy of the
expected file with H2, H2b and X_reach_healing set to true
(`scripts/check_model.py check`) gives three findings and exit 1; against
`model/expected_phase1.json`, exit 0. The two mutation runs (scratch copies,
one line changed each):

| Mutation | H1a, H1b | H2 | H2b | X_reach_healing |
|---|---|---|---|---|
| queue as a stack (push at the head) | true | false, **true** | **true**, cannot be proved | **true, true, true** |
| proposer ignores confirmation | true | false, **true** | false, false | false, false, **true** |

So H2b sub-query 1 and the reachability check detect a wrong queue order,
and H2 sub-query 2 detects a proposer that absorbs an unconfirmed key. H1a
and H1b stay true under both mutations: they are not sensitive to these two
errors on their own, which is why the controls are part of the run. In the
reviewer's runs, H1a/H1b were also insensitive to a receiver that does not
pop (only X_reach_healing detects it), and no query depends on the Braid
authenticator: Braid objects come only from the honest table, so the table,
not the MACs, supplies authenticity in this model.

### What this does not show

- Anything about real cryptography, timing, storage erasure, liveness or
  availability (as for every file here).
- That healing holds when the attacker injects or modifies frames before a
  party has completed Braid epoch 2. In S_Q the Braid authenticator after
  epoch 1 is derivable (au_0 from the reveal and K_pq(1) from dk1), so
  epoch 2's MacHdr and MacCt authenticate nothing against this attacker:
  the no-injection condition of §10.6 is what the result rests on, not the
  Braid MACs.
- Schedules other than the one above; the ABS(e) confirmation route; more
  than two Braid epochs or two queued keys; classical epochs after 3.
- Agreement: the parties may end with different epoch secrets when the
  attacker forges flags (the queues then disagree); the model checks only
  secrecy, and that an honest run in which they agree exists. Whether a
  desynchronised session halts, and how quickly, is not checked. In one
  trace found by the reviewer's probe run of the model with an added query
  (not part of the committed model), a forged absorb = 0 reaches R at
  classical steps 1 and 3; R never absorbs K_pq(2) within the three steps.
  H1a and H1b are then vacuous in R's view, and R's epoch-3 entries are not
  secret. No §9.2 row halts on this.
- That the protocol is secure: the results are ProVerif results for this
  symbolic model with the bounds above.

## Post-quantum agreement and classical-only healing

Added on 2026-11-24 for the gaps in `docs/pq-claims.md`: P3 (§6.6) had been
checked only with X25519 sound, and no query covered healing by the classical
ratchet alone. Run with `make model-pq` (ProVerif from the path, or
`PROVERIF=/path/to/proverif`); it is not part of `make model` or
`make verify`. It checks against `model/expected_pq.json` and, only on MATCH,
writes `model/results_pq.txt`. No earlier `.pv`, `.pvl` or expected file was
changed.

### Files

`pairing_pq_lib.pvl` is `pairing_lib.pvl` plus five scenarios (S_PQK, S_PQKI,
S_PQO, S_PQS, S_PQN), their P3 ghost flags and the `os` leak for the first two
(`diff` shows everything that differs). In the first four ML-KEM is the only
sound family; in S_PQN no family is sound.

| File | Query ID | os | Attacker also |
|---|---|---|---|
| `pairing_p3_pq_known_any.pv` | P3_pq_known_any | known | attacker-device attempts; the received key may be any |
| `pairing_p3_pq_known_peer.pv` | P3_pq_known_peer | known | as above; P3 claimed for runs that received the intended peer's key (the wording P2a and P2b already use) |
| `pairing_p3_pq_secret.pv` | P3_pq_secret | secret | attacker-device attempts; any key |
| `pairing_p3_pq_sas.pv` | P3_pq_sas | sas mode | in-person attempts only, comparison as today; any key |
| `pairing_p3_pq_none.pv` | P3_pq_none | secret | every KEM family broken; attacker-device attempts; any key |
| `pairing_p3_pq_kci_i.pv` | P3_pq_kci_i, control X_kci_trivial | known | A's static X-Wing secret (key-compromise impersonation, compromised party as I) |
| `pairing_p3_pq_kci_r.pv` | P3_pq_kci_r, control X_kci_trivial | known | B's static X-Wing secret (compromised party as R) |
| `pairing_p3_pq_kci_sas.pv` | P3_pq_kci_sas | sas mode | both static X-Wing secrets (a superset of either) |
| `healing_classical.pv` | HC1a, HC1b, HC2, HC2b | | |

P3 is the two injective agreements of §6.6, unchanged in wording:
every flagged Done of I has its own Pending save of R, and every flagged
promotion of R its own Done of I, with equal mode, th, fp_I, fp_R and RK0.
Every pairing file has two reachability checks (`X_reach_pairing`: I's Done
and R's promotion, expected false).

### Result that is false, and what it means

`P3_pq_known_any` is **false** in both directions, expected so in
`expected_pq.json` and kept as a control. ProVerif finds the trace for each:

1. I starts an in-person attempt whose `os` the attacker has (S_PQK). I sends
   flight 1.
2. The attacker answers with a flight 2 that carries **its own** static X-Wing
   key as the certificate, its own ciphertexts to I's static and ephemeral
   keys, and zero n_R. I accepts any certificate (the model abstracts §5's
   signature check and PEER_VERDICT as accept).
3. I encapsulates to the attacker's key in flight 3. The attacker decapsulates,
   and knows every other component (`os` too), so it computes RK0 and conf_R.
4. I reaches Done with fp_R = the attacker's fingerprint; no R ever saved such
   a session. The mirror trace has the attacker play I towards R.

Reading: not an attack on P3 as §6.6 states it. P3 is
stated for an attacker that never holds the controller link, through which the
optical secret travels; `os` is therefore secret there (P3_pq_secret, true).
Against an attacker who has seen the QR code, it is a real limitation of the
design, not a model artefact: anyone who holds `os` can pair as **itself**,
and then only the identity the phone shows (PEER_CERT) tells the user who it
is. It needs no broken KEM: the attacker encapsulates to I's keys itself and
decapsulates with its own (an argument from the trace; a run with every family
sound was not made). What the attacker cannot
do with X25519 and FrodoKEM broken is pass as the intended peer, whose static
ML-KEM-768 key it does not hold: P3_pq_known_peer, true. That statement is
weaker than P3, and it is a separate query, not a replacement: it says nothing
about which key a user accepts.

The control X_kci_trivial is false for the same kind of reason: with A's
static secret the attacker can play A towards B (kci_i); with B's it can play B
towards A (kci_r). That is not key-compromise impersonation; the queries in
the other direction are, and are true.

### Classical-only healing (`healing_classical.pv`)

§9.1 with every absorb flag 0, no Braid epoch, X25519 sound and the
commutation equation (as healing.pv). Reveal: one full state of each party at
t in epoch 0 (R holds x_0, I is on turn). Fresh x_1 (I), x_2 (R), x_3 (I) are
drawn after t. Proposals carry the epoch they are under (as
healing_queue.pv). Each party reads only honest proposals until it has
completed the first post-capture step in each direction (I: accepted X_2;
R: accepted X_1 and proposed X_2); after that it accepts any proposal from the
attacker, without a tag.

- **HC1a, HC1b** (true): the first i2r (HC1a) and r2i (HC1b) entry of epoch 2
  and of epoch 3, in either party's view, is secret.
- **HC2** (control, false): no step after the reveal; the next entries follow
  from the revealed chain keys.
- **HC2b** (control, false): epoch 1, whose step uses x_0 from R's revealed
  state; and, in scenario S_Cpre, epoch 2 when I had already drawn x_1 at t
  (I in Proposing). So healing takes two
  steps whose secrets are drawn after the capture. From S_Cpre that is epoch
  3, not queried here; a review scratch run found it secret if X_3 is also
  honest, and not secret if X_3 is injected.
- `X_reach_healing` (4, false): both parties finish their schedules in S_C
  and S_Cpre.

Mutation check (scratch copy, not committed): with I reading X_2 from the
attacker's channel instead of the honest table, HC1a and HC1b are all false,
so the passive condition is what they rest on.

### Bounds and weakenings

Those of `pairing_lib.pvl` and `healing.pv` above hold unchanged. In
particular: X25519 is the KEM abstraction of `pairing_lib.pvl` in the pairing
files (broken or sound by scenario; here always broken, `brk_x25519`), the
certificates and their signatures are abstracted, the SAS comparison is an
ideal authentic channel, and cryptography is perfect. Further:

- **One orientation.** A is the initiator and B the responder in every file;
  no role-mixed run was made.
- **Attacker-device attempts** are in known_any, known_peer, secret and none.
  In the KCI files and in sas mode they are not: the optical KCI files give
  the attacker `os` in every in-person attempt, so an attempt "with an
  attacker device" would be an in-person attempt with the same attacker
  knowledge. That is an argument. In sas mode it is the existing bound.
- **The attacker never chooses `os`** in attempts of a device with an attacker
  device (as in `pairing_lib.pvl`; it learns a fresh one).
- **What these queries do not exercise** (independent AI review, 2026-11-25).
  P3 stays true without the conf_I check (none, sas, kci_r; the hello confirms
  the key), and in sas mode without the commitment or without th in RK0 and
  the confirmations. These files are not evidence for those mechanisms. The
  review re-ran none, sas, kci_i, kci_r, kci_sas and healing_classical with the
  same results; secret, known_any and known_peer rest on the author's logs
  only. Breaking ML-KEM, removing the comparison, leaking os or dropping th
  (optical) each made the relevant queries false.
- **P3_pq_known_peer** is restricted to runs that received the intended peer's
  key. The restriction is in the ghost flag of the events (S_PQKI), not in the
  roles.
- **KCI.** The static X-Wing secret is the pair (ML-KEM-768 secret, X25519
  secret) of the model's X-Wing. KCI for the optical mode with `os` **secret**
  is not a separate file: P3_pq_none gives the attacker every KEM secret that
  matters through the broken forms, an argument, not a run.
- **Healing.** One session per scenario, one schedule (I proposes first), first
  entry of each chain, no tags on proposals (the attacker injects more than it
  could), no all-zero or low-order X25519 rejection, no RESYNC or halt logic,
  no Braid objects.

### Results

The recorded run: branch `model/pq-agreement`, ProVerif 2.05, each file by its
own `scripts/check_model.py run`, at most two in parallel, 2026-11-24 20:11
to 23:09 local time. The machine was shared: load average about 90 to 155 on
10 cores from unrelated work, so a process got 5 to 60 percent of a core. The 3600 s
budget was therefore applied to **CPU time** (`ulimit -t 3600`, with a
wall limit of 14,400 s); every file finished, none was stopped, none gave
"cannot be proved". `make model-pq` itself uses a wall budget of 3600 s per
file: on this load it would have stopped P3_pq_known_any (7,218 s wall);
raise `MODEL_PQ_TIMEOUT_S` on a busy machine. The combined log
(`target/model/pq/run.log`) was checked by the checker's `check` mode: MATCH.
It is not committed; its per-file hashes are in `results_pq.txt`.

| File | Query | Result | CPU s | Wall s |
|---|---|---|---:|---:|
| `pairing_p3_pq_known_any.pv` | P3_pq_known_any (2) | false, false (control; traces found) | 1206.3 | 7218.4 |
| `pairing_p3_pq_known_peer.pv` | P3_pq_known_peer (2) | true, true | 1154.8 | 3371.1 |
| `pairing_p3_pq_secret.pv` | P3_pq_secret (2) | true, true | 1031.0 | 1879.6 |
| `pairing_p3_pq_sas.pv` | P3_pq_sas (2) | true, true | 108.2 | 846.7 |
| `pairing_p3_pq_none.pv` | P3_pq_none (2) | true, true | 9.5 | 66.7 |
| `pairing_p3_pq_kci_i.pv` | P3_pq_kci_i; X_kci_trivial | true; false | 102.1 | 703.7 |
| `pairing_p3_pq_kci_r.pv` | P3_pq_kci_r; X_kci_trivial | true; false | 101.7 | 703.1 |
| `pairing_p3_pq_kci_sas.pv` | P3_pq_kci_sas (2) | true, true | 131.7 | 763.5 |
| `healing_classical.pv` | HC1a, HC1b (4); HC2 (2), HC2b (4) | true; false | 1.5 | 23.1 |

All 20 reachability sub-queries were reachable (false, as expected): 2 per
pairing file and 4 in `healing_classical.pv`.

### What this does not show

Anything about real cryptography; the 20-bit SAS bound; role confusion with
both roles at once in these scenarios; an attacker that injects before a party
has completed the second post-capture step; healing schedules other than the
one above; that a user notices which identity the phone shows.

## Contacts (Phase 2, draft v0.4)

AI-written, no human review (plan unit P2-ORACLE, 2026-11-30). Run with
`make model-contacts` (not part of `make model`, because `expected.json` is protected; the
expected results are in `expected_contacts.json` and the last results in
`results_contacts.txt`, as for the role-mixed runs). The two files model the
draft `docs/spec-drafts/v0.4/contacts.md`, not the frozen specification; their query IDs
and expected results are the draft's §17.12 table. Each file states its abstractions at
the top. In short: X-Wing is one sound KEM (a ciphertext not made for the key makes
decapsulation fail, a weakening of implicit rejection); Combine, Expand and the transcript
hash are free functions; the AEAD is symbolic encryption and the empty-plaintext tags are
MACs; the identity signature (Ed25519 with ML-DSA-65) is one sound signature; unboundedly
many sessions.

- `contacts_intro.pv`: the introducer Alice is honest when she introduces Bob and Carol
  (her paired links are private channels) and publishes every seed at once (compromised
  afterwards); she also introduces each of them to devices the attacker names. Bob and
  Carol each run I and R. IN3 shows "introducer can read": the early root is known to
  whoever has the seed. IN1 and IN2 show that the handshake root does not depend on the
  seed staying secret.
- `contacts_cold.pv`: Ann sends to any card and medium-term key object the attacker
  hands her; Ben takes any card in a first message. A second recipient, Ben2, exists only
  as a published card and medium-term key object whose medium-term secret is published;
  it runs no process. With an honest Ben2 process as well, saturation did not finish in
  10 minutes (stated bound). CC4 to CC7 are the draft's stated limits (§17.8.6) and are
  expected false. CC4 is stated for Ann's own card, so it is not false merely because an
  attacker can use its own card.

Not modelled: time, expiry, rotation, the replay cache (so CC5 is false here, where the
implementation bounds replays by the cache), revocation, the contact table, simultaneous
cold contacts, groups, and any computational bound.

## Tamarin port (2026-12-22)

AI-written, no human review, not a security claim. `model/tamarin/` holds a
port of `messages.pv`, the six pairing scenario files, `healing.pv`,
`contacts_intro.pv`, `contacts_cold.pv` and `proposals/rekey_c1a_conf.pv` to
the Tamarin prover, one lemma per ProVerif (sub-)query; run it with
`make model-tamarin` (not part of `verify` or `model`). The first run (62
lemmas, about 11 minutes) agrees with every recorded ProVerif result; see
`model/tamarin/README.md` and `stages/03_verify/output/2026-12-22-tamarin.md`.
