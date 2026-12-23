# Cairn symbolic model: Tamarin port

AI-written, no human review, not a security claim.

A port of part of the ProVerif model (`model/*.pv`, see `model/README.md`) to
the Tamarin prover, as a second, independent tool on the same claims. The
ProVerif files stay the reference: each Tamarin lemma states the same property
as one ProVerif query (or one sub-query) and names it in a comment and in
`expected_tamarin.json`. Where the two tools disagree, the disagreement is
recorded, not tuned away: see `stages/03_verify/output/2026-12-22-tamarin.md`.

Run it with `make model-tamarin` (not part of `make verify` or `make model`).

## Files

| File | Ported from | Lemmas |
|---|---|---|
| `messages.spthy` | `model/messages.pv` | M1, M2, X_M1_lazy, X_reach_messages (2) |
| `pairing.spthy` | `model/pairing_lib.pvl` with `pairing_p1.pv`, `pairing_p2a.pv`, `pairing_p2b.pv`, `pairing_p2c.pv`, `pairing_p3_optical.pv`, `pairing_p3_sas.pv` | P1, P2a, P2b, P2c, X_P2c_plain, P3, X_reach_pairing; one scenario per run, chosen with `-D=P1`, `-D=P2a`, `-D=P2b`, `-D=P2c`, `-D=P3OPT` or `-D=P3SAS` |
| `healing.spthy` | `model/healing.pv` | H1a (2), H1b (2), H2, H2b, X_reach_healing (4) |
| `rekey_c1a_conf.spthy` | `model/proposals/rekey_c1a_conf.pv` (proposal C1a+, the post-quantum re-key) | L3r, L3r_control, L3, L1_S, L1_R, X_reach (2) |
| `contacts_intro.spthy` | `model/contacts_intro.pv` (draft v0.4 §17.7) | IN1 (2), IN2 (2), IN3, X_reach_intro (2) |
| `contacts_cold.spthy` | `model/contacts_cold.pv` (draft v0.4 §17.6, §17.8) | CC1 (2), CC2 (2), CC3 to CC7, X_reach_cold (2) |
| `expected_tamarin.json` | | per run (file and `-D` flags) and lemma: the expected Tamarin result, the ProVerif query mirrored and ProVerif's recorded result, and a `disagreement` note where they differ |
| `results.txt` | | written by `make model-tamarin` when every lemma matches: one line per lemma with its result and seconds |

Not ported: the role-mixed pairing files (`*_roles.pv`), the post-quantum
pairing files (`pairing_p3_pq_*.pv`), `healing_classical.pv`,
`healing_queue.pv` and the other proposal files.

## How a result maps to ProVerif's

An `all-traces` lemma that Tamarin verifies corresponds to a ProVerif query
that is true; one it falsifies, to a query that is false. Reachability checks
(`X_reach_*`) are `exists-trace` lemmas: "verified" means a trace reaching the
event exists, which is ProVerif's `not event(...) is false`.

## Checker

`scripts/check_tamarin.py run` runs one Tamarin process per lemma
(`tamarin-prover --prove=<lemma> --derivcheck-timeout=0 [-D=<flag>] <file> +RTS -N2 -RTS`)
under a UTF-8 locale and a timeout per lemma (1200 s, `MODEL_TAMARIN_TIMEOUT_S`),
writes the run log to `target/model/tamarin/run.log`, and fails when:

- a lemma's result differs from `expected_tamarin.json` (a timeout or
  "analysis incomplete" is a result of its own and matches only a recorded
  `"timeout"`);
- a lemma's expected result disagrees with ProVerif's recorded result and no
  `disagreement` note says so, or a note is present where they agree;
- Tamarin reports a failed wellformedness check. The one exception is a lone
  "Subterm Convergence Warning" for a run whose entry carries
  `subterm_convergence_ok`, a written argument that its equations are
  convergent and have the finite variant property (Tamarin asks the user to
  check that by hand). The KEM decapsulation equations of `pairing.spthy`,
  `healing.spthy` and `rekey_c1a_conf.spthy` have the form
  `dec(sk, ct(pk(sk), r)) = ss(pk(sk), r)`, which is not subterm convergent.

`scripts/check_tamarin.py check model/tamarin/expected_tamarin.json <run.log>`
re-checks a log. Tests: `scripts/tests/test_check_tamarin.py`.

## Modelling differences from the ProVerif files

Stated in each file's header; in short:

- Decapsulation is total: an equation, not a destructor that fails. A
  ciphertext not made for the key leaves a term that only the key holder can
  compute, as ML-KEM's implicit rejection (and the proposal files already
  model it that way). ProVerif's `pairing_lib.pvl` and `healing.pv` make it
  fail instead.
- Equality tests that ProVerif makes after a ghost output (`if x = y`) are
  restrictions (`Eq`, `Neq`) on the next rule, so the ghost comes first.
- `healing.spthy` uses Tamarin's built-in Diffie-Hellman theory, which gives
  the attacker more than `healing.pv`'s one commutation equation.
  `pairing.spthy` keeps the DH-as-KEM abstraction of `pairing_lib.pvl`, with
  `exp(g, e)` written as the unary function `xpub(e)`.
- Phases: `messages.pv` reveals the state in phase 1. Here a restriction
  allows one reveal per session and no honest step of that session after it
  (sessions have independent S_0, so per session equals ProVerif's global
  phase for these queries). In `healing.pv` every protocol step is in phase
  1, after the reveal; here the setup rule outputs the reveal first.
- `contacts_cold.spthy`: ProVerif's fixed private contents sF and sF2 are a
  fresh content per session, marked by an action; decryption that ProVerif's
  `sdec` destructor requires to succeed is required by a restriction.
- Single instances: where ProVerif creates the scenario's devices or session
  once (an unreplicated `new`), a restriction `OnlyOnce` does the same.

## Installing Tamarin and Maude

Recorded in `docs/sessions/2026-12-22-finish.md` under "Installs (tamarin)".
In short: Tamarin 1.12.0 built from source (tag `1.12.0`) with GHC 9.4.7 and
cabal-install 3.8.1.0 from Ubuntu 24.04, with the cabal constraint
`crypton < 1`; Maude 3.5.1 built from source (tag `Maude3.5.1`), with a
wrapper `maude` that sets `MAUDE_LIB`. Ubuntu's Maude 3.2 is rejected by
Tamarin 1.12.0 as unsupported.
