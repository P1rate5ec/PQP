# 2026-12-02: triage of the outside evaluation ("PQP / Cairn deep evaluation", AI-written)

## Context
- The owner pasted an AI evaluation of branch `P=QP` at `8a19b7d` (2026-11-30, before the speedrun) and asked for analysis and a way forward. Discussion only; no code changed.
- Checked against the repo at `pqp/s0-close` (`3a2ed99`): 134 commits after `8a19b7d`.

## What the evaluation missed (it predates the speedrun)
- C1a was adopted by the council (`council_2026-11-30.md`). It is built on `pqp/m5-build` and wired on `pqp/m5-wire` (`8400d66`). Neither is merged and M5-WIRE has had no gate run. The C1a draft already has CONF key confirmation in the ACK and treats implicit rejection as a halt (eval recs 2, 3 and 9, and its deviation-3 finding).
- The silent loss was fixed by D at a boot, a repeat of the boot RESYNC and the statement resent without doubling. Merged as `8b21cfa`, and exit 3 is retired. On idle links the p99 wait after a boot is still 2 to 3 h (decisions.md, 2026-11-30, item 21).
- Cross-family review is back for crypto reviews (Kimi and Grok in council round 2). `pq-claims.md` was weakened twice.
- Scope grew after the evaluation: cairn-btc, cairn-btc-gateway (BTC-B1 merged), cairn-contacts, cairn-pairing-app, cairn-flash.

## Still open, per the evaluation, not re-verified line by line
- No position on the air (root of §7.6). The hot record rewrites about 12 KB per frame. ML-KEM-1024 is still in pairing. The Output enum is not zeroized. The milestone conformance tests are not in CI and are chosen by checklist status. There is no cargo-mutants and no real fuzzing. Nothing has run on a radio. G3 (a human cryptographer) is not booked.

## Outcome
- Analysis given to the owner, with four decisions for him (see chat). Nothing merged, pushed or deleted.
