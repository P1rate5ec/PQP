# Flash wear of the store layout: the tracked figure

AI-written, no human review. Not a hardware measurement and not a security
claim: the part is the simulated NOR flash of
`crates/cairn-flash/tests/common/mod.rs`.

**Command:** `make wear` (`python3.11 scripts/flash_wear.py`, which runs
`cargo test -p cairn-flash --test wear`). Not part of `make verify`.
Exit 0 at 5 years or more, 1 under it, 2 when the run gave no figure.

**Result on 2026-12-19 (branch `pqp/wear-docs`, x86_64 Linux): exit 1,
0.55 years. The 5-year goal of `IMPOSSIBLE.md` ("Hot-record flash wear") is
not met.** `make` reports the failure as its own status 2.

```
node I: 613 frames; 3029.3 bytes programmed per frame; 1.215 sectors erased per frame; block 13 erased 0.501 times per frame; 0.55 years
node R: 613 frames; 3493.0 bytes programmed per frame; 1.334 sectors erased per frame; block 13 erased 0.501 times per frame; 0.55 years
wear: FAIL: 0.55 years at 1000 frames/day, 100000 erase cycles per 4096-byte sector (target 5 years; node I; simulated part, lossless workload, no wear levelling)
```

## What is measured

- Two nodes (`cairn_core::node::Node`), each with its store on
  `FlashMedium<SimNor>`: 4,096-byte erase blocks, 4 key-ring sectors, record
  ids 0 to 2 (the global record, one session's hot and cold record), 3 blocks
  per record slot (the §8 record size bound of 11,932 bytes plus 77 bytes of
  framing, rounded up to blocks). 22 blocks in all.
- After pairing and the capability exchange (not counted): 300 user messages
  of 40 bytes each way, in bursts of 1 to 3, the direction turning after each
  burst, both nodes ticked every 60 s of simulated time, no frame lost. Every
  message is delivered (the test asserts it).
- Per node: frames sent plus frames received (613), the bytes of every
  program and every block erase the part saw, and the erase count of the most
  erased block.
- Block 13 is the first block of slot B of record id 1, the hot record. The
  hot record is rewritten on every frame, alternating between its two fixed
  slots, so each slot's first block is erased once every two frames.

## The arithmetic

`years = 100,000 / (erases of the most erased block per frame) / 1,000 / 365.25`

There is no wear levelling in the layout, so the most erased block ends the
part's life. 307 erases in 613 frames is 0.501 per frame: 199,674 frames,
0.55 years.

## Source of the part's figures, and what is not checked

- "W25Q128JV Rev F (100K erase cycles, 4 KB sectors)", 1,000 frames a day and
  the 5-year target are copied from `IMPOSSIBLE.md` (the entry's Goal line)
  and `docs/sessions/2026-12-02-fable-eval-triage.md`, which quote the design
  draft `docs/spec-drafts/v0.4/position-and-hot-record.md` (`pqp/design-position`,
  `ab91004`). **The draft is not in this repository, and no page in the
  repository cites the part's datasheet by URL or hash, so the two part
  figures are not checked against the datasheet here.** The frozen proposal
  `docs/spec/proposals/v0.4-simplification.md` (wear inputs) says the same:
  sector size and endurance are "**not sourced**" and "must be read from the
  part's datasheet". Landing the draft, and a datasheet citation with URL and
  SHA-256, is still open (needs network access and a human source check).
- The draft's own figure is 0.46 years, from "10,394 B programmed per frame
  at worst". That is worst-case arithmetic; this run is a lossless
  conversation with a hot record of about 3 KB, which fits one block. The two
  figures are not the same quantity and the draft's cannot be re-derived from
  the repository.
- Not measured: a lossy workload (skipped keys and resync state make the hot
  record larger, though erases of the most erased block per frame stay at one
  in two under this layout), a C1a re-key epoch, several sessions, reboots,
  the inbox, and any real part.

## Use

A layout option (the hot-record split, slot rotation, a log) is judged by
running `make wear` on its branch; this page is updated with the new line.
