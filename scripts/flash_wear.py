"""Years of flash life of the store layout, from a measured run (`make wear`).

Usage: python3.11 scripts/flash_wear.py [--from-file <test output>]

AI-written, no human review. Not a hardware measurement: the part is the
simulated NOR flash of crates/cairn-flash/tests/common/mod.rs.

Runs the workload test crates/cairn-flash/tests/wear.rs (two paired nodes, a
lossless conversation, each store on a simulated part of 4 KB erase blocks),
or reads a saved output of it, and takes one `WEAR` line per node: the frames
the node sent and received, the bytes programmed and the blocks erased while
it did, and the erase count of its most erased block. A NOR sector wears out
by erases, and this layout does not level wear, so the life of the part is
the life of its most erased block:

    years = ENDURANCE_CYCLES / (erases of that block per frame)
            / FRAMES_PER_DAY / 365.25

The node with the shorter life decides. Exit 0 at TARGET_YEARS or more, 1
under it, 2 when the run failed or its output cannot be read (never a pass).

Source of the part's figures. The goal in IMPOSSIBLE.md ("Hot-record flash
wear") names a W25Q128JV Rev F with "100K erase cycles, 4 KB sectors", at
1,000 frames a day for 5 years; docs/sessions/2026-12-02-fable-eval-triage.md
quotes the same figures from the design draft
(docs/spec-drafts/v0.4/position-and-hot-record.md on pqp/design-position,
ab91004). That draft is not in this repository and no tracked page cites
the part's datasheet (docs/spec/proposals/v0.4-simplification.md says sector
size and endurance are "not sourced"), so the two figures below are copied
from those two tracked pages and not checked against the datasheet here. The draft's own result (0.46 y)
came from its worst-case arithmetic, not from a run; this script's figure is
of the measured workload and need not equal it.
"""
from __future__ import annotations

import pathlib
import re
import subprocess
import sys

ENDURANCE_CYCLES = 100_000  # "100K erase cycles" (IMPOSSIBLE.md, Goal)
SECTOR_BYTES = 4096  # "4 KB sectors" (same line)
FRAMES_PER_DAY = 1_000  # "1,000 frames a day" (same line)
TARGET_YEARS = 5  # "at least 5 years" (same line)
DAYS_PER_YEAR = 365.25

ROOT = pathlib.Path(__file__).resolve().parents[1]
COMMAND = ["cargo", "test", "-j", "2", "-p", "cairn-flash", "--test", "wear", "--locked",
           "--", "--nocapture", "--test-threads=2"]
NUMBERS = ("frames", "programmed_bytes", "erases", "hottest_block", "hottest_block_erases",
           "erase_size", "blocks")
FIELD_RE = re.compile(r"(\w+)=(\S+)")


class WearError(Exception):
    """The run's output does not have the shape this script reads."""


def years(frames: int, hottest_block_erases: int) -> float:
    """Life of the most erased block at FRAMES_PER_DAY."""
    if hottest_block_erases == 0:
        return float("inf")
    frames_of_life = ENDURANCE_CYCLES * frames / hottest_block_erases
    return frames_of_life / FRAMES_PER_DAY / DAYS_PER_YEAR


def parse(text: str) -> list[dict]:
    """One dict per WEAR line. Raises WearError on a missing or bad field."""
    rows = []
    for raw in text.splitlines():
        if not raw.startswith("WEAR "):
            continue
        fields = dict(FIELD_RE.findall(raw))
        row: dict = {"node": fields.get("node", "?")}
        for name in NUMBERS:
            value = fields.get(name, "")
            if not value.isascii() or not value.isdigit():
                raise WearError(f"WEAR line without a number for {name}: {raw}")
            row[name] = int(value)
        if row["frames"] == 0 or row["blocks"] == 0:
            raise WearError(f"WEAR line with no frames or no blocks: {raw}")
        if row["erase_size"] != SECTOR_BYTES:
            raise WearError(f"erase block of {row['erase_size']} bytes; the part's sector is {SECTOR_BYTES}")
        rows.append(row)
    if not rows:
        raise WearError("no WEAR line in the output")
    return rows


def report(rows: list[dict]) -> int:
    worst = None
    for row in rows:
        life = years(row["frames"], row["hottest_block_erases"])
        frames = row["frames"]
        print(f"node {row['node']}: {frames} frames; "
              f"{row['programmed_bytes'] / frames:.1f} bytes programmed per frame; "
              f"{row['erases'] / frames:.3f} sectors erased per frame; "
              f"block {row['hottest_block']} erased {row['hottest_block_erases'] / frames:.3f} times per frame; "
              f"{life:.2f} years")
        if worst is None or life < worst[0]:
            worst = (life, row["node"])
    life, node = worst
    verdict = "PASS" if life >= TARGET_YEARS else "FAIL"
    print(f"wear: {verdict}: {life:.2f} years at {FRAMES_PER_DAY} frames/day, {ENDURANCE_CYCLES} erase cycles "
          f"per {SECTOR_BYTES}-byte sector (target {TARGET_YEARS} years; node {node}; simulated part, "
          f"lossless workload, no wear levelling)")
    return 0 if life >= TARGET_YEARS else 1


def main(argv: list[str]) -> int:
    if argv and (len(argv) != 2 or argv[0] != "--from-file"):
        print("usage: flash_wear.py [--from-file <test output>]")
        return 2
    try:
        if argv:
            text = pathlib.Path(argv[1]).read_text(encoding="utf-8", errors="replace")
        else:
            done = subprocess.run(COMMAND, cwd=ROOT, capture_output=True, text=True, errors="replace", check=False)
            if done.returncode != 0:
                print(done.stdout + done.stderr)
                print(f"wear: the workload test failed (exit {done.returncode}); no figure")
                return 2
            text = done.stdout
        return report(parse(text))
    except (OSError, WearError) as error:
        print(f"wear: {error}")
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
