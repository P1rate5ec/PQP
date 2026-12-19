"""Fail unless the `shake` crate's `zeroize` feature is on in the device graph.

Usage: python3.11 scripts/check_shake_zeroize.py

Fix-round review F-6 (stages/03_verify/output/2026-12-02-s1-netfix-review.md).
`x-wing` 0.1.1 takes its SHAKE256 from the `shake` crate and does not enable
that crate's `zeroize` feature; `ml-dsa`'s `zeroize` feature does, and Cargo's
feature unification switches it on for the whole build. Dropping `ml-dsa` or
its feature would silently turn the wiping of the SHAKE256 state off. This
check runs `cargo tree -p cairn-primitives --target riscv32imac-unknown-none-elf
-e features -i shake --locked` (an argument list, no shell) and looks for the
line `shake feature "zeroize"`. Exits 1 if it is missing, if no `shake` crate
is in the graph, or if cargo cannot be run or exits non-zero. Exits 0
otherwise. Never raises on malformed output.

AI-written (Claude, review-fixes round of 2026-12-19), no human review.
"""
from __future__ import annotations

import re
import subprocess
import sys

COMMAND = ["cargo", "tree", "-p", "cairn-primitives", "--target", "riscv32imac-unknown-none-elf",
           "-e", "features", "-i", "shake", "--locked"]
TIMEOUT_S = 300
SHAKE_RE = re.compile(r"^shake v[0-9]")
FEATURE_RE = re.compile(r'^[\s│├└─|`+\\-]*shake feature "zeroize"')


def has_shake(tree_text: str) -> bool:
    return any(SHAKE_RE.match(line) for line in tree_text.splitlines())


def zeroize_on(tree_text: str) -> bool:
    """True when the inverted tree shows `shake feature "zeroize"`."""
    return any(FEATURE_RE.match(line) for line in tree_text.splitlines())


def main(argv: list[str]) -> int:
    if argv:
        print(__doc__)
        return 2
    try:
        done = subprocess.run(COMMAND, capture_output=True, text=True, errors="replace",
                              timeout=TIMEOUT_S, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        print(f"shake zeroize: cannot run cargo tree: {error}")
        return 1
    if done.returncode != 0:
        print(f"shake zeroize: cargo tree exited with status {done.returncode}")
        print((done.stderr or "").strip())
        return 1
    if not has_shake(done.stdout):
        print("shake zeroize: no shake crate in the graph")
        return 1
    if not zeroize_on(done.stdout):
        print('shake zeroize: the feature "zeroize" of shake is off: the SHAKE256 state '
              "would not be wiped (review F-6)")
        return 1
    print('shake zeroize: shake feature "zeroize" is on')
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
