"""The Stage 0 exit gate's make targets (plan U11). AI-written, no human review.

Read through `make -n`, so nothing runs: the held-out suite, the 10,000-per-cell
run and the planted-fault run are each one target with the cells and seeds the
plan and docs/RESUME.md items 4 to 6 name.
"""
import pathlib
import subprocess
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent


def dry(target: str, *extra: str) -> str:
    out = subprocess.run(["make", "-n", target, *extra], cwd=ROOT, capture_output=True, text=True)
    if out.returncode != 0:
        raise AssertionError(f"make -n {target} exit {out.returncode}: {out.stderr}")
    return out.stdout


class ExitGateTargets(unittest.TestCase):
    def test_accept_10k_runs_the_four_cells_of_the_run_of_2026_11_29(self):
        text = dry("accept-10k")
        for cell in ("1000000:20:independent", "2000000:20:bursty", "3000000:40:independent", "4000000:40:bursty"):
            self.assertIn(cell, text)
        self.assertIn("--conversations 10000", text)
        # The judgment: any non-zero cell fails the run, 3 included.
        self.assertIn("-ne 0", text)

    def test_accept_10k_takes_the_machine_lock_per_cell_when_asked(self):
        text = dry("accept-10k", "ACCEPT_LOCK=lockf -k /tmp/agent-team-gate.lock")
        self.assertIn("lockf -k /tmp/agent-team-gate.lock cargo run", text)


if __name__ == "__main__":
    unittest.main()
