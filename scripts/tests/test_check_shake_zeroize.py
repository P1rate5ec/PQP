"""Tests for scripts/check_shake_zeroize.py (fix-round review F-6).

AI-written (Claude, review-fixes round of 2026-12-19), no human review.
"""
import contextlib
import io
import pathlib
import subprocess
import sys
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import check_shake_zeroize  # noqa: E402

# Shape of `cargo tree -e features -i shake` output (abridged from a real run).
ON = """shake v0.1.0
├── ml-dsa v0.1.2
│   └── ml-dsa feature "zeroize"
│       └── cairn-primitives v0.0.0 (/work/crates/cairn-primitives)
└── x-wing v0.1.1 (*)
└── shake feature "zeroize"
    └── ml-dsa feature "zeroize" (*)
"""
OFF = """shake v0.1.0
├── ml-dsa v0.1.2
│   └── cairn-primitives v0.0.0 (/work/crates/cairn-primitives)
└── x-wing v0.1.1 (*)
"""


def run_with(stdout: str, code: int = 0) -> tuple[int, str]:
    done = subprocess.CompletedProcess([], code, stdout=stdout, stderr="")
    out = io.StringIO()
    with mock.patch.object(check_shake_zeroize.subprocess, "run", return_value=done), \
            contextlib.redirect_stdout(out):
        status = check_shake_zeroize.main([])
    return status, out.getvalue()


class ParseTests(unittest.TestCase):
    def test_feature_on_is_found(self):
        self.assertTrue(check_shake_zeroize.zeroize_on(ON))

    def test_feature_off_is_not_found(self):
        self.assertFalse(check_shake_zeroize.zeroize_on(OFF))

    def test_another_crates_zeroize_feature_does_not_count(self):
        self.assertFalse(check_shake_zeroize.zeroize_on(OFF + '└── ml-dsa feature "zeroize"\n'))


class MainTests(unittest.TestCase):
    def test_on_passes(self):
        self.assertEqual(run_with(ON)[0], 0)

    def test_off_fails(self):
        status, out = run_with(OFF)
        self.assertEqual(status, 1)
        self.assertIn("zeroize", out)

    def test_no_shake_in_the_graph_fails(self):
        self.assertEqual(run_with("")[0], 1)

    def test_cargo_failure_fails(self):
        self.assertEqual(run_with(ON, code=101)[0], 1)

    def test_cargo_not_runnable_fails(self):
        out = io.StringIO()
        with mock.patch.object(check_shake_zeroize.subprocess, "run", side_effect=OSError("x")), \
                contextlib.redirect_stdout(out):
            self.assertEqual(check_shake_zeroize.main([]), 1)


if __name__ == "__main__":
    unittest.main()
