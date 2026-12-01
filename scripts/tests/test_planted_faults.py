"""The planted-fault run of the exit gate (scripts/planted_faults.py). AI-written,
no human review. Mechanics only: the run itself builds and runs the gate per fault
(hours), so it is not run here."""
import contextlib
import io
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import planted_faults  # noqa: E402


class PlantedFaults(unittest.TestCase):
    def tree(self, files):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = pathlib.Path(tmp.name)
        for rel, text in files.items():
            path = root / planted_faults.CORE / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        return root

    def test_a_fault_applies_once_and_restores(self):
        root = self.tree({"a.rs": "let x = 1;\nlet y = 2;\n"})
        saved, error = planted_faults.apply(root, [("a.rs", "let x = 1;", "let x = 3;")])
        self.assertIsNone(error)
        self.assertEqual((root / planted_faults.CORE / "a.rs").read_text(), "let x = 3;\nlet y = 2;\n")
        planted_faults.restore(saved)
        self.assertEqual((root / planted_faults.CORE / "a.rs").read_text(), "let x = 1;\nlet y = 2;\n")

    def test_a_pattern_not_found_exactly_once_changes_nothing(self):
        files = {"a.rs": "let x = 1;\n", "b.rs": "f();\nf();\n"}
        root = self.tree(files)
        for edits in (
            [("a.rs", "let x = 1;", "let x = 2;"), ("b.rs", "f();", "g();")],  # twice
            [("a.rs", "let x = 1;", "let x = 2;"), ("b.rs", "h();", "g();")],  # never
            [("a.rs", "let x = 1;", "let x = 2;"), ("c.rs", "f();", "g();")],  # no file
        ):
            saved, error = planted_faults.apply(root, edits)
            self.assertIsNone(saved)
            self.assertIsNotNone(error)
            for rel, text in files.items():
                self.assertEqual((root / planted_faults.CORE / rel).read_text(), text)

    def test_the_table_holds_a01_to_a28(self):
        names = [name[:3] for name in planted_faults.FAULTS]
        self.assertEqual(names, [f"A{n:02d}" for n in range(1, 29)])

    def test_the_smoke_check_passes_only_at_exit_0(self):
        # D-BOOT (owner's ruling of 2026-11-30): exit 3 is retired, so the
        # baseline must be clean and any non-zero smoke exit catches a fault.
        self.assertTrue(planted_faults.smoke_passes(0))
        for code in (1, 2, 3, -9):
            self.assertFalse(planted_faults.smoke_passes(code), code)

    # ------------------------------------------------------------ review G-M2
    # A fault is CAUGHT only when the gate fails on an assertion. A build failure
    # means the fault does not apply; a kill, a timeout or any other exit is
    # INCONCLUSIVE, and both fail the run.

    SMOKE_CAUGHT = (
        "VIOLATION seed 1003 cell loss=20 bursty=false: [Reuse]\n"
        "UNREAD loss=20% model=independent seed=1004 from=I class=lost count=1\n"
        "accept suite smoke: exit 1\n"
    )
    CORE_CAUGHT = (
        "test session::tests::x ... FAILED\n"
        "test result: FAILED. 10 passed; 1 failed; 0 ignored\n"
        "error: test failed, to rerun pass `-p cairn-core --lib`\n"
    )
    COMPILE_ERROR = (
        "error[E0425]: cannot find value `late` in this scope\n"
        "error: could not compile `cairn-core` (lib) due to 1 previous error\n"
    )
    CONF_CAUGHT = (
        "conformance-done: m3: FAILED (exit 101)\n"
        "test m3_x ... FAILED\n"
        "test result: FAILED. 75 passed; 1 failed\n"
    )

    def judge(self, check, code, text):
        return planted_faults.judge(check, code, text)[0]

    def test_smoke_catches_only_at_exit_1_with_a_violation_line(self):
        self.assertEqual(self.judge("smoke", 0, "accept suite smoke: exit 0\n"), "pass")
        self.assertEqual(self.judge("smoke", 1, self.SMOKE_CAUGHT), "caught")
        only_unread = "UNREAD loss=40% model=bursty seed=4001 from=R class=lost count=2\naccept suite smoke: exit 1\n"
        self.assertEqual(self.judge("smoke", 1, only_unread), "caught")
        # Exit 1 with no violation line (a faulty last merged file, say).
        self.assertEqual(self.judge("smoke", 1, "LAST MERGED FILE ERROR: x\naccept suite smoke: exit 1\n"), "inconclusive")
        # A violation line but the suite never finished (no final line).
        self.assertEqual(self.judge("smoke", 1, "VIOLATION seed 1 cell loss=20 bursty=false: []\n"), "inconclusive")
        for code in (-9, -15, 2, 3, 101, 134):
            self.assertEqual(self.judge("smoke", code, self.SMOKE_CAUGHT), "inconclusive", code)

    def test_core_catches_only_at_101_with_a_failed_test(self):
        self.assertEqual(self.judge("core", 0, "test result: ok. 3 passed\n"), "pass")
        self.assertEqual(self.judge("core", 101, self.CORE_CAUGHT), "caught")
        self.assertEqual(self.judge("core", 101, self.COMPILE_ERROR), "no-build")
        # A compile error wins even if an earlier target printed a failed result.
        self.assertEqual(self.judge("core", 101, self.CORE_CAUGHT + self.COMPILE_ERROR), "no-build")
        # 101 with no failed test result: an abort (stack overflow, SIGABRT).
        abort = "thread 'x' has overflowed its stack\nerror: test failed (signal: 6, SIGABRT)\n"
        self.assertEqual(self.judge("core", 101, abort), "inconclusive")
        for code in (-9, 1, 2, 137):
            self.assertEqual(self.judge("core", code, self.CORE_CAUGHT), "inconclusive", code)

    def test_conformance_catches_only_on_a_failed_test(self):
        self.assertEqual(self.judge("conformance", 0, "conformance-done: m3: 76 done test(s) pass\n"), "pass")
        self.assertEqual(self.judge("conformance", 1, self.CONF_CAUGHT), "caught")
        self.assertEqual(self.judge("conformance", 1, "conformance-done: m3: FAILED (exit 101)\n" + self.COMPILE_ERROR), "no-build")
        timed = "conformance-done: m3: FAILED (exit -9, timed out)\ntest result: FAILED. 1 failed\n"
        self.assertEqual(self.judge("conformance", 1, timed), "inconclusive")
        self.assertEqual(self.judge("conformance", 1, "conformance_done: no checklist\n"), "inconclusive")
        self.assertEqual(self.judge("conformance", -9, self.CONF_CAUGHT), "inconclusive")

    def test_build_fails_as_no_build_or_inconclusive(self):
        self.assertEqual(self.judge("build", 0, ""), "pass")
        self.assertEqual(self.judge("build", 101, self.COMPILE_ERROR), "no-build")
        self.assertEqual(self.judge("build", -9, ""), "inconclusive")
        self.assertEqual(self.judge("build", 101, "error: failed to write: No space left on device\n"), "inconclusive")

    def test_a_log_s_own_exit_line_overrides_the_results_line(self):
        self.assertEqual(planted_faults.logged_exit("cargo test\n# exit -9\n"), -9)
        self.assertEqual(planted_faults.logged_exit("cargo test\n# timed out after 5 s; exit -9\n"), -9)
        self.assertIsNone(planted_faults.logged_exit("cargo test\n"))

    def write_run(self, results, logs):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        work = pathlib.Path(tmp.name)
        (work / "logs").mkdir()
        (work / "results.txt").write_text(results)
        for name, text in logs.items():
            (work / "logs" / name).write_text(text)
        return work

    def test_rejudge_a_finished_run_from_its_logs(self):
        results = (
            "planted-fault run of abc, 2026-11-30 19:00\n"
            "A00_none: baseline clean (smoke exit 0, core 0, conformance 0)\n"
            "A01_rule_b_never: CAUGHT by smoke (accept --suite smoke exit 1, 60 s)\n"
            "A02_rule_g_never: CAUGHT by core (cairn-core tests exit 101, 90 s)\n"
            "A03_rule_g_behind_4: CAUGHT by smoke (accept --suite smoke exit -9, 60 s)\n"
            "A04_floor_plus_1: CAUGHT by core (cairn-core tests exit 101, 90 s)\n"
            "A05_window_8: CAUGHT by conformance (conformance_done exit 1, 90 s)\n"
            "planted faults: 5 of 5 caught, 400 s; exit 0\n"
        )
        logs = {
            "A01_rule_b_never_smoke.log": "accept --suite smoke\n" + self.SMOKE_CAUGHT,
            "A02_rule_g_never_core.log": "cargo test\n" + self.CORE_CAUGHT,
            "A03_rule_g_behind_4_smoke.log": "accept --suite smoke\n",
            "A04_floor_plus_1_core.log": "cargo test\n" + self.COMPILE_ERROR,
            "A05_window_8_conformance.log": "python3.11 scripts/conformance_done.py\n" + self.CONF_CAUGHT,
        }
        work = self.write_run(results, logs)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = planted_faults.rejudge(work, None)
        text = out.getvalue()
        self.assertEqual(code, 1, text)
        self.assertIn("A01_rule_b_never: CAUGHT by smoke", text)
        self.assertIn("A02_rule_g_never: CAUGHT by core", text)
        self.assertIn("A03_rule_g_behind_4: INCONCLUSIVE at smoke", text)
        self.assertIn("A04_floor_plus_1: DOES NOT BUILD at core", text)
        self.assertIn("A05_window_8: CAUGHT by conformance", text)
        self.assertIn("planted faults (re-judged): 3 of 5 caught; exit 1", text)

    def test_rejudge_passes_a_clean_run_and_fails_a_missing_log(self):
        results = (
            "A00_none: baseline clean (smoke exit 0, core 0, conformance 0)\n"
            "A01_rule_b_never: CAUGHT by smoke (accept --suite smoke exit 1, 60 s)\n"
        )
        work = self.write_run(results, {"A01_rule_b_never_smoke.log": "x\n" + self.SMOKE_CAUGHT})
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(planted_faults.rejudge(work, None), 0)
        work = self.write_run(results, {})
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(planted_faults.rejudge(work, None), 1)
        self.assertIn("A01_rule_b_never: INCONCLUSIVE", out.getvalue())
        # A baseline that is not clean, or no baseline line, fails.
        work = self.write_run("A01_rule_b_never: CAUGHT by smoke (accept --suite smoke exit 1, 60 s)\n",
                              {"A01_rule_b_never_smoke.log": "x\n" + self.SMOKE_CAUGHT})
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(planted_faults.rejudge(work, None), 1)

    def test_rejudge_keeps_missed_and_not_applied_as_failures(self):
        results = (
            "A00_none: baseline clean (smoke exit 0, core 0, conformance 0)\n"
            "A01_rule_b_never: MISSED, the gate passed (smoke exit 0, core 0, conformance 0, 9 s)\n"
            "A02_rule_g_never: NOT APPLIED: x\n"
        )
        work = self.write_run(results, {})
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(planted_faults.rejudge(work, None), 1)
        self.assertIn("planted faults (re-judged): 0 of 2 caught; exit 1", out.getvalue())

    def test_make_targets_exist(self):
        for target, needle in (("planted-faults", "planted_faults.py run"), ("planted-faults-check", "planted_faults.py check")):
            out = subprocess.run(["make", "-n", target], cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertIn(needle, out.stdout)


if __name__ == "__main__":
    unittest.main()
