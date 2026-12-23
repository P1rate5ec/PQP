"""Tests for scripts/check_tamarin.py, the Tamarin result checker.

None of these tests needs Tamarin: they run on the fixture log
`fixtures/tamarin_run.txt`, which has the format `check_tamarin.py run`
writes (one `== RUN` section per lemma run, then Tamarin's output).
"""
import contextlib
import copy
import io
import json
import pathlib
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import check_tamarin  # noqa: E402

FIXTURES = HERE / "fixtures"

# Matches fixtures/tamarin_run.txt: three lemmas of one file, one of them run
# with a preprocessor flag.
EXPECTED = {
    "runs": [
        {"file": "demo.spthy", "defines": [], "lemmas": {
            "M1": {"expect": "verified", "pv": {"query": "model/messages.pv M1", "result": True}},
            "X_reach_messages": {"expect": "verified",
                                 "pv": {"query": "model/messages.pv X_reach_messages", "result": False}},
        }},
        {"file": "demo.spthy", "defines": ["LAZY"], "lemmas": {
            "X_M1_lazy": {"expect": "falsified",
                          "pv": {"query": "model/messages.pv X_M1_lazy", "result": False}},
        }},
    ]
}


def fixture(name):
    return (FIXTURES / name).read_text(encoding="utf-8")


class ParseTests(unittest.TestCase):
    def test_summary_lines(self):
        text = ("summary of summaries:\n\nanalyzed: x.spthy\n\n"
                "  A (all-traces): verified (12 steps)\n"
                "  B (exists-trace): falsified - found trace (5 steps)\n"
                "  C (all-traces): analysis incomplete (1 steps)\n")
        self.assertEqual(check_tamarin.summary_results(text),
                         {"A": ("all-traces", "verified"), "B": ("exists-trace", "falsified"),
                          "C": ("all-traces", "incomplete")})

    def test_lines_before_summary_ignored(self):
        text = "  A (all-traces): falsified - found trace (1 steps)\nsummary of summaries:\n" \
               "  A (all-traces): verified (2 steps)\n"
        self.assertEqual(check_tamarin.summary_results(text), {"A": ("all-traces", "verified")})

    def test_pv_equivalent(self):
        self.assertTrue(check_tamarin.pv_equivalent("all-traces", "verified"))
        self.assertFalse(check_tamarin.pv_equivalent("all-traces", "falsified"))
        # exists-trace verified = the event is reachable = ProVerif "not event(..)" is false
        self.assertFalse(check_tamarin.pv_equivalent("exists-trace", "verified"))
        self.assertTrue(check_tamarin.pv_equivalent("exists-trace", "falsified"))
        self.assertIsNone(check_tamarin.pv_equivalent("all-traces", "incomplete"))
        self.assertIsNone(check_tamarin.pv_equivalent("all-traces", "timeout"))


class CompareTests(unittest.TestCase):
    def test_all_match(self):
        self.assertEqual(check_tamarin.compare(fixture("tamarin_run.txt"), EXPECTED), [])

    def test_result_differs(self):
        expected = copy.deepcopy(EXPECTED)
        expected["runs"][0]["lemmas"]["M1"]["expect"] = "falsified"
        expected["runs"][0]["lemmas"]["M1"]["pv"]["result"] = False
        findings = check_tamarin.compare(fixture("tamarin_run.txt"), expected)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("M1", findings[0])
        self.assertIn("verified", findings[0])

    def test_disagreement_with_proverif_must_be_recorded(self):
        expected = copy.deepcopy(EXPECTED)
        expected["runs"][0]["lemmas"]["M1"]["pv"]["result"] = False
        findings = check_tamarin.compare(fixture("tamarin_run.txt"), expected)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("ProVerif", findings[0])
        expected["runs"][0]["lemmas"]["M1"]["disagreement"] = "recorded in the page"
        self.assertEqual(check_tamarin.compare(fixture("tamarin_run.txt"), expected), [])

    def test_recorded_disagreement_that_no_longer_holds_is_finding(self):
        expected = copy.deepcopy(EXPECTED)
        expected["runs"][0]["lemmas"]["M1"]["disagreement"] = "stale"
        findings = check_tamarin.compare(fixture("tamarin_run.txt"), expected)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("M1", findings[0])

    def test_missing_lemma(self):
        expected = copy.deepcopy(EXPECTED)
        expected["runs"][0]["lemmas"]["M2"] = {"expect": "verified",
                                               "pv": {"query": "model/messages.pv M2", "result": True}}
        findings = check_tamarin.compare(fixture("tamarin_run.txt"), expected)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("M2", findings[0])

    def test_timeout_matches_only_when_expected(self):
        text = fixture("tamarin_run.txt").replace(
            "  M1 (all-traces): verified (40 steps)\n", "") + \
            ""
        text = text.replace("== SECONDS demo.spthy - M1 3.2",
                            "== TIMEOUT demo.spthy - M1 1200\n== SECONDS demo.spthy - M1 1200.0")
        findings = check_tamarin.compare(text, EXPECTED)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("timeout", findings[0])
        expected = copy.deepcopy(EXPECTED)
        expected["runs"][0]["lemmas"]["M1"]["expect"] = "timeout"
        expected["runs"][0]["lemmas"]["M1"]["disagreement"] = "did not terminate"
        self.assertEqual(check_tamarin.compare(text, expected), [])

    def test_error_marker_is_finding(self):
        text = fixture("tamarin_run.txt") + "== ERROR demo.spthy: tamarin-prover exited with status 1\n"
        findings = check_tamarin.compare(text, EXPECTED)
        self.assertTrue(any("exited" in f for f in findings), findings)

    def test_wellformedness_warning_is_finding(self):
        text = fixture("tamarin_run.txt").replace(
            "summary of summaries:", "WARNING: 1 wellformedness check failed!\nsummary of summaries:", 1)
        findings = check_tamarin.compare(text, EXPECTED)
        self.assertTrue(any("wellformedness" in f for f in findings), findings)

    def test_subterm_convergence_warning_needs_recorded_justification(self):
        warn = ("WARNING: the following wellformedness checks failed!\n"
                "Subterm Convergence Warning\n  User-defined equations must be convergent ...\n"
                "  WARNING: 1 wellformedness check failed!\nsummary of summaries:")
        text = fixture("tamarin_run.txt").replace("summary of summaries:", warn, 1)
        findings = check_tamarin.compare(text, EXPECTED)
        self.assertTrue(any("wellformedness" in f for f in findings), findings)
        expected = copy.deepcopy(EXPECTED)
        expected["runs"][0]["subterm_convergence_ok"] = "one rule, right side irreducible"
        self.assertEqual(check_tamarin.compare(text, expected), [])

    def test_justification_does_not_cover_other_wellformedness_failures(self):
        warn = ("WARNING: the following wellformedness checks failed!\n"
                "Subterm Convergence Warning\n  ...\nUnbound variables\n  ...\n"
                "  WARNING: 2 wellformedness checks failed!\nsummary of summaries:")
        text = fixture("tamarin_run.txt").replace("summary of summaries:", warn, 1)
        expected = copy.deepcopy(EXPECTED)
        expected["runs"][0]["subterm_convergence_ok"] = "one rule, right side irreducible"
        findings = check_tamarin.compare(text, expected)
        self.assertTrue(any("wellformedness" in f for f in findings), findings)

    def test_incomplete_never_matches(self):
        text = fixture("tamarin_run.txt").replace(
            "M1 (all-traces): verified (40 steps)", "M1 (all-traces): analysis incomplete (3 steps)")
        for want in ("verified", "falsified"):
            expected = copy.deepcopy(EXPECTED)
            expected["runs"][0]["lemmas"]["M1"]["expect"] = want
            findings = check_tamarin.compare(text, expected)
            self.assertTrue(any("M1" in f for f in findings), findings)

    def test_malformed_output_never_raises(self):
        for text in ["", "\x00\xff", "== RUN\n", "== RUN a b\nsummary of summaries:\n  x (y): z\n",
                     "== SECONDS\n== TIMEOUT\n"]:
            findings = check_tamarin.compare(text, EXPECTED)
            self.assertTrue(findings, text)


class LoadExpectedTests(unittest.TestCase):
    def _load(self, data):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "e.json"
            path.write_text(json.dumps(data) if not isinstance(data, str) else data, encoding="utf-8")
            return check_tamarin.load_expected(path)

    def test_good(self):
        data, error = self._load(EXPECTED)
        self.assertEqual(error, "")
        self.assertEqual(data, EXPECTED)

    def test_bad_shapes(self):
        bad = [
            "not json",
            {},
            {"runs": []},
            {"runs": [{"file": "a.pv", "defines": [], "lemmas": {"A": {"expect": "verified",
                                                                         "pv": {"query": "q", "result": True}}}}]},
            {"runs": [{"file": "a.spthy", "defines": [], "lemmas": {"A": {"expect": "maybe",
                                                                            "pv": {"query": "q", "result": True}}}}]},
            {"runs": [{"file": "a.spthy", "defines": [], "lemmas": {"A": {"expect": "verified"}}}]},
            {"runs": [{"file": "a.spthy", "defines": ["bad flag"], "lemmas": {
                "A": {"expect": "verified", "pv": {"query": "q", "result": True}}}}]},
            {"runs": [{"file": "a.spthy", "defines": [], "lemmas": {}}]},
        ]
        for data in bad:
            loaded, error = self._load(data)
            self.assertIsNone(loaded, data)
            self.assertTrue(error, data)


class RunCommandTests(unittest.TestCase):
    def test_command_per_lemma(self):
        calls = []

        class Done:
            returncode = 0
            stdout = "summary of summaries:\n  M1 (all-traces): verified (1 steps)\n"
            stderr = ""

        def fake_run(command, **kwargs):
            calls.append((command, kwargs))
            return Done()

        original = check_tamarin.subprocess.run
        check_tamarin.subprocess.run = fake_run
        try:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                log = check_tamarin.run_lemmas("tamarin-prover", pathlib.Path("d"), EXPECTED, 60, threads=3)
        finally:
            check_tamarin.subprocess.run = original
        self.assertEqual(len(calls), 3)
        command, kwargs = calls[2]
        # Derivation checks without their 5 s default timeout: a timed-out check
        # is reported as a failed wellformedness check.
        self.assertIn("--derivcheck-timeout=0", command)
        self.assertIn("--prove=X_M1_lazy", command)
        self.assertIn("-D=LAZY", command)
        self.assertEqual(command[-3:], ["+RTS", "-N3", "-RTS"])
        self.assertEqual(kwargs["env"]["LC_ALL"], "C.UTF-8")
        self.assertEqual(kwargs["timeout"], 60)
        self.assertIn("== RUN demo.spthy LAZY X_M1_lazy", log)


class MainTests(unittest.TestCase):
    def test_check_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            exp = pathlib.Path(tmp) / "e.json"
            exp.write_text(json.dumps(EXPECTED), encoding="utf-8")
            log = pathlib.Path(tmp) / "run.log"
            log.write_text(fixture("tamarin_run.txt"), encoding="utf-8")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(check_tamarin.main(["check", str(exp), str(log)]), 0)
            log.write_text(fixture("tamarin_run.txt").replace("verified (40 steps)", "falsified - found trace (9 steps)"),
                           encoding="utf-8")
            with contextlib.redirect_stdout(out):
                self.assertEqual(check_tamarin.main(["check", str(exp), str(log)]), 1)

    def test_missing_tool(self):
        with tempfile.TemporaryDirectory() as tmp:
            exp = pathlib.Path(tmp) / "e.json"
            exp.write_text(json.dumps(EXPECTED), encoding="utf-8")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = check_tamarin.main(["run", "--tamarin", str(pathlib.Path(tmp) / "nope"),
                                           "--dir", tmp, str(exp)])
            self.assertEqual(code, 1)
            self.assertIn("not found", out.getvalue())

    def test_usage(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(check_tamarin.main([]), 2)


if __name__ == "__main__":
    unittest.main()
