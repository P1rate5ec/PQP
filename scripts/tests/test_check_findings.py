"""Tests for scripts/check_findings.py.

AI-written (Claude), no human review.
"""
import contextlib
import io
import pathlib
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import check_findings as cf  # noqa: E402

REVIEW = """# Review
### X1-F1 (critical): something breaks
### X1-F2 (minor): a nit
See X1-F1 again, and the spec row K-04.
| K-04 | a spec row at a definition position |
"""

MAP_HEAD = """
[[family]]
pattern = 'X1-F[0-9]+'
home = "r.md"
files = ["*"]

[[not_finding]]
pattern = 'K-[0-9]+'
reason = "spec rows"
"""

TEST_RS = """#[test]
fn x1_f1_is_caught() {}

#[test]
#[ignore]
fn an_ignored_test() {}
"""

F1 = """
[[finding]]
id = "X1-F1"
source = "stages/03_verify/output/r.md"
severity = "critical"
status = "fixed"
kind = "test"
tests = [ { file = "crates/c/tests/t.rs", fn = "x1_f1_is_caught" } ]
"""

F2 = """
[[finding]]
id = "X1-F2"
source = "stages/03_verify/output/r.md"
severity = "minor"
status = "open"
kind = "process"
check = "none: open"
"""


def make_repo(review=REVIEW, findings=F1 + F2, head=MAP_HEAD, extra=None):
    tmp = tempfile.TemporaryDirectory()
    root = pathlib.Path(tmp.name)
    files = {
        "stages/03_verify/output/r.md": review,
        "crates/c/tests/t.rs": TEST_RS,
        "conformance/findings.toml": head + findings,
        "docs/rulings.md": "rulings\n",
    }
    files.update(extra or {})
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return tmp, root


def run(root):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = cf.main(["--root", str(root)])
    return code, out.getvalue()


class CheckFindingsTests(unittest.TestCase):
    def test_consistent_map_passes_and_prints_counts(self):
        tmp, root = make_repo()
        with tmp:
            code, out = run(root)
        self.assertEqual(code, 0, out)
        self.assertIn("findings: ok", out)
        self.assertRegex(out, r"fixed\s+1 covered by a named check /\s+1 total")
        self.assertRegex(out, r"open\s+0 covered by a named check /\s+1 total \(1 process-only")

    def test_an_id_with_no_entry_fails(self):
        tmp, root = make_repo(findings=F1)
        with tmp:
            code, out = run(root)
        self.assertEqual(code, 1)
        self.assertIn("r.md:X1-F2: found in stages/03_verify/output/r.md but has no [[finding]] entry", out)

    def test_an_id_mentioned_only_in_another_review_still_needs_an_entry(self):
        later = "# Later\nX1-F3 is new here.\n"
        tmp, root = make_repo(extra={"docs/sessions/s.md": later})
        with tmp:
            code, out = run(root)
        self.assertEqual(code, 1)
        self.assertIn("X1-F3", out)

    def test_an_unclassified_id_at_a_definition_position_fails(self):
        review = REVIEW + "### Z9-1 (high): a new family nobody mapped\n"
        tmp, root = make_repo(review=review)
        with tmp:
            code, out = run(root)
        self.assertEqual(code, 1)
        self.assertIn("Z9-1 stands where a finding is defined", out)

    def test_an_id_in_prose_only_is_not_a_definition(self):
        review = REVIEW + "The text names Z9-1 in passing.\n"
        tmp, root = make_repo(review=review)
        with tmp:
            code, _ = run(root)
        self.assertEqual(code, 0)

    def test_a_missing_test_function_fails(self):
        tmp, root = make_repo(findings=F1.replace("x1_f1_is_caught", "no_such_test") + F2)
        with tmp:
            code, out = run(root)
        self.assertEqual(code, 1)
        self.assertIn("no `fn no_such_test`", out)

    def test_a_prefix_of_a_test_name_is_not_the_test(self):
        tmp, root = make_repo(findings=F1.replace("x1_f1_is_caught", "x1_f1_is") + F2)
        with tmp:
            code, out = run(root)
        self.assertEqual(code, 1)
        self.assertIn("no `fn x1_f1_is`", out)

    def test_a_missing_test_file_fails(self):
        tmp, root = make_repo(findings=F1.replace("crates/c/tests/t.rs", "crates/c/tests/gone.rs") + F2)
        with tmp:
            code, out = run(root)
        self.assertEqual(code, 1)
        self.assertIn("crates/c/tests/gone.rs: no such file", out)

    def test_an_ignored_test_covers_nothing(self):
        tmp, root = make_repo(findings=F1.replace("x1_f1_is_caught", "an_ignored_test") + F2)
        with tmp:
            code, out = run(root)
        self.assertEqual(code, 1)
        self.assertIn("is #[ignore]d", out)

    def test_fixed_with_no_check_fails(self):
        bare = F1.replace('tests = [ { file = "crates/c/tests/t.rs", fn = "x1_f1_is_caught" } ]\n', "")
        tmp, root = make_repo(findings=bare + F2)
        with tmp:
            code, out = run(root)
        self.assertEqual(code, 1)
        self.assertIn("status fixed with kind test names no test", out)

    def test_unknown_status_fails(self):
        tmp, root = make_repo(findings=F1 + F2.replace('status = "open"', 'status = "maybe"'))
        with tmp:
            code, out = run(root)
        self.assertEqual(code, 1)
        self.assertIn("status 'maybe' is not one of", out)

    def test_a_ruling_status_needs_a_ruling_file_that_exists(self):
        ruled = F2.replace('status = "open"', 'status = "ruled-not-a-defect"')
        tmp, root = make_repo(findings=F1 + ruled + 'ruling = "docs/missing.md"\n')
        with tmp:
            code, out = run(root)
        self.assertEqual(code, 1)
        self.assertIn("needs a ruling file that exists", out)
        tmp, root = make_repo(findings=F1 + ruled + 'ruling = "docs/rulings.md#item 3"\n')
        with tmp:
            code, out = run(root)
        self.assertEqual(code, 0, out)

    def test_a_duplicate_entry_fails(self):
        tmp, root = make_repo(findings=F1 + F2 + F2)
        with tmp:
            code, out = run(root)
        self.assertEqual(code, 1)
        self.assertIn("duplicate entry", out)

    def test_an_entry_whose_id_no_review_holds_fails(self):
        stale = F2.replace("X1-F2", "X1-F9")
        tmp, root = make_repo(findings=F1 + F2 + stale)
        with tmp:
            code, out = run(root)
        self.assertEqual(code, 1)
        self.assertIn("X1-F9: no review file contains this ID", out)

    def test_a_query_check_must_find_its_text(self):
        script = F1.replace('{ file = "crates/c/tests/t.rs", fn = "x1_f1_is_caught" }', '{ file = "docs/rulings.md", query = "rulings" }')
        tmp, root = make_repo(findings=script + F2)
        with tmp:
            code, out = run(root)
        self.assertEqual(code, 0, out)
        tmp, root = make_repo(findings=script.replace('query = "rulings"', 'query = "absent"') + F2)
        with tmp:
            code, out = run(root)
        self.assertEqual(code, 1)
        self.assertIn("query text 'absent' not found", out)

    def test_definition_only_family_ignores_prose(self):
        head = MAP_HEAD + "\n[[family]]\npattern = 'N[0-9]+'\nhome = \"r.md\"\nposition = \"definition\"\n"
        review = REVIEW + "| N1 | FLAW | a table finding |\nProse that says N2 is not a finding.\n"
        n1 = F2.replace("X1-F2", "N1")
        tmp, root = make_repo(review=review, head=head, findings=F1 + F2 + n1)
        with tmp:
            code, out = run(root)
        self.assertEqual(code, 0, out)

    def test_bad_toml_fails_closed(self):
        tmp, root = make_repo(findings="[[finding]\n")
        with tmp:
            code, out = run(root)
        self.assertEqual(code, 1)
        self.assertIn("cannot read", out)

    def test_the_repository_map_passes(self):
        root = HERE.parent.parent
        if not (root / "conformance" / "findings.toml").is_file():
            self.skipTest("no map in this checkout")
        code, out = run(root)
        self.assertEqual(code, 0, out)


if __name__ == "__main__":
    unittest.main()
