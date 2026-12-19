"""Tests for scripts/check_claims.py.

AI-written (Claude), no human review.
"""
import io
import contextlib
import pathlib
import subprocess
import sys
import tempfile
import tomllib
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import check_claims as cc  # noqa: E402

PAGE = """# Page

intro that is outside the region

## Status

> **Status on 2026-12-11: research code.**
>
> - **Never done:** a radio run.

| Part | State |
|---|---|
| Thing | Built; its test is `fn real_test`. |
| Record | Reviewed: PASS WITH FIXES. |

## Other

not covered
"""

RUST = """#[test]
fn real_test() {}

#[test]
#[ignore]
fn ignored_test() {}

fn helper() {}
"""

MAP = """
[coverage]
files = ["page.md"]
[coverage."page.md"]
start = "> **Status on"
end = "## Other"

[[claim]]
id = "A"
file = "page.md"
line = 7
quote = "Status on 2026-12-11: research code."
claim = "dated research-code banner"
kind = "negative"

[[claim]]
id = "B"
file = "page.md"
line = 9
quote = "a radio run."
claim = "no radio run"
kind = "negative"

[[claim]]
id = "C"
file = "page.md"
line = 13
quote = "Built; its test is"
claim = "the test exists and is not ignored"
kind = "command"
command = "probe test t.rs real_test"

[[claim]]
id = "D"
file = "page.md"
line = 14
quote = "Reviewed: PASS WITH FIXES."
claim = "a review verdict"
kind = "record"
record = "review.md"
record_quote = "PASS WITH FIXES"
"""


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        (self.root / "page.md").write_text(PAGE)
        (self.root / "t.rs").write_text(RUST)
        (self.root / "review.md").write_text("Verdict: PASS WITH FIXES\n")

    def tearDown(self):
        self.tmp.cleanup()

    def run_check(self, text, long=False):
        out = []
        code = cc.check(self.root, tomllib.loads(text), long, report=out.append)
        return code, "\n".join(out)


class Coverage(Base):
    def test_clean_map_passes(self):
        code, out = self.run_check(MAP)
        self.assertEqual(code, 0, out)
        self.assertIn("claims: 4 (1 command, 1 record, 2 negative)", out)

    def test_status_lines_skip_headers_separators_and_blank_quote(self):
        self.assertEqual(cc.status_lines(PAGE, "> **Status on", "## Other"), [7, 9, 13, 14])

    def test_line_without_entry_fails(self):
        (self.root / "page.md").write_text(PAGE.replace("| Record |", "| New row | unclaimed |\n| Record |"))
        code, out = self.run_check(MAP.replace("line = 14", "line = 15"))
        self.assertEqual(code, 1)
        self.assertIn("page.md:14: status line has no claim entry", out)

    def test_moved_line_fails_and_renumber_fixes_it(self):
        (self.root / "page.md").write_text(PAGE.replace("> **Status on", "> extra\n> **Status on"))
        map_path = self.root / "claims.toml"
        map_path.write_text(MAP)
        code, out = self.run_check(map_path.read_text())
        self.assertEqual(code, 1)
        self.assertIn("run --renumber", out)
        with contextlib.redirect_stdout(io.StringIO()):
            cc.renumber(self.root, map_path)
        text = map_path.read_text()
        # the uncovered new line "> extra" is the region's first line; give it an entry
        text += '\n[[claim]]\nid = "E"\nfile = "page.md"\nline = 7\nquote = "> extra"\nclaim = "x"\nkind = "negative"\n'
        code, out = self.run_check(text)
        self.assertEqual(code, 0, out)

    def test_quote_must_be_unique(self):
        code, out = self.run_check(MAP.replace('quote = "a radio run."', 'quote = "|"'))
        self.assertEqual(code, 1)
        self.assertIn("must be once", out)

    def test_duplicate_id_and_unknown_kind_fail(self):
        code, out = self.run_check(MAP.replace('id = "B"', 'id = "A"').replace('kind = "negative"\n\n[[claim]]\nid = "C"', 'kind = "maybe"\n\n[[claim]]\nid = "C"'))
        self.assertEqual(code, 1)
        self.assertIn("duplicate id", out)
        self.assertIn("unknown kind", out)


class Records(Base):
    def test_missing_record_file_fails(self):
        (self.root / "review.md").unlink()
        code, out = self.run_check(MAP)
        self.assertEqual(code, 1)
        self.assertIn("record file review.md is missing", out)

    def test_record_quote_must_be_in_the_file(self):
        (self.root / "review.md").write_text("Verdict: FAIL\n")
        code, out = self.run_check(MAP)
        self.assertEqual(code, 1)
        self.assertIn("does not contain", out)


class Commands(Base):
    def test_failing_cheap_command_fails(self):
        code, out = self.run_check(MAP.replace("probe test t.rs real_test", "probe test t.rs ignored_test"))
        self.assertEqual(code, 1)
        self.assertIn("ignored", out)

    def test_long_command_runs_only_with_long(self):
        text = MAP.replace('command = "probe test t.rs real_test"', 'command = "exit 3"\ncost = "long"')
        self.assertEqual(self.run_check(text)[0], 0)
        code, out = self.run_check(text, long=True)
        self.assertEqual(code, 1)
        self.assertIn("exit 3", out)

    def test_shell_command(self):
        text = MAP.replace('command = "probe test t.rs real_test"', 'command = "test -f t.rs"')
        self.assertEqual(self.run_check(text)[0], 0)


class Probes(Base):
    def p(self, *args):
        return cc.probe(self.root, list(args))[0]

    def test_rust_test_states(self):
        self.assertEqual(self.p("test", "t.rs", "real_test"), 0)
        self.assertEqual(self.p("test", "t.rs", "ignored_test"), 1)
        self.assertEqual(self.p("test", "t.rs", "helper"), 1)
        self.assertEqual(self.p("test", "t.rs", "nothing"), 1)

    def test_contains_absent_exists_sha(self):
        self.assertEqual(self.p("contains", "t.rs", r"fn helper"), 0)
        self.assertEqual(self.p("absent", "t.rs", r"fn helper"), 1)
        self.assertEqual(self.p("exists", "t.rs", "page.md"), 0)
        self.assertEqual(self.p("exists", "t.rs", "nope"), 1)
        import hashlib
        h = hashlib.sha256(RUST.encode()).hexdigest()
        self.assertEqual(self.p("sha256", "t.rs", h), 0)
        self.assertEqual(self.p("sha256", "t.rs", "0" * 64), 1)

    def test_unknown_probe_is_an_error(self):
        self.assertEqual(self.p("frobnicate"), 2)

    def test_git_probes(self):
        def git(*a):
            subprocess.run(["git", "-C", str(self.root), *a], check=True, capture_output=True)
        git("init", "-q", "-b", "trunk")
        git("-c", "user.email=a@b", "-c", "user.name=a", "commit", "-q", "--allow-empty", "-m", "first: x86_64 note")
        first = cc._git(self.root, "rev-parse", "HEAD").stdout.strip()
        git("checkout", "-q", "-b", "side")
        git("-c", "user.email=a@b", "-c", "user.name=a", "commit", "-q", "--allow-empty", "-m", "second")
        second = cc._git(self.root, "rev-parse", "HEAD").stdout.strip()
        self.assertEqual(self.p("ancestor", first), 0)
        self.assertEqual(self.p("ancestor", second, "trunk"), 1)
        self.assertEqual(self.p("not-ancestor", second, "trunk"), 0)
        self.assertEqual(self.p("not-ancestor", first, "trunk"), 1)
        self.assertEqual(self.p("ref-at", "trunk", first[:7]), 0)
        self.assertEqual(self.p("ref-at", "trunk", second[:7]), 1)
        self.assertEqual(self.p("ref-at", "no-such-branch", first[:7]), cc.SKIP)
        self.assertEqual(self.p("commit-msg", first, "x86_64"), 0)
        self.assertEqual(self.p("commit-msg", second, "x86_64"), 1)
        self.assertEqual(self.p("ancestor", "0" * 40), 1)


class RepoMap(unittest.TestCase):
    """The repository's own map parses and every entry is well formed."""

    def test_repo_map_is_well_formed(self):
        root = HERE.parent.parent
        data = tomllib.loads((root / "docs" / "claims.toml").read_text())
        claims = data["claim"]
        self.assertGreater(len(claims), 0)
        for c in claims:
            self.assertIn(c["kind"], cc.KINDS, c["id"])
            if c["kind"] == "command":
                self.assertIn("command", c, c["id"])
            if c["kind"] == "record":
                self.assertIn("record", c, c["id"])


if __name__ == "__main__":
    unittest.main()
