"""The planted-fault run of the exit gate (scripts/planted_faults.py). AI-written,
no human review. Mechanics only: the run itself builds and runs the gate per fault
(hours), so it is not run here."""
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

    def test_make_targets_exist(self):
        for target, needle in (("planted-faults", "planted_faults.py run"), ("planted-faults-check", "planted_faults.py check")):
            out = subprocess.run(["make", "-n", target], cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertIn(needle, out.stdout)


if __name__ == "__main__":
    unittest.main()
