"""Tests for scripts/flash_wear.py, which turns the WEAR lines of the
cairn-flash wear test into years of flash life. AI-written, no human review."""
import contextlib
import io
import pathlib
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import flash_wear  # noqa: E402

LINE = ("WEAR node={node} frames={frames} sent=1 received=1 programmed_bytes={programmed} "
        "erases={erases} hottest_block=13 hottest_block_erases={hot} erase_size={size} "
        "ring_sectors=4 blocks_per_record_slot=3 blocks=22")


def line(node="I", frames=1000, programmed=3_000_000, erases=1200, hot=500, size=4096):
    return LINE.format(node=node, frames=frames, programmed=programmed, erases=erases, hot=hot, size=size)


def run_file(text):
    out = io.StringIO()
    with tempfile.TemporaryDirectory() as tmp:
        path = pathlib.Path(tmp) / "run.log"
        path.write_text(text, encoding="utf-8")
        with contextlib.redirect_stdout(out):
            code = flash_wear.main(["--from-file", str(path)])
    return code, out.getvalue()


class FlashWearTests(unittest.TestCase):
    def test_years_is_cycles_over_erases_of_the_hottest_block_per_day(self):
        # One erase of the hottest block every two frames: 100,000 cycles last
        # 200,000 frames, 200 days at 1,000 frames a day.
        self.assertAlmostEqual(flash_wear.years(frames=1000, hottest_block_erases=500), 200 / 365.25)
        self.assertEqual(flash_wear.years(frames=1000, hottest_block_erases=0), float("inf"))

    def test_short_life_exits_one_and_prints_the_figure(self):
        code, out = run_file("noise\n" + line() + "\n" + line(node="R") + "\ntest result: ok\n")
        self.assertEqual(code, 1, out)
        self.assertIn("0.55 years", out)
        self.assertIn("FAIL", out)
        self.assertIn("3000.0 bytes programmed per frame", out)

    def test_five_years_or_more_exits_zero(self):
        # 1 erase per 20 frames: 2,000,000 frames, 5.48 years.
        code, out = run_file(line(hot=50) + "\n")
        self.assertEqual(code, 0, out)
        self.assertIn("PASS", out)

    def test_the_worse_node_decides(self):
        code, out = run_file(line(hot=50) + "\n" + line(node="R", hot=500) + "\n")
        self.assertEqual(code, 1, out)
        self.assertIn("node R", out.splitlines()[-1])

    def test_just_under_five_years_fails(self):
        # 4.99 years: 1,000 erases of the hottest block in 18,226 frames.
        self.assertLess(flash_wear.years(18_226, 1000), 5)
        code, out = run_file(line(frames=18_226, hot=1000) + "\n")
        self.assertEqual(code, 1, out)

    def test_no_wear_line_is_an_error_not_a_pass(self):
        code, out = run_file("test result: ok. 1 passed\n")
        self.assertEqual(code, 2, out)

    def test_a_line_without_frames_or_a_bad_number_is_an_error(self):
        for text in (line(frames=0), line().replace("frames=1000", "frames=many"),
                     line().replace(" erases=1200", "")):
            code, out = run_file(text + "\n")
            self.assertEqual(code, 2, out)

    def test_another_erase_block_than_the_part_s_sector_is_an_error(self):
        code, out = run_file(line(size=256) + "\n")
        self.assertEqual(code, 2, out)
        self.assertIn("4096", out)

    def test_usage_and_missing_file(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(flash_wear.main(["--bogus"]), 2)
            self.assertEqual(flash_wear.main(["--from-file", "/nonexistent/wear.log"]), 2)

    def test_make_wear_is_not_part_of_verify(self):
        makefile = (HERE.parents[1] / "Makefile").read_text(encoding="utf-8")
        self.assertIn("\nwear:\n\tpython3.11 scripts/flash_wear.py\n", makefile)
        verify = makefile.split("\nverify:\n", 1)[1].split("\n\n", 1)[0]
        self.assertNotIn("wear", verify)


if __name__ == "__main__":
    unittest.main()
