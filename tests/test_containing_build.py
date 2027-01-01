"""containing() follows the image it was given, not the ambient build.

A checker (c2force --hookchk) loads one c2 under C2_BUILD and restores the environment before it asks which function an
address belongs to. In a build without a PDB any address of that image's own .text has a row, also one past the default
build's .text: 15.00's frame fix (VA 0x5122acf0) is such an address.
"""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import c2build  # noqa: E402
import c2trace  # noqa: E402

FIX, FRAME_8 = 0x5122ACF0, 0x5122F170


class ContainingBuildTests(unittest.TestCase):
    def setUp(self):
        old = os.environ.get("C2_BUILD")
        self.addCleanup(lambda: os.environ.pop("C2_BUILD", None) if old is None else os.environ.update(C2_BUILD=old))
        os.environ["C2_BUILD"] = "15.00"
        if not os.path.isfile(c2build.orig_c2()):
            self.skipTest("15.00 c2.dll is not set up")
        self.img = c2trace.Image("c2")
        os.environ.pop("C2_BUILD")                  # the lookups below run under the default build

    def test_address_past_the_default_builds_text(self):
        for va in (FIX, FRAME_8):
            self.assertGreaterEqual(va, self.img.base + 0x1000 + 0x1D6BAB)      # 14.00's .text size
            self.assertEqual(c2trace.containing(self.img, va)["va"], va)

    def test_bounds_are_the_images(self):
        lo = self.img.base + 0x1000
        self.assertIsNone(c2trace.containing(self.img, lo - 1))
        self.assertIsNone(c2trace.containing(self.img, lo + 0x2154BC))          # 15.00's .text size

    def test_a_real_row_wins(self):
        r = next(r for r in self.img.rows if r["size"] > 1)
        self.assertEqual(c2trace.containing(self.img, r["va"] + 1)["symbol"], r["symbol"])


if __name__ == "__main__":
    unittest.main()
