"""containing() follows the image it was given, not the ambient build.

A checker loads one c2 under C2_BUILD and restores the environment before it asks
which function an address belongs to. The sparse-index fallback has to use that
image's own .text, including for an address past the import-time default build's
.text. 15.00's frame fix (VA 0x5122acf0, base 0x51030000) is such an address.
"""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
os.environ.pop("C2_BUILD", None)

import c2trace  # noqa: E402


FIX = 0x5122ACF0
BASE = 0x51030000
TEXT_VSIZE = 0x2154BC


def _img(sparse):
    known = {"va": 0x51100000, "size": 0x20, "symbol": "@Known@4", "flags": "function"}
    img = type("Img", (), {})()
    img.base = BASE
    img.sparse = sparse
    img.c2_build = "15.00.30729.1" if sparse else None
    img.text_lo = BASE + 0x1000
    img.text_hi = BASE + 0x1000 + TEXT_VSIZE
    img.by_va = {known["va"]: known}
    img.starts = [known["va"]]
    return img


class ContainingBuildTests(unittest.TestCase):
    def test_sparse_image_covers_address_past_default_text(self):
        os.environ.pop("C2_BUILD", None)
        img = _img(True)
        row = c2trace.containing(img, FIX)
        self.assertIsNotNone(row)
        self.assertEqual(row["flags"], "address")
        self.assertEqual(row["va"], FIX)
        self.assertEqual(row["symbol"], "%08x" % FIX)

    def test_real_row_wins_and_bounds_are_the_images(self):
        img = _img(True)
        self.assertEqual(c2trace.containing(img, 0x51100010)["symbol"], "@Known@4")
        self.assertIsNone(c2trace.containing(img, img.text_hi))
        self.assertIsNone(c2trace.containing(img, img.text_lo - 1))

    def test_full_index_does_not_invent_a_row(self):
        self.assertIsNone(c2trace.containing(_img(False), FIX))

    def test_loaded_image_keeps_its_text_after_the_build_is_restored(self):
        old = os.environ.get("C2_BUILD")
        os.environ["C2_BUILD"] = "15.00"
        try:
            import c2build
            from image import Image
            if not os.path.isfile(c2build.orig_c2()):
                self.skipTest("15.00 c2.dll is not set up")
            img = Image("c2")
        finally:
            if old is None:
                os.environ.pop("C2_BUILD", None)
            else:
                os.environ["C2_BUILD"] = old
        self.assertTrue(img.sparse)
        self.assertEqual(img.c2_build, "15.00.30729.1")
        self.assertLessEqual(img.text_lo, FIX)
        self.assertLess(FIX, img.text_hi)
        row = c2trace.containing(img, FIX)
        self.assertIsNotNone(row)
        self.assertTrue(row.get("flags") == "address" or "MdmFixFrameAlignment" in row["symbol"])


if __name__ == "__main__":
    unittest.main()
