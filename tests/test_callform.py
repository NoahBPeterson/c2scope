import contextlib
import io
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools"))
import callform


class CallformPtrSizeTests(unittest.TestCase):
    def test_auto_detect_dword_and_qword(self):
        self.assertEqual(callform.form_of("dword ptr [eax+0x4]"), ("call [reg] (slot 1)", 1, "eax"))
        self.assertEqual(callform.form_of("dword ptr [eax+0xc]"), ("call [reg] (slot 3)", 3, "eax"))
        self.assertEqual(callform.form_of("DWORD PTR [edx+0x0]"), ("call [reg] (slot 0)", 0, "edx"))
        self.assertEqual(callform.form_of("qword ptr [rax+0x8]"), ("call [reg] (slot 1)", 1, "rax"))
        self.assertEqual(callform.form_of("qword ptr [rax+0x10]"), ("call [reg] (slot 2)", 2, "rax"))

    def test_default_is_8_without_size_qualifier(self):
        self.assertEqual(callform.form_of("[eax+0x4]"), ("call [reg+d] (other)", None, "+0x4"))
        self.assertEqual(callform.form_of("[rax+0x8]"), ("call [reg] (slot 1)", 1, "rax"))
        self.assertEqual(callform.form_of("[rax+0x10]"), ("call [reg] (slot 2)", 2, "rax"))

    def test_explicit_ptr_size_overrides(self):
        self.assertEqual(callform.form_of("[eax+0x4]", ptr_size=4), ("call [reg] (slot 1)", 1, "eax"))
        self.assertEqual(callform.form_of("[eax+0xc]", ptr_size=4), ("call [reg] (slot 3)", 3, "eax"))
        self.assertEqual(callform.form_of("qword ptr [rax+0x8]", ptr_size=4), ("call [reg] (slot 2)", 2, "rax"))
        self.assertEqual(callform.form_of("dword ptr [eax+0x4]", ptr_size=8), ("call [reg+d] (other)", None, "+0x4"))
        self.assertEqual(callform.form_of("[rax+0x10]", ptr_size=8), ("call [reg] (slot 2)", 2, "rax"))
        self.assertEqual(callform.form_of("dword ptr [eax-0x4]"), ("call [reg+d] (other)", None, "-0x4"))

    def test_census_and_cli(self):
        listing = "\n".join([
            "00401000 call dword ptr [eax+0x4]",
            "00401004 call [ecx+0xc]",
            "00401008 call qword ptr [rax+0x8]",
            "0040100c call [rbx+0x10]",
        ]) + "\n"
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "sample.s")
            with open(p, "w", encoding="utf-8") as f:
                f.write(listing)
            out4, total4 = callform.census(p, ptr_size=4)
            self.assertEqual(total4, 4)
            self.assertEqual(sum(out4["call [reg] (slot 1)"].values()), 1)
            self.assertEqual(sum(out4["call [reg] (slot 2)"].values()), 1)
            self.assertEqual(sum(out4["call [reg] (slot 3)"].values()), 1)
            self.assertEqual(sum(out4["call [reg] (slot 4)"].values()), 1)

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = callform.main([p, "--ptr-size", "8"])
            self.assertEqual(rc, 0)
            txt = buf.getvalue()
            self.assertIn("call [reg] (slot 1)", txt)
            self.assertIn("call [reg] (slot 2)", txt)
            self.assertIn("call [reg+d] (other)", txt)


if __name__ == "__main__":
    unittest.main()
