import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools"))
import incsnap


class IncsnapRemoteModeTests(unittest.TestCase):
    def _make_tree(self, base):
        src_dir = os.path.join(base, "src")
        inc_dir = os.path.join(base, "include", "sub")
        dest_dir = os.path.join(base, "snap")
        os.makedirs(src_dir, exist_ok=True)
        os.makedirs(inc_dir, exist_ok=True)
        hdr = os.path.join(inc_dir, "helper.h")
        with open(hdr, "w", encoding="utf-8") as f:
            f.write("#pragma once\nint helper_val = 1;\n")
        tu = os.path.join(src_dir, "unit.c")
        tu_text = '#include "%s"\nint f(void) { return helper_val; }\n' % hdr
        with open(tu, "w", encoding="utf-8") as f:
            f.write(tu_text)
        return tu, hdr, tu_text, dest_dir

    def test_local_mode_unchanged(self):
        with tempfile.TemporaryDirectory() as td:
            tu, hdr, tu_text, dest = self._make_tree(td)
            for val in ("", "0", "local", "off", "false"):
                sub_dest = os.path.join(dest, val or "unset")
                with mock.patch.dict(os.environ, {"C2TRACE_REMOTE": val}, clear=False):
                    snap = incsnap.Snapshot(tu, ["/nologo", "/c"], sub_dest)
                    self.assertFalse(snap.remote)
                    self.assertNotIn("/I" + snap.dest, snap.cl)
                    rewritten = snap.text(tu_text)
                    expected_abs = snap.map[os.path.normpath(os.path.abspath(hdr))]
                    self.assertIn('#include "%s"' % expected_abs, rewritten)
                    self.assertEqual(snap.live(rewritten), tu_text)

    def test_remote_mode_relative_includes_and_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            tu, hdr, tu_text, dest = self._make_tree(td)
            with mock.patch.dict(os.environ, {"C2TRACE_REMOTE": "1"}, clear=False):
                snap = incsnap.Snapshot(tu, ["/nologo", "/c"], dest)
                self.assertTrue(snap.remote)
                self.assertEqual(snap.cl.count("/I" + snap.dest), 1)

                rewritten = snap.text(tu_text)
                expected_rel = snap.rel_map[os.path.normpath(os.path.abspath(hdr))]
                self.assertNotIn("\\", expected_rel)
                self.assertFalse(os.path.isabs(expected_rel))
                self.assertIn('#include "%s"' % expected_rel, rewritten)

                # live() reverses forward-slash relative, backslash relative, and absolute snapshot paths
                self.assertEqual(snap.live(rewritten), tu_text)
                bslash_rel = expected_rel.replace("/", "\\")
                self.assertEqual(snap.live('#include "%s"\n' % bslash_rel), '#include "%s"\n' % hdr)
                abs_snap = snap.map[os.path.normpath(os.path.abspath(hdr))]
                self.assertEqual(snap.live('#include "%s"\n' % abs_snap), '#include "%s"\n' % hdr)

                # Unrelated quoted includes are untouched
                other = '#include "unrelated.h"\n'
                self.assertEqual(snap.live(other), other)

    def test_remote_mode_does_not_duplicate_dest_idir(self):
        with tempfile.TemporaryDirectory() as td:
            tu, _hdr, _tu_text, dest = self._make_tree(td)
            with mock.patch.dict(os.environ, {"C2TRACE_REMOTE": "1"}, clear=False):
                snap = incsnap.Snapshot(tu, ["/nologo", "/I" + dest], dest)
                self.assertEqual(sum(1 for a in snap.cl if a == "/I" + snap.dest), 1)


if __name__ == "__main__":
    unittest.main()
