"""tools/fecache.py: c2 alone on the front end's kept output gives the whole compile's listing and object, and a changed
header is never missed. For the compiler C2_BUILD names; skipped where fecache does not run."""
import os, shutil, sys, tempfile, unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools"))
import c2build, c2trace, ccache, fecache

SRC = """#include <stdio.h>
#include "a.h"
#include <b.h>
struct S { int v[4]; int sum() const { int s = 0; for (int i = 0; i < 4; i++) s += v[i]; return s; } };
int f(S *p, int k) { int u; if (k > 3) u = p->sum(); printf("%d", u); return u * A + B; }
double g(double x) { return x < 0 ? -x : x * 3.5; }
"""
PPC = c2build.get("arch") == "ppc"
A, B = ("@Color@4", "@Globregs@4") if PPC else ("@Lower@4", "@Encode@4")     # two passes to trace
READY = fecache.runs_here() and os.path.isfile(os.path.join(c2trace.TBIN, "c2trace.dll"))


@unittest.skipUnless(READY, "this compiler is not one fecache runs on, or not set up")
class FecacheTests(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(t.cleanup)
        self.d, self.clock = t.name, 1.7e9
        os.mkdir(os.path.join(self.d, "inc"))
        for p in (mock.patch.object(ccache, "DIR", os.path.join(self.d, "cache")),
                  mock.patch.dict(os.environ, {"C2TRACE_REMOTE": "0", "CCACHE": "1", "C2_FECACHE": "1"})):
            p.start()
            self.addCleanup(p.stop)
        self.write("t.cpp", SRC)
        self.write("a.h", "#define A 5\n")
        self.write("inc/b.h", "#define B 7\n")

    def write(self, name, text):
        p = os.path.join(self.d, name)
        with open(p, "w") as f:
            f.write(text)
        self.clock += 10                        # in the past (not "edited while cl read it"), and never the same twice
        os.utime(p, (self.clock, self.clock))

    def compile(self, hooks=(), src="t.cpp", **env):
        """-> ((rc, output, listing, object without its time stamp), how fecache answered)"""
        k = os.path.join(self.d, "keep")
        shutil.rmtree(k, True)
        s0 = dict(fecache.STATS)
        with mock.patch.dict(os.environ, env):
            _img, _hk, rc, out, _log = c2trace.run_trace(os.path.join(self.d, src), list(hooks),
                                                         ["/I" + os.path.join(self.d, "inc"), "/W4"], keep=k, quiet=True)
        stem = os.path.splitext(src)[0]
        asm, obj = (open(os.path.join(k, stem + e), "rb").read() for e in (".asm", ".obj"))
        how = [n for n in s0 if fecache.STATS[n] > s0[n]]
        return (rc, sorted(out.split()), asm, obj[:4] + obj[8:]), how

    def test_same_bytes_and_messages(self):
        for src in ("t.cpp", "c.c"):
            self.write("c.c", '#include "a.h"\nint h(int a) { int u; if (a) u = A; return u; }\n')
            whole, how = self.compile([A], src, C2_FECACHE="0")
            self.assertEqual(how, [])
            first, how = self.compile([B], src)
            self.assertEqual((first, how), (whole, ["kept"]))
            short, how = self.compile([A, B], src)
            self.assertEqual((short, how), (whole, ["reused"]))

    def test_a_changed_header_is_seen(self):
        self.compile([A])
        for name, text in (("inc/b.h", "#define B 8\n"), ("a.h", "#define A 6\n")):     # <b.h> is not in ccache.key
            self.write(name, text)
            got, how = self.compile([A, B])
            self.assertEqual(how, ["kept"], name)
            shutil.rmtree(ccache.DIR)
            self.assertEqual(got, self.compile([B], C2_FECACHE="0")[0])
            self.compile([A])

    def test_not_used_with_debug_info_or_pch(self):
        for a in ("/Zi", "/Z7", "/Yuatomic", "/GL", "/P"):
            self.assertFalse(fecache.usable(["/c", a, "x.cpp"]), a)
        self.assertTrue(fecache.usable(["/nologo", "/c", "/O2", "/GS", "/EHsc", "/Zp8", "/FAsc", "/Fdx.pdb", "x.cpp"]))


if __name__ == "__main__":
    unittest.main()
