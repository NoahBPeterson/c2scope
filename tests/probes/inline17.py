# The inliner's decision on cl 17.00 x64 (docs/c2/inline.md "cl 17.00 x64"): tests/data/inline17/sites.cpp, one traced
# compile through tools/c2inline17.py; skipped when the x64 traced toolchain is not set up. A 228-byte constructor is
# called in straight-line code (w 1), in a loop (w 5) and in an if arm after the loop (w 2.5): v is >= SpeedLimit at all
# three; the loop site inlines by the hot-site rule, which raises the caller's growth past 80, so the if-arm site,
# though hot too, stays a call.
import re as _re, subprocess as _sp, sys as _sys
_sys.path.insert(0, os.path.join(HERE, "tools"))
import c2sched17 as _s17


def _inline17_rows(src):
    env = dict(os.environ, C2_BUILD="17.00.61030-x64")
    r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2inline17.py"), src, "--func", "Run", "--", "/O2"],
                capture_output=True, text=True, cwd=HERE, env=env)
    return [ln for ln in r.stdout.splitlines() if ln.startswith("?Run@@")]


def inline17_tests():
    if not _s17.have_c2_1700():
        skip("inline17: c2inline17 verdicts and reasons", "the 17.00 x64 traced toolchain is not set up here")
        return
    rows = _inline17_rows(os.path.join(HERE, "tests", "data", "inline17", "sites.cpp"))
    verdict = [("INLINE" if " INLINE (" in r else "call") for r in rows]
    check("inline17: three sites of the constructor weighed", len(rows), 3)
    check("inline17: straight line a call, loop inlined, if arm after it a call", verdict, ["call", "INLINE", "call"])
    check("inline17: the loop site is inlined by the hot-site rule (v >= 100)",
          bool(rows[1:2] and "hot-site rule" in rows[1]), True)
    check("inline17: the limits read from the compile: SpeedLimit 100 (v >= 100 on the straight-line site)",
          bool(rows and "v >= 100" in rows[0]), True)


inline17_tests()
