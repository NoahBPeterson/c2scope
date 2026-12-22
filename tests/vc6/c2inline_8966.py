#!/usr/bin/env python3
"""Targeted synthetic tests for c2inline.py on VC6 SP5 Stock (C2.DLL 12.00.8966)."""
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TOOLS = os.path.join(HERE, "tools")
C2INLINE = os.path.join(TOOLS, "c2inline.py")
EH = os.path.join(HERE, "tests", "data", "eh_helpers.cpp")

ENV = dict(os.environ, C2_BUILD="12.00.8966", C2TRACE_REMOTE="0")
ENV["PATH"] = os.path.join(HERE, "bin") + os.pathsep + ENV.get("PATH", "")
TMP_BASE = os.path.join(HERE, "work", "tmp")
os.makedirs(TMP_BASE, exist_ok=True)
ENV.setdefault("TMPDIR", TMP_BASE)

RICH_SRC = r"""
extern int ext_fn(int);
int plain_small(int x) { return x + 1; }
inline int inl_small(int x) { return x * 3 + 1; }
inline int inl_nested(int x) { return inl_small(x + 2) + 5; }
inline int inl_rec(int x) { return x <= 0 ? 1 : x * inl_rec(x - 1); }
#define STEP(a) a = ext_fn(a + 1); a += ext_fn(a + 2); a ^= ext_fn(a + 3);
inline int inl_big(int x) {
    STEP(x) STEP(x) STEP(x) STEP(x) STEP(x) STEP(x) STEP(x) STEP(x)
    STEP(x) STEP(x) STEP(x) STEP(x) STEP(x) STEP(x) STEP(x) STEP(x)
    return x;
}
__forceinline int finl_big(int x) {
    STEP(x) STEP(x) STEP(x) STEP(x) STEP(x) STEP(x) STEP(x) STEP(x)
    STEP(x) STEP(x) STEP(x) STEP(x) STEP(x) STEP(x) STEP(x) STEP(x)
    return x;
}
inline int inl_vararg(int x, ...) { return x + 7; }
int caller_main(int x) {
    int s = 0;
    s += plain_small(x);
    s += inl_nested(x);
    s += inl_rec(x);
    s += inl_big(x);
    s += inl_big(x + 1);
    s += inl_big(x + 2);
    s += finl_big(x);
    s += inl_vararg(x, 1, 2);
    return s;
}
"""

results = []


def run_inline(args):
    return subprocess.run([sys.executable, C2INLINE] + args,
                          capture_output=True, text=True, cwd=HERE, env=ENV)


def check(name, got, want):
    ok = got == want
    results.append(ok)
    print(f"  {name:<68} {'ok' if ok else 'FAIL'}")
    if not ok:
        print(f"    got : {got!r}")
        print(f"    want: {want!r}")


def main():
    if not os.path.isdir(os.path.join(HERE, "work", "toolchain", "c2-12.00.8966-trace")):
        print("skipped: the traced 12.00.8966 toolchain is not set up (tools/c2build.py setup --c2 12.00.8966 --from DIR)")
        return 0
    d = tempfile.mkdtemp(prefix="tinline8966_", dir=TMP_BASE)
    rich = os.path.join(d, "rich_inline.cpp")
    with open(rich, "w") as f:
        f.write(RICH_SRC)

    # 1. eh_helpers.cpp --order
    r = run_inline([EH, "--order", "--", "/TP", "/MT", "/GX", "/O2"])
    inl_lines = re.findall(r"INLINE \(__forceinline \[C4711\]\)", r.stdout)
    check("eh_helpers --order: rc=0, 4 funcs, emission order =",
          (r.returncode,
           "compile order (4 functions; 107180fd entry order; VC6 12.00.8966):" in r.stdout,
           "emission order = the compile order" in r.stdout),
          (0, True, True))
    check("eh_helpers: 8/8 __forceinline call sites INLINE",
          len(inl_lines), 8)
    check("eh_helpers: real total sizes (126/102, not pointer)",
          ("1000    126 never" in r.stdout, "1000    102 never" in r.stdout),
          (True, True))

    # 2. eh_helpers.cpp --func & --callee
    r = run_inline([EH, "--func", "?eA@@", "--callee", "tkA", "--", "/TP", "/MT", "/GX", "/O2"])
    sites = re.findall(r"^\?.*?\s+INLINE", r.stdout, re.M)
    check("eh_helpers --func ?eA@@ --callee tkA: exactly 1 row",
          (r.returncode, len(sites), "?tkA@@YAXABUBig@@@Z" in r.stdout, "?incA@" not in r.stdout),
          (0, 1, True, True))

    # 3. rich /O2 /Ob2: budget exhaustion, depth=2 nested, recursion guard, forceinline bypass, vararg
    r = run_inline([rich, "--order", "--", "/TP", "/MT", "/GX", "/O2", "/Ob2"])
    check("rich /O2 /Ob2: nested dp=2 (rem=166) INLINE",
          (r.returncode,
           bool(re.search(r"in \?inl_nested@@YAHH@Z\s+\?inl_small@@YAHH@Z\s+2\s+20\s+166\s+\d+\s+never\s+INLINE", r.stdout))),
          (0, True))
    check("rich /O2 /Ob2: recursion guard (sym+0x73 & 0x10) [C4710]",
          "call (recursion guard (sym+0x73 & 0x10) [C4710])" in r.stdout, True)
    check("rich /O2 /Ob2: budget exhausted (rem 456 < callee 544 > 40) [C4710]",
          len(re.findall(r"budget exhausted \(rem 456 < callee 544 > 40\) \[C4710\]", r.stdout)), 2)
    check("rich /O2 /Ob2: finl_big bypasses budget (__forceinline [C4711])",
          bool(re.search(r"\?finl_big@@YAHH@Z\s+1\s+544\s+456\s+738\s+never\s+INLINE \(__forceinline \[C4711\]\)", r.stdout)),
          True)
    check("rich /O2 /Ob2: inl_vararg rejected (no inline body [C4710])",
          bool(re.search(r"\?inl_vararg@@YAHHZZ\s+1\s+18\s+1000\s+100\s+no\s+call \(no inline body", r.stdout)),
          True)

    # 4. rich /Os /Ob2: /Os size limit rejects even __forceinline with [C4714]
    r = run_inline([rich, "--", "/TP", "/MT", "/GX", "/Os", "/Ob2"])
    check("rich /Os /Ob2: /Os size limit rejects inl_big [C4710] & finl_big [C4714]",
          (r.returncode,
           "/Os size limit (callee 544 >= 128) [C4710]" in r.stdout,
           "/Os size limit (callee 544 >= 128) [C4714]" in r.stdout),
          (0, True, True))

    # 5. rich /Od /Ob1: opt=0 reported in --order
    r = run_inline([rich, "--order", "--", "/TP", "/Od", "/Ob1"])
    check("rich /Od /Ob1: opt=0 in --order & plain_small rejected",
          (r.returncode,
           "opt=0, os_lim=128" in r.stdout,
           bool(re.search(r"\?plain_small@@YAHH@Z\s+1\s+18\s+1000\s+100\s+no\s+call", r.stdout))),
          (0, True, True))

    passed = sum(results)
    total = len(results)
    print(f"\n{passed} of {total} passed")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
