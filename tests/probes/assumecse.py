# Repeated reads kept apart by an accessor with __assume or `kind == K ? field : 0` (docs/c2/loadcse.md 9):
# tests/data/assumecse/assume.cpp at /O2 and /O1, nothing forced, on each compiler that is set up here.
# (compares of `num` in memory, loads of `num`, loads of `sym`) per function.
import re as _re, subprocess as _sp, sys as _sys, tempfile as _tf


def _assumecse(build, opt):
    d = _tf.mkdtemp()
    _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2trace.py"),
             os.path.join(HERE, "tests", "data", "assumecse", "assume.cpp"), "--c2", build, "--keep", d,
             "-H", "@GlobalOptimize@4=ecx", "--", opt, "/GS-", "/TP"], capture_output=True, text=True, cwd=HERE)
    asm = os.path.join(d, "assume.asm")
    txt = open(asm, errors="replace").read() if os.path.exists(asm) else ""
    out = {}
    for m in _re.finditer(r"^\?(z\w+)@@\S+\s+PROC(.*?)^\?\1@@\S+\s+ENDP", txt, _re.M | _re.S):
        n = lambda p: len(_re.findall(p, m.group(2)))
        out[m.group(1)] = (n(r"cmp\s+DWORD PTR \[\w+\+32\]"), n(r"mov\s+\w+, DWORD PTR \[\w+\+32\]"),
                           n(r"mov\s+\w+, DWORD PTR \[\w+\+40\]"))
    return out


def assumecse_tests():
    for build in ("17.00-x86", "15.00", "14.00"):
        for opt in ("/O2", "/O1"):
            R = _assumecse(build, opt)
            if not R:
                skip("assumecse %s %s" % (build, opt), "this compiler is not set up here")
                continue
            check("assumecse %s %s: plain reads and a plain accessor are one load" % (build, opt),
                  [R.get(f) for f in ("z2_plain", "z2_inline", "z3_inline")], [(0, 1, 1)] * 3)
            check("assumecse %s %s: an accessor with __assume keeps the four reads of num apart, sym is loaded once"
                  % (build, opt), R.get("z2_assume"), (4, 0, 1))
            check("assumecse %s %s: ... with a loaded argument the whole chain is walked four times" % (build, opt),
                  R.get("z3_assume"), (4, 0, 4))
            check("assumecse %s %s: an __assume about another variable does it too" % (build, opt),
                  R.get("z2_other", (None,))[0], 2)
            # 14.00 and 15.00 merge this one at /O1
            check("assumecse %s %s: `kind == 1 ? sym : 0`" % (build, opt), R.get("z2_quest", (None,))[0],
                  0 if opt == "/O1" and build != "17.00-x86" else 4)


assumecse_tests()
