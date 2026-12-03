# c2force `fpreg FUNC VAR[#k] st|mem` on cl 14.00 / 15.00 (docs/c2/c2force.md "x87" (d)): x87 values are
# Color's class 1, and the directive sets a class-1 web's pop order (st: popped first) or benefit (mem: spilled) at
# SpillObvious' look, as the 13.10 directive does at FPColor's list. tests/data/c2force/x87color.c, x87colordrv.c (the
# forced programs print what the unforced ones print). 13.10's FPColor checks stay in tests/probes/c2force.py.
import re as _re, subprocess as _sp, sys as _sys, tempfile as _tf


def _c2fx(*args, env=None):
    e = dict(os.environ, **(env or {}))
    r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2force.py")] + list(args), capture_output=True,
                text=True, cwd=HERE, env=e)
    if VERBOSE:
        print(r.stdout[-3000:], r.stderr[-2000:])
    return r.stdout + r.stderr


def _fpx(out):
    """{VAR=st|mem: outcome word} from c2force's fpreg lines."""
    return {"%s=%s" % (m.group(1), m.group(2)): m.group(3) for m in _re.finditer(
        r"^  fpreg (\S+)\s+(st|mem)\s+(applied|REFUSED|PARTLY|not reached)", out, _re.M)}


def _fates(out, var, side):
    """The `unforced:` / `forced:` fates c2force printed for `fpreg VAR` (a list of strings)."""
    m = _re.search(r"^  fpreg %s\s.*?; unforced: (.*?); forced: (.*)$" % _re.escape(var), out, _re.M)
    return [x.strip() for x in (m.group(1 if side == "unforced" else 2) if m else "").split(", ") if x.strip()]


def _orig_of(keep, func, path):
    """A forced object's function as an --asm-vs listing (capstone, up to its ret)."""
    import capstone as _cs
    _sys.path.insert(0, os.path.join(HERE, "tools"))
    import coff as _coff
    secs, syms, _ = _coff.parse_coff(os.path.join(keep, "forced", "x87color.obj"))
    si, off = syms[func]
    md = _cs.Cs(_cs.CS_ARCH_X86, _cs.CS_MODE_32)
    with open(path, "w") as f:
        for i in md.disasm(secs[si]["data"][off:], off):
            f.write("%08x %s %s\n" % (i.address, i.mnemonic, i.op_str))
            if i.mnemonic == "ret":
                break
    return path


def c2force_x87color_tests():
    fp = ((_c2b.get("force") or {}).get("fpreg") if _c2b.table() is not None else
          __import__("c2trace").FORCE14.get("fpreg"))
    if lacking("regs") or X64 or ARCH:
        skip("c2force x87 Color class 1 (8 checks)", lacking("regs") or "x86 only")
        return
    if not (fp and fp.get("cls")):
        skip("c2force x87 Color class 1 (8 checks)", "14.00 / 15.00 only (13.10: FPColor, tests/probes/c2force.py)")
        return
    src = os.path.join(HERE, "tests", "data", "c2force", "x87color.c")
    drv = os.path.join(HERE, "tests", "data", "c2force", "x87colordrv.c")
    eq = lambda o: bool(_re.search(r"outputs EQUAL", o))
    # press: seven values across a statement of three temporaries: f and g (coloured last) are cut there
    out = _c2fx(src, "--func", "press", "--force", "fpreg:g=st", "--run", drv)
    out2 = _c2fx(src, "--func", "press", "--force", "fpreg:a=mem", "--force", "fpreg:zz=st", "--run", drv)
    check("c2force fpreg press (14.00 / 15.00): g, cut before its pop (only a piece has a row), popped first stays whole "
          "(a GF register of pass 1); a=mem every piece in memory; zz not reached; runs equal",
          (_fpx(out), [x.startswith("GF") and "piece" in x for x in _fates(out, "g", "unforced")],
           [x.startswith("GF") and "piece" not in x for x in _fates(out, "g", "forced")], _fpx(out2),
           all(x.startswith("spill/defer") for x in _fates(out2, "a", "forced")) and bool(_fates(out2, "a", "forced")),
           eq(out), eq(out2)),
          ({"g=st": "applied"}, [True], [True], {"a=mem": "applied", "zz=st": "not reached"}, True, True, True))
    # across: x crosses an external call: OrderGlobregs splits it there whatever its priority
    out = _c2fx(src, "--func", "across", "--force", "fpreg:x=st", "--run", drv)
    out2 = _c2fx(src, "--func", "across", "--force", "fpreg:x=mem", "--run", drv)
    check("c2force fpreg across: x st keeps its two pieces (split at the call by c2 whatever its priority) on the stack; "
          "x mem every piece in memory; runs equal",
          (_fpx(out), len(_fates(out, "x", "forced")), _fpx(out2),
           all(x.startswith("spill/defer") for x in _fates(out2, "x", "forced")), eq(out), eq(out2)),
          ({"x=st": "applied"}, 2, {"x=mem": "applied"}, True, True, True))
    # rowk: Spore RotateSH's row (x87.md 10.1): the coefficients' re-costed pieces outrank r, which is cut
    keep = _tf.mkdtemp(prefix="c2force_x87c_")
    out = _c2fx(src, "--func", "rowk", "--force", "fpreg:r=st", "--run", drv, "--keep", keep)
    check("c2force fpreg rowk (RotateSH's shape): r, cut while the coefficients' pieces were coloured, popped first "
          "stays whole; run equal",
          (_fpx(out), [("piece" in x) for x in _fates(out, "r", "unforced")],
           [("piece" in x) for x in _fates(out, "r", "forced")], eq(out)),
          ({"r=st": "applied"}, [True], [False], True))
    out = _c2fx(src, "--func", "rowk", "--force", "fpreg:k1#2=mem", "--force", "fpreg:k1#9=st")
    check("c2force fpreg rowk VAR#k: k1#2 (k1's second regs row, its piece after the call) mem applied; k1#9 not "
          "reached (names how many x87 webs k1 has)",
          (_fpx(out), bool(_re.search(r"fpreg k1#9 .*not reached: k1 has 2 x87 web", out))),
          ({"k1#2=mem": "applied", "k1#9=st": "not reached"}, True))
    # the forced Color result feeds the same mapper: rasim predicts every x87 instruction of the forced compile
    d = _tf.mkdtemp(prefix="c2force_x87s_")
    cf, snap = os.path.join(d, "f.c2force"), os.path.join(d, "snap.json")
    open(cf, "w").write("fpreg _rowk r st\nfpreg _rowk k1#2 mem\n")
    _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2trace.py"), "regs", src, "--func", "rowk", "--export",
             snap, "--export-only"], capture_output=True, text=True, cwd=HERE, env=dict(os.environ, C2FORCE=cf))
    r = _sp.run([os.path.join(HERE, "tools", "c2rs", "target", "release", "rasim"), "check", snap, "--predict"],
                capture_output=True, text=True, cwd=HERE)
    m = _re.search(r"x87 stack .*: calls (\d+) of (\d+) kill sets predicted; blocks (\d+) of (\d+) mapped exactly "
                   r"\((\d+) of (\d+) x87 instructions", r.stdout)
    check("c2force fpreg rowk: rasim check --predict on the forced compile (r st, k1#2 mem) predicts the mapper "
          "exactly (calls, blocks, x87 instructions)",
          bool(m) and (m.group(1) == m.group(2), m.group(3) == m.group(4), m.group(5) == m.group(6), int(m.group(6)) > 50),
          (True, True, True, True))
    # derive: the forced programs as the original; the search finds the line (st for a cut value, mem for a kept one)
    out = _c2fx(src, "--func", "rowk", "--asm-vs", _orig_of(keep, "_rowk", os.path.join(keep, "orig_rowk.s")),
                "--derive", "fpreg")
    check("c2force fpreg --asm-vs (14.00 / 15.00): the search tries the cut r as st and finds it against the forced "
          "rowk (bdiff 0)",
          (_re.findall(r"^#   fpreg \S+ (\S+ \w+)   \(", out, _re.M), bool(_re.search(r"forced bdiff 0 rdiff 0$", out, _re.M))),
          (["r st"], True))
    k2 = _tf.mkdtemp(prefix="c2force_x87p_")
    _c2fx(src, "--func", "press", "--force", "fpreg:a=mem", "--keep", k2)
    out = _c2fx(src, "--func", "press", "--asm-vs", _orig_of(k2, "_press", os.path.join(k2, "orig_press.s")),
                "--derive", "fpreg")
    check("c2force fpreg --asm-vs: the search tries mem for the values on the stack and finds a mem against the "
          "forced press (bdiff 0)",
          (_re.findall(r"^#   fpreg \S+ (\S+ \w+)   \(", out, _re.M), bool(_re.search(r"forced bdiff 0 rdiff 0$", out, _re.M))),
          (["a mem"], True))
    # the hookchk of every build covers the point (the class read in Color's frame, the call sites)
    out = _c2fx("--hookchk")
    check("c2force --hookchk: the fpreg point of 14.00 and 15.00 (the spill point, Color's class) with the others",
          [dict(_re.findall(r"^(\S+)\s+(ok|.+)$", out, _re.M)).get(b) for b in ("14.00", "15.00")], ["ok", "ok"])


c2force_x87color_tests()
