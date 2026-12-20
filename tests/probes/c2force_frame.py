# c2force `frame FUNC align on|off|pad` on cl 14.00 and 15.00 (docs/c2/c2force.md "Frame alignment"): `pad`, the
# frame a whole-program link gives a function whose callers keep the stack 8-aligned, in a plain compile; `on` / `off`,
# the double-aligned frame (`and esp, -8`). tests/data/c2force: frame.c and its driver framedrv.c; every forced build
# is linked with the driver and run against the unforced one. Runs on the current C2_BUILD when its table has the
# frame points (14.00, 15.00); the offline hookchk check also on 17.00 x86.
import re as _re, subprocess as _sp, sys as _sys, tempfile as _tf


def _c2f_frame(*args):
    r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2force.py")] + list(args), capture_output=True,
                text=True, cwd=HERE)
    if VERBOSE:
        print(r.stdout[-3000:], r.stderr[-2000:])
    return r.stdout + r.stderr


def _frame_ev(out, mode="pad"):
    """(status, the parenthesised reason) of the report's frame line, or (None, None)."""
    m = _re.search(r"^  frame +align +%s +(applied|same|refused) +\((.*)\)$" % mode, out, _re.M)
    return (m.group(1), m.group(2)) if m else (None, None)


def _frame_lines(keep, func):
    """The prologue / epilogue lines (push / pop / sub esp / and esp / ret) of FUNC in KEEP/forced/frame.asm."""
    p = os.path.join(keep, "forced", "frame.asm")
    t = open(p, errors="replace").read() if os.path.exists(p) else ""
    m = _re.search(r"^_%s\s+PROC.*?^_%s\s+ENDP" % (func, func), t, _re.M | _re.S)
    return [" ".join(x.split()) for x in _re.findall(r"\t (push\s+e[bcs][xpi]|pop\s+e\w\w|sub\s+esp, \d+|and\s+esp, -\d+|ret\s+\d+)",
                                                     m.group(0) if m else "")]


def _frame_hookchk():
    """Offline: frame_shape reports a point whose address is moved to the next instruction or one before it (every
    point of the build's frame table) -> (points, addresses tried, missed)."""
    import copy, importlib
    sys_path = list(_sys.path)
    _sys.path.insert(0, os.path.join(HERE, "tools"))
    try:
        c2f = importlib.import_module("c2force")
        import capstone, pefile
        b = os.environ.get("C2_BUILD") or "14.00"
        fr0 = c2f.c2trace.force_point("frame")
        path = c2f.c2trace.c2build.orig_c2() if c2f.c2trace.c2build.table() else os.path.join(HERE, "Bin", "c2.dll")
    finally:
        _sys.path[:] = sys_path
    pe = pefile.PE(path, fast_load=True)
    base, img = pe.OPTIONAL_HEADER.ImageBase, pe.get_memory_mapped_image()
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    if isinstance(fr0, dict):
        keys = [("frame_%d" % (k + 3), ("points", k, 0)) for k in range(5)] + [
            ("frame_8", ("onoff", "entry")), ("frame_9", ("onoff", "join", 0)), ("frame_10", ("onoff", "undo", 0))]
    else:
        keys = [("frame_%d" % n, (k,)) for n, k in ((1, 0), (2, 1), (3, 8), (4, 9), (5, 10), (6, 12))]
    if c2f.frame_shape(b, fr0):
        return (len(keys), 0, -1)
    tried = missed = 0
    for nm, kp in keys:
        t = fr0
        for k in kp[:-1]:
            t = t[k]
        va = int(t[kp[-1]], 16)
        nxt = va + next(md.disasm(img[va - base:va - base + 16], va)).size
        prv = next(va - n for n in range(1, 16) for i in [next(md.disasm(img[va - n - base:va - base], va - n), None)]
                   if i is not None and i.size == n)
        for w in (nxt, prv):
            fr = copy.deepcopy(fr0)
            t = fr
            for k in kp[:-1]:
                t = t[k]
            t[kp[-1]] = "%x" % w
            tried += 1
            missed += not any(x.startswith(nm + ":") for x in c2f.frame_shape(b, fr))
    return (len(keys), tried, missed)


def c2force_frame_tests():
    fp = _c2b.get("force", {}).get("frame") if _c2b.table() is not None else {"points": 1}
    if not (lacking("regs") or X64) and fp:
        n, tried, missed = _frame_hookchk()
        check("c2force hookchk frame points: the table's points pass, and each moved to the next or the previous "
              "instruction is reported (%d points)" % n, (tried, missed), (2 * n, 0))
    if lacking("regs") or X64 or ARCH or not isinstance(fp, dict):
        skip("c2force frame align on|off|pad (8 checks)", lacking("regs") or "no 14.00 / 15.00 frame points in this "
             "build's table")
        return
    src = os.path.join(HERE, "tests", "data", "c2force", "frame.c")
    drv = os.path.join(HERE, "tests", "data", "c2force", "framedrv.c")
    kp = _tf.mkdtemp(prefix="c2force_frame_")
    out = _c2f_frame(src, "--func", "one", "--force", "frame:align=pad", "--run", drv, "--keep", os.path.join(kp, "one"))
    check("c2force frame pad one (args + return 12 at /O2): applied, 4 bytes added as push ecx / pop ecx, run equal",
          (_frame_ev(out), _frame_lines(os.path.join(kp, "one"), "one")[:1], bool(_re.search(r"outputs EQUAL", out))),
          (("applied", "c2's own: not padded; 4 bytes added"), ["push ecx"], True))
    out = _c2f_frame(src, "--func", "two", "--force", "frame:align=pad", "--run", drv)
    check("c2force frame pad two (args + return + esi 16): applied with nothing added, the code unchanged, run equal",
          (_frame_ev(out)[0], "the frame was a multiple of 8 already" in out,
           bool(_re.search(r"against the unforced one: bdiff 0 ", out)), bool(_re.search(r"outputs EQUAL", out))),
          ("applied", True, True, True))
    out = _c2f_frame(src, "--func", "dbl", "--force", "frame:align=pad", "--run", drv, "--keep", os.path.join(kp, "dbl"))
    ln = _frame_lines(os.path.join(kp, "dbl"), "dbl")
    check("c2force frame pad dbl (c2 gives it `and esp, -8`, its score left to register allocation): applied, the "
          "frame no longer aligned at run time, a larger sub esp, run equal",
          (_frame_ev(out)[0], "c2's own: a score of" in (_frame_ev(out)[1] or "") and
           "left to register allocation" in _frame_ev(out)[1], [x for x in ln if x.startswith(("and", "push ebp"))],
           ln[:1], bool(_re.search(r"outputs EQUAL", out))), ("applied", True, [], ["sub esp, 24"], True))
    out = _c2f_frame(src, "--func", "leaf", "--force", "frame:align=pad")
    check("c2force frame pad leaf (no call, no 8-byte data): refused, as c2 never pads it, and the code unchanged",
          (_frame_ev(out), bool(_re.search(r"against the unforced one: bdiff 0 ", out))),
          (("refused", "no 8-byte data and no call: nothing for c2 to keep aligned"), True))
    out = _c2f_frame(src, "--func", "al16", "--force", "frame:align=pad")
    check("c2force frame pad al16 (a local aligned to 16): refused, the frame is aligned at run time",
          _frame_ev(out)[0], "refused")
    out = _c2f_frame(src, "--func", "tiny", "--force", "frame:align=on", "--run", drv, "--keep", os.path.join(kp, "tiny"))
    ln = _frame_lines(os.path.join(kp, "tiny"), "tiny")
    check("c2force frame on tiny (int arrays, c2 leaves it unaligned): applied, push ebp / and esp, -8, run equal",
          (_frame_ev(out, "on"), ln[:2], bool(_re.search(r"outputs EQUAL", out))),
          (("applied", "c2's own: off (score 0)"), ["push ebp", "and esp, -8"], True))
    out = _c2f_frame(src, "--func", "dbl", "--force", "frame:align=off", "--run", drv, "--keep", os.path.join(kp, "dbo"))
    ln = _frame_lines(os.path.join(kp, "dbo"), "dbl")
    check("c2force frame off dbl (c2 gives it `and esp, -8`, its score left to register allocation): applied, no "
          "and esp, no ebp frame, run equal",
          (_frame_ev(out, "off")[0], "left to register allocation" in (_frame_ev(out, "off")[1] or ""),
           [x for x in ln if x.startswith(("and", "push ebp"))], bool(_re.search(r"outputs EQUAL", out))),
          ("applied", True, [], True))


c2force_frame_tests()
