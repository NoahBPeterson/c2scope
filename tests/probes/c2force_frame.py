# c2force `frame FUNC align pad` on cl 14.00 and 15.00 (docs/c2/c2force.md "Frame alignment"): the frame a
# whole-program link gives a function whose callers keep the stack 8-aligned, in a plain compile. tests/data/c2force:
# frame.c and its driver framedrv.c; every forced build is linked with the driver and run against the unforced one.
# Runs on the current C2_BUILD when its table has the frame points (14.00, 15.00).
import re as _re, subprocess as _sp, sys as _sys, tempfile as _tf


def _c2f_frame(*args):
    r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2force.py")] + list(args), capture_output=True,
                text=True, cwd=HERE)
    if VERBOSE:
        print(r.stdout[-3000:], r.stderr[-2000:])
    return r.stdout + r.stderr


def _frame_ev(out):
    """(status, the parenthesised reason) of the report's frame line, or (None, None)."""
    m = _re.search(r"^  frame +align +pad +(applied|same|refused) +\((.*)\)$", out, _re.M)
    return (m.group(1), m.group(2)) if m else (None, None)


def _frame_lines(keep, func):
    """The prologue / epilogue lines (push / pop / sub esp / and esp / ret) of FUNC in KEEP/forced/frame.asm."""
    p = os.path.join(keep, "forced", "frame.asm")
    t = open(p, errors="replace").read() if os.path.exists(p) else ""
    m = _re.search(r"^_%s\s+PROC.*?^_%s\s+ENDP" % (func, func), t, _re.M | _re.S)
    return [" ".join(x.split()) for x in _re.findall(r"\t (push\s+e[bcs][xpi]|pop\s+e\w\w|sub\s+esp, \d+|and\s+esp, -\d+|ret\s+\d+)",
                                                     m.group(0) if m else "")]


def c2force_frame_tests():
    fp = _c2b.get("force", {}).get("frame") if _c2b.table() is not None else {"points": 1}
    if lacking("regs") or X64 or ARCH or not isinstance(fp, dict):
        skip("c2force frame align pad (6 checks)", lacking("regs") or "no 14.00 / 15.00 frame points in this build's table")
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
    out = _c2f_frame(src, "--func", "one", "--force", "frame:align=on")
    check("c2force frame align on on 14.00 / 15.00: refused before compiling (only pad is ported)",
          "is not ported to c2" in out and "only `pad`" in out, True)


c2force_frame_tests()
