# c2force on x64 (docs/c2/c2force.md "x64", ticket T32 M3): NColor's register forced for named candidates, cl 17.00.
# tests/data/c2force/force64.cpp, linked with driver64.cpp and run under wine (forced and unforced print the same).
# Runs from run_tests' c2force_x64_tests under C2_BUILD=17.00 (the x86 builds' probe loop only defines it).
import re as _re, subprocess as _sp, sys as _sys


def _c2force64(*args):
    r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2force.py"), "--c2", "17.00"] + list(args),
                capture_output=True, text=True, cwd=HERE)
    if VERBOSE:
        print(r.stdout[-3000:], r.stderr[-2000:])
    return r.stdout + r.stderr


def _dirs64(out):
    """{VAR=REG: 'applied' / 'same' / 'REFUSED <reason word>' / 'not reached'} from c2force's directive lines."""
    d = {}
    for m in _re.finditer(r"^  reg (\S+)\s+(\S+)\s+(applied|REFUSED|not reached)(.*)$", out, _re.M):
        k = "%s=%s" % (m.group(1), m.group(2))
        if m.group(3) == "REFUSED":
            w = _re.search(r"kept \S+; (\w+)", m.group(4))
            d[k] = "REFUSED " + (w.group(1) if w else "?")
        elif m.group(3) == "applied":
            d[k] = "same" if "already" in m.group(4) else "applied"
        else:
            d[k] = "not reached"
    return d


def _saves(out):
    m = _re.search(r"^# prologue / unwind: unforced saves (\S+), forced saves (\S+) .*: (every one saved|NOT SAVED)",
                   out, _re.M)
    return (m.group(1), m.group(2), m.group(3)) if m else None


def c2force64_tests():
    import tempfile as _tf
    out = _c2force64("--hookchk", "17.00")
    check("c2force --hookchk 17.00: NColor's, StackPack's and the colour decision points (offline)",
          bool(_re.search(r"^17\.00\s+ok$", out, _re.M)), True)
    src = os.path.join(HERE, "tests", "data", "c2force", "force64.cpp")
    drv = os.path.join(HERE, "tests", "data", "c2force", "driver64.cpp")
    keep = _tf.mkdtemp(prefix="c2force64_")
    out = _c2force64(src, "--func", "sum64", "--force", "reg:s=rbx", "--force", "reg:t=rcx", "--force", "reg:n=rsp",
                     "--force", "reg:k=xmm0", "--force", "reg:zz=rbx", "--run", drv, "--keep", keep, "--", "/EHsc")
    check("c2force64 sum64: s=rbx, t=rcx applied; n=rsp reserved, k=xmm0 class; zz not reached",
          _dirs64(out), {"s=rbx": "applied", "t=rcx": "applied", "n=rsp": "REFUSED reserved",
                         "k=xmm0": "REFUSED class", "zz=rbx": "not reached"})
    check("c2force64 sum64: rbx (callee-saved, unused before) is now saved in the prologue and the unwind data",
          _saves(out), ("-", "rbx", "every one saved"))
    check("c2force64 sum64: the forced program prints what the unforced one prints",
          bool(_re.search(r"^# run driver64\.cpp: unforced rc 0, forced rc 0, outputs EQUAL", out, _re.M)), True)
    r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "realize.py"), "--c2", "17.00", "--from-ncol", src,
                 "--func", "sum64", "--want-regs", "s=rbx", "--", "/EHsc"], capture_output=True, text=True, cwd=HERE)
    check("c2force64 sum64: no source edit gives s rbx (realize --from-ncol / ncolsim need: NOT FOUND)",
          bool(_re.search(r"^NOT FOUND", r.stdout, _re.M)), True)
    # the derive path: the forced object above as "the original" (--asm-vs), from the unforced source
    import importlib as _il
    _sys.path.insert(0, os.path.join(HERE, "tools"))
    _x = _il.import_module("x64check")
    co = _x.Coff(os.path.join(keep, "forced", "force64.obj"))
    s = next(x for x in co.functions() if x["name"] == "sum64")
    sec = co.sections[s["section"]]["data"]
    nxt = [x["value"] for x in co.functions() if x["section"] == s["section"] and x["value"] > s["value"]]
    orig = os.path.join(keep, "orig_sum64.txt")
    with open(orig, "w") as f:
        f.writelines("  %s  %s\n" % r for r in _x.listing(sec[s["value"]:min(nxt) if nxt else len(sec)], 0))
    out = _c2force64(src, "--func", "sum64", "--asm-vs", orig, "--", "/EHsc")
    m = _re.search(r"^# directives derived from the original .*: (.*)$", out, _re.M)
    check("c2force64 --asm-vs: the directives found from a forced listing reproduce it (edits 0)",
          (bool(m and "s$1=rbx" in m.group(1)), bool(_re.search(r"^# forced against the original: edits 0 ", out, _re.M))),
          (True, True))
    # --derive KINDS (issue #13): only the kinds named; an unknown kind stops the run before any compile
    out = _c2force64(src, "--func", "sum64", "--asm-vs", orig, "--derive", "slot,colour", "--", "/EHsc")
    bad = _c2force64(src, "--func", "sum64", "--asm-vs", orig, "--derive", "reg,scratch", "--", "/EHsc")
    check("c2force64 --derive slot,colour: no reg lines derived; --derive reg,scratch: an error naming scratch",
          (bool(_re.search(r"^# reg not derived \(--derive slot,colour\)", out, _re.M)),
           bool(_re.search(r"^# directives derived from the original", out, _re.M)),
           "--derive scratch: no such kind on x64" in bad),
          (True, False, True))
    out = _c2force64(src, "--func", "across64", "--force", "reg:x=r10", "--force", "reg:y=rbx", "--", "/EHsc")
    check("c2force64 across64: x=r10 interferes (a call's clobber), y=rbx interferes (r$1 holds ebx)",
          (_dirs64(out), bool(_re.search(r"reg x .*interferes: no candidate holds it: a call's clobber", out)),
           bool(_re.search(r"reg y .*interferes: r\$1 holds ebx", out))),
          ({"x=r10": "REFUSED interferes", "y=rbx": "REFUSED interferes"}, True, True))
    out = _c2force64(src, "--func", "frame64", "--force", "reg:p=rbp", "--", "/EHsc")
    check("c2force64 frame64 (_alloca): p=rbp refused, the frame pointer", _dirs64(out), {"p=rbp": "REFUSED reserved"})
    out = _c2force64(src, "--func", "keep64", "--force", "reg:v=r12", "--run", drv, "--", "/EHsc")
    check("c2force64 keep64: v (live across a call that may throw) rbx -> r12: the prologue saves r12, the unwind data "
          "restores it, and the program (exceptions through keep64) prints the same",
          (_dirs64(out), _saves(out), bool(_re.search(r"outputs EQUAL", out))),
          ({"v=r12": "applied"}, ("rbx,rdi", "r12,rbx", "every one saved"), True))



def _slots64(out):
    """{VAR=OFF: 'applied' / 'same' / 'REFUSED <reason word>' / 'not reached'} from c2force's slot lines."""
    d = {}
    for m in _re.finditer(r"^  slot (\S+)\s+(\S+)\s+(applied|REFUSED|not reached)(.*)$", out, _re.M):
        k = "%s=%s" % (m.group(1), m.group(2))
        if m.group(3) == "REFUSED":
            w = _re.search(r": (\w[\w-]*)", m.group(4))
            d[k] = "REFUSED " + (w.group(1) if w else "?")
        else:
            d[k] = "same" if "already" in m.group(4) else m.group(3)
    return d


def c2force64_slot_tests():
    """T32 M2 on x64: slot directives at StackPacking after ColorStackElements (tests/data/c2force/slots64.cpp)."""
    import tempfile as _tf
    src = os.path.join(HERE, "tests", "data", "c2force", "slots64.cpp")
    drv = os.path.join(HERE, "tests", "data", "c2force", "slotdrv64.cpp")
    eq = lambda o: bool(_re.search(r"^# run slotdrv64\.cpp: unforced rc 0, forced rc 0, outputs EQUAL", o, _re.M))
    out = _c2force64(src, "--func", "apart64", "--force", "slot:b$=p3", "--force", "slot:x$=p1", "--force", "slot:zz=4",
                     "--run", drv, "--", "/GS-")
    check("c2force64 slots apart64: b$ into the empty dummy home p3 applied (rbx's save re-homed), x$ into a$'s home "
          "overlap, zz missing; the program prints the same",
          (_slots64(out), bool(_re.search(r"^# frame check: the saves moved.*rbx", out, _re.M)), eq(out)),
          ({"b$=p3": "applied", "x$=p1": "REFUSED overlap", "zz=4": "REFUSED missing"}, True, True))
    keep = _tf.mkdtemp(prefix="c2force64s_")
    out = _c2force64(src, "--func", "many64", "--force", "slot:e$=4", "--force", "slot:a$=0", "--force", "slot:q$=p1",
                     "--force", "slot:f$=8", "--run", drv, "--keep", keep, "--", "/GS-")
    check("c2force64 slots many64: e$ / a$ swap local slots, q$ (local colour) / f$ (home p1) swap spaces, all applied "
          "as one layout; listing offsets moved; the program prints the same",
          (_slots64(out), bool(_re.search(r"^# listing names that moved .*f\$ 72->40 q\$ 40->72", out, _re.M)), eq(out)),
          ({"e$=4": "applied", "a$=0": "applied", "q$=p1": "applied", "f$=8": "applied"}, True, True))
    o2 = _c2force64(src, "--func", "many64", "--force", "slot:e$=4", "--force", "slot:e$=2", "--force", "slot:b$=16",
                    "--force", "slot:c$=p3", "--", "/GS-")
    check("c2force64 slots many64: e$ alone into a$'s slot overlap; a duplicate; 2 align; b$ at 16 (no local colour "
          "there) noslot; c$ into d$'s home overlap",
          _slots64(o2), {"e$=4": "REFUSED overlap", "e$=2": "REFUSED duplicate", "b$=16": "REFUSED noslot",
                         "c$=p3": "REFUSED overlap"})
    o3 = _c2force64(src, "--func", "many64", "--force", "slot:e$=2", "--", "/GS-")
    check("c2force64 slots many64: e$ at 2 refused align", _slots64(o3), {"e$=2": "REFUSED align"})
    out = _c2force64(src, "--func", "keepn64", "--force", "slot:x$=p0", "--force", "slot:n$=p1", "--", "/GS-")
    check("c2force64 slots keepn64: n is only a call argument (never shares): x$ into its home overlap; n$ param",
          _slots64(out), {"x$=p0": "REFUSED overlap", "n$=p1": "REFUSED param"})
    out = _c2force64(src, "--func", "dyn64", "--force", "slot:x$=p1", "--run", drv, "--", "/GS-")
    check("c2force64 slots dyn64 (dynamic alignment): x$ into a home refused param-home",
          _slots64(out), {"x$=p1": "REFUSED param-home"})
    out = _c2force64(src, "--func", "gsbuf64", "--force", "slot:x$=p1", "--", "/GS")
    check("c2force64 slots gsbuf64 /GS: refused gs", _slots64(out), {"x$=p1": "REFUSED gs"})
    out = _c2force64(src, "--func", "frame64b", "--force", "slot:x$=4", "--", "/GS-")
    check("c2force64 slots frame64b: x$ out of its home into dead t's bytes frees a second home; c2 then saves two "
          "registers there instead of pushing three: refused frame",
          (_slots64(out), bool(_re.search(r"push rdi,rsi,rbx saves - -> alloc 48 push rdi saves rbx,rsi", out))),
          ({"x$=4": "REFUSED frame"}, True))
    out = _c2force64(src, "--func", "saves64", "--force", "slot:x$=p2", "--force", "slot:y$=p3", "--run", drv, "--", "/GS-")
    check("c2force64 slots saves64: x$, y$ into the dummy homes applied, rbx's home save follows to p0; same output",
          (_slots64(out), bool(_re.search(r"saves moved.*rbx \+0x40 -> \+0x30", out)), eq(out)),
          ({"x$=p2": "applied", "y$=p3": "applied"}, True, True))
    # the derive path: the forced many64 above as "the original" (--asm-vs), from the unforced source
    import importlib as _il
    _sys.path.insert(0, os.path.join(HERE, "tools"))
    _x = _il.import_module("x64check")
    co = _x.Coff(os.path.join(keep, "forced", "slots64.obj"))
    f = next(x for x in co.functions() if x["name"] == "many64")
    sec = co.sections[f["section"]]["data"]
    nxt = [x["value"] for x in co.functions() if x["section"] == f["section"] and x["value"] > f["value"]]
    orig = os.path.join(keep, "orig_many64.txt")
    with open(orig, "w") as fo:
        fo.writelines("  %s  %s\n" % r for r in _x.listing(sec[f["value"]:min(nxt) if nxt else len(sec)], 0))
    wd = os.path.join(keep, "many64.c2force")
    out = _c2force64(src, "--func", "many64", "--asm-vs", orig, "--write-directives", wd, "--", "/GS-")
    m = _re.search(r"^# slot directives derived from the original .*: (.*)$", out, _re.M)
    check("c2force64 slots --asm-vs: the four moves are derived from the forced listing and reproduce it (edits 0)",
          (sorted((m.group(1) if m else "").split()), bool(_re.search(r"^# forced against the original: edits 0 ", out, _re.M))),
          (["a$=0", "e$=4", "f$=8", "q$=p1"], True))
    out = _c2force64(src, "--func", "many64", "--directives", wd, "--asm-vs", orig, "--", "/GS-")
    check("c2force64 slots --directives: the written file gives the same forced listing",
          bool(_re.search(r"^# forced against the original: edits 0 ", out, _re.M)), True)


def _colours64(out):
    """{'corder A < B' / 'cwidth V N': 'applied' / 'same' / 'REFUSED <reason word>' / 'not reached'}."""
    d = {}
    for m in _re.finditer(r"^  (corder|cwidth) (.+?)\s+(applied|REFUSED|not reached)\s+(.*)$", out, _re.M):
        k = "%s %s" % (m.group(1), m.group(2).strip())
        if m.group(3) == "REFUSED":
            w = _re.search(r"(?:^|: )(missing|ambiguous|nocolour|param|same|gs|bad|narrower|align|frame)\b", m.group(4))
            d[k] = "REFUSED " + (w.group(1) if w else "?")
        else:
            d[k] = "same" if m.group(4).startswith("already") else m.group(3)
    return d


def _orig64(obj, fn, path):
    """An object's function as an `--asm-vs` listing (the forced compile as "the original")."""
    import importlib as _il
    _sys.path.insert(0, os.path.join(HERE, "tools"))
    _x = _il.import_module("x64check")
    co = _x.Coff(obj)
    f = next(x for x in co.functions() if x["name"] == fn)
    sec = co.sections[f["section"]]["data"]
    nxt = [x["value"] for x in co.functions() if x["section"] == f["section"] and x["value"] > f["value"]]
    with open(path, "w") as fo:
        fo.writelines("  %s  %s\n" % r for r in _x.listing(sec[f["value"]:min(nxt) if nxt else len(sec)], 0))
    return path


def c2force64_colour_tests():
    """Colours on x64: corder / cwidth at ColorStackElements' offset loop (tests/data/c2force/colours64.cpp)."""
    import tempfile as _tf
    src = os.path.join(HERE, "tests", "data", "c2force", "colours64.cpp")
    drv = os.path.join(HERE, "tests", "data", "c2force", "colourdrv64.cpp")
    eq = lambda o: bool(_re.search(r"^# run colourdrv64\.cpp: unforced rc 0, forced rc 0, outputs EQUAL", o, _re.M))
    keep = _tf.mkdtemp(prefix="c2force64k_")
    out = _c2force64(src, "--func", "three64", "--force", "corder:x$<z$<y$", "--force", "corder:n<x$",
                     "--force", "corder:zz<x$", "--run", drv, "--", "/GS-")
    check("c2force64 colours three64: x$ < z$ < y$ applied (y and z trade places), n's home refused param, zz missing; "
          "the program prints the same",
          (_colours64(out), bool(_re.search(r"^# listing names that moved .*y\$ 48->64 z\$ 64->48", out, _re.M)), eq(out)),
          ({"corder x$ < z$ < y$": "applied", "corder n < x$": "REFUSED param", "corder zz < x$": "REFUSED missing"},
           True, True))
    out = _c2force64(src, "--func", "mixed64", "--force", "corder:y$<x$", "--run", drv, "--keep", os.path.join(keep, "m"),
                     "--", "/GS-")
    check("c2force64 colours mixed64: the 32-byte colour below the 16-byte one applied (a new layout); same output",
          (_colours64(out), bool(_re.search(r"^# listing names that moved .*x\$ 48->80 y\$ 64->48", out, _re.M)), eq(out)),
          ({"corder y$ < x$": "applied"}, True, True))
    out = _c2force64(src, "--func", "twoin64", "--force", "corder:x$<y$", "--force", "corder:z$<x$", "--", "/GS-")
    check("c2force64 colours twoin64: x$ and y$ one colour refused same; z$ < x$ applied",
          _colours64(out), {"corder x$ < y$": "REFUSED same", "corder z$ < x$": "applied"})
    out = _c2force64(src, "--func", "onechar64", "--force", "cwidth:c1$=4", "--force", "cwidth:i$=2", "--force",
                     "cwidth:c2$=3", "--force", "cwidth:c2$=32", "--run", drv, "--keep", os.path.join(keep, "c"), "--", "/GS-")
    check("c2force64 colours onechar64: c1$'s 1-byte colour cwidth 4 applied (1 -> 4), i$ 2 narrower, 3 bad, 32 above "
          "the cap 16 align; same output",
          (_colours64(out), bool(_re.search(r"^# listing names that moved .*c1\$ 33->36 i\$ 36->40", out, _re.M)), eq(out)),
          ({"cwidth c1$ 4": "applied", "cwidth i$ 2": "REFUSED narrower", "cwidth c2$ 3": "REFUSED bad",
            "cwidth c2$ 32": "REFUSED align"}, True, True))
    out = _c2force64(src, "--func", "onechar64", "--force", "cwidth:c1$=16", "--", "/GS-")
    check("c2force64 colours onechar64: cwidth 16 grows the locals and with them the allocation: refused frame",
          (_colours64(out), bool(_re.search(r"alloc 56 push - saves - -> alloc 88", out))),
          ({"cwidth c1$ 16": "REFUSED frame"}, True))
    out = _c2force64(src, "--func", "inhome64", "--force", "corder:h$<w$", "--force", "cwidth:h$=8", "--", "/GS-")
    check("c2force64 colours inhome64: h$ lives in a parameter home: corder and cwidth refused param",
          _colours64(out), {"corder h$ < w$": "REFUSED param", "cwidth h$ 8": "REFUSED param"})
    out = _c2force64(src, "--func", "gsbufc64", "--force", "cwidth:x$=16", "--", "/GS")
    check("c2force64 colours gsbufc64 /GS: refused gs", _colours64(out), {"cwidth x$ 16": "REFUSED gs"})
    # derive: the forced mixed64 / onechar64 as "the original", from the unforced source
    orig = _orig64(os.path.join(keep, "m", "forced", "colours64.obj"), "mixed64", os.path.join(keep, "orig_mixed64.txt"))
    wd = os.path.join(keep, "mixed64.c2force")
    out = _c2force64(src, "--func", "mixed64", "--asm-vs", orig, "--write-directives", wd, "--", "/GS-")
    m = _re.search(r"^# colour directives derived from the original .*: (.*)$", out, _re.M)
    check("c2force64 colours --asm-vs: mixed64's corder derived from the forced listing reproduces it (edits 0)",
          (m and m.group(1), bool(_re.search(r"^# forced against the original: edits 0 ", out, _re.M))),
          ("corder y$ < x$", True))
    out = _c2force64(src, "--func", "mixed64", "--directives", wd, "--asm-vs", orig, "--", "/GS-")
    check("c2force64 colours --directives: the written file gives the same forced listing",
          bool(_re.search(r"^# forced against the original: edits 0 ", out, _re.M)), True)
    orig = _orig64(os.path.join(keep, "c", "forced", "colours64.obj"), "onechar64", os.path.join(keep, "orig_onechar64.txt"))
    out = _c2force64(src, "--func", "onechar64", "--asm-vs", orig, "--", "/GS-")
    m = _re.search(r"^# colour directives derived from the original .*: (.*)$", out, _re.M)
    check("c2force64 colours --asm-vs: onechar64's cwidth derived from the forced listing reproduces it (edits 0)",
          (m and m.group(1), bool(_re.search(r"^# forced against the original: edits 0 ", out, _re.M))),
          ("cwidth c1$ 4", True))


def c2force64_retval_tests():
    """The return-value review on x64 (docs/c2/c2force.md "Return values"): tests/data/c2force/retval.c's void pick
    forced to pick_r's code (the same body returning a - b): rax left set at the ret is REVIEW (exit 7); pick_r
    against itself has nothing to review."""
    import tempfile as _tf
    src = os.path.join(HERE, "tests", "data", "c2force", "retval.c")
    keep = _tf.mkdtemp(prefix="c2force64_retval_")
    _c2force64(src, "--func", "pick_r", "--force", "reg:b$1=r8", "--keep", os.path.join(keep, "r"))
    orig = _orig64(os.path.join(keep, "r", "base", "retval.obj"), "pick_r", os.path.join(keep, "orig_pick_r.txt"))
    r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2force.py"), "--c2", "17.00", src, "--func", "pick",
                 "--asm-vs", orig, "--force", "reg:t131=rdx", "--force", "reg:a$1=rax", "--force", "reg:b$1=r8",
                 "--force", "reg:t132=rcx"], capture_output=True, text=True, cwd=HERE)
    out = r.stdout + r.stderr
    check("c2force64 return review: void pick forced to pick_r's code (edits 0) is REVIEW (exit 7), the line names rax",
          (bool(_re.search(r"^# forced against the original: edits 0 ", out, _re.M)), r.returncode,
           bool(_re.search(r"^# REVIEW: retail returns a value in rax; our source returns void", out, _re.M))),
          (True, 7, True))
    r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2force.py"), "--c2", "17.00", src, "--func", "pick_r",
                 "--asm-vs", orig, "--force", "reg:b$1=r8"], capture_output=True, text=True, cwd=HERE)
    check("c2force64 return review: pick_r (its rax is its return value) against itself: no REVIEW, exit 0",
          (r.returncode, "# REVIEW" in r.stdout, bool(_re.search(r"^# forced against the original: edits 0 ", r.stdout,
                                                                  _re.M))), (0, False, True))



def c2force64_partial_tests():
    """Partial covers (docs/c2/c2force.md "x64 partial covers"): partial64.cpp's p has no full cover (nine values take
    the callee-saved registers, p lives across the calls), so NColBestCoverage gives its region #1 rax over the part
    after them; `reg p#1 rdx` re-runs BestCoverage with rdx alone and takes that partial cover; a region c2 covers
    fully (c, r14d) refuses a partial one."""
    D = os.path.join(HERE, "tests", "data", "c2force")
    out = _c2force64(os.path.join(D, "partial64.cpp"), "--func", "pc2", "--force", "reg:p#1=rdx", "--force",
                     "reg:c=rcx", "--run", os.path.join(D, "partialdrv64.cpp"))
    check("c2force64 partial cover: p#1 (c2: rax, a partial cover) -> rdx applied as a partial cover (7 edits); c "
          "(a full cover) -> rcx refused interferes (c2 never takes a partial cover when a full one exists); run equal",
          (_dirs64(out), bool(_re.search(r"reg p#1 .*rax -> rdx; a partial cover", out)),
           bool(_re.search(r"forced listing against the unforced one: 7 edits", out)),
           bool(_re.search(r"outputs EQUAL", out))),
          ({"p#1=rdx": "applied", "c=rcx": "REFUSED interferes"}, True, True, True))


def c2force64_regarg_tests():
    """The register-argument review on x64 (docs/c2/c2force.md "Register arguments at a call"):
    tests/data/c2force/regarg.c's walk (hf(i)) forced to walk_r's code (hf2(i, s)): s moved into rdx, a slot our call
    does not pass, is REVIEW (exit 7); walk_r against itself has nothing to review (its rdx is hf2's argument)."""
    import json as _json, tempfile as _tf
    src = os.path.join(HERE, "tests", "data", "c2force", "regarg.c")
    keep = _tf.mkdtemp(prefix="c2force64_regarg_")
    _c2force64(src, "--func", "walk_r", "--force", "reg:s$1=rdx", "--keep", os.path.join(keep, "r"))
    orig = _orig64(os.path.join(keep, "r", "base", "regarg.obj"), "walk_r", os.path.join(keep, "orig_walk_r.txt"))
    r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2force.py"), "--c2", "17.00", src, "--func", "walk",
                 "--asm-vs", orig, "--json", os.path.join(keep, "walk.json")], capture_output=True, text=True, cwd=HERE)
    out = r.stdout + r.stderr
    try:
        j = _json.load(open(os.path.join(keep, "walk.json")))
    except (OSError, ValueError):
        j = {}
    check("c2force64 call review: walk (hf(i)) derived to walk_r's code (hf2(i, s), edits 0) is REVIEW (exit 7), the "
          "line names rdx; --json carries call_review",
          (bool(_re.search(r"^# forced against the original: edits 0 ", out, _re.M)), r.returncode,
           bool(_re.search(r"^# REVIEW: retail's call may pass a value in rdx; our source's callee takes nothing there "
                           r"\(call `hf` at", out, _re.M)), j.get("verdict"),
           any("in rdx" in x for x in (j.get("call_review") or {}).get("review") or [])),
          (True, 7, True, "REVIEW", True))
    r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2force.py"), "--c2", "17.00", src, "--func", "walk_r",
                 "--asm-vs", orig, "--force", "reg:s$1=rdx"], capture_output=True, text=True, cwd=HERE)
    check("c2force64 call review: walk_r (rdx is hf2's argument) against itself: no REVIEW, exit 0",
          (r.returncode, "# REVIEW" in r.stdout, bool(_re.search(r"^# forced against the original: edits 0 ", r.stdout,
                                                                  _re.M))), (0, False, True))


def c2force64_inline_tests():
    """Inline decisions on cl 17.00 x64 (docs/c2/c2force.md "Inline decisions", x64): tests/data/c2force/inline64.c,
    inlinedrv64.c; the x86 probe's questions (c2force_inline.py) plus il-path (a call-graph back edge)."""
    import json as _json, tempfile as _tf, capstone as _cs, pefile as _pe
    _sys.path.insert(0, os.path.join(HERE, "tools"))
    import c2force as C
    ip = C.c2trace.force_point("inline")
    pe = _pe.PE(C.c2trace.c2build.orig_c2(), fast_load=True)
    base, img = pe.OPTIONAL_HEADER.ImageBase, pe.get_memory_mapped_image()
    md = _cs.Cs(_cs.CS_ARCH_X86, _cs.CS_MODE_32)
    shp = lambda nm, ipx: C.inline_shape("inline_" + nm, {"inline": ipx, "sym": "@ShouldInlineCallTuple@32",
                                                           "want": "ShouldInlineCallTuple"}, int(ipx[nm], 16), md, img, base)
    check("c2force64 inline: hookchk's shape test passes 17.00's SICT (CANDIDATES in ecx, leaf +0x30, kind +0xc) and the "
          "node probe (`test ebx, ebx; je` before the cost model), and fails the x86 layout and a probe off the test "
          "(offline)",
          (shp("sict", ip), shp("nodeat", ip), len(shp("sict", dict(ip, layout=["28", "8"] + ip["layout"][2:]))),
           len(shp("nodeat", dict(ip, nodeat="1010bd2e")))), ([], [], 1, 1))
    src = os.path.join(HERE, "tests", "data", "c2force", "inline64.c")
    drv = os.path.join(HERE, "tests", "data", "c2force", "inlinedrv64.c")
    d = _tf.mkdtemp(prefix="c2force64_inline_")
    lines = ["inline two add1#2 no", "inline callbig big yes", "inline callal al yes", "inline deep inner yes",
             "inline callva va yes", "inline callfi fi no", "inline nest inner#2/add1 no", "inline even odd yes"]
    with open(os.path.join(d, "all.c2force"), "w") as f:
        f.writelines(x + "\n" for x in lines)
    out = _c2force64(src, "--func", "nest", "--directives", os.path.join(d, "all.c2force"), "--run", drv, "--keep",
                     os.path.join(d, "all"), "--write-directives", os.path.join(d, "all.out.c2force"))
    got = {}
    for m in _re.finditer(r"^  inline (\S+)\s+(yes|no)\s+(applied|same|REFUSED|not reached)\s*(.*)$", out, _re.M):
        w2 = _re.search(r"(?:^|: )(later|depth|il-path|budget|not a candidate)\b", m.group(4))
        got["%s %s" % (m.group(1), m.group(2))] = m.group(3) + (" " + w2.group(1) if m.group(3) == "REFUSED" and w2
                                                                else "")
    check("c2force64 inline: no on a site c2 inlines (add1#2 of two; the nested inner#2/add1; the __forceinline fi) "
          "applied, yes on a cost-model reject (big) applied; yes refused for c2's reasons: al later (_alloca), inner "
          "depth (inline_depth(0)), va not a candidate (varargs), odd il-path (the back edge even -> odd: odd is not "
          "compiled yet)",
          got, {"add1#2 no": "applied", "big yes": "applied", "al yes": "REFUSED later", "inner yes": "REFUSED depth",
                "va yes": "REFUSED not a candidate", "fi no": "applied", "inner#2/add1 no": "applied",
                "odd yes": "REFUSED il-path"})
    obj = os.path.join(d, "all", "forced", "inline64.obj")

    def calls(fn):
        g = C.obj_func64(obj, fn) if os.path.exists(obj) else None
        return sorted(C.rows_x64(g[2], g).callee.values()) if g else None
    check("c2force64 inline: the forced object: two calls add1 once (#1 still inlined), callbig no longer calls big, "
          "callfi calls fi, nest calls add1 once (the second inner's copy); the forced program runs EQUAL",
          (calls("two"), calls("callbig"), calls("callfi"), calls("nest"), bool(_re.search(r"outputs EQUAL", out))),
          (["add1"], [], ["fi"], ["add1"], True))
    wr = open(os.path.join(d, "all.out.c2force")).read() if os.path.exists(os.path.join(d, "all.out.c2force")) else ""
    check("c2force64 inline: --write-directives keeps the applied lines (first) and comments out the refused ones",
          ([x for x in wr.splitlines() if x and not x.startswith("#")],
           sorted(_re.findall(r"^# REFUSED: (inline \S+ \S+ yes)$", wr, _re.M))),
          (["inline two add1#2 no", "inline callbig big yes", "inline callfi fi no", "inline nest inner#2/add1 no"],
           ["inline callal al yes", "inline callva va yes", "inline deep inner yes", "inline even odd yes"]))
    # determinism: the worker threads number each function's sites on their own (per-thread state in the DLL)
    import x64check as _x
    objs = []
    for k in (1, 2):
        _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2force.py"), "--c2", "17.00", src, "--func", "nest",
                 "--directives", os.path.join(d, "all.c2force"), "--keep", os.path.join(d, "det%d" % k)],
                capture_output=True, text=True, cwd=HERE, env=dict(os.environ, CCACHE="0"))
        try:
            co = _x.Coff(os.path.join(d, "det%d" % k, "forced", "inline64.obj"))
            objs.append([bytes(s["data"]) for s in co.sections if s and s.get("name", "").startswith(".text")])
        except (OSError, ValueError, KeyError):
            objs.append(None)
    check("c2force64 inline: two uncached forced compiles of the same directive file give the same code",
          bool(objs[0]) and objs[0] == objs[1], True)
    # the derive: "originals" are forced compiles (two with add1#2 kept a call; callbig with big inlined)
    _c2force64(src, "--func", "two", "--force", "inline:add1#2=no", "--force", "inline:callbig,big=yes", "--keep",
               os.path.join(d, "o"))
    res = {}
    for fn in ("two", "callbig"):
        orig = _orig64(os.path.join(d, "o", "forced", "inline64.obj"), fn, os.path.join(d, fn + ".s"))
        wd = os.path.join(d, fn + ".c2force")
        r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2force.py"), "--c2", "17.00", src, "--func", fn,
                     "--asm-vs", orig, "--write-directives", wd, "--json", os.path.join(d, fn + ".json")],
                    capture_output=True, text=True, cwd=HERE)
        try:
            j = _json.load(open(os.path.join(d, fn + ".json")))
        except (OSError, ValueError):
            j = {}
        res[fn] = (r.returncode, j.get("verdict"), j.get("inline_lines"),
                   [x for x in (open(wd).read().splitlines() if os.path.exists(wd) else []) if x and not x.startswith("#")])
    check("c2force64 inline derive: from the original's listing alone, the line that makes two's second add1 a call "
          "(`no`, #k picks the site) and the one that inlines big into callbig (`yes`); MATCH (two's call review reads "
          "the compile with only the inline lines forced: rdx at the add1 call is an inlined temporary's, not REVIEW)",
          res, {"two": (0, "MATCH", ["inline two add1#2 no"], ["inline two add1#2 no"]),
                "callbig": (0, "MATCH", ["inline callbig big#1 yes"], ["inline callbig big#1 yes"])})


if X64:
    c2force64_inline_tests()
    c2force64_tests()
    c2force64_slot_tests()
    c2force64_colour_tests()
    c2force64_retval_tests()
    c2force64_regarg_tests()
    c2force64_partial_tests()
