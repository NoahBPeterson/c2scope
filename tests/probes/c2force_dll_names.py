# c2trace.dll's directive reading (audit B3 and B4, 2026-11-30): `VAR#k` counts every sighting whatever the line order,
# and FUNC names up to 4096 characters, the front end's own limit, reach the function (the parsers read 255, then 1023,
# before). Traced compiles of
# tests/data/c2force/force.c (twowebs: i has two webs) and tests/data/c2force/longname.cpp (the same body in a template
# member whose decorated name is 279 characters), with the directive file given straight to the DLL (env C2FORCE), so
# the log shows what the DLL itself did with each line.
import re as _re, subprocess as _sp, sys as _sys


def _forced(src, lines, func=None, flags=("/O2",)):
    """(c2trace.log text, listing text) of one traced compile of src with these directive lines."""
    d = tempfile.mkdtemp(prefix="c2force_names_")
    dfile = os.path.join(d, "d.c2force")
    open(dfile, "w").write("".join(l + "\n" for l in lines))
    keep = os.path.join(d, "keep")
    args = [_sys.executable, os.path.join(HERE, "tools", "c2trace.py"), "--keep", keep, src]
    if func:
        args += ["--func", func]
    r = _sp.run(args + ["--"] + list(flags), capture_output=True, text=True, cwd=HERE,
                env=dict(os.environ, C2FORCE=dfile))
    if VERBOSE:
        print(r.stdout[-2000:], r.stderr[-2000:])
    read = lambda n: open(os.path.join(keep, n), errors="replace").read() if os.path.exists(os.path.join(keep, n)) else ""
    asm = os.path.splitext(os.path.basename(src))[0] + ".asm"
    return read("c2trace.log"), read(asm)


def _verdicts(log):
    """{line n: [(verdict, #k sighting)]} of the DLL's `# c2force N applied|same|refused ... #K` lines."""
    out = {}
    for m in _re.finditer(r"^# c2force (\d+) (applied|same|refused|bad)\b(?:.* #(\d+) )?", log, _re.M):
        out.setdefault(int(m.group(1)), []).append((m.group(2), int(m.group(3)) if m.group(3) else None))
    return out


def _code(listing):
    """The listing's instruction lines (no title, no blank lines): equal for equal code."""
    return [l for l in listing.splitlines() if l.strip() and not l.startswith(("; Listing", "\tTITLE", "TITLE"))]


def c2force_dll_names_tests():
    if lacking("regs") or X64 or ARCH:
        skip("c2force DLL names: #k order, long FUNC (6 checks)", lacking("regs") or "x86 Color only")
        return
    if not (_c2b.get("force") if _c2b.table() is not None else True):
        skip("c2force DLL names: #k order, long FUNC (6 checks)", "no decision point in this build's table")
        return
    force = os.path.join(HERE, "tests", "data", "c2force", "force.c")
    w = "s" if c2build.name() == "12.00.8966" else "i"      # the variable with two webs (12.00: i has one, s two)
    # B3: i#1 and i#2 each reach their own web in either line order (before, `i#1` first left `i#2` not reached)
    a, la = _forced(force, ["reg _twowebs %s#1 edi" % w, "reg _twowebs %s#2 edi" % w], func="twowebs")
    b, lb = _forced(force, ["reg _twowebs %s#2 edi" % w, "reg _twowebs %s#1 edi" % w], func="twowebs")
    check("c2force DLL #k: i#1 then i#2: each applied on its own sighting (#1, #2)",
          _verdicts(a), {0: [("applied", 1)], 1: [("applied", 2)]})
    check("c2force DLL #k: i#2 then i#1: the same webs, the same code",
          (_verdicts(b), _code(la) == _code(lb) and bool(_code(la))), ({0: [("applied", 2)], 1: [("applied", 1)]}, True))
    # #k beats a plain line of the same name, in either order (FPICKS): `i edi` takes every sighting but the one an
    # `i#2` line names (before, the first line that fit decided: `i edi` first left `i#2 esi` never applied)
    c, lc = _forced(force, ["reg _twowebs %s edi" % w, "reg _twowebs %s#2 esi" % w], func="twowebs")
    d, ld = _forced(force, ["reg _twowebs %s#2 esi" % w, "reg _twowebs %s edi" % w], func="twowebs")
    ks = lambda v: {n: [k for _w, k in x] for n, x in v.items()}
    check("c2force DLL #k: `i edi` with `i#2 esi`, either order: the #2 line takes the second sighting, the plain "
          "line the first; the same code",
          (ks(_verdicts(c)), ks(_verdicts(d)), _code(lc) == _code(ld) and bool(_code(lc))),
          ({0: [1], 1: [2]}, {0: [2], 1: [1]}, True))
    # a VAR over 255 characters is one bad line (c2force.py VAR_MAX: the same limit; it stops on such a line first)
    log, _l = _forced(force, ["reg _twowebs %s edi" % ("v" * 256), "reg _twowebs %s#1 edi" % w], func="twowebs")
    import c2force as _cf
    try:
        _cf.name_limits("x", "reg _twowebs %s edi" % ("v" * 256))
        py = None
    except SystemExit as e:
        py = "VAR of 256 characters" in str(e.code)
    try:                                 # layout's ORDER is not a VAR (lyload reads it whole): accepted by the same check
        _cf.name_limits("x", "layout _twowebs " + ",".join(str(i) for i in range(100)))
        ly = True
    except SystemExit:
        ly = False
    check("c2force DLL VAR: one over 255 characters is `bad`, the next line still applies; c2force.py refuses it too, "
          "and takes a long layout ORDER",
          (bool(_re.search(r"^# c2force 0 bad \(a VAR longer than 255 characters\)$", log, _re.M)),
           [k for _w, k in _verdicts(log).get(1, [])], py, _cf.FUNC_MAX, _cf.VAR_MAX, ly),
          (True, [1], True, 4096, 255, True))
    # B4: a 279-character FUNC applies; a 1,600-character one too; one over 4096 is one bad line (not a FUNC cut short whose rest is read as VAR)
    longsrc = os.path.join(HERE, "tests", "data", "c2force", "longname.cpp")
    _log, lst = _forced(longsrc, ["reg _nothing x eax"], flags=("/O2", "/TP"))
    m = _re.search(r"^(\?twowebs@\S+) PROC", lst, _re.M)
    name = m.group(1) if m else "?"
    log, _l = _forced(longsrc, ["reg %s %s#1 edi" % (name, w), "reg %s %s#2 edi" % (name, w)], flags=("/O2", "/TP"))
    check("c2force DLL FUNC: a 279-character name read whole and applied (i#1, i#2)",
          (len(name), _verdicts(log)), (279, {0: [("applied", 1)], 1: [("applied", 2)]}))
    # MSVC-2012-Decomp 0x101cddb0: a std::map member's name of over 1,023 characters (refused before)
    d = tempfile.mkdtemp(prefix="c2force_names_")
    big = os.path.join(d, "big.cpp")
    pad = "Pad" * 145
    t = open(longsrc).read()
    for k in ("One", "Two", "Three"):
        t = t.replace("Number%sForThe" % k, "Number%s%sForThe" % (k, pad))
    open(big, "w").write(t)
    _log, lst = _forced(big, ["reg _nothing x eax"], flags=("/O2", "/TP"))
    m = _re.search(r"^(\?twowebs@\S+) PROC", lst, _re.M)
    bname = m.group(1) if m else "?"
    log, _l = _forced(big, ["reg %s %s#1 edi" % (bname, w), "reg %s %s#2 edi" % (bname[:-1] + "Y", w)], flags=("/O2", "/TP"))
    check("c2force DLL FUNC: a name of over 1,023 characters applied; one that differs in the last character is another",
          (len(bname) > 1500, _verdicts(log).get(0), "applied" in str(_verdicts(log).get(1))), (True, [("applied", 1)], False))
    log, _l = _forced(longsrc, ["reg ?%s i edi" % ("x" * 4096), "reg %s %s#1 edi" % (name, w)], flags=("/O2", "/TP"))
    check("c2force DLL FUNC: one over 4096 characters is `bad`, and the next line still applies",
          (bool(_re.search(r"^# c2force 0 bad \(FUNC longer than 4096 characters\)$", log, _re.M)),
           _verdicts(log).get(1)), (True, [("applied", 1)]))
    # the trace's own `$` strings carry the whole name (they were cut at 79): c2force --func twowebs names the function
    # by its 279 characters and applies (before: "is cut to 79 characters in the trace", exit)
    r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2force.py"), longsrc, "--func", "twowebs", "--force",
                 "reg:%s=edi" % w, "--", "/TP"], capture_output=True, text=True, cwd=HERE)
    check("c2force on a 279-character name: the trace logs it whole, the directives name it, both webs of i applied",
          (r.returncode, r.stdout.startswith(name + "  c2 ") or ("\n" + name + "  c2 ") in r.stdout,
           len(_re.findall(r"^  reg %s\s+edi\s+applied" % w, r.stdout, _re.M))), (0, True, 2))
    # the trace config's `func` filter takes the whole name too (`=NAME`: whole name parts; cut at 255 it matched none)
    log, _l = _forced(longsrc, [], func="=" + name, flags=("/O2", "/TP"))
    check("c2force DLL FUNC: a `func =NAME` filter of 279 characters logs that function's events",
          ("# func 1" in log, any(l.startswith("E ") for l in log.splitlines())), (True, True))


c2force_dll_names_tests()
