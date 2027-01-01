# c2force `prio FUNC VAR[#k] first|last|before:OTHER|after:OTHER|N` (docs/c2/c2force.md "Pop order"): the order Color
# pops webs, set as SpillObvious looks at each web (the spill point), on 13.10.3052, 13.10.3077, 14.00 and 15.00.
# tests/data/c2force/prio.c (f: int class; fx: XMM class), prio_reach.c (a source whose stock compile is the forced f),
# priodrv.c (the forced programs print what the unforced ones print).
import re as _re, subprocess as _sp, sys as _sys, tempfile as _tf


def _c2pr(*args):
    r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2force.py")] + list(args), capture_output=True,
                text=True, cwd=HERE)
    if VERBOSE:
        print(r.stdout[-3000:], r.stderr[-2000:])
    return r.stdout + r.stderr


def _prx(out):
    """{VAR=MODE: outcome word} from c2force's prio lines."""
    return {"%s=%s" % (m.group(1), m.group(2)): m.group(3) for m in _re.finditer(
        r"^  prio (\S+)\s+(\S+)\s+(applied|REFUSED|not reached)", out, _re.M)}


def _listing(keep, sub, stem, func):
    _sys.path.insert(0, os.path.join(HERE, "tools"))
    import tsweep as _ts
    return _ts.listing_instrs(os.path.join(keep, sub, stem + ".asm"), func)


def _orig_of(keep, stem, func, path):
    """A forced object's function as an --asm-vs listing (capstone, up to its ret)."""
    import capstone as _cs
    _sys.path.insert(0, os.path.join(HERE, "tools"))
    import coff as _coff
    secs, syms, _ = _coff.parse_coff(os.path.join(keep, "forced", stem + ".obj"))
    si, off = syms[func]
    md = _cs.Cs(_cs.CS_ARCH_X86, _cs.CS_MODE_32)
    with open(path, "w") as f:
        for i in md.disasm(secs[si]["data"][off:], off):
            f.write("%08x %s %s\n" % (i.address, i.mnemonic, i.op_str))
            if i.mnemonic == "ret":
                break
    return path


def c2force_prio_tests():
    sp = ((_c2b.get("force") or {}).get("spill") if _c2b.table() is not None else
          __import__("c2trace").FORCE14.get("spill"))
    if lacking("regs") or X64 or ARCH:
        skip("c2force prio (7 checks)", lacking("regs") or "x86 only")
        return
    if not sp:
        skip("c2force prio (7 checks)", "no spill point in this build's table")
        return
    _sys.path.insert(0, os.path.join(HERE, "tools"))
    import tsweep as _ts
    D = os.path.join(HERE, "tests", "data", "c2force")
    src, reach, drv = os.path.join(D, "prio.c"), os.path.join(D, "prio_reach.c"), os.path.join(D, "priodrv.c")
    sse = ["--", "/O2", "/arch:SSE2"]
    eq = lambda o: bool(_re.search(r"outputs EQUAL", o))
    # (a) the reached state: f forced with v before w is prio_reach.c's stock code, byte for byte
    k1, k2 = _tf.mkdtemp(prefix="c2force_prio1_"), _tf.mkdtemp(prefix="c2force_prio2_")
    out = _c2pr(src, "--func", "f", "--force", "prio:v=before:w", "--run", drv, "--keep", k1, *sse)
    _c2pr(reach, "--func", "f", "--force", "prio:zz=first", "--keep", k2, *sse)
    L1, L0, R = _listing(k1, "forced", "prio", "_f"), _listing(k1, "base", "prio", "_f"), _listing(k2, "base",
                                                                                                    "prio_reach", "_f")
    check("c2force prio f: v before w applied (pop 2 -> 1, edi -> esi); the forced code is prio_reach.c's stock code "
          "(bdiff 0, the same count), which the unforced f is not; run equal",
          (_prx(out), bool(_re.search(r"prio v .*pop 2 -> pop 1; registers edi -> esi", out)), len(L1) == len(R),
           _ts.bdiff(L1, R), _ts.bdiff(L0, R) > 0, eq(out)),
          ({"v=before:w": "applied"}, True, True, 0, True, True))
    # the other spellings of the same order, the order c2 already has, and the refusals
    out = _c2pr(src, "--func", "f", "--force", "prio:w=after:v", "--keep", k1, *sse)
    Lb = _listing(k1, "forced", "prio", "_f")
    out2 = _c2pr(src, "--func", "f", "--force", "prio:v=first", "--force", "prio:w=before:v", "--force",
                 "prio:v=before:zz", "--force", "prio:zz=first", *sse)
    check("c2force prio f: w after v gives the same code; v first applied, w before v the unforced order (applied, "
          "c2's own); before an unknown name refused (no pop to compare); zz not reached",
          (_prx(out), _ts.bdiff(Lb, R), _prx(out2)),
          ({"w=after:v": "applied"}, 0, {"v=first": "applied", "w=before:v": "applied", "v=before:zz": "REFUSED",
                                         "zz=first": "not reached"}))
    # XMM class (6): fx's two doubles; another class is another list (no /arch:SSE2 on VC7.0: skipped)
    if lacking("sse2"):
        skip("c2force prio fx (XMM class, 2 checks)", lacking("sse2"))
    else:
        out = _c2pr(src, "--func", "fx", "--force", "prio:local8=before:local10", "--force", "prio:o=before:local8",
                    "--run", drv, *sse)
        check("c2force prio fx (XMM class): local8 before local10 applied (xmm1 -> xmm0); o (int) before local8 "
              "refused (another class's list); run equal",
              (_prx(out), bool(_re.search(r"prio local8 .*registers xmm1 -> xmm0", out)),
               bool(_re.search(r"prio o .*REFUSED .*each class has its own list", out)), eq(out)),
              ({"local8=before:local10": "applied", "o=before:local8": "REFUSED"}, True, True, True))
        out = _c2pr(src, "--func", "fx", "--force", "prio:param7=first", "--force", "prio:local10=last", "--run", drv,
                    *sse)
        check("c2force prio fx: param7 first (pop 5 -> 1, xmm0) and local10 last applied; run equal",
              (_prx(out), bool(_re.search(r"prio param7 .*pop 5 -> pop 1; registers xmm4 -> xmm0", out)), eq(out)),
              ({"param7=first": "applied", "local10=last": "applied"}, True, True))
    # a split that follows from the pop order: 15.00 cuts sp's n twice before its pop (pieces costed in passes 2, 3);
    # popped first it is one web of pass 1 (the other builds colour it whole either way)
    d0 = _tf.mkdtemp(prefix="c2force_prio0_")
    cf0 = os.path.join(d0, "n.c2force")
    open(cf0, "w").write("prio _sp n first\n")

    def _passes(force):
        r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2trace.py"), "regs", src, "--func", "sp", "--why",
                     "n"], capture_output=True, text=True, cwd=HERE,
                    env=dict(os.environ, **({"C2FORCE": cf0} if force else {})))
        return [int(x) for x in _re.findall(r"^\s+n: Spillcosts pass (\d+) prio", r.stdout, _re.M)]
    p0, p1 = _passes(False), _passes(True)
    check("c2force prio sp: n popped first is coloured whole in pass 1 (15.00: unforced it is cut before its pop and "
          "coloured as a pass-3 piece; 13.10, 14.00: whole either way)",
          (p1, p0 == [1, 2, 3] if _c2b.name().startswith("15.00") else p0 == [1]), ([1], True))
    # the file form and #k
    d = _tf.mkdtemp(prefix="c2force_prio3_")
    cf = os.path.join(d, "f.c2force")
    open(cf, "w").write("prio _f v#1 before:w\nprio _f w#2 last\n")
    out = _c2pr(src, "--func", "f", "--directives", cf, *sse)
    check("c2force prio --directives: `prio _f v#1 before:w` applied; w#2 not reached (w has one web)",
          (_prx(out), bool(_re.search(r"prio w#2 .*not reached: w has 1 row", out))),
          ({"v#1=before:w": "applied", "w#2=last": "not reached"}, True))
    # (c) the derive finds the order from bytes: the forced f as the original
    k4 = _tf.mkdtemp(prefix="c2force_prio4_")
    _c2pr(src, "--func", "f", "--force", "prio:v=before:w", "--keep", k4, *sse)
    orig = _orig_of(k4, "prio", "_f", os.path.join(d, "orig_f.s"))
    out = _c2pr(src, "--func", "f", "--asm-vs", orig, "--derive", "reg,prio", *sse)
    check("c2force prio --derive reg,prio: the forced f as the original: regmap's two reg lines, then `prio _f v "
          "before:w` in place of v's (w's then c2's own choice, left out): bdiff 0 with one pop order",
          (_re.findall(r"^#   (prio \S+ \S+ \S+)   \(in place of", out, _re.M),
           bool(_re.search(r"left out: reg _f w edi", out)), bool(_re.search(r"forced bdiff 0 rdiff 0$", out, _re.M)),
           bool(_re.search(r"with these priorities forced", out))),
          (["prio _f v before:w"], True, True, True))
    # the default derive (prio is a default kind, under its guard): MATCH with the prio line, no second run
    jf = os.path.join(d, "g.json")
    out = _c2pr(src, "--func", "f", "--asm-vs", orig, "--json", jf, *sse)
    import json as _json
    g = _json.load(open(jf)).get("prio_guard") or {}
    check("c2force prio: the default derive ends MATCH with the prio line; the prio guard has nothing to compare",
          (bool(_re.search(r"^  prio v\s+before:w\s+applied", out, _re.M)), bool(_re.search(r"verdict: MATCH", out)),
           g.get("kept"), g.get("twin")),
          (True, True, "prio", None))
    # the guard's second run: an original one instruction away (a `cld` before the ret) ends STUCK with the prio line
    # kept, so the same run without prio is made; it ends no closer, and the prio run stands
    lines = open(orig).read().splitlines()
    lines.insert(len(lines) - 1, lines[-1].split()[0] + " cld")
    bad = os.path.join(d, "orig_cld.s")
    open(bad, "w").write("\n".join(lines) + "\n")
    kb = _tf.mkdtemp(prefix="c2force_prio5_")
    out = _c2pr(src, "--func", "f", "--asm-vs", bad, "--json", jf, "--keep", kb, "--slim", *sse)
    g = _json.load(open(jf)).get("prio_guard") or {}
    logs = sorted(os.path.relpath(os.path.join(r_, f), kb) for r_, _ds, fs in os.walk(kb) for f in fs
                  if f == "c2trace.log")
    check("c2force prio guard: STUCK with a prio line -> the no-prio run (KEEP/noprio), no closer: the prio run "
          "stands; --slim: only base/ and forced/ (of each run) keep a trace log",
          (bool(_re.search(r"# prio guard: without prio bdiff 1 rdiff \d+ \(exit 5\): the prio run's result stands",
                           out)), g.get("kept"), (g.get("twin") or {}).get("verdict"), logs),
          (True, "prio", "STUCK", [os.path.join("base", "c2trace.log"), os.path.join("forced", "c2trace.log"), os.path.join("noprio", "base", "c2trace.log"),
                                   os.path.join("noprio", "forced", "c2trace.log")]))
    # killed during the no-prio run (an outside time limit): --json already holds the prio run's record
    import signal as _sig
    jk = os.path.join(d, "k.json")
    if os.path.exists(jk):
        os.remove(jk)
    p = _sp.Popen([_sys.executable, os.path.join(HERE, "tools", "c2force.py"), src, "--func", "f", "--asm-vs", bad,
                   "--json", jk, "--keep", _tf.mkdtemp(prefix="c2force_prio7_")] + list(sse), stdout=_sp.PIPE,
                  stderr=_sp.STDOUT, text=True, cwd=HERE, start_new_session=True)
    seen = False
    try:
        for x in p.stdout:
            if x.startswith("# prio guard: the prio run's result is in "):
                seen = True
                break
    finally:
        if os.name == "nt":
            _sp.run(["taskkill", "/T", "/F", "/PID", str(p.pid)], capture_output=True)
        else:
            try:
                os.killpg(p.pid, _sig.SIGKILL)
            except ProcessLookupError:
                pass
        p.stdout.close()
        p.wait()
    k = _json.load(open(jk)) if os.path.exists(jk) else {}
    check("c2force prio guard: killed during the no-prio run, --json holds the prio run's STUCK record (twin "
          "running)", (seen, k.get("verdict"), k.get("bdiff"), k.get("exit"), (k.get("prio_guard") or {}).get("twin")),
          (True, "STUCK", 1, 5, "running"))
    # a disk under the free-space floor: no compile, `# ERROR disk full`, exit 28
    r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2force.py"), src, "--func", "f", "--keep",
                 _tf.mkdtemp(prefix="c2force_prio6_")] + sse, capture_output=True, text=True, cwd=HERE,
                env=dict(os.environ, C2_MIN_FREE_GB="1e9"))
    check("c2trace disk guard: C2_MIN_FREE_GB above the free space stops the compile (# ERROR disk full, exit 28)",
          (r.returncode, "# ERROR disk full" in r.stdout), (28, True))

c2force_prio_tests()
