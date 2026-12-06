# c2force's pair trials (--pairs N; docs/c2/c2force.md "Pair trials"): every derive search is greedy (one move at a
# time on top of the kept ones, after an all-at-once trial where it has one), so two moves that only help together
# were found only when the all-at-once trial worked. pair_stage tries the moves a search did not keep in pairs, and a
# move refused `interferes` with the move of the value holding its register (a swap). Offline checks of pair_stage
# with stubbed trials; compiled checks on tests/data/c2force/pairs.c (x86: a wrong line spoils the all-at-once set,
# drop_worse leaves the kind out; a line refused interferes) and pairs64.cpp (17.00: a refused move and its holder).
import json as _json, re as _re, subprocess as _sp, sys as _sys, tempfile as _tf


def _pc2f(*args):
    """(exit status, stdout + stderr) of tools/c2force.py."""
    r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2force.py")] + list(args), capture_output=True,
                text=True, cwd=HERE)
    if VERBOSE:
        print(r.stdout[-3000:], r.stderr[-2000:])
    return r.returncode, r.stdout + r.stderr


def _pjson(path):
    try:
        return _json.load(open(path))
    except (OSError, ValueError):
        return {}


def _porig(obj, sym, path):
    """A compiled object's function as an --asm-vs listing (x86: capstone up to its ret)."""
    import capstone as _cs
    import coff as _coff
    secs, syms, _ = _coff.parse_coff(obj)
    si, off = syms[sym]
    md = _cs.Cs(_cs.CS_ARCH_X86, _cs.CS_MODE_32)
    with open(path, "w") as f:
        for i in md.disasm(secs[si]["data"][off:], off):
            f.write("%08x %s %s\n" % (i.address, i.mnemonic, i.op_str))
            if i.mnemonic == "ret":
                break
    return path


def _porig64(obj, fn, path):
    """An x64 object's function as an --asm-vs listing (x64check)."""
    import x64check as _x
    co = _x.Coff(obj)
    f = next(x for x in co.functions() if x["name"] == fn)
    sec = co.sections[f["section"]]["data"]
    nxt = [x["value"] for x in co.functions() if x["section"] == f["section"] and x["value"] > f["value"]]
    with open(path, "w") as fo:
        fo.writelines("  %s  %s\n" % r for r in _x.listing(sec[f["value"]:min(nxt) if nxt else len(sec)], 0))
    return path


def c2force_pairs_offline_tests():
    import c2force as C
    saved = (list(C.PAIRS), dict(C.PAIRSTAT), C.DEADLINE[0], C.progress)
    C.progress = lambda what: None
    try:
        C.set_pairs(6)
        said = []

        def stub(table, refused=(), order=None):
            """trial(units) from a score table {frozenset(units): bdiff}; a unit in `refused` never applies."""
            def trial(units):
                if order is not None:
                    order.append(tuple(units))
                return (table.get(frozenset(units), 20), 0), lambda u: u not in refused
            return trial
        # (1) two moves that only help together: A alone worse, B refused alone, C worse; A + B the original
        tab = {frozenset("A"): 12, frozenset("B"): 10, frozenset("C"): 11, frozenset("AB"): 0, frozenset("AC"): 14,
               frozenset("BC"): 13}
        kept, best = C.pair_stage("t", ["A", "B", "C"], (10, 0), stub(tab), say=said.append)
        check("c2force pair_stage: two moves each worse alone, the original together: the pair is kept (offline)",
              (kept, best, any(x.startswith("# pair kept (t): A + B (bdiff 10 rdiff 0 -> bdiff 0 rdiff 0)")
                               for x in said)), (["A", "B"], (0, 0), True))
        # (1b) units that hold a list (drop_worse's order directives: (FUNC, R, [chain])) are memoised too
        oa, ob = ("F", 1, [3, 5]), ("F", 4, [8, 7])
        kept1b, _ = C.pair_stage("t", [oa, ob], (10, 0),
                                 lambda units: ((0, 0) if len(units) == 2 else (12, 0), lambda u: True),
                                 say=lambda x: None)
        check("c2force pair_stage: order units (a chain is a list) are tried and kept (offline)", kept1b, [oa, ob])
        # (2) --pairs 0: nothing tried
        C.set_pairs(0)
        n0 = []
        kept0 = C.pair_stage("t", ["A", "B", "C"], (10, 0), stub(tab, order=n0), say=said.append)
        C.set_pairs(6)
        check("c2force pair_stage: --pairs 0 tries nothing (offline)", (kept0, n0), (([], (10, 0)), []))
        # (3) a pair that comes closer only with a line refused is not kept
        kept3, _ = C.pair_stage("t", ["A", "B"], (10, 0), stub(tab, refused={"B"}), say=lambda x: None)
        check("c2force pair_stage: a pair with a refused line is not kept (offline)", kept3, [])
        # (4) one of the pair alone as close: that one only, with the note
        said4 = []
        tab4 = {**tab, frozenset("A"): 0}
        kept4, best4 = C.pair_stage("t", ["B", "A"], (10, 0), stub(tab4), say=said4.append)
        check("c2force pair_stage: a pair one of whose moves alone is as close keeps that one (offline)",
              (kept4, best4, any("this one alone is as close" in x for x in said4)), (["A"], (0, 0), True))
        # (5) the partner pairs (a refused move with its register's holder) first; the cap; the --json count
        order = []
        C.set_pairs(6)
        C.pair_stage("t", list("ABCDEF"), (10, 0), stub({}, order=order), say=lambda x: None,
                     partners=[("X", "H")], cap=3)
        check("c2force pair_stage: the holder pairs first, then the ranked pairs, at most `cap` trials; PAIRSTAT "
              "counts them (offline)", (order, C.PAIRSTAT["tried"], C.JSON.get("pairs", {}).get("tried")),
              ([("X", "H"), ("A", "B"), ("A", "C")], 3, 3))
        # (6) past the --budget deadline: no trial, the skip noted
        C.DEADLINE[0] = 1.0
        order6 = []
        import io, contextlib
        with contextlib.redirect_stdout(io.StringIO()) as buf:
            C.pair_stage("t", ["A", "B"], (10, 0), stub(tab, order=order6), say=lambda x: None)
        C.DEADLINE[0] = None
        check("c2force pair_stage: past the --budget deadline no pair is compiled (offline)",
              (order6, "the rest of the pair trials (t)" in buf.getvalue()), ([], True))
        # (7) did_apply / dll_order: a line's DLL number (reg lines first) and its outcome in a log
        log = ("# c2force 0 applied _f x web 1 gr 2 #1 esi -> ebx avail eax,ebx\n"
               "# c2force 1 same _f y web 3 gr 4 #1 edi avail edi\n"
               "# c2force 2 refused _f z web 5 gr 6 #1 ebx want esi avail ebx fl5 0: interferes (x holds it)\n"
               "# c2force 3 applied _f r 0 lex 4 < 2\n")
        check("c2force did_apply: applied and c2's own choice hold, refused and not reached do not; reg lines first "
              "(offline)", ([C.did_apply(log, i) for i in range(5)], C.did_apply(log, 1, same=False),
                            C.dll_order(["order _f 0 4 < 2", "reg _f x ebx"])),
              ([True, True, False, True, False], False, ["reg _f x ebx", "order _f 0 4 < 2"]))
    finally:
        C.PAIRS[:] = saved[0]
        C.PAIRSTAT.clear()
        C.PAIRSTAT.update(saved[1])
        C.DEADLINE[0] = saved[2]
        C.progress = saved[3]


c2force_pairs_offline_tests()


def _stock_regs(src, func, flags):
    """{var: register} of the unforced compile (c2trace.py regs)."""
    r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2trace.py"), "regs", src, "--func", func, "--"] + flags,
                capture_output=True, text=True, cwd=HERE)
    return dict(_re.findall(r"^\s+\d+\s+(\w+)\s+\w+\s+-?\d+\s+-?\d+\s+-?\d+\s+-?\d+\s+(e[a-d]x|e[sd]i|ebp)\b", r.stdout,
                            _re.M))


def c2force_pairs_tests():
    """x86: (1) a set with two lines that trade registers and a third, wrong one is worse than none, so drop_worse
    leaves the kind out (STUCK with --pairs 0); the pair trials put the trade back (MATCH). (2) a given line refused
    `interferes` (its register's holder coloured first) is completed by the holder's move (MATCH; STUCK without)."""
    if lacking("regs") or X64 or ARCH:
        skip("c2force pair trials (x86, 4 compiled checks)", lacking("regs") or "x86 only")
        return
    if c2build.table() is not None and "force" not in c2build.table():
        skip("c2force pair trials (x86, 4 compiled checks)", "no c2force table for this build (13.00.9044)")
        return
    src = os.path.join(HERE, "tests", "data", "c2force", "pairs.c")
    fl = ["/O2", "/TC"]
    st = _stock_regs(src, "trade", fl)
    x, y, w = st.get("x"), st.get("y"), st.get("w")
    cs = ["ebx", "esi", "edi", "ebp"]
    if not (x in cs and y in cs and w in cs and len({x, y, w}) == 3):
        skip("c2force pair trials (x86, 4 compiled checks)", "trade's x, y, w are not three callee-saved registers "
             "on this build (%s)" % st)
        return
    d = _tf.mkdtemp(prefix="c2force_pairs_")
    rc, out = _pc2f(src, "--func", "trade", "--force", "reg:x=%s" % y, "--force", "reg:y=%s" % x, "--keep",
                    os.path.join(d, "o"), "--", *fl)
    orig = _porig(os.path.join(d, "o", "forced", "pairs.obj"), "_trade", os.path.join(d, "trade.s"))
    wrong = next(r for r in cs if r not in (x, y, w))
    f1 = os.path.join(d, "t1.c2force")
    with open(f1, "w") as f:
        f.write("reg _trade x %s\nreg _trade y %s\nreg _trade w %s\n" % (y, x, wrong))
    res = {}
    for p in ("0", "6"):
        rc, out = _pc2f(src, "--func", "trade", "--asm-vs", orig, "--directives", f1, "--derive", "reg", "--revise",
                        "--pairs", p, "--json", os.path.join(d, "t1_%s.json" % p), "--", *fl)
        res[p] = (rc, _pjson(os.path.join(d, "t1_%s.json" % p)), out)
    if "dropped  reg _trade w %s" % wrong not in res["0"][2]:
        skip("c2force pair trials: a wrong line spoils the set (2 compiled checks)", "the set with the wrong w line "
             "is not worse than none on this build: drop_worse keeps the kind")
    else:
        check("c2force pair trials: the kind left out for a wrong line (--pairs 0: STUCK); the pair trials put the "
              "trade back (MATCH, `# pair kept`)",
              (res["0"][1].get("verdict"), res["6"][1].get("verdict"), res["6"][0],
               "# pair kept (the derived reg lines left out): reg _trade x %s" % y in res["6"][2]),
              ("STUCK", "MATCH", 0, True))
        pj = res["6"][1].get("pairs") or {}
        check("c2force pair trials: --json pairs (n, trials, the kept lines); --pairs 0 tries none",
              (pj.get("n"), pj.get("tried", 0) > 0, "reg _trade x %s" % y in (pj.get("kept") or []),
               (res["0"][1].get("pairs") or {}).get("tried")), (6, True, True, 0))
    # (2) the line refused interferes: whichever of the trade's lines is coloured after the other
    one = None
    for v, r in (("y", x), ("x", y)):
        rc, out = _pc2f(src, "--func", "trade", "--force", "reg:%s=%s" % (v, r), "--", *fl)
        if _re.search(r"^  reg %s\s+%s\s+REFUSED .*interferes" % (v, r), out, _re.M):
            one = (v, r)
            break
    if one is None:
        skip("c2force pair trials: the holder's move (2 compiled checks)", "neither trade line is refused "
             "interferes alone on this build")
        return
    f2 = os.path.join(d, "t2.c2force")
    with open(f2, "w") as f:
        f.write("reg _trade %s %s\n" % one)
    other = "x" if one[0] == "y" else "y"
    res = {}
    for p in ("0", "6"):
        # --derive scratch: only the given line is judged (--revise), no reg line is derived beside it
        rc, out = _pc2f(src, "--func", "trade", "--asm-vs", orig, "--directives", f2, "--derive", "scratch",
                        "--revise", "--pairs", p, "--json", os.path.join(d, "t2_%s.json" % p), "--write-directives",
                        os.path.join(d, "t2_%s.out" % p), "--", *fl)
        res[p] = (rc, _pjson(os.path.join(d, "t2_%s.json" % p)), out)
    wrote = open(os.path.join(d, "t2_6.out")).read() if os.path.exists(os.path.join(d, "t2_6.out")) else ""
    check("c2force pair trials: a line refused interferes and the move of its register's holder (a swap): STUCK "
          "with --pairs 0, MATCH with the holder's line written",
          (res["0"][1].get("verdict"), res["6"][1].get("verdict"),
           "1 of them a refused move with its register's holder" in res["6"][2],
           bool(_re.search(r"^reg _trade %s %s$" % (other, st.get(one[0])), wrote, _re.M))),
          ("STUCK", "MATCH", True, True))


def c2force_pairs64_tests():
    """17.00: the original is trade64 with c$1 and z$1 forced. Its register map proposes only w$1 -> rdi, refused
    alone (z$1 holds edi), so the greedy search derives nothing; the pair stage tries it with z$1's move to the
    register w$1 kept (rsi), z$1 alone is as close, and the next greedy step finds c$1 -> rbp: edits 0."""
    src = os.path.join(HERE, "tests", "data", "c2force", "pairs64.cpp")
    d = _tf.mkdtemp(prefix="c2force_pairs64_")
    _pc2f("--c2", "17.00", src, "--func", "trade64", "--force", "reg:c$1=rbp", "--force", "reg:z$1=rsi", "--keep",
          os.path.join(d, "o"), "--", "/GS-")
    orig = _porig64(os.path.join(d, "o", "forced", "pairs64.obj"), "trade64", os.path.join(d, "orig.txt"))
    res = {}
    for p in ("0", "6"):
        rc, out = _pc2f("--c2", "17.00", src, "--func", "trade64", "--asm-vs", orig, "--pairs", p, "--json",
                        os.path.join(d, "p%s.json" % p), "--", "/GS-")
        m = _re.search(r"^# forced against the original: edits (\d+)", out, _re.M)
        u = _re.search(r"^# unforced against the original: edits (\d+)", out, _re.M)
        res[p] = (int(m.group(1)) if m else None, int(u.group(1)) if u else None, out,
                  _pjson(os.path.join(d, "p%s.json" % p)))
    if "nothing to force" not in res["0"][2] or not res["0"][1]:
        skip("c2force64 pair trials (1 compiled check)", "the greedy search is not stuck on this build's trade64 "
             "(unforced edits %s)" % res["0"][1])
        return
    check("c2force64 pair trials: greedy derives nothing (--pairs 0); the refused move with its holder's move, then "
          "the next step, reach the original (edits 0), the pair in --json",
          (res["6"][0], "# pair kept (x64 register search): z$1=rsi" in res["6"][2],
           bool(_re.search(r"^# directives derived from the original .*: .*c\$1=rbp.*z\$1=rsi", res["6"][2], _re.M)),
           (res["6"][3].get("pairs") or {}).get("kept")),
          (0, True, True, ["z$1=rsi"]))


if X64:
    c2force_pairs64_tests()
else:
    c2force_pairs_tests()
