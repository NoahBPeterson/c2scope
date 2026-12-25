# c2force `counts` on cl 17.00.61030 (docs/c2/c2force.md "Profile counts"): a profile given in a compile that has none.
# 1. tests/data/c2f17/p.c on both compilers: `counts ... fill` is applied, the profile is still on at the layout, the code
#    changes and the program prints what the unforced one prints; a line without an entry count is refused. (Every
#    branch even, `fill` alone, leaves classify's order as the unforced compile has it.) tests/data/c2f17/cn.c: the
#    same for a switch (`fill`, and per-case switch@ keys; the range check's counts listed), a function with a
#    __forceinline helper inlined twice (each copy filled; the helper's own counts line) and one with an ordinary
#    inline candidate. Loops (cn.c wsum, zfill): `fill` gives each loop test the counts and record an instrumented build
#    gives it, so c2 rotates the loop as a real profile has it rotated (no jmp back; a zero fill becomes rep stosd); an
#    explicit bi@ID.0 record with EXTRA 0 keeps the loop as written. Value probes in inlined copies (cn.c usediv: a
#    division in a __forceinline helper; usecall: an indirect call in one): applied, the profile on, no C1001.
# 2. A real profile replayed (x86 code, when work/pgo17's profile toolchain can be made): a generated program's
#    /LTCG:PGO link and a plain /LTCG link with the counts lines its `countslog *` listing gives
#    (tools/pgolayout_trace.py replay) give the same code for every function. The real profile's loop tests (branch
#    records with EXTRA 1, counters @ID+2/+3 of the first visits) are the ones `fill` marks in a compile of the same
#    source with no profile.
import concurrent.futures as _cf, json as _json, re, subprocess as _sp, sys as _sys, tempfile as _tf

# (source, function, --force lines, the status every counts line must have, compilers: 86 / 64 / both, --line lines
# ({u}: the x86 underscore), what the output or the trace log must also say[, what the forced listing of the function
# must (True) or must not (False) have: then the code need not differ from the unforced compile's])
_CN = [
    ("p.c", "classify", ["counts:entry=1000 fill L3=1/999 L4=1/999"], "applied", 0, [], []),
    ("p.c", "classify", ["counts:entry=1000 fill L3=999/1 L5=999/1"], "applied", 0, [], []),
    # two arms never entered: c2 separates them itself, and a `/` replaces that switch of sections by its own
    ("p.c", "classify", ["counts:entry=1000 fill L3=0/1000 L4=0/1000", "layout:*/1"], "applied", 0, [],
     ["c2's own switch to the cold section dropped", "layout: 8 blocks, 1 cold"]),
    ("p.c", "hot", ["counts:entry=10 fill L3#2=255/1"], "applied", 0, [], []),
    ("p.c", "hot", ["counts:L3=5/5"], "refused", 86, [], []),
    # a jump table: `fill` splits the entry over the cases and the default; c2's range check before the table keeps
    # its own counts (PROBEINFO +0x20/+0x28), so counter 0 (the entry) is not overwritten by them
    ("cn.c", "sw", ["counts:entry=1000 fill", "countslog:"], "applied", 0, [],
     ["filled: entry 1000", "range check L3 500/500", "switch L3 total 500 default 46 cases 0:46 "]),
    # a key longer than 255 characters (a switch of hundreds of cases) is read whole, not refused as a long VAR
    ("cn.c", "sw", ["counts:entry=1000 " + "switch@L3=" + ",".join("%020d:%020d" % (v, v * 10 + 5) for v in range(7))
                   + ",default:10", "countslog:"], "applied", 0, [], ["switch L3 total 961 default 0 cases 0:20 1:59 "]),
    # per-case counts with no `fill`: the range check takes the default's share
    ("cn.c", "sw", ["counts:entry=1000 switch@L3=4:900,5:50,default:10", "countslog:"], "applied", 0, [],
     ["filled: entry 1000", "range check L3 10/990", " 4:938 5:52 "]),
    # a __forceinline helper inlined twice (PogoCreateCallSite gives each copy a profile) and an ordinary inline
    # candidate (PogoLocateFunction, which looks in pgodb110.dll, answers 'not in the profile')
    ("cn.c", "useh", ["counts:entry=1000 fill"], "applied", 0, [], ["2 inlined helper cop(ies) filled"]),
    ("cn.c", "usetw", ["counts:entry=1000 fill"], "applied", 0, [], []),
    # the helper's own line: its keys in its copies' numbering (countslog HELPER lists them)
    ("cn.c", "useh", ["counts:entry=1000 fill"], "applied", 0, ["counts {u}clampsum L10=1/99"],
     ["counts: inlined into {u}useh, 2 value(s) set"]),
    # cK keys: the helper's K-th copy only, over the keys every copy gets, wherever they stand on the line; each jump
    # says whose counter it has. A copy there is not is refused, although the helper's own body was compiled first
    ("cn.c", "useh", ["counts:entry=1000 fill"], "applied", 0,
     ["counts {u}clampsum c2@1=7 L10=1/99 c2@2=93 c2L10=5/6 c1entry=77", "countslog {u}clampsum", "countslog {u}useh"],
     ["countsset {u}clampsum c1 @0=77 @5=1 @6=99\n", "countsset {u}clampsum c2 @0=1000 @1=7 @2=93 @5=5 @6=6\n",
      " own {u}useh ctx ", " own {u}clampsum ctx "]),
    ("cn.c", "useh", ["counts:entry=1000 fill"], "applied refused", 0, ["counts {u}clampsum c9@1=4 L10=1/99"],
     ["refused {u}clampsum counts c9: at most 2 inlined cop(ies) in a function ({u}useh)"]),
    ("cn.c", "sw5", ["counts:entry=1000 fill c1@1=4"], "refused", 0, [], ["refused {u}sw5 counts c1: no inlined copy of it"]),
    # a copy only one of two functions has: applied there, not refused for the other (onceh, compiled first,
    # has one)
    ("cn.c", "useh", ["counts:entry=1000 fill"], "applied", 0,
     ["counts {u}onceh entry=10 fill", "counts {u}clampsum c2@1=7 c2@2=93", "countslog {u}clampsum"],
     ["countscopy {u}clampsum c1 ctx", " in {u}onceh\n", "countsset {u}clampsum c2 @0=1000 @1=7 @2=93\n"]),
    # more counts lines than the 32, and more keys on one than the 256, there was room for before 2026-12-25
    ("cn.c", "useh", ["counts:entry=1000 fill"], "applied", 0,
     ["countslog nosuch%d" % i for i in range(60)]
     + ["counts {u}clampsum " + " ".join("c2@1=%d" % i for i in range(700)) + " c2@2=93", "countslog {u}clampsum"],
     ["countsset {u}clampsum c2 @0=1000 @1=699 @2=93\n"]),
    # a switch's keys count from its lowest case (5 here), as c2 subtracts it before the table: 4 and 5 are 9 and 10
    ("cn.c", "sw5", ["counts:entry=1000 switch@L3=4:900,5:50,default:10", "countslog:"], "applied", 0, [],
     ["range check L3 10/990", " 4:938 5:52 "]),
    # loops: rotated (the back edge is the bottom test; a real profile's record says the instrumented build rotated
    # it), and a zero fill rotated becomes rep stosd; with fill alone before 2026-12-19 neither happened
    ("cn.c", "wsum", ["counts:entry=1000 fill", "countslog:"], "applied", 0, [],
     ["1 loop test(s) given an instrumented build's zero-trip counts and record",
      "filled: loop test L4 @1 first 500/500 later 500/500"], [(r"\bjmp\b", False)]),
    ("cn.c", "zfill", ["counts:entry=1000 fill"], "applied", 0, [], ["1 loop test(s) given"], [(r"rep stosd", True)]),
    # an explicit record (EXTRA 0: the instrumented build did not rotate the loop) is kept: the loop stays as written
    ("cn.c", "wsum", ["counts:entry=1000 fill bi@1.0=0:0:0"], "applied", 0, [], [], [(r"\bjmp\b", True)]),
    # value probes in an inlined copy: a __forceinline helper with a division (even by 2) made c2 fail with C1001 in
    # PogoAnalyzeValueProbe, and one with an indirect call had the profile dropped as inconsistent, until the copies
    # got value tables (point 11; reported by MSVC-2012-Decomp on NColBestCoverage, 2026-12-19)
    ("cn.c", "usediv", ["counts:entry=1000 fill"], "applied", 0, [], ["1 inlined helper cop(ies) filled"],
     [(r"\bidiv\b", True)]),
    ("cn.c", "usecall", ["counts:entry=1000 fill"], "applied", 0, [], ["1 inlined helper cop(ies) filled"],
     [(r"\bcall\s+[er]ax\b", True)]),
]


def _cn(job):
    c2, (src, fn, force, want, only, lines, says) = job[0], job[1][:7]
    asm = job[1][7] if len(job[1]) > 7 else []
    u = "_" if c2.endswith("x86") else ""
    D = os.path.join(HERE, "tests", "data", "c2f17")
    k = _tf.mkdtemp(prefix="cn17_")
    r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2force.py"), "--c2", c2, os.path.join(D, src), "--func",
                 fn] + [y for x in force for y in ("--force", x)] + [y for x in lines for y in ("--line", x.format(u=u))] +
                ["--run", "-", "--json", os.path.join(k, "j"), "--keep", k, "--", "/nologo", "/GS-", "/O2"],
                capture_output=True, text=True, cwd=HERE,
                env={x: v for x, v in os.environ.items() if x not in ("C2_BUILD", "C2FORCE", "C2FORCE_MORE")})
    j = _json.load(open(os.path.join(k, "j"))) if os.path.exists(os.path.join(k, "j")) else {}
    if not j.get("lines"):
        return "no result: " + (r.stdout + r.stderr)[-300:], 0, False, False, []
    st = sorted(set(x["status"] for x in j["lines"] if x["status"] != "list"))
    st = st[0] if len(st) == 1 else " ".join(st)
    on = "the profile is on at the layout" in r.stdout
    log = r.stdout
    if os.path.exists(os.path.join(k, "forced", "c2trace.log")):
        log += open(os.path.join(k, "forced", "c2trace.log"), errors="replace").read()
    miss = [x.format(u=u) for x in says if x.format(u=u) not in log]
    if asm:                                         # the forced listing of the function
        lst = open(os.path.join(k, "forced", os.path.splitext(src)[0] + ".asm"), errors="replace").read() \
            if os.path.exists(os.path.join(k, "forced", os.path.splitext(src)[0] + ".asm")) else ""
        m = re.search(r"^%s\s+PROC.*?^%s\s+ENDP" % (u + fn, u + fn), lst, re.S | re.M)   # a tab, or a space after 8 characters
        body = m.group(0) if m else ""
        miss += ["listing %s %s" % ("has no" if w else "has", rx) for rx, w in asm if bool(re.search(rx, body)) != w or not body]
    return st, j["changed"], j["equal"], on, miss


def _cnrefused(c2):
    """The listing of classify with c2's own switch to the cold section, and with a `/` line that is refused beside it."""
    out = []
    for lay in ([], ["layout:*/99,1"]):
        k = _tf.mkdtemp(prefix="cn17_")
        r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2force.py"), "--c2", c2,
                     os.path.join(HERE, "tests", "data", "c2f17", "p.c"), "--func", "classify", "--keep", k] +
                    [y for x in ["counts:entry=1000 fill L3=0/1000 L4=0/1000"] + lay for y in ("--force", x)] +
                    ["--", "/nologo", "/GS-", "/O2"], capture_output=True, text=True, cwd=HERE,
                    env={x: v for x, v in os.environ.items() if x not in ("C2_BUILD", "C2FORCE", "C2FORCE_MORE")})
        p = os.path.join(k, "forced", "p.asm")
        t = open(p, errors="replace").read() if os.path.exists(p) else "no listing: " + (r.stdout + r.stderr)[-300:]
        out.append((re.findall(r"(?m)^(?:\t\S.*|\$L.*|\S+\s+(?:SEGMENT|ENDS|PROC|ENDP).*)$", t), "no such block" in r.stdout))
    return out


def counts17_tests():
    need = [os.path.join(HERE, "work", "toolchain", "c2-17.00.61030-%s-trace" % x) for x in ("x86", "x64")]
    if not all(os.path.isdir(x) for x in need):
        skip("counts17", "the traced 17.00 toolchains are not set up (c2build.py setup --c2 17.00-x86 / 17.00)")
        return
    with _cf.ThreadPoolExecutor(2) as ex:
        for c, ((plain, _x), (ref, no)) in zip(("17.00-x86", "17.00"), ex.map(_cnrefused, ("17.00-x86", "17.00"))):
            check("counts17 %s: a refused `/` line keeps c2's own switch to the cold section" % c,
                  (no, len(plain) > 50, ref == plain), (True, True, True))
    jobs = [(c, t) for c, b in (("17.00-x86", 86), ("17.00", 64)) for t in _CN if t[4] in (0, b)]
    with _cf.ThreadPoolExecutor(int(os.environ.get("C2F17_JOBS", "4"))) as ex:
        for (c, t), (got, n, same, on, miss) in zip(jobs, ex.map(_cn, jobs)):
            name = "counts17 %s %s %s%s" % (c, t[1], " ".join(t[2]), "".join(" | " + x.format(u="_" if c.endswith("x86") else "")[:80] for x in t[5][-3:]))
            if t[3] == "applied" and len(t) > 7:
                check(name + ": applied, profile on, same output, " + ", ".join(
                    "%s /%s/" % ("listing has" if w else "listing has no", rx) for rx, w in t[7]) + (", as listed" if t[6] else ""),
                      (got, on, same, miss), ("applied", True, True, []))
            elif t[3] == "applied":
                check(name + ": applied, profile on, code changed, same output" + (", as listed" if t[6] else ""),
                      (got, on, n > 0, same, miss), ("applied", True, True, True, []))
            else:
                check(name + ": refused" + (", as listed" if t[6] else ""), (got, miss), (t[3], []))
    if not os.path.isdir(os.path.join(HERE, "work", "vs2012premium")):
        skip("counts17 replay", "no VS 2012 profile runtime (work/vs2012premium) for tools/pgolayout_trace.py")
        return
    k = _tf.mkdtemp(prefix="cn17r_")
    T = os.path.join(HERE, "tools", "pgolayout_trace.py")
    env = {x: v for x, v in os.environ.items() if x not in ("C2_BUILD", "C2FORCE", "C2FORCE_MORE")}
    with open(os.path.join(k, "g.c"), "w") as f:
        _sp.run([_sys.executable, T, "gen", "3", "8"], stdout=f, cwd=HERE, env=env)
    r = _sp.run([_sys.executable, T, "run", os.path.join(k, "g.c"), os.path.join(k, "r"), "0 3000"],
                capture_output=True, text=True, cwd=HERE, env=env)
    r = _sp.run([_sys.executable, T, "replay", os.path.join(k, "r")], capture_output=True, text=True, cwd=HERE, env=env)
    res = _json.load(open(os.path.join(k, "r", "replay.json"))) if os.path.exists(os.path.join(k, "r", "replay.json")) else []
    check("counts17 replay: a real profile replayed gives the profiled build's code for every function",
          (len(res) >= 3, [x["func"] for x in res if not x["same"]]), (True, []))
    # the loop tests: what the instrumented build recorded (EXTRA 1 on a sub-0 record, the first visits' counters
    # @ID+2/+3) against what `fill` marks in a plain compile of the same source
    real, firsts, seen = {}, {}, set()
    if os.path.exists(os.path.join(k, "r", "c2trace.log")):
        for ln in open(os.path.join(k, "r", "c2trace.log"), errors="replace"):
            m = re.match(r"# c2force branchinfo (\S+) (.*)", ln)
            if m and m.group(1) not in seen:
                seen.add(m.group(1))
                real[m.group(1)] = sorted(int(x) for x in re.findall(r"bi@(\d+)\.0=-?\d+:-?\d+:1\b", m.group(2)))
                if not any(re.match(r"bi@\d+\.[1-9]", w) for w in m.group(2).split()):
                    firsts[m.group(1)] = True        # no sub-1 records: the mark is on the test's own record
    fns = sorted(f for f in real if real[f])
    got = {}
    if fns:
        k2 = _tf.mkdtemp(prefix="cn17z_")
        _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2force.py"), "--c2", "17.00-x86", os.path.join(k, "g.c"),
                 "--func", fns[0].lstrip("_"), "--force", "counts:entry=1000 fill"] +
                [y for f in fns[1:] for y in ("--line", "counts %s entry=1000 fill" % f)] +
                ["--line", "countslog *", "--keep", k2, "--", "/nologo", "/O2"], capture_output=True, text=True, cwd=HERE, env=env)
        lg = os.path.join(k2, "forced", "c2trace.log")
        for ln in open(lg, errors="replace") if os.path.exists(lg) else []:
            m = re.match(r"# c2force counts (\S+) filled: loop test L\d+ @(\d+) ", ln)
            if m:
                got.setdefault(m.group(1), []).append(int(m.group(2)))
    check("counts17 replay: the real profile's loop tests (records with EXTRA 1, no sub-1 records) are the ones fill marks",
          (len(fns) >= 1, all(firsts.get(f) for f in fns), {f: real[f] for f in fns}),
          (True, True, {f: sorted(got.get(f, [])) for f in fns}))


counts17_tests()
