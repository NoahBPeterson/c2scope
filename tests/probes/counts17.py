# c2force `counts` on cl 17.00.61030 (docs/c2/c2force.md "Profile counts"): a profile given in a compile that has none.
# 1. tests/data/c2f17/p.c on both compilers: `counts ... fill` is applied, the profile is still on at the layout, the code
#    changes and the program prints what the unforced one prints; a line without an entry count is refused. (Every
#    branch even, `fill` alone, leaves classify's order as the unforced compile has it.) tests/data/c2f17/cn.c: the
#    same for a switch (`fill`, and per-case switch@ keys; the range check's counts listed), a function with a
#    __forceinline helper inlined twice (each copy filled; the helper's own counts line) and one with an ordinary
#    inline candidate.
# 2. A real profile replayed (x86 code, when work/pgo17's profile toolchain can be made): a generated program's
#    /LTCG:PGO link and a plain /LTCG link with the counts lines its `countslog *` listing gives
#    (tools/pgolayout_trace.py replay) give the same code for every function.
import concurrent.futures as _cf, json as _json, subprocess as _sp, sys as _sys, tempfile as _tf

# (source, function, --force lines, the status every counts line must have, compilers: 86 / 64 / both, --line lines
# ({u}: the x86 underscore), what the output or the trace log must also say)
_CN = [
    ("p.c", "classify", ["counts:entry=1000 fill L3=1/999 L4=1/999"], "applied", 0, [], []),
    ("p.c", "classify", ["counts:entry=1000 fill L3=999/1 L5=999/1"], "applied", 0, [], []),
    ("p.c", "hot", ["counts:entry=10 fill L3#2=255/1"], "applied", 0, [], []),
    ("p.c", "hot", ["counts:L3=5/5"], "refused", 86, [], []),
    # a jump table: `fill` splits the entry over the cases and the default; c2's range check before the table keeps
    # its own counts (PROBEINFO +0x20/+0x28), so counter 0 (the entry) is not overwritten by them
    ("cn.c", "sw", ["counts:entry=1000 fill", "countslog:"], "applied", 0, [],
     ["filled: entry 1000", "range check L3 500/500", "switch L3 total 500 default 46 cases 0:46 "]),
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
]


def _cn(job):
    c2, (src, fn, force, want, only, lines, says) = job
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
    return st, j["changed"], j["equal"], on, [x.format(u=u) for x in says if x.format(u=u) not in log]


def counts17_tests():
    need = [os.path.join(HERE, "work", "toolchain", "c2-17.00.61030-%s-trace" % x) for x in ("x86", "x64")]
    if not all(os.path.isdir(x) for x in need):
        skip("counts17", "the traced 17.00 toolchains are not set up (c2build.py setup --c2 17.00-x86 / 17.00)")
        return
    jobs = [(c, t) for c, b in (("17.00-x86", 86), ("17.00", 64)) for t in _CN if t[4] in (0, b)]
    with _cf.ThreadPoolExecutor(int(os.environ.get("C2F17_JOBS", "4"))) as ex:
        for (c, t), (got, n, same, on, miss) in zip(jobs, ex.map(_cn, jobs)):
            name = "counts17 %s %s %s%s" % (c, t[1], " ".join(t[2]), "".join(" | " + x.format(u="_" if c.endswith("x86") else "") for x in t[5]))
            if t[3] == "applied":
                check(name + ": applied, profile on, code changed, same output" + (", as listed" if t[6] else ""),
                      (got, on, n > 0, same, miss), ("applied", True, True, True, []))
            else:
                check(name + ": refused", got, "refused")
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


counts17_tests()
