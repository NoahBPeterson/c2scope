# c2force `counts` on cl 17.00.61030 (docs/c2/c2force.md "Profile counts"): a profile given in a compile that has none.
# 1. tests/data/c2f17/p.c on both compilers: `counts ... fill` is applied, the profile is still on at the layout, the code
#    changes and the program prints what the unforced one prints; a line without an entry count is refused. (Every
#    branch even, `fill` alone, leaves classify's order as the unforced compile has it.)
# 2. A real profile replayed (x86 code, when work/pgo17's profile toolchain can be made): a generated program's
#    /LTCG:PGO link and a plain /LTCG link with the counts lines its `countslog *` listing gives
#    (tools/pgolayout_trace.py replay) give the same code for every function.
import concurrent.futures as _cf, json as _json, subprocess as _sp, sys as _sys, tempfile as _tf

# (function, --force lines, the status the counts line must have, compilers: 86 / 64 / both)
_CN = [
    ("classify", ["counts:entry=1000 fill L3=1/999 L4=1/999"], "applied", 0),
    ("classify", ["counts:entry=1000 fill L3=999/1 L5=999/1"], "applied", 0),
    ("hot", ["counts:entry=10 fill L3#2=255/1"], "applied", 0),
    ("hot", ["counts:L3=5/5"], "refused", 86),
]


def _cn(job):
    c2, (fn, force, want, only) = job
    D = os.path.join(HERE, "tests", "data", "c2f17")
    k = _tf.mkdtemp(prefix="cn17_")
    r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2force.py"), "--c2", c2, os.path.join(D, "p.c"), "--func",
                 fn] + [y for x in force for y in ("--force", x)] +
                ["--run", "-", "--json", os.path.join(k, "j"), "--keep", k, "--", "/nologo", "/GS-", "/O2"],
                capture_output=True, text=True, cwd=HERE,
                env={x: v for x, v in os.environ.items() if x not in ("C2_BUILD", "C2FORCE", "C2FORCE_MORE")})
    j = _json.load(open(os.path.join(k, "j"))) if os.path.exists(os.path.join(k, "j")) else {}
    if not j.get("lines"):
        return "no result: " + (r.stdout + r.stderr)[-300:], 0, False, False
    st = " ".join(x["status"] for x in j["lines"] if x["status"] != "list")
    on = "the profile is on at the layout" in r.stdout
    return st, j["changed"], j["equal"], on


def counts17_tests():
    need = [os.path.join(HERE, "work", "toolchain", "c2-17.00.61030-%s-trace" % x) for x in ("x86", "x64")]
    if not all(os.path.isdir(x) for x in need):
        skip("counts17", "the traced 17.00 toolchains are not set up (c2build.py setup --c2 17.00-x86 / 17.00)")
        return
    jobs = [(c, t) for c, b in (("17.00-x86", 86), ("17.00", 64)) for t in _CN if t[3] in (0, b)]
    with _cf.ThreadPoolExecutor(int(os.environ.get("C2F17_JOBS", "4"))) as ex:
        for (c, t), (got, n, same, on) in zip(jobs, ex.map(_cn, jobs)):
            if t[2] == "applied":
                check("counts17 %s %s %s: applied, profile on, code changed, same output" % (c, t[0], " ".join(t[1])),
                      (got, on, n > 0, same), ("applied", True, True, True))
            else:
                check("counts17 %s %s %s: refused" % (c, t[0], " ".join(t[1])), got, "refused")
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
