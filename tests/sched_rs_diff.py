#!/usr/bin/env python3
"""Differential test: the scheduler replays of tools/c2sched17.py and tools/schedwant.py (pure Python, C2SCOPE_PY=1)
against the Rust engine (`c2scope sched17 check`, `c2scope sched want`; tools/c2rs/crates/sched); outputs must be equal.

usage: uv run python tests/sched_rs_diff.py [--quick | --smoke] [-v]
       uv run python tests/sched_rs_diff.py --logs DIR [--quick] [-v]    the x86 cases only, on the c2trace.log files under
            DIR (`c2sched.py SRC --verify --keep DIR` makes them) of the build C2_BUILD names

Inputs (no compile):
  exports    tests/data/sched17/**/*.json (`c2sched17.py --export`, K8 and Atom, with and without the IL)
  x86 logs   the kept scheduler traces work/effectmine/runs/*/*/{base,ctl_*,v*}/sched/c2trace.log (cl 13.10.3077 /
             13.10.3052: the build from the run's name) and work/port1300/k4, k5 (13.00.9044, the Pentium model)
Cases:
  check      `c2sched17.py EXPORT.json` with and without C2SCOPE_PY=1 (whole command)
  c2sched    `c2sched.py --log LOG --func ''` (--verify, --verify -v, the report, --all) with and without
             C2SCOPE_PY=1 (whole command; --verify reads the OpSchedInfo rows from the build's c2 image)
  x86 want   schedwant.analyse on regions of every x86 log (Region, the build's P6 / P5 / shortcut replay) for wanted
             orders made from the traced one (an adjacent swap early, one late, a node moved to the front), depth 1
             and (regions of at most 24 nodes, or --quick: 16) depth 2, --edges on some
  replay     every region of those logs: schedwant's replay of the traced DAG gives the traced order and priorities
  x64 want   schedwant.analyse on every export region (Region17: the DAG predicted from the IL where it reproduces the
             trace, with the statement moves, else the traced DAG), the same wants
Python runs analyse in-process; Rust is analyse_rust (the request schedwant writes, `c2scope sched want`).
Exit 1 on any difference."""
import contextlib, glob, io, json, os, re, subprocess, sys, time, types

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(HERE, "tools"))
RS = os.path.join(HERE, "tools", "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else "")
VERBOSE = "-v" in sys.argv
LOGS = sys.argv[sys.argv.index("--logs") + 1] if "--logs" in sys.argv[:-1] else None
SMOKE = "--smoke" in sys.argv          # run_tests: one input of each kind
QUICK = "--quick" in sys.argv or SMOKE


def wants_of(order):
    """Permutations of the traced order: adjacent swaps early and late, the last node moved to the front."""
    out = []
    n = len(order)
    if n < 2:
        return out
    for k in sorted({0, n // 3, max(0, n - 3)}):
        if k + 1 < n:
            w = list(order)
            w[k], w[k + 1] = w[k + 1], w[k]
            out.append(w)
    if n >= 3:
        out.append([order[-2]] + [t for t in order if t != order[-2]])
    return out


def compare(reg, want, a):
    """(same, python seconds, rust seconds, detail)"""
    import schedwant as SW
    os.environ["C2SCOPE_PY"] = "1"
    b1 = io.StringIO()
    t = time.time()
    err1 = None
    try:
        with contextlib.redirect_stdout(b1):
            SW.analyse(reg, want, a)
    except Exception as e:
        err1 = repr(e)
    tp = time.time() - t
    os.environ["C2SCOPE_PY"] = "0"
    b2 = io.StringIO()
    t = time.time()
    err2 = None
    try:
        with contextlib.redirect_stdout(b2):
            ok = SW.analyse_rust(reg, want, a)
        if not ok:
            err2 = "rust failed"
    except SystemExit as e:
        err2 = "exit %s" % e.code
    except Exception as e:
        err2 = repr(e)
    tr = time.time() - t
    os.environ["C2SCOPE_PY"] = "1"
    if err1 is not None:                    # a Python exception: not a comparable case
        return None, tp, tr, err1
    same = b1.getvalue() == b2.getvalue() and err2 is None
    return same, tp, tr, "python:\n%s\nrust:\n%s%s" % (b1.getvalue()[-3000:], b2.getvalue()[-3000:], err2 or "")


def worker(kind, paths):
    """One build's cases (C2_BUILD set by the caller): prints one JSON line per case."""
    import c2sched, schedwant as SW
    maxn2 = 16 if QUICK else 24
    for p in paths:
        cases = []
        if kind == "x86":
            log = open(p, errors="replace").read()
            funcs = c2sched.parse(log, "")
            regs = []
            for name, pre, post, regions in funcs:
                txt = c2sched.instr_text(pre)
                for k, r in enumerate(regions):
                    reg = SW.Region(r, txt)
                    if LOGS and not SW.XENON:
                        o, pr = reg.replay(reg.edges)
                        print(json.dumps(dict(case="%s %s r%d replay" % (os.path.relpath(p, HERE), name, k), kind="replay", tpy=0,
                                              trs=0, same=o == reg.order and all(pr[t] == n["prio"] for t, n in reg.N.items()))),
                              flush=True)
                    if len(reg.N) >= 3:
                        regs.append(("%s r%d" % (name, k), reg))
            # every region of a small log; a sample (big ones first) of a big one
            regs.sort(key=lambda x: -len(x[1].N))
            cap = 3 if SMOKE else 6 if QUICK else 24
            pick = regs[:cap // 2] + regs[cap // 2::max(1, len(regs) // cap)][:cap // 2]
            for nm, reg in pick:
                cases.append((nm, reg))
        else:
            import c2sched17 as S
            fns = S.load_export(p)
            for f in fns:
                model = f.get("model", "k8")
                info = S.fn_alias_info(f)
                regions = [r for r in f["regions"] if r["sel"]]
                for k, r in enumerate(regions):
                    if len(r["sel"]) < 3:
                        continue
                    try:
                        reg = SW.Region17(S, r, model, info)
                    except Exception as e:
                        print(json.dumps(dict(case="%s %s r%d" % (os.path.basename(p), f["func"], k), skip=repr(e))), flush=True)
                        continue
                    cases.append(("%s r%d" % (f["func"], k), reg))
            if QUICK:
                cases = cases[::max(1, len(cases) // 6)]
        for nm, reg in cases:
            order = list(reg.order)
            for j, want in enumerate(wants_of(order)):
                for depth in (1, 2) if len(reg.N) <= maxn2 else (1,):
                    a = types.SimpleNamespace(depth=depth, top=12, edges=(j == 0 and depth == 1))
                    same, tp, tr, detail = compare(reg, want, a)
                    print(json.dumps(dict(case="%s %s %s want%d depth%d" % (kind, os.path.relpath(p, HERE), nm, j, depth),
                                          same=same, tpy=tp, trs=tr, n=len(reg.N),
                                          detail=detail if (same is False and VERBOSE) else None)), flush=True)


def main():
    if sys.argv[1:2] == ["--worker"]:
        worker(sys.argv[2], [p for p in sys.argv[3:] if p.endswith((".log", ".json"))])
        return 0
    if not os.path.isfile(RS):
        print("sched_rs_diff: no %s (cargo build --release --manifest-path tools/c2rs/Cargo.toml)" % RS)
        return 1
    tally = {}

    def add(kind, same, tp, tr):
        t = tally.setdefault(kind, [0, 0, 0.0, 0.0, 0])
        if same is None:
            t[4] += 1
            return
        t[0] += 1
        t[1] += bool(same)
        t[2] += tp
        t[3] += tr

    # ---- c2sched17.py EXPORT.json (whole command)
    exports = sorted(glob.glob(os.path.join(HERE, "tests", "data", "sched17", "**", "*.json"), recursive=True))
    for p in ([] if LOGS else exports[::4] if SMOKE else exports):
        got = []
        for py in ("1", "0"):
            t = time.time()
            r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "c2sched17.py"), p], capture_output=True,
                               text=True, cwd=HERE, env=dict(os.environ, C2SCOPE_PY=py))
            got.append(((r.stdout, r.stderr, r.returncode), time.time() - t))
        same = got[0][0] == got[1][0]
        rs = subprocess.run([RS, "sched17", "check", p], capture_output=True, text=True)
        t = time.time()
        subprocess.run([RS, "sched17", "check", p], capture_output=True, text=True)
        trs = time.time() - t
        add("check", same and rs.returncode == 0, got[0][1], trs)
        if not same or rs.returncode:
            print("  DIFF check %s (rust exit %d)" % (os.path.relpath(p, HERE), rs.returncode), flush=True)
    # ---- schedwant.analyse, x86 logs (one worker per build) and x64 exports
    jobs = {}
    for d in sorted(glob.glob(os.path.join(HERE, "work", "effectmine", "runs", "*", "*", "*", "sched", "c2trace.log")) +
                    glob.glob(os.path.join(HERE, "work", "effectmine", "runs", "*", "*", "sched", "c2trace.log"))):
        m = re.search(r"@(\d+\.\d+\.\d+)", d)
        if m:
            jobs.setdefault(("x86", m.group(1)), []).append(d)
    for d in ("k4", "k5"):
        p = os.path.join(HERE, "work", "port1300", d, "c2trace.log")
        if os.path.exists(p):
            jobs.setdefault(("x86", "13.00.9044"), []).append(p)
    if LOGS:
        import c2trace
        jobs = {("x86", c2trace.c2build.name()): sorted(glob.glob(os.path.join(LOGS, "**", "c2trace.log"), recursive=True))}
    elif SMOKE:
        jobs = {k: sorted(v, key=os.path.getsize)[:1] for k, v in jobs.items() if k[1] == "13.10.3077"}
    elif QUICK:
        jobs = {k: v[:: max(1, len(v) // 4)] for k, v in jobs.items()}
    # ---- c2sched.py --log (whole command: parse, --verify [-v], the report)
    for (kind, build), paths in sorted(jobs.items()):
        for p in paths:
            for extra in ((["--verify"], []) if SMOKE else (["--verify"], ["--verify", "-v"], [], ["--all"])):
                got = []
                for py in ("1", "0"):
                    t = time.time()
                    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "c2sched.py"), "--log", p, "--func", ""]
                                       + extra, capture_output=True, text=True, cwd=HERE,
                                       env=dict(os.environ, C2SCOPE_PY=py, C2_BUILD=build))
                    got.append(((r.stdout, r.stderr, r.returncode), time.time() - t))
                same = got[0][0] == got[1][0]
                if "Traceback" in got[0][0][1]:      # Python raises (an old trace without a field): Rust stops with
                    same = None if (got[0][0][0], got[0][0][2]) == (got[1][0][0], got[1][0][2]) else False   # a message
                add("c2sched", same, got[0][1], got[1][1])
                if same is False:
                    print("  DIFF c2sched.py --log %s %s (exit %d / %d)" % (os.path.relpath(p, HERE), " ".join(extra),
                                                                         got[0][0][2], got[1][0][2]), flush=True)
                    if VERBOSE:
                        print(got[0][0][1][-2000:], got[1][0][1][-2000:])
    if not LOGS:
        jobs[("x64", "17.00")] = [p for p in exports if not QUICK or "/il/" in p or "/atom/" in p]
    if SMOKE and not LOGS:
        jobs[("x64", "17.00")] = [p for p in exports if p.endswith(("/il/c1.json", "/atom/c1.json", "/sched17/c1.json"))]
    for (kind, build), paths in sorted(jobs.items()):
        print("# %s %s: %d inputs" % (kind, build, len(paths)), flush=True)
        pr = subprocess.Popen([sys.executable, os.path.abspath(__file__), "--worker", kind] + paths +
                              (["--logs", LOGS] if LOGS else []) + (["--smoke"] if SMOKE else ["--quick"] if QUICK else []) + (["-v"] if VERBOSE else []), cwd=HERE, text=True,
                              stdout=subprocess.PIPE, env=dict(os.environ, C2_BUILD=build))
        for ln in pr.stdout:
            try:
                x = json.loads(ln)
            except ValueError:
                continue
            if "skip" in x:
                add("%s want" % kind, None, 0, 0)
                continue
            add(x.get("kind") or "%s want" % kind, x["same"], x["tpy"], x["trs"])
            if x["same"] is False:
                print("  DIFF %s" % x["case"], flush=True)
                if x.get("detail"):
                    print(x["detail"])
        pr.wait()
    tot = ok = 0
    for k, (n, good, tp, tr, skip) in sorted(tally.items()):
        print("  %-9s %5d/%-5d cases agree   python %8.2f s  rust %7.2f s  (x%.1f)%s" % (
            k, good, n, tp, tr, tp / tr if tr else 0, ("   %d skipped (a Python exception)" % skip) if skip else ""))
        tot += n
        ok += good
    print("%d/%d cases agree" % (ok, tot))
    return 0 if ok == tot else 1


if __name__ == "__main__":
    if sys.argv[1:2] == ["--worker"]:
        sys.argv = [x for x in sys.argv if x not in ("--quick", "--smoke", "-v")]
    sys.exit(main())
