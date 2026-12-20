#!/usr/bin/env python3
"""Differential test: tools/ncolsim.py (pure Python, C2SCOPE_PY=1) against `c2scope ncolsim` (tools/c2rs/crates/ncolsim)
on c2ncol exports: prio, replay, sim, ilin, each per export and over all of them at once, with the default walk, the
earlier walk (--walk ''), WALK_READ and --show variants; stdout, stderr and exit code must be equal.

usage: uv run python tests/ncolsim_rs_diff.py [--quick] [--exports FILE..] [-v]

Default: every export under tests/data/ncol* and work/ (`rg --files --no-ignore tests work | rg -i ncol`, .json and
.json.gz; a gzipped one is unpacked to a temporary file). --quick: the default walk and the per-export cases only.
A Python crash (a traceback) counts as agreement when the Rust side also fails with the same stdout.
Prints one line per case and `N/N cases agree`; exit 1 on any difference."""
import gzip, os, re, shutil, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NS = os.path.join(HERE, "tools", "ncolsim.py")
RS = os.path.join(HERE, "tools", "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else "")
VERBOSE = "-v" in sys.argv
CMDS = ("prio", "replay", "sim", "ilin")
WALK_READ = "extra,cut,extend,r15b,strict,used,cover,bound,pwlink"


def exports():
    if "--exports" in sys.argv:
        return [p for p in sys.argv[sys.argv.index("--exports") + 1:] if not p.startswith("-")]
    r = subprocess.run(["rg", "--files", "--no-ignore", "tests", "work"], capture_output=True, text=True, cwd=HERE)
    return sorted(p for p in r.stdout.split() if re.search(r"ncol", p, re.I) and re.search(r"\.json(\.gz)?$", p)
                  and not p.startswith("work/cache/") and "ncol_x86" not in p)   # x86 exports: Python only
                                                                                      # (ncolsim.main, ncolor.md 15)


def run(cmd, env):
    t = time.time()
    r = subprocess.run(cmd, capture_output=True, text=True, env=env, cwd=HERE)
    return r.stdout, r.stderr, r.returncode, time.time() - t


def main():
    if not os.path.exists(RS):
        sys.exit("tools/c2rs not built: cargo build --release --manifest-path tools/c2rs/Cargo.toml")
    tmp = tempfile.mkdtemp(prefix="ncolsim_rs_")
    paths = []
    for p in exports():
        if p.endswith(".gz"):
            q = os.path.join(tmp, p.replace("/", "_")[:-3])
            with open(q, "wb") as fp:
                fp.write(gzip.open(os.path.join(HERE, p)).read())
            paths.append((p, q))
        else:
            paths.append((p, os.path.join(HERE, p)))
    env_py = dict(os.environ, C2SCOPE_PY="1")
    env_rs = dict(os.environ)
    cases = []
    for name, p in paths:
        for c in CMDS:
            cases.append(("%s %s" % (c, name), [c, p]))
    if "--quick" not in sys.argv:
        allp = [p for _n, p in paths]
        withc = [p for n_, p in paths if "ncol_levers" not in n_]     # levers.json: records without cands (prio raises)
        cases.append(("prio ALL with cands (%d exports)" % len(withc), ["prio"] + withc))
        cases.append(("prio ALL with cands --show 1000", ["prio"] + withc + ["--show", "1000"]))
        for c in CMDS:
            cases.append(("%s ALL (%d exports)" % (c, len(allp)), [c] + allp))
            cases.append(("%s ALL --show 1000" % c, [c] + allp + ["--show", "1000"]))
            cases.append(("%s ALL --walk ''" % c, [c, "--walk", ""] + allp))
            cases.append(("%s ALL --walk WALK_READ" % c, [c, "--walk", WALK_READ] + allp))
        for name, p in paths:
            for c in ("replay", "sim"):
                cases.append(("%s %s --show 0 --walk ''" % (c, name), [c, p, "--show", "0", "--walk", ""]))
    n = ok = 0
    tpy = trs = 0.0
    try:
        for name, args in cases:
            py = run([sys.executable, NS] + args, env_py)
            rs = run([RS, "ncolsim"] + args, env_rs)
            n += 1
            tpy += py[3]
            trs += rs[3]
            if "Traceback" in py[1]:
                same = py[0] == rs[0] and rs[2] != 0 and py[2] != 0
                note = " (both fail: %s)" % py[1].strip().splitlines()[-1][:60]
            else:
                same = py[:3] == rs[:3]
                note = ""
            ok += same
            print("  %-4s %-90s py %5.2f s  rs %5.2f s%s" % ("ok" if same else "DIFF", name[-90:], py[3], rs[3], note),
                  flush=True)
            if not same and VERBOSE:
                import difflib
                for a, b in ((py[0], rs[0]), (py[1], rs[1])):
                    for ln in list(difflib.unified_diff(a.splitlines(), b.splitlines(), "python", "rust", lineterm="", n=1))[:30]:
                        print("      " + ln)
                print("      rc %d / %d" % (py[2], rs[2]))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("python %.1f s, rust %.1f s" % (tpy, trs))
    print("%d/%d cases agree" % (ok, n))
    return 0 if ok == n else 1


if __name__ == "__main__":
    sys.exit(main())
