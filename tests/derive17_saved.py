#!/usr/bin/env python3
"""derive17.py's answers, saved: what the Python version printed (the lines, the compiles, the `# why` lines), the file it
wrote, the marker and the exit status, on functions of MSVC-2012-Decomp.

usage: uv run python tests/derive17_saved.py [--record] [-v] [SUBSTRING ..]

Needs that project, as tests/prove_layout_saved.py does (the same copy of the same commit); else it says so and ends with 0. The
answers (tests/data/derive17_saved.json) hold counts, c2force lines and register names; no bytes or listings of the original.
--record writes them anew (DERIVE17=PATH: from that program). Exit 1 on a difference."""
import concurrent.futures as cf
import json, os, subprocess, sys, tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import prove_layout_saved as P

SAVED = os.path.join(P.HERE, "tests", "data", "derive17_saved.json")
TOOL = os.environ.get("DERIVE17", os.path.join(P.HERE, "tools", "derive17.py"))
# name -> (the function, arguments)
RUNS = {
    "one": ("10222350", ["--record"]),
    "three": ("101c2ed0", ["--write", "OUT"]),
    "two": ("101eabe0", []),
    "swap": ("101a3ef0", ["--no-why"]),
    "many": ("10204c10", ["--no-why"]),
    "few compiles": ("101be1b0", ["--no-why", "--max-compiles", "3"]),
    "exact already": ("101cf3f0", ["--no-why"]),
    "not only registers": ("101af0e0", ["--record", "--max-compiles", "4"]),
    "no function": ("10000000", []),
}


def answer(tree, run):
    name, (va, args) = run
    with tempfile.TemporaryDirectory(prefix="derive17saved_") as t:
        d, out = os.path.join(t, "p"), os.path.join(t, "OUT")
        P.tree_of(tree, d)
        if "--record" in args:                 # (a file of its own: the others are links to the copy)
            p, text, _line = P.marker(d, va)
            os.remove(p)
            open(p, "w", encoding="utf-8", newline="").write(text)
        env = {k: v for k, v in os.environ.items() if k not in ("C2_BUILD", "C2FORCE", "C2FORCE_MORE")}
        env.setdefault("C2TRACE_REMOTE", "0")
        r = subprocess.run([sys.executable, TOOL, "--repo", d, "--keep", os.path.join(t, "k"), "0x" + va] + [out if x == "OUT" else x for x in args],
                           capture_output=True, text=True, env=env, cwd=P.HERE)
        got = dict(rc=r.returncode, out=P.clean(r.stdout, t).splitlines(), wrote=open(out).read() if os.path.exists(out) else None,
                   marker=P.marker(d, va)[2] if "--record" in args else None)
        if "-v" in sys.argv and r.returncode not in (0, 5):
            print(name + ": " + r.stderr[-1500:])
        return name, got


def main():
    words = [x for x in sys.argv[1:] if not x.startswith("-")]
    if not os.path.exists(os.path.join(P.REPO, "work", "target", "c2.dll")):
        print("derive17_saved: skipped: no MSVC-2012-Decomp, set up, at %s" % P.REPO)
        return 0
    if not os.path.exists(SAVED) and "--record" not in sys.argv:
        print("derive17_saved: no saved answers yet (%s): record them from the Python version (commit 781f04f8) first" % os.path.relpath(SAVED, P.HERE))
        return 1
    old = json.load(open(SAVED)) if os.path.exists(SAVED) else {}
    with tempfile.TemporaryDirectory(prefix="derive17saved_") as tree:
        P.copy(json.loads(P.gzip.open(P.SAVED).read())["commit"], tree)
        runs = [r for r in RUNS.items() if not words or any(w in r[0] for w in words)]
        with cf.ThreadPoolExecutor(int(os.environ.get("PROVE_JOBS", "3"))) as ex:
            got = dict(ex.map(lambda r: answer(tree, r), runs))
    if "--record" in sys.argv:
        with open(SAVED, "w", newline="\n") as f:
            json.dump(dict(old, **got), f, indent=1, sort_keys=True)
            f.write("\n")
        print("derive17_saved: %d answers recorded" % len(got))
        return 0
    bad = [n for n, g in got.items() if g != old.get(n)]
    for n in bad:
        print("DIFFERENT " + n)
        if "-v" in sys.argv:
            print("  saved %s\n  now   %s" % (json.dumps(old.get(n), indent=1), json.dumps(got[n], indent=1)))
    print("derive17_saved: %d of %d the same" % (len(got) - len(bad), len(got)))
    return int(bool(bad))


if __name__ == "__main__":
    sys.exit(main())
