"""Is neartriage right about what the real compiler does with odd C++? A fuzz test, not part of the suite.

usage: uv run python tests/oddsyntax/run.py [--seed N] [--n 150] [--builds 17.00 17.00-x86] [--jobs 3] [--dir DIR]

gen.py writes N random functions of odd constructs (Duff's device, comma chains, 3[p], -~x, nested ?:, goto loops,
bitfields, switch fall-through, virtual calls) and ~23 permutations of each, one edit per function: the same meaning
(a < b as b > a, an if inverted, a for as a goto loop) or another one (a constant off by one, <= for <, an extra call).
Each build's cl compiles all of it (/O2 and /O1, one object per permutation). check.py then compares neartriage's verdict
on every (original, permutation) pair with an oracle written from the class definitions that shares no code with it, and
asks for the verdict with the inputs swapped. The oracle abstains on mixed differences. A disagreement is a question, not a
bug: read it with show.py (known: the oracle pairs by position, so it calls some moved instructions `values`).
About a minute for a seed: 92 compiles, 11,500 pairs. docs/c2/neartriage.md section 4."""
import argparse, collections, glob, json, os, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(os.path.dirname(HERE))
ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
ap.add_argument("--seed", type=int, default=1); ap.add_argument("--n", type=int, default=150)
ap.add_argument("--builds", nargs="+", default=["17.00", "17.00-x86"]); ap.add_argument("--jobs", type=int, default=3)
ap.add_argument("--dir"); a = ap.parse_args()
d = a.dir or tempfile.mkdtemp(prefix="oddsyntax_")
py = lambda *c, **env: subprocess.run([sys.executable] + list(c), cwd=ROOT, env=dict(os.environ, **env), capture_output=True, text=True)
py(os.path.join(HERE, "gen.py"), str(a.seed), str(a.n), d).check_returncode()
srcs = sorted(glob.glob(os.path.join(d, "*.cpp")))


def cl(job):
    b, o, f = job
    out = os.path.join(d, "%s-%s" % (b, o), os.path.basename(f)[:-4] + ".obj"); os.makedirs(os.path.dirname(out), exist_ok=True)
    r = py("tools/msvc.py", "cl", "/nologo", "/c", "/TP", "/" + o, "/Gy", "/GS-", "/w", "/Fo" + out, f, C2_BUILD=b)
    return None if os.path.isfile(out) else "%s %s %s: %s" % (b, o, os.path.basename(f), (r.stdout + r.stderr)[-300:])


with ThreadPoolExecutor(a.jobs) as ex:
    bad = [x for x in ex.map(cl, [(b, o, f) for b in a.builds for o in ("O2", "O1") for f in srcs]) if x]
    if bad:
        sys.exit("compiles failed:\n" + "\n".join(bad[:5]))
    for r in ex.map(lambda b: py(os.path.join(HERE, "check.py"), d, b + "-O2", b + "-O1", C2_BUILD=b), a.builds):
        if r.returncode:
            sys.exit(r.stderr[-2000:])
R = [r for b in a.builds for r in json.load(open("%s/rows-%s.json" % (d, b)))]
judged = [r for r in R if r["ok"] is not None]; bad = [r for r in judged if not r["ok"]]
print("seed %d, %s: %d pairs, %d crashes, %d judged, %d disagree, %d with another class when swapped" % (
    a.seed, " ".join(a.builds), len(R), sum(r["cls"] == "CRASH" for r in R), len(judged), len(bad), sum(r["cls"] != r["rev"] for r in R)))
g = collections.defaultdict(list); [g[r["why"]].append(r) for r in R]
for w, l in sorted(g.items(), key=lambda x: -len(x[1])):
    print("  %-56s %6d  %s" % (w, len(l), dict(collections.Counter(r["cls"] for r in l).most_common(6))))
for r in bad[:12]:
    print("  ? %s,%s,%s  %s: %s" % (r["cfg"], r["m"], r["f"], r["why"], r["cls"]))
print("objects and rows in " + d)
sys.exit(any(r["cls"] == "CRASH" or (r["cls"] == "match") != (r["why"] == "same text") and r["why"] != "only pads differ" for r in R))
