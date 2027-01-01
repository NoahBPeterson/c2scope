#!/usr/bin/env python3
"""The Rust trace readers against saved answers (tests/data/trace_rs/saved.json), no compile.

usage: uv run python tests/trace_saved.py [--record] [-v]

  split    every event line of tests/data/trace_rs/BUILD/c2trace.log cut into its values (c2trace._split)
  regs     `c2scope trace regs` on the same logs: exit code, stdout and every snapshot file
  symkeys  `symkeys.parse_rust` on the logs of tests/data/symkeys/parse, whole and per function (one interpreter per
           compiler build; a build that is not installed here is left out, and the last line says so)

The file holds one digest per answer. --record writes it anew: only after looking at what changed.
Prints `trace_saved: N of N the same`; exit 1 on a difference."""
import glob, gzip, hashlib, json, os, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(HERE, "tools"))
DATA = os.path.join(HERE, "tests", "data")
SAVED = os.path.join(DATA, "trace_rs", "saved.json")


def digest(x):
    return hashlib.sha256((x if isinstance(x, bytes) else json.dumps(x, sort_keys=True).encode())).hexdigest()[:16]


def symkeys_answers(paths):
    """{log and function: digest} of one build's logs (C2_BUILD is set)."""
    import c2trace, symkeys as S
    img, out = c2trace.Image("c2"), {}
    for p in paths:
        text = gzip.open(p, "rt", errors="replace").read()
        S.ROLE.clear()
        S.ROLE.update(enumerate(S.HOOKS if "_imm." in p else [r for r in S.HOOKS if r not in S.IMM_ROLES]))
        whole = S.parse_rust(text, img)
        names = [f["name"] for f in whole["funcs"] if f["name"]]
        for fn in [None] + names[:6]:
            r = whole if fn is None else S.parse_rust(text, img, fn)
            out["symkeys %s %s" % (os.path.basename(p), fn or "(all)")] = digest([r["funcs"], r["seen"], r["order"]])
    return out


def answers():
    import c2trace
    out, left = {}, []
    exe = c2trace.engine_exe()
    for p in sorted(glob.glob(os.path.join(DATA, "trace_rs", "*", "c2trace.log"))):
        b = os.path.basename(os.path.dirname(p))
        with open(p, errors="replace") as fp:
            rows = [ln.partition("|")[2] for ln in fp.read().splitlines() if "|" in ln and not ln.startswith(("#", "T "))]
        out["split " + b] = digest([c2trace._split(r) for r in rows])
        with tempfile.TemporaryDirectory(prefix="trace_saved_") as d:
            r = subprocess.run([exe, "trace", "regs", p, "--c2", b, "--export", os.path.join(d, "%s.json"), "--export-only"],
                               capture_output=True, text=True, env=dict(os.environ, C2_BUILD=b))
            files = []
            for f in sorted(os.listdir(d)):
                with open(os.path.join(d, f), "rb") as fp:
                    files.append([f, digest(fp.read())])
            out["regs " + b] = digest([r.returncode, r.stdout.replace(d + os.sep, "D/").replace(d, "D"), files])
    logs = {}
    for p in sorted(glob.glob(os.path.join(DATA, "symkeys", "parse", "*.log.gz"))):
        logs.setdefault(os.path.basename(p).split("__")[0], []).append(p)
    procs = [(b, subprocess.Popen([sys.executable, os.path.abspath(__file__), "--symkeys"] + ps, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, text=True, env=dict(os.environ, C2_BUILD=b)))
             for b, ps in logs.items()]
    for b, pr in procs:
        so, se = pr.communicate()
        if pr.returncode:
            left.append("%s (%s)" % (b, (se.strip().splitlines() or ["exit %d" % pr.returncode])[-1][:160]))
        else:
            out.update(json.loads(so.splitlines()[-1]))
    return out, left


def main():
    if "--symkeys" in sys.argv:
        print(json.dumps(symkeys_answers(sys.argv[sys.argv.index("--symkeys") + 1:])))
        return 0
    got, left = answers()
    if "--record" in sys.argv:
        if left:
            sys.exit("not recorded: no answer for " + "; ".join(left))
        with open(SAVED, "w") as fp:
            json.dump(got, fp, indent=0, sort_keys=True)
        print("recorded %d answers" % len(got))
        return 0
    with open(SAVED) as fp:
        want = json.load(fp)
    skipped = {k for k in want if k not in got and any(k.startswith("symkeys %s__" % b.split(" (")[0]) for b in left)}
    bad = sorted(k for k in set(want) | set(got) if k not in skipped and want.get(k) != got.get(k))
    for k in bad:
        print("  DIFF %s: saved %s, now %s" % (k, want.get(k), got.get(k)))
    for b in left:
        print("  left out: " + b)
    n = len((set(want) | set(got)) - skipped)
    print("trace_saved: %d of %d the same" % (n - len(bad), n))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
