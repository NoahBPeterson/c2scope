#!/usr/bin/env python3
"""The real source against the lifted unit, compared in c2's IL at Lower's entry: what the lifter should have written.

usage: ilcmp.py one   CORPUS VA [--run RUNDIR] [-v]          one function: each IL difference at the real source's line
       ilcmp.py batch CORPUS --run RUNDIR [--n N] [--jobs J] [--out FILE]
                                                             the misses of a lift run: difference patterns by frequency

Both sides are our own compiles (the real source of a matched function from the corpus, and the lifter's unit of the
same function from an lbench run's src/), traced at Lower's entry (lift.trace), so both IL streams are exact: no lifting
of machine code is involved. The tokens are lift.py's (docs/c2/lift.md §2: ld, st, rmw.OP, OP:K,K, cmp, jcc, push,
call, copy, f.*). A difference is an aligned stretch where the two token lists disagree, reported as
`real [tokens] | lifted [tokens]` at the real source's line: `real [rmw.or] | lifted [ld or:R,C st:R]` says the
original's source ORs into memory where the lifter loads, ORs and stores.

Run with C2_BUILD set for the corpus's build (the tracer hooks are per build); `batch` sets it from the corpus.
"""
import argparse, collections, json, os, re, subprocess, sys
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

import corpus as corpusmod


def tokens(il):
    import lift
    return [(t[1], t[3]) for t in lift.lift_il(il)]


def align(a, b):
    """aligned stretches where the token lists differ: [(i0, i1, j0, j1)]"""
    import seqmatch
    sm = seqmatch.SequenceMatcher(None, a, b, autojunk=False)
    return [(i1, i2, j1, j2) for op, i1, i2, j1, j2 in sm.get_opcodes() if op != "equal"], \
        sum(bl.size for bl in sm.get_matching_blocks())


def compare(corp, row, lifted_src):
    import lift
    real_cl = row["flags"].split() + row.get("inc", []) + corp.head.get("src_inc", [])
    il_r, _c, _l = lift.trace(row["src"], row["sym"], real_cl)
    il_l, _c2, _l2 = lift.trace(lifted_src, "FUN_%s" % row["va"], row["flags"].split())
    R, L = tokens(il_r), tokens(il_l)
    rt, lt = [t for t, _ in R], [t for t, _ in L]
    diffs, same = align(rt, lt)
    out = []
    for i0, i1, j0, j1 in diffs:
        line = next((R[k][1] for k in range(i0, min(i1 + 1, len(R))) if R[k][1]), None)
        out.append(dict(line=line, real=rt[i0:i1], lifted=lt[j0:j1]))
    return dict(va=row["va"], real_n=len(rt), lifted_n=len(lt), same=same, diffs=out)


def pattern(d):
    """A difference's family key: the real and lifted tokens with operand kinds kept, consecutive repeats collapsed."""
    def squash(ts):
        out = []
        for t in ts:
            if not out or out[-1] != t:
                out.append(t)
        return " ".join(out[:6]) + (" .." if len(out) > 6 else "")
    return "real [%s] | lifted [%s]" % (squash(d["real"]), squash(d["lifted"]))


def src_line(path, n):
    try:
        return open(path, errors="replace").read().splitlines()[n - 1].strip()[:110]
    except Exception:
        return ""


def cmd_one(a):
    corp = corpusmod.Corpus(a.corpus)
    row = next(r for r in corp.rows if r["va"] == a.va.lower().replace("0x", "").zfill(8))
    lifted = os.path.join(a.run, "src", row["va"] + ".cpp")
    r = compare(corp, row, lifted)
    print("%s: real %d tokens, lifted %d, aligned %d (%.0f%%)" % (r["va"], r["real_n"], r["lifted_n"], r["same"],
                                                                100.0 * r["same"] / max(1, r["real_n"])))
    for d in r["diffs"]:
        print("  line %-5s %s" % (d["line"], pattern(d)))
        if a.verbose and d["line"]:
            print("             %s" % src_line(row["src"], d["line"]))


def one_job(args):
    corpus_path, va, run, build = args
    p = subprocess.run([sys.executable, os.path.abspath(__file__), "_json", corpus_path, va, "--run", run],
                       capture_output=True, text=True, env=dict(os.environ, C2_BUILD=build), timeout=600)
    try:
        return json.loads(p.stdout.strip().splitlines()[-1])
    except Exception:
        return dict(va=va, error=(p.stderr or p.stdout)[-300:])


def cmd_json(a):
    corp = corpusmod.Corpus(a.corpus)
    row = next(r for r in corp.rows if r["va"] == a.va)
    try:
        r = compare(corp, row, os.path.join(a.run, "src", row["va"] + ".cpp"))
    except Exception as e:
        r = dict(va=a.va, error="%s: %s" % (type(e).__name__, str(e)[:200]))
    print(json.dumps(r))


def cmd_batch(a):
    import lbench
    corp = corpusmod.Corpus(a.corpus)
    byva = {r["va"]: r for r in corp.rows}
    res = [json.loads(l) for l in open(os.path.join(a.run, "results.jsonl"))]
    want = [x["va"] for x in res if x["status"] == "DIFF" and x.get("cls") in ("structure", "lost")
            and byva.get(x["va"], {}).get("src") and byva[x["va"]].get("sym")
            and (not a.max_size or x["size"] <= a.max_size)]
    want = want[:a.n] if a.n else want
    jobs = [(a.corpus, v, a.run, lbench.c2_name(byva[v]["c2"])) for v in want]
    with ThreadPoolExecutor(a.jobs) as ex:
        got = list(ex.map(one_job, jobs))
    fam, ex_of, nfun = collections.Counter(), {}, collections.Counter()
    ok = [g for g in got if "diffs" in g]
    for g in ok:
        seen = set()
        for d in g["diffs"]:
            k = pattern(d)
            fam[k] += 1
            if k not in seen:
                nfun[k] += 1
                seen.add(k)
            ex_of.setdefault(k, (g["va"], d["line"]))
    out = a.out or os.path.join(a.run, "ilcmp.json")
    with open(out, "w") as f:
        json.dump(dict(functions=len(ok), errors=[g for g in got if "error" in g][:20],
                       results=got, families=[dict(pattern=k, n=n, functions=nfun[k], example=ex_of[k])
                                              for k, n in fam.most_common()]), f, indent=1)
    print("%d functions compared (%d errors); aligned share median %.0f%%" % (
        len(ok), len(got) - len(ok),
        sorted(100.0 * g["same"] / max(1, g["real_n"]) for g in ok)[len(ok) // 2] if ok else 0))
    print("difference families (functions, occurrences, example va:line):")
    for k, n in fam.most_common(a.top):
        va, ln = ex_of[k]
        print("  %4d %5d  %-70s %s:%s" % (nfun[k], n, k[:70], va, ln))
    print("wrote", out)


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    o = sub.add_parser("one")
    o.add_argument("corpus")
    o.add_argument("va")
    o.add_argument("--run", required=True)
    o.add_argument("-v", "--verbose", action="store_true")
    j = sub.add_parser("_json")
    j.add_argument("corpus")
    j.add_argument("va")
    j.add_argument("--run", required=True)
    b = sub.add_parser("batch")
    b.add_argument("corpus")
    b.add_argument("--run", required=True)
    b.add_argument("--n", type=int, default=60)
    b.add_argument("--max-size", type=int)
    b.add_argument("--jobs", type=int, default=3)
    b.add_argument("--top", type=int, default=30)
    b.add_argument("--out")
    a = ap.parse_args()
    {"one": cmd_one, "_json": cmd_json, "batch": cmd_batch}[a.cmd](a)


if __name__ == "__main__":
    main()
