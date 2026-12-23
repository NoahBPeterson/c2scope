#!/usr/bin/env python3
"""Which c2 pass makes two sources of one function part ways: the IL of both at the entry of every pass, compared.

usage: passwalk.py run OUT.jsonl --bench RUN [--status DIFF] [--vas FILE] [--jobs N] [--limit N]
       passwalk.py table OUT.jsonl

`run` traces, for each function of a lifter bench run (work/lbench/spore/RUN), the project's real source and the
lifted C++, and stores per pass entry the number of IL lines that differ (registers, temps, labels, addresses,
symbol names and signedness erased; SequenceMatcher). `table` sums, per pass, the lines a pass ADDED to and REMOVED from that distance:
a pass that adds is one whose decision turns a small difference in the source into a larger one.
A distance is of shapes: two temps swapped in one shape do not count (the register passes show only as added copies).
"""
import argparse, collections, json, os, re, sys, time
from concurrent.futures import ProcessPoolExecutor
os.environ.setdefault("C2_BUILD", "15.00.30729.1")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import seqmatch
PASSES = """Inline PtInlGetRemainder FgSimpleFoldCmps FgDFOReorderLoopRecog OptFuncExpr GlobalOptimize GoptCanonicalize
GoptReverseCopyProp GoptSingleUseCopyProp LurUnroll HshBuildTable LoptInitFunc LoptTermFunc GoptLocalCopyPropagation
GoptCleanUp GoptTermFunc ItfFuncInterf2 dop2_Codegen FgReturnValueMerge Lower dop2_PostLowerPreRegAllocGlobalOpts Peeps
FgEarlyTailDup Globregs Color dop2_CodegenUpdate dop2_PostCodegenFlowOpts dop2_CodegenFinish LateGlobalOptimize
dop2_FinalFlowOpts FgCodeMotion dop2_PreEncode MscClean Schedule MdmSuperHack dop2_EncodeAndRelated
EncEmitFunc""".split()
CORPUS = "work/corpus/spore_hand.jsonl"
_S = {}


def shape(lines):
    """One string per instruction: opcode, and each operand with everything erased that a spelling may rename."""
    out = []
    for l in lines:
        if l[:2] == "L ":
            out.append("L")
        if l[:2] not in ("I ", "C "):
            continue
        if l[0] == "C":
            out.append("C " + " ".join(l.split()[2:4]))
            continue
        head, _, body = l.partition("|")
        op = head.split()[2]
        body, _, notes = body.partition(" ; ")
        cc = re.search(r"cc=\w+", notes)
        toks = []
        for t in body.split():
            if t == "<-":
                toks.append(t)
                continue
            ty = re.search(r":([0-9a-f]+|r?\?/[0-9a-f]+)$", t)
            ty = re.sub(r"^[123](?=[0-9a-f]{3}$)", "i", ty.group(1)) if ty else ""     # int, unsigned, pointer: one class
            if t.startswith("["):
                d = re.search(r"([+-](?:0x)?\w+)\]", t)
                d = d.group(1) if d and re.fullmatch(r"[+-](0x)?[0-9a-f]+", d.group(1)) else ""
                toks.append("M%s%s:%s" % ("*" if "*" in t else "", d, ty))
            elif re.match(r"-?(0x)?[0-9a-f]+(:|$)", t) and not re.match(r"[a-z]", t):
                toks.append(t.split(":")[0] + ":" + ty)
            else:
                toks.append("R:" + ty)
        out.append(op + (" " + cc.group(0) if cc else "") + " " + " ".join(toks))
    return out


def init():
    os.environ.update(MSVC_REMOTE="0", C2TRACE_REMOTE="0", EFFECTMINE_ALLOW_LOCAL="1")
    import flagfix, corpus as cm, c2trace, c2il, icount
    from image import Image
    c = cm.Corpus(CORPUS)
    img = Image("c2")
    got = dict((n, va) for n, va, _ in icount.resolve(img, PASSES))
    _S.update(c=c, rows={r["va"]: r for r in c.rows}, exe=c.image(), img=img, flagfix=flagfix, c2trace=c2trace, c2il=c2il,
              hooks=[(n, got[n]) for n in PASSES if got.get(n)], missing=[n for n in PASSES if not got.get(n)])


def trace(src, func, cl):
    T, I = _S["c2trace"], _S["c2il"]
    _i, hk, rc, _o, log = T.run_trace(src, ["%x%s" % (va, I.SPEC) for _, va in _S["hooks"]], cl, keep=None, quiet=True, func=func)
    base = lambda n: n.strip('"').lstrip("?_").split("@")[0]
    got = I.parse(log, hk, func)
    ex = [g for g in got if g[2].strip('"') == func or base(g[2]) == func] or got
    seen, out = collections.Counter(), {}
    for p, lines, _f in ex:
        p = p.lstrip("@").split("@")[0].lstrip("?")
        seen[p] += 1
        if seen[p] == 1:
            out[p] = lines
    return out


def one(a):
    va, run = a
    r = _S["rows"][va]
    o = dict(va=va, size=r["size"])
    t = time.time()
    try:
        fl = _S["flagfix"].fix(r["flags"], bytes(_S["exe"].bytes_at(int(va, 16), r["size"])), int(va, 16), r["c2"])
        A = trace(r["src"], r["sym"], r["flags"].split() + r.get("inc", []) + _S["c"].head.get("src_inc", []))
        B = trace("%s/src/%s.cpp" % (run, va), "FUN_" + va, fl.split())
        o["passes"] = []
        for p, _ in _S["hooks"]:
            if p in A and p in B:
                x, y = shape(A[p]), shape(B[p])
                d, ops = 0, collections.Counter()
                for op, i, j, k, l in seqmatch.SequenceMatcher(None, x, y, autojunk=False).get_opcodes():
                    if op != "equal":
                        d += max(j - i, l - k)
                        ops.update("-" + s.split()[0] for s in x[i:j]); ops.update("+" + s.split()[0] for s in y[k:l])
                o["passes"].append([p, len(x), len(y), d, ops.most_common(8)])
    except (Exception, SystemExit) as e:
        o["err"] = repr(e)[:200]
    o["secs"] = round(time.time() - t, 1)
    return o


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["run", "table"]); ap.add_argument("out")
    ap.add_argument("--bench"); ap.add_argument("--status", default="DIFF"); ap.add_argument("--vas")
    ap.add_argument("--jobs", type=int, default=4); ap.add_argument("--limit", type=int)
    a = ap.parse_args()
    if a.cmd == "run":
        run = "work/lbench/spore/" + a.bench
        L = [json.loads(l) for l in open(run + "/results.jsonl")]
        want = set(open(a.vas).read().split()) if a.vas else None
        have = {json.loads(l)["va"] for l in open(a.out)} if os.path.exists(a.out) else set()
        V = [x["va"] for x in L if (x["va"] in want if want else x["status"] == a.status) and x["va"] not in have
             and x.get("c2") == "15.00" and os.path.exists("%s/src/%s.cpp" % (run, x["va"]))][:a.limit]
        cls = {x["va"]: x.get("cls") for x in L}
        with ProcessPoolExecutor(a.jobs, initializer=init) as ex, open(a.out, "a") as f:
            for k, o in enumerate(ex.map(one, [(v, run) for v in V])):
                o["cls"] = cls[o["va"]]
                f.write(json.dumps(o) + "\n"); f.flush()
                if k % 10 == 9:
                    print(k + 1, "of", len(V), flush=True)
        return
    L = [json.loads(l) for l in open(a.out)]
    ok = [o for o in L if o.get("passes")]
    print("%d functions, %d traced, %d failed" % (len(L), len(ok), len(L) - len(ok)))
    print("already different at the first pass seen: %d" % sum(o["passes"][0][3] > 0 for o in ok))
    add, rem, nf, first, end = (collections.Counter() for _ in range(5))
    for o in ok:
        P = o["passes"]
        for (p, _, _, d, _), (_q, _, _, e, _) in zip(P, P[1:]):
            if e > d:
                add[p] += e - d; nf[p] += 1
                if d == 0: first[p] += 1
            rem[p] += max(0, d - e)
    print("%-38s %6s %6s %6s %6s" % ("from this pass's entry to the next", "added", "removed", "funcs", "first"))
    for p in PASSES:
        if add[p] or rem[p]:
            print("%-38s %6d %6d %6d %6d" % (p, add[p], rem[p], nf[p], first[p]))


if __name__ == "__main__":
    main()
