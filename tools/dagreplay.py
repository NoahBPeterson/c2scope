"""Replay c2's scheduler on dagsim's predicted DAG and compare the issue order with the trace."""
import sys, glob; sys.path.insert(0, 'tools')
import dagsim as D, schedwant as W, c2sched
from collections import Counter
import os
LATMODE = sys.argv[1] if len(sys.argv) > 1 else "node"
TRACE_LAT = os.environ.get("TRACE_LAT") == "1"          # 1: node latencies from the trace instead of the model
files = sys.argv[2:] or glob.glob('work/c2model/sk3/*/c2trace.log')
c = Counter()
for f in sorted(files):
    for name, ins, r, _ in D.regions_of(open(f, errors='replace').read()):
        txt = {t: op for t, op, *_ in ins}
        dsss = {t: (ds, ss) for t, op, ds, ss in ins}
        R = W.Region(r, txt)
        if len(R.N) < 2:
            continue
        want = R.order
        base, _ = R.replay(R.edges)
        got = D.build(ins)
        N = R.N
        edges = []
        for (a, b), typ in got.items():
            b = 0 if b == -1 else b
            if typ & 1:
                lat = (N[a]["lat"] if TRACE_LAT else D.node_latency(txt[a], N[a]["op"], *dsss[a], c2sched.op_cost)) \
                    if a in N else 0
                if N.get(b, {}).get("op") is not None and txt.get(b) == "_jcc" and txt.get(a) in D.FLAG_OPS:
                    lat = 1
            elif typ & 0x20 and a in N:                   # DagChkSymDefs (symbol against symbol): 1; memref: 0
                sym = lambda o: o.kind in ("named", "slot")
                lat = 1 if b in dsss and any(sym(d) and sym(u) and D.interf(d, u)[0]
                                             for d in dsss[a][0] for u in dsss[b][1]) else 0
            else:
                lat = 0
            edges.append((a, b, lat, typ))
        mine, _ = R.replay(edges)
        c['regions'] += 1
        c['base ok'] += base == want
        c['model ok'] += mine == want
        c['model = base'] += mine == base
        if mine != want and base == want and '-v' in LATMODE:
            print(name, len(N))
print(dict(c))
