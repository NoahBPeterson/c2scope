#!/usr/bin/env python3
"""Every single catalogue edit of each of the 22 genuine near-matches, compiled (no budget): does ANY one edit
improve, and how often does each family change the code at all at 6251?  This is a diagnostic over the whole
single-edit neighbourhood, not a budget-comparable benchmark (bench_genuine.py is).
-> results/genuine_single_sweep.json (per case written incrementally to results/single_sweep/<ADDR>.json)."""
import collections
import glob
import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import s3common as S  # noqa: E402
import transforms as T  # noqa: E402

OUT = HERE / "results/single_sweep"
OUT.mkdir(parents=True, exist_ok=True)
inv = S.inventory()
for p in sorted(glob.glob(str(HERE / "cases/*.cpp"))):
    a = os.path.basename(p)[:8]
    out = OUT / (a + ".json")
    if out.exists():
        continue
    r = inv[a]
    va, size, sym, flag = int(a, 16), r["original"] * 4, r["symbol"], r["flag"]
    text = open(p).read()
    base = S.evaluate(text, flag, va, size, sym)
    rows = []
    for e in T.all_edits(text, sym):
        ev = S.evaluate(e.apply(text), flag, va, size, sym)
        rows.append({"family": e.family, "line": e.line, "note": e.note[:160], "compiled": ev["diffs"] is not None,
                     "diffs": ev["diffs"], "changed": ev["hash"] is not None and ev["hash"] != base["hash"]})
    out.write_text(json.dumps({"address": a, "baseline": base["diffs"], "edits": rows}, indent=1))
    best = min((x["diffs"] for x in rows if x["diffs"] is not None), default=None)
    print(a, base["diffs"], "edits", len(rows), "best single", best, flush=True)

fam = collections.defaultdict(lambda: collections.Counter())
cases = []
for f in sorted(OUT.glob("8*.json")):
    d = json.loads(f.read_text())
    b = d["baseline"]
    imp = [x for x in d["edits"] if x["diffs"] is not None and x["diffs"] < b]
    cases.append({"address": d["address"], "baseline": b, "edits": len(d["edits"]),
                  "best_single": min((x["diffs"] for x in d["edits"] if x["diffs"] is not None), default=None),
                  "improving_edits": [(x["family"], x["line"], x["note"], x["diffs"]) for x in imp]})
    for x in d["edits"]:
        c = fam[x["family"]]
        c["edits"] += 1
        c["compile_fail"] += not x["compiled"]
        c["code_changed"] += x["changed"]
        c["improved"] += x["compiled"] and x["diffs"] < b
        c["regressed"] += x["compiled"] and x["diffs"] > b
agg = {"cases": len(cases), "cases_with_an_improving_single_edit": sum(bool(c["improving_edits"]) for c in cases),
       "edits": sum(c["edits"] for c in cases), "by_family": {k: dict(v) for k, v in sorted(fam.items())}}
(HERE / "results/genuine_single_sweep.json").write_text(json.dumps({"aggregate": agg, "cases": cases}, indent=1))
print(json.dumps(agg, indent=1))
