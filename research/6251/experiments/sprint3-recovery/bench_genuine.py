#!/usr/bin/env python3
"""Benchmark search.py on the same 22 genuine near-matches as ../sprint2-realize (cases/ = byte copies of
sprint2-realize/cases, checked by SHA-256 on every run), with Sprint 2's budget: at most 60 compiles and 240 s per
case (sprint2-realize/results.json config: max_compiles 60, timeout_s 240).

Per case: results/genuine/<ADDR>.json (written as soon as the case ends; --resume skips finished cases),
candidates/genuine/<ADDR>.cpp when the best text differs from the input (file named ADDR.cpp for match.py).
Both the input and the best candidate are verified with tools/match.py (s3common.match_py); an improvement counts
only when match.py's equal count improves too.  summary: results/genuine/summary.json and .csv.
"""
import argparse
import csv
import hashlib
import json
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import s3common as S  # noqa: E402
import search as Q  # noqa: E402

S2 = HERE.parent / "sprint2-realize"
OUT = HERE / "results/genuine"
CAND = HERE / "candidates/genuine"


def sprint2_rows():
    rows = {}
    with open(S2 / "results.csv", newline="") as f:
        for r in csv.DictReader(f):
            rows[r["address"]] = r
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--budget", type=int, default=60)
    ap.add_argument("--time", type=int, default=240)
    ap.add_argument("--only", nargs="*")
    ap.add_argument("--resume", action="store_true")
    ap.add_argument("--tag", default="genuine", help="results/<tag>, candidates/<tag> (another budget: another tag)")
    a = ap.parse_args()
    global OUT, CAND
    OUT, CAND = HERE / 'results' / a.tag, HERE / 'candidates' / a.tag
    OUT.mkdir(parents=True, exist_ok=True)
    CAND.mkdir(parents=True, exist_ok=True)
    inv = S.inventory()
    s2 = sprint2_rows()
    addrs = sorted(s2)
    if a.only:
        addrs = [x for x in addrs if x in a.only]
    for addr in addrs:
        out = OUT / (addr + ".json")
        if a.resume and out.exists():
            continue
        src = HERE / "cases" / (addr + ".cpp")
        raw = src.read_bytes()
        s2raw = (S2 / "cases" / (addr + ".cpp")).read_bytes()
        assert raw == s2raw, "case differs from sprint2-realize's copy: " + addr
        r = inv[addr]
        va, size, sym, flag = int(addr, 16), r["original"] * 4, r["symbol"], r["flag"]
        text = src.read_text()
        t0 = time.time()
        res = Q.search(text, sym, va, size, flag, budget=a.budget, time_s=a.time)
        best_text = res.pop("best_text")
        rec = {"address": addr, "symbol": sym, "flag": flag, "size_bytes": size,
               "input_sha256": hashlib.sha256(raw).hexdigest(), "sprint2": s2[addr], **res}
        rec["match_py_input"] = Q.verify(src, sym, va, flag)
        if best_text != text:
            cp = CAND / (addr + ".cpp")
            cp.write_text(best_text)
            rec["candidate"] = str(cp)
            rec["match_py_best"] = Q.verify(cp, sym, va, flag)
        else:
            rec["candidate"] = None
            rec["match_py_best"] = rec["match_py_input"]
        mi, mb = rec["match_py_input"].get("equal"), rec["match_py_best"].get("equal")
        rec["outcome"] = ("exact" if rec["match_py_best"].get("exact") else
                          "improved" if (mi is not None and mb is not None and mb > mi) else
                          "x360_only_improvement" if (res["best_diffs"] is not None and
                                                      res["best_diffs"] < (res["baseline_diffs"] or 0)) else
                          "unchanged" if res["baseline_diffs"] is not None else "baseline_failed")
        rec["wall_s"] = round(time.time() - t0, 2)
        out.write_text(json.dumps(rec, indent=1))
        print("%s %s x360 %s->%s match.py %s->%s compiles %d %s" % (
            addr, rec["outcome"], res["baseline_diffs"], res["best_diffs"], mi, mb, res["compiles"], res["stop"]),
            flush=True)
    summarize()


def summarize():
    rows = []
    for p in sorted(OUT.glob("8*.json")):
        r = json.loads(p.read_text())
        rows.append({"address": r["address"], "category": r["sprint2"]["category"], "group": r["sprint2"]["group"],
                     "s2_base": r["sprint2"]["base_x360_diffs"], "s2_best": r["sprint2"]["best_x360_diffs"],
                     "s2_outcome": r["sprint2"]["outcome"], "s2_compiles": r["sprint2"]["compiles"],
                     "s3_base": r["baseline_diffs"], "s3_best": r["best_diffs"],
                     "match_in": r["match_py_input"].get("equal"), "match_best": r["match_py_best"].get("equal"),
                     "total": r["match_py_input"].get("total"), "outcome": r["outcome"],
                     "compiles": r["compiles"], "elapsed_s": r["elapsed"], "stop": r["stop"],
                     "steps": " ; ".join("%s@%d %s->%s" % (s["family"], s["line"], s["from"], s["to"])
                                         for s in r["steps"]),
                     "candidate": r["candidate"] or ""})
    if not rows:
        return
    with open(OUT / "summary.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    agg = {"cases": len(rows), "outcomes": {}, "compiles_total": sum(r["compiles"] for r in rows),
           "x360_diffs_base_total": sum(r["s3_base"] or 0 for r in rows),
           "x360_diffs_best_total": sum(r["s3_best"] or 0 for r in rows)}
    for r in rows:
        agg["outcomes"][r["outcome"]] = agg["outcomes"].get(r["outcome"], 0) + 1
    (OUT / "summary.json").write_text(json.dumps({"aggregate": agg, "rows": rows}, indent=1))
    print(json.dumps(agg, indent=1))


if __name__ == "__main__":
    main()
