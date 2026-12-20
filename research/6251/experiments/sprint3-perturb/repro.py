"""Reproducibility + inverse check for perturb.py results (run after a crash-resume; touches only work/repro/).

1. inverse: apply each variant's inverse_edit to its perturbed source in memory -> must be byte-identical to baseline copy
   and to the canonical sha256 recorded at run time.
2. repro: recompile a fresh copy of every mismatching variant (+ a seeded sample of no-effect variants and baselines)
   in work/repro/<set>/<ADDR>/<vid>/ and compare verdict, equal/total, words_sha1 and diag category with the stored run.

usage: python repro.py --controls 60 --seed 3 --workers 12   -> results/repro.json
"""
import argparse, hashlib, json, random, shutil, sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from perturb import compile_and_check, job_for  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--controls", type=int, default=60)
    ap.add_argument("--baselines", type=int, default=20)
    ap.add_argument("--seed", type=int, default=3)
    ap.add_argument("--workers", type=int, default=12)
    a = ap.parse_args()
    rnd = random.Random(a.seed)
    inv = {"checked": 0, "identical_to_baseline": 0, "identical_to_canonical_sha": 0, "failures": []}
    picks = []
    for s in ("pilot", "ext"):
        raw = json.loads((HERE / "results" / ("%s_raw.json" % s)).read_text())
        ctrl, bases = [], []
        for c in raw["cases"]:
            base = Path(c["baseline_copy"]).read_bytes()
            bases.append((s, c, None))
            for v in c["variants"]:
                t = Path(v["path"]).read_bytes().decode("utf-8")
                ie = v["inverse_edit"]
                inv["checked"] += 1
                if t.count(ie["old_text"]) >= 1:
                    # replace at the recorded span start (old_text may also occur elsewhere)
                    st = v["byte_span"][0]
                    tb = t.encode("utf-8")
                    rec = tb[:st] + ie["new_text"].encode("utf-8") + tb[st + len(ie["old_text"].encode("utf-8")):]
                else:
                    rec = b""
                ok1 = rec == base
                ok2 = hashlib.sha256(rec).hexdigest() == c["canonical_sha256"]
                inv["identical_to_baseline"] += ok1
                inv["identical_to_canonical_sha"] += ok2
                if not (ok1 and ok2):
                    inv["failures"].append("%s:%s" % (c["address"], v["variant_id"]))
                if v["result"].get("exact"):
                    ctrl.append((s, c, v))
                else:
                    picks.append((s, c, v))
        picks += rnd.sample(ctrl, min(len(ctrl), a.controls if s == "ext" else 10))
        picks += rnd.sample(bases, min(len(bases), a.baselines if s == "ext" else 4))
    jobs = []
    for s, c, v in picks:
        vid = v["variant_id"] if v else "baseline"
        src = Path(v["path"] if v else c["baseline_copy"])
        d = HERE / "work" / "repro" / s / c["address"] / vid
        d.mkdir(parents=True, exist_ok=True)
        dst = d / src.name
        shutil.copyfile(src, dst)
        jobs.append(job_for(c, dst, "repro-" + vid))
    rows, agree = [], 0
    with ProcessPoolExecutor(a.workers) as ex:
        for (s, c, v), o in zip(picks, ex.map(compile_and_check, jobs, chunksize=2)):
            old = v["result"] if v else c["baseline"]
            key = lambda r: (r.get("exact"), r.get("equal"), r.get("total"), r.get("words_sha1"),
                             (r.get("diag_obj") or {}).get("category"), (r.get("diag_obj") or {}).get("reason"))
            same = key(old) == key(o)
            agree += same
            rows.append({"set": s, "case_id": "%s:%s" % (c["address"], v["variant_id"] if v else "baseline"),
                         "kind": "baseline" if not v else ("mismatch" if not old.get("exact") else "no_effect"),
                         "reproduced": same, "old": key(old), "new": key(o)})
    kinds = {}
    for r in rows:
        k = kinds.setdefault(r["kind"], [0, 0]); k[0] += 1; k[1] += r["reproduced"]
    out = {"inverse_check": inv, "recompiled": len(rows), "reproduced_identically": agree,
           "by_kind": {k: {"recompiled": n, "reproduced": m} for k, (n, m) in kinds.items()},
           "not_reproduced": [r for r in rows if not r["reproduced"]], "rows": rows}
    (HERE / "results" / "repro.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
    print(json.dumps({k: out[k] for k in ("recompiled", "reproduced_identically", "by_kind")}, indent=1))
    print("inverse:", {k: inv[k] for k in ("checked", "identical_to_baseline", "identical_to_canonical_sha")}, "failures", len(inv["failures"]))


if __name__ == "__main__":
    main()
