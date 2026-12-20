#!/usr/bin/env python3
"""Recovery benchmark on perturbed EXACT functions: can search.py bring a perturbed source back to EXACT (match.py)
without the answer?

Sets
  pilot  the 6 NOT-EXACT cases of ../sprint3-perturb/pilot.json.  Only case_id, address, symbol, flags and the
         perturbed file are read (load_pilot); inverse_edit / inverse_hint / edit_applied / the canonical source are
         never opened.  The perturbed file is copied to perturbed/pilot/<case>/<ADDR>.cpp (SHA-256 recorded).
  self   `gen`: functions sampled (seeded) from repos/large-steal-car-4-cpp/matches.csv that match.py says are EXACT
         here, each given ONE random catalogue edit (transforms.py) that makes it NOT EXACT.  The perturbed file
         goes to perturbed/self/<case>/<ADDR>.cpp; the answer key (which edit) to perturbed/self/keys.json, which
         `run` never reads (it reads only cases.json: address, symbol, flags, size, path).  Caveat recorded per
         case: whether the catalogue contains the perturbing edit's inverse (self-inverse families make recovery
         easier than for an outside perturbation).

Budget: as bench_genuine (60 compiles, 240 s per case).  Recovered = match.py EXACT on the final candidate.
Results: results/perturb_<set>/<case>.json (incremental, --resume), summary.json.
"""
import argparse
import hashlib
import json
import os
import random
import re
import shutil
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import s3common as S  # noqa: E402
import search as Q  # noqa: E402
import transforms as T  # noqa: E402

REPO = S.LSC4_ROOT / "repos/large-steal-car-4-cpp"
SRC = REPO / "src"
PILOT = HERE.parent / "sprint3-perturb/pilot.json"
PDIR = HERE / "perturbed"
# the catalogue holds the inverse of these families (self-inverse, or a listed inverse)
INVERSE_IN_CATALOGUE = {"mirror", "comm", "logswap", "stmtswap", "guardswap", "compound", "ifswap", "ifnorm",
                        "ormerge", "orsplit"}
PILOT_ALLOWED_KEYS = ("case_id", "address", "symbol", "flags", "perturbed_source")

os.environ["INCLUDE"] = os.environ["INCLUDE"] + ";" + str(SRC)
INCLUDES = (str(SRC),)


def match_full(path, sym, va, flag):
    m = S.match_py(str(path), sym, va, flag)
    mm = re.search(r"mine (\d+), theirs (\d+)", m.get("summary") or "")
    m["mine"], m["theirs"] = (int(mm.group(1)), int(mm.group(2))) if mm else (None, None)
    return m


def load_pilot():
    d = json.loads(PILOT.read_text())
    cases = []
    for c in d["cases"]:
        c = {k: c[k] for k in PILOT_ALLOWED_KEYS}       # nothing else of the record is kept
        dst = PDIR / "pilot" / c["case_id"].replace(":", "_") / (c["address"] + ".cpp")
        dst.parent.mkdir(parents=True, exist_ok=True)
        if not dst.exists():
            shutil.copyfile(c["perturbed_source"], dst)
        cases.append({"case_id": c["case_id"], "address": c["address"], "symbol": c["symbol"], "flag": c["flags"],
                      "path": str(dst), "source_sha256": hashlib.sha256(dst.read_bytes()).hexdigest(),
                      "origin": c["perturbed_source"]})
    return cases


def gen_self(n_funcs, seed, max_cases):
    rng = random.Random(seed)
    rows = [l.split(",") for l in (REPO / "matches.csv").read_text().splitlines()[1:] if l.count(",") == 2]
    pilot_addrs = {c["address"] for c in json.loads(PILOT.read_text())["cases"]}
    rng.shuffle(rows)
    cases, keys, tried = [], {}, 0
    for addr, sym, flag in rows:
        if len(cases) >= max_cases or tried >= n_funcs:
            break
        p = SRC / (addr + ".cpp")
        if addr in pilot_addrs or addr in [c["address"] for c in cases] or not p.exists():
            continue
        text = p.read_text(errors="replace")
        nlines = text.count("\n")
        if not (15 <= nlines <= 150) or flag.strip() != "/O2":
            continue
        try:
            es = T.all_edits(text, sym)
        except Exception:
            continue
        if not es:
            continue
        tried += 1
        base = match_full(p, sym, int(addr, 16), flag)
        if not base.get("exact") or not base.get("theirs"):
            continue
        size = base["theirs"] * 4
        rng.shuffle(es)
        for e in es[:4]:
            nt = e.apply(text)
            ev = S.evaluate(nt, flag, int(addr, 16), size, sym, includes=INCLUDES)
            if not ev["diffs"]:
                continue
            cid = "%s_%s" % (addr, e.family)
            dst = PDIR / "self" / cid / (addr + ".cpp")
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_text(nt)
            m = match_full(dst, sym, int(addr, 16), flag)
            if m.get("exact"):
                continue
            cases.append({"case_id": cid, "address": addr, "symbol": sym, "flag": flag, "size_bytes": size,
                          "path": str(dst), "source_sha256": hashlib.sha256(dst.read_bytes()).hexdigest(),
                          "perturb_family": e.family,
                          "inverse_in_catalogue": e.family in INVERSE_IN_CATALOGUE})
            keys[cid] = {"family": e.family, "line": e.line, "note": e.note, "canonical": str(p),
                         "canonical_sha256": hashlib.sha256(p.read_bytes()).hexdigest()}
            print("gen", cid, ev["diffs"], m.get("summary", "")[-60:], flush=True)
            break
    (PDIR / "self").mkdir(parents=True, exist_ok=True)
    (PDIR / "self/cases.json").write_text(json.dumps({"seed": seed, "functions_tried": tried, "cases": cases},
                                                      indent=1))
    (PDIR / "self/keys.json").write_text(json.dumps(keys, indent=1))
    print("generated %d cases from %d functions" % (len(cases), tried))


def run(setname, budget, time_s, resume):
    if setname == "pilot":
        cases = load_pilot()
    else:
        cases = json.loads((PDIR / "self/cases.json").read_text())["cases"]
        # the answer key's family is NOT passed to the search; it is used only in the summary
    out_dir = HERE / ("results/perturb_" + setname)
    out_dir.mkdir(parents=True, exist_ok=True)
    for c in cases:
        out = out_dir / (c["case_id"].replace(":", "_") + ".json")
        if resume and out.exists():
            continue
        path, addr, sym, flag = Path(c["path"]), c["address"], c["symbol"], c["flag"]
        assert hashlib.sha256(path.read_bytes()).hexdigest() == c["source_sha256"]
        va = int(addr, 16)
        m_in = match_full(path, sym, va, flag)
        size = c.get("size_bytes") or (m_in["theirs"] or 0) * 4
        text = path.read_text(errors="replace")
        res = Q.search(text, sym, va, size, flag, budget=budget, time_s=time_s, includes=INCLUDES)
        best = res.pop("best_text")
        rec = {"case": {k: v for k, v in c.items() if k != "perturb_family"}, **res, "match_py_input": m_in}
        if best != text:
            cp = HERE / "candidates" / ("perturb_" + setname) / c["case_id"].replace(":", "_") / (addr + ".cpp")
            cp.parent.mkdir(parents=True, exist_ok=True)
            cp.write_text(best)
            rec["candidate"] = str(cp)
            rec["match_py_best"] = match_full(cp, sym, va, flag)
        else:
            rec["candidate"] = None
            rec["match_py_best"] = m_in
        rec["recovered"] = bool(rec["match_py_best"].get("exact"))
        out.write_text(json.dumps(rec, indent=1))
        print("%s recovered=%s x360 %s->%s match.py %s->%s compiles %d %s" % (
            c["case_id"], rec["recovered"], res["baseline_diffs"], res["best_diffs"], m_in.get("equal"),
            rec["match_py_best"].get("equal"), res["compiles"], res["stop"]), flush=True)
    summarize(setname)


def summarize(setname):
    out_dir = HERE / ("results/perturb_" + setname)
    keys = json.loads((PDIR / "self/keys.json").read_text()) if setname == "self" else {}
    rows = []
    for p in sorted(out_dir.glob("*.json")):
        if p.name == "summary.json":
            continue
        r = json.loads(p.read_text())
        cid = r["case"]["case_id"]
        rows.append({"case": cid, "perturb_family": keys.get(cid, {}).get("family"),
                     "inverse_in_catalogue": r["case"].get("inverse_in_catalogue"),
                     "x360_in": r["baseline_diffs"], "x360_best": r["best_diffs"],
                     "match_in": "%s/%s" % (r["match_py_input"].get("equal"), r["match_py_input"].get("total")),
                     "match_best": "%s/%s" % (r["match_py_best"].get("equal"), r["match_py_best"].get("total")),
                     "recovered": r["recovered"], "compiles": r["compiles"], "elapsed_s": r["elapsed"],
                     "steps": [(s["family"], s["line"], s["from"], s["to"]) for s in r["steps"]],
                     "candidate": r["candidate"]})
    agg = {"cases": len(rows), "recovered": sum(r["recovered"] for r in rows),
           "improved_not_exact": sum((not r["recovered"]) and r["x360_best"] is not None and r["x360_in"] is not None
                                     and r["x360_best"] < r["x360_in"] for r in rows),
           "compiles_total": sum(r["compiles"] for r in rows)}
    if setname == "self":
        for flag in (True, False):
            sub = [r for r in rows if r["inverse_in_catalogue"] is flag]
            agg["inverse_in_catalogue=%s" % flag] = {"cases": len(sub), "recovered": sum(r["recovered"] for r in sub)}
        fam = {}
        for r in rows:
            f = fam.setdefault(r["perturb_family"], {"cases": 0, "recovered": 0})
            f["cases"] += 1
            f["recovered"] += r["recovered"]
        agg["by_perturb_family"] = fam
    (out_dir / "summary.json").write_text(json.dumps({"aggregate": agg, "rows": rows}, indent=1))
    print(json.dumps(agg, indent=1))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    sp = ap.add_subparsers(dest="cmd", required=True)
    g = sp.add_parser("gen")
    g.add_argument("--funcs", type=int, default=80)
    g.add_argument("--seed", type=int, default=3)
    g.add_argument("--max-cases", type=int, default=30)
    r = sp.add_parser("run")
    r.add_argument("set", choices=["pilot", "self"])
    r.add_argument("--budget", type=int, default=60)
    r.add_argument("--time", type=int, default=240)
    r.add_argument("--resume", action="store_true")
    a = ap.parse_args()
    if a.cmd == "gen":
        gen_self(a.funcs, a.seed, a.max_cases)
    else:
        run(a.set, a.budget, a.time, a.resume)
