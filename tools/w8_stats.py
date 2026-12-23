#!/usr/bin/env python3
"""w8_stats: batch measurement of the emitter, with the metric that matters.

w8_score's `bdiff` alone under-reports a *short* function: the comparison only covers our length,
so a function that dropped half its body can still show a small byte diff. This tool reports, per
function:

  osz/size   our compiled length against retail's (a dropped body shows here)
  ins%       instruction-level alignment on normalized mnemonics+operands (w8_diff's canon)
  bdiff      w8_score's reloc-masked differing bytes
  MATCH      osz == size and bdiff == 0

usage: w8_stats.py [VA..] [--dir DIR] [--jobs N] [--json OUT] [--flags ...] [--quiet]
"""
import argparse, collections, hashlib, json, os, sys
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import seqmatch

import w8_score
from w8_score import Orig, compile_one, undecorate
from coff import parse_coff, REL_SIZES
import w8_diff


def measure(args):
    src, va_s, flags, tag = args
    va = int(va_s, 16)
    obj, log = compile_one((src, flags, tag))
    if not obj:
        msg = log.strip().splitlines()
        err = next((l for l in msg if " error " in l), msg[0] if msg else "cl failed")
        return dict(va=va_s, status="CL-ERROR", err=err)
    mine, relocs = w8_diff.ours_bytes(obj, va)
    return dict(va=va_s, mine=mine.hex(), relocs=relocs)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("vas", nargs="*")
    ap.add_argument("--dir", default=w8_score.OUTDIR)
    ap.add_argument("--flags", default=w8_score.DEF_FLAGS)
    ap.add_argument("--jobs", type=int, default=8)
    ap.add_argument("--json")
    ap.add_argument("--quiet", action="store_true")
    a = ap.parse_args()

    fps = {}
    for line in open(os.path.join(ROOT, "..", "spore-decomp", "tools", "ci", "fingerprints.jsonl")):
        j = json.loads(line)
        fps[j["va"]] = j["size"]

    vas = []
    for f in sorted(os.listdir(a.dir)):
        if f.endswith(".cpp") and (not a.vas or f[:-4] in a.vas):
            vas.append((os.path.join(a.dir, f), f[:-4]))
    orig = Orig()
    tasks = [(s, v, a.flags, "st_" + hashlib.md5((s + a.flags).encode()).hexdigest()[:10]) for s, v in vas]
    with ThreadPoolExecutor(a.jobs) as ex:
        got = list(ex.map(measure, tasks))

    rows = []
    res = collections.Counter()
    for (src, va_s), r in zip(vas, got):
        if r.get("status") == "CL-ERROR":
            res["CL-ERROR"] += 1
            rows.append(r)
            continue
        va = int(va_s, 16)
        size = fps.get(va_s) or 0
        mine = bytes.fromhex(r["mine"])
        theirs, mask = orig.bytes_and_mask(va, size)
        mask |= {x + k for x in r["relocs"] if 0 <= x < len(mine) for k in range(4)}
        n = min(len(mine), len(theirs))
        bdiff = sum(1 for i in range(n) if i not in mask and theirs[i] != mine[i])
        rk = [w8_diff.canon_ins(i) for i in w8_diff.dis(theirs, va)]
        ok = [w8_diff.canon_ins(i) for i in w8_diff.dis(mine, va)]
        sm = seqmatch.SequenceMatcher(None, rk, ok, autojunk=False)
        same = sum(b.size for b in sm.get_matching_blocks())
        ins = 100.0 * same / max(1, len(rk))
        status = "MATCH" if (bdiff == 0 and len(mine) == size) else "DIFF"
        res[status] += 1
        r2 = dict(va=va_s, status=status, size=size, osz=len(mine), bdiff=bdiff,
                  ins=round(ins, 1), rins=len(rk), oins=len(ok))
        rows.append(r2)
        if not a.quiet and status != "MATCH":
            print("%-9s %s size %4d ours %4d  ins %5.1f%%  bdiff %d" %
                  (status, va_s, size, len(mine), ins, bdiff))

    m = [r for r in rows if r.get("status") == "MATCH"]
    d = [r for r in rows if r.get("status") == "DIFF"]
    print("\n%d functions: %d MATCH, %d DIFF, %d CL-ERROR" % (len(rows), len(m), len(d), res["CL-ERROR"]))
    if d:
        short = [r for r in d if r["osz"] * 2 < r["size"]]
        near = [r for r in d if abs(r["osz"] - r["size"]) <= max(8, r["size"] // 10)]
        print("  short (<50%% of retail): %d" % len(short))
        print("  near size (+-10%%):      %d" % len(near))
        print("  median ins alignment:    %.1f%%" % sorted(r["ins"] for r in d)[len(d) // 2])
        print("  median bdiff:            %d" % sorted(r["bdiff"] for r in d)[len(d) // 2])
    if a.json:
        with open(a.json, "w") as f:
            for r in rows:
                f.write(json.dumps(r) + "\n")
        print("  wrote %s" % a.json)


if __name__ == "__main__":
    main()
