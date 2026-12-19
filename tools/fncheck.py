#!/usr/bin/env python3
"""fncheck: where one c2 function stands, with private output paths (safe for several agents at once).

usage: fncheck.py VA [--derive] [--rebase]

VA: the original's address (hex) of a function in a work/c2judge/tier*.tsv table (its module and symbol come from
there). Builds the function's module the /LTCG way (tools/ltcg.py --all-internal, tag fnc_<va>), prints its row
(MATCH, or `N diff aligned A`), the module's MATCH count and any function of the module that matched at the first
fncheck of this VA but no longer does (LOST: such an edit must not stay), and the equivalence judge's verdict
(tools/judge.py with the /LTCG custom-convention table). --derive also runs `c2force.py --ltcg` (the compiler's
choices forced to the original's): exit 0 is a forced match, its directives in work/fncheck/<va>/derive.c2force.
--rebase records the current module MATCH set as the baseline.

Done means one of: `row: MATCH`, `judge: EQUIVALENT...`, or `derive: exit 0`. The original's disassembly is
work/c2judge/orig/<va>.s.
"""
import argparse, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dsfix

ROOT = dsfix.ROOT


def main():
    ap = argparse.ArgumentParser(usage=__doc__)
    ap.add_argument("va")
    ap.add_argument("--derive", action="store_true")
    ap.add_argument("--rebase", action="store_true")
    a = ap.parse_args()
    va = a.va.lower().removeprefix("0x").zfill(8)
    import glob                                        # any c2judge table: tier A's, tier B's, ... (newest first)
    tables = [os.path.join(ROOT, "work", "c2judge", "tierA_merged.tsv")] + sorted(
        glob.glob(os.path.join(ROOT, "work", "c2judge", "tier[A-Z]_*.tsv")), key=os.path.getmtime, reverse=True)
    row = next((l.rstrip("\n").split("\t") for t in tables if os.path.exists(t) for l in open(t)
                if l.startswith(va)), None)
    if not row:
        sys.exit("fncheck: %s is in no work/c2judge/tier*.tsv table" % va)
    mod, sym = row[1], row[2]
    work = os.path.join(ROOT, "work", "fncheck", va)
    os.makedirs(work, exist_ok=True)
    mt, me, err = dsfix.build_status(mod, va, "fnc_" + va)
    if mt is None:
        print("build: FAILED\n" + err)
        sys.exit(2)
    base = os.path.join(work, "baseline.json")
    if a.rebase or not os.path.exists(base):
        json.dump(sorted(mt), open(base, "w"))
    lost = sorted(set(json.load(open(base))) - mt)
    print("function: %s %s (src/c2/%s.c)" % (va, sym, mod))
    print("row: %s" % (me[1] if me else "absent (not built: inlined or dropped?)"))
    print("module: %d MATCH; LOST since the baseline: %s" % (len(mt), " ".join(lost) if lost else "none"))
    verdict, _asm = dsfix.judge_one(mod, sym, va, work)
    print("judge: %s" % verdict)
    print("our listing: %s" % _asm)
    if a.derive:
        ex, bd, txt, v = dsfix.derive(mod, sym, va, work)
        print("derive: exit %s, verdict %s, bdiff %s%s" % (ex, v, bd, ("; directives in %s" %
              os.path.join(work, "derive.c2force")) if ex == 0 and txt else ""))
    done = (me and me[0] == "MATCH") or dsfix.proven(verdict)
    print("DONE" if done else "not done", "(LOST functions must be fixed first)" if lost else "")


if __name__ == "__main__":
    main()
