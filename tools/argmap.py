"""argmap: which of the original's registers carries which of our parameters, for an /LTCG binary's callees (c2.dll's
custom conventions: tools/ltcgconv.py).

usage: argmap.py PAIRINGS.jsonl [...] [--out work/c2judge/argmap.json] [--allow-unproven]

PAIRINGS.jsonl: lines judge.py writes when JUDGE_ARGMAP_OUT is set ({va, sym, regs, verdict}), one per function it
judged EQUIVALENT: the pairing of the function's entry registers with our parameters under which its body was proven
the same as ours. judge.py reads the table (JUDGE_ARGMAP) at calls to that function: a register's argument is
compared with the parameter the callee's proof gave it, not with any parameter that fits.

Why that is enough: if the original callee under pairing p does what ours does, the original called with our
argument i in register p^-1(i) does what our call does. A second pairing that also proves the callee (two
parameters it treats alike) gives the same result, so any proof's pairing will do.

Not used: a proof that itself rests on an unproven argument order inside the callee (--allow-unproven uses them);
a register paired with two parameters by two proofs (a function judged twice: the lines disagree).
"""
import argparse, json, os, sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))


def main(argv):
    ap = argparse.ArgumentParser(usage=__doc__)
    ap.add_argument("pairings", nargs="+")
    ap.add_argument("--out", default=os.path.join(ROOT, "work", "c2judge", "argmap.json"))
    ap.add_argument("--allow-unproven", action="store_true")
    a = ap.parse_args(argv)
    table, bad, skipped = {}, set(), 0
    for p in a.pairings:
        for l in open(p):
            d = json.loads(l)
            if not d["verdict"].startswith("EQUIVALENT") or not d["regs"]:
                continue
            if "unproven" in d["verdict"] and not a.allow_unproven:
                skipped += 1
                continue
            prev = table.get(d["va"])
            if prev is not None and any(prev.get(r, i) != i for r, i in d["regs"].items()):
                bad.add(d["va"])
            table.setdefault(d["va"], {}).update(d["regs"])
    for va in bad:
        del table[va]
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    with open(a.out, "w") as f:
        json.dump(dict(sorted(table.items())), f, indent=0, sort_keys=True)
    print("argmap: %d callees (%d proofs resting on an unproven order skipped, %d dropped: pairings disagree) -> %s"
          % (len(table), skipped, len(bad), os.path.relpath(a.out, ROOT)))


if __name__ == "__main__":
    main(sys.argv[1:])
