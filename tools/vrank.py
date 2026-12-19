"""vrank.py: which lifter variants match rows, counted over lbench runs -> JSON name -> rows, for L2C_VARIANT_RANK.

  uv run tools/vrank.py OUT.json [--runs GLOB] [--exclude VAS.txt ...]

A row counts once per variant name however many runs it matched in. --exclude leaves out rows that a later check
is measured on (held-out sets), so the order is not chosen on the rows it is judged by."""
import argparse, collections, glob, json, os


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--runs", default="work/lbench/spore/*/results.jsonl")
    ap.add_argument("--exclude", action="append", default=[])
    a = ap.parse_args()
    skip = set()
    for f in a.exclude:
        skip |= set(open(f).read().split())
    win = collections.defaultdict(set)
    for f in glob.glob(a.runs):
        for line in open(f):
            try:
                r = json.loads(line)
            except ValueError:
                continue
            if r.get("status") == "MATCH" and r.get("variant") and r["va"] not in skip:
                win[r["variant"]].add(r["va"])
    out = {k: len(v) for k, v in sorted(win.items(), key=lambda kv: -len(kv[1]))}
    json.dump(out, open(a.out, "w"), indent=0)
    print("%d variant names, %d rows matched, %d left out" % (len(out), len(set().union(*win.values())), len(skip)))


if __name__ == "__main__":
    main()
