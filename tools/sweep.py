#!/usr/bin/env python3
"""Compile every combination of a source template's alternatives and rank them against one original function.

usage: sweep.py <bin> <template.cpp> <mangled symbol | 0xVA> [--flags "..."] [--jobs 8] [--max 256] [--top 10]

The template is ordinary source with alternative spots written `{{first<|>second<|>third}}` (may span lines; no
nesting). Every combination is written to work/sweep/<template>/vNNN.cpp and checked with chk.py's machinery;
results are ranked by (aligned diff, positional diff). The winning variant's choices are printed, so you can apply
them to the real source. Mechanical scoring of a grid beats one-at-a-time hand edits: in the sister projects many
matches needed a *combination* of changes that were each neutral or worse alone.
"""
import argparse, itertools, os, re, shutil, sys
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from image import Image, ROOT
import chk

ALT = re.compile(r"\{\{(.*?\}*)\}\}(?!\})", re.S)   # a code `}` just before the closing `}}` stays in the alternative


def score(img, src, key, flags):
    try:
        obj, _ = chk.compile_obj(src, flags)
    except SystemExit as e:
        return None, "compile fail: " + str(e).splitlines()[-1][:120]
    secs, syms, _ = chk.parse_coff(obj)
    marks = chk.markers(src)
    row = img.func(key)
    starts = {}
    for si, off in syms.values():
        starts.setdefault(si, set()).add(off)
    for name, (si, off) in syms.items():
        va = marks.get(name, marks.get(chk.base_ident(name) or ""))
        r = img.func(va) if va is not None else img.func(name)
        if r is not row:
            continue
        sec = secs[si]
        nxt = sorted(o for o in starts[si] if o > off)
        mine = sec["data"][off:nxt[0] if nxt else len(sec["data"])]
        rmask = {x[0] + k - off for x in sec["relocs"] for k in range(chk.REL_SIZES.get(x[2], 4))
                 if off <= x[0] + k < off + len(mine)}
        n0 = row["size"]
        theirs = img.read(row["va"], n0)
        omask = img.paired_mask(row["va"], n0, mine, rmask)   # not reloc_mask alone: the checker trap
        n = min(n0, len(mine))
        pos = sum(1 for i in range(n) if i not in rmask and i not in omask and theirs[i] != mine[i]) + abs(len(mine) - n0)
        al = 0 if pos == 0 else chk.align(theirs, omask, mine, rmask)[0]
        return (al, pos, len(mine)), None
    return None, "symbol not in object"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("bin"); ap.add_argument("template"); ap.add_argument("key")
    ap.add_argument("--flags", default=chk.DEFAULT_FLAGS)
    ap.add_argument("--jobs", type=int, default=8)
    ap.add_argument("--max", type=int, default=256)
    ap.add_argument("--top", type=int, default=10)
    a = ap.parse_args()
    img = Image(a.bin)
    key = int(a.key, 16) if a.key.startswith("0x") else a.key
    if not img.func(key):
        sys.exit("no function %s in %s" % (a.key, img.name))
    text = open(a.template).read()
    spots = [m.group(1).split("<|>") for m in ALT.finditer(text)]
    combos = list(itertools.product(*[range(len(s)) for s in spots]))
    if len(combos) > a.max:
        sys.exit("%d combinations (> --max %d): split the grid" % (len(combos), a.max))
    out = os.path.join(ROOT, "work", "sweep", os.path.basename(a.template).rsplit(".", 1)[0])
    shutil.rmtree(out, ignore_errors=True)
    os.makedirs(out)
    hdr_dir = os.path.dirname(os.path.abspath(a.template))
    jobs = []
    for k, combo in enumerate(combos):
        it = iter(combo)
        body = ALT.sub(lambda m: m.group(1).split("<|>")[next(it)], text)
        # keep the template's own directory reachable for its quoted includes
        body = re.sub(r'#include "([^"]+)"', lambda m: '#include "%s"' % os.path.join(hdr_dir, m.group(1)), body)
        p = os.path.join(out, "v%03d.cpp" % k)
        open(p, "w").write(body)
        jobs.append((p, combo))
    print("%d spots, %d combinations, %d jobs" % (len(spots), len(combos), a.jobs), flush=True)
    with ThreadPoolExecutor(a.jobs) as ex:
        res = list(ex.map(lambda j: (j, score(img, j[0], key, a.flags)), jobs))
    ok = sorted((r[0], j) for j, r in res if r[0])
    fails = [(j, r[1]) for j, r in res if not r[0]]
    for (al, pos, size), (p, combo) in ok[:a.top]:
        print("aligned %4d  diff %4d  size %4d  %s  %s" % (al, pos, size, os.path.basename(p),
              " | ".join("%d:%s" % (i, spots[i][c].strip().replace("\n", " ")[:40]) for i, c in enumerate(combo))))
    if fails:
        print("%d variants failed, e.g. %s: %s" % (len(fails), os.path.basename(fails[0][0][0]), fails[0][1]))
    if ok and ok[0][0][1] == 0:
        print("MATCH: %s" % ok[0][1][0])


if __name__ == "__main__":
    main()
