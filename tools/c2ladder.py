#!/usr/bin/env python3
"""c2ladder (f4decomp, 2026-12-18): classify every differing 0x100-byte region of a draft against the game.

usage: c2ladder.py SRC.cpp --func NAME --asm-vs ORIG.txt --image EXE --va 0xVA [--size N] [--out DIR] [--jobs 3]
                   [-- <cl args>]

Four compiles of the draft with c2force's own derive (cl 17.00 x64, tools/c2force.py): unforced, then every kind of
the f4decomp guide's ladder in the order it names them, each stage on top of the one before:
  (a) inline            the ideal inlining forced (derive inline)
  (b) inline,reg        + registers forced
  (c) inline,reg,slot   + stack slots forced
A region of the game's code (0x100 bytes, R0 = +0x000..0x0ff, as f4check) that differs unforced is then
  inlining     exact at (a)
  regalloc     exact at (b) or (c) (field `via`: reg / slot)
  schedule     not exact at (c), the same instructions as the game's (registers and constants masked) in another order
  structural   anything else (another number or kind of instructions); with `regalloc-open` when the shape is equal
               but no forced choice made it exact (the instructions are the same, a register / slot / constant differs)
The forced builds come from a patched c2 (a diagnosis only, never a match).
Regions are cut at the game's 0x100-byte offsets, our code is aligned to it (difflib on masked keys) and each region is
scored by tsweep's bdiff / rdiff as c2fregions does for basic blocks."""
import argparse
import json
import os
import subprocess
import sys
import time

os.environ.setdefault("C2_BUILD", "17.00.61030-x64")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

STAGES = [("a", "inline"), ("b", "inline,reg"), ("c", "inline,reg,slot")]


def cmd_base(args, cl, out, tag, keep, jf, extra):
    return [sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), "c2force.py"), args.src,
            "--func", args.func, "--asm-vs", args.asm_vs, "--image", args.image, "--va", args.va, "--json", jf,
            "--c2", "17.00", "--keep", keep] + (["--size", str(args.size)] if args.size else []) + extra + ["--"] + cl


def run_cmd(cmd, out, tag):
    t0 = time.time()
    p = subprocess.Popen(cmd, stdout=open(os.path.join(out, "stage_%s.txt" % tag), "wb"), stderr=subprocess.STDOUT)
    return p, t0


def stage_file(path, tag, out):
    """The derived directive lines up to stage `tag` (a: inline; b: + reg; c: everything else, slots and colours)."""
    keep = {"a": {"inline"}, "b": {"inline", "reg"}}.get(tag)
    lines = []
    for ln in open(path, encoding="utf-8", errors="replace").read().splitlines():
        w = ln.split()
        if not w or ln.lstrip().startswith("#"):
            continue
        if keep is None or w[0] in keep:
            lines.append(ln)
    fp = os.path.join(out, "dir_%s.txt" % tag)
    open(fp, "w", encoding="utf-8", newline="\n").write("\n".join(lines) + ("\n" if lines else ""))
    return fp, len(lines)


def listing_of(keep, which):
    for sub in ((which, "base") if which != "base" else ("base",)):
        p = os.path.join(keep, sub, "tu.asm")
        if os.path.isfile(p):
            return p, sub
    return None, None


def main(argv):
    mine, cl = (argv[:argv.index("--")], argv[argv.index("--") + 1:]) if "--" in argv else (argv, [])
    ap = argparse.ArgumentParser(prog="c2ladder.py")
    ap.add_argument("src")
    ap.add_argument("--func", required=True)
    ap.add_argument("--asm-vs", required=True)
    ap.add_argument("--image", required=True)
    ap.add_argument("--va", required=True)
    ap.add_argument("--size", type=int)
    ap.add_argument("--out", required=True)
    ap.add_argument("--jobs", type=int, default=3)
    args = ap.parse_args(mine)
    args.src = os.path.abspath(args.src)
    os.makedirs(args.out, exist_ok=True)
    t0 = time.time()
    done = {}
    # one whole derive (c2force x64: inline, then registers, slots, colours), its directive file cut by kind
    kd, jd = os.path.join(args.out, "keep_derive"), os.path.join(args.out, "derive.json")
    wd = os.path.join(args.out, "derived.txt")
    p, ts = run_cmd(cmd_base(args, cl, args.out, "derive", kd, jd, ["--write-directives", wd]), args.out, "derive")
    p.wait()
    derive_s = round(time.time() - ts, 1)
    if not os.path.isfile(wd):
        wd2 = os.path.join(kd, "forced", "c2force.txt")
        wd = wd2 if os.path.isfile(wd2) else None
    dirs = {}
    procs = {}
    ndir = {}
    for tag, kinds in STAGES:
        if wd is None:
            break
        fp, n = stage_file(wd, tag, args.out)
        ndir[tag] = n
        keep = os.path.join(args.out, "keep_" + tag)
        jf = os.path.join(args.out, "stage_%s.json" % tag)
        if n == 0:                       # nothing of this kind derived: the stage is the unforced compile (an empty
            continue                     # --directives file would make c2force derive again)
        procs[tag] = (run_cmd(cmd_base(args, cl, args.out, tag, keep, jf, ["--directives", fp]), args.out, tag), keep, jf)
    for tag, ((p, ts), keep, jf) in procs.items():
        p.wait()
        done[tag] = (keep, jf, round(time.time() - ts, 1), p.returncode)
    for tag in ("a", "b", "c"):
        done.setdefault(tag, (kd, jd, 0, -1))

    import c2fregions
    import tsweep
    orig = tsweep.orig_instrs(args.asm_vs)
    addrs = getattr(orig, "addrs", None)
    va0 = int(args.va, 16)
    if not addrs:
        sys.exit("c2ladder: the original's listing carries no addresses")
    fname = None
    for jp in [jd] + [done[t][1] for t in ("a", "b", "c")]:
        try:
            fname = json.load(open(jp)).get("func") or fname
        except (OSError, ValueError):
            pass
    fname = fname or args.func

    def load(path):
        return tsweep.listing_instrs(path, fname)

    base_p, _ = listing_of(kd, "base")
    if base_p is None:
        sys.exit("c2ladder: no base listing (the compile failed: see %s)" % os.path.join(args.out, "stage_derive.txt"))
    base = load(base_p)
    R = c2fregions.Regions(base, orig)
    # the game's code cut at 0x100-byte offsets instead of basic blocks
    reg_of = [(a - va0) // 0x100 for a in addrs]
    blocks, i = [], 0
    n = len(orig)
    while i < n:
        j = i
        while j + 1 < n and reg_of[j + 1] == reg_of[i]:
            j += 1
        blocks.append((i, j, reg_of[i]))
        i = j + 1
    import bisect
    R.blocks = []
    rid = []
    for a, b, r in blocks:
        ka = bisect.bisect_left(R.opos, a)
        kb = bisect.bisect_right(R.opos, b)
        if kb > ka:
            R.blocks.append((ka, kb, a, b))
            rid.append(r)

    def classify(lst):
        al = R.align(lst)
        cuts = R.cuts(al)
        kinds = R.kinds(al, cuts)
        res = []
        for k in range(len(R.blocks)):
            bd, rd = R.part(lst, k, cuts, al[1])
            res.append((bd, rd, kinds[k]))
        return res

    stage_res = {"0": classify(base)}
    stage_info = {"0": dict(listing=base_p, seconds=derive_s, note="seconds: the whole derive")}
    for tag in ("a", "b", "c"):
        keep, jf, secs, rc = done[tag]
        if not ndir.get(tag):                            # no line of this kind: the unforced code
            stage_res[tag] = stage_res["0"]
            stage_info[tag] = dict(listing=base_p, used="base", seconds=0, kinds=dict(STAGES)[tag], directives=0)
            continue
        p, sub = listing_of(keep, "forced")
        stage_info[tag] = dict(listing=p, used=sub, seconds=secs, exit=rc, kinds=dict(STAGES)[tag], directives=ndir.get(tag, 0))
        if p is None:
            continue
        try:
            stage_res[tag] = classify(load(p))
        except Exception as ex:                              # noqa: BLE001
            stage_info[tag]["error"] = "%s: %s" % (type(ex).__name__, ex)
    regions, summary = [], {}
    for k, r in enumerate(rid):
        bd, rd, kind0 = stage_res["0"][k]
        if bd == 0 and rd == 0:
            continue
        lo, hi = r * 0x100, r * 0x100 + 0xFF
        rows = bd
        cls, via = None, None
        for tag, c, v in (("a", "inlining", None), ("b", "regalloc", "reg"), ("c", "regalloc", "slot")):
            sr = stage_res.get(tag)
            if sr and sr[k][0] == 0 and sr[k][1] == 0:
                cls, via = c, v
                break
        last = stage_res.get("c") or stage_res.get("b") or stage_res.get("a") or stage_res["0"]
        kindc = last[k][2]
        if cls is None:
            if kindc == "order-only":
                cls = "schedule"
            elif kindc == "shape-equal":
                cls, via = "regalloc", "open"
            else:
                cls = "structural"
        ent = dict(lo=lo, hi=hi, region="R%d" % r, rows=rows, rdiff=rd, **{"class": cls})
        if via:
            ent["via"] = via
        ent["by_stage"] = {t: list(stage_res[t][k][:2]) + [stage_res[t][k][2]] for t in stage_res}
        regions.append(ent)
        summary[cls] = summary.get(cls, 0) + 1
    out = dict(func=fname, va=args.va, regions=regions, summary=summary, stages=stage_info,
               total_regions=len(rid), seconds=round(time.time() - t0, 1))
    json.dump(out, open(os.path.join(args.out, "ladder.json"), "w"), indent=1)
    lines = ["ladder %s (%d of %d regions of 0x100 bytes differ unforced; %.0f s)" % (
        args.va, len(regions), len(rid), out["seconds"])]
    for e in regions:
        lines.append("  %-4s +0x%03x..0x%03x  rows %-3d %-10s%s   stages 0/a/b/c bdiff: %s" % (
            e["region"], e["lo"], e["hi"], e["rows"], e["class"], (" (" + e["via"] + ")") if e.get("via") else "",
            "/".join(str(e["by_stage"].get(t, ["-"])[0]) for t in ("0", "a", "b", "c"))))
    lines.append("summary: " + (", ".join("%s %d" % kv for kv in sorted(summary.items())) or "no differing region"))
    for t, v in stage_info.items():
        lines.append("  stage %s: %s%s%s" % (t, v.get("kinds", "unforced / whole derive"), "  %d directive(s)" % v["directives"] if "directives" in v else "", "  %.0f s" % v["seconds"] if v["seconds"] else ""))
    open(os.path.join(args.out, "ladder.txt"), "w", encoding="utf-8").write("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main(sys.argv[1:])
