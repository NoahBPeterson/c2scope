#!/usr/bin/env python3
"""c2ladder17: which kind of decision explains each remaining difference of a cl 17.00 x64 near-miss, per 256-byte
region of the original.  Doc: docs/c2/c2force.md "x64: the oracle ladder".

usage: c2ladder17.py SRC --func F (--image EXE --va VA [--size N] | --asm-vs FILE) [--directives FILE] [--region N]
                     [--keep DIR] [--json FILE] -- <cl args>

The x64 oracle (c2force.py --c2 17.00) derives directives from the original: inline lines, then registers, colours and
stack slots (or takes them from --directives). This tool compiles the source again with them added one class at a time
and compares each compile with the original:

  0 stock      no directive
  1 inline     + the inline lines
  2 register   + reg / colour (corder cwidth csplit cjoin) / prio / spill / unspill / swap / scratch / sswap
  3 slot       + slot

Each region (N bytes of the original, default 256: R0 = +0x0..+0xff, ..) gets the class of the first rung at which it
has no edit left. A region still different on the last rung is **schedule** when it holds the same instructions as the
original in another order (same multiset after the forcing: an `order` / `hold` matter, or c2's own scheduler);
**register / slot (not forced)** when only registers or stack offsets differ; **regalloc-open** (from Michael
Schwarz's c2ladder) when the same mnemonics come in the same order and only operands differ beyond that (a constant,
an immediate where the original has a register: often a value the allocator rematerialised); and
**structural** otherwise (inlining shape, a branch or block, a frame or an instruction that is not there: a source
change). The edit counts per rung are printed so a region that gets better but not exact shows too.

Forced compiles are an oracle: they say what a decision would have to be, never a match."""
import argparse
import collections
import glob
import json
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import seqmatch

REG_KINDS = {"reg", "corder", "cwidth", "csplit", "cjoin", "prio", "spill", "unspill", "swap", "scratch", "sswap"}
RUNGS = [("stock", set()), ("inline", {"inline"}), ("register", REG_KINDS), ("slot", {"slot"})]


def off(o):
    """A listing row's offset as an int (rows carry '+0x0005' or an int)."""
    return int(str(o).lstrip("+"), 16) if isinstance(o, str) else int(o)


def rows_int(rows):
    return [(off(o), t) for o, t in rows]


def kind(line):
    f = line.split()
    return f[0] if f else ""


def norm(t):
    """An instruction's text for the compare: x64check's spelling; a call's target and a jump's offset masked (an
    object's unrelocated call points into the function, and one inserted instruction moves every later label)."""
    t = re.sub(r"\s+", " ", t.strip())
    t = re.sub(r"^call (?:\+0x[0-9a-f]+|<target>)$", "call <target>", t)
    return re.sub(r"^(j\w+) \+0x[0-9a-f]+$", r"\1 L", t)


REGS = re.compile(r"\b(?:[re]?(?:ax|bx|cx|dx|si|di|bp|sp)|[abcd][lh]|(?:si|di|bp|sp)l|r(?:[89]|1[0-5])[dwb]?|"
                  r"xmm(?:[0-9]|1[0-5]))\b")
DISP = re.compile(r"([+-]) 0x[0-9a-f]+\]")


def mask_regs(t):
    return REGS.sub("R", t)


def mask_disp(t):
    return DISP.sub(r"\1 D]", t)


def _pairs(orig, ours):
    """Ours' rows paired with original rows: [(original row index or None, our text or None, same text, own row)].
    The alignment is on the shape (registers and stack offsets masked), so a register difference does not misalign
    the rows around it; a paired row is an edit when its text differs. Ours' extra rows pair with the original row
    after the run (an insertion belongs to the region it is inserted into)."""
    a, b = [norm(t) for _, t in orig], [norm(t) for _, t in ours]
    sa, sb = [mask_disp(mask_regs(t)) for t in a], [mask_disp(mask_regs(t)) for t in b]
    out = []
    for op, i1, i2, j1, j2 in seqmatch.SequenceMatcher(None, sa, sb, autojunk=False).get_opcodes():
        for k in range(max(i2 - i1, j2 - j1)):
            own = k < i2 - i1
            i = i1 + k if own else min(i2, len(orig) - 1)
            t = b[j1 + k] if k < j2 - j1 else None
            out.append((i if orig else None, t, own and t is not None and a[i] == t, own))
    return out


def region_edits(orig, ours, size):
    """{region: edits} of ours against orig (rows (offset, text)): each inserted, deleted or replaced row counts once, in
    the region of the original row it pairs with."""
    out = collections.Counter()
    for i, _t, eq, _own in _pairs(orig, ours):
        if not eq and i is not None:
            out[orig[i][0] // size] += 1
    return out


def region_rows(rows, size, r):
    """The original's instructions in region r."""
    return [norm(t) for o, t in rows if o // size == r]


def aligned_region(orig, ours, size, r):
    """Ours' instructions paired with the original's region r."""
    return [t for i, t, _eq, _own in _pairs(orig, ours) if i is not None and t is not None and orig[i][0] // size == r]


def compile_rung(args, cl, lines, keep, name):
    """A forced compile with these directive lines (none: stock); -> listing rows of the function, or None."""
    import c2force
    d = os.path.join(keep, name)
    os.makedirs(d, exist_ok=True)
    cmd = [sys.executable, os.path.join(HERE, "c2force.py"), "--c2", "17.00", args.src, "--func", args.func,
           "--keep", d]
    if lines:
        p = os.path.join(d, "directives.c2force")
        open(p, "w").write("\n".join(lines) + "\n")
        cmd += ["--directives", p]
    else:
        cmd += ["--force", "inlinelog:"]        # a given line: no derive, a plain compile with the sites logged
    r = subprocess.run(cmd + ["--"] + cl, capture_output=True, text=True, cwd=HERE)
    objs = sorted(glob.glob(os.path.join(d, "**", "*.obj"), recursive=True),
                  key=lambda p: (("forced" not in p), -os.path.getmtime(p)))
    for obj in objs:
        for nm in names_in(obj, args.func):
            got = c2force.obj_func64(obj, nm)
            if got:
                return rows_int([(o, k.strip()) for o, k in got[2]]), r
    return None, r


def names_in(obj, func):
    import x64check
    return [s["name"] for s in x64check.Coff(obj).functions() if func in s["name"]]


def main(argv):
    import c2trace
    tool, cl = c2trace.split_cl(argv)
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("src")
    ap.add_argument("--func", required=True)
    ap.add_argument("--image")
    ap.add_argument("--va")
    ap.add_argument("--size", type=int)
    ap.add_argument("--asm-vs")
    ap.add_argument("--directives", help="use these directives instead of deriving them")
    ap.add_argument("--region", type=int, default=256, help="region size in bytes of the original (default 256)")
    ap.add_argument("--max-compiles", type=int, default=30)
    ap.add_argument("--keep")
    ap.add_argument("--json")
    a = ap.parse_args(tool)
    a.src = os.path.abspath(a.src)
    import c2force
    import x64check
    keep = c2trace.keep_path(a.keep) if a.keep else tempfile.mkdtemp(prefix="c2ladder17_")
    if a.image:
        if not a.va:
            sys.exit("c2ladder17: --image needs --va")
        pe = x64check.Pe(a.image)
        va = int(a.va, 16)
        size = a.size
        if not size:
            import lift2il64
            size = (lift2il64.index(lift2il64.Image(a.image)).get(va) or {}).get("size")
            if not size:
                sys.exit("c2ladder17: no size for %s (give --size)" % a.va)
        orig = rows_int([(o, k.strip()) for o, k in x64check.listing(pe.read(va, size), va)])
        ospec = ["--image", a.image, "--va", a.va, "--size", str(size)]
    elif a.asm_vs:
        orig = rows_int(c2force.orig_rows64(a.asm_vs))
        ospec = ["--asm-vs", os.path.abspath(a.asm_vs)]
    else:
        sys.exit("c2ladder17: give the original (--image/--va or --asm-vs)")

    if a.directives:
        lines = c2force.file_lines(a.directives)
    else:
        dfile = os.path.join(keep, "derived.c2force")
        r = subprocess.run([sys.executable, os.path.join(HERE, "c2force.py"), "--c2", "17.00", a.src, "--func", a.func,
                            "--keep", os.path.join(keep, "derive"), "--write-directives", dfile,
                            "--max-compiles", str(a.max_compiles)] + ospec + ["--"] + cl,
                           capture_output=True, text=True, cwd=HERE)
        if os.path.exists(dfile):
            lines = c2force.file_lines(dfile)
        else:
            why = [ln for ln in r.stdout.splitlines() if ln.startswith("# oracle:")]
            print("the oracle derived no directive%s" % ((": " + why[0][9:]) if why else ""))
            if r.returncode and not why:
                sys.stdout.write(r.stdout[-3000:] + r.stderr[-2000:])
                sys.exit("c2ladder17: the oracle run failed")
            lines = []
    other = sorted({kind(x) for x in lines} - set().union(*(k for _, k in RUNGS)))
    print("directives: %d (%s)%s" % (len(lines), ", ".join("%s %d" % (k, n) for k, n in
                                                          collections.Counter(map(kind, lines)).most_common()),
                                     ("; not in a rung, left out: " + ", ".join(other)) if other else ""))
    nreg = max(o for o, _ in orig) // a.region + 1 if orig else 0
    have, table, rungs = set(), {}, []
    for name, kinds in RUNGS:
        have |= kinds
        sub = [x for x in lines if kind(x) in have]
        if name != "stock" and not [x for x in lines if kind(x) in kinds]:
            rungs.append((name, None))
            continue
        ours, r = compile_rung(a, cl, sub, keep, name)
        if ours is None:
            print("%-9s did not compile (see %s)" % (name, os.path.join(keep, name)))
            rungs.append((name, None))
            continue
        e = region_edits(orig, ours, a.region)
        table[name] = (e, ours)
        rungs.append((name, sum(e.values())))
    names = [n for n, t in rungs if t is not None]
    print("edits per rung: " + "  ".join("%s %s" % (n, "-" if t is None else t) for n, t in rungs))
    print()
    print("%-6s %-15s " % ("region", "offsets") + " ".join("%8s" % n for n in names) + "  class")
    last = names[-1]
    out = []
    for rg in range(nreg):
        counts = [table[n][0].get(rg, 0) for n in names]
        cls = next((n for n, c in zip(names, counts) if c == 0), None)
        if cls == "stock":
            cls = "exact"
        elif cls is None:
            mine = aligned_region(orig, table[last][1], a.region, rg)
            theirs = region_rows(orig, a.region, rg)
            if collections.Counter(mine) == collections.Counter(theirs):
                cls = "schedule"
            elif list(map(mask_regs, mine)) == list(map(mask_regs, theirs)):
                cls = "register (not forced)"
            elif list(map(mask_disp, mine)) == list(map(mask_disp, theirs)):
                cls = "slot (not forced)"
            elif list(map(lambda t: mask_disp(mask_regs(t)), mine)) == list(map(lambda t: mask_disp(mask_regs(t)), theirs)):
                cls = "register+slot (not forced)"
            elif list(map(kind, mine)) == list(map(kind, theirs)):
                cls = "regalloc-open"            # the same mnemonics in the same order: constants or operand kinds
            else:                                # differ too (an immediate where the original has a register, ..)
                cls = "structural"
        print("R%-5d +0x%04x-0x%04x " % (rg, rg * a.region, (rg + 1) * a.region - 1) +
              " ".join("%8d" % c for c in counts) + "  " + cls)
        out.append(dict(region=rg, start=rg * a.region, edits=dict(zip(names, counts)), cls=cls))
    print()
    print("class = the first rung with no edit left in the region. Still different on the last rung: schedule = the "
          "same instructions in another order; register / slot (not forced) = the same instructions but for registers "
          "/ stack offsets, which the oracle did not derive (often the knock-on of a structural change elsewhere: fix "
          "that first); regalloc-open = the same mnemonics in the same order, operands differing in more than registers "
          "and slots (a constant, or an immediate where the original has a register); structural = a source change (shape, branch, frame, instruction). Oracle only: forced "
          "compiles are never a match.")
    if a.json:
        json.dump(dict(func=a.func, directives=lines, rungs=dict(rungs), regions=out), open(a.json, "w"), indent=1)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
