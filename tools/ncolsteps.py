#!/usr/bin/env python3
"""ncolsteps.py: cl 17.00 x86's register allocator (NColor) step by step: who held which register when, who lost one to
whom, and the flow graph it worked on (docs/c2/c2force.md "NColor step by step").

usage: ncolsteps.py SRC --func F [--directives FILE] [VIEW ..] [--keep DIR] -- CLFLAGS
       ncolsteps.py --log DIR/forced/c2trace.log --func F [VIEW ..]        (a log kept by --keep, no compile)

    --lost             every range a value held in a register and lost: the step that took it, the registers nobody
                       held there (default view)
    --at LO[-HI]       who holds which register at these tuples (hex), after the last logged step
    --before NAME@T    with --at: as it was before that step (NAME.I@T for one lifetime of the name; the last such step)
    --value NAME       the steps of one value: its pieces (c2's partial cover or a forced one) and each change
    --blocks [LO-HI]   the blocks: tuples, source line (from the function's first line), count, ways in and out, hot trace;
                       of the source lines LO..HI only (line 0: a block c2 added)
    --steps            the steps in order

A step is one region of a value at the point where NColor has picked its register. The log compares every value seen so
far before each step, so what the LAST step did is not in it. Names carry the lifetime's number (`d$1.4`). A register is
its 32-bit one (al, ah and ax are eax). "Nobody held" means no value of the log: a register a call destroys there, or
that the function reserves (ebp as the frame pointer), is listed all the same.
"""
import argparse
import os
import re
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

FAMILY = {v + s: "e" + v + "x" for v in "abcd" for s in "lhx"}
FAMILY.update({x: "e" + x for x in ("si", "di", "bp", "sp")})
INT = ("eax", "ecx", "edx", "ebx", "esi", "edi", "ebp")


def family(r):
    return FAMILY.get(r, r)


def spans(words):
    return [tuple(int(z, 16) for z in w.split("-")) for w in words]


def joined(rs):
    out = []
    for a, b in sorted(rs):
        if out and a <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(b, out[-1][1]))
        else:
            out.append((a, b))
    return out


def held(text):
    """`[esi 10-20 loads 10/3][- 30-40 loads]` -> [(register or "-", lo, hi)]."""
    out = []
    for g in re.findall(r"\[(.*?)\]", text):
        reg, *rest = g.split(" loads")[0].split()
        out += [(reg, a, b) for a, b in spans(rest)]
    return out


def read(log, func):
    """The function's rows -> (blocks {n: dict}, events [(what, name, tuple, data)], notes)."""
    names = {m[1] for m in re.finditer(r"(?m)^# ncolstep step (\S+) ", log)}
    hit = [n for n in names if n == func or n.lstrip("_") == func] or [n for n in names if func in n]
    if len(hit) != 1:
        sys.exit("ncolsteps: --func %r: %s" % (func, "several functions: " + " ".join(sorted(hit)[:8]) if hit else
                                               "no step logged (functions with steps: %s)" % (" ".join(sorted(names)[:8]) or "none")))
    blocks, ev, notes = {}, [], []
    for m in re.finditer(r"(?m)^# ncolstep (\w+) %s(:?) ?(.*)$" % re.escape(hit[0]), log):
        what, rest = m[1], m[3]
        if what == "block":
            b = re.match(r"(\d+) at (\w+) line (\d+) count (-?\d+) in(.*?) out(.*)$", rest)
            blocks[int(b[1])] = dict(at=int(b[2], 16), line=int(b[3]), count=int(b[4]), ins=b[5].split(), outs=b[6].split(),
                                     trace=[])
        elif what == "trace":
            n, _, t = rest.partition(":")
            blocks[int(n)]["trace"] = t.split()
        elif what == "now":
            n, _, t = rest.partition(":")
            ev.append(("now", n, None, t))
            if t.endswith("(cut)"):
                notes.append("%s: a row was cut, so ranges of it are missing" % n)
        elif what == "step":
            n, _, t = rest.partition(" at ")
            ev.append(("step", n, int(t, 16), None))
        elif what in ("pieces", "forced"):
            head, _, t = rest.partition(":")
            w = head.split()
            ev.append((what, w[0], int(w[-1], 16), (w[1] if what == "forced" else "", spans(t.split()))))
        elif what == "full":
            notes.append(rest)
    return blocks, ev, notes


def line_at(blocks, t):
    b = [x for x in blocks.values() if x["at"] <= t]
    return max(b, key=lambda x: x["at"])["line"] if b else 0


def named(name, want):
    return name == want or name.rpartition(".")[0] == want


def losses(ev):
    """[(value, register, lo, hi, step's value, step's tuple, registers nobody holds in lo..hi)]."""
    state, step, out, k = {}, ("?", 0), [], 0
    while k < len(ev):
        what, name, at, data = ev[k]
        if what == "step":
            step = (name, at)
        if what != "now":
            k += 1
            continue
        old, batch = dict(state), []                      # the rows of one step are one state
        while k < len(ev) and ev[k][0] == "now":
            batch.append(ev[k][1])
            state[ev[k][1]] = held(ev[k][3])
            k += 1
        for n in batch:
            for reg, lo, hi in old.get(n, ()):
                if reg == "-":
                    continue
                t, gone = lo, []
                for a, b in joined((a, b) for r, a, b in state[n] if family(r) == family(reg) and a <= hi and b >= lo):
                    if a > t:
                        gone.append((t, a - 1))
                    t = max(t, b + 1)
                if t <= hi:
                    gone.append((t, hi))
                for a, b in gone:
                    busy = {family(r) for v in state.values() for r, x, y in v if x <= b and y >= a}
                    out.append((n, reg, a, b) + step + ([r for r in INT if r not in busy],))
    return out


def main(argv):
    cl = argv[argv.index("--") + 1:] if "--" in argv else []
    ap = argparse.ArgumentParser(prog="ncolsteps.py", usage=__doc__.split("usage: ", 1)[1])
    ap.add_argument("src", nargs="?")
    ap.add_argument("--func", required=True)
    ap.add_argument("--directives")
    ap.add_argument("--log")
    ap.add_argument("--keep")
    ap.add_argument("--lost", action="store_true")
    ap.add_argument("--at")
    ap.add_argument("--before")
    ap.add_argument("--value")
    ap.add_argument("--blocks", nargs="?", const="")
    ap.add_argument("--steps", action="store_true")
    a = ap.parse_args(argv[:argv.index("--")] if "--" in argv else argv)
    if a.before and not a.at:
        ap.error("--before goes with --at")
    if a.log:
        with open(a.log, errors="replace") as f:
            log = f.read()
    else:
        if not a.src:
            ap.error("a source file or --log")
        os.environ["C2_BUILD"] = "17.00-x86"
        import c2force
        import c2force17
        import c2trace
        src, keep = os.path.abspath(a.src), c2trace.keep_path(a.keep) if a.keep else tempfile.mkdtemp(prefix="ncolsteps_")
        _, obj = c2force17.compile17(src, cl, os.path.join(keep, "base"), [])
        f0 = c2force17.functions(obj)
        hit = [n for n in f0 if n == a.func or n.lstrip("_") == a.func] or [n for n in f0 if a.func in n]
        if len(hit) != 1:
            sys.exit("ncolsteps: --func %r: %s" % (a.func, "several functions: " + " ".join(hit[:8]) if hit else "no such function"))
        lines = [re.sub(r"\s#.*", "", x).strip() for x in c2force.file_lines(a.directives)] if a.directives else []
        lines = [x for x in lines if x]
        if any(x.split()[0] == "sswap" for x in lines):
            lines = c2force17.expand_sswaps(lines, src, cl, os.path.join(keep, "frame"), hit[0])
        log, _ = c2force17.compile17(src, cl, os.path.join(keep, "forced"), lines + ["ncolsteps " + hit[0]])
        a.func = hit[0]
        for x in c2force17.said(lines, log)["summary"]:
            print(x)
    blocks, ev, notes = read(log, a.func)
    print("# %d steps, %d values, %d blocks" % (sum(e[0] == "step" for e in ev), len({e[1] for e in ev if e[0] == "step"}),
                                               len(blocks)))
    for n in notes:
        print("# NOTE: " + n)
    if a.blocks is not None:
        lo, hi = ([int(x) for x in a.blocks.split("-")] * 2)[:2] if a.blocks else (0, 1 << 30)
        order = sorted(blocks)
        for n in order:
            b = blocks[n]
            if lo <= b["line"] <= hi:
                end = blocks[n + 1]["at"] - 1 if n + 1 in blocks else None
                print("block %-4d %x-%s  line %d  count %d  in %s  out %s%s" % (
                    n, b["at"], "%x" % end if end is not None else "end", b["line"], b["count"], ",".join(b["ins"]) or "-",
                    ",".join(b["outs"]) or "-", "  trace " + ",".join(b["trace"]) if b["trace"] else ""))
    if a.steps:
        for e in ev:
            if e[0] == "step":
                print("%-28s at %-5x line %d" % (e[1], e[2], line_at(blocks, e[2])))
    if a.value:
        seen = False
        for what, n, at, data in ev:
            if not named(n, a.value) and not (what == "forced" and n == a.value.rpartition(".")[0]):
                continue
            seen = True
            if what == "step":
                print("step    %s at %x line %d" % (n, at, line_at(blocks, at)))
            elif what == "now":
                print("now     %s %s" % (n, data.strip()))
            else:
                print("%-7s %s %sat %x: %s" % (what, n, data[0] + " " if data[0] else "", at,
                                               " ".join("%x-%x" % x for x in joined(data[1]))))
        if not seen:
            sys.exit("ncolsteps: --value %s: no step of that name (--steps lists them)" % a.value)
    if a.at:
        lo, hi = ([int(x, 16) for x in a.at.split("-")] * 2)[:2]
        end = len(ev)
        if a.before:
            v, _, t = a.before.rpartition("@")
            at = [k for k, e in enumerate(ev) if e[0] == "step" and named(e[1], v) and e[2] == int(t, 16)]
            if not at:
                sys.exit("ncolsteps: --before %s: no such step (--steps lists them)" % a.before)
            end = at[-1]
        state = {n: held(d) for what, n, _, d in ev[:end] if what == "now"}
        for r, x, y, n in sorted((r, x, y, n) for n, v in state.items() for r, x, y in v if x <= hi and y >= lo):
            print("%-5s %x-%x  %s" % (r, x, y, n))
    if a.lost or not (a.at or a.value or a.steps or a.blocks is not None):
        rows = losses(ev)
        for n, reg, x, y, by, at, free in rows:
            print("%-24s loses %-4s %x-%x (line %d) at the step of %s at %x; nobody held: %s" % (
                n, reg, x, y, line_at(blocks, x), by, at, " ".join(free) or "none"))
        print("# %d loss(es)" % len(rows))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
