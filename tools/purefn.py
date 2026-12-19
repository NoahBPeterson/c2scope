#!/usr/bin/env python3
"""purefn.py [IMAGE] [--out work/c2judge/pure.json]: the functions of an original binary that write no memory but their
own stack frame. A load is the same before and after a call to one (/LTCG keeps such a value in a register across the
call); tools/judge.py reads the list (JUDGE_PURE).

A function is out when any of its instructions stores through an address that is not esp-based (or ebp-based with ebp
set by `mov ebp, esp`), is a string store, an interlocked or an unknown instruction with a memory destination, calls
through a pointer, or calls / jumps to a function that is out. Frame pushes and spills are its own storage."""
import argparse, collections, json, os, re, sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))
READS = {"cmp", "test", "push", "fld", "fild", "fcom", "fcomp", "fadd", "fsub", "fmul", "fdiv", "fsubr", "fdivr",
         "fiadd", "fisub", "fimul", "fidiv", "fldcw", "comisd", "ucomisd", "comiss", "ucomiss", "bt", "jmp", "lea",
         "idiv", "div", "mul", "nop", "ficom", "ficomp", "fucom"}


def writes(mn, ops, frame_ebp):
    """Does the instruction store outside the frame?"""
    if mn.split()[0] in ("rep", "repne", "lock", "xchg", "xadd", "cmpxchg", "cmpxchg8b", "bts", "btr", "btc") or \
            re.match(r"(stos|movs)[bwd]$", mn):
        return "[" in ops or mn.split()[0] in ("rep", "lock") or mn[:4] in ("stos", "movs")
    dst = ops.split(",")[0]
    if "[" not in dst or mn in READS or (mn == "imul" and "," not in ops):
        return False
    m = re.search(r"\[([^\]]*)\]", dst)
    regs = re.findall(r"e[a-ds][xip]|e[bs]p", m.group(1))
    if "fs:" in dst or not regs:
        return True
    return not (regs == ["esp"] or (regs == ["ebp"] and frame_ebp))    # an index could leave the frame


def main(argv):
    import c2judge
    from image import Image
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
    ap = argparse.ArgumentParser(usage=__doc__)
    ap.add_argument("image", nargs="?", default="c2.dll")
    ap.add_argument("--out", default=os.path.join(ROOT, "work", "c2judge", "pure.json"))
    a = ap.parse_args(argv)
    img, md = Image(a.image), Cs(CS_ARCH_X86, CS_MODE_32)
    bad, calls = set(), {}
    for va, f in img.by_va.items():
        L = [l.split(None, 2) for l in c2judge.orig_listing(img, md, f).splitlines() if l[:1] != "#"]
        L = [(int(x[0], 16), x[1], x[2].strip() if len(x) > 2 else "") for x in L if len(x) > 1]
        lo, hi = (L[0][0], L[-1][0]) if L else (0, 0)
        frame = any(m == "mov" and o.replace(" ", "") == "ebp,esp" for _, m, o in L) and \
            sum(m in ("mov", "lea", "pop", "xor") and o.split(",")[0].strip() == "ebp" and
                o.replace(" ", "") != "ebp,esp" and m != "pop" for _, m, o in L) == 0
        calls[va] = set()
        if not L:
            bad.add(va)
        for _, m, o in L:
            if m == "call" or m.startswith("j"):
                if re.fullmatch(r"0x[0-9a-f]+", o):
                    if m == "call" or not lo <= int(o, 16) <= hi:
                        calls[va].add(int(o, 16))
                elif m == "call" or (m == "jmp" and "*4" not in o):
                    bad.add(va)
            elif writes(m, o, frame):
                bad.add(va)
    n = -1
    while n != len(bad):
        n = len(bad)
        bad |= {va for va, c in calls.items() if va not in bad and any(t in bad or t not in calls for t in c)}
    pure = sorted("%x" % va for va in calls if va not in bad)
    json.dump(pure, open(a.out, "w"), indent=0)
    print("%d of %d functions write no memory but their frame -> %s" % (len(pure), len(calls), os.path.relpath(a.out, ROOT)))


if __name__ == "__main__":
    main(sys.argv[1:])
