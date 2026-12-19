#!/usr/bin/env python3
"""fixedtemps.py: the scratch temps that get their register outside RegAssign, Color's pops and Riscify
(`rasim scratch`'s "not modelled" list), predicted from the IL at Color's entry.

Rules, in order:
  1. tie: the temp's leaf is already bound to a physical register in the IL at Color's entry (instruction selection's
     calling-convention ties: a call's result in eax / al, `this` and fastcall arguments in ecx / edx, a multiply's
     high half in edx, a tail jump's eax / ecx) -> that register;
  2. copy: the temp is copied into (or from) a tied temp (`mov ecx=t73 <- t76`); the copy is coalesced and the temp
     takes the tied register;
  3. two-address: the temp is the result of a two-address instruction (sub, add, shl, shr, sar, ...: dst = first
     src) and takes the first source's register, or it is that first source and takes the result's register (the
     other operand's register is read from the final instruction: it is a colouring or a tie, modelled elsewhere);
  4. copy-coloured: the temp is copied into (or from) a variable Color coloured (`mov _t1005 <- t154`); the copy is
     coalesced and the temp takes that colour (the colour from the snapshot's pops);
  5. pick under another IL name: RegAssign picked a register at this instruction for a tmpreg several IL temps share
     (regalloc.md 6, "Other temps with no record"); credited to the scratch-pick model, which predicts its picks;
  6. two-address in the IL: the temp is the first source of a two-address instruction at Color's entry (`add t179 <-
     t365, 48`) and takes the register its result got (a scratch pick, a colour, or rules 1-4 for the result).

    python3 tools/fixedtemps.py 'work/c2model/ms*/*.scratch.json' work/c2model/pc [-v]
"""
import glob
import json
import os
import re
import sys
from collections import Counter

R8 = {"al": "eax", "cl": "ecx", "dl": "edx", "bl": "ebx", "ah": "eax", "ch": "ecx", "dh": "edx", "bh": "ebx", "ax": "eax", "cx": "ecx", "dx": "edx", "bx": "ebx",
      "si": "esi", "di": "edi", "bp": "ebp"}
TWO_ADDR = {"add", "sub", "and", "or", "xor", "shl", "shr", "sar", "rol", "ror", "inc", "dec", "neg", "not", "adc",
            "sbb", "_imul2"}


def full(r):
    return R8.get(r, r)


def predict(t, il, instr, colour=None):
    m = re.findall(r"([a-z]{2,3})=%s:" % t, il)
    if m:
        return full(m[0]), "tie"
    m = re.findall(r"mov \d+ \d+ \| ([a-z]{2,3})=t\d+:\w+ <- %s:" % t, il) or \
        re.findall(r"mov \d+ \d+ \| %s:\w+ <- ([a-z]{2,3})=t\d+:" % t, il)
    if m:
        return full(m[0]), "copy"
    if colour:                                        # 4. copy into / from a coloured variable: coalesced, takes
        m = re.findall(r"mov \d+ \d+ \| (_?\w+):\w+ <- %s:" % t, il) or \
            re.findall(r"mov \d+ \d+ \| %s:\w+ <- (_?\w+):" % t, il)  # its colour
        for v in m:
            r = colour.get(v.lstrip("_"))
            if r:
                return r, "copy-coloured"
    op = instr.split()[0]
    if op in TWO_ADDR:
        d, _, s = instr.partition(" <- ")
        dr = re.findall(r"([a-z]{2,3})=(\w+):", d.split("|", 1)[-1])
        sr = re.findall(r"([a-z]{2,3})=(\w+):", s)
        if dr and sr:
            if dr[0][1] == t:
                return full(sr[0][0]), "two-address"
            if sr[0][1] == t:
                return full(dr[0][0]), "two-address"
    return None, "none"


def main(argv):
    pat, pcdir = argv[0], argv[1]
    verbose = "-v" in argv
    c = Counter()
    for f in sorted(glob.glob(pat)):
        sd = json.load(open(f))
        u = sd.get("unmodelled", [])
        pickat, picked = {}, {}
        for r in sd.get("runs", []):
            for pk in r.get("picks", []):
                pickat.setdefault(pk.get("off"), set()).add(pk.get("reg"))
                picked.setdefault(pk.get("tmp"), pk.get("reg"))
        if not u:
            continue
        fn = os.path.basename(f).replace(".scratch.json", "")
        pcs = glob.glob(os.path.join(pcdir, fn + "*.json"))
        if not pcs:
            c["no Color-entry snapshot"] += len(u)
            continue
        snap = json.load(open(pcs[0]))
        il = json.dumps(snap.get("il"))
        colour = {}
        for p in snap.get("pops", []):
            if p.get("reg") in ("eax", "ecx", "edx", "ebx", "esi", "edi", "ebp"):
                colour.setdefault(p["name"], p["reg"])
        first = {x["tmp"]: predict(x["tmp"], il, x["instr"], colour)[0] for x in u}
        for x in u:
            reg, rule = predict(x["tmp"], il, x["instr"], colour)
            if reg is None:                                   # 6. first source of a two-address instruction in
                for d in re.findall(r"I \w+ (?:%s) \d+ \d+ \| (\w+):\w+(?: cc:\w+)? <- %s:" % (     # the IL:
                        "|".join(TWO_ADDR), x["tmp"]), il):                                   # the result's
                    r2 = picked.get(d) or colour.get(d.lstrip("_")) or first.get(d)          # register (a scratch
                    if r2:                                                                    # pick or a colour)
                        reg, rule = r2, "two-address in the IL"
                        break
            if reg is None and x["reg"] in pickat.get(x["off"], ()):
                reg, rule = x["reg"], "pick under another IL name"   # 5. RegAssign's pick at this instruction (the
                                                                     # scratch model's, regalloc.md 6), the tmpreg
                                                                     # shared with another IL temp
            ok = reg == x["reg"]
            c["temps"] += 1
            c["right"] += ok
            c["%s: right" % rule if ok else "%s: wrong or none" % rule] += 1
            if verbose and not ok:
                print(fn, x["tmp"], x["reg"], "model", reg, rule, "|", x["instr"][:90])
    for k in sorted(c):
        print("%-28s %d" % (k, c[k]))


if __name__ == "__main__":
    main(sys.argv[1:])
