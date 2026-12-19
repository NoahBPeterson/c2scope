"""w8_short: why an emitted function compiles SHORT (under half of retail's size), by family.

usage: w8_short.py [--stats work/scratch/w8_stats_full8.jsonl] [--ratio 0.5] [--jobs 3] [--show FAMILY] [--json OUT]

A short output almost always means the emitter lost meaning (a value, a store, a call, a branch) and the compiler then
removed what depended on it. For each short function this compiles our source again (w8_score's cache makes that
free when the scorer already ran), disassembles both sides and compares their EFFECTS, not their bytes:

  stores   memory writes other than pushes (mov/movss/... [mem], x; rmw ops on memory)
  calls    call instructions (direct and indirect)
  ret      whether eax / st0 / xmm0 is written in the block that reaches `ret`
  jcc      conditional branches
  loads    memory reads

and names the first family whose count ours is missing (stores lost, calls lost, return value lost, branches
lost, loads lost); `body-gone` is ours at most 3 instructions. Prints the family table with examples, largest first.
"""
import argparse, collections, hashlib, json, os, re, sys
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

import w8_score, w8_diff
from w8_score import Orig, compile_one

MEMW = re.compile(r"^(mov|movss|movsd|movq|movd|movaps|movups|fstp|fst|fistp|fist|add|sub|and|or|xor|inc|dec|neg|not|shl|shr|sar|"
                  r"adc|sbb|xchg|cmpxchg|xadd|movzx|movsx|setn?\w+)$")


def effects(ins):
    e = collections.Counter()
    for i in ins:
        m, ops = i.mnemonic, i.op_str
        if m == "call":
            e["calls"] += 1
            continue
        if m.startswith("j") and m != "jmp":
            e["jcc"] += 1
            continue
        if m in ("push", "pop", "lea", "nop", "ret", "leave", "cmp", "test"):
            if m in ("cmp", "test") and "[" in ops and "esp" not in ops.split("[")[1].split("]")[0]:
                e["loads"] += 1
            continue
        if "[" not in ops:
            continue
        dst, _, src = ops.partition(",")
        mem = (dst if "[" in dst else src).split("[")[1].split("]")[0]
        if mem.strip().startswith("esp") and not src:
            continue
        if "[" in dst and MEMW.match(m) and not m.startswith(("movzx", "movsx")):
            e["stores"] += 1
        else:
            e["loads"] += 1
    return e


def ret_value(ins):
    """Is a return register written in the instructions before the first ret (from the last jump target on)?"""
    tail = []
    for i in ins:
        if i.mnemonic == "ret":
            break
        tail.append(i)
    for i in reversed(tail[-6:]):
        d = i.op_str.split(",")[0].strip()
        if d in ("eax", "al", "ax", "xmm0") or i.mnemonic.startswith(("fld", "fild")) or i.mnemonic == "call":
            return True
    return False


def classify(r, o):
    if len(o) <= 3:
        return "body-gone"
    er, eo = effects(r), effects(o)
    for fam in ("stores", "calls"):
        if eo[fam] < er[fam]:
            return fam + "-lost"
    if ret_value(r) and not ret_value(o):
        return "ret-lost"
    for fam in ("jcc", "loads"):
        if eo[fam] < er[fam]:
            return fam + "-lost"
    return "other"


def one(args):
    src, va_s, size, flags = args
    obj, log = compile_one((src, flags, "st_" + hashlib.md5((src + flags).encode()).hexdigest()[:10]))
    if not obj:
        return va_s, None
    mine, _ = w8_diff.ours_bytes(obj, int(va_s, 16))
    return va_s, mine.hex()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--stats", default=os.path.join(ROOT, "work/scratch/w8_stats_full8.jsonl"))
    ap.add_argument("--dir", default=w8_score.OUTDIR)
    ap.add_argument("--flags", default=w8_score.DEF_FLAGS)
    ap.add_argument("--ratio", type=float, default=0.5)
    ap.add_argument("--jobs", type=int, default=3)
    ap.add_argument("--show")
    ap.add_argument("--json")
    a = ap.parse_args()
    rows = [json.loads(l) for l in open(a.stats)]
    short = [r for r in rows if r.get("status") == "DIFF" and r["osz"] < a.ratio * r["size"]]
    tasks = [(os.path.join(a.dir, r["va"] + ".cpp"), r["va"], r["size"], a.flags) for r in short]
    with ThreadPoolExecutor(a.jobs) as ex:
        got = dict(ex.map(one, tasks))
    orig = Orig()
    fam = collections.defaultdict(list)
    out = []
    for r in short:
        mh = got.get(r["va"])
        if mh is None:
            continue
        va = int(r["va"], 16)
        theirs, _ = orig.bytes_and_mask(va, r["size"])
        ri, oi = list(w8_diff.dis(theirs, va)), list(w8_diff.dis(bytes.fromhex(mh), va))
        f = classify(ri, oi)
        er, eo = effects(ri), effects(oi)
        fam[f].append(r)
        out.append(dict(va=r["va"], family=f, size=r["size"], osz=r["osz"], retail=dict(er), ours=dict(eo)))
    print("%d short functions (ours < %.0f%% of retail)" % (len(short), 100 * a.ratio))
    for f, rs in sorted(fam.items(), key=lambda x: -len(x[1])):
        ex = ", ".join("%s(%d->%d)" % (x["va"], x["size"], x["osz"]) for x in sorted(rs, key=lambda x: x["size"])[:6])
        print("  %-12s %4d   %s" % (f, len(rs), ex))
    if a.show:
        for x in out:
            if x["family"] == a.show:
                print("%s %4d->%-4d retail %s ours %s" % (x["va"], x["size"], x["osz"], x["retail"], x["ours"]))
    if a.json:
        with open(a.json, "w") as fh:
            for x in out:
                fh.write(json.dumps(x) + "\n")


if __name__ == "__main__":
    main()
