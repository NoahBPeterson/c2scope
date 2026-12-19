#!/usr/bin/env python3
"""Batch pilot: lift every residual function to c2's IL tokens and profile the corpus.

usage: w8_batch.py [--out DIR] [--jobs N] [--limit N]

Writes per-VA .il.txt (token stream) and an aggregate profile (token mix, size bands,
call density, branch shape) used to pick emitter tiers.
"""
import collections, json, os, sys

SPORE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "..", "spore-decomp")
VS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(VS, "tools"))

import capstone, pefile
import lift as liftmod

DATA, SECS = None, None


def init_image():
    global DATA, SECS
    DATA = open(os.path.join(VS, "work/SporeApp.analysis.bin"), "rb").read()
    pe = pefile.PE(os.path.join(VS, "work/SporeApp.analysis.bin"), fast_load=True)
    base = pe.OPTIONAL_HEADER.ImageBase
    SECS = [(s.VirtualAddress + base, s.SizeOfRawData, s.PointerToRawData) for s in pe.sections]


def off(va):
    for base, sz, raw in SECS:
        if base <= va < base + sz:
            return raw + va - base
    return None


def listing_texts(va, size):
    code = DATA[off(va):off(va) + size]
    return ["%s %s" % (i.mnemonic, i.op_str)
            for i in capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32).disasm(code, va)]


def band(n):
    if n <= 64: return "tiny"
    if n <= 256: return "small"
    if n <= 1024: return "med"
    return "large"


def main():
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(VS, "work/scratch/w8_lift"))
    ap.add_argument("--limit", type=int, default=0)
    args = ap.parse_args()
    init_image()
    resid = json.load(open(os.path.join(SPORE, "work/scratch/w8_residual.json")))
    fps = {}
    for line in open(os.path.join(SPORE, "tools/ci/fingerprints.jsonl")):
        j = json.loads(line)
        fps[j["va"]] = j["size"]
    os.makedirs(args.out, exist_ok=True)
    if args.limit:
        resid = resid[:args.limit]
    agg = collections.Counter()
    bands = collections.Counter()
    callcnt = collections.Counter()
    failed = []
    for k, va_s in enumerate(resid):
        va, size = int(va_s, 16), fps[va_s]
        try:
            texts = listing_texts(va, size)
            tokens = [(i, t[1], t[2]) for i, t in enumerate(liftmod.lift_code(texts))]
            calls = sum(1 for _, t, _ in tokens if t == "call")
            branches = sum(1 for _, t, _ in tokens if t == "jcc")
        except Exception as e:
            failed.append((va_s, repr(e)[:60]))
            continue
        agg.update(t for _, t, _ in tokens)
        bands[band(size)] += 1
        callcnt[min(calls, 6)] += 1
        with open(os.path.join(args.out, "%s.il.txt" % va_s), "w") as f:
            f.write("# %s  size %d  tokens %d  calls %d  branches %d\n" % (va_s, size, len(tokens), calls, branches))
            f.write("# tokens: " + " ".join(t for _, t, _ in tokens) + "\n")
            f.write("# --- raw ---\n" + "\n".join("  " + l for l in texts) + "\n")
        if k < 3 or k % 400 == 0:
            print("  %d/%d %s tokens %d" % (k + 1, len(resid), va_s, len(tokens)), flush=True)
    profile = dict(
        n=len(resid), failed=len(failed),
        token_mix=dict(agg.most_common()),
        bands=dict(bands), call_hist=dict(sorted(callcnt.items())))
    json.dump(profile, open(os.path.join(args.out, "profile.json"), "w"), indent=1)
    print(json.dumps({k: v for k, v in profile.items() if k != "token_mix"}))
    print("top tokens:", dict(agg.most_common(14)))


if __name__ == "__main__":
    main()
