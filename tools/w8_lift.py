#!/usr/bin/env python3
"""Pilot lift-to-IL for the no-source residual.

usage: w8_lift.py --n 5 [--out DIR]

For each residual function VA (spore-decomp's fingerprints minus every manifest):
1. lift the RETAIL BYTES into c2's IL at Lower's entry — lift.py's lift_code tokenizer on the
   retail's own machine code (no --asm-vs needed: the listing is read straight from the image),
2. write <va>.il.txt: the token stream (the section a c2-IL -> C++ emitter consumes),
   plus the raw instructions as a cross-check,
3. write <va>.summary: token counts, call targets, branch shape (the emitter's feature vector).

Token vocabulary: docs/c2/lift.md §2 (ld/st/rmw.OP/OP:K,K/cmp/jcc/push/call/copy/div/f.*).
"""
import argparse, collections, json, os, sys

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
    """The function's capstone disassembly as listing-like text lines, in address order
    (lift.py's tokenizer input format)."""
    code = DATA[off(va):off(va) + size]
    out = []
    for i in capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32).disasm(code, va):
        out.append("%s %s" % (i.mnemonic, i.op_str))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=5)
    ap.add_argument("--out", default=os.path.join(VS, "work/scratch/w8_lift"))
    args = ap.parse_args()
    init_image()
    resid = json.load(open(os.path.join(SPORE, "work/scratch/w8_residual.json")))
    fpsz = {}
    for line in open(os.path.join(SPORE, "tools/ci/fingerprints.jsonl")):
        j = json.loads(line)
        fpsz[j["va"]] = j["size"]
    os.makedirs(args.out, exist_ok=True)
    agg = collections.Counter()
    for va_s in resid[:args.n]:
        va = int(va_s, 16)
        size = fpsz[va_s]
        texts = listing_texts(va, size)
        # lift_code wants a module-global frame state; strip the prologue like the self-check does
        tokens = [(i, t[1], t[2]) for i, t in enumerate(liftmod.lift_code(texts))]
        kinds = collections.Counter(t for _, t, _ in tokens)
        calls = [t for _, t, _ in tokens if t == "call"]
        branches = sum(1 for _, t, _ in tokens if t == "jcc")
        agg.update(kinds)
        with open(os.path.join(args.out, "%s.il.txt" % va_s), "w") as f:
            f.write("# %s  size %d  tokens %d  calls %d  branches %d\n" % (va_s, size, len(tokens), len(calls), branches))
            f.write("# token stream: " + " ".join(t for _, t, _ in tokens) + "\n")
            f.write("# --- raw ---\n")
            for line in texts:
                f.write("  " + line + "\n")
        print(va_s, "tokens", len(tokens), "calls", len(calls), "branches", branches,
              dict(kinds.most_common(5)))
    print("\nAGGREGATE token mix over", min(args.n, len(resid)), "functions:")
    print(dict(agg.most_common(12)))


if __name__ == "__main__":
    main()
