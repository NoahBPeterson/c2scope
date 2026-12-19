#!/usr/bin/env python3
"""c2bindiff.py: which functions changed between two c2.dll builds, and how. Doc: docs/c2/port-1700.md section 15.

usage: c2bindiff.py DLL_A INDEX_A DLL_B INDEX_B                  every function both PDB indexes name: the changed ones
       c2bindiff.py DLL_A INDEX_A DLL_B INDEX_B --func NAME [..]   one function's instruction diff
       options: --json FILE (the changed list), --module OBJ (only functions from that .obj)

INDEX_* is a tools/pdbindex.py index (work/index/<build>/c2.dll.csv). Each function is decoded as x86 with every byte
that the DLL's base relocations cover zeroed (absolute addresses and switch jump tables compare equal), direct calls
and jumps named by the target's symbol, jumps into the function as offsets from its start, and jumps to unnamed code
outside it (cold pieces) followed and compared as COLD1, COLD2, .. up to their first jmp / ret. Two builds' function
is "same" when those lists are equal. Same-length changes are often a struct field moving (an `imul ecx, 0x58` against
`0x5c`); calls named in one build and inlined in the other show as larger edits.
"""
import argparse, collections, csv, difflib, json, re, sys
import capstone, pefile


class Build:
    def __init__(self, dll, index):
        self.pe = pefile.PE(dll)
        self.base = self.pe.OPTIONAL_HEADER.ImageBase
        self.rows = list(csv.DictReader(open(index)))
        self.names = {int(r["va"], 16): r["symbol"] for r in self.rows if r["symbol"]}
        self.reloc = set()
        for blk in getattr(self.pe, "DIRECTORY_ENTRY_BASERELOC", []):
            for e in blk.entries:
                if e.type == 3:                                     # HIGHLOW
                    self.reloc.update(range(e.rva, e.rva + 4))
        self.funcs = {}
        for r in self.rows:
            if r["symbol"] and r["flags"] != "none" and int(r["size"]) > 0:
                self.funcs.setdefault(r["symbol"], (int(r["va"], 16), int(r["size"]), r["module"].split("\\")[-1]))

    def find(self, name):
        hit = [s for s in self.funcs if s == name or re.match(r"[?@_]?%s@" % re.escape(name), s)]
        if not hit:
            sys.exit("c2bindiff: no function %r" % name)
        return hit[0]

    def body(self, va, n, main=None, cold=True, depth=0):
        main = (va, n) if main is None else main             # the function a cold piece belongs to
        rva = va - self.base
        raw = self.pe.get_data(rva, n)
        b = bytes(0 if rva + k in self.reloc else x for k, x in enumerate(raw))
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        out, far = [], []
        for i in md.disasm(b, va):
            t = "%s %s" % (i.mnemonic, i.op_str)
            if i.mnemonic == "call" or i.mnemonic.startswith("j"):
                try:
                    tgt = int(i.op_str, 16)
                except ValueError:
                    tgt = None
                if tgt is not None:
                    inside = main[0] <= tgt < main[0] + main[1]
                    if not depth and not inside and tgt not in self.names and i.mnemonic.startswith("j"):
                        far.append(tgt)
                        out.append("%s COLD%d" % (i.mnemonic, len(far)))
                        continue
                    if tgt in self.names:
                        t = "%s %s" % (i.mnemonic, re.sub(r"\?([^@]+)@@\S*", r"\1", self.names[tgt]))
                    elif inside:
                        t = "%s +0x%x" % (i.mnemonic, tgt - main[0])
                    else:
                        t = "%s <cold>" % i.mnemonic          # a cold piece's jump to another cold piece
            out.append(t)
            if depth and i.mnemonic in ("jmp", "ret"):
                break
        if cold and not depth:
            for k, tgt in enumerate(far, 1):
                out.append("COLD%d:" % k)
                out += self.body(tgt, 0x80, main=(va, n), depth=1)
        return out

    def code(self, sym):
        va, n, _m = self.funcs[sym]
        return self.body(va, n)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("dll_a"); ap.add_argument("index_a"); ap.add_argument("dll_b"); ap.add_argument("index_b")
    ap.add_argument("--func", nargs="+")
    ap.add_argument("--json")
    ap.add_argument("--module")
    a = ap.parse_args()
    A, B = Build(a.dll_a, a.index_a), Build(a.dll_b, a.index_b)
    if a.func:
        for name in a.func:
            s = A.find(name)
            if s not in B.funcs:
                print("== %s: not in B" % s)
                continue
            x, y = A.code(s), B.code(s)
            d = list(difflib.unified_diff(x, y, "A", "B", lineterm="", n=1))
            print("== %s: %d vs %d instructions, %s" % (s, len(x), len(y), "same" if not d else "%d diff lines" % len(d)))
            for ln in d[2:]:
                print("  " + ln)
        return
    both = sorted(set(A.funcs) & set(B.funcs))
    if a.module:
        both = [s for s in both if B.funcs[s][2] == a.module]
    changed = []
    for s in both:
        x, y = A.code(s), B.code(s)
        if x != y:
            changed.append(dict(symbol=s, module=B.funcs[s][2], a=len(x), b=len(y)))
    only_a, only_b = sorted(set(A.funcs) - set(B.funcs)), sorted(set(B.funcs) - set(A.funcs))
    print("%d functions in both, %d changed; %d only in A, %d only in B" % (len(both), len(changed), len(only_a),
                                                                           len(only_b)))
    for m, k in collections.Counter(c["module"] for c in changed).most_common():
        print("  %-28s %d" % (m, k))
    if a.json:
        json.dump(dict(changed=changed, only_a=only_a, only_b=only_b), open(a.json, "w"), indent=0)


if __name__ == "__main__":
    main()
