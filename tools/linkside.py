#!/usr/bin/env python3
"""linkside.py [--link work/ltcg/c2all] [--out work/c2judge/link]: our functions as the whole-c2 /LTCG link built them,
for tools/judge.py --linked.

The per-module listing lacks what the link inlines from other modules, so a function that is right can never line up
with the original there. This reads the linked DLL instead (tools/c2score.py leaves it with its map):

  <original VA>.o   one line per instruction, tab-separated: address, mnemonic, operands (capstone text, a relocated
                    field holding the addend), symbol, imm?, disp?, the immediate's symbol; `#table` / `#btable` lines
                    for jump tables. A function of ours is named `<original's decorated name>#<our address>`.
  link.json         {"names": {our token: original VA}, "ours": {original VA: our VA}, "match": [original VAs that
                    are byte-exact]}
  ext_*.json        how far each function's taken frame addresses reach (tools/ptrext.py), both sides
  conv.json         our link's calling conventions (tools/ltcgconv.py on the DLL), by our VA

A global is named by the link map; an address inside one is `name` + offset while the original's next public symbol is
beyond it, else it gets a name of its own (`?at@ADDR`), paired with one original address by the judge."""
import argparse, bisect, json, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import capstone
import ltcg
from image import Image, ROOT


def all_symbols(mp):
    """[(name, va, obj, is function)] of every symbol in a link map."""
    out = []
    for l in open(mp, encoding="latin-1"):
        m = re.match(r"\s*(000[1-9]):[0-9a-f]+\s+(\S+)\s+([0-9a-f]{8})\s+(f\s+)?(?:i\s+)?(\S+)", l)
        if m:
            out.append((m.group(2), int(m.group(3), 16), m.group(5), bool(m.group(4))))
    return out


def probe_image(link):
    """The linked DLL as an Image with function rows: symbol, va, size (to the next function, padding cut), obj."""
    img = ltcg.load_probe(os.path.join(link, "probe.dll"))
    img.path = os.path.join(link, "probe.dll")
    img.name, img.imports = "probe.dll", {}
    mods = {os.path.splitext(f)[0].lower() for f in os.listdir(link) if f.endswith(".c")} or \
        {os.path.splitext(f)[0].lower() for f in os.listdir(os.path.join(ROOT, "src", "c2"))}
    fs = {}
    for n, va, obj, fn in all_symbols(os.path.join(link, "probe.map")):
        if fn:
            fs.setdefault(va, (n, obj))
    vas = sorted(fs)
    text = img.pe.sections[0]
    end = img.base + text.VirtualAddress + text.Misc_VirtualSize
    img.rows, img.by_va, img.by_sym = [], {}, {}
    for va, nx in zip(vas, vas[1:] + [end]):
        n, obj = fs[va]
        if nx <= va:
            continue
        size = len(img.read(va, nx - va).rstrip(b"\xcc\x00") ) + 1 if nx == end else len(img.read(va, nx - va).rstrip(b"\xcc"))
        ours = re.sub(r"\.obj$", "", obj.lower()) in mods and not obj.lower().startswith("probe_")
        r = dict(va=va, size=max(size, 1), symbol=n, obj=("\\utc\\" if ours else "lib\\") + obj, flags="function")
        img.rows.append(r)
        img.by_va[va] = r
        img.by_sym.setdefault(n, r)
    img.starts = vas
    return img


class Namer:
    def __init__(self, img, link, pubs, tokens):
        self.img, self.tokens = img, tokens
        self.exact, data = {}, []
        for n, va, obj, fn in all_symbols(os.path.join(link, "probe.map")):
            if fn:
                self.exact.setdefault(va, tokens.get(va, n))
            else:
                self.exact.setdefault(va, n)
                data.append((va, n))
        self.data = sorted(set(data))
        self.at = [v for v, _ in self.data]
        self.pub = {}
        order = []
        for l in open(pubs, encoding="latin-1"):
            p = l.split()
            if len(p) == 2:
                self.pub.setdefault(p[1], int(p[0], 16))
                order.append(int(p[0], 16))
        self.order = sorted(set(order))

    def name(self, va):
        """(symbol, addend) of an address in our image."""
        if va in self.exact:
            return self.exact[va], 0
        k = bisect.bisect_right(self.at, va) - 1
        if k >= 0:
            base, n = self.data[k]
            o = self.pub.get(n)
            if o is not None:
                j = bisect.bisect_right(self.order, o)
                if j < len(self.order) and va - base < self.order[j] - o:
                    return n, va - base
        return "?at@%08x" % va, 0


def emit(img, md, f, nm):
    """The function's lines (see the module docstring)."""
    lo, n = f["va"], f["size"]
    data = img.read(lo, n)
    hi = lo + n
    tables = {}
    for i in md.disasm(data, lo):                          # jump and byte tables inside the function end the code
        m = re.search(r"\[(?:e\w\w\*4 \+ )?0x([0-9a-f]+)(?: \+ e\w\w\*4)?\]", i.op_str)
        if i.mnemonic == "jmp" and m and "*4" in i.op_str and lo <= int(m.group(1), 16) < hi:
            tables[int(m.group(1), 16)] = "jt"
        m = re.search(r"byte ptr \[e\w\w \+ 0x([0-9a-f]+)\]", i.op_str)
        if i.mnemonic == "movzx" and m and lo - 0x1000 <= int(m.group(1), 16) < hi:
            tables[int(m.group(1), 16)] = "bt"
    # a byte table indexed by an unreduced value has its base before the dword table it follows: it does not end the code
    jts = [t for t, k in tables.items() if k == "jt"]
    if jts:
        biased = {t for t, k in tables.items() if k == "bt" and t < min(jts)}
    else:
        biased, tables = set(), {t: k for t, k in tables.items() if t >= lo}
    cut = min(t for t in tables if t not in biased) if tables else hi
    out = []
    for i in md.disasm(data[:cut - lo], lo):
        ops, sym, isym, imm, mem = i.op_str, "", "", False, False
        b = bytearray(i.bytes)
        for at, size, kind in ((i.disp_offset, i.disp_size, "mem"), (i.imm_offset, i.imm_size, "imm")):
            if not at or size != 4 or i.address + at not in img.relocs:
                continue
            v = int.from_bytes(b[at:at + 4], "little")
            if v in tables:
                continue
            s, add = nm.name(v)
            b[at:at + 4] = (add & 0xffffffff).to_bytes(4, "little")
            if kind == "mem":
                mem, sym = True, s
            else:
                imm, isym = True, s
        if imm or mem:
            j = next(md.disasm(bytes(b), i.address), None)
            if j is not None and j.size == i.size:
                ops = j.op_str
            if imm and not mem:
                sym, isym = isym, ""
        m = re.fullmatch(r"0x([0-9a-f]+)", i.op_str)
        if i.mnemonic in ("call", "jmp") and m and not lo <= int(m.group(1), 16) < hi or \
                i.mnemonic == "call" and m:
            sym = nm.name(int(m.group(1), 16))[0]
        out.append("%08x\t%s\t%s\t%s\t%d\t%d\t%s" % (i.address, i.mnemonic, ops, sym, imm, mem, isym))
    starts = sorted(t for t in tables if t not in biased) + [hi]
    for t in sorted(tables):
        end = hi if t in biased else starts[starts.index(t) + 1]
        if tables[t] == "jt":
            vals = [int.from_bytes(data[a - lo:a - lo + 4], "little") for a in range(t, min(end, hi - 3), 4)]
            if vals and not lo <= vals[0] < cut:
                vals[0] = 0                                # indexed from 1: the entry before the table
            keep = next((k for k, v in enumerate(vals) if not lo <= v < cut and (k or v)), len(vals))
            out.append("#table %08x %s" % (t, " ".join("%08x" % v for v in vals[:keep])))
        else:
            out.append("#btable %08x %s" % (t, " ".join(str(x) for x in img.read(t, end - t))))
    return "\n".join(out) + "\n"


def main():
    ap = argparse.ArgumentParser(usage=__doc__)
    ap.add_argument("--link", default=os.path.join(ROOT, "work", "ltcg", "c2all"))
    ap.add_argument("--summary", default=os.path.join(ROOT, "work", "decomp", "progress", "c2_summary.json"))
    ap.add_argument("--out", default=os.path.join(ROOT, "work", "c2judge", "link"))
    a = ap.parse_args()
    import ltcgconv
    img = probe_image(a.link)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True
    obj = {(r["symbol"], re.split(r"[\\/]", r["obj"])[-1].lower()): r["va"] for r in img.rows}
    tokens, names, ours, match = {}, {}, {}, []
    for mod, e in json.load(open(a.summary))["modules"].items():
        for f in e["functions"]:
            va = obj.get((f["name"], mod.lower() + ".obj"))
            if va is None or f["status"] not in ("MATCH", "diff"):
                continue
            t = "%s#%08x" % (f["orig"], va)
            tokens[va], names[t] = t, f["va"]
            if f["va"] not in ours or f["status"] == "MATCH":     # one function kept in two modules: any copy
                ours[f["va"]] = va
            if f["status"] == "MATCH" and f["va"] not in match:
                match.append(f["va"])
    nm = Namer(img, a.link, os.path.join(ROOT, "work", "port1500", "pubs14.txt"), tokens)
    os.makedirs(a.out, exist_ok=True)
    for old in os.listdir(a.out):
        if old.endswith(".o"):
            os.remove(os.path.join(a.out, old))
    for ova, va in ours.items():
        with open(os.path.join(a.out, ova + ".o"), "w") as f:
            f.write(emit(img, md, img.by_va[va], nm))
    ltcgconv.run(img, os.path.join(a.out, "conv.json"))
    orig = Image("c2.dll")
    import ptrext
    json.dump(ptrext.analyse(orig, json.load(open(os.path.join(ROOT, "work", "ltcgconv", "c2.dll.json")))),
              open(os.path.join(a.out, "ext_orig.json"), "w"), indent=0)
    json.dump(ptrext.analyse(img, json.load(open(os.path.join(a.out, "conv.json")))),
              open(os.path.join(a.out, "ext_ours.json"), "w"), indent=0)
    ro = next(s for s in orig.pe.sections if s.Name.rstrip(b"\0") == b".rdata")
    ro = [orig.base + ro.VirtualAddress, orig.base + ro.VirtualAddress + ro.Misc_VirtualSize]
    json.dump(dict(link=os.path.abspath(a.link), rdata=ro, names=names, ours={k: "%08x" % v for k, v in ours.items()}, match=sorted(match)),
              open(os.path.join(a.out, "link.json"), "w"), indent=0)
    print("%d functions bound, %d byte-exact -> %s" % (len(ours), len(match), os.path.relpath(a.out, ROOT)))


if __name__ == "__main__":
    main()
