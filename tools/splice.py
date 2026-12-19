#!/usr/bin/env python3
"""splice.py LINKDIR [VA...]: for tools/judge.py --linked, undo differences in inlining.

The two links do not inline the same calls (the original's inliner had a profile). Where a function calls X a different
number of times on the two sides, every `call X` in it is replaced, on both sides, by a jump to a copy of X's own machine
code: `push 0` (the return address's place), the body, each `ret n` as `lea esp, [esp + 4 + n]` and a jump back. A call is
five bytes and so is the jump, so the caller stays where it is and its jump tables with it; the copies lie in an address
range of their own. Repeated for the calls the copies bring in. Not copied: library code, recursion, a body with a jump
table, a tail call that takes stack arguments.

Reads LINKDIR (tools/linkside.py) and the link it came from (LINKDIR/link.json "link"); writes LINKDIR/sp/<VA>.o (ours),
.s (original) and .json (names copied, tools/ptrext.py's frame facts of both). The judge tries them when the plain
comparison fails."""
import bisect, collections, json, os, re, struct, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import capstone
from capstone import x86
import c2judge, linkside, ltcgconv, ptrext
from image import Image, ROOT
from ltcgconv import Func, md, target

MAXBODY, MAXADD, ROUNDS = 700, 9000, 6


class Patched:
    """An image with one function patched in place and a region of copies behind it."""

    def __init__(self, img, f, region):
        self.img, self.f, self.region = img, f, region
        self.body = bytearray(img.read(f["va"], f["size"]))
        self.more = bytearray()
        self.relocs = set(a for a in range(f["va"], f["va"] + f["size"]) if a in img.relocs)

    def __getattr__(self, k):
        return getattr(self.img, k)

    def place(self, va):
        if self.f["va"] <= va < self.f["va"] + self.f["size"]:
            return self.body, va - self.f["va"]
        if self.region <= va < self.region + len(self.more):
            return self.more, va - self.region
        return None, 0

    def read(self, va, n):
        b, o = self.place(va)
        return self.img.read(va, n) if b is None else bytes(b[o:o + n])

    def jump(self, at, to):
        b, o = self.place(at)
        b[o:o + 5] = b"\xe9" + struct.pack("<i", to - at - 5)


class Spliced(Func):
    def inside(self, a):
        return self.img.place(a)[0] is not None


def pops(conv, va):
    return (conv.get("%08x" % va) or {}).get("pops", 0)


def copy(p, fn, conv, names, back):
    """Append fn's body to p; `back`: where a return goes (None: the caller's own, the copy replaces a tail jump).
    Returns the copy's entry, or None when the body cannot be copied."""
    ins = [i for b in sorted(fn.blocks) for i in fn.blocks[b]]
    size, kind = {}, {}
    for i in ins:
        g, op = set(i.groups), i.operands[0] if i.operands else None
        n, k = i.size, "as is"
        if capstone.CS_GRP_RET in g:
            if back is not None:
                n, k = 12, "ret"
        elif capstone.CS_GRP_JUMP in g:
            if op.type != x86.X86_OP_IMM or i.mnemonic in ("jecxz", "jcxz") or i.mnemonic.startswith("loop"):
                return None
            if fn.inside(op.imm):
                n, k = (5, "jmp") if i.mnemonic == "jmp" else (6, "jcc")
            elif i.mnemonic != "jmp":
                return None
            elif back is None:
                n, k = 5, "out"
            else:
                if pops(conv, op.imm) or fn.pops or names(op.imm).startswith(("_", "?")):
                    return None
                n, k = 17, "tail"
        elif capstone.CS_GRP_CALL in g and op.type == x86.X86_OP_IMM:
            k = "call"
        size[i.address], kind[i.address] = n, k
    start = p.region + len(p.more)
    out = bytearray(b"\x6a\x00") if back is not None else bytearray()
    at, a = {}, start + len(out)
    for i in ins:
        at[i.address] = a
        a += size[i.address]
    for i in ins:
        a, k = at[i.address], kind[i.address]
        rel = lambda to, n: struct.pack("<i", to - a - n)
        if k == "ret":
            n = i.operands[0].imm if i.operands else 0
            out += b"\x8d\xa4\x24" + struct.pack("<i", 4 + n) + b"\xe9" + rel(back, 12)
        elif k == "jmp":
            out += b"\xe9" + rel(at[i.operands[0].imm], 5)
        elif k == "jcc":
            b = i.bytes
            out += b"\x0f" + bytes([(b[1] if b[0] == 0x0f else b[0] + 0x10)]) + rel(at[i.operands[0].imm], 6)
        elif k == "out":
            out += b"\xe9" + rel(i.operands[0].imm, 5)
        elif k == "tail":
            out += b"\xe8" + rel(i.operands[0].imm, 5) + b"\x8d\xa4\x24" + struct.pack("<i", 4) + b"\xe9" + rel(back, 17)
        elif k == "call":
            out += b"\xe8" + rel(i.operands[0].imm, 5)
        else:
            out += bytes(i.bytes)
            for x in range(i.size):
                if i.address + x in fn.img.relocs:
                    p.relocs.add(a + x)
    p.more += out
    return start


class Image2:
    """One side: its image, functions, conventions, the id of each callee shared by both sides."""

    def __init__(self, img, conv, ext, ident, region):
        self.img, self.conv, self.ext, self.ident, self.region = img, conv, ext, ident, region
        self.funcs = {}
        ltcgconv.table(img)                                # finds the functions that never return
        self.noreturn = set(ltcgconv.NORETURN)
        self.imports = ptrext.import_pops(img)
        self.lib = {r["va"] for r in img.rows if "\\utc\\" not in (r.get("obj") or "").lower()}

    def use(self):
        ltcgconv.NORETURN.clear()
        ltcgconv.NORETURN.update(self.noreturn)
        ptrext.IMPORTS.clear()
        ptrext.IMPORTS.update(self.imports)

    def func(self, va):
        if va not in self.funcs:
            self.funcs[va] = Func(self.img, self.img.by_va[va])
        return self.funcs[va]

    def open(self, va):
        self.p = Patched(self.img, self.img.by_va[va], self.region)
        self.va = va
        return self.decode()

    def decode(self):
        self.fn = Spliced(self.p, dict(self.p.f))
        self.calls = collections.defaultdict(list)
        for ins in self.fn.blocks.values():
            for i in ins:
                t = target(i)
                if t is None or i.mnemonic not in ("call", "jmp") or self.fn.inside(t):
                    continue
                self.calls[self.ident(t)].append((i, t))

    def can(self, x):
        for i, t in self.calls.get(x, ()):
            r = self.img.by_va.get(t)
            if r is None or t in self.lib or t == self.va or t in self.noreturn or i.size != 5 or r["size"] > MAXBODY:
                return False
            f = self.func(t)
            if not f.ok or any(target(j) == t for b in f.blocks.values() for j in b if j.mnemonic in ("call", "jmp")):
                return False
        return True

    def expand(self, x):
        for i, t in self.calls.get(x, ()):
            s = copy(self.p, self.func(t), self.conv, lambda a: (self.img.by_va.get(a) or {}).get("symbol", "_"),
                     i.address + 5 if i.mnemonic == "call" else None)
            if s is None:
                return False
            self.p.jump(i.address, s)
        return True

    def facts(self):
        fl = ptrext.Flow(self.fn, self.conv, self.ext)
        try:
            fl.run()
        except (IndexError, KeyError, TypeError, AttributeError):
            fl.lost = True
        e = dict(args={}, frame=sorted([p[1], n, p[2], sorted(fl.uses[p])] for p, n in fl.out.items() if isinstance(p, tuple)),
                 lost=fl.lost, wild=sorted(fl.wild), loads={str(o): sorted(s) for o, s in fl.loads.items()})
        c = ptrext.Copies(self.fn, self.conv, e)
        c.pushed = set()
        try:
            e["same"] = c.run()
        except (IndexError, KeyError, TypeError, AttributeError):
            e["same"] = {}
        return e


def listing(side, emit):
    """The function's listing and the copies' (tables only in the first)."""
    p = side.p
    a = emit(p, p.f) + (emit(p, dict(va=p.region, size=len(p.more))) if p.more else "")
    code = [l for l in a.split("\n") if l and not l.startswith("#table") and not l.startswith("#btable")]
    tab = [l for l in a.split("\n") if l.startswith("#")]
    return code, tab


def one(A, B, ova, va, names, out, nm):
    A.use()
    A.open(va)
    B.use()
    B.open(ova)
    done = []
    for _ in range(ROUNDS):
        xs = [x for x in set(A.calls) | set(B.calls) if len(A.calls.get(x, ())) != len(B.calls.get(x, ()))]
        n = 0
        for x in sorted(xs, key=str):
            if x in done or not A.can(x) or not B.can(x):
                continue
            keep = [(s, bytes(s.p.body), bytes(s.p.more), set(s.p.relocs)) for s in (A, B)]
            A.use()
            ok = A.expand(x)
            B.use()
            if not (ok and B.expand(x)) or max(len(A.p.more), len(B.p.more)) > MAXADD:
                for s, b, m, r in keep:
                    s.p.body, s.p.more, s.p.relocs = bytearray(b), bytearray(m), r
                continue
            done.append(x)
            n += 1
            A.use()
            A.decode()
            B.use()
            B.decode()
        if not n:
            break
        done_now = set(done)
        for s in (A, B):                                   # a copied body may call what was copied before
            for x in [x for x in s.calls if x in done_now]:
                done.remove(x) if x in done else None
        if len(done) > 60:
            break
    if not A.p.more and not B.p.more:
        return None
    A.use()
    ea = A.facts()
    code, tab = listing(A, lambda p, f: linkside.emit(p, md, f, nm))
    for k, l in enumerate(code):
        c = l.split("\t")
        if c[1].startswith("j") and c[2].startswith("0x") and A.fn.inside(int(c[2], 16)):
            c[3] = ""
            code[k] = "\t".join(c)
    open(os.path.join(out, "%08x.o" % ova), "w").write("\n".join(code + tab) + "\n")
    B.use()
    eb = B.facts()
    code, tab = listing(B, lambda p, f: c2judge.orig_listing(p, md, f))
    open(os.path.join(out, "%08x.s" % ova), "w").write("\n".join(code + tab) + "\n")
    json.dump(dict(names=[names(x) for x in dict.fromkeys(done)], ours=ea, orig=eb, add=[len(A.p.more), len(B.p.more)]),
              open(os.path.join(out, "%08x.json" % ova), "w"))
    return done


def main():
    d = sys.argv[1]
    j = json.load(open(os.path.join(d, "link.json")))
    link = j.get("link") or os.environ["SPLICE_LINK"]
    ours = linkside.probe_image(link)
    orig = Image("c2.dll")
    rd = lambda p: json.load(open(p))
    to = {int(k.split("#")[1], 16): int(v, 16) for k, v in j["names"].items()}
    sym = lambda t: ours.by_va[t]["symbol"] if t in ours.by_va else hex(t)
    pub = {r["symbol"]: r["va"] for r in orig.rows}
    tokens = {int(k.split("#")[1], 16): k for k in j["names"]}
    A = Image2(ours, rd(os.path.join(d, "conv.json")), rd(os.path.join(d, "ext_ours.json")),
               lambda t: to.get(t) or pub.get(sym(t)) or sym(t), 0x20000000)
    B = Image2(orig, rd(os.path.join(ROOT, "work", "ltcgconv", "c2.dll.json")), rd(os.path.join(d, "ext_orig.json")),
               lambda t: t, 0x30000000)
    nm = linkside.Namer(ours, link, os.path.join(ROOT, "work", "port1500", "pubs14.txt"), tokens)
    out = os.path.join(d, "sp")
    os.makedirs(out, exist_ok=True)
    vas = sys.argv[2:] or sorted(j["ours"])
    if not sys.argv[2:]:
        for f in os.listdir(out):
            os.remove(os.path.join(out, f))
    names = lambda x: x if isinstance(x, str) else (orig.by_va.get(x) or {}).get("symbol", hex(x))
    n, err, c = 0, 0, collections.Counter()
    for v in vas:
        try:
            r = one(A, B, int(v, 16), int(j["ours"][v], 16), names, out, nm)
        except (KeyError, IndexError, StopIteration, struct.error) as e:
            err += 1
            if len(sys.argv) > 2:
                raise
            continue
        if r:
            n += 1
            c.update(set(r))
            if len(sys.argv) > 2:
                print(v, [names(x) for x in r], len(A.p.more), len(B.p.more))
    print("%d of %d functions with copies, %d errors; most copied: %s" % (n, len(vas), err, ", ".join(
        "%s %d" % (names(x), k) for x, k in c.most_common(25))))


if __name__ == "__main__":
    main()
