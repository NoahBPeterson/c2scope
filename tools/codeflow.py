"""One function's machine code as values: every compare, store, call and result as an expression over the function's
inputs, whatever register or frame slot holds it.  Doc: docs/c2/inlinefind.md section 2.  Used by inlinefind.py.

  analyse(insns, entry, ..)   a Fn: blocks with their events, computed values and terminators
  image_insns / object_insns  the instructions of a function of a PE image or of a COFF object

judge.py executes one block of two functions that are meant to be the same, stops at anything its instruction model
does not cover and starts every loop head and block with fresh names. Here one function is read alone and code around
the part of interest may be anything, so: values are followed across blocks (a value that every path into a block
agrees on keeps its expression), an instruction outside the model gives its results fresh names and nothing stops.
The expression algebra (sums, masks, widths, canonical compares) is judge.py's, so both write a value the same way.
x86 and x64; a 64-bit constant is kept by its low 32 bits."""
import os, re, struct, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from judge import C, add, scale, neg, lin, op, is_c, canon_cond, CC_NEG, CC_SWAP, CC_ALIAS, ESP0, convention, shape, M32

sys.setrecursionlimit(max(20000, sys.getrecursionlimit()))
MAXSIZE = 48                    # a larger expression gets a name of its own ("big"): sizes stay bounded
FAMS = {}
for _f, _n in dict(eax="rax eax ax al ah", ecx="rcx ecx cx cl ch", edx="rdx edx dx dl dh", ebx="rbx ebx bx bl bh",
                   esi="rsi esi si sil", edi="rdi edi di dil", ebp="rbp ebp bp bpl", esp="rsp esp sp spl").items():
    for _x in _n.split():
        FAMS[_x] = (_f, 64 if _x[0] == "r" else 32 if _x[0] == "e" else 8 if _x[-1] in "lh" else 16, _x[-1] == "h")
for _k in range(8, 16):
    for _s, _b in (("", 64), ("d", 32), ("w", 16), ("b", 8)):
        FAMS["r%d%s" % (_k, _s)] = ("r%d" % _k, _b, False)
SAVED = {"x86": ("ebx", "esi", "edi", "ebp"), "x64": ("ebx", "esi", "edi", "ebp", "r12", "r13", "r14", "r15")}
SCRATCH = {"x86": ("ecx", "edx"), "x64": ("ecx", "edx", "r8", "r9", "r10", "r11")}
ARGS64 = ("ecx", "edx", "r8", "r9")


SPELLED = {"fcompi": "fcomip", "fucompi": "fucomip"}       # capstone's names of two instructions
STRING = re.compile(r"(rep\w* )?(movs|stos|cmps|scas|lods)([bwdq])$")


class Ins:
    """addr, size, mn, ops: ("r", family, bits, high byte) | ("i", value) | ("m", base, index, scale, disp value, bits,
    segment) | ("f", k) st(k) | ("x", n) xmm n."""
    __slots__ = ("addr", "size", "mn", "ops", "table")

    def __init__(self, addr, size, mn, ops, table=None):
        self.addr, self.size, self.mn, self.ops, self.table = addr, size, mn, ops, table


def _capstone(arch):
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64 if arch == "x64" else capstone.CS_MODE_32)
    md.detail = True
    return md


def decode(code, base, arch, reloc=None):
    """{address: Ins} of a linear sweep over `code` at `base`. reloc: {offset of a relocated field: its value}."""
    from capstone import x86 as X
    md, out, pos, reloc = _capstone(arch), {}, 0, reloc or {}
    while pos < len(code):
        got = False
        for i in md.disasm(code[pos:], base + pos):
            got = True
            off = i.address - base
            ops = []
            dfix = reloc.get(off + i.disp_offset) if i.disp_offset else None
            ifix = reloc.get(off + i.imm_offset) if i.imm_offset else None
            for o in i.operands:
                if o.type == X.X86_OP_REG:
                    n = i.reg_name(o.reg)
                    if n in FAMS:
                        ops.append(("r",) + FAMS[n])
                    elif n.startswith("st"):
                        ops.append(("f", int(re.sub(r"\D", "", n) or 0)))
                    elif n[1:3] == "mm":
                        ops.append(("x", n))
                    else:
                        ops.append(("o", n))
                elif o.type == X.X86_OP_IMM:
                    ops.append(("i", ifix if ifix is not None else C(o.imm & M32)))
                elif o.type == X.X86_OP_MEM:
                    b = i.reg_name(o.mem.base) if o.mem.base else None
                    x = i.reg_name(o.mem.index) if o.mem.index else None
                    d = dfix if dfix is not None else C(o.mem.disp & M32)
                    if b == "rip":
                        b, d = None, dfix if dfix is not None else C((i.address + i.size + o.mem.disp) & M32)
                    seg = i.reg_name(o.mem.segment) if o.mem.segment else None
                    size = 8 if i.mnemonic == "comisd" else o.size     # (capstone says 16)
                    ops.append(("m", FAMS[b][0] if b in FAMS else b, FAMS[x][0] if x in FAMS else x, o.mem.scale, d,
                                size * 8, seg if seg in ("fs", "gs") else None))
            if (i.mnemonic == "call" or i.mnemonic[0] == "j") and not ops:
                ops = [("i", ifix)]
            if (i.mnemonic == "call" or i.mnemonic[0] == "j") and ops and ops[0][0] == "i" and ifix is None and \
                    i.imm_offset and off + i.imm_offset in reloc:
                ops = [("i", reloc[off + i.imm_offset])]
            mn = SPELLED.get(i.mnemonic, i.mnemonic)
            if mn.startswith(("repz ret", "bnd ")):        # a prefix that changes nothing
                mn = mn.split(" ", 1)[1]
            out[i.address] = Ins(i.address, i.size, mn, tuple(ops))
            pos = off + i.size
        if not got:
            pos += 1
    return out


class Img:
    """What the analysis needs of a PE image: bytes, which addresses are read-only data, imports by slot address."""

    def __init__(self, path):
        import pefile
        pe = pefile.PE(path, fast_load=True)
        self.path, self.base, self.base64 = path, pe.OPTIONAL_HEADER.ImageBase & M32, pe.OPTIONAL_HEADER.ImageBase
        self.end = self.base + pe.OPTIONAL_HEADER.SizeOfImage
        self.arch = "x64" if pe.FILE_HEADER.Machine == 0x8664 else "x86"
        self.ro, self.code, self.parts = [], [], []        # parts: (first, past the last, bytes in the file)
        for s in pe.sections:
            lo, hi = self.base + s.VirtualAddress, self.base + s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData)
            self.parts.append((lo, hi, bytes(s.get_data())))
            if s.Characteristics & 0x20000000:
                self.code.append((lo, hi))
            elif not s.Characteristics & 0x80000000:
                self.ro.append((lo, hi))
        self.imports = {}
        try:
            pe.parse_data_directories(directories=[1])
            for e in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
                for i in e.imports:
                    self.imports[i.address & M32] = (i.name or b"ord%d" % (i.ordinal or 0)).decode("latin-1")
        except Exception:
            pass
        pe.close()

    def read(self, va, n):
        """n bytes at va; what a section has no bytes for in the file (uninitialised data) is 0."""
        va &= M32
        for lo, hi, raw in self.parts:
            if lo <= va < hi:
                n = min(n, hi - va)
                return raw[va - lo:va - lo + n].ljust(n, b"\0")
        return b""

    def inside(self, v):
        return self.base <= v < self.end

    def readonly(self, v):
        return any(lo <= v < hi for lo, hi in self.ro)

    def is_code(self, v):
        return any(lo <= v < hi for lo, hi in self.code)


def image_insns(img, va, size):
    ins = decode(bytes(img.read(va, size)), va & M32, img.arch)
    lo, hi = va & M32, (va & M32) + size
    for i in ins.values():
        if i.mn == "jmp" and i.ops and i.ops[0][0] == "m" and is_c(i.ops[0][4]) and i.ops[0][2]:
            t, out = i.ops[0][4][1], []
            while len(out) < 1024:
                e = int.from_bytes(img.read(t + 4 * len(out), 4), "little")
                if not lo <= e < hi or e not in ins:
                    break
                out.append(e)
            i.table = out
    if img.arch == "x64" and any(i.mn == "jmp" and i.ops and i.ops[0][0] == "r" for i in ins.values()):
        _tables64(ins, lambda a: int.from_bytes(img.read(a, 4), "little"), lambda e: (e + img.base) & M32, lo, hi)
    return ins


def _tables64(ins, read, fix, lo, hi):
    """x64: `mov r, [B + i*4 + JT]; add r, B; jmp r`, the entries RVAs. The table is the nearest scaled load before."""
    order = sorted(ins)
    for n, a in enumerate(order):
        i = ins[a]
        if i.mn == "jmp" and i.ops and i.ops[0][0] == "r":
            for b in reversed(order[max(0, n - 6):n]):
                m = next((o for o in ins[b].ops if o[0] == "m" and o[2] and o[3] == 4 and is_c(o[4])), None)
                if m:
                    out = []
                    while len(out) < 1024:
                        e = fix(read(fix(m[4][1] + 4 * len(out))))
                        if not lo <= e < hi or e not in ins:
                            break
                        out.append(e)
                    i.table = out
                    break


class Obj:
    """A COFF object's functions (coff.Object), with the relocated fields as symbols and the constants they name."""

    def __init__(self, path):
        import coff
        self.o = coff.Object(path)
        self.arch = self.o.arch
        self.fns = {n: (si, off, size) for n, si, off, size in self.o.functions}
        self.comdat = {}
        self.data = {}                                     # symbol -> the bytes of its section from it on (constants)
        at = {}
        for k, n in self.o.names.items():
            sec, val = self.o.where.get(k, (None, 0))
            if sec is not None and not self.o.sections[sec]["code"]:
                at[n] = (sec, val)
        for n, (sec, val) in at.items():
            s = self.o.sections[sec]
            if s["name"].startswith((".rdata", ".data")) and not s["relocs"] and \
                    (n.startswith(("??_C@", "__real@", "_real@", "__xmm@")) or s["name"].startswith(".rdata")):
                self.data[n] = bytes(s["data"][val:val + 64])

    def insns(self, name):
        si, off, size = self.fns[name]
        s = self.o.sections[si]
        code = s["data"][off:off + size]
        starts = {(a, b): n for n, (a, b, _z) in self.fns.items()}
        rel, tables = {}, {}
        for r in s["relocs"]:
            if not off <= r[0] < off + size:
                continue
            sym = self.o.names.get(r[1], "?")
            addend = int.from_bytes(s["data"][r[0]:r[0] + 4], "little", signed=True)
            sec, val = self.o.where.get(r[1], (None, 0))
            own = sec == si and off <= val + addend <= off + size and self.o.sections[sec]["code"]
            if own and r[2] in (6, 7, 2, 3):               # a label of this function (a jump table's address or entry)
                tables[r[0] - off] = val + addend - off
                rel[r[0] - off] = C((val + addend - off) & M32)
            elif sec is not None and self.o.sections[sec]["code"] and (sec, val) in starts and addend == 0:
                rel[r[0] - off] = ("a", "sym", starts[sec, val])
            else:
                rel[r[0] - off] = add(("a", "sym", sym), C(addend & M32)) if sec is None or r[2] != 0x14 else \
                    ("a", "sym", sym)
        ins = decode(code, 0, self.arch, rel)
        for i in ins.values():
            if i.mn == "jmp" and i.ops and i.ops[0][0] == "m" and i.ops[0][2] and is_c(i.ops[0][4]):
                t, out = i.ops[0][4][1], []
                while t + 4 * len(out) in tables:
                    out.append(tables[t + 4 * len(out)])
                i.table = out
        if self.arch == "x64" and any(i.mn == "jmp" and i.ops and i.ops[0][0] == "r" for i in ins.values()):
            order = sorted(ins)
            for n, a in enumerate(order):
                if ins[a].mn == "jmp" and ins[a].ops and ins[a].ops[0][0] == "r":
                    m = next((o for b in reversed(order[max(0, n - 6):n]) for o in ins[b].ops
                              if o[0] == "m" and o[2] and o[3] == 4 and is_c(o[4])), None)
                    out = []
                    while m and m[4][1] + 4 * len(out) in tables:
                        out.append(tables[m[4][1] + 4 * len(out)])
                    ins[a].table = out
        return ins


def splice(get, name, inlinable, depth=5, most=3000):
    """The instructions of `name` with each direct call of a function `inlinable(sym)` replaced by that function's own
    instructions (machine level: the arguments are where the call put them, the return address keeps its slot). get:
    symbol -> {address: Ins} or None. Returns ({address: Ins}, [spliced names]); addresses of copies are offset."""
    out, used, nxt = {}, [], [1]

    def put(sym, base, ret_to, chain):
        src = get(sym)
        for a, i in src.items():
            i2 = Ins(a + base, i.size, i.mn, i.ops, [t + base for t in i.table] if i.table else i.table)
            if i.mn[0] == "j" and i.ops and i.ops[0][0] == "i" and is_c(i.ops[0][1]):
                i2.ops = (("i", C(i.ops[0][1][1] + base)),)
            elif i.mn[0] == "j" and i.ops and i.ops[0][0] == "i" and base and i.mn == "jmp":
                i2.mn = "jmpout"                           # a tail call inside a copy: a call and a return
            if i.mn == "call" and i.ops and i.ops[0][0] == "i" and i.ops[0][1][:2] == ("a", "sym"):
                t = i.ops[0][1][2]
                if t != name and t not in chain and len(chain) < depth and len(out) < most and inlinable(t) and get(t):
                    b = nxt[0] << 20
                    nxt[0] += 1
                    used.append(t)
                    i2 = Ins(a + base, i.size, "splice", (("i", C(b)),))
                    put(t, b, a + base + i.size, chain + (t,))
            if ret_to is not None and i2.mn.startswith("ret"):
                i2 = Ins(a + base, i.size, "unsplice", (("i", C(ret_to)), i.ops[0] if i.ops else ("i", C(0))))
            out[a + base] = i2
    put(name, 0, None, ())
    return out, used


class Block:
    """events: ("st", bits, address, value, at) | ("call", target, this, args, at) | ("rep", kind, count, src, dst, at)
    vals: [(value, at, place)] computed in the block; term: ("cond", c, taken, other, at) | ("jmp", t) | ("switch",
    x, targets, at) | ("ret", eax, st0, at) | ("end",)"""
    __slots__ = ("start", "events", "vals", "term", "preds", "end", "stop", "last")


class Fn:
    """The analysis of one function: blocks {start: Block}, entry, arch, big {atom: the expression it names}."""


def import_name(sym):
    """The import a `__imp_` symbol of an object names, as the image's import table spells it."""
    n = sym[6:]
    if n.startswith("?"):
        return n
    return re.sub(r"@\d+$", "", n[1:] if n.startswith("_") else n)


JCC = re.compile(r"^j(?!mp)[a-z]+$")


def analyse(ins, entry, arch="x86", img=None, pops=None, data=None, limit=60000):
    """ins: {address: Ins}. pops: call target (address or symbol) -> bytes the callee pops, or None when unknown."""
    return _Analysis(ins, entry, arch, img, pops or (lambda t: None), data or {}).run(limit)


def _cc(mn):
    return CC_ALIAS.get(mn, mn)


class _State:
    __slots__ = ("regs", "slots", "kills", "fst", "flags", "fsw", "esp", "last", "pushed")


class _Analysis:
    def __init__(self, ins, entry, arch, img, pops, data):
        self.ins, self.entry, self.arch, self.img, self.pops, self.data = ins, entry, arch, img, pops, data
        self.word = 8 if arch == "x64" else 4
        self.same = {}                                     # (loop head, place) whose value does not change in the loop
        self.big, self.bigs = {}, {}

    # control flow ------------------------------------------------------------------------------------------
    def cfg(self):
        ins, starts, todo, seen = self.ins, {self.entry}, [self.entry], set()
        succ = {}
        while todo:
            a = todo.pop()
            while a in ins and a not in seen:
                seen.add(a)
                i, nxt = ins[a], a + ins[a].size
                t = self.targets(i)
                if t is not None:
                    succ[a] = t
                    for x in t:
                        if x in ins:
                            starts.add(x)
                            todo.append(x)
                    break
                a = nxt
        order = sorted(seen)
        blocks, cur = {}, None
        for n, a in enumerate(order):
            if a in starts or cur is None:
                cur = blocks[a] = []
            cur.append(ins[a])
            if a in succ or (n + 1 < len(order) and order[n + 1] != a + ins[a].size):
                cur = None
        self.code = blocks
        self.succ = {}
        for b, body in blocks.items():
            last = body[-1]
            t = succ.get(last.addr)
            self.succ[b] = [x for x in dict.fromkeys(t if t is not None else [last.addr + last.size]) if x in blocks]
        self.preds = {b: [] for b in blocks}
        for b, ss in self.succ.items():
            for s in ss:
                self.preds[s].append(b)
        rpo, st, seen = [], [(self.entry, iter(self.succ.get(self.entry, ())))], {self.entry}
        while st:
            b, it = st[-1]
            for s in it:
                if s not in seen:
                    seen.add(s)
                    st.append((s, iter(self.succ[s])))
                    break
            else:
                rpo.append(b)
                st.pop()
        self.rpo = rpo[::-1]
        self.pos = {b: k for k, b in enumerate(self.rpo)}
        self.heads = {b for b in self.rpo if any(self.pos[p] >= self.pos[b] for p in self.preds[b])}

    def targets(self, i):
        if JCC.match(i.mn) or i.mn.startswith("loop"):
            t = i.ops[0][1] if i.ops and i.ops[0][0] == "i" else None
            return ([t[1]] if t and is_c(t) else []) + [i.addr + i.size]
        if i.mn == "splice":
            return [i.ops[0][1][1]]
        if i.mn == "unsplice":
            return [i.ops[0][1][1]]
        if i.mn == "jmp":
            if i.table:
                return list(i.table)
            t = i.ops[0][1] if i.ops and i.ops[0][0] == "i" else None
            return [t[1]] if t and is_c(t) and t[1] in self.ins else []
        if i.mn.startswith("ret") or i.mn in ("int3", "hlt", "ud2", "jmpout"):
            return []
        return None

    # places ------------------------------------------------------------------------------------------------
    def end_value(self, b, place):
        s = self.ends.get(b)
        if s is None:
            return None
        if isinstance(place, tuple):
            if place[1] in s.slots:
                return s.slots[place[1]]
            for lo, hi, at in reversed(s.kills):
                if lo <= place[1] < hi:
                    return ("a", "mem", (at, place[1]))
        elif place in s.regs:
            return s.regs[place]
        return self.entry_value(b, place)

    def entry_value(self, b, place):
        k = (b, place)
        if k in self.entries:
            return self.entries[k]
        if b == self.entry and not self.preds[b]:
            v = ("a", "init", place)
        elif b in self.heads and (k not in self.same or b == self.entry):
            v = ("a", "phi", k)
            self.phis.append(k)
        else:
            ps = [p for p in self.preds[b] if p in self.ends and (b not in self.heads or self.pos[p] < self.pos[b])]
            if len(ps) == 1:
                v = self.end_value(ps[0], place)
            else:
                self.entries[k] = v = ("a", "phi", k)
                vs = {self.end_value(p, place) for p in ps}
                if len(vs) == 1:
                    v = vs.pop()
        self.entries[k] = v
        return v

    def get(self, place):
        s = self.s
        if isinstance(place, tuple):
            if place[1] in s.slots:
                return s.slots[place[1]]
            for lo, hi, at in reversed(s.kills):
                if lo <= place[1] < hi:
                    return ("a", "mem", (at, place[1]))
        elif place in s.regs:
            return s.regs[place]
        v = s.regs[place] = self.entry_value(self.b, place) if not isinstance(place, tuple) else None
        if v is None:
            del s.regs[place]
            v = self.entry_value(self.b, place)
        return v

    # operands ----------------------------------------------------------------------------------------------
    def box(self, v):
        if self.count(v, 0) <= MAXSIZE:
            return v
        a = self.bigs.get(v)
        if a is None:
            a = self.bigs[v] = ("a", "big", len(self.bigs))
            self.big[a] = v
        return a

    def count(self, v, n):
        if not isinstance(v, tuple) or n > MAXSIZE:
            return n
        if v and v[0] in ("a", "c", "k"):
            return n + 1
        n += 1
        for x in [t for _c, t in v[2]] if v[0] == "sum" else v[1:]:
            if isinstance(x, tuple):
                n = self.count(x, n)
        return n

    def address(self, o):
        _m, b, x, sc, d, bits, seg = o
        v = d
        if b:
            v = add(v, self.reg(b, 32, False))
        if x:
            v = add(v, scale(self.reg(x, 32, False), sc))
        return v

    def frame(self, a):
        """The entry-relative offset of a frame address, or None."""
        if a == ESP0:
            return 0
        if a[0] == "sum" and len(a[2]) == 1 and a[2][0] == (1, ESP0):
            return a[1] - (1 << 32) if a[1] & 0x80000000 else a[1]
        return None

    def reg(self, f, bits, high):
        v = self.s.esp if f == "esp" else self.get(f)
        if bits >= 32:
            return v
        if v[:2] == ("op", "fswbits") and high:
            return ("op", "fsw") + v[2:]
        return op("trunc", bits, op("shr", v, C(8)) if high else v)

    def setreg(self, f, bits, high, v):
        if bits < 32:
            old = self.get(f)
            v = op("merge", bits, "hi" if high else "lo", old, v)
        if f == "esp":
            self.s.esp = v
        else:
            self.s.regs[f] = v

    def load(self, o, flt=False):
        _m, b, x, sc, d, bits, seg = o
        if seg:
            return ("ld", bits, ("a", "seg", seg))
        return self.load_at(self.address(o), bits, flt)

    def load_at(self, a, bits, flt=False):
        f = self.frame(a)
        if f is not None:
            v = self.get(("s", f))
            return op("trunc", bits, v) if bits < 32 and not flt else v
        if flt:
            k = self.const(a, bits)
            if k is not None:
                return k
        if is_c(a) and self.img is not None and a[1] in self.img.imports:
            return ("a", "imp", self.img.imports[a[1]])
        if a[:2] == ("a", "sym") and a[2].startswith("__imp_"):
            return ("a", "imp", import_name(a[2]))
        return ("ld", min(bits, 128), a)

    def const(self, a, bits):
        raw = None
        if is_c(a) and self.img is not None and self.img.readonly(a[1]) and a[1] not in self.img.imports:
            raw = bytes(self.img.read(a[1], bits // 8))
        elif a[:2] == ("a", "sym") and a[2] in self.data:
            raw = self.data[a[2]][:bits // 8]
        elif a[:2] == ("a", "sym") and re.match(r"_*real@([0-9a-f]+)$", str(a[2])):
            h = re.match(r"_*real@([0-9a-f]+)$", a[2]).group(1)
            raw = bytes.fromhex(h)[::-1]
            bits = len(raw) * 8
        if raw is None or len(raw) not in (4, 8):
            return None
        return ("k", repr(struct.unpack("<f" if len(raw) == 4 else "<d", raw)[0]))

    def store_at(self, a, v, bits, at, push=False):
        f = self.frame(a)
        if f is not None:
            s = self.s.slots
            if bits < 32 and is_c(v):
                v = C(v[1] & ((1 << bits) - 1))
            s[f] = v
            if bits == 64 and self.word == 4:
                s[f + 4] = ("a", "hi", (at, f))
            if not push:
                self.blk.events.append(("st", bits, a, v, at))
            return
        self.blk.events.append(("st", bits, a, v, at))

    def val(self, o, flt=False):
        k = o[0]
        if k == "r":
            return self.reg(o[1], o[2], o[3])
        if k == "i":
            return o[1] if o[1] is not None else C(0)
        if k == "m":
            return self.load(o, flt)
        if k == "x":
            return self.get(o[1])
        if k == "f":
            return self.fget(o[1])
        return ("a", "unk", (self.at, o[1]))

    def put(self, o, v):
        v = self.box(v)
        k = o[0]
        if k == "r":
            if o[2] < 32 and is_c(v):
                v = C(v[1] & ((1 << o[2]) - 1))
            self.setreg(o[1], o[2], o[3], v)
        elif k == "m":
            if not o[6]:
                self.store_at(self.address(o), v, o[5], self.at)
        elif k == "x":
            self.s.regs[o[1]] = v
        elif k == "f":
            self.fget(o[1])
            self.s.fst[-1 - o[1]] = v
        if v[0] in ("op", "ld") or v[0] == "sum" and k == "r" and o[1] != "esp":
            self.blk.vals.append((v, self.at, o[1] if k in "rx" else "st" if k == "f" else
                                  self.slotname(o) if k == "m" else None))

    def slotname(self, o):
        f = self.frame(self.address(o))
        return ("s", f) if f is not None else None

    def fget(self, k):
        s = self.s
        while len(s.fst) <= k:
            s.fst.insert(0, ("a", "fret", s.last))
        return s.fst[-1 - k]

    def fpush(self, v):
        self.s.fst.append(self.box(v))
        if v[0] in ("op", "ld"):
            self.blk.vals.append((v, self.at, "st"))

    def cond(self, cc, fl):
        """The canonical condition `cc` of the flags fl."""
        cc = _cc(cc)
        if fl is None:
            return ("cond", cc, "raw", ("a", "unk", (self.at, "flags")), C(0))
        k = fl[0]
        if k == "fcmp":
            cc = {"b": "l", "be": "le", "a": "g", "ae": "ge"}.get(cc, cc)
            a, b = fl[1], fl[2]
            return self.fcond(cc, a, b)
        if k == "test":
            a, b = fl[1], fl[2]
            if a[:2] == ("op", "fsw") and is_c(b):
                m = b[1]
                r = {(0x41, "ne"): "le", (0x41, "e"): "g", (0x41, "np"): "le", (0x41, "p"): "g", (5, "p"): "ge", (5, "np"): "l", (1, "ne"): "l",
                     (1, "e"): "ge", (0x44, "p"): "ne", (0x44, "np"): "e", (0x40, "ne"): "e", (0x40, "e"): "ne",
                     (0x45, "e"): "g", (0x45, "ne"): "le"}.get((m, cc))
                if r:
                    return self.fcond(r, a[2], a[3])
                return ("cond", cc, "fsw", a, b)
            x = a if a == b else op("and", a, b)
            fl = ("res", x)
            k = "res"
        if k == "res":
            x = fl[1]
            cc = {"s": "l", "ns": "ge", "be": "e", "a": "ne"}.get(cc, cc)
            return canon_cond(cc, x, C(0))
        a, b = (C(0), fl[1]) if k == "neg" else fl[1:]     # neg r sets the flags of 0 - r
        if cc in ("s", "ns"):
            return canon_cond("l" if cc == "s" else "ge", add(a, neg(b)), C(0))
        return canon_cond(cc, a, b)

    def fcond(self, cc, a, b):
        cc = {"p": "ne", "np": "e"}.get(cc, cc)
        if shape(a) > shape(b) and cc in CC_SWAP:
            a, b, cc = b, a, CC_SWAP[cc]
        return ("cond", cc, "fcmp", a, b)

    # instructions ------------------------------------------------------------------------------------------
    def push(self, v, saved=False):
        self.s.esp = add(self.s.esp, C(-self.word & M32))
        f = self.frame(self.s.esp)
        if f is not None:
            self.s.slots[f] = v
        self.s.pushed.append((f, saved))

    def pop(self):
        f = self.frame(self.s.esp)
        v = self.get(("s", f)) if f is not None else ("a", "unk", (self.at, "pop"))
        self.s.esp = add(self.s.esp, C(self.word))
        if self.s.pushed:
            self.s.pushed.pop()
        return v

    def step(self, i, nxt):
        mn, ops, s = i.mn, i.ops, self.s
        self.at = i.addr
        if mn.startswith("lock "):
            mn = mn[5:]
        string = STRING.match(mn) if not any(o[0] == "x" for o in ops) else None
        if string and not string.group(1) and len(ops) == 2:
            self.element(string.group(2), {"b": 1, "w": 2, "d": 4, "q": 8}[string.group(3)], ops)
            return
        if mn == "mov" or mn in ("movabs", "movaps", "movups", "movapd", "movupd", "movdqa", "movdqu", "movss", "movsd", "movd",
                                 "movq", "vmovaps", "vmovups", "vmovapd", "vmovupd", "vmovdqa", "vmovdqu", "vmovss", "vmovsd",
                                 "vmovd", "vmovq") and len(ops) == 2 and ops[0][0] in "rmx" and ops[1][0] in "rmxi":
            v = self.val(ops[1], mn != "mov" or ops[0][0] == "x")
            self.put(ops[0], v)
            return
        if mn in ("movzx", "movsx", "movsxd"):
            bits = ops[1][2] if ops[1][0] == "r" else ops[1][5]
            v = self.val(ops[1])
            self.put(ops[0], v if bits >= 32 else op("zext" if mn == "movzx" else "sext", bits, v))
            return
        if mn == "lea":
            self.put(ops[0], self.address(ops[1]))
            return
        if mn == "push":
            v = self.val(ops[0])
            self.push(v, ops[0][0] == "r" and v == ("a", "init", ops[0][1]) and ops[0][1] in SAVED[self.arch])
            return
        if mn == "pop":
            v = self.pop()
            if ops[0][0] == "r":
                self.setreg(ops[0][1], ops[0][2], False, v)
            return
        if mn in ("nop", "npad", "wait", "fwait", "int3", "cld", "fnclex", "fldcw", "fnstcw", "vzeroupper"):
            return
        if mn == "leave":
            s.esp = self.get("ebp")
            s.regs["ebp"] = self.pop()
            return
        if mn in ("add", "sub", "and", "or", "xor", "adc", "sbb", "inc", "dec", "neg", "not", "shl", "sal", "shr", "sar",
                  "imul", "rol", "ror"):
            self.arith(mn, ops)
            return
        if mn in ("cmp", "test"):
            a, b = self.val(ops[0]), self.val(ops[1])
            s.flags = ("cmp" if mn == "cmp" else "test", a, b)
            for x in (a, b):
                if x[0] in ("ld",):
                    self.blk.vals.append((x, i.addr, None))
            if mn == "test" and a != b:
                x = op("and", a, b)
                if x[0] == "op":
                    self.blk.vals.append((x, i.addr, None))
            return
        if mn == "call":
            self.call(i, nxt)
            return
        if mn in ("cdq", "cqo"):
            s.regs["edx"] = op("sar", self.get("eax"), C(31))
            return
        if mn in ("cwde", "cdqe"):
            if mn == "cwde":
                s.regs["eax"] = op("sext", 16, op("trunc", 16, self.get("eax")))
            return
        if mn in ("mul", "div", "idiv"):
            a, b = self.get("eax"), self.val(ops[0])
            if mn == "mul":
                lo, hi = op("mul", a, b), op("mulhu", *sorted((a, b), key=shape))
            else:
                lo, hi = op("sdiv" if mn == "idiv" else "udiv", a, b), op("smod" if mn == "idiv" else "umod", a, b)
            for f, v in (("eax", lo), ("edx", hi)):
                v = s.regs[f] = self.box(v)
                if v[0] in ("op", "sum"):
                    self.blk.vals.append((v, i.addr, f))
            s.flags = None
            return
        if mn.startswith("set") and len(ops) == 1:
            self.put(ops[0], op("bool", self.cond(mn[3:], s.flags)))
            return
        if mn.startswith("cmov"):
            c = self.cond(mn[4:], s.flags)
            self.put(ops[0], op("sel", c, self.val(ops[1]), self.val(ops[0])))
            return
        if mn == "xchg":
            a, b = self.val(ops[0]), self.val(ops[1])
            self.put(ops[0], b)
            self.put(ops[1], a)
            return
        if string:
            cnt = self.get("ecx") if mn.startswith("rep") else C(1)
            src = self.get("eax") if "stos" in mn or "scas" in mn else self.get("esi")
            dst = self.get("edi")
            self.blk.events.append(("rep", mn, cnt, src, dst, i.addr))
            f = self.frame(dst)
            if f is not None and "cmps" not in mn and "scas" not in mn:
                n = cnt[1] * {"b": 1, "w": 2, "d": 4, "q": 8}[mn[-1]] if is_c(cnt) else 256
                self.kill(f, f + min(n, 65536), i.addr)
            for r in ("ecx", "esi", "edi"):
                s.regs[r] = ("a", "str", (i.addr, r))
            if "cmps" in mn or "scas" in mn:
                s.flags = ("res", ("a", "str", (i.addr, "flags")))
            return
        if mn[0] == "f":
            self.x87(mn, ops)
            return
        if ops and ops[0][0] == "x" or mn.startswith(("cvt", "comis", "ucomis", "vcvt", "vcomis", "vucomis")):
            self.sse(mn, ops)
            return
        for o in ops[:1]:                                  # anything else: a fresh name for its result
            if o[0] in "rx":
                self.put(o, ("a", "unk", (i.addr, mn)))
        if mn in ("cpuid", "rdtsc"):
            for r in ("eax", "ebx", "ecx", "edx"):
                s.regs[r] = ("a", "unk", (i.addr, r))
        s.flags = None

    def element(self, kind, size, ops):
        """A string instruction without rep: a move or compare of one element, then esi and edi go on by its size (the
        direction flag is clear in compiled code)."""
        if kind in ("cmps", "scas"):
            a, b = self.val(ops[0]), self.val(ops[1])
            self.s.flags = ("cmp", a, b)
            self.blk.vals += [(x, self.at, None) for x in (a, b) if x[0] == "ld"]
        else:
            self.put(ops[0], self.val(ops[1]))
        for r in {"stos": ("edi",), "scas": ("edi",), "lods": ("esi",)}.get(kind, ("esi", "edi")):
            self.s.regs[r] = add(self.get(r), C(size))

    def arith(self, mn, ops):
        s, d = self.s, ops[0]
        a = self.val(d)
        b = self.val(ops[1]) if len(ops) > 1 else None
        fl = None
        if mn in ("add", "sub", "adc", "sbb"):
            if mn == "sbb" and ops[0] == ops[1]:           # sbb r, r after neg / cmp: 0 or -1 by the borrow
                c = ("cond", "ne", "cmp", C(0), s.flags[1]) if s.flags and s.flags[0] == "neg" else \
                    self.cond("b", s.flags if s.flags and s.flags[0] == "cmp" else None)
                v = scale(op("bool", c), M32) if c[0] == "cond" else c
            elif mn in ("adc", "sbb"):
                v = op(mn, a, b)
            else:
                v = add(a, b if mn == "add" else neg(b))
                if mn == "sub":
                    fl = ("cmp", a, b)
        elif mn in ("inc", "dec"):
            v = add(a, C(1 if mn == "inc" else M32))
        elif mn == "neg":
            v = neg(a)
            fl = ("neg", a)
        elif mn == "not":
            v = op("xor", a, C(M32))
        elif mn == "imul":
            if len(ops) == 1:
                lo, hi = op("mul", self.get("eax"), a), op("mulhs", *sorted((self.get("eax"), a), key=shape))
                for f, v in (("eax", lo), ("edx", hi)):
                    v = s.regs[f] = self.box(v)
                    self.blk.vals.append((v, self.at, f))
                s.flags = None
                return
            v = op("mul", b, self.val(ops[2])) if len(ops) == 3 else op("mul", a, b)
        elif mn in ("shl", "sal", "shr", "sar"):
            b = C(1) if b is None else b
            v = op({"sal": "shl"}.get(mn, mn), a, b)
        elif mn in ("rol", "ror"):
            v = op(mn, a, C(1) if b is None else b)
        else:
            if mn == "and" and d == ("r", "esp", d[2] if len(d) > 2 else 0, False) and is_c(b):
                return                                     # `and esp, -8`: the frame is aligned, its slots stay named
            v = op(mn, a, b)
        bits = d[2] if d[0] == "r" else d[5] if d[0] == "m" else 32
        if d[0] == "r" and d[1] == "esp":
            s.esp = v
            if mn in ("add", "sub"):
                del s.pushed[:]
        else:
            self.put(d, op("trunc", bits, v) if bits < 32 else v)
        s.flags = fl or ("res", v)
        if fl and fl[0] == "neg":
            s.flags = fl

    def kill(self, lo, hi, at):
        s = self.s
        for k in [k for k in s.slots if lo <= k < hi]:
            del s.slots[k]
        s.kills.append((lo, hi, at))

    def call(self, i, nxt):
        s, w = self.s, self.word
        o = i.ops[0] if i.ops else ("i", C(0))
        t = self.val(o)
        ax = self.get("eax")
        args = [p for p in s.pushed if not p[1]]
        npush = 0
        for f, saved in reversed(s.pushed):
            if saved:
                break
            npush += 1
        clean = 0
        for n in nxt:                                      # `add esp, N` before the next call or push: cdecl
            if n.mn == "add" and n.ops[0][:2] == ("r", "esp") and n.ops[1][0] == "i":
                clean = n.ops[1][1][1]
                break
            if n.mn in ("call", "push", "pop", "ret", "splice", "unsplice") or n.mn[0] == "j":
                break
        if self.arch == "x64":
            pop, vals = 0, [self.get(r) for r in ARGS64]
        else:
            key = t[1] if is_c(t) else t[2] if t[:2] == ("a", "sym") else None
            if t[:2] == ("a", "imp"):                      # an import: `add esp` behind it (cdecl), or it pops its own
                key = None
            pop = self.pops(key) if key is not None else None
            if pop is None and isinstance(key, str):
                m = re.fullmatch(r"(?:__imp_)?[_@]?_?\w+@(\d+)", key)
                cc, _n = convention(key, npush)
                pop = int(m.group(1)) - (8 if key.startswith("@") else 0) if m else 0 if clean or cc == "cdecl" and \
                    not key.startswith("__imp_") else 4 * npush
            if pop is None:
                pop = 0 if clean else 4 * npush
            n = max(pop, 0) // 4 if pop else min(clean // 4, npush) if clean else 0
            f = self.frame(s.esp)
            vals = [self.get(("s", f + 4 * k)) for k in range(min(n, 32))] if f is not None else []
        this = self.get("ecx")
        self.blk.events.append(("call", t, this, tuple(vals), i.addr))
        for v in vals + ([this] if self.arch == "x86" else []):
            f = self.frame(v)
            if f is not None:
                lim = [self.frame(x) for x in vals if self.frame(x) is not None and self.frame(x) > f]
                self.kill(f, min([f + 64] + lim), i.addr)
        if pop:
            s.esp = add(s.esp, C(pop))
            del s.pushed[max(0, len(s.pushed) - pop // 4):]
        if is_c(ax) and 0x1000 <= ax[1] < 0x1000000 and not npush and not clean and \
                (self.arch == "x86" and self.b == self.entry):
            s.esp = add(s.esp, C(-ax[1] & M32))            # __chkstk
        s.regs["eax"] = ("a", "ret", i.addr)
        for r in SCRATCH[self.arch]:
            s.regs[r] = ("a", "clob", (i.addr, r))
        for r in [r for r in s.regs if r[:3] in ("xmm", "ymm")] + ["xmm%d" % k for k in range(6 if self.arch == "x64" else 8)]:
            s.regs[r] = ("a", "clob", (i.addr, r))
        s.regs["xmm0"] = ("a", "fret", i.addr)
        s.last, s.flags, s.fst = i.addr, None, []

    def x87(self, mn, ops):
        s = self.s
        o = ops[0] if ops else None
        num = lambda x: x[1] if x[0] == "f" else 0
        m = re.fullmatch(r"f(i?)ld", mn)
        if m:
            v = self.val(o, not m.group(1))
            self.fpush(op("i2f", v) if m.group(1) else v)
            return
        if mn in ("fldz", "fld1", "fldpi"):
            self.fpush(("k", {"fldz": "0.0", "fld1": "1.0"}.get(mn, "3.141592653589793")))
            return
        if re.fullmatch(r"f(i?)(st|stp|sttp)", mn):
            v = self.fget(0)
            if mn[1] == "i":
                v = op("f2i", v)
            if o is not None:
                self.put(o, v)
            if mn.endswith("p"):
                s.fst.pop()
            return
        m = re.fullmatch(r"f(i?)(add|sub|subr|mul|div|divr)(p?)", mn)
        if m:
            integer, k, p = m.groups()
            if len(ops) == 2:
                d, a, b = num(ops[0]), self.fget(num(ops[0])), self.fget(num(ops[1]))
            elif o is not None and o[0] == "f":
                d, a, b = (num(o), self.fget(num(o)), self.fget(0)) if p else (0, self.fget(0), self.fget(num(o)))
            elif o is not None:
                v = self.val(o, not integer)
                d, a, b = 0, self.fget(0), op("i2f", v) if integer else v
            else:
                d, a, b, p = 1, self.fget(1), self.fget(0), "p"
            if k.endswith("r"):
                a, b, k = b, a, k[:-1]
            v = self.box(op("f" + k, a, b))
            self.fget(d)
            s.fst[-1 - d] = v
            self.blk.vals.append((v, self.at, "st"))
            if p:
                s.fst.pop()
            return
        if mn in ("fchs", "fabs", "fsqrt", "fsin", "fcos", "frndint", "fptan", "fpatan", "fprem", "f2xm1", "fscale"):
            v = self.box(op(mn, self.fget(0)))
            s.fst[-1] = v
            self.blk.vals.append((v, self.at, "st"))
            return
        if mn == "fxch":
            k = num(o) if o else 1
            k = num(ops[-1]) if ops else 1
            self.fget(k)
            s.fst[-1], s.fst[-1 - k] = s.fst[-1 - k], s.fst[-1]
            return
        m = re.fullmatch(r"f(u?)com(i?)(p{0,2})", mn)
        if m:
            b = self.fget(1) if o is None else self.val(ops[-1], True)
            a = self.fget(0)
            if m.group(2):
                s.flags = ("fcmp", a, b)
            else:
                s.fsw = (a, b)
            for _ in m.group(3):
                self.fget(0)
                s.fst.pop()
            return
        if mn == "ftst":
            s.fsw = (self.fget(0), ("k", "0.0"))
            return
        if mn in ("fnstsw", "fstsw") and s.fsw and o and o[0] == "r":
            s.regs["eax"] = op("fswbits", *s.fsw)
            return
        if mn == "sahf":
            pass
        if mn == "ffree":
            return
        if o is not None and o[0] == "r":
            self.put(o, ("a", "unk", (self.at, mn)))

    def sse(self, mn, ops):
        s = self.s
        vex = mn.startswith("v")
        base = mn[1:] if vex else mn
        src_a, src_b = (ops[1], ops[2]) if vex and len(ops) >= 3 else (ops[0], ops[1] if len(ops) > 1 else ops[0])
        m = re.fullmatch(r"(add|sub|mul|div|min|max)(ss|sd|ps|pd)", base)
        if m and len(ops) > 1:
            self.put(ops[0], op("f" + m.group(1), self.val(src_a), self.val(src_b, True)))
            return
        if base in ("sqrtss", "sqrtsd"):
            self.put(ops[0], op("fsqrt", self.val(src_b, True)))
            return
        if base in ("xorps", "xorpd", "pxor") and src_a == src_b:
            self.put(ops[0], ("k", "0.0"))
            return
        if base in ("xorps", "xorpd"):
            self.put(ops[0], op("fchs", self.val(src_a)))
            return
        if base in ("comiss", "ucomiss", "comisd", "ucomisd"):
            s.flags = ("fcmp", self.val(ops[0]), self.val(ops[1], True))
            return
        if base in ("cvtss2sd", "cvtsd2ss", "cvtps2pd", "cvtpd2ps"):
            self.put(ops[0], self.val(src_b, True))
            return
        if base in ("unpcklps", "unpcklpd") and src_a == src_b:
            return
        if base in ("cvtsi2ss", "cvtsi2sd", "cvtdq2ps", "cvtdq2pd"):
            self.put(ops[0], op("i2f", self.val(src_b)))
            return
        if base.startswith("cvtt"):
            self.put(ops[0], op("f2i", self.val(src_b, True)))
            return
        if ops and ops[0][0] in "rx":
            args = [self.val(o) for o in ops]
            self.put(ops[0], op("sse_" + mn, *args))

    # the function ------------------------------------------------------------------------------------------
    def round(self):
        self.ends, self.entries, self.phis, self.blocks = {}, {}, [], {}
        for b in self.rpo:
            s = self.s = _State()
            s.regs, s.slots, s.kills, s.flags, s.fsw, s.last, s.pushed = {}, {}, [], None, None, None, []
            p = next((p for p in self.preds[b] if p in self.ends), None)
            if p is None:
                s.esp, s.fst = ESP0, []
            else:
                q = self.ends[p]
                s.esp, s.fst, s.flags, s.fsw, s.last = q.esp, list(q.fst), q.flags, q.fsw, q.last
                ps = [x for x in self.preds[b] if x in self.ends]
                s.pushed = list(q.pushed) if len(self.preds[b]) == 1 or all(self.ends[x].pushed == q.pushed for x in ps) else []
                if len(ps) > 1:
                    if any(self.ends[x].flags != s.flags for x in ps):
                        s.flags = None
                    for k in range(len(s.fst)):
                        if any(len(self.ends[x].fst) != len(s.fst) or self.ends[x].fst[k] != s.fst[k] for x in ps):
                            s.fst[k] = ("a", "phi", (b, ("st", k)))
                    depths = [self.ends[x].fst for x in ps]
                    if len({len(d) for d in depths}) > 1:
                        s.fst = max(depths, key=len)[:]
                        s.fst = [("a", "phi", (b, ("st", k))) for k in range(len(s.fst))]
                elif b in self.heads:
                    s.fst = [("a", "phi", (b, ("st", k))) for k in range(len(s.fst))]
            self.b = b
            blk = self.blk = self.blocks[b] = Block()
            blk.start, blk.events, blk.vals, blk.term, blk.preds = b, [], [], None, self.preds[b]
            body = self.code[b]
            blk.stop = body[-1].addr + body[-1].size
            for k, i in enumerate(body):
                self.at = i.addr
                if JCC.match(i.mn) and i.mn[1:] not in ("cxz", "ecxz", "rcxz"):
                    t = self.targets(i)
                    blk.term = ("cond", self.cond(i.mn[1:], s.flags), t[0] if len(t) > 1 else None, t[-1], i.addr)
                elif i.mn == "jmp" and i.table:
                    blk.term = ("switch", self.val(i.ops[0]) if i.ops[0][0] == "r" else
                                self.get(i.ops[0][2]) if i.ops[0][2] else C(0), i.table, i.addr)
                elif i.mn in ("jmp", "jmpout") or i.mn[0] == "j":
                    t = self.targets(i)
                    if t:
                        blk.term = ("jmp", t[-1])
                    else:                                  # a tail call: a call, then the return
                        f = self.frame(s.esp)
                        if i.ops and i.ops[0][0] != "i" or i.ops and i.ops[0][1] is not None:
                            s.pushed = []
                            self.call(i, ())
                        blk.term = ("ret", self.get("eax"), None, i.addr)
                elif i.mn == "splice":
                    self.push(("a", "unk", (i.addr, "ra")))
                    s.pushed.pop()
                    blk.term = ("jmp", i.ops[0][1][1])
                elif i.mn == "unsplice":
                    s.esp = add(s.esp, C(self.word + i.ops[1][1][1]))
                    blk.term = ("jmp", i.ops[0][1][1])
                    s.pushed = []
                elif i.mn.startswith("ret"):
                    blk.term = ("ret", self.get("eax") if self.arch == "x86" or True else None,
                                s.fst[-1] if s.fst else self.get("xmm0") if "xmm0" in s.regs else None, i.addr)
                    self.retdepth.append(self.frame(s.esp))
                else:
                    self.step(i, body[k + 1:k + 8])
            if blk.term is None:
                n = self.succ[b]
                blk.term = ("jmp", n[0]) if n else ("end",)
            blk.last = body[-1].addr
            self.ends[b] = s

    def run(self, limit):
        if self.entry not in self.ins or len(self.ins) > limit:
            return None
        self.cfg()
        for _ in range(4):
            self.retdepth = []
            self.round()
            new = 0
            for k in self.phis:
                h, place = k
                if h == self.entry or k in self.same:
                    continue
                me, fwd = ("a", "phi", k), None
                vs = set()
                for p in self.preds[h]:
                    v = self.end_value(p, place)
                    if self.pos[p] < self.pos[h]:
                        vs.add(v)
                    elif v != me:
                        vs.add(v)
                if len(vs) == 1:
                    self.same[k] = 1
                    new += 1
            if not new:
                break
        f = Fn()
        f.blocks, f.entry, f.arch, f.big, f.heads = self.blocks, self.entry, self.arch, self.big, self.heads
        f.balanced = all(d == 0 for d in self.retdepth)
        f.ends = self.ends
        f.entries = self.entries
        f.rets, f._a = self.retdepth, self
        return f


def share(e, table):
    """The expression (or tuple of them) e with equal parts as one object. table: {tuple: the object kept}."""
    if not isinstance(e, tuple):
        return e
    r = table.get(e)
    if r is None:
        r = tuple(share(x, table) if isinstance(x, tuple) else x for x in e)
        table[r] = r
    return r


class Slim:
    """An analysed function without the analysis: blocks {start: (events, vals, term, preds, stop)}, entry."""
    __slots__ = ("entry", "blocks", "big", "arch", "size", "segs", "balanced", "last")

    def __init__(self, f, size):
        self.entry, self.arch, self.size, self.big = f.entry, f.arch, size, dict(f.big)
        table = {}                                         # (a pickle keeps what is one object one)
        self.blocks = {b: (share(tuple(x.events), table), share(tuple(x.vals), table), share(x.term if x.term[0] != "switch" else
                       x.term[:2] + (tuple(x.term[2]),) + x.term[3:], table), tuple(x.preds), x.stop) for b, x in f.blocks.items()}
        self.segs, self.balanced = {}, f.balanced
        self.last = {b: x.last for b, x in f.blocks.items()}

    def strip(self, table):
        """Keep what a candidate is matched with: no computed values, no caches, equal expressions one object."""
        self.blocks = {b: (share(e, table), (), share(t, table), p, x) for b, (e, _v, t, p, x) in self.blocks.items()}
        self.segs = {}
        return self

    def __getstate__(self):
        return self.entry, self.blocks, self.big, self.arch, self.size, self.balanced, self.last

    def __setstate__(self, s):
        self.entry, self.blocks, self.big, self.arch, self.size, self.balanced, self.last = s
        self.segs = {}

    def seg(self, b):
        """The code from block b to the next branch, jumps followed: (events, vals, term, [blocks])."""
        r = self.segs.get(b)
        if r is None:
            ev, vals, chain, x = [], [], [], b
            while x in self.blocks and x not in chain:
                chain.append(x)
                e, v, t, _p, _s = self.blocks[x]
                ev += e
                vals += v
                if t[0] != "jmp":
                    break
                x = t[1]
            else:
                t = ("loop", x) if x in chain else ("end",)
            r = self.segs[b] = (ev, vals, t, chain)
        return r

    def succ(self, t):
        return [t[2], t[3]] if t[0] == "cond" else list(t[2]) if t[0] == "switch" else [t[1]] if t[0] in ("jmp", "loop") else []
