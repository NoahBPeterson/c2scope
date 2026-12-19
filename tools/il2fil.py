#!/usr/bin/env python3
"""IL text (the c2il / lift2il dialect, at Lower's entry) -> FIL, the input of c2feed (docs/c2/c2feed.md).

usage: il2fil.py check TEXT.il DUMP.fil [--c2 BUILD]     convert every function of TEXT.il with DUMP.fil as its
                                                          skeleton and compare with DUMP.fil field by field

A function's FIL refers to symbols by number in a skeleton: the FIL dump (c2feed.py dump) of a compile whose
function has the parameters, globals, callees and memory locals the text names. Temps and register variables the
skeleton lacks are made new (`n` symbols: c2's SymMakeTmpReg).
"""
import collections, os, re, struct, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

IL_SHIFT = {"14.00": 0, "15.00": 0x4b}     # IL opcodes (>= 0x274) of 15.00 are 14.00's + 0x4b
SENTINEL = {"14.00": "x20d7e8", "15.00": "x223de0"}   # the phys field of a register candidate (GrgIdentifyCandidates)


_OPN = {}


def _opnum(name):
    """An opcode's number in the current build (C2_BUILD; opnames, cached)."""
    b = os.environ.get("C2_BUILD", "15.00")
    if b not in _OPN:
        _OPN[b] = opnames(b)
    return _OPN[b][name]


def opnames(build):
    """{name: number} from the build's TupOpcodeName table."""
    import c2build
    from image import Image
    os.environ["C2_BUILD"] = build
    img = Image("c2")
    tab = int(c2build.get("dll", {}).get("opname", "10ceb3d8"), 16) if build != "14.00" else 0x10ceb3d8
    out = {}
    for i in range(0x480):
        p = struct.unpack("<I", img.read(tab + 4 * i, 4))[0]
        try:
            s = img.read(p, 40).split(b"\0")[0].decode()
        except Exception:
            break
        if s and s not in out:
            out[s] = i
    return out


# ---- text parsing
TY = re.compile(r":([0-9a-f]+)$")


def split_ops(s):
    """Operands of a list, respecting [..] (no spaces inside)."""
    return [x for x in s.split() if x]


def parse_line(l):
    l = l.strip()
    t = l.split()
    if not t:
        return None
    if t[0] == "B":
        return ("B",)
    if t[0] == "L":
        return ("L", t[1])
    if t[0] == "P":
        return ("P", t[1], t[2], t[3] if len(t) > 3 else "0")
    if t[0] == "C":
        return ("C", t[1], int(t[2]), int(t[3]), t[4])
    if t[0] != "I":
        return None
    head, _, rest = l.partition(" | ")
    body, _, notes = rest.partition(" ; ")
    h = head.split()
    dsts, _, srcs = body.partition("<-")
    srcs = srcs.replace("->", "")
    nd = {}
    for n in notes.split():
        k, _, v = n.partition("=")
        nd[k] = v
    return ("I", h[1], h[2], int(h[3]) if h[3].isdigit() else 0, split_ops(dsts), split_ops(srcs), nd)


def functions(text):
    """{name: [parsed lines]} from a c2il dump (`== PASS NAME` headers) or a single function's lines."""
    out, cur = collections.OrderedDict(), None
    for l in text.splitlines():
        if l.startswith("== "):
            cur = l.split()[-1]
            out[cur] = []
            continue
        p = parse_line(l)
        if p is not None:
            out.setdefault(cur, []).append(p)
    return out


# ---- skeleton FIL
class Skel:
    def __init__(self, lines):
        self.syms = {}          # text name -> h id
        self.kind = {}          # h id -> kind byte
        self.prag = collections.defaultdict(list)    # opcode -> [ord]
        self.calls = []         # the old CALL tuples' ordinals
        self.callext = []       # and their tail words
        self.callargty = []     # and their arguments' types (the C++'s casts: unsigned ones are 2004)
        self.callty = []        # and their (type, has a result)
        self.calltgt = []       # and their targets' symbol refs (src[0])
        self.intrins = []       # the intrinsics' numbers, stream order
        self.post219 = set()    # call targets the front end follows with intrinsic 0x219 (kept out of intrins)
        self._lastcall = False
        self.intrext = []       # ... and their extension words
        self.intrpas = []       # ... and whether they carry a points-at operand (strlen does at Lower, sqrt not)
        self.intrshape = []     # ... and their (destinations, sources) counts
        self.labbytes = []      # each label's symbol bytes (the loop-head mark), stream order
        self.leaf = {}          # h id -> leaf head (kind.op) as the skeleton uses it
        self.mempas = collections.Counter()
        self.memshape = []      # ((base sym, sym, disp, type), PAS) of each memory leaf, stream order
        self.sets = collections.Counter()
        self.defs = {}
        self.roots = {}         # root name -> alias symbols of it (`*(int*)g` reads)
        self.alias = {}         # (root name, offset) -> the first alias symbol there
        for l in lines:
            t = l.split()
            if not t:
                continue
            if t[0] == "Y":
                hid, k, key, nm = int(t[1][1:]), int(t[2], 16), int(t[3], 16), t[4]
                self.kind[hid] = k
                rt = [x[5:] for x in t[5:] if x.startswith("root=")]
                of = [int(x[4:], 16) for x in t[5:] if x.startswith("off=")]
                if rt:
                    self.roots.setdefault(rt[0], []).append(hid)
                    self.alias[(rt[0], of[0] if of else 0)] = self.alias.get((rt[0], of[0] if of else 0), hid)
                if nm == "-":
                    nm = ("t" if k == 3 else "k" if k == 0xd else "s") + str(key)
                self.syms.setdefault(nm, hid)
            elif t[0] == "D":
                self.defs[int(t[1].lstrip("h"))] = int(t[2])
            elif t[0] == "P":
                self.prag[t[2]].append(int(t[1]))
            elif t[0] == "L":
                self.labbytes.append(" ".join(t[2:]))
            elif t[0] == "I":
                ops = l.partition(" |")[2]
                for m in re.finditer(r"(?<![\w.(])(\d+)\.([0-9a-f]+)\.[0-9a-f]+\.[0-9a-f]+\.[0-9a-f]+\.[0-9a-f]+\.(h\d+)", ops):
                    self.leaf.setdefault(int(m.group(3)[1:]), (int(m.group(1)), m.group(2)))
                for m in re.finditer(r"\b6\.[0-9a-f]+\.([0-9a-f]+)\.[0-9a-f]+\.[0-9a-f]+\.[0-9a-f]+\.[0-9a-f]+\.([0-9a-f]+)\.[0-9a-f]+\.([^.]+)\.([0-9a-f]+)\.(\(\d+\.[0-9a-f]+\.[0-9a-f]+\.[0-9a-f]+\.[0-9a-f]+\.[0-9a-f]+\.([hn]\d+)|-)", ops):
                    self.mempas[m.group(2)] += 1
                    self.memshape.append(((m.group(6) or "-", m.group(3), m.group(4), m.group(1)), m.group(2)))
                for m in re.finditer(r"\b12\.[0-9a-f]+\.8000\.[0-9a-f]+\.[0-9a-f]+\.[0-9a-f]+\.([0-9a-f]+)", ops):
                    self.sets[m.group(1)] += 1
                if int(t[2]) == 19 and int(t[11], 16) == 0x219 and self.calls and self._lastcall \
                        and os.environ.get("IL2FIL_POST219", "1") == "1":
                    self.post219.add(self.calltgt[-1])   # after a varargs call in tail position: no tail call
                    self._lastcall = False
                    continue
                self._lastcall = int(t[2]) == 15
                if int(t[2]) == 19:
                    self.intrins.append(int(t[11], 16))
                    self.intrext.append(t[11:15])
                    self.intrpas.append(bool(re.search(r"\b12\.[0-9a-f]+\.8000\.", ops)))
                    dl, _, sl = ops.partition(" | ")
                    self.intrshape.append((len([x for x in dl.split() if not x.startswith("12.")]),
                                           len([x for x in sl.split() if not x.startswith("12.")])))
                if int(t[2]) == 15:
                    tg = re.search(r"\| (?:\S+ )*?4\.[0-9a-f]+\.[0-9a-f]+\.[0-9a-f]+\.[0-9a-f]+\.[0-9a-f]+\.(h\d+)", ops.split(" |", 1)[-1] if " |" in ops else ops)
                    src0 = ops.split(" | ")[-1].split()[0] if " | " in ops else ""
                    self.calltgt.append(src0.split(".")[6] if src0.count(".") >= 6 else "")
                    self.calls.append(int(t[1]))
                    self.callext.append(l.partition(" |")[0].split()[11:15])
                    sl_ = ops.split(" | ")[-1].split() if " | " in ops else []
                    self.callargty.append([x.split(".")[2] for x in sl_[1:] if x.startswith("1.")])
                    self.callty.append((int(t[4], 16), bool(ops.split(" | ")[0].strip()) if " | " in ops else False))


# ---- conversion
class Conv:
    def __init__(self, build, ops, skel, regs=None):
        self.b, self.op, self.sk = build, ops, skel
        self.sent = SENTINEL[build]
        self.regs = regs or {}            # register name -> x ref (RegSym entry)
        self.labels = {}
        self.new = {}                     # new symbols: text name -> n id
        self.err = None
        self.univ = (skel.sets or skel.mempas or collections.Counter({"1": 1})).most_common(1)[0][0]

    def o(self, name):
        if name not in self.op:
            raise KeyError("opcode " + name)
        return self.op[name]

    def lab(self, a):
        if a not in self.labels:
            self.labels[a] = len(self.labels)
        return self.labels[a]

    def _lifter_temp(self, name):
        """A lifted temp `tN` that only shares its name with one of the skeleton's compiler temps (kind 3): the lifter
        and the front end number their temps independently. Bound to that symbol, it brings the skeleton's c2 state
        along: a switch's compares left views of their condition temps, the branch reads the view, and
        LoUseSdsuCC finds no definition (crash)."""
        return getattr(self, "lifted", False) and re.fullmatch(r"t\d+", name) is not None \
            and self.sk.kind.get(self.sk.syms[name]) == 3 and os.environ.get("IL2FIL_SKTEMP", "1") == "1"

    def sym(self, name, ty):
        """-> (symref, kind byte or None)."""
        if name in self.sk.syms and not self._lifter_temp(name):
            h = self.sk.syms[name]
            return "h%d" % h, self.sk.kind.get(h)
        if name in self.regs:
            return self.regs[name], 1
        if name not in self.new:
            self.new[name] = (len(self.new), ty)
        return "n%d" % self.new[name][0], 3

    def reg(self, text, ty, addr=False):
        """A register / variable operand: REG leaf (kind 1)."""
        phys = view = None
        if "=" in text:
            phys, text = text.split("=", 1)
        if "~" in text:
            text, view = text.split("~", 1)
        ref, k = self.sym(text, ty)
        if view:
            vref, _k = self.sym(view, ty)
            vfl = 0 if getattr(self, "early", False) else 0x1000   # c2 marks views by Lower, not before
            return "1.%x.%x.0.0.%x.%s.%s" % (self.o("OPREG"), ty, (0x30 if addr else 0x10) | vfl, ref, vref)
        if phys:
            ph = self.regs.get(phys)
            if not ph:
                raise KeyError("register " + phys)
        elif k == 3:
            ph = ref                              # a temp: its own symbol, or the sentinel (decided by D)
        else:
            ph = self.sent
        fl = (0x30 if addr else 0x10) | (0x2000 if ty == 0x9000 else 0)   # c2 marks condition-code temps
        w0c = 0x1a if ty == 0x9000 and not getattr(self, "early", False) else 0         # ... and gives them this word (the flags register, it seems)
        return "1.%x.%x.%x.0.%x.%s.%s" % (self.o("OPREG"), ty, w0c, fl, ref, ph)

    def leaf(self, tok, note, addr=False):
        m = TY.search(tok)
        ty = int(m.group(1), 16) if m else 0
        body = tok[:m.start()] if m else tok
        if body.startswith("["):
            return self.mem(body, ty, note == "&")
        if re.fullmatch(r"-?\d+", body) and (ty >> 12) in (5, 0xe, 0xf):   # a float typed number: FCONST
            w = x87(float(int(body)))
            return "9.%x.%x.0.0.10.%x.%x.%x" % (self.o("OPFCONST"), ty, *w)
        if re.fullmatch(r"-?\d+", body):
            v = int(body) & 0xffffffffffffffff
            if ty & 0xf000 == 0x2000 and (ty & 0xfff) < 8:
                v &= (1 << 8 * (ty & 0xfff)) - 1
            elif (ty & 0xfff) < 8:
                bits = 8 * (ty & 0xfff)
                x = v & ((1 << bits) - 1)
                v = (x - (1 << bits) if x >> (bits - 1) else x) & 0xffffffffffffffff
            return "7.%x.%x.0.0.10.%x.%x" % (self.o("OPICONST"), ty, v & 0xffffffff, v >> 32)
        if body.startswith("pas"):
            return "12.%x.%x.0.0.10.%x" % (self.o("OPSYMSET"), ty, int(body[3:]))
        if body == "fconst" or (note and re.fullmatch(r"-?[\d.e+-]+(\(.*\))?|-?inf|nan", note or "")):
            w = x87(float((note or "0").split("(")[0]))
            return "9.%x.%x.0.0.10.%x.%x.%x" % (self.o("OPFCONST"), ty, *w)
        if note and note.startswith("L") and body.startswith("s"):
            return "4.%x.0.0.0.10.L%d.0" % (self.o("OPINTERNAL"), self.lab(note[1:]))
        if note and note != "&":                 # a call target: the callee's symbol
            ref, k = self.sym(note, ty)
            return "4.%x.%x.0.0.10.%s.0" % (self.o("OPEXTERNAL"), ty, ref)
        if note == "&":                          # the address of a symbol
            ref, k = self.sym(body, ty)
            if ref[0] == "h" and self.sk.leaf.get(int(ref[1:]), (0,))[0] == 4:     # a function's: a code address
                return "4.%s.%x.0.0.10.%s.0" % (self.sk.leaf[int(ref[1:])][1], ty, ref)
            sk_k = self.sk.kind.get(int(ref[1:])) if ref[0] == "h" else 3
            op = "%x" % self.o("OPGLOBAL" if sk_k == 7 else "OPLOCAL")   # an address is of memory, never a register
            return "3.%s.%x.0.0.10.%s.0" % (op, ty, ref)
        ref, k = self.sym(body.split("=")[-1].split("~")[0], ty)
        if ref[0] == "h" and self.sk.leaf.get(int(ref[1:]), (1,))[0] == 2:   # the skeleton reads it as memory
            return "2.%s.%x.0.0.10.%s.0" % (self.sk.leaf[int(ref[1:])][1], ty, ref)
        return self.reg(body, ty, addr)

    def pas_for(self, base, sym, disp, ty):
        """The PAS of the skeleton's memory leaf of the same shape (first unused), else of the same base, else
        the calls' set (may alias anything)."""
        bref = re.search(r"\.([hn]\d+)\.", base).group(1) if base != "-" else "-"
        key = (bref, sym, "%x" % (disp & 0xffffffff), "%x" % ty)
        if not hasattr(self, "_used"):
            self._used = set()
        for i, (k, p) in enumerate(self.sk.memshape):
            if k == key and i not in self._used:
                self._used.add(i); return p
        for i, (k, p) in enumerate(self.sk.memshape):
            if k == key:
                return p
        same = [p for k, p in self.sk.memshape if k[0] == bref and bref != "-"]
        return collections.Counter(same).most_common(1)[0][0] if same else self.univ

    def mem(self, body, ty, ea):
        terms = body[1:-1].split("+")
        sym, base, idx, scale, disp, i = "0", "-", "-", 0, 0, 0
        parts = []
        while i < len(terms):                     # "+-2": a negative displacement
            t = terms[i]
            if t == "" and i + 1 < len(terms):
                t = "+" + terms[i + 1]; i += 1
            parts.append(t); i += 1
        for t in parts:
            if re.fullmatch(r"-?\d+", t):
                disp = int(t)
            elif "*" in t:
                r, s = t.rsplit("*", 1)
                idx = "(%s)" % self.reg(r.split(":")[0], int(r.split(":")[1], 16), True)
                scale = {1: 0, 2: 1, 4: 2, 8: 3}[int(s)]
            elif ":" in t and base != "-" and idx == "-":     # a second register without a scale: index * 1
                idx = "(%s)" % self.reg(t.split(":")[0], int(t.split(":")[1], 16), True)
            elif ":" in t:
                base = "(%s)" % self.reg(t.split(":")[0], int(t.split(":")[1], 16), True)
            else:
                sym = self.sym(t, ty)[0]
        if base != "-" and idx != "-":
            op = "OPINDEXED"
        elif base != "-":
            op = "OPBASED"
        elif idx != "-":
            op = "OPSCALED" if sym == "0" else "OPLOCALSCALED"
        else:
            op = "OPSEGOFF" if sym != "0" else "OPSEGOFF"
        k = 5 if ea else 6
        pas = "0" if ea else self.pas_for(base, sym, disp, ty)
        return "%d.%x.%x.0.0.%x.0.%s.0.%s.%x.%s.%s" % (k, self.o(op), ty, 0x10 | scale, pas, sym, disp & 0xffffffff, base, idx)

    def mirror(self, leaves):
        """Address registers of memory leaves, as ^ references, in the order c2 appends them (src side first)."""
        out = []
        for side, lst in (("s", leaves[1]), ("d", leaves[0])):
            for i, l in enumerate(lst):
                if l[0] in "56" and l[1] == ".":
                    b = l.split(".")
                    if "(" in l:
                        # base and index nested: count them
                        nb = l.count("(")
                        segs = re.findall(r"\.(\(|-)", l)
                        hasb = segs[0] == "(" if segs else False
                        hasi = segs[1] == "(" if len(segs) > 1 else False
                        if hasb:
                            out.append("^%s%db" % (side, i))
                        if hasi:
                            out.append("^%s%di" % (side, i))
        return out


# c2's own float constants carry this bit above the x87 exponent (all of them in the dumps)
FCFLAG = 0x40000 if os.environ.get("IL2FIL_FCFLAG", "1") == "1" else 0


def x87(d):
    """A double as the 80-bit x87 value's three words (FCONST payload)."""
    import math
    if d == 0:
        return (0, 0, (0x8000 if math.copysign(1, d) < 0 else 0) | FCFLAG)
    b = struct.unpack("<Q", struct.pack("<d", d))[0]
    sign, exp, man = b >> 63, (b >> 52) & 0x7ff, b & ((1 << 52) - 1)
    if exp == 0x7ff:
        e80, m80 = 0x7fff, (1 << 63) | (man << 11)
    else:
        e80, m80 = exp - 1023 + 16383, (1 << 63) | (man << 11)
    return (m80 & 0xffffffff, m80 >> 32, (sign << 15) | e80 | FCFLAG)


KIND = {"OPCALL": 15, "OPRET": 16, "OPQUESTION": 17, "OPBRANCH": 18, "OPGOTO": 18, "jmp": 18, "_jcc": 18,
        "OPINTRINSIC": 19, "OPSWITCH": 20, "OPMBASSIGN": 14, "OPMBARG": 14}
CC = {"e": 1, "ne": 2, "l": 3, "g": 4, "le": 5, "ge": 6, "b": 7, "a": 8, "be": 9, "ae": 10, "s": 11, "ns": 12,
      "p": 13, "np": 14, "o": 15, "no": 16, "og": 0x104, "oge": 0x106}
EXT = {15: 4, 16: 1, 17: 1, 18: 3, 19: 4, 13: 0, 14: 0, 20: 4}


def switch_cases(nd, clines):
    """[(low, high, label address)] of a switch: c2il's C lines, or lift2il's `sw=v:Lx,..` (consecutive values with
    one target merged into a range, as c2 keeps them)."""
    if clines:
        return [(lo, hi, lab[1:]) for lo, hi, lab in clines]
    out = []
    for x in nd.get("sw", "").split(","):
        if ":" not in x:
            continue
        v, lab = x.split(":", 1)
        v = int(v)
        if out and out[-1][2] == lab[1:] and out[-1][1] == v - 1:
            out[-1] = (out[-1][0], v, lab[1:])
        else:
            out.append((v, v, lab[1:]))
    return out


CONSTVAL = None        # lfeed sets it: (va, type) -> a float read from the image, for a constant the writer folded


def frame_slot(skel, n, addr):
    """Lifted frame slot `_lN` -> the skeleton's local: `_v_lN` / `_lN` itself, or the alias at offset M-N of an
    array `_v_lM` that holds it."""
    inv = {h: nm for nm, h in skel.syms.items()}
    m = re.match(r"^_l(\d+)$", n)
    if not m:
        return None
    N = int(m.group(1))
    for root in ("_v_l%d" % N, "_l%d" % N):
        if root in skel.syms:
            if not addr and (root, 0) in skel.alias and skel.alias[(root, 0)] in inv:
                return inv[skel.alias[(root, 0)]]
            return root
    for (root, off), h in skel.alias.items():
        mm = re.match(r"^_v_l(\d+)$", root)
        if mm and int(mm.group(1)) - N == off and h in inv:
            return inv[h]
    return None


def skel_name(skel, n):
    """A lifter name (`_this`, `?g_013cc480@@3HA`, `?ga_..`, `?FUN_00f473a0@@YAXXZ`, `_a4`) -> the skeleton's
    symbol name, and whether the operand is the symbol's address (`ga`)."""
    if n in skel.syms:
        return n, False
    if TEMPS_TO_LOCALS[0] and re.fullmatch(r"t\d+", n) and "_" + n in skel.syms and skel.kind.get(skel.syms["_" + n]) == 4:
        return "_" + n, False                  # the writer's local for this lifted variable
    if n == "_this":
        for c in ("_self", "_this"):
            if c in skel.syms:
                return c, False
    fs = frame_slot(skel, n, False)
    if fs:
        return fs, False
    if n == "_a4" and "___$ReturnUdt" in skel.syms:     # a struct return: the hidden pointer is the first argument
        return "___$ReturnUdt", False
    m = re.match(r"^\?(ga|g|FUN)_([0-9a-fA-F]{8})@", n)
    if m and m.group(1) == "ga" and not [k for k in skel.syms if ("g_" + m.group(2)).lower() in k.lower()]:
        inv = {h: nm for nm, h in skel.syms.items()}    # only an alias of the global is in the stream: its address
        for (root, off), h in skel.alias.items():
            if off == 0 and ("g_" + m.group(2)).lower() in root.lower() and h in inv:
                return inv[h], True
    if m and m.group(1) == "g":                    # the value of a global: an alias of the skeleton's array, if any
        for root, hs in skel.roots.items():
            if ("g_" + m.group(2)).lower() in root.lower():
                inv = {h: nm for nm, h in skel.syms.items()}
                if hs[0] in inv:
                    return inv[hs[0]], False
    if m:
        want = ("FUN_" if m.group(1) == "FUN" else "g_") + m.group(2)
        hit = [k for k in skel.syms if want.lower() in k.lower()] or \
            [k for k in skel.syms if ("FUN_" + m.group(2)).lower() in k.lower()]
        if hit:
            return sorted(hit, key=len)[0], m.group(1) == "ga"
    return n, False


MACH = {"add": ("OPADD", None), "sub": ("OPSUB", None), "and": ("OPAND", None), "or": ("OPOR", None),
        "xor": ("OPXOR", None), "shl": ("OPSHL", None), "sar": ("OPSHR", "1"), "shr": ("OPSHR", "2"),
        "neg": ("OPNEG", None), "not": ("OPNOT", None), "imul": ("OPMUL", None)}


def lea_ops(dst, mem, k):
    """`lea d <- [b+i*s+k]` as IL arithmetic (before AddrModes there is no lea)."""
    m = TY.search(mem); ty = mem[m.start():] if m else ":1004"
    terms = mem[1:m.start() - 1 if m else -1].split("+") if mem.startswith("[") else []
    parts, out, n = [], [], 0
    i = 0
    while i < len(terms):
        t = terms[i]
        if t == "" and i + 1 < len(terms):
            t = "-" + terms[i + 1].lstrip("-") if not terms[i + 1].startswith("-") else terms[i + 1]; i += 1
        parts.append(t); i += 1
    regs, disp = [], 0
    for t in parts:
        if re.fullmatch(r"-?\d+", t):
            disp += int(t)
        elif "*" in t:
            r, sc = t.rsplit("*", 1)
            if sc != "1":
                n += 1; tmp = "tlea%s_%d:1004" % (k, n)
                out.append(("OPMUL", [tmp], [r, sc + ":1004"])); regs.append(tmp)
            else:
                regs.append(r)
        else:
            regs.append(t)
    acc = regs[0] if regs else "0:1004"
    rest = regs[1:] + (["%d:1004" % disp] if disp else [])
    if not rest:
        out.append(("OPASSIGN", [dst], [acc]))
    for j, r in enumerate(rest):
        d = dst if j == len(rest) - 1 else "tlea%s_a%d:1004" % (k, j)
        out.append(("OPADD", [d], [acc, r])); acc = d
    return out


TEMPS_TO_LOCALS = [True]     # lifted temps read as the writer's locals (needed before the optimizer; at Lower a
                             # user variable changes register choice, so there they stay compiler temps)


VIEW_OFF = {}      # a view the prepass made of part of a slot (`_a6` in `_a4`) -> its byte offset in the slot


def sub_slot(skel, n):
    """`_aN` / `_lN` with no symbol of its own: the skeleton slot holding it and the byte offset, or None. (A byte
    or word of a parameter or local: c2's view of that slot, SymMakeEquiv at the offset.)"""
    if os.environ.get("IL2FIL_SUBSLOT", "1") != "1":
        return None
    m = re.match(r"^_([al])(\d+)$", n)
    if not m:
        return None
    N = int(m.group(2))
    for d in range(1, 8):
        if m.group(1) == "a":
            if N - d < 4:
                break
            nm = skel_name(skel, "_a%d" % (N - d))[0]
            if nm in skel.syms:
                return nm, d
        else:
            fs = frame_slot(skel, "_l%d" % (N + d), True)
            if fs:
                return fs, d
    return None


def tail_merge(fn):
    """Return tails the machine code duplicated (`mov eax, [esi]; lea eax, [eax+edi*8]; ... ret` on two paths): the
    earlier copy becomes a goto to the last one, as the C++'s single return (c2 duplicates the tail itself later).
    Two tails are the same when their lines are, up to the names of the temps they define."""
    tre = re.compile(r"(?<![\w?])(t\d+)(?=:)")
    bad = ("OPCALL", "OPARG", "OPBRANCH", "OPGOTO", "OPSWITCH", "OPINTRINSIC")

    def canon(lines):
        ren = {}
        out = []
        for p in lines:
            for d in p[4]:
                if not d.startswith("["):
                    for t in tre.findall(d):
                        ren.setdefault(t, "T%d" % len(ren))
            f = lambda x: tre.sub(lambda m: ren.get(m.group(1), m.group(1)), x)
            out.append((p[2], tuple(f(x) for x in p[4]), tuple(f(x) for x in p[5]),
                        tuple(sorted((k, v) for k, v in p[6].items() if k in ("s0", "cc")))))
        return out, ren

    def suffix(r):                                  # the lines before return r in its block, oldest first
        k = r
        while k - 1 >= 0 and fn[k - 1][0] == "I" and fn[k - 1][2] not in bad:
            k -= 1
        return k
    rets = [i for i, p in enumerate(fn) if p[0] == "I" and p[2] == "OPRET"]
    if len(rets) < 2:
        return fn
    last = rets[-1]
    s2 = suffix(last)
    uses = collections.Counter(t for p in fn if p[0] == "I" for x in p[5] + [d for d in p[4] if d.startswith("[")]
                               for t in tre.findall(x))
    edits = []
    for r in rets[:-1]:
        s1 = suffix(r)
        best = 0
        for k in range(min(r - s1, last - s2), 0, -1):  # the longest common tail (a short one reads the long one's temps)
            a, ra = canon(fn[r - k:r + 1])
            b, _ = canon(fn[last - k:last + 1])
            if a != b:
                continue
            # the copy's own temps must not be read outside it
            inner = collections.Counter(t for p in fn[r - k:r + 1] for x in p[5] + [d for d in p[4] if d.startswith("[")]
                                        for t in tre.findall(x))
            if all(uses[t] == inner[t] for t in ra):
                best = k
                break
        if best >= 1:
            edits.append((r - best, r, last - best))
    if not edits:
        return fn
    labs = {}                                       # a label in the last copy where each merged copy goes
    for _, _, b in edits:
        if b > 0 and fn[b - 1][0] == "L":
            labs[b] = (fn[b - 1][1], False)          # (already a label there)
        else:
            labs[b] = ("%s_tm" % fn[b][1], True)
    starts = {e[0]: e for e in edits}
    new, i = [], 0
    while i < len(fn):
        if i in starts:
            _, r, b = starts[i]
            new.append(("I", fn[i][1], "OPGOTO", fn[i][3], [], ["s0:0"], {"s0": "L" + labs[b][0]}))
            i = r + 1
            continue
        if i in labs and labs[i][1]:
            new.append(("L", labs[i][0]))
        new.append(fn[i])
        i += 1
    return new


def in_block(fn, skel, early=False):
    """A frame word `_lN` with no symbol of its own, inside an array `_v_lM` of the skeleton whose address the
    function takes: read and written through that address (`tq = &_lM; [tq + M-N]`). The writer made the words one
    array (`int v_l20[5]`), the front end gave symbols only to the words the C++ names, and a word left as a value
    temp loses its store (006b0ce0: the call reads the block) and leaves an unread temp c2 crashes on."""
    roots = sorted(int(m.group(1)) for nm in skel.syms for m in [re.match(r"^_v_l(\d+)$", nm)] if m)
    taken = {int(m.group(1)) for p in fn if p[0] == "I" for i, t in enumerate(p[5])
             if p[6].get("s%d" % i) == "&" for m in [re.match(r"^_l(\d+):", t)] if m}
    if not roots or not taken:
        return fn
    # before the optimizer every word of the block goes through its address: a word's own symbol (a view the front
    # end made for the writer's struct copy) crashes ReachingOccurGenKill there; at Lower the symbols are kept
    # (all 1,226 solved functions: early 7 crashes fewer, Lower 21 matches fewer if all words go through it)
    ALLW = os.environ.get("IL2FIL_INBLOCKALL", "1" if early else "0") == "1"

    def root_of(N):
        up = [M for M in roots if M >= N] if ALLW else [M for M in roots if M > N]
        return up[0] if up and up[0] in taken and up[0] - N < 256 else None
    out, k = [], 0
    slot = re.compile(r"^_l(\d+)(:\w+)$")
    for p in fn:
        if p[0] != "I":
            out.append(p); continue
        pre, sides = [], [list(p[4]), list(p[5])]
        for side, lst in enumerate(sides):
            for i, t in enumerate(lst):
                m = slot.match(t)
                if not m or (side == 1 and p[6].get("s%d" % i) == "&"):
                    continue
                N = int(m.group(1))
                if not ALLW and (frame_slot(skel, "_l%d" % N, False) or frame_slot(skel, "_l%d" % N, True)):
                    continue
                M = root_of(N)
                if M is None:
                    continue
                tq = "tqb%x" % k; k += 1
                pre.append(("I", p[1], "OPASSIGN", p[3], [tq + ":1004"], ["_l%d:1004" % M], {"s0": "&"}))
                lst[i] = "[%s:1004+%d]%s" % (tq, M - N, m.group(2))
        out += pre
        out.append(p[:4] + (sides[0], sides[1]) + tuple(p[6:]) if pre else p)
    return out


def lifted_prepass(fn, skel, early=False):
    """lift2il's lines -> the shape c2 has at Lower's entry: skeleton names; calls with their points-at sets; returns
    as OPRET + goto the exit label; the prologue / epilogue markers."""
    TEMPS_TO_LOCALS[0] = early or os.environ.get("IL2FIL_T2L") == "1"
    if early and os.environ.get("IL2FIL_TAILMERGE", "1") == "1":
        fn = tail_merge(fn)
    if os.environ.get("IL2FIL_INBLOCK", "1") == "1":
        fn = in_block(fn, skel, early)
    if os.environ.get("IL2FIL_B001", "1") == "1":
        # a bool call result (lift2il's b001, a mark for the C++ writer) is c2's unsigned byte
        bt = lambda t: re.sub(r":b001\b", ":2001", t)
        fn = [(p[0], p[1], p[2], p[3], [bt(t) for t in p[4]], [bt(t) for t in p[5]]) + tuple(p[6:])
              if p[0] == "I" else p for p in fn]
    if os.environ.get("IL2FIL_FLTARG", "1") == "1":
        # a float pushed as its bits (`push [a4]`): the front end's argument temp is the float type
        fa = {}
        for p in fn:
            if p[0] == "I" and p[2] == "OPARG" and len(p[4]) == 1 and len(p[5]) == 1:
                m, ms = re.fullmatch(r"(t\d+):1004", p[4][0]), re.search(r":5004$", p[5][0])
                if m and ms:
                    fa[m.group(1)] = 1
        if fa:
            ft = lambda t: re.sub(r"(?<![\w?])(t\d+):1004\b", lambda m: m.group(1) + (":5004" if m.group(1) in fa else ":1004"), t)
            fn = [(p[0], p[1], p[2], p[3], [ft(t) for t in p[4]], [ft(t) for t in p[5]]) + tuple(p[6:])
                  if p[0] == "I" else p for p in fn]
    if early and os.environ.get("IL2FIL_EARLYFLT", "1") == "1":
        # before the optimizer every float is the x87 type (5004 / 5008): the SSE ones (e0..) come later, and the
        # same memory read as both (an SSE store, an x87 load) leaves Spillcosts a variable it cannot place
        ft = lambda t: re.sub(r":e00([48])\b", r":500\1", t)
        fn = [(p[0], p[1], p[2], p[3], [ft(t) for t in p[4]], [ft(t) for t in p[5]]) + tuple(p[6:])
              if p[0] == "I" else p for p in fn]
        # a float stored as a double (or back) is a conversion in c2's IL, not an assignment
        fty = lambda t: (TY.search(t).group(0) if TY.search(t) else "")
        # ... and so is an integer moved into a float (cvtsi2ss) or back (cvttss2si): the lift's typed assignment
        itof = lambda p: os.environ.get("IL2FIL_ITOF", "1") == "1" and not re.fullmatch(r"-?\d+(\.\d*)?", TY.sub("", p[5][0])) \
            and {fty(p[4][0])[1:2], fty(p[5][0])[1:2]} in ({"5", "1"}, {"5", "2"}) \
            and fty(p[4][0])[1:] in ("5004", "5008", "1004", "2004") and fty(p[5][0])[1:] in ("5004", "5008", "1004", "2004")
        fn = [(p[0], p[1], "OPCONVERT", p[3], p[4], p[5]) + tuple(p[6:])
              if p[0] == "I" and p[2] == "OPASSIGN" and len(p[4]) == 1 and len(p[5]) == 1
              and ({fty(p[4][0]), fty(p[5][0])} == {":5004", ":5008"} or itof(p)) else p for p in fn]
    pas = (skel.sets or collections.Counter({"1": 1})).most_common(1)[0][0]
    # a temp set once to an integer constant: the constant at each use (c2 propagated those long before Lower)
    cdef, nd0 = {}, collections.Counter()
    for p in fn:
        if p[0] == "I":
            for d in p[4]:
                nd0[TY.sub("", d)] += 1
            if (p[2] == "OPASSIGN" and len(p[4]) == 1 and len(p[5]) == 1
                    and re.fullmatch(r"t\d+", TY.sub("", p[4][0])) and re.fullmatch(r"-?\d+", TY.sub("", p[5][0]))):
                cdef[TY.sub("", p[4][0])] = TY.sub("", p[5][0])
    cdef = {k: v for k, v in cdef.items() if nd0[k] == 1 and os.environ.get("IL2FIL_NOCFOLD") != "1"}
    if cdef:
        def cv(tok):
            m = TY.search(tok)
            b = tok[:m.start()] if m else tok
            return cdef[b] + tok[m.start():] if (b in cdef and m) else tok
        fn = [p if p[0] != "I" else (p[0], p[1], p[2], p[3], p[4], [cv(t) for t in p[5]], p[6])
              for p in fn if not (p[0] == "I" and p[2] == "OPASSIGN" and len(p[4]) == 1
                                  and TY.sub("", p[4][0]) in cdef)]
    # early: a call's target (a virtual call's table loads) is computed after its arguments, before `this` (the
    # front end's order); the lift has the scheduler's
    if early and os.environ.get("IL2FIL_TGTSINK", "1") == "1":
        tre = re.compile(r"(?<![\w?])(t\d+)(?=:)")
        def names_(toks):
            return set(tre.findall(" ".join(toks)))
        ndf = collections.Counter(TY.sub("", d) for p in fn if p[0] == "I" for d in p[4] if not d.startswith("["))
        nus = collections.Counter(n for p in fn if p[0] == "I" for n in names_(p[5] + [d for d in p[4] if d.startswith("[")]))
        i = 0
        while i < len(fn):
            p = fn[i]
            if not (p[0] == "I" and p[2] == "OPCALL" and p[5] and re.fullmatch(r"t\d+:[0-9a-f]+", p[5][0])):
                i += 1; continue
            chain, need, j = [], {TY.sub("", p[5][0])}, i - 1
            while j >= 0 and fn[j][0] == "I" and fn[j][2] not in ("OPCALL",):
                q = fn[j]
                dn = {TY.sub("", d) for d in q[4] if not d.startswith("[")}
                if dn & need:
                    if len(q[4]) != 1 or q[2] not in ("OPASSIGN", "OPADD", "add") or any(ndf[x] != 1 or nus[x] != 1 for x in dn):
                        break
                    chain.append(j); need = (need - dn) | {x for x in names_(q[5]) if re.fullmatch(r"t1\d\d\d+", x)}
                j -= 1
            ecx1 = p[6].get("thiscall") == "1" and p[6].get("ecxfirst") == "1"
            if not chain and ecx1:                    # no table loads to move: `this` still goes last
                ks = []; k = i - 1
                while k >= 0 and fn[k][0] == "I" and fn[k][2] == "OPARG":
                    ks.append(k); k -= 1
                if len(ks) > 1:
                    ks.sort()
                    fn = fn[:ks[0]] + [fn[x] for x in ks[1:]] + [fn[ks[0]]] + fn[i:]
                i += 1; continue
            if not chain or (min(chain) == i - len(chain) and not ecx1):
                i += 1; continue
            lo = min(chain)
            between = [k for k in range(lo, i) if k not in chain]
            reads = set().union(*(names_(fn[k][5] + fn[k][4]) for k in chain))
            ok = all(fn[k][2] in ("OPARG", "OPASSIGN", "lea") and not any(d.startswith("[") or d.startswith("?g") for d in fn[k][4])
                     and not ({TY.sub("", d) for d in fn[k][4]} & reads) for k in between)
            if not ok:
                i += 1; continue
            args = [k for k in between if fn[k][2] == "OPARG"]
            cs = [fn[k] for k in sorted(chain)]
            if p[6].get("thiscall") == "1" and args:
                th = args[0] if ecx1 else args[-1]
                if os.environ.get("IL2FIL_TGTTHIS", "1") == "1" and len(p[5]) > 1:
                    # `this` is the call's first operand after the target (its OPARG's place in the lift varies)
                    th = next((k for k in args if fn[k][4] and TY.sub("", fn[k][4][0]) == TY.sub("", p[5][1])), th)
                rest = [k for k in between if k != th]
                if os.environ.get("IL2FIL_TGTTHIS", "1") == "1":
                    # the other arguments last first (each with the lines computing it), as the front end pushes
                    order = {TY.sub("", t): n for n, t in enumerate(p[5])}
                    groups, cur = [], []
                    for k in rest:
                        cur.append(k)
                        if fn[k][2] == "OPARG":
                            groups.append(cur); cur = []
                    if not cur and len(groups) > 1:
                        groups.sort(key=lambda g: -order.get(TY.sub("", fn[g[-1]][4][0]) if fn[g[-1]][4] else "", -1))
                        rest = [k for g in groups for k in g]
                seq = [fn[k] for k in rest] + cs + [fn[th]]
            else:
                seq = [fn[k] for k in between] + cs
            fn = fn[:lo] + seq + fn[i:]
            i += 1
    # early: a thiscall's `this` loaded from memory is computed after the other arguments and passed as the load
    # itself (OPARG [m]: the front end's order and shape)
    if early and os.environ.get("IL2FIL_THISSINK", "1") == "1":
        tre7 = re.compile(r"(?<![\w?])(t\d+)(?=:)")
        nm7 = lambda toks: set(tre7.findall(" ".join(toks)))
        ndf7 = collections.Counter(TY.sub("", d) for p in fn if p[0] == "I" for d in p[4] if not d.startswith("["))
        nus7 = collections.Counter(n for p in fn if p[0] == "I" for n in nm7(p[5] + [d for d in p[4] if d.startswith("[")]))
        i = 0
        while i < len(fn):
            p = fn[i]
            if not (p[0] == "I" and p[2] == "OPCALL" and p[6].get("thiscall") == "1"):
                i += 1; continue
            ks, k = [], i - 1
            while k >= 0 and fn[k][0] == "I" and fn[k][2] == "OPARG":
                ks.append(k); k -= 1
            if not ks:
                i += 1; continue
            ks.sort()
            tht = TY.sub("", p[5][1]) if len(p[5]) > 1 else None          # `this`: the call's first operand
            th = next((x for x in ks if fn[x][4] and TY.sub("", fn[x][4][0]) == tht), None)
            if th is None:
                i += 1; continue
            q = fn[th]
            if not (len(q[5]) == 1 and re.fullmatch(r"t\d+:[0-9a-f]+", q[5][0])):
                i += 1; continue
            t = TY.sub("", q[5][0])
            j = ks[0] - 1                              # the load right before the argument run
            ld = fn[j] if j >= 0 else ("L",)
            if not (ld[0] == "I" and ld[2] == "OPASSIGN" and len(ld[4]) == 1 and TY.sub("", ld[4][0]) == t
                    and len(ld[5]) == 1 and ld[5][0].startswith("[") and not ld[6].get("s0")
                    and ndf7[t] == 1 and nus7[t] == 1):
                i += 1; continue
            others = [fn[x] for x in ks if x != th]
            reads = nm7(ld[5])
            if any({TY.sub("", d) for d in o[4]} & reads for o in others):
                i += 1; continue
            arg = (q[0], q[1], q[2], q[3], q[4], [ld[5][0]]) + tuple(q[6:])
            seq = [x for x in ks]                          # `this` keeps its place among the arguments
            seq = [arg if x == th else fn[x] for x in ks]
            fn = fn[:j] + seq + fn[i:]
            i = j + len(seq) + 1
    # early: t = [p+k] then p += k is the C++'s p += k; t = *p (a pre-decrement / pre-increment; the scheduler
    # hoisted the read above the step)
    if early and os.environ.get("IL2FIL_PRESTEP", "1") == "1":
        tre4 = re.compile(r"(?<![\w?])(t\d+|_a\d+)(?=:)")
        i = 0
        while i < len(fn):
            p = fn[i]
            m = None
            if p[0] == "I" and p[2] == "OPASSIGN" and len(p[4]) == 1 and len(p[5]) == 1 and not p[6].get("s0"):
                m = re.fullmatch(r"\[(t\d+|_a\d+):([0-9a-f]+)\+(-?\d+)\]:([0-9a-f]+)", p[5][0])
            if not m or int(m.group(3)) == 0 or not re.fullmatch(r"t\d+:[0-9a-f]+", p[4][0]):
                i += 1; continue
            ptr, k, t = m.group(1), int(m.group(3)), TY.sub("", p[4][0])
            j = i + 1
            while j < len(fn) and fn[j][0] == "I":
                q = fn[j]
                dn = {TY.sub("", d) for d in q[4] if not d.startswith("[")}
                if ptr in dn:
                    break
                rd = set(tre4.findall(" ".join(q[5] + q[4])))
                if q[2] in ("OPCALL",) or any(d.startswith("[") or d.startswith("?g") for d in q[4]) or t in rd or ptr in rd:
                    j = len(fn); break
                j += 1
            if j < len(fn) and fn[j][0] == "I":
                q = fn[j]
                st = None
                if q[2] in ("sub", "OPSUB") and len(q[5]) == 2 and TY.sub("", q[5][0]) == ptr and re.fullmatch(r"\d+:[0-9a-f]+", q[5][1]):
                    st = -int(TY.sub("", q[5][1]))
                elif q[2] in ("add", "OPADD") and len(q[5]) == 2 and TY.sub("", q[5][0]) == ptr and re.fullmatch(r"\d+:[0-9a-f]+", q[5][1]):
                    st = int(TY.sub("", q[5][1]))
                if st == k and len(q[4]) == 1 and TY.sub("", q[4][0]) == ptr:
                    ld = (p[0], p[1], p[2], p[3], p[4], ["[%s:%s]:%s" % (ptr, m.group(2), m.group(4))]) + tuple(p[6:])
                    fn = fn[:i] + fn[i + 1:j + 1] + [ld] + fn[j + 1:]
                    continue
            i += 1
    # early: a one-use copy t = x read by the next instruction is x there (the machine's two-address copy,
    # movaps xmm3, xmm2; mulss xmm3, xmm2: the C++ wrote x * x)
    if early and os.environ.get("IL2FIL_COPYFOLD", "1") == "1":
        tre5 = re.compile(r"(?<![\w?])(t\d+)(?=:)")
        cnt_u, cnt_d = collections.Counter(), collections.Counter()
        for p in fn:
            if p[0] == "I":
                for x in p[5] + [d for d in p[4] if d.startswith("[")]:
                    cnt_u.update(tre5.findall(x))
                for d in p[4]:
                    if not d.startswith("["):
                        cnt_d[TY.sub("", d)] += 1
        i = 0
        while i + 1 < len(fn):
            p, q = fn[i], fn[i + 1]
            if p[0] == "I" and q[0] == "I" and p[2] == "OPASSIGN" and len(p[4]) == 1 and len(p[5]) == 1 \
                    and not p[6].get("s0") and re.fullmatch(r"t\d+:[0-9a-f]+", p[4][0]) \
                    and re.fullmatch(r"(t\d+|_a\d+):[0-9a-f]+", p[5][0]) \
                    and TY.search(p[4][0]).group(1) == TY.search(p[5][0]).group(1):
                t, sn = TY.sub("", p[4][0]), TY.sub("", p[5][0])
                j = i + 1                                  # the read, in this block, the source not redefined before it
                while j < len(fn) and fn[j][0] == "I" and not any(t in tre5.findall(x) for x in fn[j][5]) \
                        and sn not in {TY.sub("", d) for d in fn[j][4]} and fn[j][2] not in ("OPCALL", "OPBRANCH"):
                    j += 1
                q = fn[j] if j < len(fn) else ("L",)
                if cnt_d[t] == 1 and cnt_u[t] == 1 and q[0] == "I" and any(t in tre5.findall(x) for x in q[5]) \
                        and "_" + t not in skel.syms \
                        and q[2] not in ("OPCALL", "OPARG", "OPRET"):
                    src = p[5][0]
                    sub = lambda x: x if t not in tre5.findall(x) else \
                        (src if TY.sub("", x) == t else re.sub(r"(?<![\w?])%s:[0-9a-f]+" % t, src, x))
                    fn = fn[:i] + fn[i + 1:j] + [(q[0], q[1], q[2], q[3], q[4], [sub(x) for x in q[5]]) + tuple(q[6:])] \
                        + fn[j + 1:]
                    continue
            i += 1
    # early: t = [m]; if (t cmp k) ...; with t read again only inside the fall-through block is the C++'s
    # if ([m] cmp k) { t = [m]; ... } (the writer reads the field twice; c2 merges the loads later)
    if early and os.environ.get("IL2FIL_CMPRELOAD", "1") == "1":
        tre6 = re.compile(r"(?<![\w?])(t\d+)(?=:)")
        i = 0
        while i + 3 < len(fn):
            p, c, b, l = fn[i:i + 4]
            ok = p[0] == "I" and p[2] == "OPASSIGN" and len(p[4]) == 1 and len(p[5]) == 1 and not p[6].get("s0") \
                and re.fullmatch(r"t\d+:[0-9a-f]+", p[4][0]) and p[5][0].startswith("[") \
                and c[0] == "I" and c[2] == "OPCMP" and b[0] == "I" and b[2] == "OPBRANCH" and l[0] == "L"
            if ok:
                t = TY.sub("", p[4][0])
                ok = TY.sub("", c[5][0]) == t and all(t not in tre6.findall(x) for x in c[5][1:])
            if ok:
                tgt = b[6].get("s0", "")[1:]
                uses = [k for k in range(i + 4, len(fn)) if fn[k][0] == "I"
                        and any(t in tre6.findall(x) for x in fn[k][5] + fn[k][4])]
                labs = [k for k in range(i + 4, len(fn)) if fn[k][0] == "L"]
                end = labs[0] if labs else len(fn)
                defs = [k for k in range(i + 4, len(fn)) if fn[k][0] == "I"
                        and t in {TY.sub("", d) for d in fn[k][4] if not d.startswith("[")}]
                ok = uses and uses[-1] < end and not defs and tgt != l[1]
            if ok:
                cmp2 = (c[0], c[1], c[2], c[3], c[4], [p[5][0]] + c[5][1:]) + tuple(c[6:])
                fn = fn[:i] + [cmp2, b, l, p] + fn[i + 4:]
                i += 4
                continue
            i += 1
    # early: f(g(..), a, b): the outer call's arguments right of g's result are pushed before g is evaluated
    # (right to left), as c2's front end orders them; the lift lists them all at f
    if early and os.environ.get("IL2FIL_NESTARGS", "1") == "1":
        i = 0
        while i < len(fn):
            p = fn[i]
            if not (p[0] == "I" and p[2] == "OPCALL" and p[6].get("nested") == "1" and len(p[4]) == 1):
                i += 1; continue
            r = TY.sub("", p[4][0])
            j = i + 1
            while j < len(fn) and fn[j][0] == "I" and fn[j][2] != "OPCALL":
                j += 1
            if j >= len(fn) or fn[j][0] != "I":
                i += 1; continue
            q = fn[j]
            grp = [k for k in range(i + 1, j) if fn[k][2] == "OPARG"]
            # the outer call's arguments in its operand order (first argument first)
            argt = [TY.sub("", x) for x in q[5][1:]]
            src_of = {TY.sub("", fn[k][4][0]): k for k in grp if fn[k][4]}
            pos = next((n for n, a in enumerate(argt) if a in src_of and TY.sub("", fn[src_of[a]][5][0]) == r), None)
            right = [src_of[a] for a in argt[pos + 1:] if a in src_of] if pos is not None else []
            if not right or any(not re.fullmatch(r"(-?\d+|_a\d+|t\d+|\?\S+)(:[0-9a-f]+)?", fn[k][5][0]) for k in right):
                i += 1; continue
            st = i                                         # the inner call's argument group (and its target chain)
            while st - 1 >= 0 and fn[st - 1][0] == "I" and fn[st - 1][1] == p[1] and fn[st - 1][2] != "OPCALL":
                st -= 1
            # the moved values must not be computed inside the inner group
            defs_in = {TY.sub("", d) for k in range(st, j) for d in fn[k][4] if not d.startswith("[")}
            if any(TY.sub("", fn[k][5][0]) in defs_in for k in right):
                i += 1; continue
            mv = [fn[k] for k in reversed(right)]          # last argument first
            rest = [fn[k] for k in range(st, j) if k not in right]
            fn = fn[:st] + mv + rest + fn[j:]
            i = j + 1
    # early: t = [m1]; [m2] = t with t used only there is the C++'s *p = *q (one assignment, memory to memory)
    if early and os.environ.get("IL2FIL_MEMCOPY", "1") == "1":
        tre8 = re.compile(r"(?<![\w?])(t\d+)(?=:)")
        cu8 = collections.Counter(n for p in fn if p[0] == "I" for x in p[5] + [d for d in p[4] if d.startswith("[")]
                                  for n in tre8.findall(x))
        i = 0
        while i + 1 < len(fn):
            p, q = fn[i], fn[i + 1]
            if p[0] == "I" and q[0] == "I" and p[2] == "OPASSIGN" and q[2] == "OPASSIGN" and len(p[4]) == 1 \
                    and len(p[5]) == 1 and len(q[4]) == 1 and len(q[5]) == 1 and not p[6].get("s0") \
                    and not q[6].get("s0") and re.fullmatch(r"t\d+:[0-9a-f]+", p[4][0]) \
                    and p[5][0].startswith("[") and q[4][0].startswith("[") and q[5][0] == p[4][0] \
                    and TY.search(p[5][0]).group(1) == TY.search(q[4][0]).group(1) == TY.search(p[4][0]).group(1):
                t = TY.sub("", p[4][0])
                if cu8[t] == 1 and "_" + t not in skel.syms:
                    fn = fn[:i] + [(q[0], q[1], q[2], q[3], q[4], [p[5][0]]) + tuple(q[6:])] + fn[i + 2:]
                    continue
            i += 1
    # early: x << k used only as an address part is x * 2^k (the C++ indexed an array; the shift is c2's choice)
    if early and os.environ.get("IL2FIL_SHLMUL", "1") == "1":
        tre3 = re.compile(r"(?<![\w?])(t\d+)(?=:)")
        def addr_only(t):
            uses = [(p, x) for p in fn if p[0] == "I" for x in p[5] + [d for d in p[4] if d.startswith("[")]
                    if t in tre3.findall(x)]
            return uses and all(x.startswith("[") or p[2] in ("OPADD", "add") for p, x in uses)
        fn = [(p[0], p[1], "OPMUL", p[3], p[4], [p[5][0], "%d:%s" % (1 << int(TY.sub("", p[5][1])), TY.search(p[5][1]).group(1))]) + tuple(p[6:])
              if p[0] == "I" and p[2] in ("shl", "OPSHL") and len(p[5]) == 2 and len(p[4]) == 1
              and re.fullmatch(r"\d+:[0-9a-f]+", p[5][1]) and 0 < int(TY.sub("", p[5][1])) < 31
              and re.fullmatch(r"t\d+:[0-9a-f]+", p[4][0]) and addr_only(TY.sub("", p[4][0])) else p for p in fn]
    # early: a load used once, by the next instruction, is that instruction's memory operand (the front end's trees)
    if early and os.environ.get("IL2FIL_LDFOLD", "0") == "1":
        tre2 = re.compile(r"(?<![\w?])(t\d+)(?=:)")
        nus2 = collections.Counter(n for p in fn if p[0] == "I"
                                   for n in tre2.findall(" ".join(p[5] + [d for d in p[4] if d.startswith("[")])))
        ndf2 = collections.Counter(TY.sub("", d) for p in fn if p[0] == "I" for d in p[4] if not d.startswith("["))
        FOLDOPS = ("OPADD", "OPSUB", "OPAND", "OPOR", "OPXOR", "OPCMP", "OPCALL", "OPARG", "add", "sub", "and", "or", "xor")
        out2, skip = [], set()
        for i, p in enumerate(fn):
            if i in skip:
                continue
            q = fn[i + 1] if i + 1 < len(fn) else None
            if (p[0] == "I" and p[2] == "OPASSIGN" and len(p[4]) == 1 and len(p[5]) == 1 and not p[6].get("s0")
                    and p[5][0].startswith("[") and re.fullmatch(r"t\d+:[0-9a-f]+", p[4][0])
                    and q is not None and q[0] == "I" and q[2] in FOLDOPS):
                t = TY.sub("", p[4][0])
                pos = [k for k, x in enumerate(q[5]) if x == p[4][0]]
                if ndf2[t] == 1 and nus2[t] == 1 and len(pos) == 1 and not any(t in d for d in q[4]) \
                        and not (q[2] == "OPCALL" and pos[0] != 0) and q[5][pos[0]].split(":")[-1] == p[5][0].split(":")[-1]:
                    s5 = list(q[5]); s5[pos[0]] = p[5][0]
                    out2.append(q[:5] + (s5,) + tuple(q[6:])); skip.add(i + 1)
                    continue
            out2.append(p)
        fn = out2
    # early: a temp copied from a parameter in the entry block, the parameter read nowhere else: the parameter itself
    # (the source worked on the parameter; the lift's copy is the register it was loaded into)
    if early and os.environ.get("IL2FIL_PCOAL", "1") == "1":
        srcs_all = collections.Counter(TY.sub("", x) for p in fn if p[0] == "I" for x in p[5])
        srcs_all.update(re.findall(r"(?<![\w?])(_a\d+)(?=:)", " ".join(d for p in fn if p[0] == "I" for d in p[4] if d.startswith("["))))
        amp2 = {TY.sub("", t) for p in fn if p[0] == "I" for i, t in enumerate(p[5]) if p[6].get("s%d" % i) == "&"}
        ndt = collections.Counter(TY.sub("", d) for p in fn if p[0] == "I" for d in p[4] if not d.startswith("["))
        wfrom = collections.defaultdict(set)              # a parameter's writes: from which sources
        for p in fn:
            if p[0] == "I":
                for d in p[4]:
                    if re.fullmatch(r"_a\d+", TY.sub("", d)):
                        wfrom[TY.sub("", d)].add(TY.sub("", p[5][0]) if p[2] == "OPASSIGN" and len(p[5]) == 1 else "?")
        ren, seen_w = {}, set()
        for p in fn:
            if p[0] != "I":
                break                                     # the entry block only
            if p[2] in ("OPCALL",):
                pass
            if (p[2] == "OPASSIGN" and len(p[4]) == 1 and len(p[5]) == 1 and not p[6].get("s0")):
                t, a = TY.sub("", p[4][0]), TY.sub("", p[5][0])
                # the parameter read only here, or the temp never changed and the parameter only written back from it
                if re.fullmatch(r"t\d+", t) and re.fullmatch(r"_a\d+", a) and t not in seen_w \
                        and (srcs_all[a] == 1 or (ndt[t] == 1 and wfrom[a] <= {t})) \
                        and a not in amp2 and t not in amp2 and "_" + t not in skel.syms and a not in ren.values() \
                        and "_p" + a[1:] not in skel.syms \
                        and TY.search(p[4][0]) and TY.search(p[5][0]) \
                        and TY.search(p[4][0]).group(0) == TY.search(p[5][0]).group(0):
                    ren[t] = a
            seen_w |= {TY.sub("", d) for d in p[4]}
        if ren:
            rp = lambda tok: re.sub(r"(?<![\w?])(t\d+)(?=:)", lambda m: ren.get(m.group(1), m.group(1)), tok)
            fn2 = []
            for p in fn:
                if p[0] == "I":
                    p = (p[0], p[1], p[2], p[3], [rp(t) for t in p[4]], [rp(t) for t in p[5]]) + tuple(p[6:])
                    if p[2] == "OPASSIGN" and len(p[4]) == 1 and len(p[5]) == 1 and TY.sub("", p[4][0]) == TY.sub("", p[5][0]) \
                            and not p[6].get("s0"):
                        continue                          # a = a
                fn2.append(p)
            fn = fn2
    # early: a temp copied from a never-written parameter anywhere, with no read of the parameter reachable from the
    # copy and the temp's whole life after it: the parameter itself (the C++ steps the parameter: a12 += 24)
    if early and os.environ.get("IL2FIL_PCOAL2", "1") == "1" and not any(p[0] == "I" and p[2] == "OPSWITCH" for p in fn):
        tre9 = re.compile(r"(?<![\w?])(t\d+|_a\d+)(?=:)")
        labix = {p[1]: i for i, p in enumerate(fn) if p[0] == "L"}

        def succ(i):
            p = fn[i]
            if p[0] == "I" and p[2] == "OPRET":
                return []
            if p[0] == "I" and p[2] in ("OPGOTO", "jmp"):
                return [labix[p[6]["s0"][1:]]] if p[6].get("s0", "")[1:] in labix else []
            out = [i + 1] if i + 1 < len(fn) else []
            if p[0] == "I" and p[2] == "OPBRANCH" and p[6].get("s0", "")[1:] in labix:
                out.append(labix[p[6]["s0"][1:]])
            return out

        def reach(i0):
            seen, st = set(), list(succ(i0))
            while st:
                k = st.pop()
                if k in seen:
                    continue
                seen.add(k); st.extend(succ(k))
            return seen
        amp9 = {TY.sub("", t) for p in fn if p[0] == "I" for i, t in enumerate(p[5]) if p[6].get("s%d" % i) == "&"}
        rd = collections.defaultdict(set); wr = collections.defaultdict(set)
        for i, p in enumerate(fn):
            if p[0] == "I":
                for x in p[5] + [d for d in p[4] if d.startswith("[")]:
                    for n in tre9.findall(x):
                        rd[n].add(i)
                for d in p[4]:
                    if not d.startswith("["):
                        wr[TY.sub("", d)].add(i)
        ren = {}
        for i, p in enumerate(fn):
            if not (p[0] == "I" and p[2] == "OPASSIGN" and len(p[4]) == 1 and len(p[5]) == 1 and not p[6].get("s0")):
                continue
            t, a = TY.sub("", p[4][0]), TY.sub("", p[5][0])
            if not (re.fullmatch(r"t\d+", t) and re.fullmatch(r"_a\d+", a)) or wr[a] or a in amp9 or t in amp9 \
                    or "_" + t in skel.syms or "_p" + a[1:] in skel.syms \
                    or a in ren.values() or t in ren or TY.search(p[4][0]).group(0) != TY.search(p[5][0]).group(0):
                continue
            r = reach(i)
            if (rd[a] - {i}) & (r | {i}) - {i}:
                continue                              # the parameter is read again after the copy
            if not ((wr[t] - {i}) <= r and rd[t] <= r):
                continue                              # the temp lives outside the copy's reach
            if i in r:                                # (the copy in a loop: the parameter would be re-read)
                continue
            ren[t] = a
        if ren:
            rp9 = lambda tok: re.sub(r"(?<![\w?])(t\d+)(?=:)", lambda m: ren.get(m.group(1), m.group(1)), tok)
            fn2 = []
            for p in fn:
                if p[0] == "I":
                    p = (p[0], p[1], p[2], p[3], [rp9(t) for t in p[4]], [rp9(t) for t in p[5]]) + tuple(p[6:])
                    if p[2] == "OPASSIGN" and len(p[4]) == 1 and len(p[5]) == 1 and TY.sub("", p[4][0]) == TY.sub("", p[5][0]) \
                            and not p[6].get("s0"):
                        continue
                fn2.append(p)
            fn = fn2
    # early: a temp set once to a parameter never written: the parameter at each use (the front end's own copy
    # propagation; through the copy c2 reloads the parameter late, after a store it was read before)
    if early and os.environ.get("IL2FIL_PCOPY", "1") == "1":
        written = {TY.sub("", d) for p in fn if p[0] == "I" for d in p[4]}
        amp = {TY.sub("", t) for p in fn if p[0] == "I" for i, t in enumerate(p[5]) if p[6].get("s%d" % i) == "&"}
        pdef = {}
        for p in fn:
            if (p[0] == "I" and p[2] == "OPASSIGN" and len(p[4]) == 1 and len(p[5]) == 1 and not p[6].get("s0")
                    and re.fullmatch(r"t\d+", TY.sub("", p[4][0])) and re.fullmatch(r"_a\d+|_this", TY.sub("", p[5][0]))
                    and TY.search(p[4][0]) and TY.search(p[5][0])
                    and TY.search(p[4][0]).group(0) == TY.search(p[5][0]).group(0)):
                pdef[TY.sub("", p[4][0])] = TY.sub("", p[5][0])
        pdef = {k: v for k, v in pdef.items() if nd0[k] == 1 and v not in written and v not in amp
                and not (os.environ.get("IL2FIL_PCOPYVAR", "1") == "1" and "_" + k in skel.syms)}
        if pdef:
            rp = lambda tok: re.sub(r"(?<![\w?])(t\d+)(?=:)", lambda m: pdef.get(m.group(1), m.group(1)), tok)
            fn = [p if p[0] != "I" else (p[0], p[1], p[2], p[3], [rp(t) if t.startswith("[") else t for t in p[4]],
                                         [rp(t) for t in p[5]], p[6])
                  for p in fn if not (p[0] == "I" and p[2] == "OPASSIGN" and len(p[4]) == 1
                                      and TY.sub("", p[4][0]) in pdef)]
    # early: a temp set once to a global, read only before the next call, store or label: the global at each use
    # (the source read the global each time; the copy is the optimizer's)
    if early and os.environ.get("IL2FIL_GCOPY", "1") == "1":
        ndg = collections.Counter(TY.sub("", d) for p in fn if p[0] == "I" for d in p[4])
        gdef = {}
        for i, p in enumerate(fn):
            if not (p[0] == "I" and p[2] == "OPASSIGN" and len(p[4]) == 1 and len(p[5]) == 1 and not p[6].get("s0")):
                continue
            t, g = TY.sub("", p[4][0]), TY.sub("", p[5][0])
            if not (re.fullmatch(r"t\d+", t) and g.startswith("?g_") and ndg[t] == 1 and TY.search(p[4][0])
                    and TY.search(p[5][0]) and TY.search(p[4][0]).group(0) == TY.search(p[5][0]).group(0)):
                continue
            use = re.compile(r"(?<![\w?])%s(?=:)" % t)
            last = max((j for j in range(i + 1, len(fn)) if fn[j][0] == "I" and
                        any(use.search(x) for x in fn[j][5] + [d for d in fn[j][4] if d.startswith("[")])), default=None)
            if last is None:
                continue
            ok = True
            for j in range(i + 1, last + 1):
                q = fn[j]
                if q[0] != "I" or (q[2] == "OPCALL" and j < last) or \
                        any(d.startswith("[") or d.startswith("?g") for d in q[4]) and j < last:
                    ok = False; break
            if ok:
                gdef[t] = g
        if gdef:
            rp = lambda tok: re.sub(r"(?<![\w?])(t\d+)(?=:)", lambda m: gdef.get(m.group(1), m.group(1)), tok)
            fn = [p if p[0] != "I" else (p[0], p[1], p[2], p[3], [rp(t) if t.startswith("[") else t for t in p[4]],
                                         [rp(t) for t in p[5]], p[6])
                  for p in fn if not (p[0] == "I" and p[2] == "OPASSIGN" and len(p[4]) == 1
                                      and TY.sub("", p[4][0]) in gdef)]
    # a temp that holds a symbol's address, read as [t] / [t+0]: the symbol itself (c2 never builds that address)
    adef, ndef = {}, collections.Counter()
    for p in fn:
        if p[0] == "I":
            for d in p[4]:
                ndef[TY.sub("", d)] += 1
            if p[2] == "OPASSIGN" and len(p[4]) == 1 and len(p[5]) == 1:
                src = TY.sub("", p[5][0])
                if p[6].get("s0") == "&" or src.startswith("?ga_"):
                    adef[TY.sub("", p[4][0])] = src if p[6].get("s0") == "&" else "?g_" + src[4:]
    adef = {t: v for t, v in adef.items() if ndef[t] == 1}

    addressed = {TY.sub("", t) for p in fn if p[0] == "I" for i, t in enumerate(p[5]) if p[6].get("s%d" % i) == "&"}

    def fwd(tok):
        m = re.fullmatch(r"\[(t\d+):[0-9a-f]+(?:\+0)?\]:([0-9a-f]+)", tok)
        if m and m.group(1) in adef:
            return adef[m.group(1)] + ":" + m.group(2)
        return tok
    fn = [(p[0], p[1], p[2], p[3], [fwd(t) for t in p[4]], [fwd(t) for t in p[5]], p[6]) if p[0] == "I" else p
          for p in fn]
    out = [] if early else [("P", "-", "OPPROLOGEND", "0")]
    nblk = (len(skel.prag.get("%x" % _opnum("OPBLKSTART"), [])), len(skel.prag.get("%x" % _opnum("OPBLKEND"), []))) \
        if early and os.environ.get("IL2FIL_BLK", "1") == "1" else (0, 0)
    out += [("P", "-", "OPBLKSTART", "0")] * nblk[0]   # the scopes of the locals (without them c2 takes a store to an
                                                       # address-taken local for dead)
    exit_lab = "fexit"
    ni = 0
    views_ = {}                                   # a narrow setcc result -> the 32-bit temp it is a view of
    VIEW_OFF.clear()
    fn2, last_sw = [], None                       # a switch's C lines (low, high, label): its sw= note
    for p in fn:
        if p[0] == "I" and p[2] == "OPSWITCH" and not p[6].get("sw") and os.environ.get("IL2FIL_SWC", "1") == "1":
            last_sw = len(fn2)
        elif p[0] == "C" and last_sw is not None:
            q = fn2[last_sw]; nd_ = dict(q[6])
            nd_["sw"] = ",".join(x for x in [nd_.get("sw", "")] + ["%d:%s" % (v, p[4]) for v in range(p[2], p[3] + 1)] if x)
            fn2[last_sw] = q[:6] + (nd_,)
            continue
        elif p[0] != "C":
            last_sw = None if p[0] == "I" else last_sw
        fn2.append(p)
    fn = fn2
    body = [p for p in fn if p[0] in ("I", "L")]
    for k, p in enumerate(body):
        if p[0] == "L":
            out.append(p); continue
        _, addr, op, line, dsts, srcs, nd = p
        nd = dict(nd)

        def mp(tok, side, i):
            m = TY.search(tok); ty = tok[m.start():] if m else ""
            b = tok[:m.start()] if m else tok
            if side == 1 and op in ("OPARG", "OPASSIGN") and ty[1:2] in ("e", "5") and ty[-1] == "4" and \
                    re.fullmatch(r"-?\d+(\.\d*)?", b) and dsts and TY.search(dsts[0]) and \
                    TY.search(dsts[0]).group(0)[1:2] in "12":
                import struct                          # a float literal moved as an int: its bits
                return "%d%s" % (struct.unpack("<i", struct.pack("<f", float(b)))[0], TY.search(dsts[0]).group(0))
            if b.startswith("["):
                inner = b[1:-1].split("+")
                inner = [skel_name(skel, t.split(":")[0])[0] + (":" + t.split(":", 1)[1] if ":" in t else "")
                         if not re.fullmatch(r"-?\d+", t) and t else t for t in inner]
                return "[" + "+".join(inner) + "]" + ty
            if re.fullmatch(r"-?\d+", b):
                return tok
            if nd.get("%s%d" % ("ds"[side], i)) == "&" and re.match(r"^_l\d+$", b):
                fs = frame_slot(skel, b, True)
                if fs:
                    return fs + ty
            if ty[1:2] == "6" and re.match(r"^_l\d+$", b) and frame_slot(skel, b, True):   # a block: the variable itself
                return frame_slot(skel, b, True) + ty
            if b in views_:
                return "%s~%s%s" % (b, views_[b], ty)
            nm, addr_ = skel_name(skel, b)
            if addr_:
                nd["%s%d" % ("ds"[side], i)] = "&"
            if nm == b and re.match(r"^\?g_([0-9a-fA-F]{8})@", b) and CONSTVAL and ty[1:2] in ("e", "5") and \
                    side == 1 and op in ("OPARG", "OPASSIGN") and dsts and TY.search(dsts[0]) and \
                    TY.search(dsts[0]).group(0)[1:2] in "12" and ty[-1] == "4":
                v = CONSTVAL(int(b[3:11], 16), int(ty[1:], 16))   # a float's bits moved as an int (push [g]):
                if v is not None:                                   # the integer constant
                    import struct
                    return "%d%s" % (struct.unpack("<i", struct.pack("<f", v))[0], TY.search(dsts[0]).group(0))
            if nm == b and re.match(r"^\?g_([0-9a-fA-F]{8})@", b) and CONSTVAL and ty[1:2] in ("e", "5"):
                v = CONSTVAL(int(b[3:11], 16), int(ty[1:], 16))   # a float constant the writer folded
                if v is not None:
                    nd["%s%d" % ("ds"[side], i)] = repr(v)
                    return "fconst" + ty
            if nm == b and b not in skel.syms and re.match(r"^_[al]\d+$", b) and sub_slot(skel, b) and (
                    b.startswith("_a") or b in addressed) and nd.get("%s%d" % ("ds"[side], i)) != "&":
                base, off = sub_slot(skel, b)
                views_[b] = base
                VIEW_OFF[b] = off
                return "%s~%s%s" % (b, base, ty)
            if nm == b and b not in skel.syms and ((b.startswith("?") and not b.startswith(("?FUN_", "?__lift_"))) or re.match(r"^_a\d+$", b) or
                                                   (re.match(r"^_l\d+$", b) and b in addressed)):
                raise KeyError("no skeleton symbol for " + b)
            return nm + ty
        dsts = [mp(t, 0, i) for i, t in enumerate(dsts)]
        srcs = [mp(t, 1, i) for i, t in enumerate(srcs)]
        if op == "OPMOD":                        # lift2il's remainder: c2's OPREM
            op = "OPREM"
        if op == "OPSELECT" and dsts and len(srcs) == 4:   # cmov: d = cc(a, b) ? x : y
            tc = "tsl%s:9000" % addr
            out.append(("I", addr, "OPCMP", line, [tc], srcs[:2], {}))
            out.append(("I", addr, "OPQUESTION", line, dsts, [tc] + srcs[2:], {"cc": nd.get("cc", "e")}))
            continue
        if op == "OPSETCC" and dsts and len(srcs) == 2:   # lift2il's setcc: a compare and a select of 1 / 0
            tc = "tsc%s:9000" % addr
            ty = TY.search(dsts[0]).group(0) if TY.search(dsts[0]) else ":1004"
            cc = nd.get("cc", "e")
            out.append(("I", addr, "OPCMP", line, [tc], srcs, {}))
            one, zero = ("0", "1") if nd.get("neg") == "1" else ("1", "0")
            NEGCC = {"e": "ne", "ne": "e", "l": "ge", "ge": "l", "g": "le", "le": "g", "b": "ae", "ae": "b",
                     "a": "be", "be": "a", "s": "ns", "ns": "s", "p": "np", "np": "p", "o": "no", "no": "o"}
            if nd.get("neg") == "1" and cc in NEGCC and os.environ.get("IL2FIL_QNEG", "1") == "1":
                cc, one, zero = NEGCC[cc], "1", "0"         # c2's front end: cc ? 1 : 0, the condition negated
            dn = TY.sub("", dsts[0])
            if ty[1:2] in "12" and int(ty[2:], 16) < 4 and re.fullmatch(r"t\d+", dn):
                # c2 computes a compare's 0 / 1 in 32 bits and reads the narrow result as a view of it
                wide = "tq%s" % addr
                views_[dn] = wide
                out.append(("I", addr, "OPQUESTION", line, [wide + ":1004"], [tc, one + ":1004", zero + ":1004"], {"cc": cc}))
            else:
                out.append(("I", addr, "OPQUESTION", line, dsts, [tc, one + ty, zero + ty], {"cc": cc}))
            continue
        if early and op == "lea" and dsts and srcs:      # no lea before AddrModes
            for q, (o2, d2, s2) in enumerate(lea_ops(dsts[0], srcs[0], addr)):
                out.append(("I", addr, o2, line, d2, s2, {}))
            continue
        if op in MACH and (early or not (dsts and srcs and dsts[0] == srcs[0])):   # three-address: the IL op (Opeq makes
            il_op, cls = MACH[op]                                          # the two-address machine form itself)
            if cls:                                                        # OPSHR: signedness is in the types
                retype = lambda t: re.sub(r":([0-9a-f])([0-9a-f]{3})$", lambda m: ":%s%s" % (cls, m.group(2)), t) \
                    if not t.startswith("[") and TY.search(t) and TY.search(t).group(1)[0] in "12" else t
                dsts = [retype(t) for t in dsts]
                srcs = [retype(srcs[0])] + srcs[1:]
            op = il_op
        if op == "OPCALL":
            tgt = nd.get("s0")
            if tgt:
                nd["s0"] = skel_name(skel, tgt)[0]
                if nd["s0"] in skel.syms and "h%d" % skel.syms[nd["s0"]] in skel.post219:
                    nd["post219"] = "1"
            if tgt and nd["s0"] not in skel.syms and ni < len(skel.intrins):   # the writer made it an intrinsic
                ond = nd                                   # (the operands' notes: a folded constant's value)
                nd = {"intrin": str(skel.intrins[ni]), "iext": ",".join(skel.intrext[ni])}; ni += 1
                mz = re.match(r"^\?__lift_newsz(\d+)@", tgt)
                if mz and len(srcs) == 2:              # new T[n]: c2's sized-new intrinsic takes (n, sizeof T, OPMUL)
                    srcs = [srcs[0], TY.sub("", srcs[1]) + ":2004", "%s:2004" % mz.group(1),
                            "%d:1004" % _opnum("OPMUL")]
                if os.environ.get("IL2FIL_INTRARGS", "1") == "1" and re.match(r"^\?__lift_x(add|chg)@", tgt or ""):
                    nds, nss = skel.intrshape[ni - 1]
                    # the writer spelled xadd(p, 1) / xadd(p, -1) with an unused result as _InterlockedIncrement /
                    # _InterlockedDecrement: one operand, no result
                    def cval(tok, depth=0):            # a constant, through argument temps and copies
                        if re.fullmatch(r"-?\d+:[0-9a-f]+", tok):
                            return int(tok.split(":")[0]), None
                        nm_ = TY.sub("", tok)
                        for k_ in range(len(out) - 1, -1, -1):
                            q = out[k_]
                            if q[0] == "I" and q[4] and TY.sub("", q[4][0]) == nm_ and q[2] in ("OPARG", "OPASSIGN") \
                                    and len(q[5]) == 1 and depth < 3:
                                v_, _ = cval(q[5][0], depth + 1)
                                return v_, (k_ if q[2] == "OPARG" else None)
                        return None, None
                    if nds == 0 and nss == 1 and len(srcs) == 3:
                        v_, k_ = cval(srcs[2])
                        if v_ in (1, -1):
                            if k_ is not None:
                                del out[k_]
                            srcs = srcs[:2]; dsts = []
                pz = [] if early or not skel.intrpas[ni - 1] else ["pas%s:8000" % int(pas, 16)]
                #    (as the skeleton's: a points-at operand where c2's has none faults in gen_intrin)
                args = []
                for j3, a3 in enumerate(srcs[1:]):         # an intrinsic's operands are OPARG temps, as a call's
                    m3 = TY.search(a3)
                    ta = "tia%s_%d%s" % (addr, j3, m3.group(0) if m3 else ":1004")
                    if TY.sub("", a3) in {TY.sub("", q[4][0]) for q in out if q[0] == "I" and q[2] == "OPARG" and q[4]}:
                        args.append(a3); continue            # already an argument temp
                    args.append(ta)
                for j3, (ta, a3) in reversed(list(enumerate(zip(args, srcs[1:])))):
                    note = ond.get("s%d" % (j3 + 1))
                    if ta != a3:
                        out.append(("I", addr, "OPARG", line, [ta], [a3], {"s0": note} if note else {}))
                    elif note:
                        nd["s%d" % j3] = note
                out.append(("I", addr, "OPINTRINSIC", line, dsts + pz, args + pz, nd))
                continue
            if tgt and nd["s0"] not in skel.syms:
                raise KeyError("no skeleton symbol for callee " + tgt)
            if not early:                        # the points-at sets come with ItfBuildInterference
                dsts = dsts + ["pas%s:8000" % int(pas, 16)]
                srcs = srcs + ["pas%s:8000" % int(pas, 16)]
        if op == "OPRET":
            if srcs:
                out.append(("I", addr, "OPRET", line, [], srcs, {}))
            last = all(q[0] == "L" for q in body[k + 1:])
            if not last or early:
                out.append(("I", addr, "OPGOTO", line, [], ["s0:0"], {"s0": "L" + exit_lab}))
            continue
        out.append(("I", addr, op, line, dsts, srcs, nd))
        if op == "OPCALL" and nd.get("post219"):
            out.append(("I", addr, "OPINTRINSIC", line, [], [], {"intrin": str(0x219), "iext": "219,0,0,0"}))
    out.append(("L", exit_lab))
    out += [("P", "-", "OPBLKEND", "0")] * nblk[1]
    if not early:
        out.append(("P", "-", "OPEPILOGSTART", "0"))
    # unsigned conditions: the front end keeps l / g / le / ge and puts the unsignedness in the compare's types
    UNS = {"b": "l", "a": "g", "be": "le", "ae": "ge"}
    seti = {}
    for j, p in enumerate(out):
        if p[0] != "I":
            continue
        if p[2] == "OPCMP" and p[4]:
            seti[TY.sub("", p[4][0])] = j
        cc = p[6].get("cc")
        if p[2] in ("OPBRANCH", "OPQUESTION") and cc in UNS:
            cond = next((TY.sub("", t) for t in p[5] if TY.search(t) and TY.search(t).group(1).startswith("9")), None)
            k2 = seti.get(cond)
            if k2 is not None:
                q = out[k2]
                to2 = lambda t: re.sub(r":1([0-9a-f]{3})$", r":2\1", t)
                out[k2] = (q[0], q[1], q[2], q[3], q[4], [to2(t) for t in q[5]], q[6])
                nd2 = dict(p[6]); nd2["cc"] = UNS[cc]
                out[j] = (p[0], p[1], p[2], p[3], p[4], p[5], nd2)
    # a float compare's g / ge (ja / jae after comiss: false when unordered) is c2's 0x100 form; its plain g / ge is
    # true when unordered (it lowers to jb / jbe with the operands swapped)
    if os.environ.get("IL2FIL_FORD", "1") == "1":
        for j, p in enumerate(out):
            if p[0] == "I" and p[2] in ("OPBRANCH", "OPQUESTION") and p[6].get("cc") in ("g", "ge"):
                cond = next((TY.sub("", t) for t in p[5] if TY.search(t) and TY.search(t).group(1).startswith("9")), None)
                k2 = seti.get(cond)
                if k2 is not None and any(TY.search(t) and TY.search(t).group(1)[0] in "5ef" for t in out[k2][5]):
                    nd2 = dict(p[6]); nd2["cc"] = "o" + nd2["cc"]
                    out[j] = (p[0], p[1], p[2], p[3], p[4], p[5], nd2)
    # before the optimizer, a memory operand's address is computed into a temp first (`t = p + 72; [t]`):
    # c2's address-mode pass folds it back later, as it does for the front end's IL
    if early:
        res4, na = [], [0]

        def addr_of(p, tok):
            m = re.fullmatch(r"\[(.*)\](:[0-9a-f]+)", tok)
            if not m:
                return tok
            parts = [x for x in m.group(1).split("+") if x != ""]
            disp, base, idx, sc = 0, None, None, 1
            for x in parts:
                if re.fullmatch(r"-?\d+", x):
                    disp += int(x)
                elif "*" in x:
                    idx, sc = x.split("*")[0], int(x.split("*")[1])
                elif base is None:
                    base = x
                else:
                    idx = x
            if base is None or (disp == 0 and idx is None) or not TY.search(base):
                return tok
            cur = base
            if idx is not None:
                if sc > 1:
                    na[0] += 1; tm = "tad%s_%d:1004" % (p[1], na[0])
                    res4.append(("I", p[1], "OPMUL", p[3], [tm], [idx, "%d:1004" % sc], {}))
                    idx = tm
                na[0] += 1; tb = "tad%s_%d:1004" % (p[1], na[0])
                res4.append(("I", p[1], "OPADD", p[3], [tb], [cur, idx], {}))
                cur = tb
            if disp:
                na[0] += 1; tb = "tad%s_%d:1004" % (p[1], na[0])
                res4.append(("I", p[1], "OPADD", p[3], [tb], [cur, "%d:1004" % disp], {}))
                cur = tb
            return "[%s+0]%s" % (cur, m.group(2))
        for p in out:
            if p[0] == "I" and p[2] not in ("lea",):
                p = (p[0], p[1], p[2], p[3], [addr_of(p, t) for t in p[4]], [addr_of(p, t) for t in p[5]], p[6])
            res4.append(p)
        out = res4
        if os.environ.get("IL2FIL_VCALL", "1") == "1":
            # a virtual call as the front end has it: t = [this]; a = t + k; f = [a]; call f  ->  a = [this] + k;
            # call [a]  (the vtable load is the add's operand, the slot load the call's)
            tr = re.compile(r"(?<![\w?])(t\w+?)(?=:)")
            use = collections.Counter(n for q in out if q[0] == "I" for x in q[5] + [d for d in q[4] if d.startswith("[")]
                                      for n in tr.findall(x))
            dix = {}
            for j, q in enumerate(out):
                if q[0] == "I" and len(q[4]) == 1 and not q[4][0].startswith("["):
                    dix.setdefault(TY.sub("", q[4][0]), []).append(j)
            one = lambda t: len(dix.get(t, [])) == 1 and use[t] == 1
            drop = set()
            for j, q in enumerate(out):
                if not (q[0] == "I" and q[2] == "OPCALL" and q[5] and re.fullmatch(r"t\w+:[0-9a-f]+", q[5][0])):
                    continue
                f = TY.sub("", q[5][0])
                if not one(f):
                    continue
                c_ = out[dix[f][0]]
                mm = re.fullmatch(r"\[(t\w+?):([0-9a-f]+)\+0\]:([0-9a-f]+)", c_[5][0]) if c_[2] == "OPASSIGN" and len(c_[5]) == 1 else None
                if not mm or not one(mm.group(1)):
                    continue
                a = mm.group(1)
                b_ = out[dix[a][0]]
                if not (b_[2] == "OPADD" and len(b_[5]) == 2 and re.fullmatch(r"t\w+?:[0-9a-f]+", b_[5][0])
                        and re.fullmatch(r"-?\d+:[0-9a-f]+", b_[5][1])):
                    continue
                v = TY.sub("", b_[5][0])
                if not one(v):
                    continue
                a_ = out[dix[v][0]]
                if not (a_[2] == "OPASSIGN" and len(a_[5]) == 1 and a_[5][0].startswith("[") and not a_[6].get("s0")):
                    continue
                if not (dix[v][0] < dix[a][0] < dix[f][0] < j):
                    continue
                # nothing between the vtable load and the add may store
                if any(out[k][0] == "I" and (any(d.startswith("[") for d in out[k][4]) or out[k][2] == "OPCALL")
                       for k in range(dix[v][0] + 1, dix[a][0])):
                    continue
                out[dix[a][0]] = (b_[0], b_[1], b_[2], b_[3], b_[4], [a_[5][0], b_[5][1]], b_[6])
                out[j] = (q[0], q[1], q[2], q[3], q[4], [c_[5][0]] + q[5][1:], q[6])
                drop |= {dix[v][0], dix[f][0]}
            if drop:
                out = [q for k, q in enumerate(out) if k not in drop]
    # before the optimizer, a compare of narrow values compares them widened to int (C's promotions)
    if early:
        res3 = []
        for p in out:
            if p[0] == "I" and p[2] == "OPCMP" and len(p[5]) == 2:
                srcs2 = []
                for j2, t in enumerate(p[5]):
                    m = TY.search(t)
                    if m and m.group(1)[0] in "12" and int(m.group(1)[1:], 16) < 4:
                        if re.fullmatch(r"-?\d+", t[:m.start()]):
                            srcs2.append(t[:m.start()] + ":1004")
                            continue
                        tv = "tcv%s_%d_%d:1004" % (p[1], len(res3), j2)
                        res3.append(("I", p[1], "OPCONVERT", p[3], [tv], [t], {}))
                        srcs2.append(tv)
                    else:
                        srcs2.append(t)
                if os.environ.get("IL2FIL_CMPCONST", "0") == "1":
                    for j2, t in enumerate(srcs2):
                        m = TY.search(t)
                        if m and re.fullmatch(r"-?\d+", t[:m.start()]):
                            tv = "tcv%s_%d_k%d%s" % (p[1], len(res3), j2, t[m.start():])
                            res3.append(("I", p[1], "OPASSIGN", p[3], [tv], [t], {}))
                            srcs2[j2] = tv
                p = (p[0], p[1], p[2], p[3], p[4], srcs2, p[6])
            res3.append(p)
        out = res3
    # before the optimizer, a constant assigned to a narrow integer has that type
    if early and os.environ.get("IL2FIL_KTYPE", "1") == "1":
        out = [(p[0], p[1], p[2], p[3], p[4], [TY.sub("", p[5][0]) + TY.search(p[4][0]).group(0)]) + tuple(p[6:])
               if p[0] == "I" and p[2] == "OPASSIGN" and len(p[4]) == 1 and len(p[5]) == 1
               and re.fullmatch(r"-?\d+:[12]00[0-9a-f]", p[5][0]) and TY.search(p[4][0])
               and re.fullmatch(r":[12]00[12]", TY.search(p[4][0]).group(0)) else p for p in out]
    # before the optimizer, a variable defined only as a narrow integer and read as a wider one is converted first
    # (a bool kept in a byte and used in int arithmetic: movzx)
    if early and os.environ.get("IL2FIL_WIDEN", "1") == "1":
        dty = collections.defaultdict(set)
        for p in out:
            if p[0] == "I":
                for d in p[4]:
                    m = TY.search(d)
                    if m and not d.startswith("["):
                        dty[d[:m.start()]].add(m.group(1))
        narrow = {v: next(iter(t)) for v, t in dty.items() if len(t) == 1 and next(iter(t))[0] in "12"
                  and int(next(iter(t))[1:], 16) < 4 and re.fullmatch(r"_?t\d+|_a\d+", v)}
        res5 = []
        for p in out:
            if p[0] == "I" and p[2] not in ("OPCONVERT",):
                srcs2 = []
                for j2, t in enumerate(p[5]):
                    m = TY.search(t)
                    b = t[:m.start()] if m else t
                    if m and b in narrow and m.group(1)[0] in "12" and int(m.group(1)[1:], 16) > int(narrow[b][1:], 16):
                        tv = "tcv%s_%d_w%d:%s" % (p[1], len(res5), j2, m.group(1))
                        res5.append(("I", p[1], "OPCONVERT", p[3], [tv], [b + ":" + narrow[b]], {}))
                        srcs2.append(tv)
                    else:
                        srcs2.append(t)
                p = (p[0], p[1], p[2], p[3], p[4], srcs2, p[6])
            res5.append(p)
        out = res5
    # before the optimizer, arithmetic goes to a one-use temp that is then assigned (the front end's shape)
    if early:
        nd_ = collections.Counter(TY.sub("", d) for p in out if p[0] == "I" for d in p[4])
        res2 = []
        for p in out:
            if p[0] == "I" and p[2] in ("OPADD", "OPSUB", "OPMUL", "OPAND", "OPOR", "OPXOR", "OPSHL", "OPSHR",
                                        "OPNEG", "OPNOT", "OPCONVERT", "OPQUESTION") and len(p[4]) == 1:
                d = p[4][0]; dn = TY.sub("", d)
                if not (re.fullmatch(r"t\d+|tlea\S+|tq\S+|tsc\S+|tsl\S+|tcv\S+|tad\S+|tia\S+|tcr\S+", dn) and nd_[dn] == 1) and not d.startswith("["):
                    tv = "tv%s_%d:%s" % (p[1], len(res2), TY.search(d).group(1) if TY.search(d) else "1004")
                    res2.append((p[0], p[1], p[2], p[3], [tv], p[5], p[6]))
                    res2.append(("I", p[1], "OPASSIGN", p[3], [d], [tv], {}))
                    continue
            if p[0] == "I" and p[2] == "OPCALL" and len(p[4]) == 1 and os.environ.get("IL2FIL_CALLTMP", "1") == "1":
                d = p[4][0]; dn = TY.sub("", d)
                # a call's result goes to a fresh temp, then to the variable (a lifted temp the skeleton has as
                # a local is a variable here)
                if not d.startswith("[") and (not re.fullmatch(r"t\d+", dn) or "_" + dn in skel.syms):
                    tv = "tcr%s_%d:%s" % (p[1], len(res2), TY.search(d).group(1) if TY.search(d) else "1004")
                    res2.append((p[0], p[1], p[2], p[3], [tv], p[5], p[6]))
                    res2.append(("I", p[1], "OPASSIGN", p[3], [d], [tv], {}))
                    continue
            res2.append(p)
        out = res2
    # dead temps (a value computed and never read): c2 deleted those long before Lower
    pure = {"OPASSIGN", "OPADD", "OPSUB", "OPAND", "OPOR", "OPXOR", "OPSHL", "OPSHR", "OPNEG", "OPNOT", "OPMUL",
            "lea", "OPCONVERT", "OPCMP"}
    if os.environ.get("IL2FIL_DEADQ", "1") == "1":
        pure.add("OPQUESTION")      # (an unread setcc: c2's FindSetccPattern looks for its use and crashes without one)
        pure |= {"OPDIV", "OPMOD"}  # (div makes both; an unread one: LoFindTmpRegUse finds no use and crashes)
    while True:
        use = collections.Counter()
        for p in out:
            if p[0] == "I":
                for t in p[5] + [x for x in p[4] if x.startswith("[")]:
                    for nm in re.findall(r"(?<![\w?])(t[a-z]*[0-9a-f_]+)(?=:|~)", t):
                        use[nm] += 1
        keep = [p for p in out if not (p[0] == "I" and p[2] in pure and len(p[4]) == 1 and
                                       re.fullmatch(r"t[a-z]*[0-9a-f_]+:[0-9a-f]+", p[4][0]) and not use[p[4][0].split(":")[0]])]
        keep = [(p[0], p[1], p[2], p[3], [d for d in p[4] if not (re.fullmatch(r"t\d+:[0-9a-f]+", d) and
                                                                not use[d.split(":")[0]])], p[5], p[6])
                if p[0] == "I" and p[2] in ("OPCALL", "OPINTRINSIC") else p for p in keep]   # an unread result
        if sum(len(p[4]) for p in keep if p[0] == "I") != sum(len(p[4]) for p in out if p[0] == "I"):
            out = keep
            continue
        if len(keep) == len(out):
            break
        out = keep
    # a call's OPARGs right before it, last argument first (as the front end emits them)
    res = []
    tre10 = re.compile(r"(?<![\w?])(t\w+?)(?=:)")
    use10 = collections.Counter(n for q in out if q[0] == "I" for x in q[5] + [d for d in q[4] if d.startswith("[")]
                                for n in tre10.findall(x))
    for p in out:
        if p[0] == "I" and p[2] in ("OPCALL", "OPINTRINSIC"):
            k = len(res)
            isad = lambda q: q[0] == "I" and q[2] in ("OPADD", "OPMUL") and len(q[4]) == 1 and q[4][0].startswith("tad")
            while k > 0 and res[k - 1][0] == "I" and (res[k - 1][2] == "OPARG" or
                                                      (isad(res[k - 1]) and os.environ.get("IL2FIL_ARGADDR", "1") == "1")):
                k -= 1
            if os.environ.get("IL2FIL_ARGEXPR", "1") == "1" and k < len(res):
                # a one-use value computed just before the pushes for one of them (a lea's add): it goes with its OPARG
                argsrc = {TY.sub("", q[5][0]): j for j, q in enumerate(res[k:], k) if q[2] == "OPARG" and q[5]}
                while k > 0 and res[k - 1][0] == "I" and res[k - 1][2] in ("OPADD", "OPMUL", "OPSUB") \
                        and len(res[k - 1][4]) == 1 and TY.sub("", res[k - 1][4][0]) in argsrc \
                        and use10[TY.sub("", res[k - 1][4][0])] == 1:
                    q = res.pop(k - 1); k -= 1
                    j = argsrc[TY.sub("", q[4][0])] - 1
                    res.insert(j, q)
                    argsrc = {TY.sub("", q2[5][0]): j2 for j2, q2 in enumerate(res[k:], k) if q2[2] == "OPARG" and q2[5]}
            run = res[k:]
            groups, cur = [], []                         # an OPARG with its address temps
            for q in run:
                cur.append(q)
                if q[2] == "OPARG":
                    groups.append(cur); cur = []
            if len(groups) > 1 and not cur:
                args = [TY.sub("", t) for t in p[5]]
                order = {a: i for i, a in enumerate(args)}
                groups.sort(key=lambda g: -order.get(TY.sub("", g[-1][4][0]) if g[-1][4] else "", -1))
                res[k:] = [q for g in groups for q in g]
        res.append(p)
    return res


def convert(fn, skel, build, ops, regs=None, defs=None, labels="skel", early=False):
    """Parsed lines of one function -> FIL lines. defs: {temp name: True} for temps to keep as values with one
    definition (else: decided by the number of definitions)."""
    c = Conv(build, ops, skel, regs)
    c.early = early
    c.lifted = labels != "skel"
    for p in fn:                                  # labels numbered in stream order (as c2feed dumps them)
        if p[0] == "L":
            c.lab(p[1])
    swc, cur = collections.defaultdict(list), None
    for p in fn:                                  # a switch's case lines (c2il: C <switch> <low> <high> L<label>)
        if p[0] == "I" and p[2] == "OPSWITCH":
            cur = p[1]
        elif p[0] == "C" and cur is not None:
            swc[cur].append((p[2], p[3], p[4]))
    out, ins, setter, ndefs, deftup, views = [], [], {}, collections.Counter(), {}, {}
    out_w, rl_extra = [], collections.defaultdict(list)
    pcount = collections.Counter()
    ncalls = 0
    for p in fn:
        if p[0] == "L":
            n = c.lab(p[1])
            out.append(("L %d " % n + skel.labbytes[n]).strip() if labels == "skel" and n < len(skel.labbytes) else "L %d" % n)
        elif p[0] == "P":
            op = p[2]
            if op in ("OPENTRY", "OPEXIT"):
                continue
            num = "%x" % c.o(op)
            lst = skel.prag.get(num, [])
            k = pcount[num]; pcount[num] += 1
            if k < len(lst):
                out.append("P %d %s" % (lst[k], num))
        elif p[0] == "I":
            _, addr, opn, line, dsts, srcs, nd = p
            kind = KIND.get(opn, 13)
            num = c.o(opn)
            # the address registers c2 mirrors into the source list are printed after the operands
            cand = []                               # (side, pos, b|i, name) of every memory operand's registers
            for side, lst in ((0, dsts), (1, srcs)):
                for i, tok in enumerate(lst):
                    if tok.startswith("["):
                        inner = TY.sub("", tok)[1:-1]
                        nb = 0
                        for t in inner.split("+"):
                            if ":" in t:
                                isb = "*" not in t and nb == 0 and not any(x[:2] == (side, i) and x[2] == "b" for x in cand)
                                cand.append((side, i, "b" if isb else "i", t.split(":")[0].split("~")[0]))
                                nb += 1
            pool = collections.Counter(c_[3] for c_ in cand)
            k, ntail = len(srcs), 0
            while k > 0 and ntail < len(cand):
                tok = srcs[k - 1]; nm = TY.sub("", tok)
                if tok.startswith("[") or pool[nm] == 0:
                    break
                pool[nm] -= 1; ntail += 1; k -= 1
            core, mirrored = srcs[:len(srcs) - ntail], srcs[len(srcs) - ntail:]
            leaves, used = [[], []], set()
            for side, lst in ((0, dsts), (1, core)):
                for i, tok in enumerate(lst):
                    note = nd.get("%s%d" % ("ds"[side], i))
                    leaves[side].append(c.leaf(tok, note))
            if not mirrored and cand and getattr(c, "lifted", False):   # lifted text prints none: c2's order
                mirrored = [x[3] for x in sorted(cand, key=lambda x: (-x[0], x[1], x[2]))]
            for tok in mirrored:                    # each printed register: the first unused candidate of its name
                nm = TY.sub("", tok)
                hit = [c_ for c_ in cand if c_[3] == nm and c_ not in used]
                used.add(hit[0])
                leaves[1].append("^%s%d%s" % ("ds"[hit[0][0]], hit[0][1], hit[0][2]))
            if kind == 18:
                ty = CC.get(nd.get("cc", ""), 0)
            else:
                t0 = (dsts or srcs or ["x:1004"])[0]
                m = TY.search(t0)
                ty = int(m.group(1), 16) if m else 0
                if ty >> 12 == 9 and srcs:
                    m = TY.search(srcs[0]); ty = int(m.group(1), 16) if m else ty
            ext = ["0"] * EXT.get(kind, 0)
            if kind == 18:
                ext = ["c", "0", "0"]
            elif kind == 17:
                ext = ["%x" % CC.get(nd.get("cc", ""), 0)]
            elif kind == 20:
                dl = nd.get("default", nd.get("def", "L"))[1:]
                ext = ["L%d" % c.lab(dl), "s", "0", "0"]
                cases = switch_cases(nd, swc.get(addr))
            elif kind == 19:
                nsrc = sum(1 for x in core if not x.startswith("pas"))
                ext = nd["iext"].split(",") if nd.get("iext") else ["%x" % int(nd.get("intrin", 0)), "%x" % nsrc, "0", "0"]
                if ty == 0x8000:
                    ty = 0x1004
                if nd.get("intrin") == str(0x219):
                    ty = 0x8000
            elif kind == 15:
                ext = ["0"] * 4
            idx = len(ins)
            ordv = idx
            if kind == 15:                       # the skeleton's call to the same target (else the next unused one)
                tg = leaves[1][0].split(".")[6] if leaves[1] and leaves[1][0].count(".") >= 6 else ""
                if not hasattr(c, "cused"):
                    c.cused = set()
                pick = [j for j, x in enumerate(skel.calltgt) if x == tg and j not in c.cused] or \
                    [j for j, x in enumerate(skel.calltgt) if x == tg] or \
                    [j for j in range(len(skel.calls)) if j not in c.cused]
                j = pick[0] if pick else None
                if j is not None:
                    c.cused.add(j); ordv = skel.calls[j]; ext = skel.callext[j]
                else:
                    ordv = -1
                ncalls += 1
            ins.append(addr)
            if kind == 20:
                for ci, (lo, hi, lab) in enumerate(cases):
                    out_w.append("W %d %d %x %x %d" % (idx, ci, lo & 0xffffffff, hi & 0xffffffff, c.lab(lab)))
                    rl_extra[c.lab(lab)].append("w%d.%d" % (idx, ci))
                rl_extra[c.lab(dl)].insert(0, str(idx))
            if kind == 15 and j is not None and j < len(skel.callty) and not leaves[0] and \
                    skel.callty[j] == (0x8000, False) and os.environ.get("IL2FIL_VOIDCALL", "1") == "1":
                ty = 0x8000                       # a void call, as the C++'s (a result nobody reads: no type)
            if kind == 15 and j is not None and os.environ.get("IL2FIL_ARGTY", "1") == "1" and j < len(skel.callargty):
                sat = skel.callargty[j]
                ours = [i2 for i2, x in enumerate(leaves[1]) if i2 > 0 and x.startswith("1.")]
                if len(ours) == len(sat):
                    for i2, sty in zip(ours, sat):
                        x = leaves[1][i2].split(".")
                        if x[2] != sty and len(x[2]) == 4 and x[2][1:] == sty[1:] and {x[2][0], sty[0]} == {"1", "2"}:
                            ref = x[6]
                            leaves[1][i2] = ".".join(x[:2] + [sty] + x[3:])
                            for k3 in range(len(out) - 1, -1, -1):   # the argument's OPARG: the same value, unsigned
                                if out[k3].startswith("I ") and (" | 1.%x.%s.0.0." % (c.o("OPREG"), x[2])) in out[k3] \
                                        and out[k3].split(" |")[1].strip().split(".")[6:7] == [ref]:
                                    hh = out[k3].split(" |")
                                    hd = hh[0].split(); hd[4] = sty
                                    out[k3] = " ".join(hd) + " |" + " |".join(h_.replace(".%s." % x[2], ".%s." % sty)
                                                                            for h_ in hh[1:])
                                    break
                            if ref.startswith("n"):
                                for nm_, (nid_, ty_) in list(c.new.items()):
                                    if nid_ == int(ref[1:]):
                                        c.new[nm_] = (nid_, int(sty, 16))
            out.append(("I %d %d %x %x 1 %x 0 0 0 0" % (ordv, kind, num, ty, line)) + "".join(" " + x for x in ext) +
                       " |" + "".join(" " + x for x in leaves[0]) + " |" + "".join(" " + x for x in leaves[1]))
            for tok in dsts + srcs:
                b = TY.sub("", tok).split("=")[-1]
                if "~" in b and not b.startswith("["):
                    views[b.split("~")[0]] = b.split("~")[1]
            for tok in dsts:
                nm = TY.sub("", tok).split("=")[-1].split("~")[0]
                ndefs[nm] += 1
                deftup[nm] = idx
            for tok in srcs:
                nm = TY.sub("", tok)
                if kind == 18 and TY.search(tok) and TY.search(tok).group(1).startswith("9"):
                    out.append("C %d %d" % (idx, setter.get(nm, -1)))
            for tok in dsts:
                m = TY.search(tok)
                if m and m.group(1).startswith("9"):
                    setter[TY.sub("", tok)] = idx
    # label refs in stream order
    refs = collections.defaultdict(list)
    for l in out:
        if l.startswith("I "):
            for m in re.finditer(r"\.L(\d+)\.", l):
                refs[int(m.group(1))].append(int(l.split()[1]) if int(l.split()[2]) != 15 else None)
    i = 0
    idxs = {}
    for l in out:
        if l.startswith("I "):
            for m in re.finditer(r"\b4\.[0-9a-f]+\.[0-9a-f]+\.0\.0\.10\.L(\d+)\.", l):
                refs.setdefault(int(m.group(1)), [])
            idxs[i] = l
            i += 1
    rl = collections.defaultdict(list)
    for j, l in idxs.items():
        for m in re.finditer(r"\b4\.[0-9a-f]+\.[0-9a-f]+\.0\.0\.10\.L(\d+)\.", l):
            rl[int(m.group(1))].append(j)
    out += out_w
    for n in sorted(set(rl) | set(rl_extra)):
        out.append("R %d %s" % (n, " ".join(list(map(str, rl.get(n, []))) + rl_extra.get(n, []))))
    # temps: one definition -> a value (def link, phys = itself), else a register candidate (phys = sentinel)
    def cand_of(ref):
        nonlocal out
        if early:      # before GrgIdentifyCandidates: a variable is a memory symbol (it makes the register leaves)
            pat = r"(?<![\w.])1\.%x\.([0-9a-f]+)\.([0-9a-f]+)\.([0-9a-f]+)\.([0-9a-f]+)\.%s\.%s(?=[\s.)]|$)" % (c.o("OPREG"), ref, ref)
            rep = lambda m: "2.%x.%s.%s.%s.%s.%s.0" % (c.o("OPLOCAL"), m.group(1), m.group(2), m.group(3), m.group(4), ref)
        else:
            pat, rep = r"\.%s\.%s(?=[\s.)]|$)" % (ref, ref), ".%s.%s" % (ref, c.sent)
        out = [re.sub(pat, rep, l) if l.startswith("I ") else l for l in out]
    news = []
    temps = [(nm, "h%d" % h) for nm, h in skel.syms.items() if skel.kind.get(h) == 3] + \
        [(nm, "n%d" % nid) for nm, (nid, ty) in c.new.items()]
    for nm, (nid, ty) in sorted(c.new.items(), key=lambda kv: kv[1][0]):
        news.append("N %d %x" % (nid, ty))
    for v, base in views.items():                  # a new view temp: made by c2's SymMakeEquiv on its base
        if v in c.new:
            bref = "n%d" % c.new[base][0] if base in c.new else c.sym(base, 0x1004)[0]
            news.append("V %d %s" % (c.new[v][0], bref) + (" %d" % VIEW_OFF[v] if VIEW_OFF.get(v) else ""))
    for v, base in views.items():                  # a view (a~b): b's definition
        if v not in ndefs and base in ndefs:
            ndefs[v], deftup[v] = ndefs[base], deftup.get(base)
    used = set(re.findall(r"\.([hn]\d+)\.", "\n".join(l for l in out if l.startswith("I "))))
    prom = set()
    nuses = collections.Counter()                 # uses: source operands and memory registers, not mirrors
    blk, bdef, cross = 0, {}, set()               # an expression temp lives in one block: else a candidate
    for l in out:
        if l.startswith("L "):
            blk += 1
        if l.startswith("I "):
            d, sr = l.split(" |")[1], l.split(" |")[2]
            for m in re.finditer(r"([hn]\d+)\.", sr + d.replace(d.split("(")[0], "") if "(" in d else sr):
                if m.group(1) in bdef and bdef[m.group(1)] != blk:
                    cross.add(m.group(1))
            k_ = int(l.split()[2])
            if k_ == 15 and os.environ.get("IL2FIL_CALLBLK", "1") == "1":
                blk += 1          # a call's result is defined after the call, in the block its uses are in
            argtmp = l.split()[3] == "%x" % c.o("OPARG") and os.environ.get("IL2FIL_ARGXBLK", "1") == "1"
            for m in re.finditer(r"(?<![\w.(^])1\.[0-9a-f]+\.[0-9a-f]+\.[0-9a-f]+\.[0-9a-f]+\.[0-9a-f]+\.([hn]\d+)\.", d):
                if not argtmp:                    # (an argument pushed before a nested call stays a value)
                    bdef[m.group(1)] = blk
            if k_ in (16, 18, 20) or (k_ == 15 and os.environ.get("IL2FIL_CALLBLK", "1") != "1"):
                blk += 1
    for l in out:
        if l.startswith("I "):
            d, sr = l.split(" |")[1], l.split(" |")[2]
            for m in re.finditer(r"\(1\.[0-9a-f]+\.[0-9a-f]+\.[0-9a-f]+\.[0-9a-f]+\.[0-9a-f]+\.([hn]\d+)\.", d):
                nuses[m.group(1)] += 1
            for m in re.finditer(r"(?<![\w.^])1\.[0-9a-f]+\.[0-9a-f]+\.[0-9a-f]+\.[0-9a-f]+\.[0-9a-f]+\.([hn]\d+)\.", sr):
                nuses[m.group(1)] += 1
    for nm, ref in temps:
        if ref not in used:
            continue
        one = ndefs[nm] == 1 if defs is None else defs.get(nm, ndefs[nm] == 1)
        if defs is None and (nuses.get(ref, 0) > 1 or ref in cross):   # an expression temp: one use, one block
            one = False
        if nm not in ndefs:                       # used, never defined here: a register candidate
            one = False
        if not one:
            cand_of(ref)
            if early and ref[0] == "n" and os.environ.get("IL2FIL_PROMOTE", "0") == "1":
                prom.add(int(ref[1:]))
        out.append("D %s %d" % (ref, deftup[nm] if one and nm in deftup else -1))
    # a new temp used as a variable before the optimizer: a local (c2's SymPromoteTmpvar), as the front end's are
    news = [l + " v" if l.startswith("N ") and int(l.split()[1]) in prom else l for l in news]
    if early:     # a variable with the candidate mark is a Lower-time form: before the optimizer it is a symbol leaf
        sent = c.sent
        def symleaf(m):
            h = int(m.group(5)[1:])
            op = c.sk.leaf.get(h, (2, "%x" % c.o("OPLOCAL")))[1]
            return "2.%s.%s.%s.%s.%s.%s.0" % (op, m.group(1), m.group(2), m.group(3), m.group(4), m.group(5))
        pat = re.compile(r"(?<![\w.])1\.%x\.([0-9a-f]+)\.([0-9a-f]+)\.([0-9a-f]+)\.([0-9a-f]+)\.(h\d+)\.%s(?=[\s.)]|$)"
                         % (c.o("OPREG"), re.escape(sent)))
        out = [pat.sub(symleaf, l) if l.startswith("I ") else l for l in out]
        if os.environ.get("IL2FIL_CYCLEPROM", "1") == "1":
            cyc = copy_cycles(out, c.o("OPASSIGN"))
            news = [l + " v" if l.startswith("N ") and not l.endswith(" v") and "n" + l.split()[1] in cyc else l
                    for l in news]
    return news + out, c


def copy_cycles(out, assign):
    """The new temps (no single definition: D -1) on a cycle of plain copies `a = b`, `b = a`. GoptReverseCopyProp
    (GoptCanonicalize builds its list) defers a temp until every temp it was copied into is done: a cycle never
    finishes, and c2 spins until the time limit. The front end's variables are locals, never on that list."""
    multi = {l.split()[1] for l in out if l.startswith("D ") and l.split()[2] == "-1" and l.split()[1][0] == "n"}
    leaf = re.compile(r"^2\.[0-9a-f]+\.[0-9a-f]+\.[0-9a-f]+\.[0-9a-f]+\.[0-9a-f]+\.(n\d+)\.0$")
    succ = collections.defaultdict(set)
    for l in out:
        if not l.startswith("I ") or l.split()[3] != "%x" % assign:
            continue
        d, s = l.split(" |")[1].split(), l.split(" |")[2].split()
        if len(d) == 1 and len(s) == 1:
            md, ms = leaf.match(d[0]), leaf.match(s[0])
            if md and ms and md.group(1) in multi and ms.group(1) in multi:
                succ[ms.group(1)].add(md.group(1))
    on, idx, low, st, k, res = set(), {}, {}, [], [0], set()

    def scc(v):                                    # Tarjan
        idx[v] = low[v] = k[0]; k[0] += 1; st.append(v); on.add(v)
        for w in succ.get(v, ()):
            if w not in idx:
                scc(w); low[v] = min(low[v], low[w])
            elif w in on:
                low[v] = min(low[v], idx[w])
        if low[v] == idx[v]:
            comp = []
            while True:
                w = st.pop(); on.discard(w); comp.append(w)
                if w == v:
                    break
            if len(comp) > 1 or v in succ.get(v, ()):
                res.update(comp)
    for v in list(succ):
        if v not in idx:
            scc(v)
    return res


if __name__ == "__main__":
    pass


# ---- checking against c2's own FIL
def read_fil(text):
    fils, cur = collections.OrderedDict(), None
    for l in text.splitlines():
        if l.startswith("# F "):
            l = l[4:]
        if l.startswith("func "):
            cur = l[5:].strip(); fils[cur] = []
        elif cur is not None:
            fils[cur].append(l)
    return fils


def norm(l):
    """An I line with the fields that do not matter (round-trip ablation) zeroed."""
    head, _, ops = l.partition(" |")
    h = head.split()
    h[1] = "_"; h[5] = "%x" % (int(h[5], 16) & 9); h[6:11] = ["_"] * 5
    h = [x if not x.startswith("p") else "p" for x in h]
    ops = re.sub(r"(?<![\w.])(\d+)\.([0-9a-f]+)\.([0-9a-f]+)\.([0-9a-f]+)\.([0-9a-f]+)\.([0-9a-f]+)",
                 lambda m: "%s.%s.%s.0.0.%x" % (m.group(1), m.group(2), m.group(3), int(m.group(6), 16) & 0x3f), ops)
    ops = re.sub(r"\b([56]\.[0-9a-f]+\.[0-9a-f]+\.0\.0\.[0-9a-f]+\.[0-9a-f]+\.)([0-9a-f]+)\.([0-9a-f]+)\.", r"\1_._.", ops)
    return " ".join(h) + " |" + ops


def check(text_path, fil_path, build, verbose=False):
    ops = opnames(build)
    fns, fils = functions(open(text_path).read()), read_fil(open(fil_path).read())
    tally, firsts = collections.Counter(), collections.Counter()
    regs = {}
    for name, fn in fns.items():
        if name not in fils:
            continue
        real = fils[name]
        if any(l.startswith("unsupported") for l in real):
            tally["unsupported"] += 1; continue
        try:
            sk = Skel(real)
            dd = None
            if os.environ.get("IL2FIL_SKELDEFS"):     # the skeleton's own choice of values / candidates
                inv = {"h%d" % h: nm for nm, h in sk.syms.items()}
                dd = {inv["h%d" % h]: d >= 0 for h, d in sk.defs.items() if "h%d" % h in inv}
            gen, c = convert(fn, sk, build, ops, regs, dd)
        except Exception as e:
            tally["error"] += 1; firsts["error %s" % e] += 1
            if verbose: print("ERROR", name, e)
            continue
        gi = [norm(l) for l in gen if l.startswith("I ")]
        ri = [norm(l) for l in real if l.startswith("I ")]
        bad = None
        for a, b in zip(gi, ri):
            if a != b:
                bad = (a, b); break
        if not bad and len(gi) != len(ri):
            bad = ("%d lines" % len(gi), "%d lines" % len(ri))
        if not bad:
            others = [sorted(l for l in gen if l[0] in k) == sorted(l for l in real if l[0] in k) for k in ("LP", "C", "D", "R")]
            if not all(others):
                bad = ("other", "LP C D R".split()[others.index(False)])
        if bad:
            tally["different"] += 1
            if verbose:
                print("DIFF", name); print("  gen ", bad[0]); print("  real", bad[1])
            ga, rb_ = bad[0].split(" |")[0].split(), bad[1].split(" |")[0].split()
            firsts[("head" if ga != rb_ else "ops") + " " + (ga[3] if len(ga) > 3 else bad[1])] += 1
        else:
            tally["same"] += 1
    print(dict(tally))
    for k, v in firsts.most_common(15):
        print("  %3d %s" % (v, k))


if __name__ == "__main__":
    a = sys.argv[1:]
    build = "15.00"
    if "--c2" in a:
        i = a.index("--c2"); build = a[i + 1]; del a[i:i + 2]
    if a and a[0] == "check":
        check(a[1], a[2], build, "-v" in a)
