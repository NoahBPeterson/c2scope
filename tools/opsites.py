#!/usr/bin/env python3
"""Wanted commutative operand orders read off the original's code: the `--site` list for `symkeys.py levers`.

usage: symkeys.py levers <src> --func F --asm-vs ORIG.s [--asm-func NAME] [--asm-save B.json] [levers options] [-- <cl>]
       symkeys.py sites  <src> --func F --asm-vs ORIG.s [--asm-func NAME] [--pass 2] [-- <cl args>]
       symkeys.py levers --asm-ours B.json --func F --asm-vs ORIG.s ...        (a saved bundle: no compile)
       opsites.py orig <src> --func F --out ORIG.s [-- <cl args>]   our compile's listing in the ORIG.s format (tests)

Doc: docs/c2/symkeys.md section 13.  The method is DovaSinS's (https://github.com/DovaSinS/c2scope-predictor, MIT:
docs/msvc17-findings.md section 2, conv.cpp `asm_values`): a register-independent value graph over the original's
code and ours, in which the k-th commutative instruction of either column is described by the values of its two
operands, so that the two columns' instructions pair by value and the original's operand order can be read against
ours whatever registers either allocator chose.  This module is our own implementation of that idea (in Python, on
our traces); where it differs is said below.

1. Our side.  One traced compile records, besides the symkeys events, the tuple pointer of every operand sort (the
   node OptLeftWeightTree sorted) and the IL at dop2_Codegen and at the encoder (EncEmitFunc).  The tuple a pass-2
   sort orders is the same object that codegen lowers to the final instruction, so a sort is tied to its instruction
   by that pointer (exact; DovaSinS pairs sorts with codegen-IL sites by leaf keys instead).  The final IL is
   aligned with our /FAsc listing by mnemonic, which gives the listing instruction.  An intrinsic is lowered into
   new tuples made in the memory of freed ones (its own OPARGs' among them, in no fixed relation to it: c2scope
   issue #3), so its instruction is the one that computes its result in the IL at the entry of
   dop2_PostLowerPreRegAllocGlobalOpts (`movaps T <- x; andps T <- T, y; movaps R <- T`), whose tuple the final
   IL keeps.
2. Values (both columns, one shared table, hash-consed): a register holds the value last written to it; affine
   forms for add / sub / lea / inc / dec / neg / shl / imul by a constant; sorted operand sets for the associative
   and / or / xor / imul; commutative pairs for the SSE add / mul / packed integer ops; zero idioms; volatile
   registers clobbered by a call (its result: the n-th call's value); a global by the order of its first use (the
   original names it by address, our object by relocation); loads by address.  Stores are forwarded to later loads
   of the same address (DovaSinS does not), so that a spill slot or a frame variable reads back as the value
   stored, whatever slot either frame layout gave it; non-frame memory is forgotten at a call.
3. Sites.  Every commutative two-operand instruction (add, and, or, xor, imul, test, cmp; SSE scalar and packed
   add / mul / and / or / xor / cmpeq / cmpneq / cmpord / cmpunord, packed integer add / mul / compare-equal / min /
   max) and every address
   `[base + index]` (scale 1) is a site: kind, family, width and the values of its operands in the order the
   instruction has them.
4. Pairing.  Our site and the original's pair when they have the same (kind, family, width) and the same set of
   operand values, the k-th of ours with the k-th of the original's when both have the same number of such sites;
   then (family, values) alone where that is unique on both sides.  The original's order against ours is the
   verdict: same, or swapped (so the original's sort put the operands the other way round).
5. What is not read (reported, never guessed): a site where either column has a memory operand (`mulss xmm0, [p]`
   is the encoding whichever operand the sort put first: codegen folds the load into the second position), a
   constant operand (sorted last by weight anyway), two operands of equal value, a sort whose tuple is no
   instruction of its own in the final code (folded into an address, or deleted), a sort whose codegen IL writes
   one of its operands (`x = x op y`: coded as `op x, y` whatever the order), sorts of three or more operands, and
   a site with no or several candidates in the original.  x87: the order is that in which the two operands reached
   the stack (not their positions: an fxch in between is scheduling); an operand held on the stack from an earlier
   block, copied or stored before, or kept after the op (`fadd st(3)`) is placed by the x87 stack allocation, not by
   the sort, and the site is reported as hidden.  x64: an intrinsic written back into one of its operands
   (`x = y OP x`) with addps / mulps / addpd / mulpd / andps / orps / xorps keeps x in the destination whatever the
   sort (hidden), and an OPADD with a load operand (`p + *q`) places the load by codegen, not by the sort (memory;
   both c2scope issue #5, DovaSinS's leads, measured in docs/c2/symkeys.md section 13).
"""
import argparse, collections, difflib, json, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import c2trace

X64 = c2trace.c2build.get("arch") == "x64"
BUNDLE_VERSION = 1


# ------------------------------------------------------------------------------------------------- operand text

def _regmap():
    m = {}
    r64 = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"]
    r8 = ["al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil"]
    for i, n in enumerate(r64):
        m[n] = (n, 8)
        m["e" + n[1:]] = (n, 4)
        m[n[1:]] = (n, 2)
        m[r8[i]] = (n, 1)
    for n in ("ah", "ch", "dh", "bh"):
        m[n] = ("r" + n[0] + "x", 0)
    for i in range(8, 16):
        n = "r%d" % i
        m[n], m[n + "d"], m[n + "w"], m[n + "b"] = (n, 8), (n, 4), (n, 2), (n, 1)
    for i in range(16):
        m["xmm%d" % i] = ("xmm%d" % i, 16)
        m["ymm%d" % i] = ("xmm%d" % i, 32)
    for i in range(8):
        m["mm%d" % i] = ("mm%d" % i, 8)
        m["st(%d)" % i] = ("st%d" % i, 10)
    m["st"] = ("st0", 10)
    return m


REGS = _regmap()
SIZES = {"byte": 1, "word": 2, "dword": 4, "qword": 8, "xmmword": 16, "ymmword": 32, "tbyte": 10, "fword": 6,
         "mmword": 8, "oword": 16}
VOLATILE = (["rax", "rcx", "rdx", "r8", "r9", "r10", "r11"] + ["xmm%d" % i for i in range(6)]) if X64 else \
    (["rax", "rcx", "rdx"] + ["xmm%d" % i for i in range(8)])


def num(t):
    t = t.strip().lower()
    neg = t.startswith("-")
    t = t.lstrip("+-")
    try:
        v = int(t[:-1], 16) if t.endswith("h") and re.fullmatch(r"[0-9][0-9a-f]*h", t) else int(t, 0)
    except ValueError:
        return None
    return -v if neg else v


def split_ops(ops):
    out, depth, cur = [], 0, ""
    for ch in ops:
        if ch == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
            continue
        depth += ch == "["
        depth -= ch == "]"
        cur += ch
    return out + [cur.strip()] if cur.strip() else out


def parse_op(t):
    """One capstone operand -> dict(k='reg'|'mem'|'imm'|'txt', ...)."""
    s = t.strip().lower()
    if s in REGS:
        r, w = REGS[s]
        return dict(k="reg", r=r, w=w)
    m = re.match(r"^(?:(\w+) ptr )?(?:(\w\w):)?\[(.*)\]$", s)
    if m:
        size = SIZES.get(m.group(1) or "", 0)
        inner = m.group(3).strip()
        if inner.startswith("rip"):
            nm = re.search(r"->\s*(.+)$", inner)
            d = re.search(r"rip\s*([+-])\s*(0x[0-9a-f]+|\d+)", inner)
            return dict(k="mem", size=size, isrip=True, rip=nm.group(1).strip() if nm else None,
                        disp=(num(d.group(2)) * (-1 if d.group(1) == "-" else 1)) if d else 0, base=None, index=None,
                        scale=1, seg=None)
        base = index = None
        scale, disp = 1, 0
        for sign, tok in re.findall(r"(^|[+-])\s*([^+-]+)", inner):
            tok = tok.strip()
            sg = -1 if sign == "-" else 1
            if "*" in tok:
                a, b = tok.split("*", 1)
                if a.strip() in REGS:
                    index, scale = REGS[a.strip()][0], num(b) or 1
                    continue
            if tok in REGS:
                if base is None:
                    base = REGS[tok][0]
                else:
                    index = REGS[tok][0]
                continue
            v = num(tok)
            if v is None:
                return dict(k="txt", t=s)
            disp += sg * v
        return dict(k="mem", size=size, rip=None, disp=disp, base=base, index=index, scale=scale, seg=m.group(2))
    v = num(s)
    if v is not None:
        return dict(k="imm", v=v)
    return dict(k="txt", t=s)


def split_ins(mn, ops):
    """(mnemonic, [operand dicts]); a prefix (`rep`, `lock`) is dropped."""
    mn = mn.lower()
    if mn in ("rep", "repe", "repne", "repz", "repnz", "lock", "notrack", "bnd") and ops.strip():
        p = ops.split(None, 1)
        mn, ops = p[0].lower(), p[1] if len(p) > 1 else ""
    return mn, [parse_op(o) for o in split_ops(ops)]


# ------------------------------------------------------------------------------------------------- the value table

class Vals:
    """Hash-consed symbolic values shared by both columns: equal tuples are one id."""

    def __init__(self):
        self.ids, self.node = {}, []

    def mk(self, t):
        i = self.ids.get(t)
        if i is None:
            i = self.ids[t] = len(self.node)
            self.node.append(t)
        return i

    def c(self, k):
        k &= (1 << 64) - 1
        return self.mk(("c", k - (1 << 64) if k >> 63 else k))

    def is_c(self, v):
        return self.node[v][0] == "c"

    def lin(self, terms, c0=0):
        acc = collections.OrderedDict()
        for v, k in terms:
            n = self.node[v]
            if n[0] == "c":
                c0 += k * n[1]
            elif n[0] == "sum":
                c0 += k * n[1]
                for v2, k2 in n[2]:
                    acc[v2] = acc.get(v2, 0) + k * k2
            else:
                acc[v] = acc.get(v, 0) + k
        ts = tuple(sorted((v, k) for v, k in acc.items() if k))
        if not ts:
            return self.c(c0)
        if c0 == 0 and len(ts) == 1 and ts[0][1] == 1:
            return ts[0][0]
        return self.mk(("sum", c0, ts))

    def comm(self, fam, vs):
        flat = []
        for v in vs:
            n = self.node[v]
            flat.extend(n[2] if n[0] == "comm" and n[1] == fam else (v,))
        if fam == "mul":
            k, rest = 1, []
            for v in flat:
                if self.is_c(v):
                    k *= self.node[v][1]
                else:
                    rest.append(v)
            if not rest or k == 0:
                return self.c(k)
            if len(rest) == 1:
                return self.lin([(rest[0], k)])
            flat = rest + ([self.c(k)] if k != 1 else [])
        elif fam == "xor":
            cnt = collections.Counter(flat)
            flat = [v for v, n in cnt.items() if n & 1]
        else:
            flat = list(set(flat))
        if not flat:
            return self.c(0)
        if len(flat) == 1:
            return flat[0]
        return self.mk(("comm", fam, tuple(sorted(flat))))


# ------------------------------------------------------------------------------------------------- one column

INT_FAM = {"add": "add", "and": "and", "test": "and", "or": "or", "xor": "xor", "imul": "mul", "cmp": "cmp"}
SSE_FAM = {}
for _m, _f in (("addss", "add"), ("addsd", "add"), ("mulss", "mul"), ("mulsd", "mul"), ("addps", "add"),
               ("addpd", "add"), ("mulps", "mul"), ("mulpd", "mul"), ("andps", "and"), ("andpd", "and"),
               ("pand", "and"), ("orps", "or"), ("orpd", "or"), ("por", "or"), ("xorps", "xor"), ("xorpd", "xor"),
               ("pxor", "xor"), ("paddb", "add"), ("paddw", "add"), ("paddd", "add"), ("paddq", "add"),
               ("paddsb", "add"), ("paddsw", "add"), ("paddusb", "add"), ("paddusw", "add"), ("pmullw", "mul"),
               ("pmulld", "mul"), ("pmulhw", "mul"), ("pmulhuw", "mul"), ("pmuludq", "mul"), ("pmuldq", "mul"),
               ("pmaddwd", "mul"), ("pcmpeqb", "cmp"), ("pcmpeqw", "cmp"), ("pcmpeqd", "cmp"), ("pcmpeqq", "cmp"),
               ("pminub", "min"), ("pminsw", "min"), ("pminsd", "min"), ("pminud", "min"), ("pmaxub", "max"),
               ("pmaxsw", "max"), ("pmaxsd", "max"), ("pmaxud", "max"), ("pavgb", "avg"), ("pavgw", "avg"),
               ("cmpeqps", "cmp"), ("cmpeqpd", "cmp"), ("cmpneqps", "cmp"), ("cmpneqpd", "cmp"), ("cmpordps", "cmp"),
               ("cmpordpd", "cmp"), ("cmpunordps", "cmp"), ("cmpunordpd", "cmp")):
    SSE_FAM[_m] = _f
BITWISE = {"and", "or", "xor"}
COPY = {"mov", "movabs", "movaps", "movups", "movapd", "movupd", "movdqa", "movdqu", "movq", "movd", "movss", "movsd",
        "movlps", "movlpd", "movhps", "movhpd"}
NOWRITE = {"cmp", "test", "comiss", "ucomiss", "comisd", "ucomisd", "ptest", "bt", "nop", "ret", "jmp", "int3", "npad",
           "db", "push", "fnstsw", "fstsw"}


def is_frame(V, a, sp):
    n = V.node[a]
    return a == sp or (n[0] == "sum" and any(v == sp for v, _k in n[2]))


def block_starts(ins, addrs):
    """Indices of the instructions that start a basic block: after a jump or return, and every jump target."""
    tgt = set()
    for mn, ops, _g in ins:
        if mn.lower().startswith(("j", "loop")):
            v = num(ops.split()[-1]) if ops.strip() else None
            if v is not None:
                tgt.add(v)
    out = {0}
    for k, (mn, _ops, _g) in enumerate(ins):
        if k and ins[k - 1][0].lower().startswith(("j", "loop", "ret")):
            out.add(k)
        if addrs is not None and k < len(addrs) and addrs[k] in tgt:
            out.add(k)
    return out


def run_column(V, ins, gid, starts=None):
    """Values and sites of one column.  ins: [(mnemonic, operand text, [global identity per operand or None])].
    gid(identity) -> the global's ordinal value; starts: block_starts.  Returns [site dict]."""
    reg, mem, sites = {}, {}, []
    blk = [0]
    sp = V.mk(("in", "rsp"))
    ncall = [0]

    def raw(r):
        v = reg.get(r)
        return v if v is not None else V.mk(("in", r))

    def rd(o):
        if o["w"] in (1, 2, 0):
            return V.mk(("lo", o["w"], raw(o["r"])))
        return raw(o["r"])

    def addr(o, g):
        terms = []
        if o["base"]:
            terms.append((raw(o["base"]), 1))
        if o["index"]:
            terms.append((raw(o["index"]), o["scale"]))
        if g is not None:
            if str(g).startswith("rip#"):
                return V.mk(("rip1", g, id(ins)))
            return V.lin(terms + [(gid(g), 1)])
        if o.get("seg"):
            return V.mk(("seg", o["seg"], V.lin(terms, o["disp"])))
        return V.lin(terms, o["disp"])

    def load(o, a):
        hit = mem.get(a)
        if hit is not None and (hit[1] == o["size"] or not o["size"]):
            return hit[0]
        return V.mk(("ld", o["size"], a))

    def write(o, v, k):
        if o["k"] == "reg":
            if o["w"] in (1, 2, 0) and o["r"] not in ("st0",):
                v = V.mk(("ins", o["w"], raw(o["r"]), v))
            reg[o["r"]] = v
        elif o["k"] == "mem":
            mem[o["_a"]] = (v, o["size"])

    fst = []                 # the x87 stack, top last: entries [value, birth (instruction index), used before]

    def ent(i):
        while i >= len(fst):
            fst.insert(0, [V.mk(("st?", ncall[0], len(fst))), -1, True])
        return fst[-1 - i]

    def st(i):
        return ent(i)[0]

    def st_set(i, e):
        ent(i)
        fst[-1 - i] = e

    def sti(o):
        return int(o["r"][2:]) if o["k"] == "reg" and o["r"].startswith("st") else None

    def x87(mn, P, k, mn0, ops):
        """One x87 instruction; False when it is not one this model knows (then the generic rule applies).  The
        commutative fadd / fmul (and fiadd / fimul) are sites of kind x87 whose operand order is the order in which
        the two values reached the stack (a memory operand: at the instruction itself): `fld a; fmul b` is (a, b),
        so is `fld a; fld b; fmulp st(1)` and `fld b; fld a; fxch; fmulp st(1)`.  Stack positions alone would not
        do: an fxch between the loads and the op (scheduling) moves them, not the evaluation order.  That reads
        the sort only when both operands were evaluated for this op: a stack entry already used (copied with
        `fld st(i)`, stored with fst, the source of a non-popping `fadd st(3)`: a value held for later, a CSE) or
        older than the basic block (a loop-carried variable) has its place from the x87 stack allocation, not
        from the sort, and the site is reported as hidden (Fallout 3 0x00806ab0: 4 such sorts have the other
        order in the draft whose code matches)."""
        n = len(P)
        base = re.sub(r"p$", "", mn)
        pop = mn.endswith("p") and mn not in ("fcomp", "fucomp", "ficomp") or mn in ("fcompp", "fucompp")
        if mn in ("fld", "fild", "fbld"):
            if n == 1 and sti(P[0]) is not None:
                e = ent(sti(P[0]))
                e[2] = True
                fst.append([e[0], k, False])
            elif n == 1 and P[0]["k"] == "mem":
                v = load(P[0], P[0]["_a"])
                fst.append([v if mn == "fld" else V.mk(("op", mn, (v,))), k, False])
            else:
                return False
            return True
        if mn in ("fld1", "fldz", "fldpi", "fldl2e", "fldl2t", "fldlg2", "fldln2"):
            fst.append([V.mk(("fc", mn)), k, False])
            return True
        if mn in ("fst", "fstp", "fist", "fistp", "fisttp", "fbstp"):
            e = ent(0)
            if n == 1 and sti(P[0]) is not None:
                st_set(sti(P[0]), [e[0], e[1], e[2]])
            elif n == 1 and P[0]["k"] == "mem":
                mem[P[0]["_a"]] = (e[0] if mn.startswith("fst") else V.mk(("op", mn.rstrip("p"), (e[0],))),
                                   P[0]["size"])
            else:
                return False
            e[2] = True
            if mn.endswith("p") and fst:
                fst.pop()
            return True
        if mn == "fxch":
            i = sti(P[0]) if n == 1 else 1
            if i is None:
                return False
            a, b = ent(0), ent(i)
            st_set(0, b)
            st_set(i, a)
            return True
        if mn in ("fchs", "fabs", "fsqrt", "fsin", "fcos", "frndint", "f2xm1", "fscale", "fxtract", "fprem", "fprem1"):
            st_set(0, [V.mk(("op", mn, (st(0),))), k, False])
            return True
        if base in ("fadd", "fmul", "fsub", "fsubr", "fdiv", "fdivr", "fiadd", "fimul", "fisub", "fisubr", "fidiv",
                    "fidivr"):
            # the destination's stack position and the source's entry (a memory operand: a new entry)
            if n == 1 and P[0]["k"] == "mem":
                v = load(P[0], P[0]["_a"])
                if base.startswith("fi"):
                    v = V.mk(("op", "fild", (v,)))
                d, se = 0, [v, k, False]
            elif n == 0:
                d, se = 1, ent(0)
            elif n == 1 and sti(P[0]) is not None:
                d, se = (sti(P[0]), ent(0)) if pop else (0, ent(sti(P[0])))
            elif n == 2 and sti(P[0]) is not None and sti(P[1]) is not None:
                d, se = sti(P[0]), ent(sti(P[1]))
            else:
                return False
            de = ent(d)
            dv, src = de[0], se[0]
            op = base.replace("fi", "f", 1) if base.startswith("fi") else base
            if op in ("fadd", "fmul"):
                res = V.mk(("n2", op, min(dv, src), max(dv, src)))
                if dv != src:
                    kept = n >= 1 and P[-1]["k"] == "reg" and not pop
                    hide = None
                    if kept:
                        hide = "an x87 operand stays on the stack (`%s`): its place does not follow the sort" % mn0
                    elif de[2] or se[2]:
                        hide = "an x87 operand was used before (copied or stored: a value held for later)"
                    elif min(de[1], se[1]) < blk[0]:
                        hide = "an x87 operand was on the stack before this block (held across a branch)"
                    sites.append(dict(k=k, kind="x87", fam="add" if op == "fadd" else "mul", w=10,
                                      ops=(dv, src) if de[1] <= se[1] else (src, dv), mem=False,
                                      text=mn0 + " " + ops, hide=hide))
            elif op.endswith("r"):
                res = V.mk(("op", op[:-1], (src, dv)))
            else:
                res = V.mk(("op", op, (dv, src)))
            if not pop and n >= 1 and P[-1]["k"] == "reg":
                se[2] = True
            st_set(d, [res, k, False])
            if pop and fst:
                fst.pop()
            return True
        if base in ("fcom", "fucom", "fcomi", "fucomi", "ficom", "ftst", "fxam") or mn in ("fcompp", "fucompp", "fcomip",
                                                                                             "fucomip"):
            for j in range(n):
                if P[j]["k"] == "mem":
                    load(P[j], P[j]["_a"])
            npop = 2 if mn in ("fcompp", "fucompp") else 1 if mn.endswith("p") or mn in ("fcomip", "fucomip") else 0
            for _ in range(npop):
                if fst:
                    fst.pop()
            return True
        if mn in ("fnstsw", "fstsw", "fnstcw", "fldcw", "fstcw", "fwait", "fnclex", "fninit", "ffree", "fincstp",
                  "fdecstp"):
            if mn in ("fnstsw", "fstsw") and n == 1 and P[0]["k"] == "reg":
                write(P[0], V.mk(("fsw", k)), k)
            return True
        return False

    for k, (mn0, ops, gl) in enumerate(ins):
        if starts and k in starts:
            blk[0] = k
        mn, P = split_ins(mn0, ops)
        if not mn or mn == "nop" or mn == "npad":
            continue
        gl = list(gl or []) + [None] * len(P)
        for j, o in enumerate(P):
            if o["k"] != "mem":
                continue
            if gl[j] is None:
                if o.get("isrip"):
                    gl[j] = ("rip:" + o["rip"]) if o["rip"] else "rip#%d" % k     # unnamed: this operand only
                elif not o.get("seg") and abs(o["disp"]) >= 0x100000 or \
                        (not o.get("seg") and o["base"] is None and o["index"] is None and abs(o["disp"]) >= 0x10000):
                    gl[j] = "abs:%x" % o["disp"]          # an absolute address (x86), or a table [eax*4 + 0x4a3f10]
            if gl[j] is not None:
                o["disp"] = 0
            o["_a"] = addr(o, gl[j])

        def val(j):
            o = P[j]
            if o["k"] == "reg":
                return rd(o)
            if o["k"] == "mem":
                return load(o, o["_a"])
            if o["k"] == "imm":
                return V.c(o["v"])
            return V.mk(("txt", o["t"]))

        # addresses [base + index] (scale 1): which register is the base is the order of an OPADD
        for j, o in enumerate(P):
            if o["k"] == "mem" and o["base"] and o["index"] and o["scale"] == 1 and o["base"] != o["index"] and \
                    o["base"] != "rip" and not o.get("seg"):
                a, b = raw(o["base"]), raw(o["index"])
                if a != b:
                    sites.append(dict(k=k, kind="sib", fam="add", w=-1 if mn == "lea" else o["size"], ops=(a, b),
                                      mem=False, text=mn0 + " " + ops, j=j))
        n = len(P)
        fam_i = INT_FAM.get(mn)
        fam_s = SSE_FAM.get(mn)
        avx = fam_s is None and mn.startswith("v") and SSE_FAM.get(mn[1:]) and n == 3
        if mn in COPY and n == 2:
            if P[0]["k"] == "mem":
                write(P[0], val(1), k)
            else:
                write(P[0], val(1), k)
        elif mn in ("movzx", "movsx", "movsxd") and n == 2:
            w = P[1]["w"] if P[1]["k"] == "reg" else P[1]["size"]
            write(P[0], V.mk(("ext", mn, w, val(1))), k)
        elif mn == "lea" and n == 2 and P[1]["k"] == "mem":
            write(P[0], P[1]["_a"], k)
        elif fam_i and n == 2 and not (mn == "imul" and n != 2):
            same = P[0]["k"] == "reg" and P[1]["k"] == "reg" and P[0]["r"] == P[1]["r"]
            if same and mn in ("xor", "sub"):
                write(P[0], V.c(0), k)
                continue
            a, b = val(0), val(1)
            if mn == "add":
                res = V.lin([(a, 1), (b, 1)])
            elif mn in ("cmp", "test"):
                res = None
            else:
                res = V.comm(fam_i, [a, b])
            if not same and P[1]["k"] in ("reg", "mem") and P[0]["k"] in ("reg", "mem"):
                sites.append(dict(k=k, kind="int", fam=fam_i, w=P[0]["w"] if P[0]["k"] == "reg" else P[0]["size"],
                                  ops=(a, b), mem=P[0]["k"] == "mem" or P[1]["k"] == "mem", text=mn0 + " " + ops))
            if res is not None:
                write(P[0], res, k)
        elif mn == "sub" and n == 2:
            same = P[0]["k"] == "reg" and P[1]["k"] == "reg" and P[0]["r"] == P[1]["r"]
            write(P[0], V.c(0) if same else V.lin([(val(0), 1), (val(1), -1)]), k)
        elif mn == "imul" and n == 3 and P[2]["k"] == "imm":
            write(P[0], V.lin([(val(1), P[2]["v"])]), k)
        elif mn in ("inc", "dec") and n == 1:
            write(P[0], V.lin([(val(0), 1)], 1 if mn == "inc" else -1), k)
        elif mn == "neg" and n == 1:
            write(P[0], V.lin([(val(0), -1)]), k)
        elif mn in ("shl", "sal") and n == 2 and P[1]["k"] == "imm" and 0 <= P[1]["v"] < 64:
            write(P[0], V.lin([(val(0), 1 << P[1]["v"])]), k)
        elif (fam_s or avx) and n >= 2:
            fam = fam_s or SSE_FAM[mn[1:]]
            x, y = (1, 2) if avx else (0, 1)
            same = P[x]["k"] == "reg" and P[y]["k"] == "reg" and P[x]["r"] == P[y]["r"]
            if same and fam == "xor":
                write(P[0], V.c(0), k)
                continue
            a, b = val(x), val(y)
            res = V.comm("v" + fam, [a, b]) if fam in BITWISE else V.mk(("n2", mn.lstrip("v"), min(a, b), max(a, b)))
            if not same and P[y]["k"] in ("reg", "mem"):
                sites.append(dict(k=k, kind="sse", fam=fam, w=16 if mn[-2:] in ("ps", "pd") or mn.startswith(("p", "vp"))
                                  else 4 if mn.endswith("ss") else 8,
                                  ops=(a, b), mem=P[x]["k"] == "mem" or P[y]["k"] == "mem", text=mn0 + " " + ops))
            write(P[0], res, k)
        elif mn.startswith("f") and mn not in ("fs", "fwait") and x87(mn, P, k, mn0, ops):
            pass
        elif mn == "push" and n == 1:
            reg["rsp"] = V.lin([(raw("rsp"), 1)], -8 if X64 else -4)
            mem[reg["rsp"]] = (val(0), 8 if X64 else 4)
        elif mn == "pop" and n == 1:
            a = raw("rsp")
            hit = mem.get(a)
            write(P[0], hit[0] if hit else V.mk(("ld", 8 if X64 else 4, a)), k)
            reg["rsp"] = V.lin([(raw("rsp"), 1)], 8 if X64 else 4)
        elif mn == "leave":
            reg["rsp"] = raw("rbp")
            a = raw("rsp")
            hit = mem.get(a)
            reg["rbp"] = hit[0] if hit else V.mk(("ld", 4, a))
            reg["rsp"] = V.lin([(a, 1)], 4)
        elif mn == "call":
            for j in range(n):
                if P[j]["k"] in ("reg", "mem"):
                    val(j)
            ncall[0] += 1
            del fst[:]
            fst.append([V.mk(("ret", ncall[0], "st0")), k, False])
            for r in VOLATILE:
                reg[r] = V.mk(("ret" if r == "rax" else "clob", ncall[0], r))
            for a in [a for a in mem if not is_frame(V, a, sp)]:
                del mem[a]
        elif mn == "xchg" and n == 2 and P[0]["k"] == "reg" and P[1]["k"] == "reg":
            a, b = val(0), val(1)
            write(P[0], b, k)
            write(P[1], a, k)
        elif mn in ("cdqe", "cwde", "cdq", "cqo", "cwd"):
            a = raw("rax")
            if mn in ("cdqe", "cwde"):
                reg["rax"] = V.mk(("ext", mn, 0, a))
            else:
                reg["rdx"] = V.mk(("op", mn, (a,)))
        elif mn in ("div", "idiv", "mul") or (mn == "imul" and n == 1):
            a, d, x = raw("rax"), raw("rdx"), val(0) if n else None
            reg["rax"] = V.mk(("op", mn + ".a", (a, d, x)))
            reg["rdx"] = V.mk(("op", mn + ".d", (a, d, x)))
        elif mn.startswith("rep") or mn in ("movsb", "movsd", "movsw", "movsq", "stosb", "stosd", "stosw", "stosq") \
                and n == 0:
            for r in ("rcx", "rdi", "rsi"):
                reg[r] = V.mk(("clob", k, r))
        elif mn in NOWRITE or mn.startswith("j") or mn.startswith("set") and n == 1 and False:
            for j in range(n):
                if P[j]["k"] in ("reg", "mem") and mn != "push":
                    val(j)
        elif n >= 1 and P[0]["k"] in ("reg", "mem"):
            vs = tuple(val(j) for j in range(n))
            write(P[0], V.mk(("op", mn, vs)), k)
    return sites


# ------------------------------------------------------------------------------------------------- the two columns

def _globals_of_listing(text_ops, decoded):
    """Global identities of our relocated operands, from the listing text (`DWORD PTR ?gs@@3US@@A+4` -> '?gs@@3US@@A+4',
    `_tab[eax*4]` -> '_tab'), in operand order; None for an operand without one."""
    if not decoded or not (decoded[3] or decoded[2]):
        return None
    out = []
    for o in split_ops(text_ops):
        o2 = re.sub(r"\b(?:BYTE|WORD|DWORD|QWORD|TBYTE|FWORD|XMMWORD|MMWORD|OWORD)\s+PTR\s+", "", o.strip())
        o2 = re.sub(r"^(?:OFFSET\s+)?(?:FLAT:)?", "", re.sub(r"^[cdefgs]s:", "", o2))
        m = re.match(r"([A-Za-z_?@$.][\w?@$.]*)((?:\s*[+-]\s*\d+)?)", o2)
        if m and not re.fullmatch(r"\w+\$(?:\d+\$)?", m.group(1)) and m.group(1).lower() not in REGS and "[" not in m.group(1):
            if re.match(r"\s*\[", o2[m.end():]) and m.group(1).endswith("$"):
                out.append(None)
                continue
            out.append(m.group(1) + re.sub(r"\s", "", m.group(2)))
        else:
            out.append(None)
    return out


def column_ours(listing):
    """[(mn, ops, globals)] of our listing rows [(offset, mn, cs ops, listing ops, imm_reloc, mem_reloc)]."""
    out = []
    for off, mn, ops, lops, ir, mr in listing:
        out.append((mn, ops, _globals_of_listing(lops, (None, None, ir, mr))))
    return out


def column_orig(ins):
    return [(mn, ops, None) for mn, ops in ins]


# ------------------------------------------------------------------------------------------------- our sorts

# x64 (17.00): `x = y OP x` with x and y variables (OPASSIGN x <- the intrinsic's result): these leave x in the
# destination whatever the sort put first (addps / mulps / addpd / mulpd in dop2_PostLowerPreRegAllocGlobalOpts,
# andps / orps / xorps in LateGlobalOptimize); andpd / orpd / xorpd, cmpeqps and the packed integer ops keep the
# sort's order (docs/c2/symkeys.md section 13, probe tests/data/opsites/writeback17.cpp; c2scope issue #5)
WRITEBACK = {"addps", "mulps", "addpd", "mulpd", "andps", "orps", "xorps"}
SORT_FAM = {"OPADD": {"add"}, "OPMUL": {"mul"}, "OPAND": {"and"}, "OPOR": {"or"}, "OPXOR": {"xor"},
            "OPEQ": {"cmp"}, "OPNE": {"cmp"}, "OPINTRINSIC": {"add", "mul", "and", "or", "xor", "cmp", "min", "max", "avg"}}
CONST_KINDS = (7, 8, 9)


def il_instrs(lines):
    """[(tuple pointer, mnemonic, text)] of the I lines of an IL dump."""
    out = []
    for ln in lines:
        if ln.startswith("I "):
            p = ln.split()
            out.append((int(p[1], 16), p[2].lower(), ln))
    return out


def align_final(final, listing):
    """{listing index: final IL index} by mnemonic (pseudo-ops `_x` and pads left out)."""
    fi = [(j, m) for j, (_p, m, _t) in enumerate(final) if not m.startswith("_")]
    li = [(k, row[1].lower()) for k, row in enumerate(listing) if row[1].lower() not in ("npad", "db")]

    def key(m):
        return {"repe": "rep", "repne": "rep", "repz": "rep", "repnz": "rep"}.get(m, m)

    def fdst(t):
        """The final IL line's destination register (`esi=t389:1004 <- ..` -> esi), else ''."""
        body = t.split("|", 1)[-1].split(";")[0]
        if "<-" not in body:
            return ""
        d = re.match(r"\s*(\w+)=", body.split("<-", 1)[0])
        return REGS[d.group(1)][0] if d and d.group(1) in REGS else ""

    def ldst(row):
        """The listing instruction's first operand as a register (full name), else ''."""
        o = (row[2] or "").split(",")[0].strip().lower() if len(row) > 2 else ""
        return REGS[o][0] if o in REGS else ""

    def run(fk, lk):
        sm = difflib.SequenceMatcher(None, fk, lk, autojunk=False)
        out = {}
        for op, i1, i2, j1, j2 in sm.get_opcodes():
            if op == "equal":
                for a, b in zip(range(i1, i2), range(j1, j2)):
                    out[li[b][0]] = fi[a][0]
        return out
    out = run([key(m) for _j, m in fi], [key(m) for _k, m in li])
    # A run of one mnemonic (`mov` after `mov`) lets the plain alignment slide an inserted or missing instruction
    # anywhere along it (M&B 0x5094a0: the address `[esi+eax+164]` paired with the `mov esi, [g_game]` two before).
    # Where both sides name the destination register they must agree; the plain alignment stays where the
    # refined one pairs fewer instructions (a side whose registers are not read)
    wr = ("mov", "lea", "movzx", "movsx", "add", "sub", "and", "or", "xor", "imul", "shl", "shr", "sar", "inc", "dec",
          "neg", "not", "adc", "sbb")
    fd = [fdst(final[j][2]) if m in wr else "" for j, m in fi]
    ld = [ldst(listing[k]) if m in wr else "" for k, m in li]
    fine = run([(key(m), d) for (_j, m), d in zip(fi, fd)], [(key(m), d) for (_k, m), d in zip(li, ld)])
    return fine if len(fine) >= len(out) else out


IL_NAME = re.compile(r"(?:^|\s)(?:[\w.()]+=)?([^\s\[\]:=()]+):[0-9a-f]+")


def il_dst(line):
    """The first destination name of an IL line (`t76`, `a$1`), or None."""
    if not line or "|" not in line:
        return None
    body = line.split("|", 1)[1].split(";")[0]
    if "<-" not in body:
        return None
    dn = IL_NAME.findall(re.sub(r"\[[^\]]*\]:[0-9a-f]+", " ", body.split("<-", 1)[0]))
    return dn[0] if dn else None


def il_srcs(line):
    """Source names of an IL line (memory operands left out)."""
    if not line or "|" not in line:
        return []
    body = line.split("|", 1)[1].split(";")[0]
    if "<-" not in body:
        return []
    return IL_NAME.findall(re.sub(r"\[[^\]]*\]:[0-9a-f]+", " ", body.split("<-", 1)[1]))


def forced(codegen_line):
    """`x = x op y` in the codegen IL: the destination is one of the operands."""
    if not codegen_line or "|" not in codegen_line:
        return False
    body = codegen_line.split("|", 1)[1].split(";")[0]
    if "<-" not in body:
        return False
    d, s = body.split("<-", 1)
    dn = IL_NAME.findall(d)
    sn = [x for x in IL_NAME.findall(re.sub(r"\[[^\]]*\]:[0-9a-f]+", " ", s))]
    return bool(dn) and dn[0] in sn


def nonconst(e):
    return [i for i, o in enumerate(e[4]) if o["kind"] not in CONST_KINDS]


# ------------------------------------------------------------------------------------------------- analysis

ADDR2 = re.compile(r"\[(\w+):[0-9a-f]+\+(\w+):[0-9a-f]+\*(\d+)\+(-?\w+)\]")


def fold_addresses(sorts, ptrs, cgl, codegen, final, al, by_k, listing):
    """{event index: ([site], how)} for the pass-2 OPADD sorts of two non-constant operands whose tuple is no
    instruction of the codegen IL: such an add was folded into an address, `[A + B*s + d]` in the codegen IL, A its
    first sorted operand (the base) and B its second (the index). The sort records no pointer to the address it
    became, so the two are paired per source line, the k-th such sort with the k-th two-register address of the
    line (codegen IL order; an address repeated with the same two temps counted once), only where both counts are
    equal. A scale-1 address is a `[base + index]` site (kind sib) of the final instruction that has it, the base the
    register of A: the original's SIB order against ours is the sort's verdict (M&B 0x4caa40: `[edx+ecx]` against the
    original's `[ecx+edx]`, `swap 844`). A scaled index (`[p + i*4]`) is fixed by codegen, not by the sort."""
    in_cg = {q for q, _m, _t in cgl}
    cg_op = {q: t.split()[2] for q, _m, t in cgl}
    want = collections.defaultdict(list)
    reused = []     # tuple memory taken by another instruction after the fold: paired by operand names only
    for (i, e), p in zip(sorts, ptrs):
        if e[1] == 2 and e[2] == "OPADD" and nonconst(e) == [0, 1] and len(e[4]) <= 3:
            if p not in in_cg:
                want[e[3]].append(i)
            elif cg_op.get(p) not in ("OPADD", "add", "lea"):
                reused.append(i)
    if not want and not reused:
        return {}
    ev = dict(sorts)
    have, seen = collections.defaultdict(list), set()
    for q, _m, t in cgl:
        ln = t.split()
        line = int(ln[3]) if len(ln) > 3 and ln[3].isdigit() else None
        for m in ADDR2.finditer(t.split("|", 1)[-1].split(";")[0]):
            key = (m.group(1), m.group(2), m.group(3))
            if key in seen:
                continue
            seen.add(key)
            have[line].append((q, m.group(1), m.group(2), int(m.group(3))))
    out = {}
    pairs, used = [], set()
    for line, idx in want.items():
        adds = have.get(line, [])
        if len(adds) != len(idx):
            for i in idx:
                out[i] = ([], "its tuple is no instruction of the final code (folded into an address, or removed): "
                              "line %s has %d such sort(s) and %d two-register address(es), not paired" % (
                                  line, len(idx), len(adds)))
            continue
        pairs += list(zip(idx, adds))
        used.update((x[1], x[2], x[3]) for x in adds)

    def names(e):
        return [o["sym"].name for o in e[4][:2] if o.get("kind") in (1, 2) and o.get("sym") is not None]
    # Not paired by line (a sort made by the optimiser has line 0; a folded add's tuple memory reused by a later
    # instruction, `mov t144 <- [t67]`): a sort and an address that share a named operand (`_k`, not a temp), the
    # only such pair on both sides (14.00 tests/data/addr86/addr86.cpp f1: `$o60 + _k` sorted on line 0, the address
    # `[t138 + _k]` on line 5; `swap F 13` gives `[eax+edi]`)
    rest = [i for i in reused] + [i for i, (s_, _w) in out.items() if not s_]
    free = [x for line in have for x in have[line] if (x[1], x[2], x[3]) not in used]
    for i in rest:
        nm = [n for n in names(ev[i]) if not re.fullmatch(r"\$?[ot]\d+|\$S\d+", n)]
        hit = [x for x in free if any(n in (x[1], x[2]) for n in nm)]
        if nm and len(hit) == 1 and sum(1 for j in rest if set(nm) & set(names(ev[j]))) == 1:
            pairs.append((i, hit[0]))
            free.remove(hit[0])
            out.pop(i, None)
    for i, (q, a, b, sc) in pairs:
        if sc != 1:
            out[i] = ([], "folded into the scaled address `[%s + %s*%d]`: codegen puts the scaled operand in the "
                          "index whatever the sort" % (a, b, sc))
            continue
        # the final IL names the address's temps with their registers (`[ecx=t138:1004+eax=t67:1004*1+0]`;
        # tuple memory is reused after codegen, so the codegen tuple is no key): every instruction with it
        pat = re.compile(r"\[(\w+)=%s:[0-9a-f]+\+(\w+)=%s:[0-9a-f]+\*1\+" % (re.escape(a), re.escape(b)))
        # x64 (17.00): NColor renumbers the temps after codegen (`[t224+t190]` is `[rdi=t218+rdx=t220]` in the
        # final IL), but the instruction keeps its codegen tuple: the address of that tuple, by position
        any2 = re.compile(r"\[(\w+)=\w+:[0-9a-f]+\+(\w+)=\w+:[0-9a-f]+\*1\+")
        sites = []
        for k, j in sorted(al.items()):
            fm = pat.search(final[j][2])
            if not fm and final[j][0] == q:     # x86: an operand loaded into a temp after codegen (`_k` -> t142)
                fm = any2.search(final[j][2])
            if not fm:
                continue
            for x in by_k.get(k, []):
                if x["kind"] == "sib" and re.search(r"\[%s \+ %s\b" % (fm.group(1), fm.group(2)), x["text"]):
                    sites.append(x)
        sites = sites[:1] if len({x["ops"] for x in sites}) == 1 else sites   # one address used twice
        if len(sites) != 1:
            out[i] = ([], "folded into the address `[%s + %s]` (codegen tuple %x): %d sites in our final code" % (
                a, b, q, len(sites)))
            continue
        out[i] = (sites, " (folded into the address `%s`: the base is its first operand)" % sites[0]["text"])
    return out


def analyse(f, bundle_f, orig, symkeys):
    """-> [rec] per pass-2 sort of f: dict(e, idx, status, why, want (operand indices in the wanted order), ours,
    theirs)."""
    listing = bundle_f["listing"]
    final = il_instrs(bundle_f["final"])
    cgl = il_instrs(bundle_f.get("codegen") or [])
    codegen = {p: t for p, _m, t in cgl}
    cg_op = {p: t.split()[2] for p, _m, t in cgl}
    cg_def = {}
    for p, _m, t in cgl:
        d = il_dst(t)
        if d and re.fullmatch(r"t\d+", d):
            cg_def.setdefault(d, p)
    low = il_instrs(bundle_f.get("lowered") or [])
    low_text = {q: t.split("|", 1)[-1].split(";")[0].strip() for q, _m, t in low}
    low_w = collections.defaultdict(list)
    for q, m, t in low:
        d = il_dst(t)
        if d:
            low_w[d].append((q, m, t))

    def lowered_op(name):
        """The lowered instruction that computes temp `name`: its one writer that is no copy, else through its one
        copy (`movaps R <- T`) to T's; None when that is not unique."""
        for _ in range(8):
            ws = low_w.get(name, [])
            ops = [w for w in ws if w[1] not in COPY]
            if len(ops) == 1:
                return ops[0][0]
            if ops or len(ws) != 1 or "[" in ws[0][2].split("<-", 1)[-1]:
                return None
            ss = il_srcs(ws[0][2])
            if len(ss) != 1:
                return None
            name = ss[0]
        return None
    cg_asg = collections.defaultdict(list)      # temp -> variables assigned from it (`OPASSIGN x <- t89`)
    for _p, _m, t in cgl:
        d, ss = il_dst(t), il_srcs(t)
        if t.split()[2] == "OPASSIGN" and d and not re.fullmatch(r"t\d+", d) and len(ss) == 1 and \
                "[" not in t.split("|", 1)[1].split("<-")[0]:
            cg_asg[ss[0]].append(d)

    def writeback(p, dn):
        """The variable of an intrinsic's arguments that its result is assigned to (`x = f(y, x)`), or None."""
        leaves = set()
        for x in il_srcs(codegen.get(p)):
            q = cg_def.get(x)
            if q is not None and cg_op.get(q) == "OPARG":
                leaves.update(y for y in il_srcs(codegen[q]) if not re.fullmatch(r"t\d+", y))
        return next((v for v in cg_asg.get(dn, []) if v in leaves), None)
    ptrs = bundle_f["ptrs"]
    sorts = [(i, e) for i, e in enumerate(f.events) if symkeys.is_sort(e)]
    if len(ptrs) != len(sorts):
        raise SystemExit("opsites: %d sort pointers traced for %d sorts of %s" % (len(ptrs), len(sorts), f.name))
    V = Vals()
    glob = [{}, {}]

    def gid_for(c):
        def g(ident):
            d = glob[c]
            if ident not in d:
                d[ident] = len(d)
            return V.mk(("g", d[ident]))
        return g
    oc_ = column_ours(listing)
    taddr = getattr(orig, "addrs", None)
    # past a jump table inside the function (tsweep cuts its addresses there) is data, not code
    tc_ = column_orig(orig[:len(taddr)] if taddr is not None and len(taddr) < len(orig) else orig)
    ours_sites = run_column(V, oc_, gid_for(0), block_starts(oc_, [x[0] for x in listing]))
    orig_sites = run_column(V, tc_, gid_for(1), block_starts(tc_, taddr))
    al = align_final(final, listing)
    by_k = collections.defaultdict(list)
    for s in ours_sites:
        by_k[s["k"]].append(s)

    def skey(s):
        return (s["kind"], s["fam"], s["w"], tuple(sorted(s["ops"])))

    def lkey(s):
        return (s["fam"], tuple(sorted(s["ops"])))
    oc, tc = collections.defaultdict(list), collections.defaultdict(list)
    for s in ours_sites:
        oc[skey(s)].append(s)
    for s in orig_sites:
        tc[skey(s)].append(s)
    olc, tlc = collections.defaultdict(list), collections.defaultdict(list)
    for s in ours_sites:
        olc[lkey(s)].append(s)
    for s in orig_sites:
        tlc[lkey(s)].append(s)

    def partner(s):
        a, b = oc[skey(s)], tc.get(skey(s), [])
        if a and len(a) == len(b):
            return b[a.index(s)], ""
        if len(olc[lkey(s)]) == 1 and len(tlc.get(lkey(s), [])) == 1:
            return tlc[lkey(s)][0], " (paired by values alone: %s in the original)" % tlc[lkey(s)][0]["kind"]
        if not b and not tlc.get(lkey(s)):
            return None, "no site in the original with these operand values"
        return None, "the original has %d such sites, ours %d" % (len(b) or len(tlc.get(lkey(s), [])),
                                                                  len(a) if b else len(olc[lkey(s)]))
    folded = fold_addresses(sorts, ptrs, cgl, codegen, final, al, by_k, listing)
    recs = []
    for (i, e), p in zip(sorts, ptrs):
        if e[1] != 2:
            continue
        r = dict(e=e, idx=i, ptr=p, status="?", why="", want=None, ours=None, theirs=None)
        recs.append(r)
        nc = nonconst(e)
        if len(e[4]) < 2:
            r["status"], r["why"] = "fixed", "one operand"
            continue
        if len(nc) < 2:
            r["status"], r["why"] = "fixed", "a constant operand sorts last"
            continue
        if len(e[4]) > 2 and not (i in folded and folded[i][0]):   # `[a + b + 8]`: the constant sorts last
            r["status"], r["why"] = "n-ary", "%d operands: chains are not read" % len(e[4]) + (
                "; " + folded[i][1] if i in folded else "")
            continue
        if forced(codegen.get(p)):
            r["status"], r["why"] = "forced", "the codegen IL writes one of the operands (`x = x op y`): `op x, y` " \
                "whatever the order"
            continue
        fams = SORT_FAM.get(e[2], set())
        cand = [s for k in al if final[al[k]][0] == p for s in by_k.get(k, []) if s["fam"] in fams]
        how = ""
        dn = il_dst(codegen.get(p))
        if not cand and e[2] == "OPINTRINSIC" and low:
            # an intrinsic is lowered into new tuples (`movaps T <- x; andps T <- T, y; movaps R <- T`) made in
            # the memory of freed ones (its OPARGs' among them, but in no fixed relation to this intrinsic): the
            # instruction is the one that computes its result R in the lowered IL, found through the copies
            q = lowered_op(dn) if dn else None
            js = [k for k in al if final[al[k]][0] == q] if q is not None else []
            cand = [s for k in js for s in by_k.get(k, []) if s["fam"] in fams]
            if not cand:
                r["status"] = "gone"
                r["why"] = ("its lowered instruction `%s` is `%s` in the final code, no site" % (
                    low_text[q], listing[js[0]][1] + " " + listing[js[0]][2]) if js else
                    "its lowered instruction `%s` is no instruction of the final code" % low_text[q] if q is not None
                    else "no single lowered instruction computes its result %s" % dn)
                continue
            how = " (its lowered instruction)"
        if not cand and dn and re.fullmatch(r"t\d+", dn) and not (e[2] == "OPINTRINSIC" and low):
            # lowered into a new tuple (an intrinsic): the final instruction that writes the sort's result temp
            cand = [s for k in al if il_dst(final[al[k]][2]) == dn for s in by_k.get(k, []) if s["fam"] in fams]
            how = " (found by its result %s)" % dn
        if not cand and codegen.get(p):
            # x87: `fmul m` takes the tuple of the load it folds (the OPCONVERT that defined a source temp)
            # (through conversions and copies: `fadd m` of a spilled float takes the tuple of its store's source)
            # Only those: any other definition (an intrinsic's OPARG, c2scope issue #3) is no load folded into this
            # tuple, and its tuple's memory may hold an unrelated lowered instruction in the final code.
            dps, todo = set(), [(x, 0) for x in il_srcs(codegen[p])]
            while todo:
                x, d = todo.pop()
                q = cg_def.get(x)
                if q is None or cg_op.get(q) not in ("OPCONVERT", "OPPAREN", "OPASSIGN") or q in dps:
                    continue
                dps.add(q)
                if d < 4:
                    todo += [(y, d + 1) for y in il_srcs(codegen[q])[:1]]
            cand = [s for k in al if final[al[k]][0] in dps for s in by_k.get(k, []) if s["fam"] in fams]
            how = " (found by the tuple of a source's definition)" if cand else ""
        if not cand and i in folded:
            # an OPADD folded into an address (`[base + index]`): its first operand is the base (M&B 0x4caa40)
            cand, how = folded[i]
            if not cand:
                r["status"], r["why"] = "gone", how
                continue
        if not cand:
            js = [k for k in al if final[al[k]][0] == p]
            r["status"] = "gone"
            r["why"] = ("its tuple is `%s` in the final code, no %s site" % (listing[js[0]][1] + " " + listing[js[0]][2], e[2])
                        if js else "its tuple is no instruction of the final code (folded into an address, or removed)")
            continue
        if len(cand) > 1:
            cand = [s for s in cand if s["kind"] != "sib"] or cand
        if len(cand) > 1:
            r["status"], r["why"] = "ambiguous", "%d sites in its instruction" % len(cand)
            continue
        s = cand[0]
        r["ours"] = s
        r["why"] = how
        if s["ops"][0] == s["ops"][1]:
            r["status"], r["why"] = "equal", "both operands hold the same value"
            continue
        wb = writeback(p, dn) if e[2] == "OPINTRINSIC" else None
        if wb and split_ins(listing[s["k"]][1], "")[0].lstrip("v") in WRITEBACK:
            r["status"] = "hidden"
            r["why"] = "`%s = ... %s ...`: %s keeps %s in the destination whatever the sort" % (
                wb, wb, listing[s["k"]][1], wb)
            continue
        if X64 and e[2] == "OPADD" and s["kind"] in ("int", "sib") and \
                sum(1 for i in nc[:2] if e[4][i]["kind"] == 6 and e[4][i].get("mem")) == 1:
            # `p + *q`: the load goes where codegen puts it (`add p, [q]`, or `mov r, [q]; add r, p`; the index of
            # an address) whatever the sort says
            r["status"] = "memory"
            r["why"] = "a load operand (%s): placed by codegen, not by the sort" % ", ".join(
                symkeys.opname(e[4][i]) for i in nc[:2] if e[4][i]["kind"] == 6)
            continue
        t, why = partner(s)
        if t is None:
            r["status"], r["why"] = "unpaired", why
            continue
        r["theirs"] = t
        if s.get("hide") or t.get("hide"):
            r["status"], r["why"] = "hidden", (s.get("hide") or t.get("hide")) + why
            continue
        if s["mem"] or t["mem"]:
            r["status"] = "memory"
            r["why"] = "a memory operand (%s): the encoding is the same whichever operand comes first" % (
                "ours" if s["mem"] and not t["mem"] else "the original's" if t["mem"] and not s["mem"] else "both")
            continue
        if t["ops"] == s["ops"]:
            r["status"], r["want"] = "same", [nc[0], nc[1]]
        elif t["ops"] == s["ops"][::-1]:
            r["status"], r["want"] = "swap", [nc[1], nc[0]]
        else:
            r["status"], r["why"] = "unpaired", "operand values differ"
        r["why"] += why
    # one instruction read for two sorts (a lowered tuple found through a shared source): neither is trusted
    # (the same tuple sorted twice in the pass is one sort, read once)
    claim = collections.defaultdict(list)
    for r in recs:
        if r["ours"] is not None:
            claim[id(r["ours"])].append(r)
    for rs in claim.values():
        if len({r["ptr"] for r in rs}) > 1:
            for r in rs:
                if r["want"] is not None or r["status"] in ("memory", "unpaired", "equal"):
                    r["status"], r["want"] = "ambiguous", None
                    r["why"] = "its instruction is also the one found for %d other sort(s)" % (len(rs) - 1)
    return recs


def site_specs(f, recs, symkeys):
    """`LINE:A>B` per verdict (same and swap); a spec that also selects a sort with the other wanted order (same
    line, same operand names) is dropped, with both sorts marked ambiguous."""
    specs, by_spec = [], collections.OrderedDict()
    for r in recs:
        if r["want"] is None:
            continue
        e = r["e"]
        a, b = (symkeys.opname(e[4][i]) for i in r["want"])
        if a == b or ">" in a:
            r["status"], r["why"] = "ambiguous", "the two operands print alike (%s): no --site names them" % a
            r["want"] = None
            continue
        sp = "%d:%s>%s" % (e[3], a, b)
        by_spec.setdefault(sp, []).append(r)
    want_of = {r["idx"]: r["want"] for r in recs if r["want"] is not None}
    for sp, rs in by_spec.items():
        st = symkeys.parse_site(sp)
        bad = []
        for e, ia, ib in symkeys.site_events(f, st, 2):
            idx = next((i for i, x in enumerate(f.events) if x is e), None)
            w = want_of.get(idx)
            if w is not None and w != [ia, ib] and w == [ib, ia]:
                bad.append(idx)
        if bad:
            for r in rs:
                r["status"], r["why"], r["want"] = "ambiguous", "%s also selects a sort that wants the other order" % sp, None
            for r in recs:
                if r["idx"] in bad and r["want"] is not None:
                    r["status"], r["why"], r["want"] = "ambiguous", "%s selects it too, with the other order" % sp, None
            continue
        specs.append((sp, rs))
    return [(sp, rs) for sp, rs in specs if all(r["want"] is not None for r in rs)]


def report(f, recs, specs, listing, orig, symkeys, out=sys.stdout, show_all=True):
    cnt = collections.Counter(r["status"] for r in recs)
    oaddr = [x[0] for x in listing]
    taddr = getattr(orig, "addrs", None) or list(range(len(orig)))
    w = out.write
    w("#### %s: wanted operand orders read off the original's code (opsites; DovaSinS's value pairing)\n" % f.name)
    w("# %d pass-2 sorts: %d same, %d swap (wanted orders: %d --site specs); not read: %s\n" % (
        len(recs), cnt["same"], cnt["swap"], len(specs),
        ", ".join("%d %s" % (n, k) for k, n in cnt.most_common() if k not in ("same", "swap")) or "none"))
    w("# K = the sort's ordinal as `swap FUNC K` takes it (c2force; every pass counted, 0-based): a `swap` row is "
      "`swap %s K`\n" % f.name)
    ordk = symkeys.sort_ordinals(f)
    for r in recs:
        if not show_all and r["status"] not in ("same", "swap"):
            continue
        e = r["e"]
        names = [symkeys.opname(o) for o in e[4]]
        w("K %4s line %4d %-11s %-9s ours: %s" % (ordk.get(r["idx"], "?"), e[3], e[2], r["status"], ", ".join(names)))
        if r["want"] is not None:
            w("   want: %s" % ", ".join(names[i] for i in r["want"] + [j for j in range(len(names)) if j not in r["want"]]))
        w("\n")
        if r["ours"] is not None:
            w("%34s ours %s\n" % ("", "+0x%x %s" % (oaddr[r["ours"]["k"]], r["ours"]["text"])))
        if r["theirs"] is not None:
            tk = r["theirs"]["k"]
            ta = taddr[tk] if tk < len(taddr) else "#%d" % tk
            w("%34s orig %s\n" % ("", "%s %s" % (("0x%x" % ta) if isinstance(ta, int) else ta, r["theirs"]["text"])))
        if r["why"] and r["status"] not in ("same", "swap"):
            w("%34s (%s)\n" % ("", r["why"].strip()))


# ------------------------------------------------------------------------------------------------- tracing

def _node_reg():
    """The register that holds the sorted node at the sort hook's exit (its first exit field: `edi>8`, `ebp>4~..`)."""
    import symkeys
    x = symkeys.HOOKS["sort"].split("/x", 1)[1]
    return re.match(r"([a-z]{3})", x).group(1)


def il_passes():
    """(codegen pass, lowered pass, final pass) hook names of this build's IL dump: the IL at the entry of
    dop2_Codegen (the VC6 back ends: Lower), of the pass after it (dop2_PostLowerPreRegAllocGlobalOpts: the tuples just lowered, before
    any optimisation or register allocation of the machine instructions) and of EncEmitFunc."""
    import c2il
    names = list(c2il.DEFAULT)
    final = next((n for n in names if "EncEmitFunc" in n), names[-1])
    cg = next((n for n in names if re.search(r"dop2_Codegen@", n)), None)
    # the VC6 back ends (table key `frontend`): 12.00.8966 has no dop2_Codegen, and 13.00.9044's runs before the adds are
    # folded into addresses; the IL dop2_Codegen has elsewhere is Lower's there
    cg = (c2trace.c2build.get("frontend") or {}).get("lower") or cg
    low = next((n for n in names if re.search(r"dop2_PostLower", n)), None)
    return cg, low, final


def trace_bundle(src, cl, keep=None, func=None, trim=False):
    """One traced compile: the symkeys events (Func list), and per function the sort pointers, the IL at codegen and
    at the encoder, and our listing.  -> (funcs, bundle dict).  func: only the functions c2trace.func_match()es
    (symkeys.parse's want: the rest of a big unit is neither parsed nor exported). trim: symkeys --trim (the unit
    without the definitions func does not reach)."""
    import symkeys, c2il, tsweep
    roles = [r for r in symkeys.HOOKS if r not in symkeys.IMM_ROLES]
    specs = [symkeys.HOOKS[r] for r in roles]
    si = roles.index("sort")
    specs[si] = specs[si] + "," + _node_reg()
    cg, low, fin = il_passes()
    ils = [p for p in (cg, low, fin) if p]
    symkeys.ROLE.clear()
    symkeys.ROLE.update(enumerate(roles))
    import tempfile
    keep = keep or tempfile.mkdtemp(prefix="opsites_")
    tr = symkeys.trimmed(src, func, keep) if trim else None
    symkeys.progress("tracing %s (%s, IL dumps)" % (os.path.basename(src), "trimmed: " + tr[2] if tr else
                                                    "one compile of the whole unit, every function logged"))
    img, hooks, rc, out, text = c2trace.run_trace(tr[0] if tr else src, specs + [p + c2il.SPEC for p in ils],
                                                  (tr[1] + cl) if tr else cl, maxn=None, func=False, keep=keep,
                                                  quiet=True)
    if rc:
        sys.stdout.write(out)
    symkeys.progress("traced: log %.1f MB; parsing" % (len(text) / 1e6))
    funcs = symkeys.parse(text, hooks, img, want=(lambda n: c2trace.func_match(func, n)) if func else None)
    symkeys.progress("parsed %d function%s" % (len(funcs), "" if len(funcs) == 1 else "s"))
    ptrs, ildump = _parse_extra(text, img, si, len(roles), [p for p in ils], symkeys)
    asm = os.path.join(keep, os.path.splitext(os.path.basename(src))[0] + ".asm")
    b = dict(version=BUNDLE_VERSION, build=c2trace.c2build.name(), src=os.path.abspath(src), cl=cl,
             export=symkeys.to_json(funcs), funcs={})
    for f in funcs:
        if not f.name:
            continue
        try:
            lst = listing_rows(asm, f.name, tsweep)
        except (KeyError, ValueError, TypeError):    # TypeError: a listing tsweep cannot decode (PowerPC)
            lst = None
        d = ildump.get(f.name, {})
        b["funcs"][f.name] = dict(ptrs=ptrs.get(f.order, []), codegen=d.get(cg, []), final=d.get(fin, []),
                                  listing=lst)
        if low:
            b["funcs"][f.name]["lowered"] = d.get(low, [])
    return funcs, b


def listing_rows(asm, name, tsweep=None):
    if tsweep is None:
        import tsweep
    l = tsweep.listing_instrs(asm, name)
    cs = tsweep.cs_text(l)
    dec = l.decoded or [None] * len(l)
    return [[ad, c[0], c[1], x[1], bool(d and d[2]), bool(d and d[3])] for x, c, d, ad in zip(l, cs, dec, l.addrs)]


def _parse_extra(text, img, si, nroles, ilnames, symkeys):
    """Per function (keyed by its SymInit line, as symkeys.parse orders them): the sorted node of every operand sort
    that symkeys counts (MscMergeSort called from OptLeftWeightTree), and per function name the IL dumps."""
    lines = text.splitlines()
    groups, thr, delta = collections.OrderedDict(), "0", 0
    for i, ln in enumerate(lines):
        if ln.startswith("# thread "):
            thr = ln.split()[2]
        elif ln.startswith("# c2trace base "):
            delta = int(ln.split()[3], 16) - img.base
        else:
            groups.setdefault(thr, []).append((i, ln))
    init = [r for r in symkeys.ROLE if symkeys.ROLE[r] == "init"][0]
    ptrs, il = {}, {}
    for _t, g in groups.items():
        cur, st, ilcur = None, [], None
        for i, ln in g:
            if ln.startswith("T "):
                if ilcur is not None:
                    ilcur.append(ln[2:])
                continue
            if not (ln.startswith("E ") or ln.startswith("X ")):
                continue
            ilcur = None if ln.startswith("E ") else ilcur
            head, _, rest = ln.partition("|")
            hd = head.split()
            hk = int(hd[3])
            if hk == init and hd[0] == "E":
                cur = ptrs.setdefault(i, [])
            elif hk == si:
                v = rest.split()
                if hd[0] == "E":
                    st.append((int(v[0], 16) - delta) & 0xffffffff if v and v[0] != "?" else 0)
                elif st and st.pop() == symkeys.SORT_RET and cur is not None:
                    cur.append(int(v[-1], 16) if v and v[-1] != "?" else None)
            elif hk >= nroles and hd[0] == "E" and '"' in rest:
                name = rest.split('"')[1]
                ilcur = il.setdefault(name, {}).setdefault(ilnames[hk - nroles], [])
                if ilcur:              # a function compiled twice at that pass: keep the last
                    del ilcur[:]
    return ptrs, il


# ------------------------------------------------------------------------------------------------- symkeys entry

def load_json(path):
    """A JSON file, gzip-compressed when its name ends in .gz (the test fixtures)."""
    import gzip
    with (gzip.open(path, "rt") if path.endswith(".gz") else open(path)) as fp:
        return json.load(fp)


def truth(f, recs, g, symkeys):
    """Verdicts against a traced variant g that has the original's orders (a draft whose code matches, or the
    compiled source change): sorts paired as `compare` pairs them.  -> Counter of 'verdict/real' ('swap/swap' right,
    'same/swap' wrong, 'hidden/swap' a real change not read, '../nopair' no partner sort in g)."""
    sa, sb = symkeys.sort_sig(f), symkeys.sort_sig(g)
    evs = [i for i, e in enumerate(f.events) if symkeys.is_sort(e) and e[1] == 2 and len(e[4]) >= 2]
    key = dict(zip(evs, sa.keys()))
    out = collections.Counter()
    for r in recs:
        k = key.get(r["idx"])
        if k is None or k not in sb or set(symkeys.sigord(sa[k])) != set(symkeys.sigord(sb[k])):
            out[r["status"] + "/nopair"] += 1
            continue
        out[r["status"] + "/" + ("same" if symkeys.sigord(sa[k]) == symkeys.sigord(sb[k]) else "swap")] += 1
    return out


def prepare(a, cl, symkeys):
    """symkeys.py `levers` / `sites` with --asm-vs: trace (or load --asm-ours), read the wanted orders, print them;
    for levers set a.site to them and point a.from_ at an export of the trace.  Returns True when the command is
    done (sites)."""
    import tsweep, tempfile
    if a.asm_ours:
        b = load_json(a.asm_ours)
        funcs = symkeys.from_json(b["export"])
    elif a.from_:
        sys.exit("--asm-vs needs our compile's IL and listing: give <src> (traced here) or --asm-ours BUNDLE.json "
                 "(written by --asm-save), not --from")
    else:
        if not a.src:
            sys.exit("need <src> or --asm-ours")
        # --asm-save keeps every function (a saved bundle may be read again with another --func)
        funcs, b = trace_bundle(a.src, cl, keep=a.keep, func=None if a.asm_save else a.func,
                                trim=getattr(a, "trim", False))
    if a.asm_save:
        json.dump(b, open(a.asm_save, "w"))
        print("# wrote %s" % a.asm_save)
    sel = [f for f in funcs if f.name and c2trace.func_match(a.func, f.name)]
    if not sel:
        sys.exit("no function matching %s" % a.func)
    if len(sel) > 1:
        exact = [f for f in sel if f.name == a.func]
        sel = exact or sel
        if len(sel) > 1:
            sys.exit("--asm-vs: --func %s selects %d functions (%s); name one" % (a.func, len(sel),
                                                                                 ", ".join(f.name for f in sel)))
    f = sel[0]
    bf = b["funcs"].get(f.name)
    if not bf or not bf.get("listing"):
        sys.exit("--asm-vs: no listing of %s in our compile" % f.name)
    orig = tsweep.orig_instrs(a.asm_vs)
    recs = analyse(f, bf, orig, symkeys)
    specs = site_specs(f, recs, symkeys)
    rows = bf["listing"]
    report(f, recs, specs, rows, orig, symkeys, show_all=a.cmd == "sites" or a.asm_all)
    if a.cmd == "sites":
        return True
    want = [(sp, rs) for sp, rs in specs if a.asm_keep or any(r["status"] == "swap" for r in rs)]
    a.site = list(a.site or []) + [sp for sp, _rs in want]
    print("# %d --site specs from the original's code (%s): %s" % (
        len(want), "every order read, kept ones included" if a.asm_keep else
        "the orders to change; --asm-keep also holds the %d read as already right" % (len(specs) - len(want)),
        " ".join("'%s'" % sp for sp, _ in want)))
    if not a.site and not a.sites_file:
        print("# nothing to search for: no wanted order read")
        return True
    fd, tmp = tempfile.mkstemp(suffix=".json", prefix="opsites_")
    with os.fdopen(fd, "w") as fp:
        json.dump(b["export"], fp)
    import atexit
    atexit.register(lambda: os.path.exists(tmp) and os.unlink(tmp))
    a.from_, a.src = tmp, None
    a.func = f.name
    return False


# ------------------------------------------------------------------------------------------------- CLI (tests)

def write_orig(rows, path, name):
    """Our listing rows as an ORIG.s ('+0xOFF  mnemonic  operands'), relocated operands written as the original's
    disassembly names them (`[rip -> NAME]` on x64, an address per symbol on x86; calls to `NAME`)."""
    addr = {}
    with open(path, "w") as fp:
        fp.write("%s  (from our listing: opsites.py orig)\n" % name)
        for off, mn, ops, lops, ir, mr in rows:
            g = _globals_of_listing(lops, (None, None, ir, mr)) or []
            P = split_ops(ops)
            if mn == "call" and g and g[0]:
                ops = g[0]
            elif mn.startswith(("j", "loop")):
                pass                                    # a label in the function: its offset, as capstone has it
            elif mr or ir:
                q = []
                for j, o in enumerate(P):
                    nm = g[j] if j < len(g) else None
                    if nm and "[" in o and "rip" in o:
                        o = re.sub(r"\[rip(?: [+-] (?:0x[0-9a-f]+|\d+))?\]", "[rip -> %s]" % nm, o)
                    elif nm and not X64:
                        va = addr.setdefault(nm, 0x10000000 + 0x100 * len(addr))
                        if "[" in o:
                            o = re.sub(r"\[(.*?)\]", lambda m: "[%s]" % (
                                ("%s + 0x%x" % (re.sub(r"\s*[+-]\s*(0x[0-9a-f]+|\d+)$", "", m.group(1)), va))
                                if re.search(r"[a-z]{2}", m.group(1)) else "0x%x" % va), o)
                        else:
                            o = "0x%x" % va
                    q.append(o)
                ops = ", ".join(q)
            fp.write("+0x%x  %s  %s\n" % (off, mn, ops))


def main(argv):
    ap = argparse.ArgumentParser(prog="opsites.py", usage=__doc__)
    ap.add_argument("cmd", choices=("orig",))
    ap.add_argument("src")
    ap.add_argument("--func", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--keep")
    cl = []
    if "--" in argv:
        k = argv.index("--")
        argv, cl = argv[:k], argv[k + 1:]
    a = ap.parse_args(argv)
    import tempfile, tsweep
    keep = a.keep or tempfile.mkdtemp(prefix="opsites_")
    _img, _h, rc, out, _log = c2trace.run_trace(a.src, [], cl, keep=keep, quiet=True)
    if rc:
        sys.stdout.write(out)
    asm = os.path.join(keep, os.path.splitext(os.path.basename(a.src))[0] + ".asm")
    write_orig(listing_rows(asm, a.func, tsweep), a.out, a.func)
    print("wrote %s" % a.out)
    return 0


if __name__ == "__main__":
    sys.exit(c2trace.pipe_safe(main, sys.argv[1:]))
