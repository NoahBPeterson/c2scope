#!/usr/bin/env python3
"""iselsim.py: c2's instruction selection (Lower, phase 3 of dop2_Codegen), predicted from the IL alone.

For every IL instruction at dop2_Codegen's entry whose tuple survives to dop2_PostLowerPreRegAllocGlobalOpts's
entry (same tuple address and same source line: Lower frees tuples and reuses their addresses), predict the x86
opcode Lower gives it, and for arguments the operand shape (push / mov into ecx / lea into ecx / x87 store).
The rules are stated in docs/c2/isel.md section 15; each prediction names the rule that made it.

    python3 tools/iselsim.py [-v] [--rule NAME|shape] [--any-line] [dir ...]
        (default dirs: work/c2model/layall40, fitted, then layallh40, unseen; the first dir also gives the
        most-common-opcode baseline. -v prints misses; --any-line counts a tuple as surviving on its address
        alone, which adds the reused tuples whose line changed.)
"""
import glob
import os
import re
import sys
from collections import Counter, defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CODEGEN = "@dop2_Codegen@4"
POST = "@dop2_PostLowerPreRegAllocGlobalOpts@4"


# ---------------------------------------------------------------- parsing

class Ins:
    __slots__ = ("tup", "op", "line", "dsts", "srcs", "trail", "text", "idx", "block", "cases", "dk", "sk")

    def __init__(self, text, idx, block):
        self.text = text
        p = text.split(None, 5)
        self.tup, self.op, self.line = p[1], p[2], p[3]
        rest = p[5] if len(p) > 5 else ""
        body, _, trail = rest.partition(" ; ")
        body = body.lstrip("| ")
        d, _, s = body.partition("<-")
        self.dsts = d.split()
        self.srcs = s.split()
        self.trail = trail
        self.idx = idx
        self.block = block
        self.cases = []
        self.dk = self.sk = None                         # leaf kinds of dsts / srcs (`K` lines, c2il --leafkind)


def sections(path):
    out, cur = {}, None
    with open(path) as f:
        for l in f:
            if l.startswith("== "):
                name = l.split()[1]
                cur = out.setdefault(name, []) if name not in out else None
                continue
            if cur is not None:
                cur.append(l.rstrip("\n"))
    return out


def instrs(lines):
    res, blk = [], 0
    for l in lines:
        s = l.strip()
        if s.startswith("B ") or s.startswith("L "):
            blk += 1
        elif s.startswith("I "):
            res.append(Ins(s, len(res), blk))
        elif s.startswith("K ") and res and s.split()[1] == res[-1].tup:
            d, _, r = s.split(" ", 2)[2].partition("|")
            res[-1].dk, res[-1].sk = [int(k) for k in d.split()], [int(k) for k in r.split()]
        elif s.startswith("C ") and res and res[-1].op == "OPSWITCH":
            c = s.split()
            res[-1].cases.append((int(c[2]), int(c[3]), c[4]))
    return res


def ty(opnd):
    """type code after the last ':' (e.g. '1004'), '' when none."""
    return opnd.rsplit(":", 1)[-1] if ":" in opnd else ""


def leaf(opnd):
    o = opnd.split("=", 1)[-1] if re.match(r"^[a-z]{2,3}=", opnd) else opnd
    return o.rsplit(":", 1)[0]


def kind(opnd):
    o = leaf(opnd)
    if o.startswith("["):
        return "mem"
    if re.match(r"^-?\d+$", o):
        return "const"
    if o == "fconst" or o.startswith("__real@"):
        return "fconst"
    if re.match(r"^t\d+$", o):
        return "tmp"
    if re.match(r"^s\d+$", o):
        return "sym"
    if o.startswith("_g_") or o.startswith("?") or o.startswith("__"):
        return "global"
    if o.startswith("_"):
        return "var"
    return "other"


def is_float(t):
    return t[:1] == "5"


def addr_of(ins, i=0):
    return ("s%d=&" % i) in ins.trail


class Func:
    def __init__(self, ins):
        self.ins = ins
        self.uses = defaultdict(list)                 # temp leaf -> instructions reading it
        self.defs = {}
        for x in ins:
            for o in x.srcs:
                if kind(o) == "tmp":
                    self.uses[leaf(o)].append(x)
            for o in x.dsts:
                if kind(o) == "tmp":
                    self.defs[leaf(o)] = x

    def consumer(self, x, ops=None):
        if not x.dsts:
            return None
        for u in self.uses.get(leaf(x.dsts[0]), []):
            if u.idx > x.idx and (ops is None or u.op in ops):
                return u
        return None


# ---------------------------------------------------------------- calling conventions

def callee_conv(call):
    """'thiscall', 'fastcall', 'stdcall', 'cdecl' or 'indirect' from the OPCALL's target."""
    tgt = leaf(call.srcs[0]) if call.srcs else ""
    if ("s0=" + tgt) not in call.trail:                 # target is not a function symbol: through a pointer
        return "indirect"
    if tgt.startswith("?"):
        k = tgt.find("@@")                               # end of the qualified name; then the function class
        cls = tgt[k + 2:k + 5] if k > 0 else ""
        cc = {"A": "cdecl", "B": "cdecl", "G": "stdcall", "H": "stdcall", "I": "fastcall", "J": "fastcall",
              "E": "thiscall", "F": "thiscall"}
        if cls[:1] in ("Y", "S", "K", "C", "T", "D", "L"):  # global or static member: convention next
            return cc.get(cls[1:2], "cdecl")
        if cls[:1] in "ABEFIJMNQRUV" and cls:            # non-static member: cv qualifier, then convention
            return cc.get(cls[2:3], "thiscall")
        return "cdecl"
    if tgt.startswith("@"):
        return "fastcall"
    return "cdecl"


def mem_base(opnd):
    m = re.match(r"^\[([^:\]+]+):", leaf(opnd) + ":")
    return m.group(1) if m else None


def indirect_kind(f, call):
    """'virtual' (thiscall through a table: the target is a load [B+off] and B is not the first argument, i.e.
    a vtable slot) or 'pointer' (a function pointer in a variable, or a pointer member of the object passed as
    the first argument: an ordinary cdecl call, everything pushed)."""
    tgt = call.srcs[0]
    if kind(tgt) != "mem":
        return "pointer"
    base = mem_base(tgt)
    first = [leaf(o) for o in call.srcs[1:] if kind(o) == "tmp" and leaf(o) in f.defs
             and f.defs[leaf(o)].op == "OPARG"]
    if first:
        a = f.defs[first[0]]
        if a.srcs and leaf(a.srcs[0]) == base:
            return "pointer"
    return "virtual"


def arg_position(f, arg, call):
    """index of arg's result among the call's argument operands (in the call's source order)."""
    names = [leaf(o) for o in call.srcs[1:] if kind(o) == "tmp" and leaf(o) in f.defs
             and f.defs[leaf(o)].op in ("OPARG", "OPMBARG")]
    me = leaf(arg.dsts[0])
    return names.index(me) if me in names else -1, len(names)


# ---------------------------------------------------------------- the rules

FLOAT_OP = {"OPADD": "fadd", "OPSUB": "fsub", "OPMUL": "fmul", "OPDIV": "fdiv", "OPNEG": "fchs"}
INT_OP = {"OPADD": "add", "OPSUB": "sub", "OPAND": "and", "OPOR": "or", "OPXOR": "xor", "OPNEG": "neg",
          "OPNOT": "not", "OPSHL": "shl", "OPMUL": "_imul2"}
KEEP = {"OPPAREN", "OPASM", "OPSWITCH", "OPPUSHSTATE", "OPSIDEEFFECT", "OPPOPSTATE", "OPNEWSTATE"}


def predict(f, x):
    """(opcode, rule) for one Codegen-entry instruction."""
    op = x.op
    if not op.startswith("OP"):
        return op, "already-x86"
    if op in KEEP:
        return op, "kept"
    if op == "OPBRANCH":
        return "_jcc", "branch"
    if op == "OPGOTO":
        return "jmp", "goto"
    if op == "OPCALL":
        return "call", "call"
    if op == "OPQUESTION":
        return "OPSIDEEFFECT", "question"
    dt = ty(x.dsts[0]) if x.dsts else ""
    st = ty(x.srcs[0]) if x.srcs else ""
    if op == "OPMBARG":                                  # struct by value: the copy is built in place
        return "(freed)", "freed-struct-arg"
    if op == "OPARG":
        return arg_rule(f, x)
    if op == "OPASSIGN":
        if dt == "d010":
            return "movaps", "assign-m128"
        if is_float(dt):
            return "_fmov", "assign-float"
        if addr_of(x) and kind(x.srcs[0]) in ("var", "sym"):
            if kind(x.dsts[0]) == "mem":                 # stored: lea into a new temp, the store is a mov
                return "mov", "assign-addr-frame-store"
            return "lea", "assign-addr-frame"
        return "mov", "assign"
    if op == "OPCONVERT":
        return convert_rule(f, x, dt, st)
    if op == "OPCMP":
        return cmp_rule(f, x, st)
    if op in FLOAT_OP and is_float(dt):
        return FLOAT_OP[op], "float-arith"
    if op == "OPMULHI":
        return ("mul" if dt[:1] == "2" else "imul"), "mulhi-sign"
    if op in ("OPDIV", "OPREM"):
        return ("div" if dt[:1] == "2" else "idiv"), "div-sign"
    if op == "OPSHR":
        return ("shr" if dt[:1] == "2" else "sar"), "shr-sign"
    if op in INT_OP:
        return INT_OP[op], "int-arith"
    return op, "unknown"


def arg_rule(f, x):
    dt = ty(x.dsts[0])
    if dt == "d010":
        return "movaps", "arg-m128"
    if is_float(dt):
        return "_fmov", "arg-float"
    call = f.consumer(x, ("OPCALL", "OPINTRINSIC"))
    if call is None:
        return "push", "arg-no-call"
    if call.op == "OPINTRINSIC":
        if call.trail.startswith("intrin=172"):          # memcpy of a variable length: becomes call _memcpy
            return "push", "arg-intrinsic-libcall"
        if re.match(r"intrin=22[23]\b", call.trail):   # by-value struct temp (sub esp, copy-construct in place)
            return "(freed)", "freed-struct-arg"
        return "mov", "arg-intrinsic"
    conv = callee_conv(call)
    pos, n = arg_position(f, x, call)
    if conv == "indirect":
        conv = indirect_kind(f, call)
    reg = (conv in ("thiscall", "virtual") and pos == 0) or (conv == "fastcall" and pos in (0, 1))
    if reg:
        if addr_of(x) and kind(x.srcs[0]) in ("var", "sym"):
            return "lea", "arg-reg-addr-frame"
        return "mov", "arg-reg-" + conv
    return "push", "arg-push-" + conv


def push_shape(x):
    """the operand shape of a push (isel.md 7.3, 8.1): Lower legalises the source in a new tuple."""
    k = kind(x.srcs[0])
    if k == "const":
        return "push imm"
    if addr_of(x):
        return "push offset" if k == "global" else "lea t; push t"
    if k == "mem":
        return "mov t, [m]; push t"                     # /O2: a pushed load is split (LoLegalTupleDstSrcs)
    return "push " + k


def arg_shape(f, x, opc):
    """predicted operand shape of an OPARG's own tuple, or None when not modelled."""
    if opc == "push":
        return push_shape(x)
    if opc in ("mov", "lea") and not x.trail.startswith("intrin"):
        call = f.consumer(x, ("OPCALL", "OPINTRINSIC"))
        if call is None or call.op == "OPINTRINSIC":
            return opc + " tmp"
        conv = callee_conv(call)
        pos, _ = arg_position(f, x, call)
        reg = "edx" if conv == "fastcall" and pos == 1 else "ecx"
        return "%s %s, %s" % (opc, reg, "[m]" if kind(x.srcs[0]) == "mem" else kind(x.srcs[0]))
    if opc == "_fmov":
        call = f.consumer(x, ("OPCALL", "OPINTRINSIC"))
        return "_fmov ST0" if call is not None and call.op == "OPINTRINSIC" else "_fmov [esp]"
    return None


def actual_shape(x, y, pdefs, old={}):
    if y.op == "push":
        src = y.srcs[0]
        k = kind(src)
        if k == "const":
            return "push imm"
        if leaf(src) == leaf(x.srcs[0]):
            return "push offset" if addr_of(x) and k == "global" else "push " + k
        z = pdefs.get(leaf(src))
        if z is not None and old.get(z.tup) == leaf(src):  # an existing temp, forwarded through a copy
            return "push tmp"
        if z is not None and z.op == "lea":
            return "lea t; push t"
        if z is not None and z.op == "mov" and z.srcs and kind(z.srcs[0]) == "mem":
            return "mov t, [m]; push t"
        return "push other"
    if y.op in ("mov", "lea"):
        m = re.match(r"^([a-z]{2,3})=", y.dsts[0]) if y.dsts else None
        if not m:
            return y.op + " tmp"
        return "%s %s, %s" % (y.op, m.group(1), "[m]" if kind(y.srcs[0]) == "mem" else kind(y.srcs[0]))
    if y.op == "_fmov":
        d = y.dsts[0] if y.dsts else ""
        return "_fmov [esp]" if d.startswith("[esp") else "_fmov ST0" if d.startswith("GF0") else "_fmov other"
    return y.op


def convert_rule(f, x, dt, st):
    if dt == "5008" and st == "5004" and kind(x.srcs[0]) == "tmp":
        return widen_reuse(f, x)
    if is_float(dt) and is_float(st):
        return "_fmov", "convert-float-float"
    if is_float(dt):
        return "_fcvt", "convert-int-float"
    if is_float(st):                                     # value moved to ST0 for the __ftol2 call
        return "_fmov", "convert-float-int"
    if st in ("2001",):
        return "movzx", "convert-zx8"
    if st in ("1001",):
        return "movsx", "convert-sx8"
    if st == "2002":
        return "_movzxw", "convert-zx16"
    if st == "1002":
        return "_movsxw", "convert-sx16"
    return "mov", "convert-other"


def widen_reuse(f, x):
    """float -> double of a temp: a no-op on the x87 stack, so Lower frees the tuple. Freed tuples are reused
    last-in first-out by the next tuple Lower allocates, which sits at the same line: the x87 copy of the next
    operation's result (`_fmov`), or for a compare the `fnstsw ax` that reads its flags (taken by the last
    freed operand of an ordered compare; an equality compare first allocates an `_fmov`)."""
    u = f.consumer(x)
    while u is not None and u.op in ("OPPAREN", "OPARG"):
        u = f.consumer(u)
    if u is not None and u.op == "OPINTRINSIC" and "intrin=17" in u.trail:
        return "fabs", "freed-widen-reuse"
    if u is not None and u.op == "OPCMP":
        cc = f.consumer(u)
        cc = re.search(r"cc=(\w+)", cc.trail) if cc is not None else None
        later = [o for o in u.srcs if kind(o) == "tmp" and leaf(o) in f.defs and f.defs[leaf(o)].op == "OPCONVERT"
                 and ty(o) == "5008" and f.defs[leaf(o)].idx > x.idx and kind(f.defs[leaf(o)].srcs[0]) == "tmp"
                 and ty(f.defs[leaf(o)].srcs[0]) == "5004"]
        if not later and not (cc and cc.group(1) in ("e", "ne")):
            return "fnstsw", "freed-widen-reuse"
    return "_fmov", "freed-widen-reuse"


def cmp_rule(f, x, st):
    if is_float(st) or is_float(ty(x.srcs[1]) if len(x.srcs) > 1 else ""):
        u = f.consumer(x)
        cc = re.search(r"cc=(\w+)", u.trail) if u is not None else None
        if cc and cc.group(1) in ("e", "ne"):
            return "fucom", "cmp-float-eq"
        return "fcom", "cmp-float-order"
    u = f.consumer(x)
    if u is not None and u.op == "OPQUESTION" and len(x.srcs) > 1 and leaf(x.srcs[1]) == "0":
        cc = re.search(r"cc=(\w+)", u.trail)
        vals = [leaf(o) for o in u.srcs[1:3]]
        other = [v for v in vals if v != "0"]
        if cc and cc.group(1) in ("e", "ne") and len(other) == 1 and other[0] != "1":
            # x ? K : 0 with K != 1: the neg / sbb / and form (isel.md 5); the compare's tuple becomes the
            # widening of a narrow x, or the neg itself
            return {"2001": "movzx", "1001": "movsx", "2002": "_movzxw", "1002": "_movsxw"}.get(st, "neg"), \
                "cmp-sbb-form"
    return "cmp", "cmp-int"


# ---------------------------------------------------------------- scoring

# IL ops for which Lower has more than one outcome: the "choice" score counts only these
CHOICE = {"OPARG", "OPMBARG", "OPASSIGN", "OPCMP", "OPCONVERT", "OPADD", "OPSUB", "OPMUL", "OPDIV", "OPNEG",
          "OPMULHI", "OPREM", "OPSHR"}
ANY_LINE = False                                          # --any-line: survival by tuple address alone


def pairs(path):
    S = sections(path)
    if CODEGEN not in S or POST not in S:
        return None, []
    a = instrs(S[CODEGEN])
    b = {x.tup: x for x in instrs(S[POST])}
    f = Func(a)
    return f, [(x, b[x.tup]) for x in a if x.tup in b and (ANY_LINE or b[x.tup].line == x.line)]


def majority(d):
    """baseline: the most common x86 opcode of each IL op in d."""
    c = defaultdict(Counter)
    for path in glob.glob(os.path.join(d, "*.txt")):
        for x, y in pairs(path)[1]:
            c[x.op][y.op] += 1
    return {k: v.most_common(1)[0][0] for k, v in c.items()}


def run(d, verbose=False, only=None, base=None):
    tot = ok = 0
    ch = Counter()
    shp = Counter()                                       # OPARG operand shape: [right, total]
    per = defaultdict(lambda: [0, 0])
    miss = Counter()
    for path in sorted(glob.glob(os.path.join(d, "*.txt"))):
        f, prs = pairs(path)
        pdefs = {}
        old = {z.tup: leaf(z.dsts[0]) for z in f.ins if z.dsts} if f else {}
        if prs:
            for z in instrs(sections(path)[POST]):
                for o in z.dsts:
                    pdefs[leaf(o)] = z
        for x, y in prs:
            p, rule = predict(f, x)
            if x.op == "OPARG" and p == y.op:
                ps = arg_shape(f, x, p)
                if ps is not None:
                    a = actual_shape(x, y, pdefs, old)
                    shp["right"] += ps == a
                    shp["total"] += 1
                    if ps != a:
                        shp[("miss", ps, a)] += 1
                        if verbose and only in (None, "shape"):
                            print("  %-12s %-22s %s" % (os.path.basename(path)[:12], "shape " + ps, x.text[2:]))
                            print("  %-12s %-22s => %s" % ("", "", y.text[2:]))
            good = p == y.op
            if x.op in CHOICE:
                ch["n"] += 1
                ch["ok"] += good
                ch["base"] += bool(base) and base.get(x.op) == y.op
            tot += 1
            ok += good
            per[rule][0] += good
            per[rule][1] += 1
            if not good:
                miss[(x.op, p, y.op)] += 1
                if verbose and (only is None or only == rule):
                    print("  %-12s %-22s %s" % (os.path.basename(path)[:12], rule, x.text[2:]))
                    print("  %-12s %-22s => %s" % ("", "", y.text[2:]))
    return tot, ok, per, miss, shp, ch


def main(argv):
    global ANY_LINE
    verbose = "-v" in argv
    ANY_LINE = "--any-line" in argv
    only = None
    if "--rule" in argv:
        only = argv[argv.index("--rule") + 1]
    dirs = [a for a in argv if os.path.isdir(a)] or [os.path.join(ROOT, "work/c2model/layall40"),
                                                      os.path.join(ROOT, "work/c2model/layallh40")]
    if "--lower" in argv:
        show = argv[argv.index("--show") + 1] if "--show" in argv else None
        for d in dirs:
            run_lower(d, verbose, show)
        return
    base = majority(dirs[0])
    for d in dirs:
        tot, ok, per, miss, shp, ch = run(d, verbose, only, base)
        print("%s: opcodes %d of %d (%.1f%%); argument operand shapes %d of %d (of the arguments whose opcode is "
              "right)" % (os.path.relpath(d, ROOT), ok, tot, 100.0 * ok / max(tot, 1), shp["right"], shp["total"]))
        print("  IL ops with a choice (%s): %d of %d; most common opcode per IL op (from %s): %d of %d"
              % (", ".join(sorted(o[2:].lower() for o in CHOICE)), ch["ok"], ch["n"],
                 os.path.basename(dirs[0]), ch["base"], ch["n"]))
        for r, (g, n) in sorted(per.items(), key=lambda kv: -kv[1][1]):
            print("    %-26s %5d of %5d" % (r, g, n))
        if miss:
            print("  misses (IL op, predicted, actual):")
            for k, v in miss.most_common(25):
                print("    %4d  %s" % (v, " ".join(k)))
        sm = [(k, v) for k, v in shp.items() if isinstance(k, tuple)]
        if sm:
            print("  shape misses (predicted / actual):")
            for k, v in sorted(sm, key=lambda kv: -kv[1]):
                print("    %4d  %s / %s" % (v, k[1], k[2]))


# ================================================================ full Lower output (--lower)
#
# lower(f) returns the predicted IL at dop2_PostLowerPreRegAllocGlobalOpts's entry as a list of Out: each output
# instruction carries the tuple it lives in (an input tuple it keeps, or None for a tuple Lower creates; a
# reused address is given as that tuple) and its operands in the dump's own text form. Temps Lower creates are
# named n1, n2, ...; the scorer maps them onto the actual new temps by unification.

class Out:
    __slots__ = ("tup", "op", "line", "dsts", "srcs", "trail", "src")

    def __init__(self, tup, op, line, dsts, srcs, trail="", src=None):
        self.tup, self.op, self.line = tup, op, line
        self.dsts, self.srcs, self.trail = list(dsts), list(srcs), trail
        self.src = src                                   # the input instruction it comes from

    def text(self):
        return "%s %s %s | %s <- %s%s" % (self.tup or "new", self.op, self.line, " ".join(self.dsts),
                                          " ".join(self.srcs), (" ; " + self.trail) if self.trail else "")


class Lowerer:
    def __init__(self, f):
        self.f = f
        self.n = 0
        self.out = []

    def lab_new(self):
        self.nl = getattr(self, "nl", 0) + 1
        return self.nl

    def new(self, t="1004"):
        self.n += 1
        return "n%d:%s" % (self.n, t)

    def emit(self, *a, **k):
        o = Out(*a, **k)
        self.out.append(o)
        return o


def lower(f):
    L = Lowerer(f)
    lower.last = L
    L.ties = {}                                          # temp leaf -> register it is tied to
    L.fren = {}                                          # float temp -> the copy its uses read instead
    L.fdel = deleted_converts(f)
    L.fleft = Counter(leaf(o) for x in f.ins for o in x.srcs if kind(o) == "tmp" and is_float(ty(o)))
    L.pair, L.vpair, L.vsub, L.half = {}, {}, {}, {}      # __int64 halves; operand substitutions
    L.set_zero = {}                                      # OPQUESTION tuple -> its zeroed result register
    L.sbb_pending = {}                                   # OPQUESTION tuple -> the sbb result it masks
    fold_copies(f, L)
    L.freed = []                                         # (output position, tuple) of input tuples Lower drops
    L.late = []
    prev = None
    for x in f.ins:                                      # the low byte / word of a call's result
        for o in x.srcs:
            if kind(o) == "tmp" and leaf(o) not in f.defs and ty(o)[-1] in "12" and prev is not None \
                    and prev.op == "OPCALL" and prev.block == x.block:
                L.ties[leaf(o)] = RESULT_REG[ty(o)[-1]]
        prev = x
    if any(leaf(o) == "_self" for x in f.ins for o in x.srcs + x.dsts):
        n = L.new("1004")                                # thiscall: `this` arrives in ecx
        L.late = [L.emit(None, "OPSIDEEFFECT", "0", ["ecx=" + n], []),   # made after the walk (LoParameters):
                  L.emit(None, "mov", "1", ["_self:1004"], ["ecx=" + n])]  # they take the last freed tuples
    # Float temps Lower keeps in memory: with the leaf kinds (c2il --leafkind K lines) the OPLOCAL (kind 2,
    # TupMakeTmpVar) temps, except a converted value used only in its own block (its conversion already
    # stores it: see h_convert); without kinds, float temps live into another block (all 18 of those in
    # layall40k are kind 2). ISEL_FGLOB=block forces the block rule, =kind takes every kind-2 temp, =0 none.
    mode = os.environ.get("ISEL_FGLOB", "")
    known = any(x.dk is not None for x in f.ins) and mode not in ("block", "0")
    tv = {leaf(o) for x in f.ins for ops, ks in ((x.dsts, x.dk), (x.srcs, x.sk)) if ks is not None
          for o, k in zip(ops, ks) if k == 2 and kind(o) == "tmp" and is_float(ty(o))}
    L.tv = tv if known else None
    if known:
        L.fglob = tv if mode == "kind" else \
            {t for t in tv if not (f.defs.get(t) is not None and f.defs[t].op == "OPCONVERT"
                                   and all(u.block == f.defs[t].block for u in f.uses[t]))}
    elif mode == "0":
        L.fglob = set()
    else:
        L.fglob = {t for t, x in f.defs.items() if x.dsts and kind(x.dsts[0]) == "tmp" and is_float(ty(x.dsts[0]))
                   and any(u.block != x.block for u in f.uses[t])}
    for x in f.ins:
        k = len(L.out)
        lower_one(L, x)
        if not any(o.tup == x.tup for o in L.out[k:]):
            L.freed.append((len(L.out), k, x.tup, x))
    reuse(L)
    for o in L.out:                                      # a tie shows on every occurrence of the temp
        o.dsts = [tie_opnd(L.ties, L.vsub.get(v, v)) for v in o.dsts]
        o.srcs = [tie_opnd(L.ties, L.vsub.get(v, v)) for v in o.srcs]
    return L.out


REUSE = os.environ.get("ISEL_REUSE", "size")
FREE_AT = 0 if os.environ.get("ISEL_FREE", "after") == "after" else 1   # the old tuple freed after / before the new ones


IL_SIZE = {"OPCALL": 64, "OPINTRINSIC": 64, "OPSWITCH": 64, "OPBRANCH": 60, "OPGOTO": 60, "OPQUESTION": 52,
           "OPRET": 52, "OPSIDEEFFECT": 52}
OUT_SIZE = {"call": 64, "OPHARDINTRIN": 64, "OPSWITCH": 64, "_jcc": 60, "jmp": 60, "OPSIDEEFFECT": 52, "ret": 52}


FALLBACK = {int(z) for z in os.environ.get("ISEL_FALLBACK", "").split(",") if z}


def il_tuple_size(op):
    """TupKindSize of the tuple an IL instruction lives in (il_tuple.md 2): CALL/INTRINSIC/SWITCH 64, BRANCH 60,
    QUESTION/RETURN/misc (OPSIDEEFFECT) 52, INSTR and MBINSTR 48."""
    return IL_SIZE.get(op, 48)


def out_tuple_size(op):
    return OUT_SIZE.get(op, 48)


def reuse(L):
    """a dropped tuple's address goes to a tuple Lower creates after it: here the first new output instruction
    from the point where the input instruction was dropped (last freed, first reused)."""
    if REUSE == "off":
        return
    stack = []
    stacks = defaultdict(list)                           # TupSizeFreeList: one LIFO per tuple byte size
    fi = 0
    used = {o.tup for o in L.out if o.tup}
    fr = sorted((t for t in L.freed if t[2] not in used), key=lambda t: t[FREE_AT])
    late = [o for o in L.late if o.tup is None] if REUSE == "size" else []
    order = [(i, o) for i, o in enumerate(L.out) if not any(o is z for z in late)] + \
        [(len(L.out), o) for o in late]
    for i, o in order:
        while fi < len(fr) and fr[fi][FREE_AT] <= i:
            stack.append(fr[fi][2])
            stacks[il_tuple_size(fr[fi][3].op)].append(fr[fi][2])
            fi += 1
        if o.tup is not None:
            continue
        if REUSE == "size":                              # TupAlloc: pop list[size], else list[size + 4]
            sz = out_tuple_size(o.op)
            for z in (sz, sz + 4)[:2 if sz in FALLBACK else 1]:
                if z <= 64 and stacks[z]:
                    o.tup = stacks[z].pop()
                    break
        elif stack:
            o.tup = stack.pop() if REUSE == "lifo" else stack.pop(0)


def fold_copies(f, L):
    """`mov t <- X; mov D <- t` with t used once becomes `mov D <- X` (unless both are memory): the first
    tuple is dropped. Integer copies only."""
    L.skip = set()
    ins = f.ins
    for i in range(len(ins) - 1):
        a, b = ins[i], ins[i + 1]
        if a.op in ("mov", "OPASSIGN") and b.op == "OPARG" and a.dsts and kind(a.dsts[0]) == "tmp" and \
                kind(a.srcs[0]) == "tmp" and b.srcs == a.dsts and len(f.uses[leaf(a.dsts[0])]) == 1 and \
                not is_float(ty(a.dsts[0])) and not a.trail:
            L.skip.add(a.tup)                            # a temp copy feeding one argument: pushed directly
            b.srcs = list(a.srcs)
            continue
        if a.op not in ("mov", "OPASSIGN") or b.op not in ("mov", "OPASSIGN") or not a.dsts or not b.dsts:
            continue
        t = a.dsts[0]
        if kind(t) != "tmp" or is_float(ty(t)) or len(f.uses[leaf(t)]) != 1 or b.srcs != [t] or b.trail or \
                a.trail:
            continue
        if kind(b.dsts[0]) == "mem" and kind(a.srcs[0]) == "mem":
            continue
        L.skip.add(a.tup)
        b.srcs = list(a.srcs)


def tie_opnd(ties, v):
    if not ties:
        return v
    def rep(m):
        r = ties.get(m.group(2))
        return m.group(1) + (r + "=" if r else "") + m.group(2) + ":"
    return re.sub(r"(^|[\[+*])(?![a-zA-Z]{2,3}=)(t\d+):", rep, v)


def addr_uses(opnd):
    """the base / index operands listed after a memory operand."""
    return re.findall(r"(?:\[|\+)([A-Za-z_$][\w$]*:\d+|t\d+:\w+)", leaf(opnd) + ":") if kind(opnd) == "mem" else []


def mem_regs(opnd):
    """leaves of the base and index of a memory operand, in order."""
    o = leaf(opnd)
    m = re.match(r"^\[([^:\]]+):(\w+)(?:\+([^:\]]+):(\w+)\*\d+)?", o)
    if not m:
        return []
    r = [m.group(1) + ":" + m.group(2)]
    if m.group(3) and not re.match(r"^-?\d+$", m.group(3)):
        r.append(m.group(3) + ":" + m.group(4))
    return r


UNSIGNED_CC = {"g": "a", "l": "b", "ge": "ae", "le": "be"}
FLAG = {"e": "cc_zf", "ne": "cc_zf", "a": "cc_zc", "be": "cc_zc", "ae": "cc_cf", "b": "cc_cf", "g": "cc_soz",
        "le": "cc_soz", "l": "cc_so", "ge": "cc_so", "p": "cc_pf", "np": "cc_pf", "s": "cc_sf", "ns": "cc_sf"}
INVERT = {"e": "ne", "ne": "e", "l": "ge", "ge": "l", "g": "le", "le": "g", "a": "be", "be": "a", "b": "ae",
          "ae": "b"}
RESULT_REG = {"1": "al", "2": "ax", "4": "eax"}


def arg_bytes(f, call):
    n = 0
    for o in call.srcs[1:]:
        if kind(o) == "tmp" and leaf(o) in f.defs and f.defs[leaf(o)].op in ("OPARG", "OPMBARG"):
            t = ty(o)
            n += max(4, int(t[1:], 16) if t[1:].isdigit() or True else 4) if False else 0
    return n


def lower_one(L, x):
    f = L.f
    op, rule = predict(f, x)
    L.cur = x
    if x.op in ("OPSHR", "OPCONVERT") and h_int64(L, x, op):
        return
    if x.tup in L.skip:
        return
    if op == "(freed)":
        if x.op == "OPARG":
            h_arg(L, x, op)
        return
    h = HANDLERS.get(x.op)
    k = len(L.out)
    if h is None or h(L, x, op) is False:
        L.emit(x.tup, op, x.line, x.dsts, x.srcs, x.trail, src=x)
    g = [o for o in x.dsts if kind(o) == "tmp" and leaf(o) in L.fglob]
    if g:                                                # a float temp live into another block: computed into
        own = [o for o in L.out[k:] if o.tup == x.tup]   # a fresh temp and copied into it twice
        if own and g[0] in own[0].dsts:
            n1 = L.new(ty(g[0]))
            own[0].dsts[own[0].dsts.index(g[0])] = n1
            n2 = fcopy(L, x, n1)
            L.emit(None, "_fmov", x.line, [g[0]], [n2], src=x)


# ---------------------------------------------------------------- x87 (float) lowering

def real_name(x, i, t):
    """the constant pool symbol of a float constant operand: __real@ + the IEEE bits."""
    import struct
    m = re.search(r"\bs%d=(-?[0-9.e+-]+|inf|-inf|nan)" % i, x.trail)
    v = float(m.group(1)) if m else 0.0
    if t == "5004":
        h = struct.pack(">f", v).hex()
    else:
        h = struct.pack(">d", v).hex()
    return "__real@%s:%s" % (h, t)


def strip_s(trail, i):
    """the trail without the sN=value of a constant operand that became a pool symbol."""
    t = re.sub(r"\s*\bs%d=\S+" % i, "", trail).strip()
    return t


def deleted_converts(f):
    """float conversions of a temp Lower deletes (x87 values are kept at full width): every float -> double of
    a temp, and double -> float of a temp that is then stored (the store narrows)."""
    out = set()
    for x in f.ins:
        if x.op != "OPCONVERT" or not x.dsts or kind(x.srcs[0]) != "tmp":
            continue
        dt, st = ty(x.dsts[0]), ty(x.srcs[0])
        if dt == "5008" and st == "5004":
            sd = f.defs.get(leaf(x.srcs[0]))
            if sd is not None and sd.op == "OPCONVERT" \
                    and ty(sd.srcs[0]) == "5008":
                continue                                 # widening a rounded value: the rounding is kept
            if len(f.uses[leaf(x.srcs[0])]) > 1:
                continue                                 # the float value is also used as a float: kept
            out.add(leaf(x.dsts[0]))
        elif dt == "5004" and st == "5008":
            u = f.consumer(x)
            sd = f.defs.get(leaf(x.srcs[0]))                 # (of a parenthesized value only: 247 of 249)
            if len(f.uses[leaf(x.dsts[0])]) == 1 and u is not None and u.op == "OPASSIGN" \
                    and sd is not None and sd.op == "OPPAREN" \
                    and kind(u.dsts[0]) in ("var", "sym", "mem", "global"):
                out.add(leaf(x.dsts[0]))
    return out


def fsrc(L, o):
    """a float operand as Lower's output reads it: a deleted conversion's value gets a fresh (undefined) name,
    a call result is read through its copy."""
    if kind(o) != "tmp":
        return o
    l = leaf(o)
    L.fleft[l] -= 1
    if l in L.fdel:                                      # one new name per deleted value
        if l not in L.fren:
            L.fren[l] = L.new(ty(o))
        v = L.fren[l]
        return fcopy(L, L.cur, v) if L.fleft[l] > 0 else v
    v = L.fren.get(l, o)
    if (L.fleft[l] > 0 or l in L.fglob) and is_float(ty(o)):              # not the last use: the stack value is copied
        return fcopy(L, L.cur, v)
    return v


def fload(L, x, o, i=0):
    """load a non-temp float operand onto the stack: `_fmov n <- src`."""
    k = kind(o)
    if k == "fconst":
        n = L.new(ty(o))
        L.emit(None, "_fmov", x.line, [n], [real_name(x, i, ty(o))], src=x)
        return n
    if k in ("var", "sym", "mem", "global"):
        n = L.new(ty(o))
        L.emit(None, "_fmov", x.line, [n], [o] + mem_regs(o), src=x)
        return n
    return fsrc(L, o)


def fcopy(L, x, o):
    n = L.new(ty(o))
    L.emit(None, "_fmov", x.line, [n], [o], src=x)
    return n


COPY_DEFS = ("OPADD", "OPSUB", "OPMUL", "OPDIV")


def h_fassign(L, x, op):
    d, s0 = x.dsts[0], x.srcs[0]
    v = fload(L, x, s0)
    trail = strip_s(x.trail, 0) if kind(s0) == "fconst" else x.trail
    L.emit(x.tup, "_fmov", x.line, [d], [v] + mem_regs(d), trail, src=x)


def h_fparen(L, x, op):
    v = fsrc(L, x.srcs[0])
    n = fcopy(L, x, v)
    L.emit(x.tup, "OPPAREN", x.line, x.dsts, [n], x.trail, src=x)


def h_fbin(L, x, op):
    s0, s1 = x.srcs[0], x.srcs[1]
    trail = x.trail
    a = fload(L, x, s0, 0)
    if kind(s0) == "fconst":
        trail = strip_s(trail, 0)
    if kind(s1) == "fconst":
        b = real_name(x, 1, ty(s1))
        trail = strip_s(trail, 1)
    else:
        b = fsrc(L, s1)
    L.emit(x.tup, op, x.line, [x.dsts[0], "fcc:9000"], [a, b] + x.srcs[2:], trail, src=x)


def h_fneg(L, x, op):
    a = fload(L, x, x.srcs[0])
    L.emit(x.tup, op, x.line, [x.dsts[0], "fcc:9000"], [a], x.trail, src=x)


def h_fcmp(L, x, op):
    s0, s1 = x.srcs[0], x.srcs[1]
    trail = x.trail
    if kind(s0) == "fconst":
        a = real_name(x, 0, ty(s0))
        trail = strip_s(trail, 0)
    else:
        a = fsrc(L, s0)
    if kind(s1) == "fconst" and op == "fcom" and kind(s0) not in ("var", "sym", "mem"):
        # fcom m32/m64 when the other side is in a register; two memory operands: the constant is loaded
        b = real_name(x, 1, ty(s1))
        trail = strip_s(trail, 1)
    elif kind(s1) == "fconst":                           # there is no fucom m (x87.md): loaded
        b = fload(L, x, s1, 1)
        trail = strip_s(trail, 1)
    else:
        b = fsrc(L, s1)
    n1, n2 = L.new("9000"), L.new("2002")
    L.emit(x.tup, op, x.line, ["fcc=" + n1], [a, b] + x.srcs[2:], trail, src=x)
    L.emit(None, "fnstsw", x.line, ["ax=" + n2], ["fcc=" + n1], src=x)
    L.emit(None, "sahf", x.line, ["cc=" + x.dsts[0]], ["ax=" + n2], src=x)


def h_fconvert(L, x, op):
    d, s0 = x.dsts[0], x.srcs[0]
    dt, st = ty(d), ty(s0)
    if leaf(d) in L.fdel:
        return
    if is_float(dt) and is_float(st):
        if kind(s0) == "tmp":
            n = L.new(dt)
            L.emit(None, "_fmov", x.line, [n], [fsrc(L, s0)], src=x)
            L.emit(x.tup, "_fmov", x.line, [d, "fcc:9000"], [n], x.trail, src=x)
        elif dt == "5004" and st == "5008":              # narrowing a variable: loaded at full width first
            n = L.new(st)
            L.emit(None, "_fmov", x.line, [n], x.srcs, src=x)
            L.emit(x.tup, "_fmov", x.line, [d, "fcc:9000"], [n], x.trail, src=x)
        else:
            us = L.f.uses[leaf(d)]
            if (len(us) >= 2 and us[0].op in ("OPMUL", "OPADD", "OPSUB", "OPDIV")) if L.tv is None \
                    else leaf(d) in L.tv:
                # a widened load into a kind-2 (memory) temp: _fcvt forces the dst, so it is loaded at its own
                # width first, then widened (without kinds: a widened load used twice, x * x)
                n = L.new(st)
                L.emit(None, "_fmov", x.line, [n], x.srcs, src=x)
                L.emit(x.tup, "_fmov", x.line, [d, "fcc:9000"], [n], x.trail, src=x)
            else:
                L.emit(x.tup, "_fmov", x.line, [d, "fcc:9000"], x.srcs, x.trail, src=x)
        return
    if is_float(dt):
        srcs = list(x.srcs)
        if kind(s0) == "tmp":                            # fild reads memory: an integer temp is copied (later
            n = L.new(st)                                # spilled)
            L.emit(None, "mov", x.line, [n], [s0], src=x)
            srcs = [n]
        m = re.match(r"\[(s\d+:1004)\+(\d+)\](:\w+)$", s0)
        if m:                                            # fild [sym+k]: the symbol base goes through a temp
            n = L.new()
            L.emit(None, "mov", x.line, [n], [m.group(1)], src=x)
            srcs = ["[%s+%s]%s" % (n, m.group(2), m.group(3)), n]
        L.emit(x.tup, op, x.line, [d, "fcc:9000"], srcs, x.trail, src=x)
        return
    if is_float(st) and dt in ("1004", "2004", "1002", "2002", "1001", "2001"):
        # (int)f: ST0 and an extra stack slot go to __ftol2_sse (frontend.md); the result comes back in eax
        if kind(s0) == "tmp":
            a = fcopy(L, x, fsrc(L, s0))
        else:                                            # a variable is loaded into ST0, then copied
            g0 = L.new(st)
            L.emit(None, "_fmov", x.line, ["GF0=" + g0], [s0] + mem_regs(s0), src=x)
            a = fcopy(L, x, "GF0=" + g0)
        g1 = L.new("5008")
        L.emit(None, "OPSIDEEFFECT", x.line, ["GF1=" + g1], [], src=x)
        n = L.new(st)
        L.emit(x.tup, "_fmov", x.line, ["GF0f=" + n], [a], x.trail, src=x)
        L.ties[leaf(d)] = "eax"
        L.emit(None, "call", x.line, [d, "regset:0", "cc:9000"],
               ["__ftol2_sse:1004", "GF0f=" + n, "GF1=" + g1, "esp:1004"], "s0=__ftol2_sse", src=x)
        return
    return False


X87_HELPER = {"93": "__CIsqrt", "97": "__CIexp"}


def h_question(L, x, op):
    n3 = L.sbb_pending.get(x.tup)
    if n3 is None:
        cc = re.search(r"cc=(\w+)", x.trail)
        arms = [leaf(o) for o in x.srcs[1:3]]
        d = x.dsts[0] if x.dsts else ""
        if cc and arms in (["1", "0"], ["0", "1"]):
            c = cc.group(1)
            if arms == ["0", "1"]:
                c = INVERT.get(c, c)
            f0 = L.f.defs.get(leaf(x.srcs[0]))
            if f0 is not None and f0.srcs and ty(f0.srcs[0])[:1] == "2":
                c = UNSIGNED_CC.get(c, c)
            z = L.set_zero.get(x.tup)
            if z is None:
                L.emit(None, "set" + c, x.line, [leaf(d) + ":1001"], [FLAG.get(c, "cc") + "=" + x.srcs[0]], src=x)
            else:                                        # a wider result: setcc into the zeroed register
                L.emit(None, "set" + c, x.line, [L.new("1001")], [FLAG.get(c, "cc") + "=" + x.srcs[0], z], src=x)
            return
        return False
    cc = re.search(r"cc=(\w+)", x.trail).group(1)
    a, b = x.srcs[1], x.srcs[2]
    k = b if leaf(a) == "0" else a
    # CF = (x != 0): sbb gives -1 where x != 0; the arm taken there is kept by the and
    L.emit(None, "and", x.line, [x.dsts[0], "cc:9000"], [n3, k], src=x)


def h_switch(L, x, op):
    """a switch of at most three single-value cases becomes a chain (isel.md 9.2): the value is copied, and for
    each case `sub v, delta; cmp v, 0; je case`, then `jmp default`. Larger switches keep their OPSWITCH."""
    cs = x.cases
    if cs and cs[0][0] == 0 and (len(cs) > 3 or any(lo != hi for lo, hi, _ in cs)) and kind(x.srcs[0]) == "tmp":
        # a jump table (its range check `cmp v, max; ja default` is in the input already): the value goes
        # through a byte index table when SwMdTwoLevelJumpTable finds it smaller: D distinct case labels < 256 and
        # 7 + N + 4 * (D + 1) < 4 * N for N table entries [C]
        v = x.srcs[0]
        n_ent = cs[-1][1] - cs[0][0] + 1
        d_lab = len({lab for _, _, lab in cs})
        if d_lab < 256 and 7 + n_ent + 4 * d_lab + 4 < 4 * n_ent:
            n = L.new("1004")
            tab = "Sn%d" % L.lab_new()
            L.emit(None, "movzx", x.line, [n], ["[%s+%s+0]:2001" % (tab, v), v], src=x)
            v = n
        L.emit(x.tup, "OPSWITCH", x.line, [], [v], x.trail, src=x)
        return
    if not cs or len(cs) > 3 or any(lo != hi for lo, hi, _ in cs):
        return False
    v = x.srcs[0]
    t = ty(v)
    if kind(v) == "mem":
        n0 = L.new(t)
        L.emit(None, "mov", x.line, [n0], [v] + mem_regs(v), src=x)
        v = n0
    n = L.new(t)
    L.emit(None, "mov", x.line, [n], [v], src=x)
    prev = 0
    for lo, _, lab in cs:
        L.emit(None, "sub", x.line, [n, "cc:9000"], [n, "%d:%s" % (lo - prev, t)], src=x)
        fl = L.new("9000")
        L.emit(None, "cmp", x.line, ["cc=" + fl], [n, "0:" + t], src=x)
        L.emit(None, "_jcc", x.line, [], ["s0:0", "cc_zf=" + fl, "->"], "cc=e s0=" + lab, src=x)
        prev = lo
    m = re.search(r"default=(\S+)", x.trail)
    L.emit(None, "jmp", x.line, [], ["s0:0", "->"], "s0=" + m.group(1), src=x)


def h_strcmp(L, x):
    """intrinsic 845, an inline string compare (isel.md 15.1 rule 9): two 2-byte units per iteration, result
    0 or sbb's -1/1. Both arguments get pointer copies that the loop advances."""
    a_arg = L.f.defs.get(leaf(x.srcs[0]))
    b_arg = L.f.defs.get(leaf(x.srcs[1]))
    if a_arg is None or b_arg is None:
        return False
    T = "1002"
    pB, pA = L.new(), L.new()
    L.emit(None, "mov", x.line, [pB], b_arg.srcs, b_arg.trail, src=x)
    if kind(a_arg.srcs[0]) == "mem":                     # a loaded pointer is loaded, then copied
        n = L.new()
        L.emit(None, "mov", x.line, [n], a_arg.srcs, a_arg.trail, src=x)
        L.emit(None, "mov", x.line, [pA], [n], src=x)
    else:
        L.emit(None, "mov", x.line, [pA], a_arg.srcs, a_arg.trail, src=x)
    lneq, lzero, lloop, ldone = ("Ln%d" % L.lab_new() for _ in range(4))
    for k, off in enumerate((0, 2)):
        a0 = L.new()
        L.emit(a_arg.tup if k == 0 else None, "mov", x.line, [a0], [pA], src=x)
        c = L.new(T)
        L.emit(None, "mov", x.line, [c], ["[%s+%d]:%s" % (a0, off, T), a0], src=x)
        b0 = L.new()
        L.emit(None, "mov", x.line, [b0], [pB], src=x)
        f1 = L.new("9000")
        L.emit(None, "cmp", x.line, ["cc=" + f1], [c, "[%s+%d]:%s" % (b0, off, T), b0], src=x)
        L.emit(None, "_jcc", x.line, [], ["s0:0", "cc_zf=" + f1, "->"], "cc=ne s0=" + lneq, src=x)
        if k == 1:
            L.emit(None, "add", x.line, [pA, "cc:9000"], [pA, "4:1004"], src=x)
            L.emit(None, "add", x.line, [pB, "cc:9000"], [pB, "4:1004"], src=x)
        f2 = L.new("9000")
        L.emit(None, "cmp", x.line, ["cc=" + f2], [c, "0:" + T], src=x)
        if k == 0:
            L.emit(None, "_jcc", x.line, [], ["s0:0", "cc_zf=" + f2, "->"], "cc=e s0=" + lzero, src=x)
        else:
            L.emit(None, "_jcc", x.line, [], ["s0:0", "cc_zf=" + f2, "->"], "cc=ne s0=" + lloop, src=x)
    r = L.new()
    L.emit(None, "mov", x.line, [r], ["0:1004"], src=x)
    L.emit(None, "jmp", x.line, [], ["s0:0", "->"], "s0=" + ldone, src=x)
    n1, f, n2 = L.new(), L.new("9000"), L.new()
    L.emit(None, "LDCARRY", x.line, [n1, "cc=" + f, "cc:9000"], ["cc_cf=cc:9000"], src=x)
    L.emit(None, "sbb", x.line, [n2, "cc:9000"], [n1, "-1:1004", "cc_cf=" + f], src=x)
    L.emit(None, "mov", x.line, [r], [n2], src=x)
    L.emit(None, "mov", x.line, [x.dsts[0]], [r], src=x)


def h_intrin(L, x, op):
    m = re.match(r"intrin=(\d+)", x.trail)
    i = m.group(1) if m else ""
    if i == "845":
        return h_strcmp(L, x)
    if i in ("283", "284", "285"):                       # interlocked increment / decrement / exchange-add:
        tm = [o for o in x.srcs if kind(o) == "tmp" and ty(o) != "8000"]   # the addend is in a register
        pa = [o for o in x.srcs if ty(o) == "8000"]
        if i == "285":
            args = tm
            cc = []
        else:
            n = L.new()
            L.emit(None, "mov", x.line, [n], ["%d:1004" % (1 if i == "283" else -1)], src=x)
            args = tm + [n]
            cc = ["cc:9000"]
        res = [o for o in x.dsts if kind(o) == "tmp" and ty(o) != "8000"]
        r = res[0] if res else L.new()
        L.emit(None, "OPHARDINTRIN", x.line, [r] + pa + cc, [i + ":1004"] + args + pa, src=x)
        if not res:
            L.emit(None, "OPSIDEEFFECT", x.line, [], [r], src=x)
        return
    res = [o for o in x.dsts if kind(o) == "tmp" and ty(o) != "8000"]
    args = [o for o in x.srcs if kind(o) == "tmp" and ty(o) != "8000"]
    if i in X87_HELPER and res:
        r = res[0]
        L.emit(None, "call", x.line, ["GF0=" + r, "regset:0", "esp:1004", "cc:9000"],
               ["%s:1004" % X87_HELPER[i]] + ["GF0=" + a for a in args] + ["esp:1004"], "s0=" + X87_HELPER[i], src=x)
        n1 = L.new(ty(r))
        L.emit(None, "_fmov", x.line, [n1], ["GF0=" + r], src=x)
        L.fren[leaf(r)] = fcopy(L, x, n1)
        return
    if i == "17" and res:
        L.emit(None, "fabs", x.line, ["GF0=" + res[0]], ["GF0=" + a for a in args], src=x)
        n1 = L.new(ty(res[0]))
        L.emit(None, "_fmov", x.line, [n1], ["GF0=" + res[0]], src=x)
        L.fren[leaf(res[0])] = n1
        return
    return False


def h_farg(L, x, op):
    call = L.f.consumer(x, ("OPCALL", "OPINTRINSIC"))
    if call is not None and call.op == "OPINTRINSIC":   # x87 helper and fabs arguments go in ST0
        s0 = x.srcs[0]
        v = fsrc(L, s0) if kind(s0) in ("tmp", "fconst") else s0
        if kind(s0) == "fconst":
            v = fload(L, x, s0)
        L.emit(x.tup, "_fmov", x.line, ["GF0=" + x.dsts[0]], [v] + mem_regs(s0), x.trail, src=x)
        return
    if call is None or call.op != "OPCALL":
        return False
    t = ty(x.dsts[0])
    s0 = x.srcs[0]
    n1 = L.new("1004")
    L.emit(None, "sub", x.line, ["esp=" + n1, "cc:9000"], ["esp:1004", "%d:1004" % (8 if t == "5008" else 4)], src=x)
    trail = x.trail
    if kind(s0) != "tmp":
        v = fload(L, x, s0)
        if kind(s0) == "fconst":
            trail = strip_s(trail, 0)
    else:
        v = fsrc(L, s0)
        d = L.f.defs.get(leaf(s0))
        if not (d is not None and (d.op in COPY_DEFS or (d.op == "OPCONVERT" and kind(d.srcs[0]) != "tmp"
                                                          and ty(d.dsts[0]) == "5008"))) and leaf(s0) not in L.fdel:
            v = fcopy(L, x, v)
    L.emit(x.tup, "_fmov", x.line, ["[esp=%s+0]:%s" % (n1, t), "fcc:9000"], [v, "esp=" + n1], trail, src=x)


def h_sbb(L, x, op):
    """x ? K : 0 compared with 0 (isel.md 5.4, sbb row F = 0): [widen;] neg; sbb (LDCARRY); and K. The compare's
    tuple holds the widening (narrow x) or the neg; the OPQUESTION's tuple is dropped."""
    q = L.f.consumer(x)
    flag = x.dsts[0]
    v = x.srcs[0]
    if op != "neg":
        n = L.new("1004")
        L.emit(x.tup, op, x.line, [n], [v] + x.srcs[2:], src=x)
        v = n
        n2 = L.new("1004")
        L.emit(None, "neg", x.line, [n2, "cc=" + flag], [v], src=x)
    else:
        n2 = L.new("1004")
        L.emit(x.tup, "neg", x.line, [n2, "cc=" + flag], [v], src=x)
    n3 = L.new("1004")
    L.emit(None, "LDCARRY", x.line, [n3, "cc:9000"], ["cc_cf=" + flag, n2], src=x)
    L.sbb_pending[q.tup] = n3


def addr_operands(L, x, srcs, trail):
    """the address of a frame variable as an operand of a compare or arithmetic: `lea t, v` first."""
    srcs = list(srcs)
    for i, o in enumerate(srcs[:2]):
        if ("s%d=&" % i) in trail and kind(o) in ("var", "sym"):
            n = L.new(ty(o))
            L.emit(None, "lea", x.line, [n], [o], "s0=&", src=x)
            srcs[i] = n
            trail = strip_s(trail, i)
    return srcs, trail


def h_cmp(L, x, op):
    if op in ("fcom", "fucom"):
        return h_fcmp(L, x, op)
    if op in ("movzx", "movsx", "_movzxw", "_movsxw", "neg"):
        return h_sbb(L, x, op)
    if op != "cmp":
        return False
    q = L.f.consumer(x)
    if q is not None and q.op == "OPQUESTION" and q.dsts and ty(q.dsts[0])[-1] != "1" \
            and [leaf(o) for o in q.srcs[1:3]] in (["1", "0"], ["0", "1"]):
        n = L.new("1004")                                # setcc into a register zeroed before the compare (5.4)
        L.emit(None, "mov", x.line, [n], ["0:1004"], src=x)
        L.set_zero[q.tup] = n
    srcs, trail = addr_operands(L, x, x.srcs, x.trail)
    if len(srcs) > 1 and kind(srcs[0]) == "mem" and kind(srcs[1]) == "mem":
        n = L.new(ty(srcs[0]))                           # memory with memory: the first is loaded (6.2)
        mr = mem_regs(srcs[0])
        L.emit(None, "mov", x.line, [n], [srcs[0]] + mr, src=x)
        rest = srcs[2:]
        for u in mr:
            if u in rest:
                rest.remove(u)
        srcs = [n, srcs[1]] + rest
    L.emit(x.tup, "cmp", x.line, ["cc=" + x.dsts[0]], srcs, trail, src=x)


def h_branch(L, x, op):
    t = [o for o in x.srcs if ty(o) == "9000"]
    if not t:
        return False
    m = re.search(r"cc=(\w+)", x.trail)
    cc = m.group(1)
    d = L.f.defs.get(leaf(t[0]))
    if d is not None and d.op == "OPCMP" and d.srcs and (ty(d.srcs[0])[:1] == "2" or is_float(ty(d.srcs[0]))):
        cc = UNSIGNED_CC.get(cc, cc)
    srcs = [(FLAG.get(cc, "cc") + "=" + o) if o == t[0] else o for o in x.srcs]
    trail = x.trail[:m.start()] + "cc=" + cc + x.trail[m.end():]
    L.emit(x.tup, "_jcc", x.line, x.dsts, srcs, trail, src=x)


def h_arg(L, x, op):
    s0 = x.srcs[0]
    if op == "_fmov":
        return h_farg(L, x, op)
    if op == "(freed)":                                  # struct passed by value: the size argument of
        c = L.f.consumer(x, ("OPINTRINSIC",))            # intrinsic 223 opens the sequence: `sub esp, N;
        if c is not None and c.trail.startswith("intrin=223") and x.srcs and kind(x.srcs[0]) == "const":
            a = next((z for z in L.f.ins[x.idx + 1:] if z.op == "OPINTRINSIC" and z.trail.startswith("intrin=222")),
                     None)                               # mov t, esp` gives the temporary's address
            L.emit(None, "sub", x.line, ["esp:1004", "cc:9000"], ["esp:1004", leaf(x.srcs[0]) + ":1004"], src=x)
            if a is not None:
                L.emit(None, "mov", x.line, [a.dsts[0]], ["esp:1004"], src=x)
        return
    c = L.f.consumer(x, ("OPINTRINSIC",))
    if c is not None and c.trail.startswith("intrin=845"):
        return                                           # emitted with the inline string compare
    if op == "push":
        k = kind(s0)
        trail = x.trail
        if k == "mem":
            n = L.new(ty(s0))
            L.emit(None, "mov", x.line, [n], [s0] + x.srcs[1:], src=x)
            s0, trail = n, ""
        elif addr_of(x) and k in ("var", "sym"):
            n = L.new(ty(s0))
            L.emit(None, "lea", x.line, [n], [s0], x.trail, src=x)
            s0, trail = n, ""
        L.emit(x.tup, "push", x.line, ["esp:1004"], [s0, "esp:1004"], trail, src=x)
        return
    if op in ("mov", "lea") and rule_reg(L.f, x):
        L.ties[leaf(x.dsts[0])] = rule_reg(L.f, x)
        L.emit(x.tup, op, x.line, x.dsts, x.srcs, x.trail, src=x)
        return
    return False


def rule_reg(f, x):
    call = f.consumer(x, ("OPCALL", "OPINTRINSIC"))
    if call is None or call.op != "OPCALL":
        return None
    conv = callee_conv(call)
    if conv == "indirect":
        conv = indirect_kind(f, call)
    pos, _ = arg_position(f, x, call)
    if conv in ("thiscall", "virtual") and pos == 0:
        return "ecx"
    if conv == "fastcall" and pos in (0, 1):
        return ("ecx", "edx")[pos]
    return None


def h_call(L, x, op):
    f = L.f
    conv = callee_conv(x)
    if conv == "indirect":
        conv = indirect_kind(f, x)
    tgt = x.srcs[0]
    pre = []
    uses = []
    if kind(tgt) == "mem":                               # /O2: a target read through a pointer is loaded (7.3)
        n = L.new(ty(tgt))
        L.emit(None, "mov", x.line, [n], [tgt] + mem_regs(tgt), src=x)
        uses = mem_regs(tgt)
        tgt = n
    regargs, stack = [], 0
    rest = []
    for o in x.srcs[1:]:
        d = f.defs.get(leaf(o)) if kind(o) == "tmp" else None
        if d is not None and d.op in ("OPARG", "OPMBARG"):
            if leaf(o) in L.ties:
                regargs.append(o)
            else:
                t = ty(o)
                stack += 8 if t in ("5008", "1008", "2008") else 16 if t == "d010" else \
                    int(t[1:], 16) if t[0] == "6" else 4
            continue
        rest.append(o)
    # trailing address uses of a memory target are dropped with the load
    for u in uses:
        if u in rest:
            rest.remove(u)
    dsts = []
    hi = []
    for o in x.dsts:
        if kind(o) == "tmp" and ty(o) in ("1008", "2008"):   # __int64 result: eax low, edx high (listed after
            lo_, hi_ = L.new(), L.new()                     # the alias set)
            dsts.append("eax=" + lo_)
            hi.append("edx=" + hi_)
            L.pair[leaf(o)] = (lo_, hi_)
            continue
        us = f.uses.get(leaf(o), []) if kind(o) == "tmp" else []
        if kind(o) == "tmp" and us and all(u.op == "OPARG" and predict(f, u)[0] == "(freed)" for u in us):
            dsts.append(RESULT_REG.get(ty(o)[-1], "eax") + ":1004")   # result only fed a dropped argument
            continue
        if kind(o) == "tmp" and ty(o) != "8000":
            t = ty(o)
            if is_float(t):
                dsts.append("GF0=" + o)
            else:
                r = RESULT_REG.get(t[-1], "eax")
                L.ties[leaf(o)] = r
                dsts.append(o)
        else:
            dsts.append(o)
    callee_pops = conv in ("thiscall", "virtual", "stdcall", "fastcall")
    dsts += hi + (["esp:1004"] if callee_pops else []) + ["regset:0", "cc:9000"]
    L.emit(x.tup, "call", x.line, dsts, [tgt] + regargs + rest + ["esp:1004"], x.trail, src=x)
    n1 = None
    for o in x.dsts:                                     # a float result is copied off ST0, before the cleanup,
        if kind(o) == "tmp" and is_float(ty(o)):         # and copied again after it
            n1 = L.new(ty(o))
            L.emit(None, "_fmov", x.line, [n1], ["GF0=" + o], src=x)
            fo = o
    if not callee_pops and stack:
        L.emit(None, "add", x.line, ["esp:1004", "cc:9000"], ["esp:1004", "%d:1004" % stack], src=x)
    if n1 is not None:
        L.fren[leaf(fo)] = fcopy(L, x, n1)


def h_assign(L, x, op):
    if op == "_fmov":
        return h_fassign(L, x, op)
    if op != "mov":
        return False
    d, s0 = x.dsts[0], x.srcs[0]
    if leaf(s0) in L.pair and kind(d) in ("var", "sym"):  # an __int64 variable becomes two new 32-bit symbols
        lo_, hi_ = L.pair[leaf(s0)]
        a, b = "Sn%d:1004" % L.lab_new(), "Sn%d:1004" % L.lab_new()
        L.emit(x.tup, "mov", x.line, [a], ["eax=" + lo_], src=x)
        L.emit(None, "mov", x.line, [b], ["edx=" + hi_], src=x)
        L.vpair[leaf(d)] = (a, b)
        L.vsub[leaf(d) + ":1004"] = a
        return
    if kind(d) == "mem" and addr_of(x) and kind(s0) in ("var", "sym"):
        srcs, trail = addr_operands(L, x, x.srcs, x.trail)  # &local stored: lea into a temp, then the store
        L.emit(x.tup, "mov", x.line, [d], srcs, trail, src=x)
        return
    if kind(d) == "mem" and kind(s0) == "mem":           # memory to memory goes through a register (7.6)
        n = L.new(ty(s0))
        L.emit(None, "mov", x.line, [n], [s0] + mem_regs(s0), src=x)
        L.emit(x.tup, "mov", x.line, [d], [n] + mem_regs(d), x.trail, src=x)
        return
    return False


TWO_OPS = {"OPADD": "add", "OPSUB": "sub", "OPAND": "and", "OPOR": "or", "OPXOR": "xor", "OPSHL": "shl",
           "OPSHR": None, "OPMUL": "_imul2"}


def h_int64(L, x, op):
    """the high half of a split __int64 (`(int)(v >> 32)`): copied out of its symbol; the convert copies it
    and computes the dead sign word (`sar 31`) for a side effect."""
    if x.op == "OPSHR" and leaf(x.srcs[0]) in L.vpair and leaf(x.srcs[1]) == "32":
        n = L.new()
        L.emit(None, "mov", x.line, [n], [L.vpair[leaf(x.srcs[0])][1]], src=x)
        L.half[leaf(x.dsts[0])] = (n, x.line)
        return True
    if x.op == "OPCONVERT" and leaf(x.srcs[0]) in L.half:
        n, ln = L.half[leaf(x.srcs[0])]                 # (at the shift's line)
        a, b, c = L.new(), L.new(), L.new()
        L.emit(None, "mov", ln, [a], [n], src=x)
        L.emit(None, "mov", ln, [b], [n], src=x)
        L.emit(None, "sar", ln, [c, "cc:9000"], [b, "31:1004"], src=x)
        L.emit(None, "OPSIDEEFFECT", x.line, [], [c], src=x)
        L.vsub[x.dsts[0]] = a
        return True
    return False


def h_mbassign(L, x, op):
    """struct assignment: `mov ecx, size/4; esi <- source address; edi <- destination address; rep movs`.
    An address is `lea` of a frame variable, `mov` of a symbol's address or of a pointer temp. The alias sets
    on rep.movs are not predicted."""
    d, s0 = x.dsts[0], x.srcs[0]
    size = int(ty(d)[1:], 16)
    if size % 4:
        return False

    def addr(o, reg):
        n = L.new()
        m = re.match(r"\[(t\d+:1004)\+0\]", o)
        if m:
            L.emit(None, "mov", x.line, [reg + "=" + n], [m.group(1)], src=x)
        elif leaf(o).startswith("_"):
            L.emit(None, "lea", x.line, [reg + "=" + n], [leaf(o) + ":1004"], "s0=&", src=x)
        else:
            L.emit(None, "mov", x.line, [reg + "=" + n], [leaf(o) + ":1004"], "s0=&", src=x)
        return reg + "=" + n
    c = L.new()
    L.emit(None, "mov", x.line, ["ecx=" + c], ["%d:1004" % (size // 4)], src=x)
    si = addr(s0, "esi")
    di = addr(d, "edi")
    L.emit(None, "rep.movs", x.line, ["edi:1004", "ecx:1004", "esi:1004", "pas?:8000"], [si, di, "ecx=" + c,
                                                                                          "pas?:8000"], src=x)


def h_mulhi(L, x, op):
    """high half of a multiply by a constant (Mul2Shift's divide, isel.md 3.2): the constant goes to eax, the
    result comes from edx."""
    a, k = x.srcs[0], x.srcs[1]
    n1, n2 = L.new(ty(k)), L.new(ty(x.dsts[0]))
    L.emit(None, "mov", x.line, ["eax=" + n1], [k], src=x)
    L.emit(x.tup, op, x.line, ["edx=" + n2, "eax:1004", "cc:9000"], [a, "eax=" + n1], x.trail, src=x)
    L.emit(None, "mov", x.line, [x.dsts[0]], ["edx=" + n2], src=x)


def h_arith(L, x, op):
    if op in ("fadd", "fsub", "fmul", "fdiv"):
        return h_fbin(L, x, op)
    if op == "fchs":
        return h_fneg(L, x, op)
    if op in ("div", "idiv") and x.dsts and ty(x.dsts[0])[0] == "2" and x.op in ("OPDIV", "OPREM"):
        # unsigned divide (isel.md 3.2): dividend to eax, edx zeroed, a constant divisor into a register;
        # the quotient is eax, the remainder edx
        d = x.dsts[0]
        t = ty(d)
        n1, n2 = L.new(t), L.new(t)
        L.emit(None, "mov", x.line, ["eax=" + n1], [x.srcs[0]] + mem_regs(x.srcs[0]), src=x)
        L.emit(None, "LDZERO", x.line, ["edx=" + n2, "cc:9000"], [], src=x)
        b = x.srcs[1]
        if kind(b) == "const":
            n3 = L.new(t)
            L.emit(None, "mov", x.line, [n3], [b], src=x)
            b = n3
        r, o = ("edx", "eax") if x.op == "OPREM" else ("eax", "edx")
        L.emit(x.tup, "div", x.line, [d, o + ":" + t, "cc:9000"], [b, "edx=" + n2, "eax=" + n1], x.trail, src=x)
        L.ties[leaf(d)] = r
        return
    if op not in ("add", "sub", "and", "or", "xor", "shl", "shr", "sar", "_imul2", "neg", "not"):
        return False
    d = x.dsts[0]
    srcs = list(x.srcs)
    if op in ("add", "and", "or", "xor", "_imul2") and len(srcs) > 1 and leaf(d) != leaf(srcs[0]) \
            and kind(srcs[0]) in ("var", "sym") and kind(srcs[1]) == "mem":
        srcs[0], srcs[1] = srcs[1], srcs[0]             # commutative: the pointer load goes first (7.1)
    if op in ("add", "and", "or", "xor", "_imul2") and len(srcs) > 1 and kind(srcs[0]) == "tmp" \
            and kind(srcs[1]) == "tmp" and leaf(d) != leaf(srcs[0]):
        d0, d1 = L.f.defs.get(leaf(srcs[0])), L.f.defs.get(leaf(srcs[1]))
        if d0 is not None and d1 is not None and d1.idx > d0.idx:
            srcs[0], srcs[1] = srcs[1], srcs[0]         # the temp computed last is the one overwritten
    s1 = srcs[0]
    later = kind(s1) == "tmp" and any(u.idx > x.idx for u in L.f.uses[leaf(s1)])
    if leaf(d) != leaf(s1) and (kind(s1) not in ("tmp",) or later):
        # two-address form: the first source is copied into a temp first (isel.md 7.1)
        n = L.new(ty(s1))
        mr = mem_regs(s1)
        L.emit(None, "mov", x.line, [n], [s1] + mr, src=x)
        rest = srcs[1:]
        for u in mr:
            if u in rest:
                rest.remove(u)
        srcs = [n] + rest
    L.emit(x.tup, op, x.line, [d, "cc:9000"], srcs, x.trail, src=x)


def h_paren(L, x, op):
    if x.dsts and is_float(ty(x.dsts[0])):
        return h_fparen(L, x, op)
    return False


def h_conv(L, x, op):
    if x.dsts and (is_float(ty(x.dsts[0])) or is_float(ty(x.srcs[0]))):
        return h_fconvert(L, x, op)
    return False


def h_ret(L, x, op):
    if not x.srcs:
        return False
    s0 = x.srcs[0]
    t = ty(s0)
    trail = x.trail
    if is_float(t):
        n = L.new(t)
        if kind(s0) == "fconst":
            L.emit(None, "_fmov", x.line, ["GF0=" + n], [real_name(x, 0, t)], strip_s(trail, 0), src=x)
        else:
            L.emit(None, "_fmov", x.line, ["GF0=" + n], [fsrc(L, s0)] + mem_regs(s0), trail, src=x)
        L.emit(None, "OPSIDEEFFECT", x.line, [], ["GF0=" + n], src=x)
        return
    q = L.f.defs.get(leaf(s0)) if kind(s0) == "tmp" else None
    if q is not None and q.op == "OPQUESTION":          # a returned setcc: copied into al; the OPQUESTION's
        r = RESULT_REG.get(t[-1], "eax")                 # tuple holds the side effect
        n = L.new(t)
        L.emit(None, "mov", x.line, [r + "=" + n], [s0], src=x)
        L.emit(q.tup, "OPSIDEEFFECT", q.line, [], [r + "=" + n], src=x)
        return
    r = RESULT_REG.get(t[-1], "eax")
    n = L.new(t)
    L.emit(None, "mov", x.line, [r + "=" + n], [s0] + mem_regs(s0), trail, src=x)
    L.emit(None, "OPSIDEEFFECT", x.line, [], [r + "=" + n], src=x)


HANDLERS = {"OPMBASSIGN": h_mbassign, "OPSWITCH": h_switch, "OPMULHI": h_mulhi, "OPQUESTION": h_question, "OPINTRINSIC": h_intrin, "OPPAREN": h_paren, "OPCONVERT": h_conv, "OPRET": h_ret, "OPADD": h_arith, "OPSUB": h_arith, "OPAND": h_arith, "OPOR": h_arith, "OPXOR": h_arith,
            "OPSHL": h_arith, "OPSHR": h_arith, "OPDIV": h_arith, "OPREM": h_arith, "add": h_arith, "sub": h_arith, "shl": h_arith, "OPMUL": h_arith, "OPNEG": h_arith, "OPNOT": h_arith,"OPCMP": h_cmp, "OPBRANCH": h_branch, "OPARG": h_arg, "OPCALL": h_call, "OPASSIGN": h_assign}


# ---------------------------------------------------------------- scoring the full output

TEMP = re.compile(r"\b(n\d+|t\d+|Ln\d+|L[0-9a-f]{5,8}|Sn\d+|s\d+)\b")   # temps, block labels, symbols


def unify(p, a, ren, newt):
    """compare predicted operand text p with actual a, extending ren (n -> t) on the way; True if equal."""
    pt, at = TEMP.split(p), TEMP.split(a)
    if len(pt) != len(at):
        return False
    add = {}
    for i, (u, v) in enumerate(zip(pt, at)):
        if i % 2 == 0:
            if u != v:
                return False
            continue
        if u.startswith("n") or u.startswith("Ln") or u.startswith("Sn"):
            w = ren.get(u, add.get(u))
            if w is None:
                if v not in newt or v in ren.values() or v in add.values():
                    return False
                add[u] = v
            elif w != v:
                return False
        elif u != v:
            return False
    ren.update(add)
    return True


def otext(o):
    return "%s %s | %s <- %s ; %s" % (o.op, o.line, " ".join(o.dsts), " ".join(o.srcs), o.trail)


def score_lower(path):
    """per-function counts: kept tuples with operands right, actual new tuples matched, exact function."""
    _tools_dir = os.path.dirname(os.path.abspath(__file__))
    if _tools_dir not in sys.path:
        sys.path.insert(0, _tools_dir)
    import seqmatch
    S = sections(path)
    a = instrs(S[CODEGEN])
    b = instrs(S[POST])
    f = Func(a)
    pred = lower(f)
    inl = {x.tup: x.line for x in a}
    kept = {y.tup for y in b if inl.get(y.tup) == y.line}
    oldt = {leaf(o) for x in a for o in x.dsts + x.srcs if kind(o) == "tmp"}
    newt = {leaf(o) for y in b for o in y.dsts + y.srcs if kind(o) == "tmp"} - oldt
    for y in b:                                          # register-tied and memory operands hold temps too
        for m in TEMP.findall(" ".join(y.dsts + y.srcs)):
            if m not in oldt:
                newt.add(m)
    oldl = set(re.findall(r"\bL[0-9a-f]{5,8}\b", "\n".join(S[CODEGEN])))
    newt |= set(re.findall(r"\bL[0-9a-f]{5,8}\b", "\n".join(x.trail for x in b))) - oldl   # blocks Lower adds
    olds = set(re.findall(r"\bs\d+\b", "\n".join(S[CODEGEN])))
    newt |= {leaf(o) for y in b for o in y.dsts + y.srcs if re.fullmatch(r"s\d+", leaf(o))} - olds

    def key(o, is_pred):
        if o.tup in kept:
            return "K" + o.tup
        return "N%s:%s" % (o.op, o.line)
    pk = [key(o, True) for o in pred]
    ak = [key(y, False) for y in b]
    sm = seqmatch.SequenceMatcher(None, pk, ak, autojunk=False)
    ren = {}
    res = Counter()
    pairs_ = []
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "equal":
            pairs_ += list(zip(range(i1, i2), range(j1, j2)))
    good = set()
    for i, j in pairs_:
        if unify(otext(pred[i]), otext(b[j]), ren, newt):
            good.add(j)
    misses = []
    L = lower.last
    dropped = {t[2] for t in L.freed}
    for j, y in enumerate(b):
        k = ("reused" if y.tup in dropped else "kept") if y.tup in kept else "new"
        res[k] += 1
        res[k + "_ok"] += j in good
        if j not in good:
            misses.append((k, y))
    pj = {j: i for i, j in pairs_}
    for j, y in enumerate(b):                            # address reuse: every actual instruction sitting at
        if y.tup in dropped:                             # the address of an input tuple Lower dropped
            res["addr"] += 1
            res["addr_ok"] += j in pj and pred[pj[j]].tup == y.tup and j in good
    res["pred_new"] = sum(1 for o in pred if o.tup not in kept)
    res["exact"] = int(len(pred) == len(b) and len(good) == len(b))
    return res, misses, pred, b


def run_lower(d, verbose=False, show=None):
    tot = Counter()
    nf = 0
    for path in sorted(glob.glob(os.path.join(d, "*.txt"))):
        res, misses, pred, b = score_lower(path)
        nf += 1
        tot.update(res)
        if verbose:
            for k, y in misses:
                if show is None or show in y.op or show == k:
                    print("  %-12s %-4s %s" % (os.path.basename(path)[:12], k, y.text[2:]))
    print("%s: full Lower output (%d instructions): kept tuples, opcode and operands right %d of %d; new tuples "
          "matched %d of %d (%d predicted); dropped tuples reused, right %d of %d (same line), address and instruction "
          "right %d of %d (any line); functions exact %d of %d"
          % (os.path.relpath(d, ROOT), tot["kept"] + tot["new"] + tot["reused"], tot["kept_ok"], tot["kept"],
             tot["new_ok"], tot["new"], tot["pred_new"], tot["reused_ok"], tot["reused"], tot["addr_ok"], tot["addr"], tot["exact"], nf))


if __name__ == "__main__":
    main(sys.argv[1:])
