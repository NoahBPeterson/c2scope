"""x87flow.py: how deep the x87 stack is at every instruction of a function, and which of its calls leave a value on it.

The depth at a place is the same whichever way the code got there (cl never does otherwise), so two walks give it: one
back, for the values the code after a place still takes off the stack, and one forward from the entry. A call whose
callee cannot be read left a value when the code after it takes more than was there before it. signature() answers the
same for a callee from its own code: the values it takes off its caller's stack, and whether it returns one.
(lift2il.py asks; docs/c2/lift2il.md "x87 values across jumps and calls".)"""
import re
from capstone import x86 as X

ARITH = {"fadd", "fsub", "fmul", "fdiv", "fsubr", "fdivr"}
# instruction: (stack entries read, change of depth)
FIXED = {"fldz": (0, 1), "fld1": (0, 1), "fldpi": (0, 1), "fldl2e": (0, 1), "fldl2t": (0, 1), "fldlg2": (0, 1),
         "fldln2": (0, 1), "fild": (0, 1), "fbld": (0, 1), "fistp": (1, -1), "fisttp": (1, -1), "fbstp": (1, -1), "fist": (1, 0),
         "fchs": (1, 0), "fabs": (1, 0), "fsqrt": (1, 0), "fsin": (1, 0), "fcos": (1, 0), "frndint": (1, 0), "f2xm1": (1, 0),
         "ftst": (1, 0), "fxam": (1, 0), "ficom": (1, 0), "ficomp": (1, -1), "fsincos": (1, 1), "fptan": (1, 1),
         "fxtract": (1, 1), "fpatan": (2, -1), "fyl2x": (2, -1), "fyl2xp1": (2, -1), "fprem": (2, 0), "fprem1": (2, 0),
         "fscale": (2, 0), "fcompp": (2, -2), "fucompp": (2, -2)}
NONE = {"fnstsw", "fstsw", "fwait", "wait", "fnstcw", "fstcw", "fldcw", "fnclex", "fclex", "fnop", "fxsave", "fxrstor"}
# imported functions that return a double or a float
FLOATFN = set("acos asin atan atan2 atof ceil cos cosh difftime exp fabs floor fmod frexp _hypot hypot ldexp log log10 modf "
              "pow sin sinh sqrt strtod tan tanh wcstod _wtof _copysign _logb _nextafter _scalb _y0 _j0".split())


def effect(i):
    """(entries read, change of depth) of an x87 instruction; None when it is not known"""
    m, ops = i.mnemonic, i.operands
    if m in NONE:
        return 0, 0
    if m in FIXED:
        return FIXED[m]
    if m in ("fiadd", "fisub", "fisubr", "fimul", "fidiv", "fidivr"):
        return 1, 0
    mem = any(o.type == X.X86_OP_MEM for o in ops)
    regs = [int(n[3:-1]) if n.startswith("st(") else 0 for o in ops if o.type == X.X86_OP_REG for n in [i.reg_name(o.reg)]]
    deep = max(regs) + 1 if regs else 0
    if m == "fld":
        return deep, 1
    if m in ("fst", "fstp"):
        return max(1, deep), -(m == "fstp")
    if m == "fxch":
        return max(2, deep), 0
    if m in ("fcom", "fucom", "fcomi", "fucomi", "fcomp", "fucomp", "fcomip", "fucomip", "fcompi", "fucompi"):
        return max(1, deep) if mem or regs else 2, -(m[-1] == "p" or m.endswith("pi"))
    if m.startswith("fcmov"):
        return max(1, deep), 0
    if m in ARITH:
        return 1 if mem else max(1, deep), 0
    if m[-1] == "p" and m[:-1] in ARITH:
        return max(2, deep), -1
    return None


class Depths:
    """d[k]: the depth before instruction k (None: not reached); result[k]: does the call k leave a value; clash: the
    places reached with two depths, or with too few values"""
    def __init__(self, n):
        self.d, self.result, self.clash, self.need = [None] * n, {}, [], [0] * n


def solve(eff, succ, back=0):
    """eff[k]: ("x", entries read, change), ("c", True / False / None: does the call leave a value), ("r",) a return;
    succ[k]: what follows k. back: 1 when the function returns a value in st0. -> Depths, or None (unbounded)"""
    n = len(eff)
    R = Depths(n)
    need = R.need
    change = True
    while change:
        change = False
        for k in range(n - 1, -1, -1):
            e = eff[k]
            if e[0] == "r":
                v = back
            else:
                v = max([need[s] for s in succ[k]] or [0])
                v = max(e[1], v - e[2]) if e[0] == "x" else v if e[1] is False else max(0, v - 1)
            if v > need[k]:
                if v > 8:
                    return None
                need[k], change = v, True
    todo = [(0, 0)] if n else []
    while todo:
        k, d = todo.pop()
        if R.d[k] is not None:
            if R.d[k] != d:
                R.clash.append(k)
            continue
        R.d[k] = d
        e = eff[k]
        if e[0] == "x":
            if d < e[1]:
                R.clash.append(k)
            d = max(0, d + e[2])
        elif e[0] == "c":
            r = e[1] if e[1] is not None else max([need[s] for s in succ[k]] or [0]) > d
            R.result[k] = r
            d += r
        todo += [(s, d) for s in succ[k]]
    return R


def depths(eff, succ, ask, quiet=lambda k: False):
    """solve with what the callees say. ask(k) -> (values the callee of the call k takes, does it return one), asked only
    of the calls where it matters: values on the stack, code after it that takes one, or nothing but quiet code between
    the call and a return. A function whose returns leave a value returns one: solved again so. Where an answer does not
    fit the code, the answers are left out."""
    def run(e_):
        R = solve(e_, succ)
        if R and any(e[0] == "r" and R.d[k] for k, e in enumerate(e_)):
            R = solve(e_, succ, 1)
        elif R and R.clash:                              # a value on one way to the return, a call that may have left one on
            R1 = solve(e_, succ, 1)                      # the other: the function returns it, if that adds up
            R = R1 if R1 and not R1.clash else R
        return R
    eff, asked = list(eff), set()
    first = R = run(eff)
    while R:
        new = [k for k, e in enumerate(eff) if e == ("c", None) and k not in asked and R.d[k] is not None and (
            R.d[k] or any(R.need[s] for s in succ[k]) or _returns(eff, succ, k, quiet))]
        if not new:
            break
        asked.update(new)
        for k in new:
            takes, r = ask(k)
            eff[k] = ("x", takes, bool(r) - takes) if takes else ("c", r)
            if takes:
                R.result[k] = bool(r)
        old, R = R, run(eff)
        for k in asked if R else ():
            if eff[k][0] == "x":
                R.result[k] = old.result[k]
    if R and not R.clash:
        return R
    return first if first and not first.clash else R or first


def _returns(eff, succ, k, quiet):
    """can the call k reach a return through quiet code only?"""
    seen, todo = set(), list(succ[k])
    while todo:
        q = todo.pop()
        if q not in seen:
            seen.add(q)
            if eff[q][0] == "r":
                return True
            if quiet(q):
                todo += succ[q]
    return False


EPILOGUE = re.compile(r"^(pop e\w\w|leave|mov esp, ebp|add esp, .*|nop|jmp 0x.*)$")


def signature(img, va, depth=2):
    """(values the function at va takes off its caller's x87 stack, does it return one: True / False / None when its
    code does not tell)"""
    cache = img.__dict__.setdefault("_x87sig", {})
    if (va, depth) in cache:
        return cache[va, depth]
    cache[va, depth] = (0, None)                         # (recursion)
    cache[va, depth] = got = _signature(img, va, depth) if hasattr(img, "insns") else (0, None)
    return got


def _signature(img, va, depth):
    at, todo, order = {}, [va], []
    while todo and len(order) < 1500:                    # its code, a tail jump's target as part of it
        a = todo.pop()
        while a not in at:
            for i in img.insns(a, 160) or [None]:
                if i is None or i.address in at:
                    break
                at[i.address] = len(order)
                order.append(i)
                m = i.mnemonic
                t = i.operands[0].imm & 0xFFFFFFFF if i.operands and i.operands[0].type == X.X86_OP_IMM else None
                if m[0] == "j" and t is not None:
                    todo.append(t)
                if m in ("ret", "jmp", "int3"):
                    break
            else:
                a = order[-1].address + order[-1].size
                continue
            break
    eff, succ, n = [], [], len(order)                    # (n: the return after a jump out of the function)
    if not n:
        return 0, None
    for k, i in enumerate(order):
        m = i.mnemonic
        op = i.operands[0] if i.operands else None
        t = op.imm & 0xFFFFFFFF if op is not None and op.type == X.X86_OP_IMM else None
        nx = [at[x] for x in ([i.address + i.size] if m not in ("ret", "jmp", "int3") else []) +
              ([t] if m[0] == "j" and t is not None else []) if x in at]
        e = ("x", 0, 0)
        if m == "ret":
            e = ("r",)
        elif m == "call":
            e = ("c", None)
        elif m == "jmp" and t is None and not (op.type == X.X86_OP_MEM and op.mem.index):
            e, nx = ("c", None), [n]
        elif m[0] == "f" or m == "wait":
            q = effect(i)
            if q is None:
                return 0, None
            e = ("x",) + q
        eff.append(e)
        succ.append(nx)
    eff.append(("r",))
    succ.append([])

    def ask(k):
        op = order[k].operands[0]
        if op.type == X.X86_OP_IMM:
            return signature(img, op.imm & 0xFFFFFFFF, depth - 1) if depth else (0, None)
        if op.type == X.X86_OP_MEM and not op.mem.base and not op.mem.index:
            import crtfp
            f = (crtfp.imports(img).get(op.mem.disp & 0xFFFFFFFF) or "")[3:]      # `jmp [__imp___CIsin]`
            if f in crtfp.FUNCS:
                return crtfp.FUNCS[f], True
            return 0, import_result(img, op.mem.disp & 0xFFFFFFFF)
        return 0, None

    def quiet(k):
        return k < n and EPILOGUE.match("%s %s" % (order[k].mnemonic, order[k].op_str)) is not None
    R = depths(eff, succ, ask, quiet)
    if R is None:
        return 0, None
    if R.clash:
        # a helper that reads its caller's stack (_ftol, __CIpow): as deep as its entry needs
        takes = R.need[0]
        R = depths([("x", 0, takes)] + eff, [[1]] + [[q + 1 for q in s] for s in succ], lambda k: ask(k - 1),
                   lambda k: quiet(k - 1)) if takes else None
        if not R or R.clash:
            return 0, None
        del R.d[0]
        ends = {R.d[k] for k, e in enumerate(eff) if e[0] == "r" and R.d[k] is not None}
        return takes, ends == {1} if len(ends) == 1 else None
    ends = {R.d[k] for k, e in enumerate(eff) if e[0] == "r" and R.d[k] is not None}
    if ends == {0} and any(e == ("c", None) and R.d[k] is not None and _returns(eff, succ, k, quiet) and
                           ask(k)[1] is None for k, e in enumerate(eff)):
        return 0, None                                   # `call g; ret`, and g does not tell
    return 0, ends == {1} if len(ends) == 1 and max(ends) < 2 else None


def import_result(img, slot):
    """does the function imported at slot return a value in st0? None when its name says nothing"""
    import callees
    n = callees.import_name(img, slot)
    if not n:
        return None
    if n.startswith("?"):
        m = re.search(r"@@(?:Y|[SKC]|[A-Z][A-D])[A-J]([A-Z_])", n)      # the return type after the class and convention
        return m[1] in "MNO" if m and m[1] not in "?_" else None
    return n in FLOATFN
