"""Where a first version writes a statement, decided by what c2's scheduler and its scratch picks would do with it
(il2c_lift.first_form's last steps; L2C_STMTORDER=0 turns them off, L2C_SO_<NAME>=0 one of them).

The lifter writes statements in the order of the machine code. That order is c2's: it was made after the registers were
handed out, from a source order that can be another one. Each rule here undoes one such move, or writes a value where
the original computed it, when the code itself shows it:

  zero      `t = *p; z = 0;` where z's `xor eax, eax` is the function's first write of eax and the values loaded before
            it went through ecx or edx: c2's scratch picks go round from eax, so eax was taken, and z was set first.
  step      `v = *p; h = x * K; p = p + 1; y = h ^ v;`: the step sits between two halves of one expression, which no
            source does: `y = (x * K) ^ *p; p = p + 1;`.
  rmw       `m -= 1; v = m;` read back through a volatile: `v = --m`, whose load the scheduler may move.
  argcall   `v = f(..); o = &global; o->g(.., v, ..);`, v used once, f called while g's later arguments wait on the
            stack: `(&global)->g(.., f(..), ..)`.
  barrier   a constant stored twice to one place (a base's vtable, then the class's), the second store issued after an
            fstp: a store of a constant is ready at once and an fstp waits for its load, so something held it back.
"""
import os
import re

_LOAD = re.compile(r"\*\((?:volatile )?(?:unsigned )?\w+\*\)")
_ASSIGN = re.compile(r"^( +)(\w+) = (.*);$")


def _uses(text, v):
    return len(re.findall(r"\b%s\b" % v, text))


def _drop_decl(text, v):
    return re.sub(r"(?m)^ +(?:unsigned )?\w+ %s;\n" % v, "", text, count=1) if _uses(text, v) == 1 else text


def zero(text, lf):
    """z = 0 moved above the loads before it (Spore 00c364e0: `mov ecx, [esp+8]; mov ecx, [ecx]; xor eax, eax`)."""
    hit, other = None, False
    for k, i in enumerate(lf.ins):
        wr = lf.acc[k][1]
        if "eax" in wr:
            hit = k if i.mnemonic == "xor" and i.op_str == "eax, eax" else None
            break
        if i.mnemonic.startswith(("j", "ret", "call")) or "eax" in lf.acc[k][0]:
            return None
        other |= i.mnemonic == "mov" and "[" in i.op_str and bool(wr & {"ecx", "edx"})
    if hit is None or not other:
        return None
    z = lf.var_written(hit, "eax")
    ls = text.split("\n")
    at = [k for k, l in enumerate(ls) if re.match(r"^ +%s = \(int\)\(\(int\)0\);$" % re.escape(z), l)]
    if not at:
        return None
    k = q = at[0]
    ind = ls[k][:len(ls[k]) - len(ls[k].lstrip())]
    while q > 0:
        m = _ASSIGN.match(ls[q - 1])
        if not m or m.group(1) != ind or not re.match(r"t\d+$", m.group(2)) or not _LOAD.search(m.group(3)) or \
                "volatile" in m.group(3) or re.search(r"FUN_|->|\b%s\b" % re.escape(z), ls[q - 1]):
            break
        q -= 1
    if q == k:
        return None
    ls.insert(q, ls.pop(k))
    return "\n".join(ls)


def step(text, lf=None):
    """The pointer's step after the expression it was issued in the middle of (Spore 00932e50, FNV)."""
    import sinkstep
    ls = text.split("\n")
    for k in range(len(ls) - 3):
        m = _ASSIGN.match(ls[k])
        if not m or not re.match(r"t\d+$", m.group(2)) or not _LOAD.search(m.group(3)):
            continue
        st = [bool(re.match(r"^%s(\w+) = \(int\)\(\1 [-+] \(int\)\d+\);$" % m.group(1), ls[k + d])) for d in (1, 2)]
        h = _ASSIGN.match(ls[k + (2 if st[0] else 1)])
        use = _ASSIGN.match(ls[k + 3])
        if st[0] == st[1] or not h or not use or not re.search(r"\b%s\b" % m.group(2), use.group(3)) or \
                not re.search(r"\b%s\b" % h.group(2), use.group(3)):
            continue
        x = sinkstep.sink(text, only=m.group(2))
        if x:
            return x
    return None


_RMW1 = re.compile(r"(?m)^( +)(\*\(((?:unsigned )?(?:int|short|char))\*\)([^;\n]*)) ([-+])= \(int\)1;\n"
                   r" +(t\d+) = \(int\)\(\*\(volatile \3\*\)([^;\n]*)\);$")


def rmw(text, lf=None):
    """`v = --m` (Spore 00922270: the next compare is issued ahead of the load of v)."""
    return _RMW1.sub(lambda m: "%s%s = (int)(%s%s);" % (m.group(1), m.group(6), m.group(5) * 2, m.group(2))
                     if m.group(4) == m.group(7) else m.group(0), text)


_ARGCALL = re.compile(r"(?m)^( +)(t\d+) = \(int\)(FUN_\w+\([^;\n]*\));\n( +t\d+ = \(int\)\(\(int\)g_\w+\);\n)"
                      r"( +[^;\n]*->FUN_\w+\([^;\n]*\);)$")


def argcall(text, lf=None):
    """The call written in the argument it is (Spore 01378e80: Register(name, &obj, Hash(name), 8, 0, ..))."""
    out = text
    for m in _ARGCALL.finditer(text):
        v, st = m.group(2), m.group(5)
        a = re.search(r"\(unsigned int\)\(%s\)" % v, st)
        if not a or _uses(text, v) != 3 or "->FUN_" in st[a.end():]:
            continue
        if not re.search(r", \(unsigned int\)", st[a.end():]):          # (the last argument: callfold's, by cl's order)
            continue
        if lf is not None and not _waits(lf, m.group(3)):
            continue
        out = out.replace(m.group(0), m.group(4) + st[:a.start()] + "(unsigned int)((int)%s)" % m.group(3) + st[a.end():], 1)
        out = _drop_decl(out, v)
    return out


def _waits(lf, call):
    """Did a push come before the pushes of this call's own arguments (cleaned up by its `add esp`)?"""
    t = int(re.match(r"FUN_([0-9a-f]{8})", call).group(1), 16)
    for k, i in enumerate(lf.ins):
        if i.mnemonic != "call" or not i.operands or i.operands[0].type != 2 or i.operands[0].imm != t:
            continue
        n, q = 0, k - 1
        while q >= 0 and not lf.ins[q].mnemonic.startswith(("j", "ret", "call")):
            n += lf.ins[q].mnemonic == "push"
            q -= 1
        x = lf.ins[k + 1] if k + 1 < len(lf.ins) else None
        if x is not None and x.mnemonic == "add" and x.op_str.startswith("esp, ") and n > x.operands[1].imm // 4:
            return True
    return False


_VT = re.compile(r"^( +)\*\(volatile int\*\)(.*) = \(int\)\(\(int\)g_\w+\);$")


def barrier(text, lf):
    """_ReadWriteBarrier() before the second store (Spore 00799c70: fstp [eax+0x24]; mov [eax], offset vtable)."""
    held = {lf.ins[k].op_str.split("[", 1)[-1].split("]")[0] for k in range(1, len(lf.ins))
            if lf.ins[k - 1].mnemonic == "fstp" and "[" in lf.ins[k - 1].op_str and lf.ins[k].mnemonic == "mov" and
            re.match(r"dword ptr \[[^\]]+\], 0x[0-9a-f]+$", lf.ins[k].op_str)}
    if not held:
        return None
    ls = text.split("\n")
    for k, l in enumerate(ls):
        m = _VT.match(l)
        if not m:
            continue
        for q in range(k + 1, len(ls)):
            if not ls[q].startswith(m.group(1)) or ls[q].strip().endswith("{"):
                break
            if ls[q].startswith("%s*(int*)%s = " % (m.group(1), m.group(2))):
                if not re.match(r"^ +\*\(float\*\)", ls[q - 1]):
                    break
                ls.insert(q, m.group(1) + "_ReadWriteBarrier();")
                out = "\n".join(ls)
                if "void _ReadWriteBarrier" not in out:
                    out = 'extern "C" void _ReadWriteBarrier();\n#pragma intrinsic(_ReadWriteBarrier)\n' + out
                return out
    return None


def rules():
    on = lambda n: os.environ.get("L2C_SO_" + n.upper(), "1") == "1"
    if os.environ.get("L2C_STMTORDER", "1") != "1":
        return []
    return [f for f in (zero, step, rmw, argcall, barrier) if on(f.__name__)]
