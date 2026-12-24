"""argref: an address made ahead of its call, held through a reference.

`p->Remove(&this->mMember)`, the address written in the call: c2 loads the vtable and the method first and computes the
address for the push (`mov eax, [ecx]; mov eax, [eax+0x104]; lea edx, [esi+4]; push edx; call eax`). Where the source
hands it over through a reference (an inline function's `T&` parameter, `T& r = m; p->Remove(&r)`), the address is a
value of its own, made before the call's method is read: `mov edx, [ecx]; lea eax, [esi+4]; push eax; mov eax,
[edx+0x104]; call eax` (Spore 005c1130, 00e34020, 00ea1c10). A plain variable does not do it: c2 puts its single
definition back into the call. The object of a direct member call likewise: `mov edx, [esi+0x40]; lea ecx, [esi+0x34];
push edx; call`, where written in the call it is `mov ecx, [esi+0x40]; push ecx; lea ecx, ..` (00b0bb50).

sites(lf) reads the calls that show it from the machine code; rewrite(text, lf) writes those calls so."""
import textre as re
import capstone.x86 as X
from unsched import _kept


def _lea(md, i):
    """(base register, offset) of `lea r, [b + K]`, else None."""
    if i.mnemonic != "lea":
        return None
    m = i.operands[1].mem
    return None if m.index or not m.base else (md.reg_name(m.base), m.disp)


@_kept
def sites(lf):
    """({(slot, K): [bool per such virtual call]}, {(callee, K): [bool per such direct call]}): K the address's offset
    (None: in the frame); True where it was made ahead."""
    md, virt, direct, run = lf.md, {}, {}, []
    for i in lf.ins:
        if i.mnemonic != "call":
            run = [] if i.mnemonic.startswith(("j", "ret")) else run + [i]
            continue
        o = i.operands[0]

        def writer(reg, upto):
            return next((k for k in range(upto - 1, -1, -1) if run[k].operands and run[k].mnemonic not in ("push", "cmp", "test")
                         and run[k].operands[0].type == X.X86_OP_REG and md.reg_name(run[k].operands[0].reg) == reg), None)
        if o.type == X.X86_OP_IMM:
            k = writer("ecx", len(run))
            if k is not None and run[k].mnemonic == "mov" and run[k].operands[1].type == X.X86_OP_REG:
                k = writer(md.reg_name(run[k].operands[1].reg), k)      # (the object kept: `lea edi, ..; mov ecx, edi`)
            at = _lea(md, run[k]) if k is not None else None
            if at and at[0] != "esp":
                ahead = False
                for q in range(k + 1, len(run)):
                    if run[q].mnemonic == "push" and run[q].operands[0].type == X.X86_OP_REG:
                        w = writer(md.reg_name(run[q].operands[0].reg), q)
                        ahead = ahead or (w is not None and w < k and run[w].mnemonic == "mov" and
                                          run[w].operands[1].type == X.X86_OP_MEM)
                direct.setdefault((o.imm & 0xFFFFFFFF, at[1]), []).append(ahead)
        else:
            k = None                                       # the method's load, then the vtable's
            if o.type == X.X86_OP_REG:
                k = writer(md.reg_name(o.reg), len(run))
                m = run[k].operands[1].mem if k is not None and run[k].mnemonic == "mov" and run[k].operands[
                    1].type == X.X86_OP_MEM else None
            else:
                m = o.mem
            if m is not None and m.base and not m.index:
                end = len(run) if k is None else k
                v = writer(md.reg_name(m.base), end)
                if v is not None:
                    for q in range(len(run)):
                        at = _lea(md, run[q])
                        if at and (md.reg_name(run[q].operands[0].reg) != "ecx" or q != writer("ecx", len(run))):
                            key = (m.disp // 4, None if at[0] == "esp" else at[1])
                            virt.setdefault(key, []).append(v < q < end)
        run = []
    return virt, direct


def _split(s):
    """s up to its closing parenthesis, at the commas of its own level."""
    out, d, b = [], 0, 0
    for k, c in enumerate(s):
        if c in "([{":
            d += 1
        elif c in ")]}":
            if d == 0:
                return out + [(b, k)]
            d -= 1
        elif c == "," and d == 0:
            out.append((b, k))
            b = k + 1
    return None


def _strip(e):
    """e without the casts and parentheses around all of it."""
    e = e.strip()
    while True:
        m = re.match(r"^\((?:unsigned )?int\)", e)
        if m:
            e = e[m.end():].strip()
            continue
        if e.startswith("(") and (_split(e[1:]) or [(0, -1)])[-1][1] == len(e) - 2:
            e = e[1:-1].strip()
            continue
        return e


_SUM = re.compile(r"^(\w+|\(int\)\(\w+\)) \+ \(int\)\(?(\d+)\)?$")
_FRAME = re.compile(r"^&v_l\d+(?:\[\d+\])?$")


def rewrite(text, lf, which="vd"):
    """The text with the calls of sites() written with their address through a reference; which: v(irtual), d(irect)."""
    virt, direct = sites(lf)
    if not any(any(x) for x in list(virt.values()) + list(direct.values())):
        return text
    seen, out, n = {}, [], 0
    defs = {m.group(1): m.group(2) for m in re.finditer(r"(?m)^ +(t\d+) = ([^;\n]*);$", text)}

    def addr(e):
        """(offset or None for a frame address, the expression) of an argument that is an address, else None."""
        e = _strip(e)
        v = e if re.match(r"^t\d+$", e) else None
        if v:
            e = _strip(defs.get(v, ""))
        m = _SUM.match(e)
        if m:
            return int(m.group(2)), v or e
        return (None, v or e) if _FRAME.match(e) else None

    def take(tab, key):
        got = tab.get(key)
        if not got:
            return False
        k = seen[(id(tab), key)] = seen.get((id(tab), key), -1) + 1
        return got[min(k, len(got) - 1)]
    for l in text.split("\n"):
        ind = re.match(r" *", l).group(0)
        if not ind or not l.rstrip().endswith((";", "{")) or re.match(r" *(?:\}|else|while|for|do|case|virtual|struct)\b", l) or \
                " } " in l or l.lstrip().startswith("}"):
            out.append(l)
            continue
        pre = []
        for m in reversed(list(re.finditer(r"->s(\d+)\(", l))):
            args = _split(l[m.end():])
            for b, e in reversed(args or []):
                a = addr(l[m.end() + b:m.end() + e])
                if a and take(virt, (int(m.group(1)), a[0])) and "v" in which:
                    n += 1
                    pre.append(ref(ind, n, a[1]))
                    l = l[:m.end() + b] + (" " if b else "") + "(int)(ar%d)" % n + l[m.end() + e:]
        for m in reversed(list(re.finditer(r"\(\((C_[0-9a-f]{8})\*\)\(", l))):
            e = _split(l[m.end():])
            f = e and re.match(r"\)\)->FUN_([0-9a-f]{8})\(", l[m.end() + e[-1][1]:])
            a = addr(l[m.end():m.end() + e[-1][1]]) if f else None
            if a and take(direct, (int(f.group(1), 16), a[0])) and "d" in which:
                n += 1
                pre.append(ref(ind, n, a[1]))
                l = l[:m.end()] + "ar%d" % n + l[m.end() + e[-1][1]:]
        out += pre[::-1] + [l]
    return "\n".join(out) if n else text


def ref(ind, n, e):
    if re.match(r"^t\d+$", e):
        return "%sint& ar%d = %s;" % (ind, n, e)
    return "%sint ab%d = (int)(%s); int& ar%d = ab%d;" % (ind, n, e, n, n)


_ADDRDEF = re.compile(r"^ +(t\d+) = \(int\)\((?:t\d+|\(int\)\(\w+\)) \+ \(int\)\d+\);$")
_CALL = re.compile(r"\bFUN_[0-9a-f]{8}\(|->(?:s\d+|f|\w+)\(|\*\*?\)\(|->\*")


def across(text):
    """An address made ahead of another call and passed once after it (`T& r = mMember; X* x = Get(); x->f(&r)`): as a
    plain variable c2 puts it back into the later call, through a reference it stays above the first (Spore 00c5edb0)."""
    ls, n = text.split("\n"), 0
    for k in range(len(ls)):
        m = _ADDRDEF.match(ls[k])
        if not m:
            continue
        t, ind = m.group(1), len(ls[k]) - len(ls[k].lstrip())
        use = [q for q, l in enumerate(ls) if t in l and re.search(r"\b%s\b" % t, l) and not re.match(r"^ +int %s;$" % t, l)]
        if len(use) != 2 or use[0] != k or len(re.findall(r"\b%s\b" % t, ls[use[1]])) != 1 or not _CALL.search(ls[use[1]]):
            continue
        mid = ls[k + 1:use[1]]
        if not any(_CALL.search(l) for l in mid) or any(len(l) - len(l.lstrip()) < ind for l in mid + [ls[use[1]]]):
            continue
        n += 1
        ls[use[1]] = re.sub(r"\b%s\b" % t, "ax%d" % n, ls[use[1]])
        ls[k] += " int& ax%d = %s;" % (n, t)
    return "\n".join(ls) if n else text


@_kept
def _pending(lf):
    """{callee: [bool per call of it]}: whether pushes it does not take stand ahead of the call."""
    out, run, vas = {}, [], getattr(lf, "pop0_calls", None) or ()
    for i in lf.ins:
        if i.mnemonic == "call":
            o = i.operands[0]
            if o.type == X.X86_OP_IMM:
                va = o.imm & 0xFFFFFFFF
                out.setdefault(va, []).append(va in vas and any(q.mnemonic == "push" for q in run))
            run = []
        elif i.mnemonic.startswith(("j", "ret")):
            run = []
        else:
            run.append(i)
    return out


_GET = re.compile(r"^( +)(t\d+) = \(int\)(FUN_([0-9a-f]{8})\(\));$")
_MEM = r"\(int\)\(\*\(int\*\)\(\(char\*\)\(%s\)(?: \+ \d+)?\)\)"


def through_member(text, lf):
    """`Get()->mMember->f(K)` where the code pushes K before it calls Get: one expression (Spore 00fe7d70)."""
    pend, seen, ls, n = _pending(lf), {}, text.split("\n"), 0
    for k in range(len(ls) - 1):
        for m in re.finditer(r"\bFUN_([0-9a-f]{8})\(", ls[k]):
            if ls[k].startswith(" "):
                seen.setdefault(int(m.group(1), 16), []).append(k)
    for k in range(len(ls) - 2, -1, -1):
        m = _GET.match(ls[k])
        if not m:
            continue
        va, t = int(m.group(4), 16), m.group(2)
        p, at = pend.get(va, []), seen.get(va, [])
        if len(p) != len(at) or not p[at.index(k)] if k in at else True:
            continue
        if len(re.findall(r"\b%s\b" % t, text)) != 3:
            continue
        call = m.group(3)
        one = re.match(r"^ +(t\d+) = (%s);$" % (_MEM % t), ls[k + 1])
        if one and k + 2 < len(ls) and len(re.findall(r"\b%s\b" % one.group(1), text)) == 3:
            x = re.sub(r"(\(\((?:C_|il2c_vc)\w+\*\)\()(?:\(\(int\)\(%s\)\)|%s)(\)\)->)" % (one.group(1), one.group(1)),
                       lambda q: q.group(1) + "(" + one.group(2).replace(t, "(int)" + call) + ")" + q.group(2), ls[k + 2], count=1)
            if x != ls[k + 2]:
                ls[k + 2] = x
                del ls[k:k + 2]
                n += 1
            continue
        x = re.sub(r"(\(\((?:C_|il2c_vc)\w+\*\)\(\(*%s)" % (_MEM % t), lambda q: q.group(1).replace(t, "(int)" + call), ls[k + 1], count=1)
        if x != ls[k + 1]:
            ls[k + 1] = x
            del ls[k]
            n += 1
    return "\n".join(ls) if n else text


_BAR = 'extern "C" void _ReadWriteBarrier(void);\n#pragma intrinsic(_ReadWriteBarrier)\n'
_STORE = re.compile(r"^ +\*\((?:unsigned )?\w+\*\)\((?:\(char\*\)\(\(*(?:int\)\()?(\w+)\)*\)|(\w+))(?: \+ (\d+))?\) [-+|&^]?= [^;]*;$")


def const_bars(text, lf):
    """A constant made (`xor ecx, ecx`) only after a store that it could have passed: the scheduler had a wall there,
    written as a compiler barrier after the store (no code; Spore 00b63bd0)."""
    import unsched
    at, idx = [], {i.address: k for k, i in enumerate(lf.ins)}
    for q, _k in unsched.hidden(lf):
        o, p = q.operands, lf.ins[idx[q.address] - 1]
        const = len(o) == 2 and o[0].type == X.X86_OP_REG and (
            q.mnemonic == "mov" and o[1].type == X.X86_OP_IMM or q.mnemonic == "or" and o[1].type == X.X86_OP_IMM and o[1].imm in (-1, 0xFFFFFFFF) or
            q.mnemonic == "xor" and o[1].type == X.X86_OP_REG and o[0].reg == o[1].reg)
        if const and p.mnemonic in ("mov", "movss") and p.operands[0].type == X.X86_OP_MEM and \
                p.operands[0].mem.base and not p.operands[0].mem.index and lf.md.reg_name(p.operands[0].mem.base) != "esp":
            at.append(p.address)
    for k in range(1, len(lf.ins)):              # a float constant loaded only after memory was updated (00a1f960)
        q, p = lf.ins[k], lf.ins[k - 1]
        if q.mnemonic == "movss" and q.operands[1].type == X.X86_OP_MEM and not q.operands[1].mem.base and p.mnemonic in (
                "or", "and", "add", "sub", "xor", "inc", "dec") and p.operands[0].type == X.X86_OP_MEM and \
                p.operands[0].mem.base and not p.operands[0].mem.index and lf.md.reg_name(p.operands[0].mem.base) != "esp":
            at.append(p.address)
    if not at:
        return text
    base = {m.group(1): int(m.group(2) or 0) for m in re.finditer(r"(?m)^ +char\* (\w+) = \(char\*\)\(\w+\)(?: \+ (\d+))?;$", text)}
    ls, n = text.split("\n"), 0
    for a in sorted(set(at)):
        d = lf.ins[idx[a]].operands[0].mem.disp
        hit = [k for k, l in enumerate(ls) for m in [_STORE.match(l)] if m and base.get(m.group(1) or m.group(2), 0) + int(
            m.group(3) or 0) == d]
        if len(hit) > 1 and lf.ins[idx[a]].mnemonic not in ("mov", "movss"):
            hit = [k for k in hit if not re.search(r"\) = ", ls[k])]
            same = [i.address for i in lf.ins if i.mnemonic in ("or", "and", "add", "sub", "xor", "inc", "dec") and
                    i.operands[0].type == X.X86_OP_MEM and i.operands[0].mem.base and i.operands[0].mem.disp == d and
                    lf.md.reg_name(i.operands[0].mem.base) != "esp"]
            hit = [hit[same.index(a)]] if len(hit) == len(same) else hit
        if len(hit) == 1:
            ls.insert(hit[0] + 1, re.match(" *", ls[hit[0]]).group(0) + "_ReadWriteBarrier();")
            n += 1
    if not n:
        return text
    t = "\n".join(ls)
    return t if "void _ReadWriteBarrier(void)" in t else _BAR + t


_VST = re.compile(r"^( +)\*\(((?:unsigned )?(?:int|char|short|float|double))\*\)(?!&)(?=[^=]*= )")


def volatile_stores(text):
    """Every store through a pointer volatile: the stores keep the order they have in the code (a constructor's run of
    them, Spore 0097fd40, 007d1010)."""
    return "\n".join(_VST.sub(r"\1*(volatile \2*)", l) for l in text.split("\n"))


def _by_ref(text, v):
    """Variable v, defined once, read through a reference from there on; the text as it is when that cannot be."""
    ds = list(re.finditer(r"(?m)^ +%s = [^\n]*;$" % v, text))
    if len(ds) != 1:
        return text
    e = ds[0].end()
    u = re.sub(r"\b%s\b" % v, v + "_r", text[e:])
    return text if u == text[e:] else "%s int& %s_r = %s;%s" % (text[:e], v, v, u)


def this_ref(text):
    """`this` read through a reference (`T& r = *this`'s address taken by an inlined member): the copy of it keeps a
    place of its own, which decides ties between it and what is made beside it (Spore 007d1010, 00aa7470)."""
    m = re.search(r"(?m)^    (t\d+) = \(int\)\(\(int\)\(self\)\);$", text)
    return _by_ref(text, m.group(1)) if m else text


_COMM = re.compile(r"(?m)^ +t\d+ = \(int\)\((t\d+) [|&^+*] (t\d+)\);$")


def operand_refs(text, most=3):
    """The second operand of a commutative operation on two values each read once there, through a reference: it is then
    made first and takes the first register (Spore 00707540). [text, ..], one per such operation."""
    out = []
    for m in _COMM.finditer(text):
        a, b = m.groups()
        if a != b and len(out) < most and all(len(re.findall(r"\b%s\b" % v, text)) == 3 for v in (a, b)):
            x = _by_ref(text, b)
            if x != text:
                out.append(x)
    return out


_SCOPY = re.compile(r"(?m)^( +)\*\((il2c_S(\d+))\*\)(\([^;=\n]*\)) = \*\(\2\*\)(\([^;=\n]*\));$")


def struct_fields(text):
    """A small structure copied member by member in order, each loaded and stored before the next (Spore 00764430)."""
    return _SCOPY.sub(lambda m: m.group(0) if int(m.group(3)) > 8 else "\n".join(
        "%s((volatile int*)%s)[%d] = ((volatile int*)%s)[%d];" % (m.group(1), m.group(4), k, m.group(5), k)
        for k in range(int(m.group(3)))), text)


def returned_param(text, lf):
    """A void function without calls whose eax holds one parameter from its only load to every `ret`: the source
    returned that parameter and no caller read it (Spore 0070ec30)."""
    m = re.search(r"(?m)^(extern \"C\" )void (__\w+ FUN_\w+\([^()]*\))\n\{", text)
    if not m or any(i.mnemonic == "call" for i in lf.ins):
        return text
    md, name = lf.md, None
    for i in lf.ins:
        if X.X86_REG_EAX not in i.regs_access()[1] and not any(md.reg_name(r) in ("al", "ah", "ax") for r in i.regs_access()[1]):
            continue
        o = i.operands
        if i.mnemonic == "mov" and o[0].type == X.X86_OP_REG and md.reg_name(o[0].reg) == "eax" and name is None and \
                o[1].type == X.X86_OP_MEM and md.reg_name(o[1].mem.base) == "esp" and not o[1].mem.index:
            pushed = sum(1 for j in lf.ins if j.address < i.address and j.mnemonic == "push")
            name = "a%d" % (o[1].mem.disp - 4 * pushed)
        elif i.mnemonic not in ("add", "sub", "inc", "dec"):
            return text
    if name is None or not re.search(r"\bint %s\b" % name, m.group(2)):
        return text
    body = re.sub(r"(?m)^( +)return;$", lambda r: "%sreturn %s;" % (r.group(1), name), text[m.end():])
    return text[:m.start()] + m.group(1) + "int " + m.group(2) + "\n{" + body


def forms(text, lf):
    """The text with each reading the machine code asks for, [(tag, text), ..]: all of them together first."""
    import unsched
    steps = [("aref", lambda t: rewrite(t, lf)), ("across", across), ("thru", lambda t: through_member(t, lf)),
             ("mptr", lambda t: unsched.member_pointers(t, lf, True) if not re.search(r"\bop1\b", t) else t),
             ("cbar", lambda t: const_bars(t, lf))]
    t, out, seen = text, [], {text}
    for _g, f in steps:
        try:
            t = f(t)
        except Exception:
            pass
    if t != text:
        out.append(("sched", t))
        seen.add(t)
        for g, f in steps:
            try:
                x = f(text)
            except Exception:
                continue
            if x not in seen:
                seen.add(x)
                out.append((g, x))
    return out


_BVDEF = re.compile(r"(?m)^struct (il2c_bv(\d+)) \{ int d\[(\d+)\]; \};$")


def member_copies(text, va):
    """Structures passed by value whose copy constructor copies member by member (`Vec4(const Vec4& o) : x(o.x), ..`):
    each dword loaded and stored in turn, where a plain structure's copy loads two or three ahead (Spore 0060f1f0).
    Parameters copied as one such structure are one parameter (00884080)."""
    if not _BVDEF.search(text):
        return text

    def cdef(m):
        n = int(m.group(3))
        if n > 16:
            return m.group(0)
        return "struct %s { int %s; %s() {} %s(const %s& o) : %s {} };" % (
            m.group(1), ", ".join("d%d" % k for k in range(n)), m.group(1), m.group(1), m.group(1),
            ", ".join("d%d(o.d%d)" % (k, k) for k in range(n)))
    sizes = {m.group(1): int(m.group(3)) * 4 for m in _BVDEF.finditer(text)}
    out = _BVDEF.sub(cdef, text)
    h = re.search(r"(?m)^(.*\bFUN_%08x\()([^)\n]*)\)\n\{" % va, out)
    if not h or h.group(1).rstrip().endswith(";"):
        return out
    ps, body = h.group(2).split(", "), out[h.end():]
    for t, n, u in re.findall(r"(?m)^ +(t\d+) = \(int\)\(\(int\)&a(\d+)\);()$", body):
        s = re.search(r"\(\*\((il2c_bv\d+)\*\)\(%s\)\)" % t, body)
        if not s or len(re.findall(r"\b%s\b" % t, body)) != 3:
            continue
        own = ["int a%d" % k for k in range(int(n), int(n) + sizes[s.group(1)], 4)]
        if own[0] not in ps or ps[ps.index(own[0]):][:len(own)] != own or len(re.findall(
                r"\ba(?:%s)\b" % "|".join(o[5:] for o in own), body)) != 1:
            continue
        k = ps.index(own[0])
        ps[k:k + len(own)] = ["%s p%s" % (s.group(1), n)]
        body = body.replace(s.group(0), "p" + n)
        body = re.sub(r"(?m)^ +(?:int %s;|%s = .*;)\n" % (t, t), "", body)
    r = re.search(r"^((?:\n +int t\d+;)*)\n +(FUN_[0-9a-f]{8})\(\(unsigned int\)\(\(int\)\(a4\)\), ([^;]*)\);\n(?: +(t\d+) = \(int\)\(\(int\)\(a4\)\);\n)?"
                  r" +return \(int\)\((?:\(int\)\()?(?:\4|a4)\)*;\n\}", body)
    head = out[:h.start()]
    if r and ps[0] == "int a4" and re.search(r"\(\*\(il2c_bv|\bp\d+\b", r.group(3)):     # its result is one too
        c = re.search(r"\(\*\((il2c_bv\d+)\*\)|\(?\b(p\d+)\b", r.group(3))
        ty = c.group(1) or next(p.split()[0] for p in ps if p.endswith(" " + c.group(2)))
        head, k = re.subn(r'(?m)^extern "C" \w+( __cdecl %s\()unsigned int, ' % r.group(2), r'%s\1' % ty, head)
        if k:
            sig = re.sub(r'^(?:extern "C" )?int ', ty + " ", h.group(1))
            return head + sig + ", ".join(ps[1:]) + ")\n{\n    return %s(%s);\n}" % (r.group(2), r.group(3)) + body[r.end():]
    return head + h.group(1) + ", ".join(ps) + ")\n{" + body
