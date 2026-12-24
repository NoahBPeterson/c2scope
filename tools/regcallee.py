"""regcallee.py: direct calls of functions that take arguments in registers no standard convention passes (eax, ebx,
esi, edi; a static function's own convention, which cl 15.00 makes without /GL when it sees every caller).

lift2il asks takes() at each direct call and passes those registers' values as the first arguments: what the callee's own
code reads (callregs.entry_reads), no C++ needed. attach() then puts the callee itself, lifted to C++ (source(), only
there: it can take a minute), into the unit as a static function, so cl makes the same convention and the caller loads the
same registers (Spore 00805290: `mov edi, [esp+8]; push K; call 8051b0`, 8051b0(p, K) with p in edi). Without this the
argument was dropped. The attached body is a stand-in for cl's choice of registers and not a lift to keep: a call inside
it (`FUNr<callee>_..`) may lack a register argument of its own callee, and a comment (STANDIN) says so. L2C_REGCALLEE=0 turns it off."""
import os
import textmemo
import textre as re

REGS = ("eax", "ebx", "esi", "edi")
_TAKES, _SRC = {}, {}
_AT = {}                                                  # callee -> (image, size), for source()
_DEPTH = [0]
STANDIN = "/* a stand-in, only for the registers of its callers' calls: calls in it lack register arguments (%s) */\n"


def on():
    return os.environ.get("L2C_REGCALLEE", os.environ.get("L2C_W2STRUCT", "1")) == "1"


def _live_in(img, va):
    """The registers of REGS the code reads before any write, in address order (a save's push is no read); None when it
    has no clear end."""
    import capstone.x86 as X
    import dtor_info
    from lift2il import full
    ins = dtor_info.code(img, va, 0x1000)
    if not ins or ins[-1].mnemonic not in ("ret", "jmp"):
        return None, 0
    killed, got, ones = set(), [], set()
    for i in ins:
        m = i.mnemonic
        if m == "call":
            killed |= {"eax", "ecx", "edx"}
            continue
        if m in ("push", "pop") and i.operands[0].type == X.X86_OP_REG and i.op_str in ("ebx", "esi", "edi", "ebp"):
            if m == "pop":
                killed.add(i.op_str)
            elif i.op_str not in killed and i.op_str not in got:
                continue                                  # (saved)
            continue
        rd, wr = i.regs_access()
        rn = {full(img.md.reg_name(x)) for x in rd}
        wn = {full(img.md.reg_name(x)) for x in wr}
        if m in ("xor", "sub", "sbb") and len(i.operands) == 2 and i.operands[0].type == i.operands[1].type == X.X86_OP_REG and \
                i.operands[0].reg == i.operands[1].reg:
            rn -= {full(img.md.reg_name(i.operands[0].reg))}
        if m == "or" and i.op_str.split(", ")[1] in ones | {"-1", "0xffffffff"}:
            rn -= {full(img.md.reg_name(i.operands[0].reg))}        # (or r, -1: a constant)
            ones.add(i.op_str.split(", ")[0])
        if m in ("test", "cmp"):
            rn |= {full(img.md.reg_name(o.reg)) for o in i.operands if o.type == X.X86_OP_REG}
            wn = set()
        for r in REGS:
            if r in rn and r not in killed and r not in got:
                got.append(r)
        killed |= wn
    return got, ins[-1].address + ins[-1].size - va


def takes(img, va):
    """The registers of REGS the function at va takes arguments in, in REGS order; () for a standard convention."""
    if not on() or _DEPTH[0] or not hasattr(img, "insns"):
        return ()
    key = (id(img), va)
    if key in _TAKES:
        return _TAKES[key]
    _TAKES[key] = ()
    try:
        got, size = _live_in(img, va)
    except Exception:
        return ()
    if not got or len(got) > 3:
        return ()
    import callregs
    true = callregs.entry_reads(img, va)
    _TAKES[key] = tuple(r for r in REGS if r in true)
    _AT[va] = (img, size)
    return _TAKES[key]


def takes_this(img, va):
    """Does a callee takes() knows read ecx at its entry too?"""
    import callregs
    return "ecx" in callregs.entry_reads(img, va)


def cpp_of(va):
    """source() of a callee some lift passed register arguments to; None where it has no such C++."""
    if va not in _SRC and va in _AT and not _DEPTH[0]:
        source(_AT[va][0], va, _AT[va][1])
    return _SRC.get(va)


def source(img, va, size):
    """(C++ text of the callee as a static function, its register parameters in order, whether it takes `this`)."""
    if va in _SRC:
        return _SRC[va]
    _SRC[va] = None
    import il2c_lift
    keep = (il2c_lift._LAST_EM, list(il2c_lift._T0))
    _DEPTH[0] += 1
    try:
        with textmemo.apart():
            text, lf = il2c_lift.unit0(img, va, size, None, None)
    except Exception:
        return None
    finally:
        _DEPTH[0] -= 1
        il2c_lift._LAST_EM = keep[0]
        il2c_lift._T0[:] = keep[1]
    m = re.search(r"(?m)^static ([\w ]+?) (__stdcall )?FUN_%08x\(([^)]*)\)$" % va, text)
    k = text.find('\nextern "C" int __cdecl il2c_caller_')
    k = k if k >= 0 else re.search(r'\nextern "C" [\w ]+ __cdecl il2c_caller_|$', text).start()
    if not m:
        return None
    regs = getattr(lf, "entry_web_regs", {})
    ps = [p.strip() for p in m.group(3).split(",")]
    rp = [(REGS.index(regs[p.split()[-1]][0]), regs[p.split()[-1]][0], p) for p in ps if p.split()[-1] in regs and
          regs[p.split()[-1]][0] in REGS]
    if not rp:
        return None
    rp.sort()
    rest = [p for p in ps if p not in [x[2] for x in rp]]
    this = bool(rest) and rest[0].split()[-1].lstrip("*") in ("self", "this")
    text = text[:m.start()] + "static __declspec(noinline) %s %sFUN_%08x(%s)" % (
        m.group(1), m.group(2) or "", va, ", ".join([x[2] for x in rp] + rest)) + text[m.end():k].rstrip("\n") + "\n"
    for a, b in re.findall(r"(?m)^    (pa\d+) = (a\d+);$", text):       # (a parameter's copy: the parameter itself)
        if len(re.findall(r"(?m)^ *%s = " % b, text)) == 0:
            text = re.sub(r"(?m)^    int %s;\n|^    %s = %s;\n" % (a, a, b), "", text)
            text = re.sub(r"\b%s\b" % a, b, text)
    if re.search(r"FUN_%08x\([^)]*\bchar\* self\b" % va, text):
        text = re.sub(r"(FUN_%08x\([^)]*)\bchar\* self\b([^)]*\)\n\{\n)" % va, r"\1int self\2", text)
    # its own names, apart from the caller's
    text = re.sub(r"\bFUN_(?!%08x\b)(\w+)" % va, r"FUNr%06x_\1" % (va & 0xffffff), text)
    text = re.sub(r"\b(C_|il2c_|g_)(\w+)", lambda q: "r%06x_%s%s" % (va & 0xffffff, q.group(1), q.group(2)), text)
    lost = sorted({(t, x) for t in (int(a, 16) for a in re.findall(r"\bFUNr[0-9a-f]{6}_([0-9a-f]{8})\(", text))
                   for x in il2c_lift.own_regs(img, lf, t)})
    if lost:
        text = STANDIN % "; ".join("FUN_%08x: %s" % q for q in lost) + text
    _SRC[va] = (text, [x[1] for x in rp], this)
    return _SRC[va]


def _calls(text, va):
    """Each call of the function in the text: (its open bracket, its close, its arguments)."""
    import degoto
    out, k = [], 0
    while True:
        k = text.find("FUN_%08x(" % va, k)
        if k < 0:
            return out
        o = k + 12
        e = degoto._pend(text, o)
        if e is None or e < 0:
            return out
        ps, d, at = [], 0, o + 1
        for q in range(o + 1, e + 1):
            d += (text[q] in "([") - (text[q] in ")]")
            if q == e or text[q] == "," and d == 0:
                ps.append(text[at:q].strip())
                at = q + 1
        out.append((o, e, [x for x in ps if x]))
        k = o


def attach(text, last=False, c=False):
    """The declaration of each such callee in the caller's unit replaced by the callee itself (last: its register
    parameters after its others). Where the two do not agree (another number of arguments, a result the lifted callee
    does not have, or C++ in a unit built as C: c) the register arguments go, as before this module."""
    if not on():
        return text
    for va in sorted({int(x, 16) for x in re.findall(r"\bFUN_([0-9a-f]{8})\(", text)}):
        s = cpp_of(va)
        if not s or re.search(r"noinline\) [^\n]*FUN_%08x\(" % va, text):
            continue
        d = re.search(r"(?m)^(?:extern \"C\" )?[\w ]+?(?:__cdecl |__stdcall )?FUN_%08x\(([^;\n]*)\);\n" % va, text)
        if not d:
            continue
        sig = re.search(r"FUN_%08x\(([^)]*)\)\n" % va, s[0]).group(1).split(",")
        cs = [c for c in _calls(text, va) if c[0] > d.end()]
        n = len(s[1])
        fits = cs and all(len(c[2]) == len(sig) for c in cs) and not (
            "noinline) void " in s[0] and re.search(r"(?:\(\w[\w ]*\)|= |return )FUN_%08x\(" % va, text))
        body = s[0]
        if c:
            import c89
            body = None if re.search(r"::|->\w+\([^()]*\)->|\nstruct \w+ \{[^\n]*\w\(", "\n" + body) else c89.unit(body)
            fits = fits and bool(body)
        for o, e, ps in reversed(cs if not fits or last else []):
            text = text[:o + 1] + ", ".join(ps[n:] + ps[:n] if fits else ps[n:]) + text[e:]
        src = body
        if fits and last:
            m = re.search(r"FUN_%08x\(([^)]*)\)\n" % va, src)
            src = src[:m.start(1)] + ", ".join(x.strip() for x in sig[n:] + sig[:n]) + src[m.end(1):]
        elif not fits:
            src = d.group(0)
            if d.group(1) != "...":
                src = src.replace("(%s);" % d.group(1), "(%s);" % ", ".join(x.strip() for x in d.group(1).split(",")[n:]))
        text = text[:d.start()] + src + text[d.end():]
    return text
