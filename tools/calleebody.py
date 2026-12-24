"""calleebody.py: a function that is called gets a body in the unit, one that does to memory what the original's does.

c2 compiles a function before its callers and keeps what it does to memory: which pointer parameters it reads and
writes through and which it keeps (docs/c2/callee.md). For a function that is only declared every pointer handed over
is read, written and kept. Templates and the functions of one class stand in one unit with their callers, so an
original's caller was compiled with that knowledge, and its stores are ordered, kept or dropped by it. The body written
here is read from the callee's machine code (calleesum.py): the same accesses through the same parameters, no more.

c2 also keeps which of eax, ecx and edx the code of such a function leaves alone, and its callers hold values there over
the call. The body therefore changes every one of them the original's callee changes (changes()): by a remainder for edx
and a variable shift for ecx, whose result goes to il2c_sink. stubregs.py reads from an object whether it does.
"""
import textre as re

_SIMPLE = {"int", "unsigned int", "bool", "unsigned char", "char", "short", "unsigned short", "float", "double", "void"}
_AN = {}


def _split(s):
    out, d, a = [], 0, 0
    for i, c in enumerate(s):
        d += c in "([{"
        d -= c in ")]}"
        if c == "," and not d:
            out.append(s[a:i].strip())
            a = i + 1
    return out + ([s[a:].strip()] if s[a:].strip() else [])


def _call_args(text, name):
    """The argument lists of the calls of name in text."""
    out = []
    for m in re.finditer(r"(?:->|[^\w:~ ]|(?:[=,(] )|^ +)%s\(" % name, text):
        i = m.end() - 1
        d = 0
        for j in range(i, len(text)):
            d += (text[j] == "(") - (text[j] == ")")
            if not d:
                break
        if text[j + 1:j + 3] == ";\n" and re.match(r"(?:extern|void|int|struct)\b", text[text.rfind("\n", 0, i) + 1:i]):
            continue
        out.append(_split(text[i + 1:j]))
    return out


def declared(text):
    """{va: (kind, the declaration's text, return type, convention, parameter types or None)} of the functions declared."""
    out = {}
    for m in re.finditer(r"(?m)^struct (C_[0-9a-f]{8}) \{ ([\w ]+?) FUN_([0-9a-f]{8})\(([^()]*)\); \};$", text):
        out[int(m.group(3), 16)] = ("member", m.group(0), m.group(2), m.group(1), _split(m.group(4)))
    for m in re.finditer(r"(?m)^(extern \"C\" )?([\w ]+?) (__cdecl|__stdcall|__fastcall) FUN_([0-9a-f]{8})\(([^()]*)\);$", text):
        p = m.group(5).strip()
        out[int(m.group(4), 16)] = ("free", m.group(0), m.group(2), m.group(3), None if p in ("...", "") else _split(p))
    return out


NEAR = 0x4000                      # (the functions of one object file stand together: what this one calls within that
                                   #  distance has a body too, and its effects are followed)


def analyzer(path, va):
    import calleesum
    if path not in _AN:
        _AN[path] = calleesum.Exe(path)
    if (path, va) not in _AN:
        _AN[path, va] = calleesum.Analyzer(_AN[path], tu=(va - NEAR, va + NEAR))
    return _AN[path, va]


def summary(path, va, conv, nstack):
    """[(reads, writes, keeps)] per parameter (`this` first), calls unknown code?, stores through an unknown pointer?,
    loads through one?, the parameters it returns; None where the code could not be followed."""
    import calleesum
    try:
        s = analyzer(path, va).summarize(va, conv, nstack)
    except Exception:
        return None
    if s is None or s.bad_stack or not s.calls and s.pop is None:
        return None
    ps = []
    for i in range(s.nparams()):
        _c, (rd, wr, esc, drd, dwr), _x = calleesum.describe(s, i)
        ps.append((rd, wr, bool(s.stored.get(i)), bool(s.passed.get(i))))
    return ps, any(c[3] == "unknown" for c in s.calls), bool(s.unk_wr), bool(s.unk_rd), sorted(s.returned), \
        sorted(s.gwr), sorted(s.grd)


_IMG = {}


def changes(path, va):
    """which of eax, ecx and edx a call of the original's function may change: all three where its code does not tell"""
    import calleefacts, w8_emit
    if path not in _IMG:
        _IMG[path] = w8_emit.Image(path)
    f = calleefacts.facts(_IMG[path], va)
    return {"eax", "ecx", "edx"} & f["mod"] if not f["lost"] else {"eax", "ecx", "edx"}


def spoil(mods):
    """the statements that make a body change the registers mods; v is an int of the body, not known to be constant"""
    if {"ecx", "edx"} <= mods:
        return ["v = (v >> v) % (v | 1);"]
    if "edx" in mods:
        return ["v = v % il2c_sink;"]
    return ["v = v >> v;"] if "ecx" in mods else []


def slots(ty):
    """The dwords an argument of this type takes on the stack."""
    m = re.match(r"^il2c_bi_(\w+)$", ty)
    return len(m.group(1)) if m else 2 if ty in ("double", "__int64") else 1


def body(d, text, sm, mods=frozenset()):
    """(new declaration, body) or None. mods: the registers it has to change (spoil)."""
    kind, _t, ret, conv, tys = d
    ps, calls, uw, ur, retd, gw, gr = sm
    if ret not in _SIMPLE:
        return None
    this = 1 if kind == "member" else 0
    args = [t if t in _SIMPLE else t for t in tys]
    names = ["p%d" % k for k in range(len(args))]
    sig = ", ".join("%s %s" % (a, n) for a, n in zip(args, names))
    L, rd_ = [], False
    who = (["this"] if this else []) + [n for a, n in zip(args, names) for n in (
        [n] if slots(a) == 1 and not a.startswith("il2c_bi") else ["%s.m%d" % (n, j) for j in range(slots(a))] if a != "double" else [n, None])]
    kinds = [a if not a.startswith("il2c_bi") else "int" for a in args for _j in range(slots(a))]
    for i, (rd, wr, kept, passed) in enumerate(ps):
        if i >= len(who):
            return None
        if i >= this and kinds[i - this] not in ("int", "unsigned int", "void*") and not kinds[i - this].startswith("const "):
            continue
        e = who[i]
        if i >= this and kinds[i - this].startswith("const "):
            L.append("v += *(const char*)&%s;" % e)        # (a temporary bound to a const reference: only read)
            rd_ = True
            continue
        if "unknown" in (rd, wr):
            rd = wr = "yes"
        if rd == "yes":
            L.append("v += *(char*)%s;" % e)
            rd_ = True
        if wr == "yes":
            L.append("*(char*)%s = (char)v;" % e)
        if passed or kept:
            L.append("il2c_keep((void*)%s);" % e if passed else "il2c_kept = (void*)%s;" % e)
    if calls:
        L.append("il2c_ext(v);")
    elif uw:
        L.append("*(char*)il2c_kept = (char)v;")
    more = [] if calls or any(p[3] for p in ps) else spoil(mods)      # (a call of an unknown function changes all three)
    if more:
        L += ["v += il2c_sink;"] * (not rd_) + more
        rd_ = True
    if ret != "void":
        L.append("return (%s)v;" % ret)
    elif rd_ and not calls:
        L.append("il2c_sink = v;")
    b = "{ int v = 0; %s }" % " ".join(L)
    if kind == "member":
        va = conv[2:]
        return "struct %s { %s FUN_%s(%s); };" % (conv, ret, va, ", ".join(args)), \
            "__declspec(noinline) %s %s::FUN_%s(%s) %s" % (ret, conv, va, sig, b)
    m = re.match(r'(extern "C" )?.*(FUN_[0-9a-f]{8})', d[1])
    head = "%s%s %s %s" % (m.group(1) or "", ret, conv, m.group(2))
    return "%s(%s);" % (head, ", ".join(args)), "%s__declspec(noinline) %s %s %s(%s) %s" % (
        m.group(1) or "", ret, conv, m.group(2), sig, b)


def bodies(text, path, want=None):
    """text with a body for each function it calls directly that want(va, declaration) takes, and which got one."""
    got, tail = [], []
    for va, d in declared(text).items():
        name = "FUN_%08x" % va
        if want and not want(va, d) or re.search(r"(?m)^__declspec\(noinline\) .*\b%s\(.*\{" % name, text):
            continue
        if d[4] is None:
            cs = _call_args(text.replace(d[1], ""), name)
            if not cs or len({len(c) for c in cs}) != 1 or any(not a.startswith("(unsigned int)") for c in cs for a in c):
                continue
            d = d[:4] + (["unsigned int"] * len(cs[0]),)
        conv = "thiscall" if d[0] == "member" else d[3].strip("_")
        n = sum(slots(t) for t in d[4]) - (2 if conv == "fastcall" else 0)
        sm = summary(path, va, conv, max(n, 0))
        b = sm and body(d, text, sm, changes(path, va))
        if not b:
            continue
        text = text.replace(d[1], b[0], 1)
        tail.append(b[1])
        got.append(va)
    if not got:
        return text, got
    j = "\n".join(tail)
    c = 'extern "C" ' if 'extern "C"' in text else ""
    pre = "".join(l for k, l in (("il2c_keep(", c + "void il2c_keep(void*);\n"), ("il2c_ext(", c + "void il2c_ext(int);\n"),
                                 ("il2c_kept", "extern void* il2c_kept;\n"), ("il2c_sink", "extern int il2c_sink;\n")) if k in j)
    return text.rstrip("\n") + "\n\n" + pre + j + "\n", got
