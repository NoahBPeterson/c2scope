"""Objects passed by value whose copy constructor cl runs in the argument's place.

    push ecx / mov ecx, [edi + esi*4] / mov eax, esp / mov [eax], ecx / test ecx, ecx / je L / .. call [AddRef] / L: .. call F

is `F(.., first[i], ..)` with a counted pointer: the copy is made where the argument stands. Three floats stored through a
copy of esp are one structure of floats with a copy constructor; when they are three parameters in a row nobody else reads,
those are one parameter. The machine code says so (slots through a copy of esp); L2C_ARGOBJ=0 turns it off."""
import os
import textre as re

ON = os.environ.get("L2C_ARGOBJ", "1") == "1"


def rooms(lf):
    """[bytes stored through each copy of esp] in the code's order."""
    ins = getattr(lf, "ins", None) or []
    out = []
    for n, i in enumerate(ins):
        m = re.match(r"(e\w\w), esp$", i.op_str) if i.mnemonic == "mov" else None
        if not m or m.group(1) == "ebp":
            continue
        at = set()
        for j in ins[n + 1:n + 14]:
            x = re.match(r"\w+ ptr \[%s(?: \+ (0x[0-9a-f]+|\d+))?\](?:,|$)" % m.group(1), j.op_str)
            if x and (j.mnemonic in ("mov", "movss") or j.mnemonic == "fstp"):
                at.add(int(x.group(1) or "0", 0))
            elif j.mnemonic == "call" or j.mnemonic in ("mov", "lea", "xor", "pop") and j.op_str.startswith(m.group(1)):
                break
        if at:
            out.append(max(at) + 4)
    return out


def _close(s, i):
    d = 0
    for j in range(i, len(s)):
        d += (s[j] == "(") - (s[j] == ")")
        if not d:
            return j
    return -1


def _split(s):
    out, d, a = [], 0, 0
    for j, c in enumerate(s):
        d += (c in "([") - (c in ")]")
        if c == "," and not d:
            out.append(s[a:j].strip())
            a = j + 1
    return out + [s[a:].strip()] if s.strip() else []


def _bare(e):
    e = e.strip()
    while True:
        m = re.match(r"\((?:int|unsigned int)\)(?=[(*\w])", e)
        if m:
            e = e[m.end():]
        elif e.startswith("(") and _close(e, 0) == len(e) - 1:
            e = e[1:-1]
        else:
            return e


def _declare(text, name, args, types):
    """The callee's declaration with these parameter types; None where another call or its declaration does not fit."""
    if len(re.findall(r"\b%s\(" % name, text)) != 2:
        return None
    m = re.search(r"(?m)^((?:struct C_\w+ \{ )?[\w \"]+? (?:__\w+ )?%s\()([^()\n]*)(\).*;(?: \};)?)$" % name, text)
    if not m:
        return None
    ts = _split(m.group(2))
    if ts == ["..."]:
        ts = []
        for a in args:
            v = re.match(r"\w+$", a)
            if a.startswith(("(unsigned int)", "(int)")):
                ts.append("unsigned int")
            elif v and re.search(r"\bfloat %s\b" % a, text):
                ts.append("float")
            else:
                return None
    if len(ts) != len(args):
        return None
    for k, ty in types:
        ts[k] = ty
    ts = [t for t in ts if t]
    return text[:m.start()] + m.group(1) + ", ".join(ts) + m.group(3) + text[m.end():]


_REF = re.compile(r"(?m)^( *)(t\d+) = \(int\)\((.*)\);\n\1if \(\2 != \(int\)0\) \{\n\1    \(\((il2c_vc\d+)\*\)\(\2\)\)->s(\d+)\(\);\n\1\}\n"
                  r"(\1(?:[\w.]+ = )?(?:\(\w+\))*(?:\(\(C_\w+\*\)\(.*?\)\)->)?(FUN_[0-9a-f]{8})\()(.*)\n")


def rewrite(text, lf):
    if not ON or "FUN_" not in text:
        return None
    rs = rooms(lf)
    if not rs:
        return None
    new = text
    for _ in range(8):
        x = refs(new) if 4 in rs else None
        if not x:
            break
        new = folded(x)
    if any(r in (8, 12, 16) for r in rs):
        new = floats(new, rs) or new
    return plain_cdecl(new, lf) or new if new != text else None


_CHAIN = re.compile(r"(?m)^( *)(t\d+) = \(int\)\(((?:\(int\)|\bt\d+|\ba\d+|[-+()<> ]|\b\d+\b)+)\);\n"
                    r"\1(t\d+) = \(int\)\(\2 ((?:[-+]|>>|<<) \(int\)\(?-?\d+\)?)\);\n")


def folded(text):
    """`t1 = b - a; t2 = t1 >> 2;` as one expression: the original computes the second in the first one's register."""
    while True:
        for m in _CHAIN.finditer(text):
            i, a, x, b, r = m.groups()
            if a != b and len(re.findall(r"\b%s\b" % a, text)) == 3:
                text = re.sub(r"(?m)^    int %s;\n" % a, "", text[:m.start()] + "%s%s = (int)((int)(%s) %s);\n" % (i, b, x, r) + text[m.end():])
                break
        else:
            return text


def plain_cdecl(text, lf):
    """A function read as one with a register parameter because it pushes ecx for a slot: when it leaves its stack arguments
    to the caller and only ever reads `self` after writing it, it is a plain one."""
    m = re.search(r"(?m)^(.*) __fastcall (FUN_\w+\()(?:int|char\*) self, int edx_unused, (.*\)\n\{\n)", text)
    rets = [i.op_str for i in lf.ins if i.mnemonic == "ret"]
    if not m or not rets or any(rets):
        return None
    ls = text[m.end():].split("\n")
    ind = lambda s: len(s) - len(s.lstrip())
    for k, l in enumerate(ls):
        r = re.sub(r"^ *self = ", "", l)
        if re.search(r"\bself\b", r):
            d, q = ind(l), k - 1
            while q >= 0 and not (ind(ls[q]) <= d and re.match(r" *self = ", ls[q])):
                d = min(d, ind(ls[q])) if ls[q].strip() else d
                q -= 1
            if q < 0:
                return None
    body = "\n".join(ls)
    return text[:m.start()] + m.group(1) + " __cdecl " + m.group(2) + m.group(3) + ("    int self;\n" if re.search(r"\bself\b", body) else "") + body


def unslot(text, lf):
    """plain_cdecl's text with the pushed slot read as what stands in it: a copy of a variable is that variable."""
    text = plain_cdecl(text, lf) if ON else None
    if not text:
        return None
    ls = text.split("\n")
    ind = lambda s: len(s) - len(s.lstrip())
    sets = [k for k, l in enumerate(ls) if re.match(r" *self = ", l)]
    for k, l in enumerate(ls):                     # (`t = self; .. self = t;`: it still holds that)
        m = re.match(r" *(t\d+) = \(int\)\(\(int\)\(self\)\);$", l)
        if m:
            for q in sets:
                if q > k and re.match(r" *self = \(int\)\(%s\);$" % m.group(1), ls[q]) and not any(k < z < q and ls[z] for z in sets):
                    ls[q] = ""
    for z, k in enumerate(sets):                   # (`self = X; .. t = self;` with nothing else put there up to the next: t = X)
        end = next((q for q in sets[z + 1:] if ls[q]), len(ls))
        c = [q for q in range(k + 1, end) if re.match(r" *t\d+ = \(int\)\(\(int\)\(self\)\);$", ls[q])]
        if ls[k] and len(c) == 1 and ind(ls[c[0]]) == ind(ls[k]):
            v = re.match(r" *(t\d+)", ls[c[0]]).group(1)
            if sum(len(re.findall(r"\b%s = " % v, x)) for x in ls) == 1 and not any(re.search(r"\b%s\b" % v, x) for x in ls[k:c[0]]):
                ls[k] = ls[k].replace("self = ", v + " = ", 1)
                ls[c[0]] = ""
                for q in range(k + 1, end):
                    ls[q] = re.sub(r"\(int\)\(self\)|\bself\b", v, ls[q])
    sets = [k for k, l in enumerate(ls) if re.match(r" *self = ", l)]
    for k in sets:
        m = re.match(r"( *)self = \(int\)\((t\d+|a\d+)\);$", ls[k])
        if not m:
            continue
        v, q = m.group(2), k + 1
        while q < len(ls) and not (ls[q].strip() and ind(ls[q]) < len(m.group(1))) and not re.match(r" *self = ", ls[q]) and \
                not re.search(r"(?:^ *|[(,] ?)%s = " % v, ls[q]):
            ls[q] = re.sub(r"\(int\)\(self\)|\bself\b", v, ls[q])
            q += 1
        ls[k] = ""
        if any(re.search(r"\bself\b", x) and not re.match(r" *(?:self = |int self;)", x) for x in ls[q:q + 1]):
            return None                            # (read where another value may stand: left alone)
    text = "\n".join(x for x in ls if x)
    return re.sub(r"\bself\b", "t9001", text) if re.search(r" self = ", text) else text.replace("    int self;\n", "")


def refs(text):
    """One counted pointer copied into its argument's place."""
    for m in _REF.finditer(text):
        ind, t, x, vc, slot, call, name, rest = m.groups()
        e = _close("(" + rest, 0) - 1
        args = _split(rest[:e])
        k = [q for q, a in enumerate(args) if _bare(a) in (t, _bare(x)) and "il2c_r" not in a]
        x = _bare(x)
        if e < 0 or len(k) != 1 or len(re.findall(r"\b%s\b" % t, text)) != 4 + (_bare(args[k[0]]) == t):
            continue
        n = len(re.findall(r"(?m)^struct il2c_ra\d+ ", text))
        c = "il2c_ra%d" % n
        if x.startswith("*(int*)(") and _close(x, 7) == len(x) - 1:
            arg = "*(%s*)" % c + x[7:]
        elif re.match(r"a\d+(?:\.p)?$", x):
            arg = "*(%s*)&%s" % (c, x[:-2] if x.endswith(".p") else x)
        else:
            continue
        v = re.search(r"(?ms)^struct %s \{\n.*?^\};\n" % vc, text)
        args2 = [arg if q == k[0] else a for q, a in enumerate(args)]
        new = _declare(text[:m.start()] + call + ", ".join(args2) + rest[e:] + "\n" + text[m.end():], name, args, [(k[0], c)]) if v else None
        if not new:
            continue
        v2 = v.group(0).replace(vc, "il2c_rx%d" % n)
        if len(re.findall(r"\b%s\b" % vc, new)) == 1:
            new = new.replace(v.group(0), "", 1)
        new = re.sub(r"(?m)^    int %s;\n" % t, "", new, count=1)
        at = v.start()
        return new[:at] + v2 + ("struct %s {\n    int p;\n    __forceinline %s(const %s& o) : p(o.p) { if (p) ((il2c_rx%d*)p)->s%s(); }\n};\n"
                                % (c, c, c, n, slot)) + new[at:]
    return None


def floats(text, rs):
    """Two to four floats copied from three places in a row, as one structure."""
    e = text.find("\n{\n")
    for m in re.finditer(r"(?m)^( +)((?:[\w.]+ = )?(?:\(\w+\))*(?:\(\(C_\w+\*\)\(.*?\)\)->)?(FUN_[0-9a-f]{8})\()(.*)\n", text[e:]):
        ind, call, name, rest = m.groups()
        q = _close("(" + rest, 0) - 1
        if q < 0:
            continue
        args = _split(rest[:q])
        run = []
        for k, a in enumerate(args):
            a = re.sub(r"^\(float\)\((\w+)\)$", r"\1", a)
            d = re.findall(r"(?m)^ *%s = (.*);\n" % a, text) if re.match(r"t\d+$", a) and re.search(r"\bfloat %s;" % a, text) else []
            if len(d) == 1 and len(re.findall(r"\b%s\b" % a, text)) == 3:
                run.append((k, a, d[0]))
        if len(run) < 2 or 4 * len(run) not in rs or [k for k, _, _ in run] != list(range(run[0][0], run[0][0] + len(run))):
            continue
        ps = [re.match(r"(?:\(float\)\(|\()*(?:\*\(float\*\)&)?\(?(a\d+)\)*$", d) for _, _, d in run]
        if not all(ps):
            continue
        ps = [int(p.group(1)[1:]) for p in ps]
        if any(b - a != 4 for a, b in zip(ps, ps[1:])):
            continue
        body = text[e:]
        n = len(run)
        c = "il2c_fa%d" % n
        for _, a, _ in run:
            body = re.sub(r"(?m)^ *%s = .*\n" % a, "", re.sub(r"(?m)^    float %s;\n" % a, "", body))
        args2 = args[:run[0][0]] + ["a%d" % ps[0]] + args[run[-1][0] + 1:]
        body = body.replace(call + rest[:q], call + ", ".join(args2), 1)
        head = text[:e]
        sig = r"(?:float|int) a%d" % ps[0] + "".join(r", (?:float|int) a%d" % p for p in ps[1:]) + r"\b"
        f = head.rfind("\n") + 1
        if not re.search(sig, head[f:]) or any(re.search(r"\ba%d\b" % p, body) for p in ps[1:]):
            continue
        if re.search(r"\ba%d\b" % ps[0], body.replace(call + ", ".join(args2), "")):
            if not re.search(r"&a%d\b" % ps[0], body) or re.search(r"(?<!&)\ba%d\b" % ps[0], body.replace(call + ", ".join(args2), "")):
                continue
        head = head[:f] + re.sub(sig, "%s a%d" % (c, ps[0]), head[f:])
        new = _declare(head + body, name, args, [(run[0][0], c)] + [(k, "") for k, _, _ in run[1:]])
        if not new:
            continue
        if "struct %s " % c not in new:
            v = ["xyzw"[k] for k in range(n)]
            s = "struct %s { float %s; __forceinline %s(const %s& o) : %s {} };\n" % (c, ", ".join(v), c, c, ", ".join("%s(o.%s)" % (z, z) for z in v))
            d = re.search(r"(?m)^(?:struct C_|extern )", new)
            new = new[:d.start()] + s + new[d.start():]
        return new
    return None
