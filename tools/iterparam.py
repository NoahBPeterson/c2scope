"""Iterators passed by value: classes of one pointer (or of four, a deque's), which cl keeps in the argument's own stack
slot, where a plain pointer would live in a register.

    mov eax, [first] / .. / add eax, 8 / mov [first], eax / cmp eax, [last] / jne

A parameter the loop steps in its slot, whose address goes nowhere, is such a class, and so is the parameter it is
compared with. When the function fills what its first argument points to and returns that (`*r = dest; .. ++*r;`), it
returns a class of one pointer: r is the object it returns. The pointer read out of a parameter is a variable of its own
(`const T* s = first.p;`) where the code keeps it in a register over a call. L2C_ITERP=0 turns it off."""
import os
import textre as re

ON = os.environ.get("L2C_ITERP", "1") == "1"
_SLOT = re.compile(r"\[esp(?: \+ (0x[0-9a-f]+|\d+))?\]")
_NUM = lambda s: int(s, 0)


def stepped(lf):
    """The parameters (offsets from the entry's esp) that a loop steps in their slots, and those they are compared
    with there."""
    ins = getattr(lf, "ins", None) or []
    if not ins or any(i.op_str == "ebp, esp" for i in ins[:4]):
        return set(), set()
    d, wr, lea, rd, cm, reg = 0, {}, set(), set(), set(), {}
    for n, i in enumerate(ins):
        m, o = i.mnemonic, i.op_str
        s = _SLOT.search(o)
        q = _NUM(s.group(1) or "0") - d if s else None
        if q is not None and q >= 4:
            first = o.startswith("dword ptr [")
            if m == "lea":
                lea.add(q)
            elif m == "mov" and first:
                wr.setdefault(q, []).append(n)
            elif m == "cmp":
                cm.add(q)
            elif m == "mov":
                rd.add(q)
        if m == "push":
            d += 4
        elif m == "pop":
            d -= 4
        elif m in ("sub", "add") and o.startswith("esp, "):
            d += _NUM(o[5:]) * (1 if m == "sub" else -1)
        elif m == "ret":
            break                                  # (what follows starts at another depth)
    st = {q for q in wr if q not in lea and q in rd}
    if len({i.op_str for i in ins if i.mnemonic == "push"} & {"ebx", "ebp", "esi", "edi"}) == 4:
        return set(), set()                        # (no register was left: any pointer would be there)
    return st, {q for q in cm if q not in wr and q not in lea}


_HEAD = r"(?m)^((?:extern \"C\" )?)([\w ]*?\w)( __(?:cdecl|stdcall) FUN_%08x\()([^;\n]*)(\)\n\{\n)"
_IT = "struct il2c_it { int p; };\n"
_RT = "struct il2c_ir { int p; __forceinline il2c_ir(int q) : p(q) {} };\n"


def rewrite(text, lf, va):
    """text with its iterators as classes, or None."""
    if not ON:
        return None
    st, cm = stepped(lf)
    h = re.search(_HEAD % va, text)
    if not st or not h:
        return None
    ps = re.findall(r"\bint (a\d+)\b", h.group(4))
    e = text.find("\n}\n", h.end())
    if e < 0:
        e = len(text.rstrip()) - 2
    body, sig, rt = text[h.end():e + 1], h.group(4), h.group(2)
    body = synced(body, [p for p in ps if int(p[1:]) in st])
    its = [p for p in ps if int(p[1:]) in st and re.search(r"(?m)^ *%s = |; %s = " % (p, p), body) and not re.search(r"&\(?%s\b" % p, body)]
    ends = [p for p in ps if p not in its and int(p[1:]) in cm and not re.search(r"(?m)^ *%s = |; %s = |&\(?%s\b" % (p, p, p), body) and any(
        re.search(r"\b%s\)? != (?:\(int\)\()?%s\b" % (q, p), body) for q in its)]
    if not its or not ends:
        return None
    decl = _IT
    cursor = re.search(r"(?m)^    \*\(int\*\)\(\(char\*\)\((?:\(int\)\()?%s\)*\) = \(int\)\(\(?(?:\(int\)\()?(a\d+)\)*;$" % ps[0], body)
    if cursor:
        its = [p for p in its if p != cursor.group(1)]
    for p in its + ends:
        sig = re.sub(r"\bint %s\b" % p, "il2c_it %s" % p, sig)
        body = re.sub(r"\b%s\b" % p, p + ".p", body)
    x = returned(body, sig, ps)
    if x:
        body, sig = x
        rt, decl = "il2c_ir", decl + _RT
    body = named(words(body, text), its)
    return text[:h.start()] + decl + h.group(1) + rt + h.group(3) + sig + h.group(5) + body + text[e + 1:]


def synced(body, ps):
    """`t = a8; .. t = t + 8; .. *(int*)&a8 = t;`: t is what stands in the parameter's slot, wherever it is read again."""
    for p in ps:
        rd = r"(?m)^ *(t\d+) = \(int\)\((?:\(int\)\(%s\)|%s)\);\n" % (p, p)
        st = r"(?m)^ *(?:\*\(int\*\)&\(%s\)|%s) = \(int\)\((t\d+)\);\n" % (p, p)
        ts = set(re.findall(rd, body)) & set(re.findall(st, body))
        if len(ts) != 1:
            continue
        t = ts.pop()
        defs = re.findall(r"(?m)^ *%s = (.*);$|[(,] ?%s = " % (t, t), body)
        rest = re.sub(st, "", re.sub(rd, "", body))
        if re.search(r"\b%s\b" % p, rest) or any(not re.match(r"\(int\)\((?:\(int\)\(%s\)|%s|%s [-+] \(int\)\d+)\)$" % (p, p, t), d) for d in defs):
            continue
        body = re.sub(r"(?m)^    int %s;\n" % t, "", re.sub(r"(?m)^(?! *(?:%s) = |    int).*\b%s\b.*$" % (t, t), lambda m: m.group(0), rest))
        body = re.sub(r"\b%s\b" % t, p, body)
    return body


def returned(body, sig, ps):
    """`*(int*)a4 = dest; .. *(int*)a4 += 8; .. return a4;` as an object the function returns."""
    r = ps[0]
    if not sig.startswith("int %s" % r):
        return None
    mem = r"\*\((?:volatile )?int\*\)\(\(char\*\)\((?:\(int\)\(%s\)|%s)\)\)" % (r, r)
    f = re.match(r"((?: *\w[\w ]*[ *]\w+;\n)*(?: *t\d+ = [^\n]*\n)*?) *%s = (\(int\)\(.*\));\n" % mem, body)
    if not f or re.search(mem, f.group(1)):
        return None
    end = re.search(r"(?m)^    (?:    )?%s = %s;\n" % (mem, re.escape(f.group(2))), body[f.end():])
    src = re.match(r"^\(int\)\(\(?(?:\(int\)\()?(a\d+)\)*$", f.group(2))
    if end and src and "cur" not in body:          # (the cursor in a register, stored again after the loop)
        v = src.group(1)
        rest = body[f.end():]
        rest = rest[:end.start()] + rest[end.end():]
        for s, k in re.findall(r"(?m)^ *(t\d+) = \(int\)\(%s \+ \(int\)(\d+)\);$" % v, rest):      # (one beside it, cl's own)
            if len(re.findall(r"(?m)^ *%s = " % s, rest)) == 2 and re.search(r"(?m)^ *%s = \(int\)\(%s \+ \(int\)\d+\);$" % (s, s), rest):
                rest = re.sub(r"(?m)^ *%s = .*\n" % s, "", rest)
                rest = re.sub(r"\(char\*\)\(%s\)(?: ([-+]) (\d+))?" % s, lambda m: "(char*)(%s)" % v + (
                    lambda o: " + %d" % o if o > 0 else " - %d" % -o if o else "")(int(k) + int((m.group(1) or "+") + (m.group(2) or "0"))), rest)
        body = body[:f.end()] + re.sub(r"\b%s\b" % v, "cur.p", rest)
    b = f.group(1) + "    il2c_ir cur(%s);\n" % f.group(2) + re.sub(mem, "cur.p", body[f.end():])
    b = re.sub(r"(?m)^( *)(t\d+) = \(int\)\((?:\(int\)\(%s\)|%s)\);\n\1return(?: \(int\)\(\2\))?;$" % (r, r), r"\1return cur;", b)
    b = re.sub(r"(?m)^( *)return(?: \(int\)\((?:\(int\)\(%s\)|%s)\))?;$" % (r, r), r"\1return cur;", b)
    if re.search(r"\b%s\b" % r, b) or re.search(r"\breturn (?!cur;)", b) or "return cur;" not in b:
        return None
    return b, re.sub(r"^int %s(?:, )?" % r, "", sig)


def words(body, text):
    """A class copied whole (`*(il2c_so7*)d = *(il2c_so7*)s`) that the code copies word by word: its copy constructor
    does it member by member."""
    def f(m):
        n = re.search(r"struct %s \{((?: int m\d+;)+) \}" % m.group(2), text)
        if not n or n.group(1).count(";") < 5:     # (a short one cl copies so by itself)
            return m.group(0)
        at = lambda e, k: "*(int*)((char*)(%s)%s)" % (e, " + %d" % k if k else "")
        return "\n".join("%s%s = (int)(%s);" % (m.group(1), at(m.group(3), 4 * k + int(m.group(4) or 0)), at(m.group(5), 4 * k + int(m.group(6) or 0)))
                         for k in range(n.group(1).count(";")))
    e = r"\*\((il2c_so\d+)\*\)\(\(char\*\)\((\w+(?:\.p)?)\)(?: \+ (\d+))?\)"
    return re.sub(r"(?m)^( *)" + e + " = " + e.replace(r"(il2c_so\d+)", r"\2") + ";$", f, body)


def named(body, its):
    """`s = first.p; .. *(first.p) .. *(s + 4)`: what a block reads through the parameter goes through the variable it
    put it in."""
    ls = body.split("\n")
    ind = lambda l: len(l) - len(l.lstrip())
    for k, l in enumerate(ls):
        m = re.match(r"^( *)(t\d+) = \(int\)\((a\d+)\.p\);$", l)
        if not m or m.group(3) not in its:
            continue
        for q in range(k + 1, len(ls)):
            if ls[q].strip() and ind(ls[q]) < len(m.group(1)) or re.match(r"^ *(?:%s\.p|%s) = " % (m.group(3), m.group(2)), ls[q]) or \
                    re.search(r"; %s\.p = " % m.group(3), ls[q]):
                break
            ls[q] = re.sub(r"\b%s\.p\b" % m.group(3), m.group(2), ls[q])
    n = 0
    for p in its:                                  # no variable: one for the block that reads it more than once
        r = re.compile(r"\b%s\.p\b" % p)
        us = [k for k, l in enumerate(ls) if r.search(l) and not re.match(r"^ *(?:for|while|if|\} while)\b", l) and
              not re.match(r"^ *%s\.p = " % p, l)]
        if len(us) < 2:
            continue
        w = min(ind(ls[k]) for k in us)
        a = us[0]
        while a > 0 and not (ls[a].rstrip().endswith("{") and ind(ls[a]) < w):
            a -= 1
        e = next((k for k in range(us[0], len(ls)) if ls[k].strip() and ind(ls[k]) < w), len(ls))
        if us[-1] >= e or any(re.match(r"^ *%s\.p = " % p, ls[k]) for k in range(a, us[-1])) or ls[a].lstrip().startswith("for") and False:
            continue
        n += 1
        for k in us:
            ls[k] = r.sub("is%d" % n, ls[k])
        ls.insert(us[0], "%sint is%d = %s.p;" % (" " * w, n, p))
        if ind(ls[us[0] + 1]) != w:
            return body
    return "\n".join(ls)
