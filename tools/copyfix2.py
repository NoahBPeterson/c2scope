"""copyfix2.py: extra or missing register copies, put right from the copy rules run backwards (il2c_lift.unit's versions).

At /Od every variable has a slot, so a value the original held only in a register was never a variable:
  blocks    a pointer kept in a register over two to four word moves: one structure assignment. The lift named the
            pointer (`t = p + 80; *(int*)t = a12; *(int*)(t + 4) = a16; ..`), which costs a slot and a reload per word
            (Spore 00483350, 004b3c70, 004f95e0, 004f79d0, 0050e200, 00506b80)
  inline1   a temporary read once, in the statement after it: written there
  compound  `t = E; [t] = X | [t];`: `lv(E) |= X`, the address from an inline function (operator[]), whose result cl
            keeps in a temporary of its own, below `this` (00483350, 004370a0)
  cmpflip   the float compare whose right side the code makes first: the sides exchanged (004f95e0)
  members   a structure assignment whose pointers the code loads again for every word: member by member (0042a820)
  memcpys   a structure assignment that loads the destination's pointer first, under /Oi: memcpy (004cbf00)

Every function takes a unit's text and returns a new text, or None when it changes nothing.
"""
import os
import textre as re

_W = r"(?:fb\.|fa\.)?v_l\d+(?:_\w+)?|a\d+|t\d+|\(int\)this|this|self"


def _strip(e):
    """e without the casts to int and the parentheses around the whole of it."""
    e = e.strip()
    while True:
        m = re.match(r"^\((?:int|unsigned int)\)(?=[(*\w])", e)
        if m and not e.startswith("(int)this"):
            e = e[m.end():]
            continue
        if e.startswith("(") and _close(e, 0) == len(e) - 1:
            e = e[1:-1].strip()
            continue
        return e


def _close(s, i):
    d = 0
    for k in range(i, len(s)):
        d += (s[k] == "(") - (s[k] == ")")
        if not d:
            return k
    return -1


def _word(e):
    """The 4-byte place e names: (base, offset, address text of offset 0 of the base), or None."""
    e = _strip(e)
    m = re.match(r"^\*\(int\*\)\(char\*\)(%s)$" % _W, e)
    if m:
        return ("P", m.group(1)), 0
    m = re.match(r"^\*\(int\*\)\(\(char\*\)(%s) ([-+]) (\d+)\)$" % _W, e)
    if m:
        return ("P", m.group(1)), int(m.group(2) + m.group(3))
    m = re.match(r"^(?:\*\(int\*\)&)?((?:fb\.|fa\.)?)v_l(\d+)(_\w+)?(?:\[(\d+)\])?$", e)
    if m:
        return ("F", m.group(1)), -int(m.group(2)) + 4 * int(m.group(4) or 0)
    m = re.match(r"^\*\(int\*\)g_([0-9a-f]{8})$", e)
    if m:
        return ("G", ""), int(m.group(1), 16)
    m = re.match(r"^a(\d+)$", e)
    if m:
        return ("A", ""), int(m.group(1))
    return None


def _addr(w, e):
    """The address of the place e (whose _word is w), as an int expression without a slot of its own."""
    (k, n), off = w
    if k == "P":
        return n if not off else "(%s %s %d)" % (n, "-" if off < 0 else "+", abs(off))
    if k == "G":
        return "g_%08x" % off
    e = re.sub(r"^\*\(int\*\)&", "", _strip(e))
    return "&" + e


_ASG = re.compile(r"^(\s+)([^=;]+?) = ([^;]+);$")


def _asg(l):
    m = _ASG.match(l)
    return m and (m.group(1), m.group(2).strip(), m.group(3).strip())


def _count(text, t):
    return len(re.findall(r"\b%s\b" % t, text))


def blocks(text, only_t=False):
    """Runs of 2 to 4 word moves between consecutive places as one structure assignment. only_t: just the runs whose
    pointer is a temporary."""
    ls, sizes, k = text.split("\n"), set(), 0
    while k < len(ls):
        a = _asg(ls[k])
        if not a:
            k += 1
            continue
        # `t = [p + 4]; [q] = [p]; [q + 4] = t;`: eight bytes, both halves loaded first
        if re.match(r"^t\d+$", a[1]) and k + 2 < len(ls) and _asg(ls[k + 1]) and _asg(ls[k + 2]):
            b, c = _asg(ls[k + 1]), _asg(ls[k + 2])
            s1, d0, s0, d1 = _word(a[2]), _word(b[1]), _word(b[2]), _word(c[1])
            if c[2] == a[1] and s1 and d0 and s0 and d1 and s1 == (s0[0], s0[1] + 4) and d1 == (d0[0], d0[1] + 4) and \
                    _count(text, a[1]) == 3:
                sizes.add(2)
                ls[k:k + 3] = ["%s*(S2*)%s = *(S2*)%s;" % (a[0], _addr(d0, b[1]), _addr(s0, b[2]))]
                ls = [l for l in ls if not re.match(r"^\s+[\w ]+ %s;$" % a[1], l)]
                continue
        d0, s0 = _word(a[1]), _word(a[2])
        if not d0 or not s0 or re.match(r"^t\d+$", a[1]):
            k += 1
            continue
        n = 1
        while n < 4 and k + n < len(ls):
            b = _asg(ls[k + n])
            if not b or b[0] != a[0] or _word(b[1]) != (d0[0], d0[1] + 4 * n) or _word(b[2]) != (s0[0], s0[1] + 4 * n):
                break
            n += 1
        isT = any(w[0][0] == "P" and re.match(r"^t\d+$", w[0][1]) for w in (d0, s0))
        if n < 2 or (only_t and not isT):
            k += 1
            continue
        sizes.add(n)
        ls[k:k + n] = ["%s*(S%d*)%s = *(S%d*)%s;" % (a[0], n, _addr(d0, a[1]), n, _addr(s0, a[2]))]
        k += 1
    new = inline1("\n".join(ls)) or "\n".join(ls)
    if new == text:
        return None
    for n in sorted(sizes):
        if not re.search(r"(?m)^struct S%d \{" % n, new):
            new = "struct S%d { %s };\n" % (n, " ".join("int m%d;" % i for i in range(n))) + new
    return new


def inline1(text):
    """`tN = E;` whose only reader is the next statement: E written there."""
    ls, hit = text.split("\n"), False
    k = 0
    while k + 1 < len(ls):
        a = _asg(ls[k])
        if a and re.match(r"^t\d+$", a[1]) and not re.match(r"^\s*(?:for|while|do)\b", ls[k + 1]):
            t = a[1]
            whole = "\n".join(ls)
            decl = [q for q, l in enumerate(ls) if re.match(r"^\s+[\w ]+ %s;$" % t, l)]
            if len(decl) == 1 and _count(whole, t) == 3 and _count(ls[k + 1], t) == 1 and \
                    not re.search(r"&\(?%s\b" % t, ls[k + 1]):
                e = a[2] if re.match(r"^\w+$", a[2]) else "(" + a[2] + ")"
                ls[k + 1] = re.sub(r"\b%s\b" % t, lambda _m: e, ls[k + 1])
                del ls[k]
                del ls[decl[0]]
                hit = True
                k = max(0, k - 2)
                continue
        k += 1
    return "\n".join(ls) if hit else None


def compound(text):
    """`t = E; *(T*)(char*)t = (X op *(T*)(char*)t);` as `il2c_lv(E) op= X`."""
    used = set()
    ls, k = text.split("\n"), 0
    while k + 1 < len(ls):
        a, b = _asg(ls[k]), _asg(ls[k + 1])
        if a and b and re.match(r"^t\d+$", a[1]) and _count(text, a[1]) == 4:
            m = re.match(r"^\*\((int|float)\*\)\(char\*\)%s$" % a[1], b[1])
            if m:
                ty, me = m.group(1), r"(?:\(int\)|\(float\))*\*\(%s\*\)\(char\*\)%s" % (m.group(1), a[1])
                e = b[2]
                while re.match(r"^\((?:int|float)\)\(", e) or (e.startswith("(") and _close(e, 0) == len(e) - 1):
                    e = re.sub(r"^\((?:int|float)\)(?=\()", "", e) if e[:2] in ("(i", "(f") else e[1:-1]
                x = re.match(r"^(.*) ([|&^+*]) %s$" % me, e) or re.match(r"^%s ([-|&^+*/]) (.*)$" % me, e)
                if x:
                    op, v = (x.group(2), x.group(1)) if e.endswith("(char*)" + a[1]) else (x.group(1), x.group(2))
                    fn = "il2c_lv" + ty[0]
                    used.add(ty)
                    ls[k:k + 2] = ["%s%s(%s) %s= %s;" % (a[0], fn, a[2], op, v)]
                    ls = [l for l in ls if not re.match(r"^\s+[\w ]+ %s;$" % a[1], l)]
                    continue
        k += 1
    if not used:
        return None
    return "".join("__forceinline %s& il2c_lv%s(int p) { return *(%s*)p; }\n" % (t, t[0], t) for t in sorted(used)) + \
        "\n".join(ls)


_CMP = {">=": "<=", "<=": ">=", ">": "<", "<": ">"}


def cmpflip(text):
    """Every float compare of two memory reads with its sides exchanged."""
    def one(l):
        for m in re.finditer(r" (>=|<=|>|<) (?=\(float\))", l):
            i = m.start() - 1                        # the left operand: back to the parenthesis that opens it
            d = 0
            while i >= 0:
                d += (l[i] == ")") - (l[i] == "(")
                if d < 0:
                    break
                i -= 1
            j, d = m.end(), 0
            while j < len(l):
                d += (l[j] == "(") - (l[j] == ")")
                if d < 0 or (d == 0 and l.startswith((" ? ", " && ", " || "), j)):
                    break
                j += 1
            a, b = l[i + 1:m.start()], l[m.end():j]
            if a.count("(") != a.count(")") or "float" not in a:
                continue
            return l[:i + 1] + b + " " + _CMP[m.group(1)] + " " + a + l[j:]
        return l
    new = "\n".join(one(l) if "float" in l and not l.startswith(("struct", "extern")) else l for l in text.split("\n"))
    return None if new == text else new


def members(text):
    """`*(S4*)p = *(S4*)q;` word by word."""
    def sub(m):
        n = int(m.group(2))
        return "".join("%s*(int*)((char*)%s + %d) = *(int*)((char*)%s + %d);\n" % (m.group(1), m.group(3), 4 * k, m.group(4),
                                                                                  4 * k) for k in range(n))[:-1]
    new = re.sub(r"(?m)^(\s+)\*\(S(\d)\*\)([^=;]+?) = \*\(S\2\*\)([^;]+);$", sub, text)
    return None if new == text else new


def memcpys(text):
    """`*(S3*)d = *(S3*)s;`, d a local, as an inline method of what holds the pointer: `memcpy(p, &v, 12)` (/Oi). Only
    this one of the spellings tried loads the destination's pointer first (004cbf00)."""
    sizes = set()

    def sub(m):
        sizes.add(int(m.group(2)))
        return "%s((il2c_wr%s*)&%s)->w(*(S%s*)%s);" % (m.group(1), m.group(2), m.group(3), m.group(2), m.group(4))
    new = re.sub(r"(?m)^(\s+)\*\(S(\d)\*\)((?:f[ab]\.)?v_l\w+) = \*\(S\2\*\)([^;]+);$", sub, text)
    if not sizes:
        return None
    for n in sorted(sizes):
        new = re.sub(r"(?m)^(struct S%d \{.*)$" % n, lambda m: m.group(1) + "\nstruct il2c_wr%d { unsigned char* p; "
                     "__forceinline void w(const S%d& v) { memcpy(p, &v, %d); } };" % (n, n, 4 * n), new, count=1)
    return new if "#include <string.h>" in new else "#include <string.h>\n" + new


def dst_first(ins):
    """Does the /Od code copy two words running through two pointers of which the destination's was loaded first?"""
    s = [i.mnemonic + " " + i.op_str for i in ins]
    for k in range(len(s) - 4):
        a, b = (re.match(r"mov (e\w\w), dword ptr \[ebp [-+] \w+\]$", s[q]) for q in (k, k + 1))
        if a and b and re.match(r"mov e\w\w, dword ptr \[%s\]$" % b.group(1), s[k + 2]) and \
                re.match(r"mov dword ptr \[%s\], e" % a.group(1), s[k + 3]) and \
                re.match(r"mov e\w\w, dword ptr \[%s \+ 4\]$" % b.group(1), s[k + 4]):
            return True
    return False


def unsigned_fild(body):
    """`[t] = x; [t + 4] = 0; fild qword [t]`: cl's conversion of an unsigned int to a float at /Od, its 8 bytes a
    compiler temporary (Spore 00518cf0): `(double)(unsigned int)x`, no variable."""
    pat = re.compile(r"(?m)^ +\(\*\(int\*\)&(v_l\d+)\[0\]\) = \(int\)(\(\w+\));\n"
                     r" +\(\*\(int\*\)&\1\[1\]\) = \(int\)\(\(int\)0\);\n")
    for m in list(pat.finditer(body)):
        v = m.group(1)
        use = "(*(__int64*)&%s)" % v
        if _count(body, v) == 4 and body.count(use) == 1 and re.search(r"(?m)^    int %s\[2\];\n" % v, body):
            body = body.replace(m.group(0), "", 1).replace(use, "(unsigned int)" + m.group(2), 1)
            body = re.sub(r"(?m)^    int %s\[2\];\n" % v, "", body, count=1)
    return body


def reloaded(ins):
    """Does the /Od code copy two words running with both pointers loaded again for the second?"""
    L = []
    for i in ins:
        s = i.mnemonic + " " + i.op_str
        L.append("p" if re.match(r"mov e\w\w, dword ptr \[ebp [-+] \w+\]$", s) else
                 "l" if re.match(r"mov e\w\w, dword ptr \[e(?!bp)\w\w(?: \+ \w+)?\]$", s) else
                 "s" if re.match(r"mov dword ptr \[e(?!bp)\w\w(?: \+ \w+)?\], e", s) else "x")
    return "pplsppls" in "".join(L)


RETL = re.compile(r"^\s*return (.*);$")


def arg_slots(text):
    """Each class passed by value through its copy constructor takes a 4-byte slot of cl's own at /Od; the lift counted
    those among the unread locals, so the frame came out that much too big (Spore 0042a8b0, 0056a350)."""
    n = len(re.findall(r"[(,] ?\*\((?:FUN|C)_[0-9a-f]{8}\*\)", text))
    if not n:
        return None
    # (a frame structure of nothing else: the locals of an inline function, which cl does not round up)
    m = re.search(r"(?m)^struct (Fr\w+) \{\n    int dead\w+\[(\d+)\];\n\};\n", text)
    if m and len(re.findall(r"\bfb\b", text)) == 1 and int(m.group(2)) > n:
        text = text.replace("    %s fb;\n" % m.group(1), "    il2c_pad();\n", 1)
        return text[:m.start()] + "inline void il2c_pad() { int d[%d]; }\n" % (int(m.group(2)) - n) + text[m.end():]
    for m in re.finditer(r"(?m)^    int dead_?\d+\[(\d+)\];\n", text):
        k = int(m.group(1)) - n
        if k >= 0:
            return text[:m.start(1)] + str(k) + text[m.end(1):] if k else text[:m.start()] + text[m.end():]
    return None


def skip_return(text):
    """`else { if (a) { if (b) { return k; } } s; } return k;`: `else if (!a || !b) { s; } return k;` - the one way out
    the code has (Spore 00410dd0)."""
    ls, i = text.split("\n"), 0
    was = list(ls)
    while i < len(ls):
        c, k = [], i
        while k < len(ls):
            m = re.match(r"^(\s*)if \((.*)\) \{$", ls[k])
            if not m or c and len(m.group(1)) != len(ind0) + 4 * len(c):
                break
            if not c:
                ind0 = m.group(1)
            c.append(m.group(2))
            k += 1
        if c and k < len(ls) and re.match(r"^\s*return [^;]*;$", ls[k]) and len(ind0) >= 8:
            e, ret = k + 1, ls[k].strip()
            while e < len(ls) and e < k + 1 + len(c) and ls[e].strip() == "}":
                e += 1
            end = next((q for q in range(e, len(ls)) if len(ls[q]) - len(ls[q].lstrip()) < len(ind0)), None)
            if e == k + 1 + len(c) and end and end > e and ls[end].strip() == "}" and end + 1 < len(ls) and \
                    ls[end + 1].strip() == ret:
                cond = "!(%s)" % " && ".join("(%s)" % x for x in c)
                ls[i:end] = ["%sif (%s) {" % (ind0, cond)] + ["    " + x for x in ls[e:end]] + [ind0 + "}"]
        i += 1
    return "\n".join(ls) if ls != was else None


def comma_arms(text):
    """/Od: `if (c) { s1; s2; t = a; } else { t = b; }` for a value of cl's own (no name in a frame): `t = c ? (s1, s2, a)
    : b` (`p = new T()`; Spore 0056d080, 00485110), and a last `t = e; } return t;` as `return e; }`."""
    ls = text.split("\n")
    was, go = list(ls), True
    while go:
        go = False
        for i, l in enumerate(ls):
            m = re.match(r"^(\s*)if \((.*)\) \{$", l)
            if not m:
                continue
            ind = m.group(1)
            e = next((k for k in range(i + 1, len(ls)) if ls[k] == ind + "} else {"), None)
            f = next((k for k in range(i + 1, len(ls)) if ls[k] == ind + "}"), None)
            if e is None or f is None or f < e or f - i > 24:
                continue
            arms, t = [], None
            for arm in (ls[i + 1:e], ls[e + 1:f]):
                st = [re.match(r"^\s*([^=;{}?]+) = ([^;{}]*);$", x) for x in arm]
                if not arm or not all(st) or any(re.match(r"^\s*(?:for|while|if|do|return|goto)\b", x) for x in arm):
                    break
                v = st[-1].group(1).strip()
                if not re.fullmatch(r"t\d+", v) or t not in (None, v):
                    break
                t = v
                pre = ["%s = %s" % (x.group(1).strip(), x.group(2)) for x in st[:-1]]
                arms.append("(%s)" % ", ".join(pre + [st[-1].group(2)]))
            if len(arms) == 2:
                ls[i:f + 1] = ["%s%s = (%s) ? %s : %s;" % (ind, t, m.group(2), arms[0], arms[1])]
                n = re.match(r"^(\s*\S+ = )(?:\(\w+\))?%s;$" % t, ls[i + 1]) if i + 1 < len(ls) else None
                if n and sum(len(re.findall(r"\b%s\b" % t, x)) for x in ls) == 3:
                    ls[i:i + 2] = [n.group(1) + ls[i].split(" = ", 1)[1]]
                go = True
                break
    for k in range(len(ls) - 2):
        a, r = re.match(r"^(\s+)(t\d+) = (.*);$", ls[k]), re.match(r"^    return ((?:\(\w+\))*)(t\d+);$", ls[k + 2])
        if a and r and ls[k + 1] == "    }" and a.group(2) == r.group(2) and \
                sum(len(re.findall(r"\b%s\b" % a.group(2), x)) for x in ls) == 3:
            ls[k:k + 3] = ["%sreturn %s(%s);" % (a.group(1), r.group(1), a.group(3)), ls[k + 1]]
            break
    if ls == was:
        return None
    new = "\n".join(ls)
    for m in re.findall(r"(?m)^    (?:int|float|double|unsigned int|unsigned char) (t\d+);$", new):
        if len(re.findall(r"\b%s\b" % m, new)) == 1:               # (an unread one still takes a slot)
            new = re.sub(r"(?m)^    [\w ]+ %s;\n" % m, "", new)
    return new


def _paren(s, i):
    """The index after the parenthesis closing the one at s[i], or None."""
    d = 0
    for k in range(i, len(s)):
        d += (s[k] == "(") - (s[k] == ")")
        if not d:
            return k + 1
    return None


def unset_copies(ins):
    """[(A, B)]: `mov r, [ebp-A]; mov [ebp-B], r` with nothing ever stored in [ebp-A], then `mov [ebp-B], r2`: the slot
    of an inline function's result, read before the function has run (Spore 0044c4d0, 0048cc20)."""
    s = [(i.mnemonic, i.op_str.replace("dword ptr ", "")) for i in ins]
    st = {o.split(", ")[0] for m, o in s if m in ("mov", "movss", "fstp", "lea", "fst", "movsd") and o.startswith("[ebp")}
    tk = {re.search(r"\[ebp[^\]]*\]", o).group(0) for m, o in s if m == "lea" and "[ebp" in o}
    out = []
    for k in range(len(s) - 1):
        a, b = re.match(r"(e\w\w), (\[ebp - \w+\])$", s[k][1]), re.match(r"(\[ebp - \w+\]), (e\w\w)$", s[k + 1][1])
        if s[k][0] == s[k + 1][0] == "mov" and a and b and a.group(1) == b.group(2) and a.group(2) not in st and \
                a.group(2) not in tk:
            out.append((a.group(2), b.group(1)))
    return out


def inline_gets(text, ins):
    """/Od: the value read there through an inline member (`operator->`, `operator T`), whose result has that slot."""
    if not unset_copies(ins):
        return None
    ls, n = text.split("\n"), 0

    def get(l, i):
        """`*(int*)ADDR` at l[i:], as a member's result."""
        k = i + len("*(int*)")
        e = _paren(l, k) if l[k:k + 1] == "(" else None
        if e and l[k:e] == "(char*)":
            e = _paren(l, e)
        return e and l[:i] + "((il2c_iv*)%s)->get()" % l[k:e] + l[e:]
    k = 0
    while k < len(ls):
        m = re.match(r"^\s+(t\d+) = ((?:fb\.)?(v_l\w+));$", ls[k])
        if m and len(re.findall(r"\b%s\b" % m.group(3), text)) == 2 and len(re.findall(r"\b%s\b" % m.group(1), text)) == 2 and \
                k + 1 < len(ls):
            q = re.search(r"\(il2c_vc\d+\*\)(?:\(int\))*(\*\(int\*\))", ls[k + 1])
            x = q and get(ls[k + 1], q.start(1))
            if x:
                ls[k + 1] = x
                del ls[k]
                ls = [l for l in ls if not re.match(r"^\s+int (?:%s|%s);$" % (m.group(1), m.group(3)), l)]
                n, k = n + 1, 0
                continue
        m = re.match(r"^\s+switch \((?:\(int\)|\()*(\*\(int\*\))", ls[k])
        x = m and get(ls[k], m.start(1))
        if x:
            ls[k], n = x, n + 1
            d = next((q for q, l in enumerate(ls) if re.match(r"^    int dead\w*;$", l)), None)
            if d is not None:
                del ls[d]
                k -= d < k
        k += 1
    if not n:
        return None
    return "struct il2c_iv { int v; int get() const { return v; } };\n" + "\n".join(ls)


def copy_end(text):
    """/Od: `memmove(r, f, l - f) + (l - f)` in an inline function: the length is computed before the call and kept in a
    saved register (Spore 00475bd0); written in place it is computed again after it. Elements of 2^k bytes:
    `.. + (l - f >> k) * 2^k` (Spore 004281d0)."""
    v = r"(?:(?:fb\.)?v_l\w+|a\d+)"
    need = {}

    def sub(m):
        sz = 1 << int(m.group(6) or 0)
        if int(m.group(7) or 1) != sz:
            return m.group(0)
        need[(m.group(2), sz)] = 1
        return "%s(int)il2c_cpe%d_%s((const il2c_el%d*)%s, (const il2c_el%d*)%s, (il2c_el%d*)%s);" % (
            m.group(1), sz, m.group(2), sz, m.group(4), sz, m.group(5), sz, m.group(3))
    new = re.sub(r"(?m)^(\s+%s = )(?:\(int\)|\(char\*\)|\()*(FUN_\w+)\(\(unsigned int\)(%s), \(unsigned int\)(%s), \(unsigned int\)"
                 r"\((%s) - \4\)\)\)? \+ (?:\(\5 - \4\)|\(+\5 - \4\)? >> (\d)\)+ \* (\d))\)+;$" % (v, v, v, v), sub, text)
    if not need:
        return None
    for (f, sz) in need:
        at = re.search(r'(?m)^extern "C" [^\n]*\b%s\(.*\n' % f, new)
        if not at:
            return None
        ty = {1: "char", 2: "short", 4: "int"}.get(sz) or "struct { int d[%d]; }" % (sz // 4)
        e = "il2c_el%d" % sz
        new = new[:at.end()] + "typedef %s %s;\ninline %s* il2c_cpe%d_%s(const %s* f, const %s* l, %s* r) { return (%s*)%s((unsigned int)r, " \
            "(unsigned int)f, (unsigned int)((unsigned int)l - (unsigned int)f)) + (l - f); }\n" % (
                ty, e, e, sz, f, e, e, e, e, f) + new[at.end():]
    return new


def _comma(st):
    """Statements as one comma expression (ifs without an else as `c ? (void)(..) : (void)0`), or None."""
    out, k = [], 0
    while k < len(st):
        l = st[k]
        m = re.match(r"^(\s*)if \((.*)\) \{$", l)
        if m:
            e = next((q for q in range(k + 1, len(st)) if len(st[q]) - len(st[q].lstrip()) <= len(m.group(1))), None)
            x = e and st[e].strip() == "}" and _comma(st[k + 1:e])
            if not x:
                return None
            out.append("((%s) ? (void)(%s) : (void)0)" % (m.group(2), x))
            k = e + 1
            continue
        m = re.match(r"^\s*([^{}?:;]+);$", l)
        if not m or re.match(r"^\s*(?:return|goto|do|while|break|continue)\b", l):
            return None
        out.append(m.group(1))
        k += 1
    return ", ".join(out)


def pair_copy(text):
    """`t = e; *v = t[-2]; v[1] = t[-1];`: two words copied as one value (Spore 004786e0)."""
    def sub(m):
        o = [int(x.replace(" ", "")) for x in (m.group(5) or "0", m.group(6) or "0")]
        if o[1] - o[0] != 4 or len(re.findall(r"\b%s\b" % m.group(2), text)) != 4:
            return m.group(0)
        return "%s*(S2*)%s = *(S2*)(%s + (%d));\n" % (m.group(1), m.group(4), m.group(3), o[0])
    new = re.sub(r"(?m)^(\s+)(t\d+) = (.*);\n\1\*\(int\*\)\(char\*\)([\w.]+) = (?:\(int\))*\*\(int\*\)\(?\(char\*\)\2( [-+] \d+)?\)?;\n"
                 r"\1\*\(int\*\)\(\(char\*\)\4 \+ 4\) = (?:\(int\))*\*\(int\*\)\(?\(char\*\)\2( [-+] \d+)?\)?;\n", sub, text)
    if new != text:
        for t in set(re.findall(r"(?m)^    int (t\d+);$", new)):
            if len(re.findall(r"\b%s\b" % t, new)) == 1:
                new = re.sub(r"(?m)^    int %s;\n" % t, "", new)
        if not re.search(r"(?m)^struct S2 ", new):
            new = "struct S2 { int m0; int m1; };\n" + new
    return new


def add_returned(text, ins):
    """/Od: `mov ecx, [p+4]; add ecx, 1; mov [s], ecx; .. ; add eax, 1; mov [p+4], eax`: `return n++ + 1;` inline, whose value
    has a slot (Spore 004e3260)."""
    s = [(i.mnemonic, i.op_str.replace("dword ptr ", "")) for i in ins]
    if not any(s[k] [0] == "add" and s[k][1].endswith(", 1") and s[k + 1][0] == "mov" and
               re.match(r"\[ebp - \w+\], %s$" % s[k][1][:3], s[k + 1][1]) and
               any(x[0] == "add" and x[1].endswith(", 1") for x in s[k + 2:k + 6]) for k in range(len(s) - 2)):
        return text
    new = re.sub(r"(?m)^(\s+)\*\(int\*\)(\(\(char\*\)((?:fb\.)?v_l\w+) \+ 4\)) = (?:\(int\))*\(+(?:int\))?\*\(int\*\)\2 \+ 1\)+;$",
                 r"\1((il2c_rc*)\3)->inc();", text)
    return text if new == text else "struct il2c_rc { int h; int n; __forceinline int inc() { return n++ + 1; } };\n" + new


def quad_copy(text, ins):
    """/Od: two words copied one after the other (`mov a, [c]; mov [d], a; mov c, [c+4]; mov [d+4], c`): one 64-bit value, not
    a structure of two (Spore 004786e0)."""
    s = [(i.mnemonic, i.op_str.replace("dword ptr ", "")) for i in ins]
    r = r"(e\w\w), \[(e\w\w)(?: [-+] \w+)?\]$"
    for k in range(len(s) - 3):
        if any(x[0] != "mov" for x in s[k:k + 4]):
            continue
        a, c = re.match(r, s[k][1]), re.match(r, s[k + 2][1])
        if a and c and a.group(2) == c.group(2) == c.group(1) != "ebp" and re.match(r"\[e\w\w\], %s$" % a.group(1), s[k + 1][1]) and \
                re.match(r"\[e\w\w \+ 4\], %s$" % c.group(1), s[k + 3][1]):
            break
    else:
        return text
    return re.sub(r"(?m)^struct S2 \{ int m0; int m1; \};", "typedef unsigned __int64 S2;", text) \
        if not re.search(r"\bS2 \w|\bS2\(", re.sub(r"(?m)^struct S2 .*$", "", text)) else text


def placement(text):
    """/Od: `v = p; if (v != 0) { *v = x; } else { }`: `new (p) T(x)`, whose value (v or 0) goes to a slot of cl's own the
    lift dropped as unread (Spore 004281d0, 00476000): the same as an expression."""
    ls, n, k = pair_copy(text).split("\n"), 0, 0
    while k < len(ls):
        m = re.match(r"^(\s*)if \(((?:fb\.)?v_l\w+) != 0\) \{$", ls[k])
        if m:
            e = next((q for q in range(k + 1, min(k + 24, len(ls))) if ls[q] == m.group(1) + "} else {"), None)
            if e and ls[e + 1] == m.group(1) + "}":
                x = _comma(ls[k + 1:e])
                if x:
                    ls[k:e + 2] = ["%s(%s != 0) ? (%s, %s) : 0;" % (m.group(1), m.group(2), x, m.group(2))]
                    n += 1
        k += 1
    return "\n".join(ls) if n else None


def operand_order(text, ins):
    """/Od evaluates operands as written, the first one first: `m->scale * (float)(b >> 4)` loads m before b, and
    `&base->items[i]` base before i (Spore 004154b0); the lift writes the converted or scaled operand first."""
    new = text
    if any(i.mnemonic in ("cvtsi2ss", "cvtsi2sd") for i in ins):
        out, at = [], 0
        for m in re.finditer(r"\(float\)\(int\)(?=\()", text):
            if m.start() < at:
                continue
            e = _paren(text, m.end())
            q = e and re.match(r" \* ((?:\(float\))?\*\(float\*\))(?=\()", text[e:])
            f = q and _paren(text, e + q.end())
            if f and text[e + q.end():f] == "(char*)":
                g = re.match(r"(?:\(\w+\**\))*\*?(?:\(\w+\**\))*[\w.]+", text[f:])
                f = f + g.end() if g else None
            if f:
                out.append(text[at:m.start()] + text[e + 3:f] + " * " + text[m.start():e])
                at = f
        new = "".join(out) + text[at:]
    szs = set()

    def sub(m):
        if int(m.group(3)) in (1, 2, 4, 8):
            return m.group(0)
        szs.add(int(m.group(3)))
        return "(int)&((il2c_es%s*)(%s + %s))[%s];" % (m.group(3), m.group(1), m.group(4), m.group(2))
    new = re.sub(r"(?<= = )(?:\(int\))*\((?:\(int\))*\((\(int\)\*\(int\*\)(?:\(char\*\)(?:\(int\))?[\w.]+|\(\(char\*\)(?:\(int\))?[\w.]+ \+ \d+\)))"
                 r" \+ ([\w.]+) \* (\d+)\) \+ (\d+)\);$", sub, new, flags=re.M)
    if new == text:
        return None
    return "".join("struct il2c_es%d { char b[%d]; };\n" % (n, n) for n in sorted(szs)) + new


def out_args(text, ins):
    """/Od: `f()->m(a, k, p.AsOutParam())`: the object is fetched, then the pointer is released inline, then the arguments
    are pushed; the object and the released pointer lie in slots of cl's own (Spore 004b3c70, 004b29b0). The lift has
    them as statements with variables. Also `p->m()` through an inline operator->, where the code copies p first."""
    new, n, kvs = text, 0, []
    for m in list(re.finditer(
            r"(?m)^(\s+)(t\d+|(?:fb\.)?v_l\w+) = (?:\(int\))*(FUN_\w+\(\));\n\1if \(((?:fb\.)?v_l\w+) != 0\) \{\n\1    ((?:fb\.)?v_l\w+) = (?:\(int\))*\4;\n"
            r"\1    \4 = 0;\n\1    \(\((il2c_vc\d+)\*\)\5\)->s1\(\);\n\1\}\n", text)):
        t, p, q, vc = m.group(2), m.group(4), m.group(5), m.group(6)
        u = re.compile(r"\(\((il2c_vc\d+\*)\)%s\)->(s\d+\([^;{]*), \(int\)&%s\)" % (re.escape(t), re.escape(p)))
        i = new.find(m.group(0))
        c = u.search(new, i + len(m.group(0)))
        if i < 0 or not c or new.count(q) < 2:
            continue
        a0 = i + len(m.group(0))
        mid, call = new[a0:c.start()], "((%s)(int)%s)->%s, (int)((il2c_ar<%s>*)&%s)->out())" % (
            c.group(1), m.group(3), c.group(2), vc, p)
        last = mid[mid.rfind("\n") + 1:]                                  # (the call's own line)
        st = mid[:len(mid) - len(last)].rstrip("\n").split("\n") if "\n" in mid else []
        ks = set(re.findall(r"(?:fb\.)?v_l\w+", "\n".join(st)))
        if st and len(ks) == 1 and all(l.startswith(m.group(1)) and l.endswith(";") and "this" not in l
                                       for l in st) and not re.search(r"\b[at]\d+\b", "\n".join(st)):
            k = ks.pop()                                                # an argument another inline method makes
            a = re.search(r"(?<=[(, ])%s(?=, )" % re.escape(k), call)
            if a:
                call = call[:a.start()] + "((il2c_kv%d*)&%s)->set()" % (n, k) + call[a.end():]
                kvs.append("struct il2c_kv%d { int k; __forceinline int set() { %s return k; } };\n" % (n, " ".join(
                    re.sub(r"(?:fb\.)?v_l\w+", "k", l.strip()) for l in st)))
                mid = last
        new = new[:i] + mid + call + new[c.end():]
        for x in (t, q):
            x = x.replace("fb.", "")
            if len(re.findall(r"\b%s\b" % x, new)) == 1:
                new = re.sub(r"(?m)^    [\w ]+ %s;\n" % x, "", new)
        n += 1
    s = [(i.mnemonic, i.op_str.replace("dword ptr ", "")) for i in ins]
    got = False
    for k in range(len(s) - 3):
        a, b = re.match(r"(e\w\w), \[ebp - \w+\]$", s[k][1]), re.match(r"(\[ebp - \w+\]), (e\w\w)$", s[k + 1][1])
        if s[k][0] == s[k + 1][0] == "mov" and a and b and a.group(1) == b.group(2):
            r = next((q for q in range(k + 2, min(k + 8, len(s) - 2)) if s[q][0] == "mov" and s[q][1].endswith(b.group(1))), None)
            got = got or r is not None and s[r + 1][0] == "mov" and re.match(r"e\w\w, \[%s\]$" % s[r][1][:3], s[r + 1][1]) and \
                any(x == ("mov", "ecx, " + b.group(1)) for x in s[r + 1:r + 3])
    if got:
        for p in set(re.findall(r"\(il2c_ar<\w+>\*\)&((?:fb\.)?v_l\w+)\)", new)):
            new = re.sub(r"(\(il2c_vc\d+\*\))%s\)->" % re.escape(p), r"\1((il2c_iv*)&%s)->get())->" % p, new)
    if new == text:
        return None
    k = new.index("#pragma pack(push, 1)") if "#pragma pack(push, 1)" in new else None
    if k is None or k < new.find("struct il2c_vc"):
        m = list(re.finditer(r"(?m)^struct il2c_vc\d+ \{\n(?:    .*\n)*\};\n", new))
        k = m[-1].end() if m else 0
    return new[:k] + "template <class T> struct il2c_ar { T* p; __forceinline T** out() { if (p) { T* t = p; p = 0; t->s1(); } return &p; } };\n" \
        "struct il2c_iv { int v; int get() const { return v; } };\n" + _before_fn(new[k:], "".join(kvs))


def _before_fn(text, defs):
    """defs put after the last helper of the unit, before its function's class or signature."""
    if not defs:
        return text
    k = max([m.start() for m in re.finditer(r"(?m)^struct D_\w+ \{", text)] or [m.start() for m in re.finditer(
        r"(?m)^(?!struct|typedef|#|//|template|__forceinline|inline)[^\n;]*\bFUN_\w+\([^\n;]*\)\n\{", text)] or [0])
    return text[:k] + defs + text[k:]


def unloop(text):
    """`for (;;) { if (c) { if (a) { x; break; } else if (b) { y; break; } z; } break; }`, a loop that only runs once:
    `if (c) { if (a) { x; } else if (b) { y; } else { z; } }`."""
    ls, n, k = text.split("\n"), 0, 0
    while k < len(ls):
        if ls[k].strip() == "for (;;) {":
            ind = ls[k][:len(ls[k]) - len(ls[k].lstrip())]
            e = next((q for q in range(k + 1, len(ls)) if ls[q] == ind + "}"), None)
            b = ls[k + 1:e] if e else []
            if b and b[-1] == ind + "    break;" and not any(re.match(r"\s*(?:for|while|do|switch|continue)\b", l) for l in b):
                b = b[:-1]
                q = max((i for i, l in enumerate(b) if re.match(r"^\s+break;$", l)), default=None)
                ok = q is not None
                if ok:                                            # the last break's chain: what follows it is the else
                    d = len(b[q]) - len(b[q].lstrip()) - 4
                    z = q + 1
                    ok = z < len(b) and b[z] == " " * d + "}"
                    r = z + 1
                    while ok and r < len(b) and len(b[r]) - len(b[r].lstrip()) >= d:
                        r += 1
                    tail = b[z + 1:r] if ok else []
                    if ok and all(l.strip() == "}" for l in b[r:]):
                        b = b[:z] + ([" " * d + "} else {"] + ["    " + l for l in tail] + [" " * d + "}"] if tail else [b[z]]) + b[r:]
                        b = [l for l in b if not re.match(r"^\s+break;$", l)]
                        ls[k:e + 1] = [l[4:] for l in b]
                        n += 1
        k += 1
    return "\n".join(ls) if n else None


def chain_fn(text, ins, ref=False):
    """/Od: `if (a) { v = x; } else if (b) { v = y; } else { v = 0; }` where the code jumps from an arm to another jump: the
    returns of an inline function of one pointer (a variant's data; Spore 004b29b0, 0041e990)."""
    at = {i.address: i for i in ins}
    if not any(i.mnemonic == "jmp" and re.match(r"0x\w+$", i.op_str) and ins[k + 1].mnemonic == "jmp"
               for k, i in enumerate(ins[:-1])):
        return None
    ls, fns, k = text.split("\n"), [], 0
    while k < len(ls):
        if not re.match(r"^\s+if \(", ls[k]):
            k += 1
            continue
        ind, e, arms, v = ls[k][:len(ls[k]) - len(ls[k].lstrip())], k, 0, None
        while e + 2 < len(ls):
            a = re.match(r"^\s+((?:fb\.)?v_l\w+) = (.*);$", ls[e + 1])
            if not re.match(r"%s(?:if \(.*\) \{|\} else if \(.*\) \{|\} else \{)$" % ind, ls[e]) or not a or \
                    v not in (None, a.group(1)) or not ls[e + 2].startswith(ind + "}"):
                arms = 0
                break
            v, arms, e = a.group(1), arms + 1, e + 2
            if ls[e] == ind + "}":
                break
        if arms >= 3 and ls[e] == ind + "}" and "} else {" in ls[e - 2]:
            body = "\n".join(l[len(ind):] for l in ls[k:e + 1])
            body = re.sub(r"(?m)^(\s+)%s = (.*);$" % re.escape(v), r"\1return \2;", body)
            ps = set(re.findall(r"\(int\)this\b|(?:fb\.)?v_l\w+|\ba\d+\b|\bt\d+\b", body))
            if len(ps) == 1:
                p = ps.pop()
                ls[k:e + 1] = ["%s%s = il2c_ch%d(%s);" % (ind, v, len(fns), p)]
                if ref:                                   # (a variable in a frame structure: no slot for the result)
                    ls[k] = "%sil2c_ch%d(%s, %s);" % (ind, len(fns), v, p)
                    fns.append("__forceinline void il2c_ch%d(int& v, int p) {\n%s\n}\n" % (len(fns), re.sub(
                        r"return ([^\n]*);", r"{ v = \1; return; }", re.sub(
                            r"\} else \{\n\s+(return [^\n]*)\n\}$", r"}\n\1", body.replace(p, "p"))).replace(
                                "{ v = 0; return; }", "v = 0;")))
                    k += 1
                    continue
                fns.append("inline int il2c_ch%d(int p) {\n%s\n}\n" % (len(fns), re.sub(
                    r"\} else \{\n\s+(return [^\n]*)\n\}$", r"}\n\1", body.replace(p, "p"))))
        k += 1
    return _before_fn("\n".join(ls), "".join(fns)) if fns else None


def switch_slot(text):
    """/Od: `mov edx, [x]; mov [s], edx; cmp [s], 3; ja D; mov eax, [s]; jmp [eax*4 + T]`: the lift named the register the
    jump reads, never set in its IL (`t = x; switch (v_u_eax)`); the switch is on x itself (Spore 0047e980)."""
    for m in list(re.finditer(r"(?m)^(\s+)(t\d+) = (.*);\n\1switch \((?:\(\w[\w ]*\)|\()*(v_u_\w+)\)*( \{)$", text)):
        if not re.search(r"\b%s = " % m.group(4), text) and len(re.findall(r"\b%s\b" % m.group(2), text)) == 2:
            text = text.replace(m.group(0), "%sswitch (%s)%s" % (m.group(1), m.group(3), m.group(5)), 1)
            if len(re.findall(r"\b%s\b" % m.group(4), text)) == 1:
                text = re.sub(r"(?m)^    [\w ]+ %s;\n" % m.group(4), "", text)
            text = re.sub(r"(?m)^    [\w ]+ %s;\n" % m.group(2), "", text)
    return text


def low_field(text):
    """`v = v & -256 | il2c_k(c) & 255;`: a store to the low bit-field (Spore 00469920)."""
    new = re.sub(r"(?m)^(\s+)((?:fb\.)?v_l\w+) = \(?\2 & -(256|65536) \| (?:il2c_k\((\w+)\)|\(?(\w+)\)?) & (255|65535)\)?;$",
                 lambda m: "%sil2c_lo%d(&%s, %s);" % (m.group(1), len(bin(int(m.group(6)))) - 2, m.group(2),
                                                             m.group(4) or m.group(5)), text)
    if new == text:
        return None
    return "".join("struct il2c_lf%d { unsigned int f : %d; };\n__forceinline void il2c_lo%d(void* p, unsigned int x) "
                   "{ ((il2c_lf%d*)p)->f = x; }\n" % (n, n, n, n) for n in (8, 16) if "il2c_lo%d(" % n in new) + new


SIZES = {"int": 4, "unsigned int": 4, "float": 4, "short": 2, "unsigned short": 2, "char": 1, "unsigned char": 1, "double": 8}


def frame_struct(text):
    """/Od: locals cl would not lay out in the original's order, as the fields of one structure at the offsets their
    names give (v_l16 at [ebp-c]; Spore 00464580)."""
    if re.search(r"\bf[ab]\b", text):
        return None
    ds = list(re.finditer(r"(?m)^    ((?:unsigned )?\w+) (v_l(\d+)(?:_\w+)?)(?:\[(\d+)\])?;\n", text))
    if len(ds) < 2 or any(d.group(1) not in SIZES for d in ds):
        return None
    f = sorted((-(int(d.group(3)) - 4), SIZES[d.group(1)] * int(d.group(4) or 1), d) for d in ds)
    out, at = [], f[0][0]
    for k, (o, n, d) in enumerate(f):
        if o < at or o + n > 0:
            return None
        if o > at:
            out.append("    char dead%d[%d];" % (k, o - at))
        out.append(d.group(0).rstrip("\n"))
        at = o + n
    if at < 0:
        out.append("    char deadz[%d];" % -at)
    for d in reversed(ds):
        text = text[:d.start()] + text[d.end():]
    m = re.search(r"(?m)^\{\n(?=(?:    [^\n]*\n)*\}\s*\Z)", text)
    sig = text.rfind("\n", 0, m.start() - 1) + 1 if m else 0
    if not m:
        return None
    body = text[m.end():]
    if re.search(r"(?m)^    [\w ]+ dead\w*(?:\[\d+\])?;\n", body):
        body = re.sub(r"(?m)^    [\w ]+ dead\w*(?:\[\d+\])?;\n", "", body)
    for d in ds:
        body = re.sub(r"\b%s\b" % d.group(2), "fb." + d.group(2), body)
    k = text.rfind("\n\n", 0, sig) + 1
    return text[:k] + "#pragma pack(push, 1)\nstruct il2c_frame {\n" + "\n".join(out) + "\n};\n#pragma pack(pop)\n" + \
        text[k:m.end()] + "    il2c_frame fb;\n" + body


def test_assigned(text):
    """`t = e; v = t; if (t != 0)`: the variable's own value tested as it is stored, with no temporary (`mov [v], edx;
    je`; Spore 00547970)."""
    new = re.sub(r"(?m)^(\s+)(t\d+) = (.*);\n\1((?:fb\.)?v_l\w+) = (?:\(\w+\))?\2;\n\1if \(\2 (==|!=) 0\) \{$",
                 lambda m: "%sif ((%s = %s) %s 0) {" % (m.group(1), m.group(4), m.group(3), m.group(5))
                 if len(re.findall(r"\b%s\b" % m.group(2), text)) == 4 else m.group(0), text)
    if new == text:
        return None
    for m in re.findall(r"(?m)^    int (t\d+);$", new):
        if len(re.findall(r"\b%s\b" % m, new)) == 1:
            new = re.sub(r"(?m)^    int %s;\n" % m, "", new)
    return new


INC16 = re.compile(r"(?m)^(\s+)(\*\(unsigned short\*\)(?:&\w+|\(\(char\*\)[^;=]*?\+ \d+\))) = [()\w ]*?\(\(unsigned short\)"
                   r"\*?\(?[^;]*\+ \(unsigned short\)1\);$")


def inc16(text, ins):
    """`mov dx, [m]; add dx, 1; mov [m], dx`: `x++` on a short (Spore 0045aed0)."""
    s = [(i.mnemonic, i.op_str) for i in ins]
    if not any(s[k][0] == "mov" and s[k + 1][0] == "add" and re.match(r"[a-d]x, 1$", s[k + 1][1]) for k in range(len(s) - 1)):
        return text
    return INC16.sub(lambda m: "%s(%s)++;" % (m.group(1), m.group(2)) if m.group(0).count(m.group(2)[1:]) > 1 else m.group(0), text)


def setters(text, ins):
    """/Od: a struct assigned through a method of the object that holds it loads the destination's address before the
    first word, `lea ecx, [ebp-34]; mov edx, [eax]; mov [ecx], edx` (Spore 0045aed0: `m.SetPos(*pos)`)."""
    s = [(i.mnemonic, i.op_str) for i in ins]
    if not any(s[k][0] == "lea" and "[ebp - " in s[k][1] and s[k + 2][0] == "mov" and
               s[k + 2][1].startswith("dword ptr [%s], " % s[k][1][:3]) for k in range(len(s) - 2)):
        return None
    objs = {int(n): v for v, n in re.findall(r"\(int\)&((?:fb\.)?v_l(\d+)(?:_\w+)?)\)", text)}

    def sub(m):
        own = min((n for n in objs if n > int(m.group(4))), default=None)      # (the object it is a member of)
        h = own - int(m.group(4)) if own else 0
        return "%s((il2c_set<%d, %s>*)&%s)->w(*(%s*)%s);" % (m.group(1), max(h, 1), m.group(2), objs[own], m.group(2),
                                                             m.group(5)) if h else m.group(0)
    new = re.sub(r"(?m)^(\s+)\*\((S\d+)\*\)(?:\(int\))?&((?:fb\.)?v_l(\d+)(?:_\w+)?) = \*\(\2\*\)([^;]+);$", sub, text)
    if new == text:
        return None
    k = max(m.end() for m in re.finditer(r"(?m)^struct S\d+ \{.*\n", new))
    return new[:k] + "template <int N, class T> struct il2c_set { char h[N]; T v; __forceinline void w(const T& s) { v = s; } };\n" + new[k:]


def table_index(text):
    """`*(int*)((char*)((a << 8) + (b << 6) + (int)G + (c << 4)) + d * 4)`: `G[a][b][c][d]` (Spore 00556440)."""
    def sub(m):
        t, sz = m.group(1), {"int": 4, "unsigned int": 4, "float": 4, "unsigned short": 2, "short": 2}.get(m.group(1))
        terms = re.findall(r"\((\(?[\w.]+\)?) << (\d+)\)|\(int\)(g_\w+)", m.group(2))
        sh = [(int(x[1]), x[0]) for x in terms if x[1]]
        g = [x[2] for x in terms if x[2]]
        if not sz or len(g) != 1 or len(sh) < 2 or int(m.group(4)) != sz or sh != sorted(sh, reverse=True) or \
                re.sub(r"\(\(?[\w.]+\)? << \d+\)|\(int\)g_\w+|[ +()]", "", m.group(2)):
            return m.group(0)
        dims = [1 << (a[0] - b[0]) for a, b in zip(sh, sh[1:])] + [(1 << sh[-1][0]) // sz]
        return "((%s(*)%s)%s)%s[%s]" % (t, "".join("[%d]" % d for d in dims), g[0], "".join("[%s]" % x[1] for x in sh),
                                         m.group(3))
    new = re.sub(r"\*\((\w[\w ]*)\*\)\(\(char\*\)\(((?:\(\(?[\w.]+\)? << \d+\)|\(int\)g_\w+| \+ )+)\) \+ ([\w.]+) \* (\d+)\)",
                 sub, text)
    return new if new != text else None


def memsets(text):
    """/Od: words cleared from one register through one address (`xor eax, eax; add ecx, 4; mov [ecx], eax; ..`): memset
    (Spore 00568110)."""
    def sub(m):
        w = re.findall(r"\*\(int\*\)\(?\(char\*\)%s(?: \+ (\d+)\))? = 0;" % m.group(2), m.group(4))
        if [int(x or 0) for x in w] != [4 * k for k in range(len(w))] or len(w) < 2 or \
                len(re.findall(r"\b%s\b" % m.group(2), text)) != len(w) + 2:
            return m.group(0)
        return "%smemset((void*)(%s), 0, %d);\n" % (m.group(1), m.group(3), 4 * len(w))
    new = re.sub(r"(?m)^(\s+)(t\d+) = (.*);\n((?:\s+\*\(int\*\)\(?\(char\*\)\2(?: \+ \d+\))? = 0;\n)+)", sub, text)
    if new == text:
        return None
    for m in re.findall(r"(?m)^    int (t\d+);$", new):
        if len(re.findall(r"\b%s\b" % m, new)) == 1:
            new = re.sub(r"(?m)^    int %s;\n" % m, "", new)
    return "#include <string.h>\n#pragma intrinsic(memset)\n" + new


def ret_slot(ins):
    """The result through a slot of cl's own: `mov [ebp-c], 1; jmp L; mov [ebp-c], 0; L: mov al, [ebp-c]; mov esp, ebp`."""
    t = [(i.mnemonic, i.op_str.replace("dword ptr ", "").replace("byte ptr ", "")) for i in ins]
    for k in range(3, len(t)):
        if t[k] == ("mov", "esp, ebp") or t[k] == ("pop", "ebp"):
            m = re.match(r"(?:eax|al), (\[ebp - \w+\])$", t[k - 1][1]) if t[k - 1][0] == "mov" else None
            if not m:
                return False
            st = [q for q in range(k - 1) if t[q][0] == "mov" and t[q][1].startswith(m.group(1) + ", ")]
            return len(st) >= 2 and st[-1] == k - 2 and any(x[0] == "jmp" for x in t[st[0]:k])
    return False


def ret_expr(text):
    """/Od: nested ifs that end in two returns as one `return` expression (`a && (b = f(), !b->x)`, `p ? p : 0`): its
    value then has a slot of cl's own, as in the original (Spore 004c58b0, 004221f0, 00537ea0, 0056ef30)."""
    ls = text.split("\n")
    end = max((k for k, l in enumerate(ls) if l == "}"), default=None)
    if end is None:
        return None
    top = max(k for k in range(end) if ls[k] == "{")
    body = [l for l in ls[top + 1:end] if l.strip()]
    fix = lambda l: len(l) - len(l.lstrip())

    class No(Exception):
        pass

    def val(e):
        m = re.match(r"^(?:\((?:bool|int|unsigned char|unsigned int)\))*\(*(0|1)\)*$", e)
        return m.group(1) if m else e

    def seq(pre, e):
        return "(%s, %s)" % (", ".join(pre), e) if pre else e

    def join(c, x, y):
        if x == y:
            raise No()
        if y == "0" and x == "1":
            return "(%s)" % c
        isb = lambda e: e in "01" or re.match(r"!?\(.*\)$|.* (?:&&|\|\|) ", e) and not re.search(r"(?:, |^)(?:\(int\))*(?:fb\.)?\w+\)*$", e)
        if not isb(x) or not isb(y):
            return "(%s) ? %s : %s" % (c, x if x.startswith("(") else "(%s)" % x, y if y.startswith("(") else "(%s)" % y)
        if y == "0":
            return "(%s) && %s" % (c, x if x.startswith("(") and "&&" not in x else "(%s)" % x)
        if x == "1":
            return "(%s) || (%s)" % (c, y)
        if x == "0":
            return "!(%s) && (%s)" % (c, y) if y != "1" else "!(%s)" % c
        if y == "1":
            return "!(%s) || (%s)" % (c, x)
        return "(%s) ? (%s) : (%s)" % (c, x, y)

    def go(lines, rest):
        """The value the statements return; rest: what runs after them (None: nothing)."""
        pre, k = [], 0
        while k < len(lines):
            l = lines[k]
            r = RETL.match(l)
            if r:
                return seq(pre, val(r.group(1)))
            m = re.match(r"^(\s*)if \((.*)\) \{$", l)
            if m:
                q = next((z for z in range(k + 1, len(lines)) if fix(lines[z]) <= fix(l)), None)
                if q is None:
                    raise No()
                a, b, after = lines[k + 1:q], [], q + 1
                if lines[q].strip() == "} else {":
                    q2 = next((z for z in range(q + 1, len(lines)) if fix(lines[z]) <= fix(l)), None)
                    if q2 is None or lines[q2].strip() != "}":
                        raise No()
                    b, after = lines[q + 1:q2], q2 + 1
                elif lines[q].strip() != "}":
                    raise No()
                more = lines[after:]
                tail = (lambda: go(more, rest)) if more else rest
                x = go(a, tail)
                y = go(b, tail) if b else tail() if tail else None
                if y is None:
                    raise No()
                return seq(pre, join(m.group(2), x, y))
            m = re.match(r"^\s*([^=;{}]+ = [^;{}]*);$", l)
            if not m or re.match(r"^\s*(?:while|do|for|switch|case|goto)\b", l) or "?" in l:
                raise No()
            pre.append(m.group(1))
            k += 1
        if rest is None:
            raise No()
        return seq(pre, rest())
    k = 0
    while k < len(body) and not re.match(r"^\s*if \(", body[k]):
        k += 1
    if k == len(body) or len(re.findall(r"(?m)^\s*return\b", "\n".join(body))) < 2 or any(
            re.match(r"^    \w+[\w ]* \w+(?:\[\d+\])?;$", l) for l in body[k:]):
        return None
    try:
        e = go(body[k:], None)
    except No:
        return None
    if len(e) > 4000 or e.count(", ") > 60:
        return None
    ty = re.match(r"^bool\b", next((l for l in reversed(ls[:top + 1]) if "(" in l), ""))
    return "\n".join(ls[:top + 1] + body[:k] + ["    return %s(%s);" % ("(bool)" if ty and not re.search(
        r"&&|\|\|", e) else "", e)] + ls[end:])


def byte_result(text, ins):
    """A bool read back from its slot with no compare (`mov al, [ebp-1]`, no setne): the function returns the byte as it
    is (Spore 004a7e60)."""
    if not text:
        return None
    # (`t = v; return (bool)t;`: the variable itself)
    for m in list(re.finditer(r"(?m)^(\s+)(t\d+) = ((?:\(unsigned char\))*\(?(?:fb\.)?v_l\w+\)?);\n\1return \(bool\)\(*\2\)*;$", text)):
        text = text.replace(m.group(0), "%sreturn (bool)(unsigned char)%s;" % (m.group(1), m.group(3)), 1)
        if len(re.findall(r"\b%s\b" % m.group(2), text)) == 1:
            text = re.sub(r"(?m)^    [\w ]+ %s;\n" % m.group(2), "", text)
    if any(i.mnemonic.startswith("set") for i in ins) or not any(
            i.mnemonic == "mov" and re.match(r"al, byte ptr \[ebp - ", i.op_str) for i in ins) or \
            not re.search(r"return (?:\(bool\))?\(*(?:\(unsigned char\)\(*)+\(?(?:fb\.)?v_l\d+(?:_\w+)?\)*;", text):
        return None
    x = re.sub(r"\bbool (\w+::)?(__\w+ )?(FUN_\w+\()(?=[^;\n]*\)(?:; \}|\n|;$))", r"unsigned char \1\2\3", text)
    x = re.sub(r"(?m)^(\s*return )\(bool\)", r"\1(unsigned char)", x)
    return x


def od_variants(text, ins=(), flags=None):
    """[(name, text)]: the /Od rules on a unit's text."""
    out, have = [], {text}

    def both(t, only_t):
        return compound(blocks(t, only_t) or t) or blocks(t, only_t)
    rules = [("oblk", lambda t: both(t, False)), ("oblkt", lambda t: both(t, True)),
             ("oblk+flip", lambda t: cmpflip(both(t, False) or t)), ("oin1", lambda t: inline1(compound(t) or t))]
    if reloaded(ins):
        rules.append(("omem", members))
    if flags and "/Oi" in flags.split() and dst_first(ins):
        rules.append(("omcpy", lambda t: memcpys(blocks(t) or t)))
    if ret_slot(ins) and os.environ.get("L2C_ODRET", "1") == "1":
        rules.append(("oret", ret_expr))
    if os.environ.get("L2C_ODARGSLOT", "1") == "1":
        rules.append(("oargs", arg_slots))
    if os.environ.get("L2C_ODTERN", "1") == "1":
        rules += [("otern", comma_arms), ("otern+oblk", lambda t: both(comma_arms(t), False)),
                  ("otern+obyte", lambda t: byte_result(comma_arms(t), ins))]
    if os.environ.get("L2C_ODSET", "1") == "1":
        rules += [("oset", lambda t: inc16(setters(t, ins) or t, ins)), ("oset+oblk", lambda t: both(setters(t, ins), False)),
                  ("omset", memsets), ("oidx", table_index)]
    if os.environ.get("L2C_ODTEST", "1") == "1":
        rules.append(("otest", test_assigned))
    if os.environ.get("L2C_ODGET", "1") == "1":
        rules.append(("oget", lambda t: inline_gets(t, ins)))
    if os.environ.get("L2C_ODLOW", "1") == "1":
        rules += [("olow", low_field), ("ocpe", copy_end)]
    if os.environ.get("L2C_ODOUT", "1") == "1":
        def mix(t, jump=False):
            x = unloop(t) or t
            x = out_args(x, ins) or x
            x = byte_result(x, ins) or x
            if jump:
                x = chain_fn(x, ins, True)
                return x and both(x, False)
            x = chain_fn(x, ins) or x
            return low_field(x) or x
        rules += [("oout", lambda t: out_args(t, ins)), ("omix", mix), ("omix+oblk", lambda t: both(mix(t), False)),
                  ("oref+oblk", lambda t: mix(t, True))]
    if os.environ.get("L2C_ODOPER", "1") == "1":
        rules.append(("oper", lambda t: operand_order(t, ins)))
    if os.environ.get("L2C_ODNEW", "1") == "1":
        def news(t):
            x = placement(add_returned(t, ins))
            x = copy_end(x or t) or x
            return x and quad_copy(x, ins)
        rules += [("onew", news), ("onew+oblk", lambda t: both(news(t), False))]
    if os.environ.get("L2C_ODFRAME", "1") == "1":
        rules.append(("oframe", frame_struct))
    if os.environ.get("L2C_ODSKIP", "1") == "1":
        rules += [("oskip", skip_return), ("oskip+oblk", lambda t: both(skip_return(t), False)),
                  ("oskip+oargs", lambda t: arg_slots(skip_return(t))),
                  ("oskip+oargs+oblk", lambda t: both(arg_slots(skip_return(t)), False))]
    if os.environ.get("L2C_ODBYTE", "1") == "1":
        rules += [("obyte", lambda t: byte_result(t, ins)), ("oblk+obyte", lambda t: byte_result(both(t, False), ins))]
    for n, fn in rules:
        try:
            x = fn(text)
        except Exception:
            x = None
        if x and x not in have:
            have.add(x)
            out.append((n, x))
    return out


if __name__ == "__main__":
    import sys
    for n_, t_ in od_variants(open(sys.argv[1]).read()):
        open(sys.argv[1][:-4] + "." + n_ + ".cpp", "w").write(t_)
        print(n_)


# ---- /O2

def _fnparts(text, va):
    """(head up to the signature, the signature line, the body from `{` on) of the function itself, or None."""
    m = None
    for m in re.finditer(r"(?m)^[^\n;]*\bFUN_%08x\([^\n;]*\)[^\n;]*\n\{\n" % va, text):
        pass
    if not m:
        return None
    sig = m.group(0)[:-2]
    return text[:m.start()], sig, text[m.end() - 2:]


def home_params(text, va, lf):
    """Parameters the original reads from their stack slots again and again, or writes back there, with registers to
    spare: each a structure of one word passed by value (an iterator), which cl never keeps in a register across a
    call or a block (Spore 00958ca0, 00829110). Told from the machine code, not from the text: the same parameter may
    be read in a loop and still be kept in a register (then it is an int)."""
    p = _fnparts(text, va)
    if not p or text.startswith("/*C*/"):
        return None
    head, sig, body = p
    il = "\n".join(lf.lines)
    sel = [a for a in re.findall(r"\bint (a\d+)\b", sig) if len(re.findall(r"\b_%s:" % a, il)) > 1 and
           not re.search(r"(?<!\*\(int\*\))&\(?%s\b" % a, body)]
    if not sel:
        return None
    for a in sel:
        sig = re.sub(r"\bint %s\b" % a, "il2c_w1 " + a, sig)
        body = re.sub(r"\*\(int\*\)&\(?%s\b\)?" % a, a, body)
        body = re.sub(r"\b%s\b" % a, a + ".x", body)
        # `t = a8; .. t = t + 4; ..`, a8 read nowhere else: the parameter itself is the variable
        m = re.search(r"(?m)^    (t\d+) = \(int\)\(\(int\)\(%s\.x\)\);\n" % a, body)
        if m and _count(body, a) == 1 and _count(body, m.group(1)) > 2:
            body = body.replace(m.group(0), "", 1)
            body = re.sub(r"(?m)^    int %s;\n" % m.group(1), "", body)
            body = re.sub(r"\b%s\b" % m.group(1), a + ".x", body)
    nm = re.search(r"(\w+)\([^()]*\)\s*(?:throw\([^()]*\))?\s*$", sig)
    if nm and "::" in sig:                                    # a method: its declaration in the class too
        types = re.search(r"\(([^()]*)\)", sig[sig.index(nm.group(1) + "("):]).group(1)
        decl = [x for x in re.finditer(r"(?<![:\w])%s\(([^()]*)\);" % nm.group(1), head)]
        if not decl:
            return None
        d = decl[-1]
        head = head[:d.start()] + "%s(%s);" % (nm.group(1), types) + head[d.end():]
    inc = "struct il2c_w1 { int x; };\n"
    return (inc + head + sig + body) if not head.startswith("#") else None


def narrow_return(text, va, lf):
    """A function whose eax is written as `ax` or `al` before its ret, returned as an int in the text: it returns the
    narrow type (`mov ax, word ptr [esp+c]`, no movzx: Spore 008b3400; `xor al, al`: 00e46140)."""
    p = _fnparts(text, va)
    if not p:
        return None
    head, sig, body = p
    m = re.match(r'^((?:extern "C" )?)(int|unsigned int)( __\w+ )', sig)
    if not m:
        return None
    ins, w = lf.ins, 0
    for k, i in enumerate(ins):
        if i.mnemonic != "ret":
            continue
        for q in range(k - 1, max(-1, k - 9), -1):
            j = ins[q]
            if j.mnemonic in ("call", "ret") or j.mnemonic[0] == "j":
                break
            d = j.op_str.split(",")[0]
            if d in ("eax", "ax", "al") and j.mnemonic not in ("push", "cmp", "test", "pop"):
                if d == "eax":
                    if j.mnemonic != "mov" and not (j.mnemonic == "xor" and j.op_str == "eax, eax"):
                        return None
                else:
                    w = max(w, 2 if d == "ax" else 1)
                break
    if not w:
        w = 1 if any(i.mnemonic == "xor" and i.op_str == "al, al" for i in ins) else 0
    if not w:
        return None
    ty = "unsigned short" if w == 2 else "unsigned char"
    body = re.sub(r"(?m)^(\s+)return ([^;]+);$", lambda r: "%sreturn (%s)(%s);" % (r.group(1), ty, r.group(2)), body)
    for t in set(re.findall(r"(?m)^    %s (t\d+);$" % ty, body)):
        body = re.sub(r"\*\(int\*\)&\(%s\) = \(int\)" % t, "%s = (%s)" % (t, ty), body)
        body = re.sub(r"return \(%s\)\((?:\(int\))?\(?\(?(?:int\)\()?%s\)*;" % (ty, t), "return %s;" % t, body)
    return head + m.group(1) + ty + m.group(3) + sig[m.end():] + body


# ---- shapes of the machine code a rule needs: (mnemonic, operands) over lf.ins

def _ops(lf):
    return [(i.mnemonic, i.op_str.replace("dword ptr ", "")) for i in lf.ins]


def copies_sse(lf):
    """A float copied memory to memory through an xmm register that is read once."""
    o = _ops(lf)
    for k, (m, s) in enumerate(o):
        r = re.match(r"(xmm\d), \[", s) if m == "movss" else None
        if not r:
            continue
        for m2, s2 in o[k + 1:k + 8]:
            if m2 in ("call", "ret") or m2[0] == "j":
                break
            if r.group(1) in s2:
                if m2 == "movss" and s2.startswith("[") and s2.endswith(", " + r.group(1)) and "esp" not in s2:
                    return True
                break
    return False


def copies_x87(lf):
    """`fld [a]; .. ; fstp [b]` with nothing of the x87 stack between, both in memory off a pointer."""
    o = _ops(lf)
    for k, (m, s) in enumerate(o):
        if m == "fld" and s.startswith("[") and "esp" not in s:
            for m2, s2 in o[k + 1:k + 6]:
                if m2 in ("call", "ret") or m2[0] == "j":
                    break
                if m2[0] == "f":
                    if m2 == "fstp" and s2.startswith("[") and "esp" not in s2:
                        return True
                    break
    return False


def dead_lea(lf):
    """`mov x, [b+i*4]` beside `lea y, [b+i*4]` (y never used, or read through: `mov y, [y]`): an element reference."""
    o = _ops(lf)
    for k, (m, s) in enumerate(o):
        r = re.match(r"(\w+), (\[\w+ \+ \w+\*[248](?: [+-] \w+)?\])$", s) if m == "lea" else None
        if r and (any(m2 == "mov" and s2.endswith(", " + r.group(2)) for m2, s2 in o[max(0, k - 2):k + 3]) or
                  k + 1 < len(o) and o[k + 1] == ("mov", "%s, [%s]" % (r.group(1), r.group(1)))):
            return True
    return False


FLOAD = re.compile(r"^(\s+)(t\d+) = \(?(?:\(float\))?\(?(\*\(float\*\)\(.*\))\)?;$")


def float_barrier(text):
    """`t = *(float*)a; *(float*)b = t;` with a barrier before the store: cl then keeps the value in an xmm register
    (`movss`), where it writes a plain copy as `fld; fstp` under /arch:SSE (Spore 00a411b0)."""
    ls, done = text.split("\n"), False
    k = 0
    while k < len(ls):
        m = re.match(r"^(\s+)\*\(float\*\)\(.*\) = (t\d+);$", ls[k])
        if m and _count(text, m.group(2)) == 3:
            d = next((q for q in range(k - 1, max(-1, k - 6), -1) if FLOAD.match(ls[q]) and
                      FLOAD.match(ls[q]).group(2) == m.group(2)), None)
            if d is not None:
                ls.insert(k, m.group(1) + "_ReadWriteBarrier();")
                done = True
                k += 1
        k += 1
    if not done:
        return None
    t = "\n".join(ls)
    return t if "pragma intrinsic(_ReadWriteBarrier)" in t else \
        'extern "C" void _ReadWriteBarrier();\n#pragma intrinsic(_ReadWriteBarrier)\n' + t


def float_direct(text):
    """`t = *(float*)a; p = p + 12; *(float*)b = t;`: `*(float*)b = *(float*)a;` where the load is, the copy cl writes as
    `fld; fstp` (Spore 01078000)."""
    ls, done, k = text.split("\n"), False, 0
    while k < len(ls):
        m = FLOAD.match(ls[k])
        if m and _count(text, m.group(2)) == 3:
            for q in range(k + 1, min(len(ls), k + 6)):
                w = re.match(r"^%s(\*\(float\*\)\(.*\)) = %s;$" % (m.group(1), m.group(2)), ls[q])
                if w:
                    sets = {x for l in ls[k + 1:q] for x in re.findall(r"^\s+(\w+) = ", l)}
                    if not any(re.search(r"\b%s\b" % x, w.group(1)) for x in sets):
                        ls[k] = "%s%s = %s;" % (m.group(1), w.group(1), m.group(3))
                        del ls[q]
                        done = True
                    break
                if not re.match(r"^%s\w+ = [^;]*;$" % m.group(1), ls[q]):
                    break
        k += 1
    return "\n".join(ls) if done else None


def int_counts(lf):
    """Shifts by cl whose count was computed in all of ecx (`and ecx, 0x1f; shr edx, cl`)."""
    o = _ops(lf)
    sh = [k for k, (m, s) in enumerate(o) if m in ("shl", "shr", "sar") and s.endswith(", cl")]
    for k in sh:
        d = next((q for q in range(k - 1, max(-1, k - 12), -1) if re.match(r"(?:ecx|cl|cx)\b", o[q][1]) and
                  o[q][0] not in ("push", "cmp", "test")), None)
        if d is None or o[d][1].startswith(("cl", "cx")) or o[d][0] in ("movzx", "movsx"):
            return False
    return bool(sh)


def shift_counts(text):
    """`x >> (unsigned char)(t)`: the count an int (`>> (id & 31)`); as a byte it wants a register with a byte part and
    a `movzx` (Spore 00de38b0)."""
    x = re.sub(r"(>>|<<) \(unsigned char\)\((\w+)\)", r"\1 (\2)", text)
    return x if x != text else None


def whole_slots(text, lf):
    """A local whose address is passed on, with nothing named between it and the next one (or the frame's top): the
    object is that big, when the named locals do not fill the frame (Spore 00893170)."""
    sub = next((int(i.op_str.split(", ")[1], 0) for i in lf.ins[:12] if i.mnemonic == "sub" and i.op_str.startswith(
        "esp, ")), 0)
    if not sub and len(lf.ins) > 1 and lf.ins[1].mnemonic == "call" and re.match(r"eax, 0x\w+$", lf.ins[0].op_str):
        sub = int(lf.ins[0].op_str.split(", ")[1], 0)        # (the stack probe's count)
    d = {int(m.group(2)): (m.group(0), int(m.group(3) or 1)) for m in re.finditer(
        r"(?m)^    (int|float|unsigned int) v_l(\d+)(?:\[(\d+)\])?;$", text)}
    if not sub or not d or re.search(r"(?m)^    (?!int |float |unsigned int )[\w ]+ v_\w+", text) or \
            4 * sum(n for _s, n in d.values()) >= sub:
        return None
    done, at = False, sorted(d)
    for k, n in enumerate(at):
        room = (n - (at[k - 1] if k else 0)) // 4
        dec, have = d[n]
        if room <= have or have > 1 and (room > have + 8 or sub < 4096) or not re.search(r"&v_l%d\b" % n, text):
            continue
        ty = dec.split()[0]
        text = text.replace(dec, "    %s v_l%d[%d];" % (ty if ty != "unsigned" else "unsigned int", n, room), 1)
        i = text.index("v_l%d[%d];" % (n, room)) + len("v_l%d[%d];" % (n, room))
        if have == 1:
            text = text[:i] + re.sub(r"\bv_l%d\b" % n, "v_l%d[0]" % n, text[i:])
        done = True
    return text if done else None


def element_ref(text):
    """`t = *(int*)(b + i*4)` read more than once: `int& t = ..` (Spore 00c559e0: `T*& p = v[i]; if (p) p->f();`)."""
    done = False
    for m in list(re.finditer(r"(?m)^(\s+)(t\d+) = \(int\)\((\*\(int\*\)\(\(char\*\)\((?:t\d+|a\d+)\) \+ \(?\(?(?:\(int\))?\(?\w+\)*\*[48](?: [+-] \d+)?\))\);$", text)):
        t = m.group(2)
        if _count(text, t) < 4 or len(re.findall(r"(?m)^\s+%s = " % t, text)) != 1:
            continue
        text = text.replace(m.group(0), "%sint& %s = %s;" % (m.group(1), t, m.group(3)), 1)
        text = re.sub(r"(?m)^    int %s;\n" % t, "", text, count=1)
        done = True
    return text if done else None


def vector_at(text):
    """`b = *(int*)(v + 12); .. *(b + i*4) .. *(b + i*4 - 4)`: the elements through an inline `at(i)` of the vector itself,
    which reads b anew each time (Spore 007afae0: `lea eax, [ecx + ebx*4]; mov eax, [eax]`)."""
    for m in re.finditer(r"(?m)^    (t\d+) = \(int\)\(\*\(int\*\)\(\(char\*\)\((.*)\) \+ (\d+)\)\);\n", text):
        b, own = m.group(1), m.group(2)
        x, rest = text, text[m.end():]
        # b + t1, t1 = i * 4, named apart
        for s_ in re.finditer(r"(?m)^    (t\d+) = \(int\)\(%s \+ (t\d+)\);\n" % b, rest):
            i4 = re.search(r"(?m)^    %s = \(int\)\((\w+) (?:\* \(int\)4|<< \(int\)2)\);\n" % s_.group(2), text)
            if not i4 or _count(text, s_.group(2)) != 3 or _count(text, s_.group(1)) != 3:
                return None
            x = x.replace(i4.group(0), "", 1).replace(s_.group(0), "", 1)
            x = re.sub(r"\*\(int\*\)\(\(char\*\)\(%s\)\)" % s_.group(1),
                       "*(int*)((char*)(%s) + (%s)*4)" % (b, i4.group(1)), x)
            x = re.sub(r"(?m)^    int (?:%s|%s);\n" % (s_.group(1), s_.group(2)), "", x)
        pat = re.compile(r"\*\(int\*\)\(\(char\*\)\(%s\) \+ \((\w+)\)\*4(?: ([+-]) (\d+))?\)" % b)
        n = len(pat.findall(x))
        if n < 2 or _count(x, b) != n + 2:
            continue
        x = x.replace(m.group(0), "", 1)
        x = pat.sub(lambda q: "((il2c_vec*)((char*)(%s) + %s))->at(%s%s)" % (
            own, m.group(3), q.group(1), " %s %d" % (q.group(2), int(q.group(3)) // 4) if q.group(2) else ""), x)
        x = re.sub(r"(?m)^    int %s;\n" % b, "", x, count=1)
        x = re.sub(r"(?m)^(\s+)(t\d+) = \(int\)\((\(\(il2c_vec\*\).*->at\([^()]*\))\);\n((?:\s+t\d+ = .*\n)*?)(\s+FUN_.*\b\2\b.*;)$",
                   lambda q: q.group(4) + re.sub(r"\b%s\b" % q.group(2), lambda _: q.group(3), q.group(5)), x)
        return "struct il2c_vec { int* m; __forceinline int& at(int i) { return m[i]; } };\n" + x
    return None


def step_in_place(text):
    """`b = a - 1;`, a read nowhere after it: `a = a - 1;` (the source's `--a`: cl keeps one register)."""
    done = False
    for m in list(re.finditer(r"(?m)^(\s+)(t\d+) = \(int\)\((t\d+) ([-+] \(int\)\(?-?\d+\)?)\);$", text)):
        if m.group(0) not in text:
            continue
        i = text.index(m.group(0))
        b, a = m.group(2), m.group(3)
        after = text[i + len(m.group(0)):]
        loop = re.search(r"\b(?:do|while|for|goto)\b", text)
        if loop or a == b or _count(after, a) or len(re.findall(r"(?m)^\s+%s = " % b, text)) != 1 or \
                not re.search(r"(?m)^    int %s;\n" % a, text) or not re.search(r"(?m)^    int %s;\n" % b, text):
            continue
        text = re.sub(r"(?m)^    int %s;\n" % b, "", text, count=1)
        text = re.sub(r"\b%s\b" % b, a, text)
        done = True
    return text if done else None


def sums_in_place(lf):
    """`add ebx, eax` with ebx kept over calls, and calls around it: a running sum."""
    o = _ops(lf)
    return any(m in ("add", "or", "and", "sub") and re.match(r"(?:ebx|esi|edi|ebp), e\w\w$", s) and s[:3] != s[-3:] and
               any(m2 == "call" for m2, _s in o[max(0, k - 12):k]) for k, (m, s) in enumerate(o))


def accumulate(text):
    """`b = a + c;`, a (a call's result, a first sum) read nowhere after it: `a = a + c;`, the source's `n += f();`: one
    variable, one register (Spore 00c3e490)."""
    done, ls = False, text.split("\n")
    k = 0
    while k < len(ls):
        m = re.match(r"^(\s+)(t\d+) = \(int\)\((t\d+) ([-+|&]) (\(?(?:\(int\))?\(?\w+\)*)\);$", ls[k])
        if not m or not re.search(r"t\d+|a\d+", m.group(5)):
            k += 1
            continue
        ok = False
        for b, a, c in [(m.group(2), m.group(3), m.group(5))] + ([(m.group(2), m.group(5), m.group(3))] if re.match(
                r"t\d+$", m.group(5)) and m.group(4) != "-" else []):
            d = next((q for q in range(k - 1, -1, -1) if re.match(r"^%s%s = " % (m.group(1), a), ls[q])), None)
            if a == b or d is None or any(l.strip() and len(l) - len(l.lstrip()) < len(m.group(1)) for l in ls[d:k]):
                continue
            src = re.match(r"^\s+%s = (?:\(int\))?\(?(t\d+)\)?;$" % a, ls[d])      # (a's own copy of a call's result)
            call = re.search(r"->\w+\(|\bFUN_", ls[d]) or any(re.match(r"^\s+%s = .*(?:->\w+\(|\bFUN_)" % src.group(1), l)
                                                           for l in ls[max(0, d - 3):d]) if src else \
                re.search(r"->\w+\(|\bFUN_", ls[d]) or re.match(r"^\s+%s = \(int\)\(%s " % (a, a), ls[d]) or any(
                    re.match(r"^\s+%s = \(int\)\(%s [-+|&]" % (a, a), l) for l in ls[:k])
            if not call or any(re.search(r"\b%s\b" % a, l) for l in ls[k + 1:]) or \
                    sum(bool(re.match(r"^\s+%s = " % b, l)) for l in ls) != 1 or "    int %s;" % a not in ls or \
                    "    int %s;" % b not in ls:
                continue
            ls[k] = "%s%s = (int)(%s %s %s);" % (m.group(1), a, a, m.group(4), c)
            ls = [re.sub(r"\b%s\b" % b, a, l) for l in ls if l != "    int %s;" % b]
            done = ok = True
            break
        if not ok:
            k += 1
    return "\n".join(ls) if done else None


def by_value_copy(text):
    """A class passed by value built from three members read off one pointer: copied whole by its own inline copy
    constructor (Spore 00b74c50)."""
    done, ls = set(), text.split("\n")
    ELT = r"\(*\*\((?:int|float)\*\)\(\(char\*\)\(\(?(\w+)\)?\)(?: ([+-]) (\d+))?\)\)*"
    for k, l in enumerate(ls):
        for m in re.finditer(r"\b(il2c_bi_([if]{2,}))\(", l):
            if l.startswith("struct"):
                continue
            at, depth, args, st = m.end(), 1, [], m.end()
            while depth and at < len(l):
                ch = l[at]
                depth += (ch == "(") - (ch == ")")
                if ch == "," and depth == 1 or not depth:
                    args.append(l[st:at].strip())
                    st = at + 1
                at += 1
            pos = []
            for a in args:
                q = re.match(ELT + "$", a)
                if q:
                    pos.append((q.group(1), int((q.group(2) or "") + (q.group(3) or "0"))))
                    continue
                q = re.match(r"^(?:\(\w+\)|\()*(t\d+)\)*$", a)
                d = next((z for z in range(k - 1, max(-1, k - 12), -1) if q and re.match(
                    r"^\s+%s = " % q.group(1), ls[z])), None)
                e = re.match(r"^\s+t\d+ = (?:\((?:int|float)\))?%s;$" % ELT, ls[d]) if d is not None else None
                if not e or _count(text, q.group(1)) != 3:
                    break
                off = int((e.group(2) or "") + (e.group(3) or "0"))
                for z in range(d + 1, k):
                    u = re.match(r"^\s+%s = \(int\)\(%s ([+-]) \(int\)\(?(-?\d+)\)?\);$" % (e.group(1), e.group(1)), ls[z])
                    if u:
                        off -= int(u.group(2)) * (1 if u.group(1) == "+" else -1)
                pos.append((e.group(1), off))
            if len(pos) != len(args) or len({x for x, _o in pos}) != 1 or \
                    [o for _x, o in pos] != [pos[0][1] + 4 * j for j in range(len(pos))]:
                continue
            o = pos[0][1]
            ls[k] = l[:m.start()] + "*(%s*)((char*)(%s)%s)" % (m.group(1), pos[0][0], " %s %d" % (
                "+" if o > 0 else "-", abs(o)) if o else "") + l[at:]
            done.add((m.group(1), len(args)))
            break
    if not done:
        return None
    t = "\n".join(ls)
    for c, n in done:
        t = t.replace("%s(const %s&);" % (c, c), "__forceinline %s(const %s& o) { %s }" % (
            c, c, " ".join("m%d = o.m%d;" % (i, i) for i in range(n))))
    for m in re.finditer(r"(?m)^    (?:int|float) (t\d+);\n", t):
        if len(re.findall(r"(?m)^\s+%s = " % m.group(1), t)) == 1 and _count(t, m.group(1)) == 2:
            t = re.sub(r"(?m)^\s+%s = [^;()]*\*\(.*;\n" % m.group(1), "", t, count=1)
    return t


def short_result(text, lf):
    """`call f; mov ecx, 8000h; test cx, ax`: f returns a short (GetAsyncKeyState) and the test is on it as it is
    (Spore 00847f90); as the low half of an int, cl tests eax."""
    s = [i.mnemonic + " " + i.op_str for i in lf.ins]
    if not any(re.match(r"mov e([a-d]x), 0x[0-9a-f]+$", a) and re.match(r"test %s, ax$" % a[5:7], b) for a, b in zip(s, s[1:])):
        return None
    for m in list(re.finditer(r"(t\d+) = \(unsigned short\)\(\(unsigned short\)\((t\d+)\) & \(unsigned short\)\((t\d+)\)\)(?:;\n +|, )", text)):
        for c, t in ((m.group(2), m.group(3)), (m.group(3), m.group(2))):
            k = re.search(r"\b%s = \(int\)\(\(int\)(-?\d+)\)(?:;\n +|, )" % c, text)
            d = re.search(r"\b%s = \(int\)\((?:[^;]*?\()??\(int (\((?:__stdcall|__cdecl)\*\))" % t, text)
            if k and d and len(re.findall(r"\b%s\b" % t, text)) == 3:
                text = text.replace(m.group(0), "", 1).replace(k.group(0), "", 1)
                text = re.sub(r"(\b%s = \(int\)\((?:[^;]*?\()??\()int (\((?:__stdcall|__cdecl)\*\))" % t, r"\1short \2", text, count=1)
                text = re.sub(r"\b%s (!=|==) \(unsigned short\)0" % m.group(1), r"((short)%s & %s) \1 0" % (t, k.group(1)), text)
                break
    return text


def imports(text, lf):
    """A call through an import's slot (`mov edi, [g]; call edi`) as a call of a dllimport function: cl then makes the
    load itself, after the variables have their registers (Spore 00847f90). Through a variable of the source the pointer
    competes with them."""
    import callees
    decl = {}

    def name(a):
        try:
            return "il2c_imp_" + a if callees.import_name(lf.img, int(a, 16)) else None
        except Exception:
            return None
    cast = r"\(\(((?:\w+ )*?\w+\**) \((__stdcall|__cdecl)\*\)\(([^()]*)\)\)\(+%s\)+(?=\()"
    new = text
    for t, a in re.findall(r"\b(t\d+) = (?:\(int\)|\()*\*\(int\*\)&?g_([0-9a-f]{8})\)*;", text):
        n = name(a)
        if n and len(re.findall(r"\b%s = " % t, text)) == 1:
            new = re.sub(r"(?<=\()(?:\(int\))?%s(?=\))" % t, "*(int*)g_" + a, new) if len(re.findall(cast % t, new)) == len(
                re.findall(r"\b%s\b" % t, new)) - 2 else new
            if len(re.findall(r"\b%s\b" % t, new)) == 2:
                new = re.sub(r"(?m)^    [\w ]+\*? %s;\n" % t, "", new)
                new = re.sub(r"(?:^ +|(?<=[(, ]))%s = (?:\(int\)|\()*\*\(int\*\)&?g_[0-9a-f]{8}\)*(?:;\n|, )" % t, "", new, flags=re.M)

    def sub(m):
        n = name(m.group(4))
        if not n:
            return m.group(0)
        d = 'extern "C" __declspec(dllimport) %s %s %s(%s);\n' % (m.group(1), m.group(2), n, m.group(3))
        if decl.setdefault(n, d) != d:
            return m.group(0)
        return n
    new = re.sub(cast % r"(?:\(int\)|\()*\*\(int\*\)&?g_([0-9a-f]{8})", sub, new)
    if not decl:
        return None
    k = 1 + new.index("\n") if new.startswith("/*C*/") else 0
    return new[:k] + "".join(decl.values()) + new[k:]


FLD = r"\*\((?:int|unsigned int|float)\*\)\(\(char\*\)\((t\d+)\)(?: \+ (\d+))?\)"


def stored_calls(text):
    """`t = p[0]; p[2] = a; b = f(t); u = p[0]; p[3] = b;`: `p[3] = f(p[0]);`, a call with its argument read and its result
    stored in place. The loads and stores between (of other fields) are cl's own schedule (Spore 0091b350)."""
    ls, n = text.split("\n"), 0
    cnt = lambda t: sum(len(re.findall(r"\b%s\b" % t, l)) for l in ls if not re.match(r"^    [\w ]+\*? \w+;$", l))
    k = 0
    while k < len(ls):
        m = re.match(r"^(\s+)(t\d+) = (?:\(int\)|\()*%s\)*;$" % FLD, ls[k])
        if m and cnt(m.group(2)) == 2:
            for q in range(k + 1, min(k + 4, len(ls))):
                if re.search(r"\b%s\b" % m.group(2), ls[q]):
                    if re.search(r"\w\(.*\(unsigned int\)\(%s\)" % m.group(2), ls[q]) and ls[q].startswith(m.group(1)):
                        ls[q] = re.sub(r"\(unsigned int\)\(%s\)" % m.group(2), lambda _: "(unsigned int)(%s)" % ls[k].split(
                            " = ", 1)[1][:-1], ls[q], count=1)
                        del ls[k]
                        n, k = n + 1, k - 1
                    break
                s = re.match(r"^\s+%s = [()\w ]*;$" % FLD, ls[q])
                if not s or s.group(1) != m.group(3) or (s.group(2) or "0") == (m.group(4) or "0"):
                    break
        k += 1
    k = 0
    while k < len(ls):
        m = re.match(r"^(\s+)(t\d+) = (.*\w\(.*\).*);$", ls[k])
        if m and re.search(r"(?:FUN_\w+|il2c_imp_\w+)\(", m.group(3)):
            for q in range(k + 1, min(k + 3, len(ls))):
                s = re.match(r"^(\s+%s = )(?:\(int\)|\()*%s\)*;$" % (FLD, m.group(2)), ls[q])
                if s:
                    rest = "\n".join(ls[q + 1:])
                    d = re.search(r"\b%s\b( = )?" % m.group(2), rest)
                    if not d or d.group(1):
                        ls[k] = s.group(1) + m.group(3) + ";"
                        del ls[q]
                        n += 1
                    break
                l = re.match(r"^\s+(t\d+) = (?:\(int\)|\()*%s\)*;$" % FLD, ls[q])
                if not l:
                    break
        k += 1
    return "\n".join(ls) if n > 1 else None


def own_params(text, va):
    """`t = a4;` with t changed later and a4 not read again: the source changed the parameter itself (`++start`), so there is
    one variable, not two (Spore 008dd820)."""
    p = _fnparts(text, va)
    if not p:
        return None
    head, sig, body = p
    pars = set(re.findall(r"\bint (a\d+)\b", sig))
    n = 0
    for m in list(re.finditer(r"(?m)^    (t\d+) = (?:\(int\)|\()*(a\d+)\)*;\n", body)):
        t, a = m.groups()
        if a not in pars or not re.search(r"(?m)^    int %s;$" % t, body):
            continue
        rest = body[:m.start()] + body[m.end():]
        if re.search(r"\b%s\b" % a, rest) or not re.search(r"\b%s = " % t, body[m.end():]) or "&" + t in body:
            continue
        if re.search(r"\b%s\b" % t, re.sub(r"(?m)^    int %s;$" % t, "", body[:m.start()])):
            continue
        body = re.sub(r"\b%s\b" % t, a, re.sub(r"(?m)^    int %s;\n" % t, "", body.replace(m.group(0), "", 1)))
        pars.discard(a)
        n += 1
    if not n:
        return None
    for m in list(re.finditer(r"(?m)^ +(t\d+) = (\(int\)\(\*\([\w ]+\*\)\(.*\)\));\n(?=(.*\w\(.*;)\n)", body)):
        t = m.group(1)                                       # a value read for the next line's call only: in its argument
        if len(re.findall(r"\b%s\b" % t, body)) == 3 and re.search(r"\w\((?:.*, )?%s[,)]" % t, m.group(3)):
            body = body.replace(m.group(0) + m.group(3), re.sub(r"\b%s\b" % t, lambda _: m.group(2), m.group(3)), 1)
    return head + sig + body


def arm_stores(text, lf):
    """`mov ecx, eax; mov [m], eax; cmp ecx, ..` where two paths meet: each path stored to the member (`m = next;` / `m =
    block;`) and the test reads the member; cl joined the two stores (Spore 00adf390)."""
    s = [(i.mnemonic, i.op_str) for i in lf.ins]
    ok = False
    for a, b, c in zip(s, s[1:], s[2:]):
        for x, y in ((a, b), (b, a)):
            m = re.match(r"(e\w\w), (e\w\w)$", x[1]) if x[0] == y[0] == "mov" else None
            if m and re.match(r"dword ptr \[.*\], %s$" % m.group(2), y[1]) and c[0] in ("cmp", "test") and c[1].startswith(m.group(1)):
                ok = True
    if not ok:
        return None
    n = 0
    for m in list(re.finditer(r"(?m)^( +)(t\d+) = \(int\)\((t\d+)\);\n\1(\*\(int\*\)\(.*?\)) = \(int\)\(\3\);\n", text)):
        ind, y, x, mem = m.groups()
        pre, post = text[:m.start()], text[m.end():]
        a = re.search(r"\n%s    %s = ([^\n]*;)\n%s\}\n$" % (ind, x, ind), pre)
        line = post.split("\n", 1)[0]
        if not a or re.search(r"\b%s\b" % x, post) or len(re.findall(r"\b%s\b" % y, post)) != 1 or not re.search(
                r"\b%s\b" % y, line) or len(re.findall(r"\b%s = " % y, text)) != 1:
            continue
        text = pre[:a.start()] + "\n%s    %s = %s\n%s} else {\n%s    %s = (int)(%s);\n%s}\n" % (
            ind, mem, a.group(1), ind, ind, mem, x, ind) + re.sub(r"\b%s\b" % y, lambda _: "(int)" + mem, post, count=1)
        n += 1
    return text if n else None


def call_args(text, k):
    """[(start, end)] of the arguments of the call whose `(` is at k, and where its `)` is."""
    d, at, out = 0, k + 1, []
    for q in range(k, len(text)):
        c = text[q]
        if c == "(":
            d += 1
        elif c == ")":
            d -= 1
            if not d:
                return out + ([(at, q)] if text[at:q].strip() else []), q
        elif c == "," and d == 1:
            out.append((at, q))
            at = q + 1
        elif c in ";{":
            return None, k
    return None, k


def tag_args(text, lf):
    """`mov byte ptr [esp+x], al; mov edx, [esp+x]; push edx`: a struct of one byte passed by value (the tag EASTL's
    insert takes: false_type, `pair<.., bool>`'s hint), not a byte widened to an int (Spore 00893170, 0082db80)."""
    s = [(i.mnemonic, i.op_str) for i in lf.ins]
    ok = False
    for k, (m, o) in enumerate(s):
        a = re.match(r"byte ptr \[esp \+ (\w+)\], ", o) if m == "mov" else None
        sh = 0
        for m2, o2 in s[k + 1:k + 9] if a else ():
            if m2 == "push":
                sh += 4
            elif m2 == "call" or m2[0] == "j":
                break
            b = re.match(r"e\w\w, dword ptr \[esp \+ (\w+)\]$", o2) if m2 == "mov" else None
            if b and int(b.group(1), 0) - sh == int(a.group(1), 0):
                ok = True
    if not ok:
        return None
    n = 0
    for w in reversed(list(re.finditer(r"(?m)^( +)\*\(unsigned char\*\)&\((\w+)\) = (.*);\n", text))):
        ind, x, e = w.groups()
        post = text[w.end():]
        r = re.search(r"(?m)^ +(t\d+) = \(int\)\((?:\(int\))?\(*%s\)+;\n" % x, post)
        lines = post.split("\n")
        if r and post[:r.start()].count("\n") < 8:
            t = r.group(1)
            if len(re.findall(r"\b%s\b" % t, post)) < 2:
                continue
            post = post[:r.start()] + post[r.end():]
            c = re.search(r"\(unsigned int\)\(+(?:int\)\()?%s\)+(?=[,)])" % t, post)
        else:
            c = re.search(r"\(unsigned int\)\(+(?:\(int\))?\(?%s\)+(?=[,)])" % x, "\n".join(lines[:8]))
        if not c:
            continue
        f = None
        for g in re.finditer(r"\b(FUN_\w+)\(", post[:c.start()]):
            args, end = call_args(post, g.end() - 1)
            for q, (a, b) in enumerate(args or ()):
                if a <= c.start() < b and post[a:b].count("FUN_") == 0:
                    f = (g.group(1), q, a, b, args)
        if not f:
            continue
        name, q, a, b, args = f
        d = re.search(r"\b%s\(((?:[^()]|\([^()]*\))*)\);" % name, text[:w.start()])
        if not d:
            continue
        ty = [z.strip() for z in d.group(1).split(",")]
        if ty == ["..."]:
            ty = ["unsigned int"] * len(args)
        if len(ty) != len(args) or "(" in d.group(1):
            continue
        ty[q] = "il2c_b1"
        v = "tag%d" % n
        post = post[:a] + (" " if q else "") + v + post[b:]
        post = re.sub(r"(?m)^ +\*\(int\*\)&\(%s\) = \(int\)\(%s\);\n" % (x, r.group(1) if r else "t0"), "", post)
        pre, own = text[:d.start(1)] + ", ".join(ty) + text[d.end(1):w.start()], ""
        first = re.search(r"(?m)^( +)\*\(unsigned char\*\)&\(%s\) = (.*);\n" % x, pre)
        close = re.search(r"(?m)^%s\}" % ind[4:], post)
        blk = post[:close.start()] if close and len(ind) > 4 else post
        if re.match(r"a\d+$", x) and "&" + x in blk and re.search(r"(?m)^ +return\b.*\n\Z", blk):
            post = re.sub(r"\b%s\b" % x, "x" + x, blk) + post[len(blk):]      # the result's slot is the parameter's too
            own = "%sint x%s;\n" % (ind, x)
        if first and len(first.group(1)) < len(ind):
            pre = re.sub(r"(?m)^( +)\*\(unsigned char\*\)&\(%s\) = " % x, r"\1%s.b = " % v, pre)
            k = first.start()
            text = pre[:k] + "%sil2c_b1 %s;\n" % (first.group(1), v) + pre[k:] + own + "%s%s.b = %s;\n" % (ind, v, e) + post
        else:
            text = pre + own + "%sil2c_b1 %s;\n%s%s.b = %s;\n" % (ind, v, ind, v, e) + post
        n += 1
        break
    if not n:
        return None
    # (the declaration with the first statement of its block is fine for C++; a later jump over it is not)
    return _ahead(text, "struct il2c_b1 { unsigned char b; };\n") if not re.search(r"\bgoto\b", text) else None


def _ahead(text, what):
    k = 1 + text.index("\n") if text.startswith("/*C*/") else 0
    return text[:k] + what + text[k:]


def tag_split(text):
    """The slots of one iterator variable used for the one that was found and the pair that goes in: the first is compared
    where it is and returned from there, in a scope of its own (`It it = find(k); if (it != end()) return it->second;`)."""
    m = re.search(r"(?m)^    (t\d+) = \(int\)\(+(?:\*\(int\*\)&)?(v_l\d+(?:\[0\])?)\)+;\n    if \(\1 == \(int\)(.*)\) \{\n((?:     .*\n)+)    \}\n"
                  r"    (t\d+) = \(int\)\(\1 \+ \(int\)(\d+)\);\n    return (?:\(\w+\))?\(*\5\)*;\n", text)
    if not m:
        return None
    t, v, end, arm, _r, off = m.groups()
    base = v.split("[")[0]
    c = list(re.finditer(r"(?m)^    .*&%s\b.*\n" % base, text[:m.start()]))
    d = re.search(r"(?m)^    int %s(\[\d+\])?;\n" % base, text)
    if not c or not d or len(re.findall(r"\b%s\b" % base, text[:m.start()])) != 1 + len(c):
        return None
    head, decls = text[:c[0].start()], ""
    for z in re.findall(r"(?m)^    int (v_l\d+(?:\[\d+\])?);\n", head):
        y = z.split("[")[0]
        if re.search(r"\b%s\b" % y, arm):
            decls += "        int %s;\n" % z
        if y == base or re.search(r"\b%s\b" % y, arm) and len(re.findall(r"\b%s\b" % y, head)) == 1:
            head = head.replace("    int %s;\n" % z, "", 1)
    return (head + "    {\n    int %s%s;\n" % (base, d.group(1) or "") + text[c[0].start():m.start()] +
            "    if (%s != %s)\n        return %s + %s;\n    }\n    {\n" % (v, end, v, off) + decls + arm +
            "        return %s + %s;\n    }\n" % (t, off) + text[m.end():])


def tag_scopes(text):
    """The tag read out of the object the same call fills, the only slot of the frame: one object as large as the frame, its
    first byte cleared and passed by value (Spore 00e848c0)."""
    vs = re.findall(r"(?m)^    int (v_l(\d+));\n", text)
    if len(vs) != 1 or int(vs[0][1]) < 8 or text.count("tag0") != 3 or not re.search(r"&%s\)[^;\n]*, tag0\)" % vs[0][0], text):
        return None
    v, n = vs[0][0], int(vs[0][1]) // 4
    if len(re.findall(r"\b%s\b" % v, text)) != 1 + len(re.findall(r"&%s\b" % v, text)):
        return None
    text = text.replace("    int %s;\n" % v, "    int %s[%d];\n" % (v, n), 1)
    text = re.sub(r"(?m)^ +il2c_b1 tag0;\n", "", text).replace("tag0.b = ", "*(unsigned char*)&%s[0] = " % v)
    return text.replace(", tag0)", ", *(il2c_b1*)&%s[0])" % v)


def tag_pair(text):
    """The pair that goes in as one object with a constructor: its fields are stored as the call is set up."""
    m = re.search(r"&(v_l\d+)\)+, tag0\)", text)
    if not m:
        return None
    v = m.group(1)
    at = text.rfind("tag0.b = ", 0, m.start())
    lo = text.rfind("{\n", 0, at)
    blk = text[lo:m.start()]
    w = list(re.finditer(r"(?m)^ +\(?\*\((int|unsigned short)\*\)&%s\[(\d)\]\)? = (.*);\n" % v, blk))
    if len(w) != 2 or sorted(x.group(2) for x in w) != ["0", "1"]:
        return None
    w0, w1 = sorted(w, key=lambda x: x.group(2))
    def val(x):
        r = re.match(r"^(?:\([\w ]+\))?\(?(t\d+)\)*$", x.group(3))
        d = list(re.finditer(r"(?m)^ +%s = (.*);\n" % r.group(1), blk)) if r else []
        return (d[0].group(1), d[0]) if len(d) == 1 else (x.group(3), None)
    (a, da), (b, _) = val(w0), val(w1)
    cut = [x.span() for x in w] + ([da.span()] if da and len(re.findall(r"\b%s\b" % re.match(r" *(\w+)", da.group(0)).group(1), blk)) == 2 else [])
    last = max(x.end() for x in w)
    ind = re.match(r" *", w[-1].group(0)).group(0)
    new, p = "", 0
    for x, y in sorted(cut):
        new += blk[p:x]
        if y == last:
            new += "%sil2c_kv kv(%s, %s);\n" % (ind, a, b)
        p = y
    new += blk[p:]
    text = text[:lo] + new + "&kv" + text[m.start() + 1 + len(v):]
    return _ahead(text, "struct il2c_kv { %s k; int v; il2c_kv(%s a, int b) : k(a), v(b) {} };\n" % (w0.group(1), w0.group(1)))


def pushed_back(text):
    """`v = {a, b}; if (end < cap) { T e = v; p = end++; if (p) *p = e; } else insert(end, &v); rest`: EASTL's push_back of a
    small structure. The words come out of registers again, so the lift stores `a` and `b` twice; cl's extra `mov edx, edi`
    are the copy `e` (Spore 00b86650). The rest behind it is one tail, not one for each way."""
    for v, n in re.findall(r"(?m)^    int (v_l\d+)\[([234])\];$", text):
        n, src, last = int(n), [], 0
        for q in range(n):
            m = re.findall(r"(?m)^    \(\*\(int\*\)&%s\[%d\]\) = (?:\(int\)|\()*(\w+)\)*;\n" % (v, q), text)
            src.append(m[0] if len(m) == 1 else None)
        if None in src:
            continue
        last = max(re.search(r"&%s\[%d\]\) = .*\n" % (v, q), text).end() for q in range(n))
        m = re.compile(r"(?m)(?:^            \*\(int\*\)\(\(char\*\)\(t\d+\)(?: \+ \d+)?\) = (?:\(int\)|\()*\w+\)*;\n){%d}" % n).search(text, last)
        i = re.compile(r"(?m)^    if \(.*\) \{\n").search(text, last)
        if not m or not i or i.end() > m.start():
            continue
        st = re.findall(r"\(char\*\)\((t\d+)\)(?: \+ (\d+))?\) = (?:\(int\)|\()*(\w+)\)*;", m.group(0))
        if len({x[0] for x in st}) != 1 or sorted(int(x[1] or 0) for x in st) != list(range(0, 4 * n, 4)) or any(
                x[2] != src[int(x[1] or 0) // 4] for x in st):
            continue
        t = text[:i.end()] + "        il2c_w%d e0 = *(il2c_w%d*)&%s;\n" % (n, n, v) + text[i.end():m.start()] + \
            "            *(il2c_w%d*)%s = e0;\n" % (n, st[0][0])
        rest = text[m.end():]
        r = re.match(r"((?:            .*\n)*?)            return;\n(?=        \}\n)", rest)
        tail = re.search(r"(?m)^    \}\n((?:    [^\s}].*\n)*?)    return;\n\}\n", rest)
        if r and tail and re.sub(r"(?m)^ +", "", r.group(1)) == re.sub(r"(?m)^ +", "", tail.group(1)):
            rest = rest[r.end():]
        return _ahead(t + rest, "struct il2c_w%d { int w[%d]; };\n" % (n, n))
    return None


def counted_result(text, lf):
    """`mov dword ptr [esp+N], 0` that nothing reads, in a function that returns a class through its first argument: the flag
    "the result is built", so the class has a destructor. The call just before the return on a value the object keeps is
    its constructor's AddRef (Spore 00732fb0)."""
    s = [i.mnemonic + " " + i.op_str for i in lf.ins]
    z = [m.group(1) for m in (re.match(r"mov dword ptr \[esp(?: \+ \w+)?\], (0)$", x) for x in s) if m]
    m = re.search(r"(?m)^    \(\((\w+)\*\)\(+(?:int\)\()?(\w+)\)+->(\w+)\(\);\n    return il2c_R\((.*)\);\n", text)
    c = re.search(r"struct il2c_R \{ (.*?)(il2c_R\(.*\) : .*) \{\} \};", text)
    if len(z) != 1 or not m or not c:
        return None
    args, _e = call_args("(" + m.group(4) + ")", 0)
    vals = [re.sub(r"\(\w+\)|[() ]", "", ("(" + m.group(4) + ")")[a:b]) or re.sub(r"[() ]|\bint\b", "", ("(" + m.group(4) + ")")[a:b])
            for a, b in args or ()]
    if vals.count(m.group(2)) != 1:
        return None
    q = vals.index(m.group(2))
    d = c.group(0).replace("struct il2c_R { ", "struct il2c_R { ~il2c_R(); ", 1)[:-len("{} };")] + "{ ((%s*)m%d)->%s(); } };" % (
        m.group(1), q, m.group(3))
    text = text[:m.start()] + "    return il2c_R(%s);\n" % m.group(4) + text[m.end():]
    return text.replace(c.group(0), d, 1)


def unsigned_floats(text, lf, va):
    """`fild [m]; test r, r; jge; fadd 4294967296.0` at every fild: all the converted values are unsigned. A value put into
    a dead parameter's slot for its fild is cl's own scratch, not a variable; with the parameter used once, as a short, its
    type is that (Spore 0088b100)."""
    s = [i.mnemonic + " " + i.op_str for i in lf.ins]
    f = [k for k, x in enumerate(s) if x.startswith("fild dword ptr [esp")]
    def uns(k):                                              # (other instructions may stand between)
        for q in range(k + 1, min(k + 6, len(s) - 2)):
            if re.match(r"test (e\w\w), \1$", s[q]):
                return any(x.startswith("jge") for x in s[q + 1:q + 4]) and any(x.startswith("fadd dword ptr [0x") for x in s[q + 2:q + 6])
        return False
    if not f or not all(uns(k) for k in f):
        return None
    new = re.sub(r"\(\(int\)\*\(volatile int\*\)&\((\w+)\)\)", r"((unsigned int)(\1))", text)
    for a in set(re.findall(r"(?m)^ +\*\(int\*\)&\((a\d+)\) = \(int\)\(t\d+\);\n", new)):
        w = list(re.finditer(r"(?m)^ +\*\(int\*\)&\(%s\) = \(int\)\((t\d+)\);\n" % a, new))
        tail = new[w[0].start():]
        u = re.findall(r"\(\(unsigned int\)\(%s\)\)" % a, tail)
        if len(re.findall(r"\b%s\b" % a, tail)) != len(u) + len(w):
            continue
        out, t, p = new[:w[0].start()], None, w[0].start()
        for x in w:
            out += re.sub(r"\b%s\b" % a, t, new[p:x.start()]) if t else ""
            t, p = x.group(1), x.end()
        new = out + re.sub(r"\b%s\b" % a, t, new[p:])
        q = _fnparts(new, va)
        if q and len(re.findall(r"\b%s\b" % a, q[2])) == 1 and "(unsigned short)((unsigned short)(%s))" % a in q[2]:
            new = q[0] + re.sub(r"\bint %s\b" % a, "unsigned short " + a, q[1]) + q[2]
    return new if new != text else None


def record_copy(text):
    """Three words or more copied one after the other between two objects: `*a = *b;` of a structure, also where the first
    is a value just stored into b (Spore 0088b100)."""
    W = r"\*\(int\*\)\(\(char\*\)\((%s)\)(?: \+ (\d+))?\)"
    one = re.compile(r"(?m)^( +)" + W % r"t\d+|\(int\)\(a\d+\)" + r" = (?:\(int\)|\()*" + W % r"t\d+|\(int\)\(a\d+\)" + r"\)*;\n")
    p, out, n, big = 0, "", 0, set()
    while True:
        m = one.search(text, p)
        if not m:
            break
        run, q = [m], m.end()
        while True:
            x = one.match(text, q)
            if not x or (x.group(1), x.group(2), x.group(4)) != (m.group(1), m.group(2), m.group(4)) or int(
                    x.group(3) or 0) != int(run[-1].group(3) or 0) + 4 or int(x.group(5) or 0) != int(run[-1].group(5) or 0) + 4:
                break
            run.append(x)
            q = x.end()
        d, e = int(m.group(3) or 0), int(m.group(5) or 0)
        lo, k = m.start(), len(run)
        if d == e == 4:
            f = re.search(r"(?m)^ +" + W % re.escape(m.group(2)) + r" = (?:\(int\)|\()*(t\d+)\)*;\n\Z", text[p:lo])
            if f and not f.group(2):
                t = f.group(3)
                c = re.findall(r"\b%s = (?:\(int\)|\()*(t\d+)\)*;" % t, text)
                if re.search(W % re.escape(m.group(4)) + r" = (?:\(int\)|\()*(?:%s)\)*;\n" % "|".join([t] + c), text[:lo]):
                    lo, k, d, e = p + f.start(), k + 1, 0, 0
        if k >= 3 and m.group(2) != m.group(4) and not d and not e:
            out += text[p:lo] + "%s*(il2c_r%d*)%s = *(il2c_r%d*)%s;\n" % (m.group(1), k, m.group(2), k, m.group(4))
            big.add(k)
        else:
            out += text[p:q]
        p = q
    if not big:
        return None
    return _ahead(out + text[p:], "".join("struct il2c_r%d { int w[%d]; };\n" % (k, k) for k in sorted(big)))


ANYNUM = r"(?:\(int\)|\()*(-?\d+)\)*"


def count_up(text):
    """`if (n > 0) do { .. n = n - 1; } while (n != 0);`: `for (int i = 0; i < n; ++i)`. cl turns a counter nobody reads
    around, and only then, after the registers' order is settled by the source's i and n (Spore 00a89680). What goes with
    it: a zero the code keeps in a register for a test and a later variable is a literal and that variable's own start."""
    n = 0
    for m in reversed(list(re.finditer(r"(?m)^( *)    (t\d+) = \(int\)\(\2 - \(int\)1\);\n\1\} while \(\2 != (?:\(int\))?\(*0\)*\);\n", text))):
        ind, v = m.group(1), m.group(2)
        do = text.rfind("\n%sdo {\n" % ind, 0, m.start())
        if do < 0 or len(ind) < 8:
            continue
        g = list(re.finditer(r"(?m)^%sif \((?:\(int\))?\(*%s\)* > (\S+?)\) \{\n" % (ind[4:], v), text[:do + 1]))
        if not g or re.search(r"(?m)^%s\S" % ind[4:], text[g[-1].end():do + 1]):
            continue
        g = g[-1]
        z = re.sub(r"\(int\)|[()]", "", g.group(1))
        if re.search(r"\b%s\b" % v, text[do:m.start()]) or not (z == "0" or re.match(r"t\d+$", z)):
            continue
        if re.search(r"\b%s\b" % v, re.sub(r"(?s)\b%s = .*" % v, "", text[m.end():])):
            continue
        head, pre, body, post = text[:g.start()], text[g.end():do + 1], text[do + 1 + len(ind) + 5:m.start()], text[m.end():]
        if z != "0":                                         # the shared zero
            d = [x for x in re.finditer(r"(?m)^    %s = %s;\n" % (z, ANYNUM), head)]
            if not d or d[-1].group(1) != "0" or re.search(r"\b%s = " % z, head[d[-1].end():]):
                continue
            rest = re.sub(r"\b%s\b" % z, "0", head[d[-1].end():])
            s0 = re.search(r"(?m)^    (v_l\d+) = (?:\(int\)|\()*0\)*;\n", rest)
            head = head[:d[-1].start()]
            if s0 and not re.search(r"\b%s\b" % s0.group(1), rest[:s0.start()] + re.sub(r"(?m)^    int .*\n", "", head)):
                rest = rest[:s0.start()] + rest[s0.end():]
                f = re.search(r"(?m)^    (?!(?:\w+ )+\*?\w+(?:\[\d+\])?;)\S", head[head.rfind("\n{\n"):])
                at = head.rfind("\n{\n") + f.start() if f else len(head)
                head = head[:at] + "    %s = 0;\n" % s0.group(1) + head[at:]
            head += rest + "%s%s = 0;\n" % (ind[4:], z)
        i = "i_%d" % n
        if pre.strip():
            text = head + "%sif (%s > 0) {\n" % (ind[4:], v) + pre + "%sfor (int %s = 0; %s < %s; ++%s) {\n" % (
                ind, i, i, v, i) + body + ind + "}\n" + post
        else:
            text = head + "%sfor (int %s = 0; %s < %s; ++%s) {{\n" % (ind[4:], i, i, v, i) + body + ind + "}\n" + post
        n += 1
    if not n:
        return None
    for _ in range(6):                                       # `lea ecx, [eax - 4]` of a 5: the source's own literal 1
        for v, c in re.findall(r"(?m)^ +(t\d+) = %s;$" % ANYNUM, text):
            u = r"(?m)^( +t\d+ = \(int\)\()%s \+ \(int\)\((-\d+)\)\);$" % v
            if len(re.findall(r"\b%s = " % v, text)) == 1 and re.search(u, text):
                text = re.sub(u, lambda m: "%s(int)%d);" % (m.group(1), int(c) + int(m.group(2))), text)
                text = re.sub(r"(?m)^ +%s = .*\n" % v, "", text)
                text = re.sub(r"(?m)^(?! +int t\d+;).*$", lambda m: re.sub(r"\b%s\b" % v, "(int)%s" % c, m.group(0)), text)
                for w, e in re.findall(r"(?m)^ +(t\d+) = \(int\)\(\(int\)(-?\d+)\);$", text):
                    if len(re.findall(r"\b%s = " % w, text)) == 1:
                        text = re.sub(r"(?m)^ +%s = .*\n" % w, "", text)
                        text = re.sub(r"(?m)^(?! +int t\d+;).*$", lambda m: re.sub(r"\b%s\b" % w, "(int)%s" % e, m.group(0)), text)
                break
        else:
            break
    return text


def two_word_key(text):
    """`a = p[0]; b = p[1]; c = a; c & b`: an id of two words whose second word the class's constructor cleared first; the
    dead store leaves the order of the loads and of the `&` behind (Spore 00a89680)."""
    n = 0

    def one(m):
        nonlocal n
        if not re.search(r"\b%s\b" % m.group(6), text[m.end():].split(";", 1)[0]):
            return m.group(0)
        n += 1
        return "%s%s = 0; %s = %s;\n%s%s = %s;\n%s%s = (int)(%s);\n" % (
            m.group(1), m.group(4), m.group(2), m.group(3), m.group(1), m.group(4), m.group(5), m.group(1), m.group(6), m.group(2))
    new = re.sub(r"(?m)^( +)(t\d+) = (\(int\)\(\*\(int\*\).*);\n\1(t\d+) = (\(int\)\(\*\(int\*\).*);\n\1(t\d+) = \(int\)\(\2\);\n"
                 r"(?=\1t\d+ = \(int\)\(\6 & \4\);)", one, text)
    return new if n else None


def flag_argument(text, lf):
    """`shr eax, 8; and al, 1; jne; ..; push eax`: one bit of a word, tested and passed as a byte (no `movzx`): the callee's
    parameter is a byte, and the source wrote the bit out at each place (an accessor; Spore 00a89680)."""
    s = [(i.mnemonic, i.op_str) for i in lf.ins]
    ok = False
    for k, (m, o) in enumerate(s):
        a = re.match(r"([abcd])l, 1$", o) if m == "and" else None
        for m2, o2 in s[k + 1:k + 16] if a else ():
            if m2 == "call" or o2.startswith("e%sx," % a.group(1)):
                break
            if m2 == "push" and o2 == "e%sx" % a.group(1):
                ok = True
    if not ok:
        return None
    n = 0
    for m in list(re.finditer(r"(?m)^ +(t\d+) = \(int\)\((\*\(int\*\)\(.*\))\);\n +(t\d+) = \(int\)\(\1\);\n +(t\d+) = \(int\)\("
                              r"\(unsigned int\)\(\3\) >> \(int\)(\d+)\);\n +(t\d+) = \(unsigned char\)\(\(unsigned char\)\(\4\) & "
                              r"\(unsigned char\)1\);\n", text)):
        w, load, _c, _h, sh, b = m.groups()
        bit = lambda x: "(unsigned char)(((unsigned int)(%s) >> %s) & 1)" % (load, x)
        rest = text[text.index(m.group(0)) + len(m.group(0)):]
        c = re.search(r"\b(FUN_\w+)\(([^;\n]*)\(unsigned int\)\(\(int\)\(%s\)\)" % b, rest)
        d = re.search(r"\b%s\(\.\.\.\);" % c.group(1), text) if c else None
        if not d:
            continue
        args, _e = call_args(rest, c.end(1))
        q = next((q for q, (x, y) in enumerate(args or ()) if x <= c.end() - 2 < y), None)
        if q is None:
            continue
        ty = ["unsigned int"] * len(args)
        ty[q] = "unsigned char"
        rest = re.sub(r"\(unsigned int\)\(\(int\)\(%s\)\)" % b, lambda _: bit(sh), rest)
        rest = re.sub(r"\(t\d+ = \(int\)\(\(unsigned int\)\(%s\) >> \(int\)(\d+)\), (t\d+) = \(unsigned char\)\(\(unsigned char\)\(t\d+\) & "
                      r"\(unsigned char\)1\), \2 != \(unsigned char\)0\)" % w, lambda x: bit(x.group(1)), rest)
        rest = re.sub(r"\b%s != \(unsigned char\)0" % b, lambda _: bit(sh), rest)
        if re.search(r"\b(?:%s|%s)\b" % (b, w), rest):
            continue
        text = text[:text.index(m.group(0))] + rest
        text = text.replace(d.group(0), "%s(%s);" % (c.group(1), ", ".join(ty)), 1)
        n += 1
    return text if n else None


def member_first(text, lf):
    """`push ecx` for one local, although a parameter's slot is free later on: the local was set while the parameter was
    still to be read, so the member's load stood before the parameter's (`int n = mnCount; key->a`; cl swapped the two
    loads). Spore 00b51c20."""
    if not lf.ins or lf.ins[0].mnemonic != "push" or lf.ins[0].op_str != "ecx":
        return None
    m = re.search(r"(?m)((?:^    t\d+ = \(int\)\(\*\(int\*\)\(\(char\*\)\(\(int\)\(a\d+\)\).*;\n)+)"
                  r"(    (t\d+) = \(int\)\(\(int\)\(self\)\);)( int& (\w+) = \3;)?\n(    t\d+ = \(int\)\(\*\(int\*\)\(\(char\*\)\((\w+)\).*;\n)", text)
    if not m or m.group(7) not in (m.group(3), m.group(5)):
        return None
    text = text[:m.start()] + m.group(2) + "\n" + m.group(6) + m.group(1) + text[m.end():]
    return re.sub(r"\b%s\b" % m.group(5), m.group(3), text) if m.group(5) else text


def read_then_write(text, lf):
    """A vector passed by value whose floats are all loaded before the first is stored in the argument area: its copy
    constructor reads `o.x, o.y, o.z` into locals first (Spore 00d9efa0)."""
    s = [i.mnemonic + " " + i.op_str for i in lf.ins]
    ok = False
    for k, x in enumerate(s):
        m = re.match(r"movss dword ptr \[(e\w\w)\], (xmm\d)$", x)
        if not m:
            continue
        st = [re.match(r"movss dword ptr \[%s \+ [48]\], (xmm\d)$" % m.group(1), y) for y in s[k + 1:k + 8]]
        regs = [m.group(2)] + [y.group(1) for y in st if y]
        ok |= len(regs) >= 3 and len(set(regs[:3])) == 3
    if not ok:
        return None
    d = re.search(r"struct il2c_bi_fff \{ .*? __forceinline il2c_bi_fff\(float p0, float p1, float p2\) (\{.*?\}) .*\};", text)
    if not d:
        return None
    u = re.findall(r"il2c_bi_fff\((a\d+), (a\d+), (a\d+)\)", text)
    if len(u) == 1 and "float %s, float %s, float %s" % u[0] in text and all(
            len(re.findall(r"\b%s\b" % z, text)) == 2 for z in u[0]):
        # the function's own parameter passed on: that class itself, with the copy constructor written out
        return text.replace("il2c_bi_fff(%s, %s, %s)" % u[0], u[0][0]).replace(
            "float %s, float %s, float %s" % u[0], "il2c_bi_fff " + u[0][0]).replace(
            "il2c_bi_fff(const il2c_bi_fff&);",
            "il2c_bi_fff(const il2c_bi_fff& o) { float a = o.m0, b = o.m1, c = o.m2; m0 = a; m1 = b; m2 = c; }")
    new = d.group(0).replace("(float p0, float p1, float p2)", "(const float& p0, const float& p1, const float& p2)").replace(
        d.group(1), "{ float a = p0, b = p1, c = p2; m0 = a; m1 = b; m2 = c; }")
    return text.replace(d.group(0), new, 1)


def walk_down(text):
    """`p = last - 4; d = 4 - first; do { .. *p ..; p = p - 4; n = (d + p) >> 2; } while (n > k);`:
    `for (; last - first > k; --last) { .. last[-1] .. }` (heap sort's loop; Spore 00d9efa0)."""
    m = re.search(
        r"(?m)^    (t\d+) = \(int\)\(\(int\)\((a\d+)\)\);\n    (t\d+) = \(int\)\(\1 - \(int\)\((a\d+)\)\);\n"
        r"    (t\d+) = \(int\)\(\3 >> \(int\)(\d)\);\n    if \(\5 > \(int\)(\d+)\) \{\n"
        r"        (t\d+) = \(int\)\(\(int\)(\d+)\);\n        (t\d+) = \(int\)\(\(int\)\(\2\) \+ \(int\)\(-\9\)\);\n"
        r"        (t\d+) = \(int\)\(\8 - \(int\)\(\4\)\);\n        do \{\n((?:            .*\n)+)"
        r"            \10 = \(int\)\(\10 - \(int\)\9\);\n            (t\d+) = \(int\)\(\11 \+ \10\);\n"
        r"            (t\d+) = \(int\)\(\13 >> \(int\)\6\);\n            \5 = \(int\)\(\14\);\n"
        r"        \} while \(\14 > \(int\)\7\);\n    \}\n", text)
    if not m or 1 << int(m.group(6)) != int(m.group(9)) or re.search(r"\b%s\b" % m.group(2), m.group(12)):
        return None
    last, first, sh, k, sz = m.group(2), m.group(4), m.group(6), m.group(7), m.group(9)
    ty = {"4": "int", "2": "short", "1": "char"}.get(sz)
    if not ty:
        return None
    n = "((%s*)%s - (%s*)%s)" % (ty, last, ty, first)
    body = re.sub(r"\b%s\b" % m.group(10), "(%s - %s)" % (last, sz), m.group(12))
    body = re.sub(r"\b%s\b" % m.group(5), lambda _: n, body)
    for t, e in re.findall(r"(?m)^            (t\d+) = (.*);$", body):
        if n in e and len(re.findall(r"\b%s\b" % t, body)) == 2 and len(re.findall(r"\b%s = " % t, text)) == 1:
            body = re.sub(r"(?m)^            %s = .*\n" % t, "", body)
            body = re.sub(r"\b%s\b" % t, lambda _: e, body)
    return text[:m.start()] + "    for (; %s > %s; %s -= %s) {{\n" % (n, k, last, sz) + body + "    }}\n" + text[m.end():]


def call_in_args(text):
    """`t = f(); p->m(t, 0);` as `p->m(f(), 0);`: cl reads the vptr of `*p` before it calls f (`mov edi, [esi-80h]; ..; call
    [f]; ..; mov eax, [edi+4]`), which a variable for f's result forbids (Spore 0094e650)."""
    n = 0

    def one(m):
        nonlocal n
        t = m.group(1)
        if len(re.findall(r"\b%s\b" % t, text)) != 3:
            return m.group(0)
        n += 1
        return re.sub(r"\b%s\b" % t, lambda _: m.group(2), m.group(3), count=1)
    new = re.sub(r"(?m)^ +(t\d+) = (\(int\)(?:il2c_imp|FUN)_\w+\(\));\n(?= +\(\(il2c_vc\d+\*\).*->s\d+\(\(int\)\(\1\)|"
                 r" +\(\(il2c_vc\d+\*\).*->s\d+\([^;\n]*\b\1\b)(.*\n)", one, text)
    if not n:
        return None
    ls, k = new.split("\n"), 0                                # an import's arguments where they are passed
    while k < len(ls):
        if "il2c_imp_" in ls[k]:
            for t in re.findall(r"\(unsigned int\)\((t\d+)\)", ls[k]):
                for q in range(k - 1, max(k - 6, 0), -1):
                    d = re.match(r"^ +%s = (.*);$" % t, ls[q])
                    if d:
                        if len(re.findall(r"\b%s\b" % t, "\n".join(ls))) == 3 and "(*(" not in "".join(
                                x.split(" = ")[0] for x in ls[q + 1:k]) and not re.search(r"\w\(\(*unsigned", d.group(1)):
                            ls[k] = re.sub(r"\(unsigned int\)\(%s\)" % t, lambda _: "(unsigned int)" + d.group(1), ls[k])
                            del ls[q]
                            k -= 1
                        break
                    if not re.match(r"^ +\w+ = ", ls[q]) or "FUN_" in ls[q] or "il2c_imp_" in ls[q]:
                        break
        k += 1
    return "\n".join(ls)


_LD = r"\(float\)\*\(float\*\)\(\(char\*\)\((?:t\d+|\(int\)\(\w+\))\)(?: \+ (\d+))?\)"
_PR = r"\(" + _LD + r" \* " + _LD + r"\)"


def sum_in_order(text):
    """`z*z + (y*y + x*x)` as `x*x + y*y + z*z`: /fp:fast evaluates the sum its own way round, the source has the members in
    order, and no parentheses (cl keeps a float expression's own grouping). Spore 010187c0."""
    n = 0
    P = re.sub(r"\((\\d\+)\)", r"\1", _LD)
    P = r"(?:\(%s \* %s\)|%s \* %s)" % ((P,) * 4)

    def one(m):
        nonlocal n
        ps = list(re.finditer(_LD + r" \* " + _LD, m.group(0)))
        if len(ps) != 3 or len({x.group(1) for x in ps}) != 3:
            return m.group(0)
        new = " + ".join(x.group(0) for x in sorted(ps, key=lambda x: int(x.group(1) or 0)))
        if text[m.start() - 1] != "(" or text[m.end()] != ")":
            new = "(" + new + ")"
        n += new != m.group(0)
        return new
    new = re.sub(r"\(%s \+ \(%s \+ %s\)\)|\(\(%s \+ %s\) \+ %s\)|%s \+ \(%s \+ %s\)|(?<=\()%s \+ %s \+ %s(?=\))" % ((P,) * 12),
                 one, text)
    return new if n else None


def one_counter(text):
    """`i = i + 1; o = o + 12;` side by side in a loop, o only an offset: cl's own product `i * 12`. One counter, stepped at
    the end; what was read after the step is moved back to it (Spore 009dc760)."""
    for m in re.finditer(r"(?m)^( +)do \{\n((?:\1    .*\n)+)\1\} while \((.*)\);\n", text):
        ind, body, test = m.groups()
        st = {a: int(b) for a, b in re.findall(r"(?m)^%s    (t\d+) = \(int\)\(\1 \+ \(int\)(\d+)\);$"% ind, body)}
        for i in [a for a, b in st.items() if b == 1]:
            for o in [a for a, b in st.items() if b > 1]:
                i0 = re.findall(r"(?m)^ +%s = \(int\)\(\(int\)0\);\n" % i, text[:m.start()])
                o0 = re.findall(r"(?m)^ +%s = \(int\)\(\(int\)0\);\n" % o, text[:m.start()])
                if len(i0) != 1 or len(o0) != 1 or re.search(r"\b%s\b" % o, text[m.end():] + test):
                    continue
                ls = body.split("\n")[:-1]
                ki = next(k for k, l in enumerate(ls) if re.match(r"^ +%s = \(int\)\(%s \+" % (i, i), l))
                ko = next(k for k, l in enumerate(ls) if re.match(r"^ +%s = \(int\)\(%s \+" % (o, o), l))
                if len(re.findall(r"\b%s = " % i, body)) != 1 or len(re.findall(r"\b%s = " % o, body)) != 1:
                    continue
                out = []
                for k, l in enumerate(ls):
                    if k in (ki, ko):
                        continue
                    if k > ko and re.search(r"\b%s\b" % o, l):
                        out = None
                        break
                    if k > ki:
                        l = re.sub(r"\(%s\)\*(\d+)(?: \+ (\d+))?" % i,
                                   lambda x: "(@I)*%s + %d" % (x.group(1), int(x.group(2) or 0) + int(x.group(1))), l)
                        if re.search(r"\b%s\b" % i, l):
                            out = None
                            break
                        l = l.replace("@I", i)
                    out.append(re.sub(r"\b%s\b" % o, "(%s*%d)" % (i, st[o]), l))
                if out is None:
                    continue
                pre = text[:m.start()].replace(o0[0], "", 1)
                arr = _as_arrays(pre, ind, i, st[o], out, test, text[m.end():])
                if arr:
                    return arr
                return pre + "%sdo {\n" % ind + "\n".join(out + ["%s    %s = (int)(%s + (int)1);" % (ind, i, i)]) + \
                    "\n%s} while (%s);\n" % (ind, test) + text[m.end():]
    return None


def _as_arrays(pre, ind, i, step, ls, test, post):
    """one_counter's loop as a source has it: `T* d = p->data; for (i = 0; i < n; ++i) { s = q->data + i * 3; d[i * 2] = .. }`,
    the element's address once, the array's start in a pointer before the loop."""
    g = re.search(r"(?m)^%sif \((.*)\) \{\n\Z" % ind[4:], pre)
    i0 = re.search(r"(?m)^ +%s = \(int\)\(\(int\)0\);\n" % i, pre)
    if not g or len(ind) < 8 or not i0 or not post.startswith(ind[4:] + "}\n"):
        return None
    body = "\n".join(ls) + "\n"
    m = re.search(r"(?m)^( +)(t\d+) = (.*);\n +(t\d+) = \(int\)\(\2 \+ \(%s\*%d\)\);\n" % (i, step), body)
    if m:
        a, b = m.group(2), m.group(4)
        body = body.replace(m.group(0), "%s%s = %s + %s*%d;\n" % (m.group(1), a, m.group(3), i, step), 1)
        body = re.sub(r"\(%s\) \+ \(%s\*%d\)" % (a, i, step), "(%s)" % a, body)
        if re.search(r"\(%s\)\)" % a, body) and len(re.findall(r"\b%s\b" % a, body)) < 2:
            return None
        body = re.sub(r"\b%s\b" % b, a, body)
        if b == i:
            return None
    el = r"\*\((float|int|unsigned int)\*\)\(\(char\*\)\((\(int\)\(a\d+\)|t\d+)\) \+ \(%s\)\*(\d+)(?: \+ (\d+))?\)" % i
    hit, decl = {}, ""
    for x in re.finditer(el, body):
        hit.setdefault((x.group(1), x.group(2), int(x.group(3))), []).append(int(x.group(4) or 0))
    for q, ((ty, base, k), off) in enumerate(hit.items()):
        if k % 4 or k < 4 or re.search(r"\b%s = " % re.sub(r"\W|int", "", base), body):
            return None
        lo = min(off)
        decl += "%s%s* arr%d = (%s*)((char*)(%s) + %d);\n" % (ind[4:], ty, q, ty, base, lo)
        body = re.sub(el, lambda x: x.group(0) if (x.group(1), x.group(2), int(x.group(3))) != (ty, base, k) else
                      "arr%d[%s*%d + %d]" % (q, i, k // 4, (int(x.group(4) or 0) - lo) // 4), body)
    pre = pre[:g.start()].replace(i0.group(0), "", 1)
    return pre + decl + "%sfor (%s = 0; %s; ++%s) {{\n" % (ind[4:], i, test, i) + body + ind[4:] + "}}\n" + post[len(ind[4:]) + 2:]


def spilled_after_store(lf):
    """`lea r, [a+k]; mov [m], x; mov [esp+n], r; jmp`: the value kept in a slot is assigned after the store."""
    s = [i.mnemonic + " " + i.op_str for i in lf.ins]
    for k, x in enumerate(s[:-3]):
        m = re.match(r"lea (e\w\w), \[e", x)
        if m and s[k + 3].startswith("jmp") and re.match(r"mov dword ptr \[(?!esp)e\w\w[^,]*\], e", s[k + 1]) and \
                re.match(r"mov dword ptr \[esp \+ \w+\], %s$" % m.group(1), s[k + 2]):
            return True
    return False


def store_first(text):
    """The arm's `t = a + k; *p = v;` with the store first (Spore 009049e0)."""
    new = re.sub(r"(?m)^( +t\d+ = \(int\)\(t\d+ \+ \(int\)\d+\);\n)( +\*\(int\*\)\(\(char\*\)\(t\d+\)\) = \(int\)\(t\d+\);\n)(?= +\} else \{)",
                 lambda m: m.group(0) if re.search(r"\b%s\b" % re.search(r"t\d+", m.group(1)).group(0), m.group(2)) else
                 m.group(2) + m.group(1), text)
    return new if new != text else None


def class_args(lf):
    """(sizes, constants): structures copied through a pointer to the argument area (`sub esp, 0ch; mov eax, esp; ..`), and
    constants loaded in a register used only to be pushed (`mov ecx, K; push 1; push ecx`): one-word classes by value."""
    s = [i.mnemonic + " " + i.op_str for i in lf.ins]
    size, const = set(), set()
    for k, x in enumerate(s):
        m = re.match(r"sub esp, (0x[0-9a-f]+|\d+)$", x)
        if m and k > 6 and any(re.match(r"mov e\w\w, esp$", y) for y in s[k + 1:k + 4]):
            size.add(int(m.group(1), 0))
        m = re.match(r"mov (e\w\w), (0x[0-9a-f]+|\d+)$", x)
        if not m:
            continue
        r, pushed = m.group(1), False
        for y in s[k + 1:k + 8]:
            if y == "push " + r and not pushed:
                pushed = True
            elif y.startswith("call"):
                if pushed and r in ("eax", "ecx", "edx"):
                    const.add(int(m.group(2), 0))
                break
            elif re.search(r"\b%s\b" % r, y):
                if pushed and re.match(r"(?:mov|lea) %s, (?!.*\b%s\b)" % (r, r), y):
                    const.add(int(m.group(2), 0))
                break
            elif y[0] == "j" or y.startswith("ret"):
                break
    return size, const


def _calls(text, f):
    """(start, end, [args]) of every call of f in the text."""
    out = []
    for m in re.finditer(r"(?:->|(?<![\w:>]))%s\(" % f, text):
        a, d, k, b = [], 1, m.end(), m.end()
        while k < len(text) and d:
            c = text[k]
            d += (c == "(") - (c == ")")
            if (c == "," and d == 1) or not d:
                a.append(text[b:k].strip())
                b = k + 1
            k += 1
        out.append((m.end(), k - 1, a))
    return out


def by_value_args(text, lf):
    """class_args' structures and one-word classes written as such (Spore 00ba5650)."""
    size, const = class_args(lf)
    if not size and not const:
        return None
    t0 = text
    val = lambda e: re.sub(r"^\(unsigned int\)|^\(int\)", "", e)

    def strip(e):
        e = e.strip()
        while True:
            x = re.sub(r"^\((?:unsigned )?int\)(?=[(*t\d-])", "", e)
            if x.startswith("(") and x.endswith(")"):
                d, ok = 0, True
                for q, c in enumerate(x):
                    d += (c == "(") - (c == ")")
                    if not d and q < len(x) - 1:
                        ok = False
                        break
                if ok:
                    x = x[1:-1]
            if x == e:
                return e
            e = x.strip()
    defs = {}
    for t, e in re.findall(r"(?m)^ +(t\d+) = (.*);$", text):
        defs.setdefault(t, []).append(e)
    known = lambda a: strip(defs[strip(a)][0]) if len(defs.get(strip(a), ())) == 1 else strip(a)
    head = ""
    for f in dict.fromkeys(re.findall(r"\b(FUN_[0-9a-f]{8})\((?=\(unsigned int\))", text)):
        d = re.search(r"(?m)^(.*\b%s\()(unsigned int(?:, unsigned int)*)(\).*;.*)$" % f, text)
        cs = [c for c in _calls(text, f) if d and not d.start() <= c[0] <= d.end()]
        n = d.group(2).count(",") + 1 if d else 0
        if not cs or any(len(c[2]) != n for c in cs):
            continue
        kinds = ["unsigned int"] * n
        ld = r"^\*\(int\*\)\(\(char\*\)\((.*?)\)(?: \+ (\d+))?\)$"
        for z in size:
            w = z // 4
            for at in range(n - w + 1) if w > 1 else ():
                ok = True
                for c in cs:
                    g = [re.match(ld, known(a)) for a in c[2][at:at + w]]
                    ok &= all(g) and len({x.group(1) for x in g}) == 1 and [int(x.group(2) or 0) - int(g[0].group(2) or 0) for x in g] == \
                        [4 * q for q in range(w)]
                if ok:
                    kinds[at:at + w] = ["il2c_val%d" % z] + [None] * (w - 1)
                    break
        for at in range(n):
            if kinds[at] == "unsigned int" and any(re.match(r"\d+$", known(c[2][at])) and int(known(c[2][at])) in const for c in cs):
                kinds[at] = "il2c_id"
        if set(kinds) == {"unsigned int"}:
            continue
        for b, e, a in reversed(cs):
            new = []
            for q, k in enumerate(kinds):
                if k is None:
                    continue
                if k == "il2c_id":
                    new.append("il2c_id(%s)" % a[q])
                elif k.startswith("il2c_val"):
                    m = re.match(ld, known(a[q]))
                    new.append("*(%s*)((char*)(%s)%s)" % (k, m.group(1), " + " + m.group(2) if m.group(2) else ""))
                else:
                    new.append(a[q])
            text = text[:b] + ", ".join(new) + text[e:]
        text = text.replace(d.group(0), d.group(1) + ", ".join(k for k in kinds if k) + d.group(3), 1)
        for k in set(kinds) - {None, "unsigned int"}:
            if "struct %s " % k not in head:
                head += "struct il2c_id { int v; il2c_id(int x) : v(x) {} };\n" if k == "il2c_id" else "struct %s { int v[%d]; };\n" % (
                    k, int(k[8:]) // 4)
    if text == t0:
        return None
    for t in defs:                                           # loads only the old arguments read
        if len(re.findall(r"\b%s\b" % t, text)) == 2 and "FUN_" not in defs[t][0]:
            text = re.sub(r"(?m)^ +%s = .*\n" % t, "", text)
    return head + text


def range_test(text, lf):
    """`t = x + (-K); if ((unsigned)t <= (unsigned)c) ..` where the code has `add r, -K`: cl's own form of `x >= K && x <= K + c`
    (a source's subtraction is a `sub`)."""
    if not any(i.mnemonic == "add" and i.op_str.split(", ")[0] != "esp" and (lambda v: v.startswith("-") or v.startswith("0x") and int(v, 16) >= 1 << 31)(
            i.op_str.split(", ")[-1]) for i in lf.ins):
        return None

    def one(m):
        c = m.group(5) if m.group(5).isdigit() else None
        if c is None:
            d = re.findall(r"(?m)^ +%s = \(int\)\(\(int\)(\d+)\);$" % m.group(5), text[:m.start()])
            c = d[-1] if d else None
        if c is None or len(re.findall(r"\b%s\b" % m.group(2), text)) != 3:
            return m.group(0)
        k = int(m.group(4))
        return "%sif (%s >= %d && %s <= %d) {\n" % (m.group(1), m.group(3), k, m.group(3), k + int(c))
    new = re.sub(r"(?m)^( +)(t\d+) = \(int\)\((t\d+) \+ \(int\)\(-(\d+)\)\);\n +if \(\(unsigned int\)\(\2\) <= \(unsigned int\)\(?(t?\d+)\)?\) \{\n", one, text)
    return new if new != text else None


def early_null(text):
    """`v = f(); w = v; if (w == 0) { ..; w = g(v); ..; if (w == 0) return w; } REST return w;`: one variable, the rest in
    `if (w != 0) { .. }` (Spore 00ba5650)."""
    m = re.search(r"(?m)^        if \((t\d+) == \(int\)0\) \{\n            (t\d+) = \(int\)\(\1\);\n            return \(int\)\(\2\);\n        \}\n    \}\n"
                  r"((?:    .*\n)+)    (t\d+) = \(int\)\(\1\);\n    return \(int\)\(\4\);\n\}", text)
    if not m or re.search(r"(?m)^ +%s = " % m.group(1), m.group(3)):
        return None
    w = m.group(1)
    text = text[:m.start()] + "    }\n    if (%s != (int)0) {\n" % w + re.sub(r"(?m)^", "    ", m.group(3)[:-1]) + "\n    }\n    return (int)(%s);\n}" % w + \
        text[m.end():]
    c = re.search(r"(?m)^    %s = \(int\)\((t\d+)\);\n    if \(%s == \(int\)0\) \{\n" % (w, w), text)
    if c:
        v = c.group(1)
        e = text.index("\n    }\n", c.end())
        inner = re.sub(r"\b%s\b" % v, "0", text[c.end():e])
        if not re.search(r"\b%s\b" % v, text[e:]):
            pre = text[:c.start()]
            pre = re.sub(r"(?m)^    int %s;\n" % v, "", pre)
            pre = re.sub(r"\b%s\b" % v, w, pre)
            text = pre + "    if (%s == (int)0) {\n" % w + inner + text[e:]
    return text


def result_kept(lf):
    """A constant set into a callee-saved register at the top and moved to eax / al at the end: `bool result = false;`
    returned at the one end there is (Spore 00eddf30)."""
    s = [(i.mnemonic, i.op_str) for i in lf.ins]
    z = {}
    for m, o in s[:24]:
        a = re.match(r"(ebx|esi|edi|ebp|bl), (\w+)$", o)
        if a and (m == "xor" and a.group(1) == a.group(2) or m == "mov" and re.match(r"(?:0x)?[0-9a-f]+$", a.group(2))):
            z[a.group(1)] = 1
            z[{"ebx": "bl"}.get(a.group(1), a.group(1))] = 1
    return any(m == "mov" and re.match(r"(?:eax|al), (\w+)$", o) and o.split(", ")[1] in z for m, o in s[8:])


def one_result(text, va):
    """Every `return e;` as an assignment to the variable the last return gives back, with what followed it in an else."""
    p = _fnparts(text, va)
    if not p:
        return None
    head, sig, body = p
    ls = [l for l in body.split("\n")[1:] if l.strip()]
    if "}" not in ls:
        return None
    ls = ls[:ls.index("}")]
    tail = re.match(r"^    return (?:\(\w[\w ]*\)|\()*(t\d+)\)*;$", ls[-1])
    if not tail:
        return None
    v, k = tail.group(1), len(ls) - 1
    m = re.match(r"^    %s = (?:\(\w[\w ]*\)|\()*(t\d+)\)*;$" % v, ls[k - 1])
    if m:
        v, k = m.group(1), k - 1
    if not any(re.match(r"^    %s = (?:\(\w[\w ]*\)|\()*(?:false|true|-?\d+)\)*;$" % v, l) for l in ls[:k]) or not any(
            re.match(r"^\s+return\b", l) for l in ls[:k]):
        return None

    class No(Exception):
        pass
    ind = lambda l: len(l) - len(l.lstrip())

    def parse(b):
        out, i = [], 0
        while i < len(b):
            l = b[i]
            m_ = re.match(r"^\s*if \((.*)\) \{$", l)
            if m_:
                q = next((z for z in range(i + 1, len(b)) if ind(b[z]) <= ind(l)), None)
                if q is None:
                    raise No()
                a, e = parse(b[i + 1:q]), []
                if b[q].strip() == "} else {":
                    r = next((z for z in range(q + 1, len(b)) if ind(b[z]) <= ind(l)), None)
                    if r is None:
                        raise No()
                    e, q = parse(b[q + 1:r]), r
                if b[q].strip() != "}":
                    raise No()
                out.append(["if", m_.group(1), a, e])
                i = q + 1
                continue
            if l.rstrip().endswith("{"):
                q = next((z for z in range(i + 1, len(b)) if ind(b[z]) <= ind(l)), None)
                if q is None or not b[q].strip().startswith("}") or b[q].rstrip().endswith("{"):
                    raise No()
                blk = b[i:q + 1]
                if any(re.match(r"^\s*return\b", x) for x in blk):
                    if not re.match(r"^\s*switch \(", l):
                        raise No()
                    out.append(["switch", blk])
                else:
                    out.append(["raw", blk])
                i = q + 1
                continue
            if re.match(r"^\s*(?:goto|break|continue)\b|^\s*\w+:;?$", l):
                raise No()
            r = re.match(r"^\s*return (.*);$", l)
            out.append(["ret", r.group(1)] if r else ["raw", [l]])
            i += 1
        return out

    def rets(b):
        return any(x[0] == "ret" or x[0] == "switch" or x[0] == "if" and (rets(x[2]) or rets(x[3])) for x in b)

    def always(b):
        return bool(b) and (b[-1][0] == "ret" or b[-1][0] == "if" and always(b[-1][2]) and always(b[-1][3]))

    def go(b):
        for i, x in enumerate(b):
            rest = b[i + 1:]
            if x[0] == "ret":
                return b[:i] + [["raw", ["    %s = %s;" % (v, x[1])]]]
            if x[0] == "switch":
                if rest:
                    raise No()
                blk = []
                for l in x[1]:
                    r = re.match(r"^(\s*)return (.*);$", l)
                    blk += ["%s%s = %s;" % (r.group(1), v, r.group(2)), r.group(1) + "break;"] if r else [l]
                return b[:i] + [["raw", blk]]
            if x[0] == "if" and (rets(x[2]) or rets(x[3])):
                if always(x[2]):
                    return b[:i] + [["if", x[1], go(x[2]), go(x[3] + rest)]]
                if x[3] and always(x[3]):
                    return b[:i] + [["if", x[1], go(x[2] + rest), go(x[3])]]
                if rest:
                    raise No()
                return b[:i] + [["if", x[1], go(x[2]), go(x[3])]]
        return b

    def show(b, d):
        out = []
        for x in b:
            if x[0] == "if":
                out += [" " * d + "if (%s) {" % x[1]] + show(x[2], d + 4)
                out += ([" " * d + "} else {"] + show(x[3], d + 4) if x[3] else []) + [" " * d + "}"]
            else:
                o = ind(x[1][0])
                out += [" " * max(0, d + ind(l) - o) + l.lstrip() for l in x[1]]
        return out
    n = 0
    while n < k and re.match(r"^    [\w ]+\*? \w+(?:\[\d+\])?;$", ls[n]):
        n += 1
    try:
        new = show(go(parse(ls[n:k])), 4)
    except No:
        return None
    ty = re.match(r'^(?:extern "C" )?(?:static )?((?:unsigned )?\w+)', sig).group(1)
    ds = [re.sub(r"^    [\w ]+ (%s;)$" % v, r"    %s \1" % ty, l) for l in ls[:n]]
    return head + sig + "\n{\n" + "\n".join(ds + new + ["    return %s;" % v, "}", ""])


def o2_variants(vs, va, lf, flags, have):
    out = []

    def add(n, t):
        if t and t not in have:
            have.add(t)
            out.append((n, t))
    on = lambda v: os.environ.get(v, "1") == "1"
    if on("L2C_HOMEPAR"):
        k = 0
        for name, t in vs[:12]:
            x = home_params(t, va, lf)
            if x:
                add(name + "+homepar", x)
                add(name + "+homepar+nv", x.replace("*(volatile int*)", "*(int*)"))
                k += 1
                if k == 3:
                    break
    if on("L2C_RETNARROW"):
        k = 0
        for name, t in vs[:12]:
            x = narrow_return(t, va, lf)
            if x and x not in have:
                add(name + "+retn", x)
                k += 1
                if k == 5:
                    break
    if on("L2C_SHRET"):
        k = 0
        for name, t in sorted(vs[:120], key=lambda v: not v[0].endswith("+gread")):
            x = short_result(t, lf)
            if not x:
                break
            if x not in have:
                add(name + "+shret", x)
                k += 1
                if k == 10:
                    break
    if on("L2C_DLLIMP"):
        k = 0
        for name, t in [v for v in out if v[0].endswith("+shret")] + vs[:24]:
            x = imports(t, lf)
            if not x:
                break
            if x not in have:
                y = call_in_args(x)
                if y:
                    add(name + "+imp+narg", y)
                add(name + "+imp", x)
                k += 1
                if k == 10:
                    break
    if on("L2C_READWRITE"):
        k = 0
        for name, t in vs[:40]:
            x, y = read_then_write(t, lf), walk_down(t)
            for tag, u in (("+wdn+rtw", read_then_write(y, lf) if y else None), ("+wdn", y), ("+rtw", x)):
                if u and u not in have:
                    add(name + tag, u)
                    k += 1
            if k >= 5:
                break
    for var, tag, fn in (("L2C_SUMORDER", "sumo", sum_in_order), ("L2C_ONECOUNT", "onec", one_counter)):
        k = 0
        for name, t in vs[:24] if on(var) else ():
            x = fn(t)
            if x and x not in have:
                add(name + "+" + tag, x)
                k += 1
                if k == 6:
                    break
    if on("L2C_STOREFIRST") and spilled_after_store(lf):
        k = 0
        for name, t in vs[:24]:
            x = store_first(t)
            if x and x not in have:
                add(name + "+stf", x)
                k += 1
                if k == 3:
                    break
    if on("L2C_CLASSARG"):
        k = 0
        for name, t in [v for v in vs if v[0].endswith("+u64")][:2] + vs[:24]:
            x = by_value_args(t, lf)
            if x and x not in have:
                y = range_test(x, lf) or x
                z = early_null(y)
                if z:
                    add(name + "+carg2+enul", z)
                add(name + "+carg2", y)
                k += 1
                if k == 4:
                    break
    if on("L2C_PAIR64"):
        k = 0
        for name, t in vs[:24]:
            x = pair_value(t)
            if x and x not in have:
                add(name + "+p64", x)
                k += 1
                if k == 4:
                    break
    if on("L2C_MEMFIRST"):
        k = 0
        for name, t in [v for v in vs if "vst" in v[0]][:40] + vs[:2]:
            x = member_first(t, lf)
            if x and x not in have:
                add(name + "+mf", x)
                k += 1
                if k == 3:
                    break
    if on("L2C_COUNTUP"):
        k = 0
        for name, t in sorted(vs[:120], key=lambda v: "reload" in v[0])[:8]:
            x = count_up(t)
            if x and x not in have:
                x = on("L2C_FLAGARG") and flag_argument(x, lf) or x
                y = two_word_key(x)
                if y:
                    add(name + "+up+key", y)
                add(name + "+up", x)
                k += 1
                if k == 3:
                    break
    if on("L2C_UNSREC"):
        k = 0
        for name, t in vs[:8]:
            x = unsigned_floats(t, lf, va)
            y, z = record_copy(t), record_copy(x) if x else None
            for tag, u in (("+uns+rec", z), ("+uns", x), ("+rec", y)):
                if u and u not in have:
                    add(name + tag, u)
                    k += 1
            if k > 3:
                break
    if on("L2C_RETCNT"):
        k = 0
        for name, t in vs:
            x = counted_result(t, lf) if "il2c_R(" in t else None
            if x and x not in have:
                add(name + "+rcnt", x)
                k += 1
                if k == 3:
                    break
    if on("L2C_PUSHB"):
        k = 0
        for name, t in vs[:24]:
            x = pushed_back(t)
            if x and x not in have:
                add(name + "+pushb", x)
                k += 1
                if k == 4:
                    break
    if on("L2C_TAGARG"):
        k = 0
        for name, t in vs[:1] + sorted((v for v in vs if "recompute" in v[0] or v[0].startswith("flagged") and "il2c_bi" in v[1]),
                                         key=lambda v: ("recompute" not in v[0], "il2c_bi" not in v[1]))[:3] + vs[1:40]:
            x = tag_args(t, lf)
            if x and x not in have:
                add(name + "+tag", x)
                y = tag_split(x) if x else None
                if y:
                    add(name + "+tag+find", y)
                z = tag_scopes(x)
                if z:
                    add(name + "+tag+obj", z)
                for n_, u in (("+tag", x), ("+tag+find", y)):
                    z = tag_pair(u) if u else None
                    if z:
                        add(name + n_ + "+kv", z)
                k += 1
                if k == 5:
                    break
    if on("L2C_ARMST"):
        k = 0
        for name, t in vs[:24]:
            x = arm_stores(t, lf)
            if x and x not in have:
                add(name + "+armst", x)
                k += 1
                if k == 4:
                    break
    if on("L2C_OWNPAR"):
        k = 0
        near = [v for v in out if v[0].endswith("+imp")]
        for name, t in near[:4] + vs[:4] + [v for v in vs[:40] if "nest" in v[0]][:2]:
            x = own_params(t, va)
            if x and x not in have:
                add(name + "+ownp", x)
                k += 1
                if k == 4:
                    break
    if on("L2C_CALLSTORE"):
        k = 0
        for name, t in [v for v in out if v[0].endswith("+imp")] + vs[:6]:
            x = stored_calls(t)
            if x and x not in have:
                add(name + "+cst", x)
                k += 1
                if k == 4:
                    break
    if on("L2C_ONERES") and result_kept(lf):
        k = 0
        for name, t in vs[:24]:
            x = one_result(t, va)
            if x and x not in have:
                add(name + "+one", x)
                k += 1
                if k == 4:
                    break
    bases = vs[:4] + [v for v in vs[4:] if v[0].endswith("+inplace")][:4] + [v for v in vs[4:] if v[0].startswith(
        ("regs", "nest", "plain"))][:4]
    for var, tag, see, fn in (("L2C_FBAR", "fbar", copies_sse, float_barrier), ("L2C_FDIR", "fdir", copies_x87, float_direct),
                              ("L2C_ELREF", "elref", dead_lea, element_ref), ("L2C_VECAT", "vecat", dead_lea, vector_at),
                              ("L2C_ACCUM", "accum", sums_in_place, accumulate), ("L2C_SHCOUNT", "shint", int_counts, shift_counts),
                              ("L2C_WHOLE", "whole", None, lambda t: whole_slots(t, lf)), ("L2C_BICOPY", "bicopy", None, by_value_copy)):
        if not on(var) or see and not see(lf):
            continue
        k = 0
        for name, t in bases:
            x = fn(t)
            if x and x not in have:
                add(name + "+" + tag, x)
                k += 1
                if k < 3 and tag == "whole" and sums_in_place(lf) and on("L2C_ACCUM"):
                    add(name + "+whole+accum", accumulate(x))
                if k < 3 and tag in ("vecat", "bicopy", "elref"):    # (the counter beside it changed in its own place)
                    add(name + "+" + tag + "+same", step_in_place(x))
                if k == 4:
                    break
    return out


def default_cases(text):
    """Case labels whose body is the `default` body again: the jump table's own default entries (cl fills a table's gaps
    with the default block), not cases. Written out, the body is compiled twice (Spore 009049e0)."""
    if "      default:\n" not in text:
        return text
    ls, out, k = text.split("\n"), [], 0
    case = re.compile(r"^( *)case (?:0x[0-9a-f]+|-?\d+)[uU]?:$")
    dfl = {}

    def group(i, ind):
        b = i
        while b < len(ls) and (len(ls[b]) - len(ls[b].lstrip()) > len(ind)) and ls[b].strip():
            b += 1
        return b
    for i, l in enumerate(ls):
        m = re.match(r"^( *)default:$", l)
        if m:
            dfl[i] = (m.group(1), ls[i + 1:group(i + 1, m.group(1))])
    ends = re.compile(r"^ *(?:return\b.*;|break;|goto \w+;|continue;)$")
    while k < len(ls):
        m = case.match(ls[k])
        if not m:
            out.append(ls[k])
            k += 1
            continue
        i = k
        while i < len(ls) and case.match(ls[i]) and case.match(ls[i]).group(1) == m.group(1):
            i += 1
        e = group(i, m.group(1))
        body = ls[i:e]
        d = next((b for q, (ind, b) in dfl.items() if q >= e and ind == m.group(1)), None)
        if body and d == body and ends.match(body[-1]):
            k = e
            continue
        out += ls[k:e]
        k = e
    return "\n".join(out)


def pair_value(text):
    """A 64-bit result stored as two halves (`t1 = (int)r; t2 = r >> 32; v[0] = t1; v[1] = t2;`): the variable itself
    assigned; and a rounding's 64-bit result used where it is made (Spore 00b322c0)."""
    new = re.sub(
        r"(?m)^( +)(t\d+) = \(int\)\((t\d+)\);\n +(t\d+) = \((?:unsigned )?__int64\)\(\3 >> \(int\)32\);\n +(t\d+) = \(int\)\(\4\);\n"
        r" +\(\*\(int\*\)&(v_l\d+)\[0\]\) = \(int\)\(\2\);\n +\(\*\(int\*\)&\6\[1\]\) = \(int\)\(\5\);\n",
        lambda m: m.group(0) if any(len(re.findall(r"\b%s\b" % t, text)) != n for t, n in (
            (m.group(2), 3), (m.group(4), 3), (m.group(5), 3))) else "%s*(__int64*)&%s = %s;\n" % (m.group(1), m.group(6), m.group(3)), text)
    new = re.sub(r"(?m)^( +)\*\(__int64\*\)&(v_l\d+)\[0\] = (\(__int64\)X87Round.*);\n(.*\+?= )(?:\(__int64\))?\(\*\(__int64\*\)&\2\);",
                 lambda m: m.group(4) + m.group(3) + ";", new)
    return new if new != text else None


def conv_stub(text, calls, lang_c=False):
    """The callees that take arguments in registers of cl's own choice (lift2il's custom_calls), each as a static
    function defined in the unit: cl then gives it a convention of its own. Its stand-in body makes the allocator
    pick the original's registers [M: Spore 00805290, 008b3400, 00b6d160]: a parameter read once, before the first
    call, stays in eax; one also read after calls takes the first free callee-saved register (esi, edi, ebx), so a
    busier local in front of it moves it on; one read once after the calls stays on the stack."""
    for va, regs in calls.items():
        f = "FUN_%08x" % va
        m = re.search(r'(?m)^(?:extern "C" )?([\w ]+?) (__\w+) %s\(([^;]*)\)(?: throw\(\))?;$' % f, text)
        c = re.search(r"(?<![\w:])%s\(" % f, text[m.end():]) if m else None
        if not c:
            continue
        at = m.end() + c.end()
        depth, n, k = 1, 0, at
        while depth and k < len(text):
            ch = text[k]
            depth += (ch == "(") - (ch == ")")
            n += ch == "," and depth == 1
            k += 1
        n = n + 1 if text[at:k - 1].strip() else 0
        if n < len(regs):
            continue
        given = m.group(3).strip()
        types = ["unsigned int"] * n
        if given not in ("...", "", "void"):
            types = [re.sub(r"\s+a\d+$", "", x.strip()) for x in given.split(",")]
            if len(types) != n:
                continue
        ps = ["p%d" % i for i in range(n)]
        saved = [(r, p) for r, p in zip(regs, ps) if r not in ("eax", "ecx", "edx", "")]
        ex = [p for r, p in zip(regs, ps) if r in ("eax", "ecx", "edx")]
        stack = ps[len(regs):] + [p for r, p in zip(regs, ps) if not r]
        body = "int q = il2c_y(%s);" % ", ".join(ex)
        order = ["esi", "edi", "ebx"]
        names = [r for r, _p in saved]
        fill = [r for r in order[:max([order.index(r) for r in names] or [-1]) + 1] if r not in names]
        if not names:
            fill = ["esi"] if n > 1 else []
        esi = dict(saved).get("esi") if fill or len(saved) == 1 and not ex else None      # a parameter in esi and a local after it: the parameter busier
        for _r, p in sorted(saved, key=lambda x: x[0] != "esi") if esi else saved:
            body += " q += il2c_y(%s);" % p
        loc = ["q"]
        for x in range(1, len(fill)):
            body += " int w%d = il2c_y(q);" % x
            loc.append("w%d" % x)
        if fill or esi:
            if esi:
                body += " while (il2c_y(%s)) il2c_z(%s, %s); il2c_y(%s);" % ((esi,) * 4)
            else:
                body += " while (il2c_y(%s)) il2c_z(%s);" % (", ".join(loc), ", ".join(loc))
        body += " return (%s)(%s);" % (m.group(1) if m.group(1) != "void" else "int", " + ".join(
            loc + [p if t != "float" else "(int)" + p for p, t in zip(ps, types) if p in stack or p in dict(
                (b, a) for a, b in saved)]))
        if m.group(1) == "void":
            body = re.sub(r" return \(int\)\((.*)\);$", r" il2c_y(\1);", body)
        stub = "" if "int il2c_y(" in text else "extern int il2c_y();\nextern int il2c_z();\n" if lang_c else \
            'extern "C" int il2c_y(...);\nextern "C" int il2c_z(...);\n'
        stub += "__declspec(noinline) static %s %s %s(%s) { %s }" % (
            m.group(1), m.group(2), f, ", ".join("%s %s" % x for x in zip(types, ps)), body)
        text = text[:m.start()] + stub + text[m.end():]
    return text
