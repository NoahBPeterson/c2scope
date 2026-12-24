"""regfix2.py: the source behind a register or a stack slot that came out as another one (il2c_lift.unit's last variants).

c2 gives registers by reference counts and in turn (docs/c2/regalloc.md 3, 6), frame slots by size and lifetime, so one
variable too many, one expression read twice or a cast that left no code moves them. Each rule here was read from the
real source of a Spore function whose lift was 1 to 20 bytes off (2026-12-17); the comment names it.
"""
import os
import textre as re


# ---- /Od: the named block of the frame ----

def od_named(body, named):
    """/Od: the named block's bytes less the slots cl keeps for by-value arguments with a copy constructor (one dword
    each, the address the constructor gets, never written): ours get the same below the block, so counting them into
    the dead room moves `this` and the frame's size (Spore 0056a350, 0042a8b0)."""
    n = len(re.findall(r"(?<=[(,])\s*\*\(FUN_[0-9a-f]{8}\*\)", body))
    return named - 4 * n if 0 < 4 * n < named else named


def od_small(body):
    """/Od: a slot only its address is used of, declared int where the next slot starts below 4 bytes up: what fits
    (Spore 00464580: `lea eax, [ebp - 1]`, an empty allocator object)."""
    ds = [(int(m.group(2)), m) for m in re.finditer(r"(?m)^    [\w ]+?\*? (v_l(\d+))(?:\[\d+\])?;\n", body)
          for m in [re.match(r"^    ([\w ]+?\*?) v_l(\d+)(\[\d+\])?;\n", m.group(0))]]
    for n, m in ds:
        if m.group(1) != "int" or m.group(3):
            continue
        d = n - 4
        up = max([k - 4 for k, _m in ds if k < n] + [0])
        # the room is up to the slot above, whose own low end is up + its size at most: the gap to its offset
        room = d - up
        v = "v_l%d" % n
        if 0 < room < 4 and len(re.findall(r"\b%s\b" % v, body)) == 1 + len(re.findall(r"&\(*%s\b" % v, body)):
            body = body.replace("    int %s;\n" % v, "    char %s%s;\n" % (v, "[%d]" % room if room > 1 else ""), 1)
    return body


_CCCMP = re.compile(r"il2c_cc_(e|ne|l|le|g|ge)\(")


def _close(s, i):
    """The index of the parenthesis that closes s[i]."""
    d = 0
    for k in range(i, len(s)):
        d += s[k] == "("
        d -= s[k] == ")"
        if not d:
            return k
    return -1


def _bare(e):
    """e without the parentheses and int casts around it."""
    e = e.strip()
    while True:
        if e.startswith("(int)"):
            e = e[5:].strip()
        elif e.startswith("(") and _close(e, 0) == len(e) - 1:
            e = e[1:-1].strip()
        else:
            return e


def od_strcmp(text):
    """/Od: `il2c_cc_l(wcscmp(a, b), 0)`, an inlined `bool less(a, b) { return wcscmp(a, b) < 0; }`: the comparison
    is the callee's body, not its argument (an argument takes a slot of its own: Spore 00547520)."""
    used, at = {}, 0
    while True:
        m = _CCCMP.search(text, at)
        if not m:
            break
        o = m.end() - 1
        e = _close(text, o)
        at = m.end()
        ar = _args(text[o + 1:e])
        if len(ar) != 2 or _bare(ar[1]) != "0":
            continue
        c = _bare(ar[0])
        mc = re.match(r"(wcscmp|strcmp)\(", c)
        if not mc or _close(c, mc.end() - 1) != len(c) - 1:
            continue
        nm = "il2c_%s_%s" % (mc.group(1), m.group(1))
        used[nm] = (mc.group(1), m.group(1))
        text = text[:m.start()] + nm + c[mc.end() - 1:] + text[e + 1:]
    if not used:
        return None
    op = {"e": "==", "ne": "!=", "l": "<", "le": "<=", "g": ">", "ge": ">="}
    head = "".join("__forceinline bool %s(const %s* a, const %s* b) { return %s(a, b) %s 0; }\n" % (
        n, t, t, f, op[o]) for n, (f, o) in sorted(used.items()) for t in ["wchar_t" if f == "wcscmp" else "char"])
    k = re.search(r"(?m)^struct D_[0-9a-f]{8} \{|^(?:extern \"C\" )?[^\n;]*\bFUN_[0-9a-f]{8}\([^;\n]*\)\n\{", text)
    return text[:k.start()] + head + text[k.start():] if k else None


def _args(s):
    """The arguments of an argument list's text."""
    out, d, a = [], 0, 0
    for k, c in enumerate(s):
        if c in "([{":
            d += 1
        elif c in ")]}":
            d -= 1
        elif c == "," and not d:
            out.append(s[a:k])
            a = k + 1
    return out + [s[a:]] if s.strip() else []


def od_forms(text, lf):
    """An /Od unit and its variants, with the forms above."""
    if os.environ.get("L2C_ODCMP", "1") != "1":
        return text
    for at in ("goto_variants", "alt_variants"):
        if getattr(lf, at, None):
            setattr(lf, at, [(n, od_strcmp(t) or t) for n, t in getattr(lf, at)])
    return od_strcmp(text) or text


# ---- /O2: forms of a version that came close (closest() below; only a match is ever kept, so a form may be a guess) ----

_DECL = re.compile(r"(?m)^( *)((?:unsigned |signed )?(?:int|char|short|float|double|bool|__int64)|char\*|int\*) (\w+);\n")


def _split(text):
    """(all before the function's body, its lines, all after)."""
    m = None
    for m in re.finditer(r"(?m)^[^\n;]*\bFUN_[0-9a-f]{8}\([^;\n]*\)[^;\n]*\n\{\n", text):
        pass
    if not m:
        return None
    e = text.find("\n}", m.end())
    return text[:m.end()], text[m.end():e].split("\n"), text[e:]


def _word(x):
    return re.compile(r"(?<![\w.])%s\b" % re.escape(x))


def _types(text):
    return {m.group(3): m.group(2) for m in _DECL.finditer(text)}


def _merge(text, a, b):
    """The variable a is b."""
    text = re.sub(r"(?m)^ *[\w ]+\*? %s;\n" % re.escape(a), "", text, count=1)
    text = _word(a).sub(b, text)
    return re.sub(r"(?m)^ *%s = (?:\([\w ]+\))*\(?(?:\([\w ]+\))*\(*%s\)*;\n" % (re.escape(b), re.escape(b)), "", text)


_COPY = re.compile(r"(?m)^ *(\w+) = (?:\([\w ]+\))*\(*(?:\([\w ]+\))*\(*(\w+)\)*;$")


def one_variable(text):
    """`t = 0; v = t; .. v = 1; .. t = v; .. return t`: a register and a frame slot that are copied both ways are one
    variable, which c2 keeps in both (00a25090: a bool in a function with a destructor; 00657ad0)."""
    cp = {(m.group(1), m.group(2)) for m in _COPY.finditer(text)}
    ty = _types(text)
    ps = sorted((a, b) for a, b in cp if a.startswith("v_l") and b.startswith("t") and (b, a) in cp and ty.get(a) == ty.get(b))
    out = []
    x = text
    for v, t in ps:
        if re.search(r"(?m)^ *(?:%s|\w+) %s;$" % (re.escape(ty[v]), v), x):
            x = _merge(x, t, v)
    if ps:
        out.append(x)
    # .. and a slot set from a register that is set again after: the same variable (00657ad0's `y1 = e + y1`)
    more = [(a, b) for a, b in cp if a.startswith("v_l") and b.startswith("t") and (b, a) not in cp and ty.get(a) == ty.get(b) and
            len(re.findall(r"(?m)^ *%s = " % a, text)) == 1 and len(re.findall(r"(?m)^ *%s = " % b, text)) > 1 and re.search(r"(?m)^ *[\w ]+ %s;$" % a, (_split(text) or ["", []])[1] and
                                                                                 "\n".join(_split(text)[1]) or "")]
    for v, t in more:
        if re.search(r"(?m)^ *[\w ]+ %s;$" % v, x) and re.search(r"(?m)^ *[\w ]+ %s;$" % t, x):
            x = _merge(x, t, v)
    if more:
        out.append(x)
    return out


def bool_return(text):
    """A function that returns 0 as `xor al, al` and a test widened to eax: a bool one (00a6c970: `return (m & x) != 0;
    .. return false;`)."""
    sp = _split(text)
    m = sp and re.search(r"(?m)^((?:extern \"C\" )?)int( __\w+ FUN_[0-9a-f]{8}\([^\n]*\)\n\{\n)\Z", sp[0])
    if not m:
        return []
    L = []
    for l in sp[1]:
        r = re.match(r"^( *)return (.*);$", l)
        if r:
            e = _bare(re.sub(r"\(unsigned char\)", "(int)", r.group(2)))
            e = {"0": "false", "1": "true"}.get(e, "(bool)(%s)" % e if not re.match(r"^\w+$", e) else "%s != 0" % e)
            l = "%sreturn %s;" % (r.group(1), e)
        L.append(l)
    x = sp[0][:m.start()] + m.group(1) + "bool" + m.group(2) + "\n".join(L) + sp[2]
    # `t = (unsigned char)(a != 0); return t != 0;` as the test itself
    y = re.sub(r"(?m)^( *)(t\d+) = \(unsigned char\)\((.*[!=<>]=? .*)\);\n *return \2 != 0;$", r"\1return \3;", x)
    return [x] if x == y else [y, x]


_LOAD = re.compile(r"^( *)(t\d+) = (\(int\)\(\*\((?:int|unsigned int|float|short|unsigned short)\*\)\(\(char\*\)\(t\d+\)(?: \+ \d+)?\)\)|"
                   r"\*\(float\*\)\(\(char\*\)\(t\d+\)(?: \+ \d+)?\));$")
_STORE = re.compile(r"^ *\*\([\w ]+\*\)\(\(char\*\)\((\w+)\)(?: \+ (\d+))?\) = ")


def sink_loads(text):
    """`t = p->a; p->b = r; f(t)`: the load written in the call, after the store to another member (c2 moved it up:
    0091b350, GetProcAddress(mhDll, ..) once per member)."""
    sp = _split(text)
    if not sp:
        return []
    L, n, k = list(sp[1]), 0, 0
    body = "\n".join(L)
    while k < len(L):
        m = _LOAD.match(L[k])
        if m and len(_word(m.group(2)).findall(body)) == 3:          # (its declaration, this, one use)
            q = k + 1
            while q < len(L) and _STORE.match(L[q]) and not _word(m.group(2)).search(L[q]) and "FUN_" not in L[q]:
                q += 1
            if q > k + 1 and q < len(L) and _word(m.group(2)).search(L[q]) and not L[q].rstrip().endswith("{"):
                L[q] = _word(m.group(2)).sub(lambda _m: m.group(3), L[q])
                del L[k]
                n += 1
                continue
        k += 1
    if not n:
        return []
    # (the calls' other loads, next to their use already, in the call too)
    x = sp[0] + "\n".join(L) + sp[2]
    L2, k = list(L), 0
    while k + 1 < len(L2):
        m = _LOAD.match(L2[k])
        if m and len(_word(m.group(2)).findall(body)) == 3 and _word(m.group(2)).search(L2[k + 1]) and re.search(r"__\w+\*|FUN_|->", L2[k + 1]):
            L2[k + 1] = _word(m.group(2)).sub(lambda _m: m.group(3), L2[k + 1])
            del L2[k]
            continue
        k += 1
    y = sp[0] + "\n".join(L2) + sp[2]
    return [y, x] if y != x else [x]


_PLACE = r"\*\((?:unsigned |signed )?(?:char|short|int|float)\*\)(?:\(\(char\*\)(?:&?\w+|\(\w+\))(?: \+ \d+)?\)|&?\w+(?:\[\d+\])?)|\(\*\((?:int|float)\*\)&\w+\[\d+\]\)"
_KST = re.compile(r"^( *)(%s) = (.*);$" % _PLACE)


def _at(p):
    """(object, byte offset, bytes) of a place written as the lifter writes it."""
    m = re.search(r"\(\(char\*\)(&?\w+|\(\w+\))(?: \+ (\d+))?\)$", p)
    ty = re.match(r"^\(?\*\(([\w ]+)\*\)", p).group(1)
    n = {"char": 1, "short": 2}.get(ty.split()[-1], 4)
    if m:
        return m.group(1).strip("&()"), int(m.group(2) or 0), n
    m = re.search(r"&?(\w+)(?:\[(\d+)\])?\)?$", p)
    return m.group(1), 4 * int(m.group(2) or 0), n


def store_order(text):
    """Constants stored to two halves of an object, the upper one first: c2 took two registers and the source wrote them
    in the object's order (00d2a520: `d.mType = 0; d.mFlags = 0;` as `mov [+2], cx; .. mov [+0], ax`)."""
    sp = _split(text)
    if not sp:
        return []
    L = list(sp[1])
    const = {m.group(1) for l in L for m in [re.match(r"^ *(t\d+) = \(int\)\(\(int\)\(?-?\d+\)?\);$", l)] if m}
    const |= {m.group(1) for l in L for m in [re.match(r"^ *(t\d+) = \(int\)\(\(int\)\(\(int\)\(?-?\d+\)?\)\);$", l)] if m}
    isk = lambda e: _bare(re.sub(r"\((?:unsigned |signed )?(?:char|short)\)", "", e)) in const or \
        re.match(r"^-?\d+$", _bare(re.sub(r"\((?:unsigned |signed )?(?:char|short)\)", "", e)))
    out = []
    for small in (True, False):
        S = [(k, m) for k, l in enumerate(L) for m in [_KST.match(l)] if m and isk(m.group(3)) and
             (_at(m.group(2))[2] < 4 or not small)]
        X, ch = list(L), False
        i = 0
        while i < len(S):
            j = i
            while j + 1 < len(S) and S[j + 1][0] - S[j][0] <= 6 and S[j + 1][1].group(1) == S[i][1].group(1) and \
                    _at(S[j + 1][1].group(2))[0] == _at(S[i][1].group(2))[0] and \
                    not any(re.search(r"FUN_|->|[{}]", l) for l in L[S[j][0] + 1:S[j + 1][0]]):
                j += 1
            run = S[i:j + 1]
            want = sorted(run, key=lambda x: _at(x[1].group(2))[1])
            if len(run) > 1 and [w[0] for w in want] != [r[0] for r in run]:
                for (k, m), (_k, w) in zip(run, want):
                    X[k] = "%s%s = %s;" % (m.group(1), w.group(2), w.group(3) if w.group(3) not in const else w.group(3))
                ch = True
            i = j + 1
        if ch:
            x = sp[0] + "\n".join(X) + sp[2]
            if x not in out:
                out.append(x)
    return out


_FLOATCMP = re.compile(r"^(?P<h> *(?:\} else )?if \(|.*= \((?:bool|unsigned char)\)\()(?P<e>.*)(?P<t>\) \{|\);)$")


def _cmps(e):
    """(start, operator, end) of the top-level comparison of an expression."""
    d = 0
    for k, c in enumerate(e):
        if c in "([":
            d += 1
        elif c in ")]":
            d -= 1
        elif not d and c in "<>" and k and e[k - 1] == " ":
            n = 2 if e[k + 1:k + 2] == "=" else 1
            if e[k + n:k + n + 1] == " ":
                return k, e[k:k + n], k + n
    return None


def swap_compares(text):
    """A float comparison written the other way round: c2 keeps the operands' order (00b72290: `|a| < |b|` is comiss
    with a second, `|b| > |a|` first)."""
    sp = _split(text)
    if not sp:
        return []
    ty = _types(text)
    fl = {v for v, t in ty.items() if t in ("float", "double")}
    S = []
    for k, l in enumerate(sp[1]):
        m = re.match(r"^( *(?:\} else )?if \((?:!\()?)(.*?)(\)? *\) \{)$", l)
        if not m:
            continue
        e = m.group(2)
        if e.count("(") != e.count(")"):
            m = re.match(r"^( *(?:\} else )?if \()(.*)(\) \{)$", l)
            e = m.group(2)
        c = _cmps(e)
        if not c or not ("float" in e or "double" in e or any(w in fl for w in re.findall(r"\w+", e))):
            continue
        new = "%s %s %s" % (e[c[2] + 1:], {"<": ">", ">": "<", "<=": ">=", ">=": "<="}[c[1]], e[:c[0] - 1])
        S.append((k, m.group(1) + new + m.group(3)))
    out = []
    for pick in ([S] if S else []) + ([[s] for s in S] if 1 < len(S) < 5 else []):
        L = list(sp[1])
        for k, l in pick:
            L[k] = l
        out.append(sp[0] + "\n".join(L) + sp[2])
    return out


def base_cast(text):
    """`f(p + 4)` as `f(p ? p + 4 : 0)`, a pointer turned into one of its base classes: c2 knows p is set and drops the
    test, but the registers after it are one further on (00f06660: static_cast<Handler*>(this))."""
    sp = _split(text)
    if not sp:
        return []
    L, S = sp[1], []
    body = "\n".join(L)
    for k, l in enumerate(L):
        m = re.match(r"^( *)(t\d+) = \(int\)\((t\d+|\(int\)\(?self\)?) \+ \(int\)(\d+)\);$", l)
        if m and any(re.search(r"(?:FUN_\w+|->s\d+|\)\))\(.*\b%s\b" % m.group(2), x) for x in L[k + 1:k + 8]):
            S.append((k, lambda l, m=m: "%s%s = (int)(%s ? %s + %s : 0);" % (m.group(1), m.group(2), m.group(3), m.group(3), m.group(4))))
        elif re.search(r"(?:FUN_\w+|->s\d+)\(", l):
            for a in re.finditer(r"(?<=\(unsigned int\))\(\(?\(?(t\d+) \+ \(int\)(\d+)\)+", l):
                S.append((k, lambda l, a=a: l.replace(a.group(0), "(%s ? %s + %s : 0%s" % (
                    a.group(1), a.group(1), a.group(2), ")" * (a.group(0).count(")") - a.group(0).count("(") + 1)), 1)))
    out = []
    for pick in ([S] if S else []) + ([[s] for s in S] if 1 < len(S) < 7 else []):
        X = list(L)
        for k, f in pick:
            X[k] = f(X[k])
        out.append(sp[0] + "\n".join(X) + sp[2])
    return out


def same_address(text):
    """`p = b + i*4; if (b[i] != 0) .. p ..`: the place read through the pointer made just before (c2 folds the address
    back into the load: 0083dea0, `slot = &buckets[n]; if (*slot)`)."""
    x = text
    sc = {m.group(1): (m.group(2), m.group(3)) for m in re.finditer(
        r"(?m)^ *(t\d+) = \(int\)\((?:\(int\))?\(?(\w+)\)? \* \(int\)(\d+)\);$", text)}
    sc.update({m.group(1): (m.group(2), str(1 << int(m.group(3)))) for m in re.finditer(
        r"(?m)^ *(t\d+) = \(int\)\((?:\(int\))?\(?(\w+)\)? << \(int\)(\d+)\);$", text)})
    for m in re.finditer(r"(?m)^ *(t\d+) = \(int\)\((t\d+) \+ (t\d+)\);$", text):
        for b, i in ((m.group(2), m.group(3)), (m.group(3), m.group(2))):
            if i in sc:
                v, n = sc[i]
                x = re.sub(r"\(\(char\*\)\(%s\) \+ \((?:\(int\))?\(?%s\)?\)\*%s\)" % (b, v, n), "((char*)(%s))" % m.group(1), x)
    return [x] if x != text else []


def _slots(text):
    """The unit's scalar frame slots: [(offset from the frame's top, bytes, type, name, its declaration's match)]."""
    sz = {"int": 4, "float": 4, "char": 1, "bool": 1, "short": 2, "double": 8, "__int64": 8}
    return sorted((-int(m.group(3)[3:]), sz[m.group(2).split()[-1].rstrip("*")] if "*" not in m.group(2) else 4, m.group(2), m.group(3), m)
                  for m in _DECL.finditer(text) if re.match(r"^v_l\d+$", m.group(3)))


def frame_object(text):
    """Slots of the frame side by side, set one by one: one object's members (00e07850, 00657ad0: `float rect[4]`;
    00e1e6d0: { key, flag, object }, the last kept in a register only). As separate variables c2 packs them its own
    way."""
    S = _slots(text)
    # (a name declared twice is a member of some structure beside the local)
    S = [s for s in S if len(re.findall(r"(?m)^ *[\w *]+ %s(?:\[\d+\])?;" % s[3], text)) == 1 and
         not re.search(r"[.>]%s\b" % s[3], text)]
    if len(S) < 2:
        return []
    out = []
    runs, cur = [], [S[0]]
    for s in S[1:]:
        p = cur[-1]
        if 0 <= s[0] - (p[0] + p[1]) < 4:
            cur.append(s)
        else:
            runs.append(cur)
            cur = [s]
    runs.append(cur)
    runs = [r for r in runs if len(r) > 1 and len(r) < 24]
    arrs = {-int(m.group(1)) for m in re.finditer(r"\bv_l(\d+)\[\d+\];", text)}
    taken = {s[0] for s in S} | arrs
    for extra in (0, 1, 2):
        x, n = text, 0
        for r in runs:
            top = r[-1][0] + r[-1][1]
            lim = min([o for o in taken if o >= top] + [0])
            if extra and lim - top // 4 * 4 < 4 * extra:
                continue
            n += 1
            if all(s[2] == r[0][2] and s[1] == 4 for s in r) and not extra:
                d, name = "%s ob%d[%d];" % (r[0][2], n, len(r)), lambda q: "ob%d[%d]" % (n, q)
            else:
                f, at, pad = [], r[0][0], 0
                for q, s in enumerate(r):
                    if s[0] > at and s[0] - at >= (-at) % min(s[1], 4) + 1 - 1 and (s[0] - at) != ((-at) % min(s[1], 4)):
                        f.append("char p%d[%d];" % (pad, s[0] - at))
                        pad += 1
                    f.append("%s m%d;" % (s[2], q))
                    at = s[0] + s[1]
                for q in range(extra):
                    f.append("int r%d;" % q)
                d, name = "struct { %s } ob%d;" % (" ".join(f), n), lambda q: "ob%d.m%d" % (n, q)
            for q, s in enumerate(r):
                x = re.sub(r"(?m)^( *)%s %s;\n" % (re.escape(s[2]), s[3]), ("" if q else r"\1%s\n" % d.replace("\\", "")), x, count=1)
                x = _word(s[3]).sub(name(q), x)
        if n and x != text and x not in out:
            out.append(x)
    return out


def slot_webs(text):
    """A frame slot set again from nothing: another variable each time (00df5f50: `lo2 = r[1]; hi2 = r[4];` took the
    slots of hi and lo). The lifter names the slot."""
    sp = _split(text)
    if not sp:
        return []
    L, new, n = list(sp[1]), [], 0
    for o, _b, ty, v, _m in _slots(text):
        w, at = _word(v), re.compile(r"^( *)%s = (.*);$" % v)
        ds = [k for k, l in enumerate(L) if at.match(l) and not w.search(at.match(l).group(2))]
        if len(ds) < 2 or any(re.search(r"&\(*%s\b" % v, l) for l in L):
            continue
        ind = min(len(at.match(L[k]).group(1)) for k in ds)
        ds = [k for k in ds if len(at.match(L[k]).group(1)) == ind]
        for q, k in enumerate(ds[1:], 1):
            e = ds[q + 1] if q + 1 < len(ds) else len(L)
            nm = "w%d_%s" % (q, v[3:])
            for z in range(k, e):
                L[z] = w.sub(nm, L[z])
            new.append("    %s %s;" % (ty, nm))
            n += 1
    return [sp[0] + "\n".join(new + L) + sp[2]] if n else []


def home_local(text):
    """A parameter's slot that holds another value once the parameter is read: a local there (c2 gives a dead
    parameter's home to one). `int x = a;` at the top (0090a400: `const char* next = s; scan(.., &next)`), a local in each
    block that passes its address (00fdcd40: `void* val; if (p->Get(k, &val)) ..` three times)."""
    sp = _split(text)
    if not sp:
        return []
    out, L = [], sp[1]
    cp = {m.group(1): m.group(2) for l in L for m in [re.match(r"^ *(t\d+) = \(int\)\(\(int\)\((a\d+)\)\);$", l)] if m}
    X, n = list(L), 0
    for k, l in enumerate(L):
        m = re.match(r"^    \*\(int\*\)&\((x\d+)\) = \(int\)\((t\d+)\);$", l)
        if m and m.group(2) in cp and "    int %s;" % m.group(1) in X:
            X[X.index("    int %s;" % m.group(1))] = "    int %s = %s;" % (m.group(1), cp[m.group(2)])
            X[k] = None
            n += 1
    if n:
        out.append(sp[0] + "\n".join(l for l in X if l is not None) + sp[2])
    X, n = list(L), 0
    for a in sorted(set(re.findall(r"&\(?(a\d+)\b", "\n".join(L)))):
        k = 0
        while k < len(X):
            if not re.search(r"&\(?%s\b" % a, X[k]) or X[k].rstrip().endswith("{"):
                k += 1
                continue
            ind = len(X[k]) - len(X[k].lstrip())
            e = k + 1
            while e < len(X) and (len(X[e]) - len(X[e].lstrip()) >= ind or not X[e].strip()) and \
                    not (re.search(r"&\(?%s\b" % a, X[e])):
                e += 1
            n += 1
            nm = "h%d_%s" % (n, a[1:])
            for z in range(k, e):
                X[z] = _word(a).sub(nm, X[z])
            if X[k].startswith(" " * ind):
                X.insert(k, " " * ind + "int %s;" % nm)
            k = e + 1
    if n and n < 12:
        out.append(sp[0] + "\n".join(X) + sp[2])
    return out


def two_constants(text):
    """`t = (x != 0); u = t + t; v = u + 1;` is `x ? 3 : 1` (006bc4d0): c2 makes setcc and lea of the two constants."""
    def sub(m):
        c, k, b = m.group(4), 2 if m.group("a") else int(m.group("s") or 1), int(m.group("b") or 0)
        return "%s%s = (%s) ? %d : %d;\n" % (m.group(1), m.group("v"), c, k + b, b)
    x = re.sub(r"(?m)^( *)(t\d+) = \((unsigned char|int)\)\((.*[!=<>]=? .*)\);\n"
               r" *(t\d+) = \(int\)\((?:(?P<a>\(int\)\(\2\) \+ \(int\)\(\2\)|\2 \+ \2)|(?:\(int\)\()?\2\)? \* \(int\)(?P<s>\d+))\);\n"
               r" *(?P<v>t\d+) = \(int\)\(\5 \+ \(int\)(?P<b>-?\d+)\);\n", sub, text)
    return [x] if x != text else []


def whole_zero(text):
    """`lo = r; hi = r >> 32; if ((lo | hi) == 0)`: the 64-bit result tested (006bc4d0: GetSize() == 0)."""
    x = text
    for m in re.finditer(r"(?m)^ *(t\d+) = (?:\(int\))?\((t\d+)\);\n *(t\d+) = \(unsigned __int64\)\(\2 >> (?:\(int\))?32\);\n *(t\d+) = \(int\)\(\3\);\n"
                         r" *(t\d+) = \(int\)\((?:\1 \| \4|\4 \| \1)\);\n", text):
        if re.search(r"\(%s [!=]= \(int\)0\)" % m.group(5), x):
            x = x.replace(m.group(0), "", 1)
            x = re.sub(r"\(%s ([!=]=) \(int\)0\)" % m.group(5), r"(%s \1 0)" % m.group(2), x, count=1)
    return [x] if x != text else []


def unframed(text, fr):
    """The frame structure `fr` (l2c_nest.frame_struct) as separate variables again."""
    d = re.search(r"(?m)^    (il2c_\w+) %s;\n" % fr, text)
    st = d and re.search(r"(?m)^struct %s \{\n((?:    .*;\n)+)\};\n" % d.group(1), text)
    if not st:
        return text
    text = text.replace(st.group(0), "", 1).replace(d.group(0), st.group(1), 1)
    return re.sub(r"(?<![\w.])%s\." % fr, "", text)


def spilled(text):
    """A frame slot that only keeps a register's value over a stretch of code (`slot = t; .. u = slot;`): c2 spilled it,
    the source has the one variable (00dc1800: a loop pointer kept in a parameter's home; 009745f0: `this` beside an
    address-taken local, which the lifter reads as one array)."""
    out, x, got = [], text, set()
    for m in re.finditer(r"(?m)^ *\*\(int\*\)&\((x\d+)\) = \(int\)\((t\d+)\);$", text):
        v = m.group(1)
        if v in got or re.search(r"&\(?%s\b(?!\) = )" % v, text) or not re.search(r"(?m)^ *t\d+ = \(int\)\(\(int\)\(%s\)\);$" % v, text):
            continue
        got.add(v)
        y = re.sub(r"\*\(int\*\)&\(%s\)" % v, v, x)
        ts = {a if b == v else b for a, b in ((c.group(1), c.group(2)) for c in _COPY.finditer(y)) if v in (a, b)}
        for t in sorted(ts):
            if t != v and t.startswith("t"):
                y = _merge(y, t, v)
        y = re.sub(r"(?m)^ *%s = (?:\(int\))*\(+(?:\(int\))?\(*%s\)+;\n" % (v, v), "", y)
        x = y
    if x != text:
        out.append(x)
    for m in re.finditer(r"(?m)^ *\(\*\(int\*\)&((?:fr\d+\.)?)(v_l\d+)\[(\d+)\]\) = \(int\)\((t\d+)\);\n", text):
        fr, v, k, t = m.group(1), m.group(2), int(m.group(3)), m.group(4)
        e = r"\(\*\(int\*\)&%s%s\[%d\]\)" % (re.escape(fr), v, k)
        d = re.search(r"(?m)^( *int %s)\[(\d+)\];$" % v, text)
        if not d or int(d.group(2)) != k + 1 or len(re.findall(e + " = ", text)) != 1 or not k:
            continue
        us = re.findall(r"(?m)^ *(t\d+) = \(int\)\(\(?\(?" + e + r"\)*;$", text)
        if not us or len(re.findall(e, text)) != 1 + len(us):
            continue
        x = text.replace(m.group(0), "", 1).replace(d.group(0), "%s[%d];" % (d.group(1), k), 1)
        for u in sorted(set(us)):
            x = re.sub(r"(?m)^ *%s = \(int\)\(\(?\(?" % u + e + r"\)*;\n", "", x)
            if u != t:
                x = _merge(x, u, t)
        out.append(x)
        if fr:
            x = unframed(x, fr[:-1])
            out.append(x)
        if k == 1:
            out.append(re.sub(r"\(\*\(int\*\)&%s\[0\]\)" % v, v, x.replace("%s[1];" % v, "%s;" % v)))
    return out


_RET = re.compile(r"^( *)return (.*);$")
_PUT = re.compile(r"^( *)(\*\((?:int|unsigned int|float|unsigned char|unsigned short)\*\)\(\(char\*\)\((.*?)\)(?: \+ \d+)?\)) = (.*);$")


def joined_store(text):
    """`if (c) { *p = a; return r; } *p = b; return r;`: one store of `c ? a : b` (00a175c0: `*arr = v->flags & 0x30 ?
    v->p : v->type ? v : 0;`); c2 wrote the store and the return in each arm."""
    sp = _split(text)
    if not sp:
        return []
    L = sp[1]
    val = {}
    for l in L:
        m = re.match(r"^ *(t\d+) = (?:\([\w ]+\))?\(?(.*?)\)?;$", l)
        if m:
            val[m.group(1)] = None if m.group(1) in val else _bare(l.split(" = ", 1)[1][:-1])

    def plain(e):
        e = _bare(re.sub(r"^\((?:bool|unsigned char)\)", "", e.strip()))
        return plain(val[e]) if val.get(e) and len(val[e]) < 40 and not re.search(r"FUN_|->|\*\(", val[e]) else e
    for k, l in enumerate(L):
        m = re.match(r"^( *)if \((.*)\) \{$", l)
        if not m:
            continue
        ind = m.group(1)
        e = next((q for q in range(k + 1, len(L)) if L[q].startswith(ind + "}")), None)
        if e is None or L[e] != ind + "}":
            continue
        arm = L[k + 1:e]
        rest = []
        for q in range(e + 1, len(L)):
            if not L[q].startswith(ind) or L[q][len(ind):len(ind) + 1] in " }":
                break
            rest.append(L[q])
            if _RET.match(L[q]):
                break
        ra, rb = [x for x in arm if _RET.match(x)], [x for x in rest if _RET.match(x)]
        pa, pb = [x for x in arm if _PUT.match(x)], [x for x in rest if _PUT.match(x)]
        if len(ra) != 1 or len(rb) != 1 or len(pa) != 1 or len(pb) != 1 or \
                plain(_RET.match(ra[0]).group(2)) != plain(_RET.match(rb[0]).group(2)):
            continue
        a, b = _PUT.match(pa[0]), _PUT.match(pb[0])
        if re.sub(r"\bt\d+\b", lambda w: plain(w.group(0)), a.group(2)) != re.sub(r"\bt\d+\b", lambda w: plain(w.group(0)), b.group(2)):
            continue
        keep = lambda S, put: [x for x in S if x is not put and not _RET.match(x) and not any(
            re.match(r"^ *%s = " % w, x) for w in re.findall(r"\bt\d+\b", _PUT.match(put).group(2)))]
        ka, kb = keep(arm, pa[0]), keep(rest, pb[0])
        ty = "float" if "(float*)" in a.group(2) else "int"
        new = [l] + ka + ["%s    jv = %s;" % (ind, a.group(4)), ind + "} else {"] + ["    " + x for x in kb] + \
            ["%s    jv = %s;" % (ind, b.group(4)), ind + "}"] + \
            [x for x in rest if x not in kb and x is not pb[0] and not _RET.match(x) and any(
                re.match(r"^ *%s = " % w, x) for w in re.findall(r"\bt\d+\b", b.group(2)))] + \
            ["%s%s = jv;" % (ind, b.group(2)), rb[0]]
        rk = _RET.match(rb[0]).group(2)
        w = re.search(r"\bt\d+\b", rk)
        if w:
            d = [x for x in rest if re.match(r"^ *%s = " % w.group(0), x)]
            new[-1:-1] = d
            new = [x for q, x in enumerate(new) if x not in d or q >= len(new) - 1 - len(d)]
        out = L[:k] + new + L[e + 1 + len(rest):]
        res = [sp[0] + "\n".join(["    %s jv;" % ty] + out) + sp[2]]
        if not any(not re.match(r"^ *t\d+ = ", x) for x in ka + kb):      # (values only: as one expression)
            def put(S, v):
                for x in reversed(S):
                    z = re.match(r"^ *(t\d+) = (.*);$", x)
                    v = _word(z.group(1)).sub(lambda _m: "(%s)" % z.group(2), v)
                return v
            one = ["%sjv = (%s) ? (%s) : (%s);" % (ind, m.group(2), put(ka, a.group(4)), put(kb, b.group(4)))]
            t = len(ka) + len(kb) + 5
            res.insert(0, sp[0] + "\n".join(["    %s jv;" % ty] + L[:k] + one + new[t:] + L[e + 1 + len(rest):]) + sp[2])
        return res
    return []


def null_after(text):
    """`v = 0; p = f(); if (p) { A; v = p; v->AddRef(); }`: the call under its own `if (v)` (00ad97c0: `msg = p ? new (p)
    Msg : 0; if (msg) msg->AddRef();`): the test is gone but its block counts in every value that lives past it."""
    sp = _split(text)
    if not sp:
        return []
    L, out = sp[1], []
    for k, l in enumerate(L):
        m = re.match(r"^( *)if \((?:\(int\))?\(?(t\d+)\)? != (?:\(int\)\(*0\)*|(t\d+)|0)\) \{$", l)
        if not m:
            continue
        ind = m.group(1)
        e = next((q for q in range(k + 1, len(L)) if L[q].startswith(ind + "}")), None)
        if e is None or L[e] != ind + "}":
            continue
        for q in range(k + 1, e - 1):
            c = re.match(r"^%s    (t\d+) = \(int\)\(%s\);$" % (ind, m.group(2)), L[q])
            if not c or not any(_word(c.group(1)).search(x) for x in L[e:]):
                continue
            v = c.group(1)
            rest = [re.sub(r"(?<![\w.])%s\b" % m.group(2), v, x) for x in L[q + 1:e]]
            out.append(sp[0] + "\n".join(L[:q + 1] + [ind + "} else {", "%s    %s = 0;" % (ind, v), ind + "}", "%sif (%s != 0) {" % (ind, v)] +
                                          rest + L[e:]) + sp[2])
            break
    return out[:3]


def arm_stores(text):
    """`if (c) t = a; else t = b; *p = t;` as a store in each arm: the value is no variable then, only a scratch register
    (010c5ee0: `if (sp->big) sp->idx = st->a; else sp->idx = st->b;`, whose common end c2 merges)."""
    n = 0

    def sub(m):
        nonlocal n
        t = m.group("t")
        if len(_word(t).findall(text)) != 4:              # (its declaration, two sets, one use)
            return m.group(0)
        n += 1
        put = "%s = %s;" % (m.group("p"), "%s")
        w = lambda e: _word(t).sub(lambda _m: "(%s)" % e, m.group("e"))
        return "%s%s    %s\n%s} else {\n%s    %s\n%s}\n" % (m.group(1), m.group("i"), put % w(m.group("a")), m.group("i"),
                                                         m.group("i"), put % w(m.group("b")), m.group("i"))
    x = re.sub(r"(?m)^((?P<i> *)if \(.*\) \{\n)(?P=i)    (?P<t>t\d+) = (?P<a>.*);\n(?P=i)\} else \{\n(?P=i)    (?P=t) = (?P<b>.*);\n"
               r"(?P=i)\}\n(?P=i)(?P<p>\*\([\w ]+\*\)\(.*?\)) = (?P<e>.*\b(?P=t)\b.*);\n", sub, text)
    return [x] if n else []


_DEF = re.compile(r"^( *)(t\d+) = (.*);$")
_ADDR = re.compile(r"^\*\((int|unsigned int|float)\*\)\((?:\(char\*\)\()?(.*?)\)?(?: ([+-]) (\d+))?\)$")


def _where(e, named=None):
    """(type, base, offset) of a 4-byte load or store's `*(int*)((char*)(b) + k)`, or None."""
    m = _ADDR.match(_bare(re.sub(r"^\((?:int|unsigned int)\)(?=\(*\*)", "", _bare(e))))
    if not m:
        return None
    b, k = _bare(m.group(2)).replace("(int)", "").strip("()"), int(m.group(4) or 0) * (-1 if m.group(3) == "-" else 1)
    if named and b in named:
        return m.group(1), named[b][0], named[b][1] + k
    return (m.group(1), b, k) if re.match(r"^\w+$", b) else None


def _named(L):
    """{name: (base, offset)} of the `char* il2c_mp1 = (char*)(t) + 4;` pointers."""
    r = {}
    for l in L:
        m = re.match(r"^ *char\* (\w+) = \(char\*\)\(+(?:\(int\))?\(*(\w+)\)+ \+ (\d+);$", l)
        if m:
            r[m.group(1)] = (m.group(2), int(m.group(3)))
    return r


def whole_load(text):
    """`lo = [p+160]; hi = [p+164]; if ((lo & hi) != -1)` (or `(lo | hi) != 0`): one 64-bit value (00a85090: `uint64 id =
    *(uint64*)(a + 0xa0); if (id != ~0ui64)`): its halves get their registers in the order of one load."""
    sp = _split(text)
    if not sp:
        return []
    L = sp[1]
    d = {}
    for k, l in enumerate(L):
        m = _DEF.match(l)
        if m:
            d.setdefault(m.group(2), []).append((k, m.group(3)))
    for k, l in enumerate(L):
        m = re.match(r"^ *(t\d+) = \(int\)\((t\d+) ([&|]) (t\d+)\);$", l)
        if not m or any(len(d.get(x, ())) != 1 for x in (m.group(1), m.group(2), m.group(4))):
            continue
        a, b = (_where(d[m.group(g)][0][1]) for g in (2, 4))
        if not a or not b or a[1] != b[1] or abs(a[2] - b[2]) != 4:
            continue
        lo, hi = (m.group(2), m.group(4)) if a[2] < b[2] else (m.group(4), m.group(2))
        w = min(a[2], b[2])
        val, lit = (r"\(int\)\(-1\)", "0xffffffffffffffffui64") if m.group(3) == "&" else (r"\(int\)0", "0")
        test = r"\(%s ([!=]=) (?:%s|\(%s\))\)" % (m.group(1), val, val)
        if len(_word(m.group(1)).findall(text)) != 3 or not re.search(test, "\n".join(L)):
            continue
        first = min(d[lo][0][0], d[hi][0][0])
        p = re.search(r"\(char\*\)\((.*)\)(?: [+-] \d+)?\)+$", d[lo][0][1])
        if not p:
            continue
        ind = re.match(r"^ *", L[first]).group(0)
        load = "*(unsigned __int64*)((char*)((int)(%s)) + %d)" % (a[1], w)
        out = []
        for q, x in enumerate(L):
            if q == first:
                out.append("%sq64 = %s;" % (ind, load))
            if q in (k, d[lo][0][0], d[hi][0][0]):
                continue
            x = re.sub(test, lambda z: "(q64 %s %s)" % (z.group(1), lit), x)
            if q > first:
                x = _word(lo).sub("(int)(q64)", _word(hi).sub("(int)(q64 >> 32)", x))
                for off, h in ((w, "(int)(q64)"), (w + 4, "(int)(q64 >> 32)")):      # (the same load, read again)
                    x = re.sub(r"(?<== )\(int\)\(+(?:\(int\)\()?\*\(int\*\)\(\(char\*\)\(+(?:\(int\)\()?%s\)+ \+ %d\)+;$" % (a[1], off),
                               h + ";", x)
            out.append(x)
        x = sp[0] + "\n".join(["    unsigned __int64 q64;"] + out) + sp[2]
        y = re.sub(r"(?m)^( *q64 = .*;\n)((?: *t\d+ = \(int\)\(\(int\)-?\d+\);\n)+)", r"\2\1", x)
        return [x] + ([y] if y != x else [])
    return []


def temp_object(text):
    """Values worked out one after another and then stored side by side: the source filled a temporary and copied it
    (008e5320: `float tmp[2] = {(float)r[0], (float)r[1]}; out[0] = tmp[0]; ..`). And a run of words loaded from one
    object and stored to another later (008dbeb0: `FI tmp = *info; *ref(key) = tmp;`)."""
    sp = _split(text)
    if not sp:
        return []
    L, out = sp[1], []
    nm = _named(L)
    use = lambda t: len(_word(t).findall(text))
    k = 0
    while k < len(L):
        r = k
        D = []
        while r < len(L) and _DEF.match(L[r]) and use(_DEF.match(L[r]).group(2)) == 3 and \
                _DEF.match(L[r]).group(1) == _DEF.match(L[k]).group(1):
            D.append(_DEF.match(L[r]))
            r += 1
        n, S = len(D), []
        if 2 <= n <= 8 and r + n <= len(L):
            for q in range(n):
                m = re.match(r"^ *(\*\(\w+\*\)\(.*\)) = (?:\(int\))?\(*(t\d+)\)*;$", L[r + q])
                w = m and _where(m.group(1), nm)
                if not w:
                    break
                S.append((m.group(2), w, m.group(1)))
        if len(S) == n and n >= 2 and [s[0] for s in S] == [d.group(2) for d in D] and len({(s[1][0], s[1][1]) for s in S}) == 1 and \
                [s[1][2] for s in S] == list(range(S[0][1][2], S[0][1][2] + 4 * n, 4)) and \
                not any(_word(d.group(2)).search(e.group(3)) for d in D for e in D):
            ty, ind = S[0][1][0], D[0].group(1)
            body = L[:k] + ["%s{" % ind, "%s    %s tmpo[%d];" % (ind, ty, n)] + \
                ["%s    tmpo[%d] = %s;" % (ind, q, d.group(3)) for q, d in enumerate(D)] + \
                ["%s    %s = tmpo[%d];" % (ind, s[2], q) for q, s in enumerate(S)] + [ind + "}"] + L[r + n:]
            out.append(sp[0] + "\n".join(body) + sp[2])
        k = max(r, k + 1)
    # a block through a temporary
    st, ld = {}, {}
    for q, l in enumerate(L):
        m = _DEF.match(l)
        w = m and use(m.group(2)) == 3 and _where(m.group(3), nm)
        if w:
            ld[m.group(2)] = (q, w)
        m = re.match(r"^ *(\*\(\w+\*\)\(.*\)) = (?:\(int\))?\(*(t\d+)\)*;$", l)
        w = m and _where(m.group(1), nm)
        if w:
            st[m.group(2)] = (q, w)
    G = {}
    for t in ld:
        if t in st:
            G.setdefault((ld[t][1][1], st[t][1][1], st[t][1][2] - ld[t][1][2]), []).append((ld[t][1][2], t))
    for (sb, db, dd), v in G.items():
        v.sort()
        n = len(v)
        lq, sq = sorted(ld[t][0] for _o, t in v), sorted(st[t][0] for _o, t in v)
        if n < 2 or [o for o, _t in v] != list(range(v[0][0], v[0][0] + 4 * n, 4)) or lq[-1] >= sq[0] or lq[-1] - lq[0] != n - 1:
            continue
        between = [q for q in range(sq[0], sq[-1]) if q not in sq]
        if any(not re.match(r"^ *char\* \w+ = ", L[q]) for q in between):
            continue
        i1, i2 = (re.match(r"^ *", L[q]).group(0) for q in (lq[0], sq[0]))
        S = "struct TMP%d { int v[%d]; };" % (n, n)
        src, dst = ("*(TMP%d*)((char*)(%s) + %d)" % (n, b, o) for b, o in ((sb, v[0][0]), (db, v[0][0] + dd)))
        for ctor in (0, 1):
            body = []
            for q, l in enumerate(L):
                if q == lq[0]:
                    body.append("%stmpo = %s;" % (i1, src) if not ctor else "%sTMP%d tmpo = %s;" % (i1, n, src))
                if q == sq[0]:
                    body.append("%s%s = tmpo;" % (i2, dst))
                if q not in lq and q not in sq and q not in between:
                    body.append(l)
            if ctor and i1 != "    ":
                continue
            h = [S] + ([] if ctor else ["    TMP%d tmpo;" % n])
            out.append(sp[0] + "\n".join(["    " + h[0]] + h[1:] + body) + sp[2])
    return out[:4]


def direct_return(text):
    """`t = (f() == 0); u = t; return u;` as `return (f() == 0);` (0059cc40): returned as it is worked out, a comparison is
    an int (`xor ecx, ecx; test al, al; sete cl; mov al, cl`), through a bool variable a byte (`sete al`)."""
    if not re.search(r"(?m)^(?:extern \"C\" )?bool __\w+ FUN_[0-9a-f]{8}\([^\n;]*\)$", text):
        return []
    out = []
    for e in (r"\(.* == .*\)", r".*"):              # (a test against zero alone, then every value)
        x = re.sub(r"(?m)^( *)(t\d+) = (%s);\n *(t\d+) = \2;\n *return (?:\(bool\))?\(?\4\)?;$" % e, r"\1return \3;", text)
        x = re.sub(r"(?m)^( *)(t\d+) = (%s);\n *return (?:\((?:bool|int)\))?\(?\2\)?;$" % e, r"\1return \3;", x)
        if x != text:
            out.append(x)
    return out


def one_wide(text):
    """Two arms that each split a 64-bit value into the same two words: one 64-bit variable, split after them
    (00fc9a10: `if (u == 1) now = __rdtsc(); else now = cycle();`)."""
    H = r"(?P<i> *)(?P<a%d>t\d+) = \((?:unsigned )?__int64\)(?P<e%d>.*);\n *(?:\*\(int\*\)&\()?(?P<l%d>t\d+)\)? = .*\b(?P=a%d)\b.*;\n" \
        r" *(?P<h%d>t\d+) = \((?:unsigned )?__int64\)\((?P=a%d) >> \(int\)32\);\n *(?:\*\(int\*\)&\()?(?P<r%d>t\d+)\)? = .*\b(?P=h%d)\b.*;\n"
    h1, h2 = H % ((1,) * 8), (H % ((2,) * 8)).replace("(?P<i> *)", " *")
    m = re.search(r"(?m)^" + h1 + r"(?P<m> *\} else \{\n)" + h2 + r"(?P<z> *)\}\n", text)
    if not m or m.group("l1") != m.group("l2") or m.group("r1") != m.group("r2"):
        return []
    i, z = m.group("i"), m.group("z")
    out = []
    head = "%sw64 = %s;\n%s%sw64 = %s;\n%s}\n" % (i, m.group("e1"), m.group("m"), i, m.group("e2"), z)
    x = text[:m.start()] + head + text[m.end():]
    body = x.index(head) + len(head)
    lo, hi = m.group("l1"), m.group("r1")
    t = x[:body] + _word(lo).sub("(int)w64", _word(hi).sub("(int)(w64 >> 32)", x[body:]))
    out.append(re.sub(r"(?m)^    (?:unsigned )?(?:int|__int64) %s;\n" % lo, "    unsigned __int64 w64;\n", t, count=1))
    return out


def void_switch(text):
    """A function whose returned value is whatever the last call left in eax: a void one, each value a variable of its
    own (00c60850); and `t = a - 1; if (t == 0)` as `switch (a) { case 1:`."""
    sp = _split(text)
    m = sp and re.search(r"(?m)^((?:extern \"C\" )?)int( __\w+ FUN_[0-9a-f]{8}\([^\n]*\)\n\{\n)\Z", sp[0])
    if not m:
        return []
    L = sp[1]
    rets = [_RET.match(l) for l in L if _RET.match(l)]
    vs = {_bare(r.group(2)) for r in rets}
    t = next(iter(vs)) if len(vs) == 1 else ""
    sets = [_DEF.match(l) for l in L if _DEF.match(l) and _DEF.match(l).group(2) == t]
    if not t or len(sets) < 2 or sum("FUN_" in s.group(3) or "->" in s.group(3) for s in sets) < 2:
        return []
    L = [re.sub(r"return .*;", "return;", l) if _RET.match(l) else l for l in L]
    k, n, new, cur = 0, 0, [], t
    for l in L:
        q = _DEF.match(l)
        l2 = _word(t).sub(cur, l)
        if q and q.group(2) == t:
            rhs = _word(t).sub(cur, q.group(3))
            n += 1
            cur = "%sw%d" % (t, n)
            l2 = "%s%s = %s;" % (q.group(1), cur, rhs)
        new.append(l2)
    body = "\n".join(["    int %sw%d;" % (t, q + 1) for q in range(n)] + new)
    x = sp[0][:m.start()] + m.group(1) + "void" + m.group(2) + body + sp[2]
    out = [x]
    c = re.search(r"(?m)^( *)(t\w+) = \(int\)\((?:\(int\)\()?(\w+)\)? - \(int\)(\d+)\);\n", x)
    if c and len(_word(c.group(2)).findall(x)) == 3:
        e = re.search(r"(?m)^( *)if \(%s == \(int\)0\) \{\n" % c.group(2), x)
        if e:
            end = x.find("\n%s}\n" % e.group(1), e.end())
            if end > 0 and not x[end + len(e.group(1)) + 2:].startswith(" else"):
                y = x[:e.start()] + "%sswitch (%s) {\n%scase %s: {\n" % (e.group(1), c.group(3), e.group(1), c.group(4)) + x[e.end():end] + \
                    "\n%s}\n%s}\n" % (e.group(1), e.group(1)) + x[end + len(e.group(1)) + 3:]
                out.insert(0, y.replace(c.group(0), "", 1))
    return out


_PURE = re.compile(r"^[-\w\s()*+/&|<>~]*$")


def computed_again(text):
    """`t = e; .. u = t; (u stepped later)`: `u = e`. cl finds the common value itself, and the copy it makes then is not
    the one a variable's copy gives (00b520a0: `int** pi = (int**)g_tbl;` beside `tbl`: `add edi, 4`, not `lea edi,
    [eax + 4]`; 007749e0: `Log2(last - first)` beside `last - first > 28`)."""
    sp = _split(text)
    if not sp:
        return []
    L = sp[1]
    d = {}
    for k, l in enumerate(L):
        m = _DEF.match(l)
        if m:
            d.setdefault(m.group(2), []).append((k, m.group(3)))
    once = {t: v[0] for t, v in d.items() if len(v) == 1}

    def full(e, depth=0):
        if depth > 6 or len(e) > 400 or not _PURE.match(e) or re.search(r"FUN_|->|volatile", e):
            return None
        for t in set(re.findall(r"\bt\d+\b", e)):
            if t not in once:
                return None
            q = full(once[t][1], depth + 1)
            if q is None:
                return None
            e = _word(t).sub(lambda _m: "(%s)" % q, e)
        return e
    out = []
    for u, v in d.items():
        for k, e in v:
            t = _bare(re.sub(r"^\(int\)", "", e))
            # (a variable set once counts where it is read from an object: `Release(mp)` beside `p = mp`, 00bcb430)
            if t not in d or len(v) < 2 and "*)((char*)" not in d[t][-1][1] or not re.match(r"^t\d+$", t):
                continue
            at = [q for q in d[t] if q[0] < k]          # (the definition that reaches this copy)
            if not at or len(re.match(r"^ *", L[at[-1][0]]).group(0)) > len(re.match(r"^ *", L[k]).group(0)) or \
                    any(q[0] > k and any(re.match(r"^ *(?:do|for|while)\b", z) for z in L[at[-1][0]:k]) for q in d[t]):
                continue
            x = full(at[-1][1])
            # (worth it for a load or arithmetic; nothing stored between the two)
            if not x or not re.search(r"\*\(|[-+/] ", x) or any(
                    re.match(r"^ *\*\(|.*(?:FUN_[0-9a-f]{8}|->\w+)\(", z) for z in L[at[-1][0] + 1:k]):
                continue
            ind = re.match(r"^ *", L[k]).group(0)
            out.append(sp[0] + "\n".join(L[:k] + ["%s%s = %s;" % (ind, u, x)] + L[k + 1:]) + sp[2])
    return out[:3]


_GLOAD = re.compile(r"\((?:unsigned )?int\)\(+(?:\(int\)\(*)*(\*\(int\*\)g_[0-9a-f]{8})\)+(?=[,)])")


def load_fence(text):
    """A global that a call passes, loaded before the call's other arguments: `fmt = g; _ReadWriteBarrier(); f(a, b, c,
    fmt)` (00881ed0): as one variable the load is an argument like the others and takes its turn at eax, ecx, edx."""
    sp = _split(text)
    if not sp:
        return []
    L, out = sp[1], []
    for k, l in enumerate(L):
        m = re.match(r"^( *)(?:t\d+ = \(int\)|return )?.*(?:FUN_[0-9a-f]{8}|->s\d+)\(.*\);$", l)
        g = m and _GLOAD.search(l)
        if not g or len(re.findall(r"\*\(int\*\)g_", l)) != 1:
            continue
        # (the parentheses the pattern took must balance)
        e = g.group(0)
        while e.count("(") < e.count(")"):
            e = e[:-1]
        if e.count("(") != e.count(")"):
            continue
        i = m.group(1)
        body = L[:k] + ["%s{" % i, "%s    int gl = %s;" % (i, g.group(1)), "%s    _ReadWriteBarrier();" % i,
                        "    " + l.replace(e, "(unsigned int)(gl)", 1), "%s}" % i] + L[k + 1:]
        x = sp[0] + "\n".join(body) + sp[2]
        if "void _ReadWriteBarrier(void)" not in x:
            x = 'extern "C" void _ReadWriteBarrier(void);\n#pragma intrinsic(_ReadWriteBarrier)\n' + x
        out.append(x)
    return out[:2]


def object_late(text):
    """`o = g; slot = v; (o + 108)->f(&slot)`: the object read in the call, after the slot is filled (00ec9a80: `return
    ((T*)(g + 0x6c))->find(&result);`): its argument's address then takes the first scratch register."""
    sp = _split(text)
    if not sp:
        return []
    L, n = list(sp[1]), 0
    for k in range(len(L) - 2):
        m = re.match(r"^( *)(t\d+) = (\(int\)\(+(?:\(int\)\(*)*\*\(int\*\)g_[0-9a-f]{8}\)+);$", L[k])
        if not m or len(_word(m.group(2)).findall(text)) != 3:
            continue
        for q in range(k + 1, min(k + 4, len(L))):
            if _word(m.group(2)).search(L[q]):
                if "->" in L[q] and q > k + 1:
                    L[q] = _word(m.group(2)).sub(lambda _m: "(%s)" % m.group(3), L[q])
                    L[k] = None
                    n += 1
                break
            if not re.match(r"^%s(?:\*\(int\*\)&\([ax]\d+\)|v_l\d+|\(\*\(int\*\)&v_l\d+\[\d+\]\)) = [^()]*(?:\([^()]*\)[^()]*)*;$" % m.group(1), L[q]):
                break
    return [sp[0] + "\n".join(l for l in L if l is not None) + sp[2]] if n else []


def _top_args(e):
    """The terms of a sum: `((a) + (b)) + (c)` -> [a, b, c], split at the + of each level."""
    e = _bare(re.sub(r"^\(float\)(?=\()", "", _bare(e)))
    d = 0
    for k in range(len(e) - 1, -1, -1):
        c = e[k]
        d += (c == ")") - (c == "(")
        if d == 0 and e[k:k + 3] == " + " :
            return _top_args(e[:k]) + [e[k + 3:].strip()]
    return [e]


def sum_order(text):
    """A sum of three float products in another order (00576550: `d.y * d.y + d.z * d.z + d.x * d.x < r * r`): under
    /fp:fast c2 orders the terms of a sum itself but keeps what stands in parentheses apart, so the choice is which
    term stands alone: `a + b + (c)`. And the terms' own values in the order of their addresses (`pos - center`)."""
    sp = _split(text)
    if not sp:
        return []
    L, out = sp[1], []
    R = [L]
    for k in range(len(L) - 2):
        at = [re.match(r"^ *t\d+ = .*?\*\(float\*\)\(\(char\*\)\((?:\(int\)\(|\()?(\w+)\)+(?: \+ (\d+))?\)", l) for l in L[k:k + 3]]
        if all(at) and len({m.group(1) for m in at}) == 1:
            o = [int(m.group(2) or 0) for m in at]
            if o != sorted(o) and len(set(o)) == 3:
                R.append(L[:k] + [l for _o, l in sorted(zip(o, L[k:k + 3]))] + L[k + 3:])
            break
    for L in R:
        for k, l in enumerate(L):
            if l.count(" + ") < 2 or l.count(" * ") < 3 or len(l) > 900:
                continue
            done = False
            for m in re.finditer(r"\(", l):
                e = l[m.start():_close(l, m.start()) + 1]
                if e.count(" * ") != 3 or e.count(" + ") < 2:
                    continue
                T = _top_args(e)
                if len(T) != 3 or not all(re.search(r" \* ", t) for t in T) or any(re.search(r"FUN_|->", t) for t in T):
                    continue
                T = [_bare(re.sub(r"^\(float\)(?=\()", "", _bare(t))) for t in T]
                for q in range(3):
                    a, b = [t for z, t in enumerate(T) if z != q]
                    out.append(sp[0] + "\n".join(L[:k] + [l[:m.start()] + "(%s + %s + (%s))" % (a, b, T[q]) + l[m.start() + len(e):]] +
                                                 L[k + 1:]) + sp[2])
                done = True
                break
            if done:
                break
    return out


def inline_release(text):
    """`t = this->p; u = t; if (u) { this->p = 0; u->Release(); } f(t)`: the member released by an inlined `Release(T*&
    p)` (00bcb430): the function reads it again through its reference, and its value stays a variable of its own."""
    out = []
    for m in re.finditer(r"(?m)^( *)(t\d+) = \(int\)\((t\d+)\);\n\1if \((?:\(int\)\()?\2\)? != \(int\)\(?(?:\(int\))?0\)?\) \{\n"
                         r"(\1    )(\*\(int\*\)\(\(char\*\)\(.*\) \+ \d+\)) = \(int\)\(\(int\)\(?0\)?\);\n", text):
        i, u, t, j, at = m.groups()
        if not re.search(r"(?m)^ *%s = \(int\)\(%s\);$" % (t, re.escape(at)), text[:m.start()]):
            continue
        e = text.find("\n%s}\n" % i, m.end() - 1)
        if e < 0 or _word(u).search(text[e:]):
            continue
        body = text[m.end():e + 1]
        out.append(text[:m.start()] + "%s{\n%sint& rr = %s;\n%sint rv = rr;\n%sif (rv != 0) {\n%srr = 0;\n" % (i, j, at, j, j, j) +
                   _word(u).sub("rv", body) + "%s}\n%s}\n" % (j, i) + text[e + len(i) + 3:])
    return out[:3]


def home_values(text):
    """A parameter's home that takes one value after another, each passed by address (a Write method: `WriteBool(s, b)`,
    `WriteFloat(s, f)` inlined, their by-value arguments in the dead home): each is a local of its own."""
    sp = _split(text)
    if not sp:
        return []
    for a in sorted(set(re.findall(r"\*\([\w ]+\*\)&\((a\d+)\) = ", "\n".join(sp[1])))):
        L, w = list(sp[1]), _word(a)
        adr = {m.group(2): k for k, l in enumerate(L) for m in [re.match(r"^( *)(t\d+) = \(int\)\(\(int\)&\(?%s\)?\);$" % a, l)] if m}
        if any(len(_word(t).findall(text)) != 3 for t in adr):
            continue
        for t, k in adr.items():
            L = [None if q == k else l and _word(t).sub("((int)&%s)" % a, l) for q, l in enumerate(L)]
        L = [l for l in L if l is not None]
        first = next((k for k, l in enumerate(L) if re.match(r"^ *\*\([\w ]+\*\)&\(%s\) = " % a, l)), None)
        out, k, n, ok = L[:first], first, 0, first is not None
        while ok and k < len(L):
            m = re.match(r"^( *)\*\(([\w ]+)\*\)&\(%s\) = (.*);$" % a, L[k])
            if not m:
                ok = not w.search(L[k])
                out.append(L[k])
                k += 1
                continue
            e = next((q for q in range(k + 1, min(k + 6, len(L))) if w.search(L[q])), None)
            if e is None or "&" not in L[e] or w.search(m.group(3)) or any(
                    len(x) - len(x.lstrip()) != len(m.group(1)) for x in L[k:e + 1]):
                ok = False
                break
            n += 1
            nm = "hv%d" % n
            # (values set between that live on keep their declaration outside: they are function-level variables)
            out += ["%s{" % m.group(1), "%s    %s %s = %s;" % (m.group(1), m.group(2), nm, m.group(3))] + \
                ["    " + w.sub(nm, x) for x in L[k + 1:e + 1]] + ["%s}" % m.group(1)]
            k = e + 1
        if ok and n:
            return [sp[0] + "\n".join(out) + sp[2]]
    return []


FORMS = [("onevar", one_variable), ("boolret", bool_return), ("sinkld", sink_loads), ("storder", store_order),
         ("cmpswap", swap_compares), ("sameaddr", same_address), ("homeloc", home_local), ("two", two_constants),
         ("zero64", whole_zero), ("frobj", frame_object), ("slotweb", slot_webs), ("basecast", base_cast), ("spilled", spilled),
         ("joinst", joined_store), ("nullafter", null_after), ("armst", arm_stores),
         ("load64", whole_load), ("tmpobj", temp_object), ("dirret", direct_return),
         ("onewide", one_wide), ("voidsw", void_switch), ("again", computed_again), ("fence", load_fence), ("objlate", object_late), ("sumord", sum_order), ("inlrel", inline_release), ("homeval", home_values)]


def evidence(data, va):
    """What the original's instructions say: the forms it rules out (a set of names)."""
    import capstone
    I = [i.mnemonic + " " + i.op_str for i in capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32).disasm(bytes(data), va)]
    no = set()
    if not any(re.match(r"(?:xor al, al|mov al, \w+)$", i) for i in I):
        no.add("boolret")
    if not any(i.startswith(("comiss", "comisd", "ucomis", "fcomi", "fcom", "fucom")) for i in I):
        no.add("cmpswap")
    if not any(re.match(r"lea e\w\w, \[e\w\w \+ ", i) or re.match(r"add e\w\w, ", i) for i in I):
        no.add("basecast")
    return no


def closest(tried, va, comp, data, budget=15.0, width=4, rounds=4):
    """The forms on the versions that came closest, then on what came closer: ((score, name, text) of a match or None,
    how many were compiled). tried: [(score, name, text)]; comp(text) -> score or None."""
    import time
    import second
    ahead, has = getattr(comp, "ahead", lambda items, *_a: items), getattr(comp, "has", lambda _t: False)
    t0, n = time.time(), 0
    no = evidence(data, va) if data else set()
    seen, done = {t.strip() for _s, _n, t in tried}, set()
    pool = [x for x in tried if (x[0].get("ins") or 0) >= 85]
    for _r in range(rounds):
        pool.sort(key=lambda x: second.rank(x[0]))
        todo = second._distinct(pool, done, width)
        if not todo:
            break
        done |= {text.strip() for _sc, _name, text in todo}
        for sc, name, tag, x in ahead(((sc, name, tag, x) for sc, name, text in todo for tag, x in forms(text, no)),
                                      t0 + budget, seen):
            if x.strip() in seen:
                continue
            if time.time() - t0 > budget and not has(x):
                return None, n
            seen.add(x.strip())
            got = comp(x)
            n += 1
            if not got:
                continue
            y = (got, "%s>rf-%s" % (name, tag), x)
            if got.get("status") == "MATCH":
                return y, n
            if got.get("status") == "DIFF" and (got.get("ins") or 0) >= (sc.get("ins") or 0) - 3:
                pool.append(y)
    return None, n


def forms(text, no=()):
    """[(name, text)] of every form that applies (no: names to leave out)."""
    out, seen = [], {text.strip()}
    for n, fn in FORMS:
        if n in no or os.environ.get("L2C_RF_" + n.upper(), "1") != "1":
            continue
        try:
            got = fn(text)
        except Exception:
            if os.environ.get("L2C_RF_DEBUG"):
                raise
            continue
        for k, x in enumerate(got):
            if x.strip() not in seen:
                seen.add(x.strip())
                out.append((n + ("%d" % k if k else ""), x))
    return out
