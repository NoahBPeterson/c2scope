"""memberptr.py: a member's fields read and written through a pointer to the member (il2c_lift.unit's `+mrun` /
`+vsize` variants).

MSVC's IL of the source often forms `&this->m` once and reaches the member's fields through it (work/ilcheck issues.py,
"member address formed ahead (&p->x kept, MSVC) vs offset in place"): an inline method called on a member object, or a
pointer to a sub-object kept in a local (`Command* pCmd = &mCmd; pCmd->a = ..; pCmd->b = ..`, Spore 00a0f9a0). The
lifted C++ writes every access at its offset from the object's base, and cl then tracks those fields as the base's
own: it keeps values it stored in registers where the source's pointer made it read them again. Two forms:

  runs    a run of three or more fields written one after the other in memory (`+20, +24, .. +40` filled, +44 not): one
          member being filled. Every access of the base inside the run goes through `char* mpN = (char*)base + K`,
          made right before the first of them (in the block that holds them all) or, for a parameter, at the top.
  vsize   `end - begin` of two words 4 or 8 apart (a vector's size or capacity) as an inline method called on the
          member: `((il2c_vr*)((char*)base + K))->d4()`.
"""
import textre as re

SZ = {"int": 4, "unsigned int": 4, "float": 4, "short": 2, "unsigned short": 2, "char": 1, "unsigned char": 1,
      "signed char": 1, "double": 8, "bool": 1}
BASE = r"\(int\)\((?:self|a\d+|pa\d+)\)|(?:t\d+|a\d+|self)"
ACC = re.compile(r"\*\(((?:volatile )?(?:unsigned |signed )?(?:int|float|short|char|double|bool))\*\)"
                 r"\(\(char\*\)\((%s)\) \+ (\d+)\)" % BASE)


def _body(text, va):
    """(start, end) of the main function's body: from its `{` to the text's end."""
    m = re.search(r"(?m)^[^\n]*\bFUN_%s\([^\n]*\)\s*\n\{\n" % va, text) if va else None
    if not m:
        ms = list(re.finditer(r"(?m)^extern \"C\"[^\n;]*\)\s*\n\{\n", text))
        if not ms:
            return None
        m = ms[-1]
    return m.end(), len(text)


def _line_bounds(text, p):
    return text.rfind("\n", 0, p) + 1, text.find("\n", p)


def _indent(line):
    return len(line) - len(line.lstrip(" "))


def runs(text, va=None, minlen=3, drop_volatile=False):
    b = _body(text, va)
    if not b:
        return text
    s0, e0 = b
    acc = []
    for m in ACC.finditer(text):                # (inline helpers name the base as the body does: their writes count)
        ty = m.group(1).replace("volatile ", "")
        ls, le = _line_bounds(text, m.start())
        before = text[ls:m.start()]
        wr = before.strip() == "" and re.match(r" (?:[-+|&^*]|<<|>>)?= ", text[m.end():m.end() + 5]) is not None
        acc.append((m, m.group(2), int(m.group(3)), SZ.get(ty, 4), wr, m.start() >= s0))
    out = text
    n = 0
    edits = []                                  # (start, end, replacement)
    inserts = []                                # (pos, text)
    for base in sorted({a[1] for a in acc}):
        mine = [a for a in acc if a[1] == base]
        wsz = {}
        for a in mine:
            if a[4]:
                wsz[a[2]] = max(wsz.get(a[2], 0), a[3])
        offs = sorted(wsz)
        groups, cur = [], []
        for o in offs:
            if cur and o == cur[-1] + wsz[cur[-1]]:
                cur.append(o)
            else:
                if len(cur) >= minlen:
                    groups.append(cur)
                cur = [o]
        if len(cur) >= minlen:
            groups.append(cur)
        for g in groups:
            lo, hi = g[0], g[-1] + wsz[g[-1]]
            if lo <= 0:
                continue
            inr = [a for a in mine if lo <= a[2] and a[2] + a[3] <= hi and a[5]]
            if len(inr) < minlen:
                continue
            first = inr[0][0].start()
            ls, _le = _line_bounds(text, first)
            line0 = text[ls:text.find("\n", ls)]
            ind = _indent(line0)
            last = inr[-1][0].end()
            span = text[ls:last]
            ok = not line0.lstrip().startswith(("}", "else", "case", "default", "while")) and \
                not any(l.strip() and _indent(l) < ind for l in span.split("\n")) and \
                not re.search(r"(?m)^ {%d}\}" % ind, span)
            bn = re.sub(r"\(int\)\((\w+)\)", r"\1", base)
            if ok and re.match(r"t\d+$", bn) and re.search(r"(?m)^\s*%s = " % bn, span):
                ok = False                      # (the base written between: the pointer would go stale)
            if ok and re.match(r"\s*\w+:", line0):
                ok = False                      # (a label)
            n += 1
            nm = "il2c_mp%d" % n
            decl = "char* %s = (char*)(%s) + %d;" % (nm, base, lo)
            if ok:
                inserts.append((ls, " " * ind + decl + "\n"))
            elif re.match(r"(?:self|a\d+|pa\d+)$", bn):
                # a parameter: made at the top, after the declarations
                ds = s0
                for dm in re.finditer(r"(?m)^    [\w ]+\**\s+\w+(?:\[\d+\])?;\n", text[s0:e0]):
                    if dm.start() != ds - s0:
                        break
                    ds = s0 + dm.end()
                inserts.append((ds, "    " + decl + "\n"))
            else:
                n -= 1
                continue
            for a in inr:
                m = a[0]
                ty = m.group(1)
                if drop_volatile:
                    ty = ty.replace("volatile ", "")
                d = a[2] - lo
                edits.append((m.start(), m.end(), "*(%s*)(%s%s)" % (ty, nm, " + %d" % d if d else "")))
    if not edits:
        return text
    ops = [(s, e, r) for s, e, r in edits] + [(p, p, t) for p, t in inserts]
    for s, e, r in sorted(ops, key=lambda x: (x[0], x[1] - x[0] == 0), reverse=True):
        out = out[:s] + r + out[e:]
    return out


VR = "struct il2c_vr { __forceinline int d4() { return *(int*)((char*)this + 4) - *(int*)this; } " \
     "__forceinline int d8() { return *(int*)((char*)this + 8) - *(int*)this; } };\n"
LD = r"\*\(int\*\)\(\(char\*\)\((%s)\)( \+ \d+)?\)" % BASE


def vsize(text, va=None):
    """`end - begin` as an inline method called on the member (`v.size()`)."""
    pat = re.compile(r"\(\(int\)\(%s\)\) - \(int\)%s|\(int\)%s - \(int\)%s" % (LD, LD, LD, LD))
    n = [0]

    def rep(m):
        g = m.groups()
        b2, k2, b1, k1 = g[0:4] if g[0] else g[4:8]
        if b1 != b2:
            return m.group(0)
        k1 = int(k1[3:]) if k1 else 0
        k2 = int(k2[3:]) if k2 else 0
        if k2 - k1 not in (4, 8):
            return m.group(0)
        n[0] += 1
        return "((il2c_vr*)((char*)(%s)%s))->d%d()" % (b1, " + %d" % k1 if k1 else "", k2 - k1)
    b = _body(text, va)
    if not b:
        return text
    s0 = b[0]
    body = text[s0:]
    # `e = end; d = e - begin` with e used only there: one expression (the end read where the source read it)
    two = re.compile(r"(?m)^(\s+)(t\d+) = \(int\)\(%s\);\n\1(t\d+) = \(int\)\(\2 - \(int\)%s\);$" % (LD, LD))

    def one(m):
        if len(re.findall(r"\b%s\b" % m.group(2), text)) != 3:
            return m.group(0)
        return "%s%s = (int)((int)*(int*)((char*)(%s)%s) - (int)*(int*)((char*)(%s)%s));" % (
            m.group(1), m.group(5), m.group(3), m.group(4) or "", m.group(6), m.group(7) or "")
    body = two.sub(one, body)
    body = pat.sub(rep, body)
    if not n[0]:
        return text
    head = text[:s0]
    hm = re.search(r"(?m)^[^\n]*\n\{\n\Z", head)
    hs = hm.start() if hm else 0
    return head[:hs] + VR + "\n" + head[hs:] + body
