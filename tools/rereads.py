"""rereads.py: a draft's variables that the original did not have, taken out several at a time.

A listing whose register is loaded once and used twice looks like a variable. Often the source read the memory again each time
(`if (!v.empty()) use(v.size())`) and c2 dropped the second load late, after register allocation (regalloc.md 6, regback.md 2):
the value was a scratch temporary, not a candidate. A draft that keeps it as a variable needs a `volatile` or a
_ReadWriteBarrier() to get the original's loads, and still has other registers. variants(u, focus) yields (tag, text) of the
draft with, around one place (a volatile, a barrier or a differing line):

  drop    the volatile and the barrier gone
  flat    and every variable set once near there written out where it is used; flat2: `x + x` as `x * 2`
  +pair   two members of one object compared or subtracted: by a small inline method that reads both
  +arg    a computed argument of a call near there put into a variable first

The texts may compute something else (a read moves over a store): for searches that keep only a match, as nearmiss.py's.
"""
import re

VOL = re.compile(r"\*\(volatile ")
BARRIER = "_ReadWriteBarrier();"
RD = r"\*\(int\*\)\(\(char\*\)\((\w+)\)(?: \+ (\d+))?\)"
OPS = {"!=": "ne", "==": "eq", "-": "sub", "<": "lt", ">": "gt", "<=": "le", ">=": "ge"}
AROUND = 9                                                    # lines on each side where a volatile or barrier goes


def tidy(l):
    """The casts and parentheses around a plain int read taken off."""
    while True:
        n = re.sub(r"\(int\)\((%s)\)" % RD, r"\1", l)
        n = re.sub(r"\(int\)(?=%s)" % RD, "", n)
        n = re.sub(r"(?<![\w>)*])\((%s)\)" % RD, r"\1", n)
        if n == l:
            return l
        l = n


def pairs(L, lo, hi):
    """(lines, declarations) with the pairs of reads of lines lo .. hi through methods, or None"""
    L, decl = list(L), []

    def method(m):
        b, x, op, b2, y = m.group(1), int(m.group(2) or 0), m.group(3), m.group(4), int(m.group(5) or 0)
        if b != b2:
            return m.group(0)
        name = "il2c_p%s_%d_%d" % (OPS[op], x, y)
        d = "struct %s { __forceinline %s g() { return *(int*)this %s *(int*)((char*)this + %d); } };" % (
            name, "int" if op == "-" else "bool", op, y - x)
        if d not in decl:
            decl.append(d)
        return "((%s*)((char*)(%s) + %d))->g()" % (name, b, x)
    for j in range(lo, hi):
        L[j] = re.sub(RD + r" (!=|==|-|<=|>=|<|>) " + RD, method, tidy(L[j]))
    return (L, decl) if decl else None


def args_of(l):
    """[(start, end)] of the arguments of the calls on one line"""
    out = []
    for m in re.finditer(r"(?:->\w+|\bFUN_\w+)\(", l):
        d, a = 0, m.end()
        for i in range(m.end(), len(l)):
            c = l[i]
            if c in "([":
                d += 1
            elif c in ")]":
                d -= 1
                if d < 0:
                    if i > a:
                        out.append((a, i))
                    break
            elif c == "," and d == 0:
                out.append((a, i))
                a = i + 2
    return out


def flat(u, k0, r):
    """(tag, lines, the lines that are gone): each variable set once within r lines of k0 written out at its uses"""
    L, gone, body = list(u.lines), set(), "\n".join(u.body())
    for k in range(max(u.lo, k0 - r), min(u.hi, k0 + r + 1)):
        s = u.st[k]
        if not s.simple or s.call or s.rhs is None or len(s.defs) != 1:
            continue
        v = next(iter(s.defs))
        if not v.startswith("t") or len(u.defs[v]) != 1 or v in u.escaped or v in s.uses or len(u.use[v]) > 4 or \
                max(u.use[v], default=0) > k0 + 3 * r or "&" + v in body:
            continue
        m = re.match(r"^\s*\w+ = (.*);$", L[k])
        if not m:
            continue
        for j in u.use[v]:
            L[j] = re.sub(r"\b%s\b" % v, lambda _: "(%s)" % m.group(1), L[j])
        gone.add(k)
    if gone:
        yield "flat", L, gone
        D = [re.sub(r"\((?:\(int\))?\(?(v_l\w+|t\d+)\)?\) \+ \((?:\(int\))?\(?\1\)?\)", r"\1 * 2", l) for l in L]
        if D != L:
            yield "flat2", D, gone


def _clean(u, k):
    return "\n".join("" if BARRIER in l and abs(i - k) < AROUND else VOL.sub("*(", l) if abs(i - k) < AROUND else l
                     for i, l in enumerate(u.lines))


def variants(u, focus):
    import nearmiss
    spots = [k for k in range(u.lo, u.hi) if VOL.search(u.lines[k]) or BARRIER in u.lines[k]] + list(focus)
    seen = {u.text}
    for k in list(dict.fromkeys(spots))[:12]:
        if not u.lo <= k < u.hi:
            continue
        near = _clean(u, k)
        w = nearmiss.Unit(near, u.va)
        if not w.ok:
            continue
        lo, hi = max(u.lo, k - 8), min(u.hi, k + 9)
        for r in (3, 7):
            for tag, L, gone in list(flat(w, k, r)) + [("drop", w.lines, set())]:
                forms = [(tag, L, [])]
                p = pairs(L, lo, hi)
                if p:
                    forms.append((tag + "+pair",) + p)
                for name, L2, decl in forms:
                    def text(M):
                        return "\n".join(M[:u.sig] + decl + [x for i, x in enumerate(M[u.sig:], u.sig) if i not in gone])
                    x = text(L2)
                    if x not in seen:
                        seen.add(x)
                        yield "%s@%d" % (name, k), x
                    if "int rrp" in x:
                        continue
                    for j in range(max(u.lo, k - 2), min(u.hi, k + 7)):
                        l = L2[j]
                        if j in gone or not l.rstrip().endswith(";") or re.match(r"\s*(?:if|while|return|for|\})", l):
                            continue
                        for a, b in args_of(l)[:4]:
                            e = l[a:b]
                            if re.fullmatch(r"[()\w -]*", re.sub(r"\((?:unsigned )?int\)", "", e)) and "v_l" not in e:
                                continue
                            M = list(L2)
                            M[j] = "{ int rrp; rrp = (int)(%s);\n%srrp%s }" % (e, l[:a], l[b:])
                            y = text(M)
                            if y not in seen:
                                seen.add(y)
                                yield "%s+arg@%d" % (name, k), y
