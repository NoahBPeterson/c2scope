"""structret.py: calls that fill a local and return its address, written as calls that return a class by value.

    t = (int)FUN_x((unsigned int)(&v_l8), a);      ->   t = (int)&(const il2c_rv2&)FUN_x(a);

cl passes a hidden pointer to a temporary for a function that returns a class with a constructor (any size) or a struct of
more than 8 bytes, and the callee returns that pointer. The machine code of the two forms can be the same, but c2 knows that
the temporary of the second one overlaps nothing else, so loads through the result move across stores (sched.md rule 4), and
the temporary shares its frame slot with those of other statements. variants(text, va) yields (tag, text); nothing here
decides which form the original had: the texts are compiled and compared.
"""
import re

CALL = re.compile(r"^(?P<i>\s*)(?P<t>t\d+) = \(int\)(?P<obj>\(\((?P<cls>C_\w+)\*\)\(.*\)\)->)?(?P<fn>FUN_\w+)\((?P<args>.*)\);$")
SLOT = re.compile(r"^\(unsigned int\)[(]*(?:\(int\)[(]*)*&(?P<v>v_l\w+)(?:\[(?P<k>\d+)\])?[)]*$")
PRE = "il2c_rv"


def split_args(s):
    out, d, a = [], 0, 0
    for i, c in enumerate(s):
        if c in "([":
            d += 1
        elif c in ")]":
            d -= 1
            if d < 0:
                return None
        elif c == "," and d == 0:
            out.append(s[a:i].strip())
            a = i + 1
    if d:
        return None
    return out + [s[a:].strip()] if s.strip() else []


def _close(s, i):
    """the index of the parenthesis that closes s[i]"""
    d = 0
    for j in range(i, len(s)):
        d += s[j] == "("
        d -= s[j] == ")"
        if d == 0:
            return j
    return -1


def sites(text):
    """[(line number, match, slot match, the other arguments, words)] of the calls that can be written so"""
    L = text.split("\n")
    dim = {m.group(1): int(m.group(2) or 1) for m in re.finditer(r"(?m)^ +(?:unsigned )?(?:int|float) (v_l\w+?)(?:\[(\d+)\])?;$", text)}
    out = []
    for n, l in enumerate(L):
        m = CALL.match(l)
        if not m:
            continue
        a = m.start("fn") + len(m.group("fn"))
        if _close(l, a) != len(l) - 2:                       # not one call to the end of the line
            continue
        args = split_args(m.group("args"))
        s = SLOT.match(args[0]) if args else None
        if not s or s.group("v") not in dim:
            continue
        t, k = m.group("t"), int(s.group("k") or 0)
        offs = [int(x or 0) for x in re.findall(r"\(char\*\)\(+(?:\(int\)\()?%s\)+(?: \+ (\d+))?" % t, text)]
        if not offs:
            continue
        near = [int(x) for x in re.findall(r"\b%s\[(\d+)\]" % s.group("v"), text) if int(x) > k]
        words = max(max(offs) // 4 + 1, 1)
        room = min(near + [dim[s.group("v")]]) - k
        out.append((n, m, s, args[1:], max(words, room if room <= 16 else words)))
    return out


def _params(text, m, n):
    """the declared types of the callee's parameters behind the first, or None"""
    if m.group("cls"):
        d = re.search(r"struct %s \{[^{}]*?\b%s\(([^()]*)\);" % (m.group("cls"), m.group("fn")), text)
    else:
        d = re.search(r"(?m)^extern \"C\" [^\n;()]*\b%s\(([^()]*)\);" % m.group("fn"), text)
    if not d:
        return None
    ps = split_args(d.group(1))
    if ps == ["..."]:
        return ["unsigned int"] * n
    return ps[1:] if len(ps) == n + 1 and "..." not in ps else None


def rewrite(text, chosen):
    """text with the calls of `chosen` (members of sites(text)) returning a class by value"""
    L, decl, over = text.split("\n"), {}, {}
    for n, m, s, args, words in chosen:
        ps = _params(text, m, len(args))
        if ps is None:
            continue
        key = (m.group("cls"), m.group("fn"))
        if over.setdefault(key, (words, ps))[0] < words:
            over[key] = (words, ps)
    if not over:
        return None
    for n, m, s, args, words in chosen:
        key = (m.group("cls"), m.group("fn"))
        if key not in over:
            continue
        w = over[key][0]
        decl[w] = "struct %s%d { int m[%d]; %s%d(); };" % (PRE, w, w, PRE, w)
        L[n] = "%s%s = (int)&(const %s%d&)%s%s(%s);" % (m.group("i"), m.group("t"), PRE, w, m.group("obj") or "", m.group("fn"), ", ".join(args))
    t = "\n".join(L)
    for (cls, fn), (w, ps) in over.items():
        p = ", ".join(ps)
        if cls:                                              # an overload beside the old declaration
            t = re.sub(r"(struct %s \{ ?)" % cls, lambda q: "%s%s%d %s(%s); " % (q.group(1), PRE, w, fn, p), t, count=1)
        else:
            t = re.sub(r'(?m)^(extern "C" [^\n;()]*\b%s\([^()]*\);)$' % fn, lambda q: "%s\n%s%d __cdecl %s(%s);" % (
                re.sub(r"^.*$", lambda z: z.group(0), q.group(1)) if len(re.findall(r"\b%s\(" % fn, t)) > 1 + sum(
                    1 for c in chosen if c[1].group("fn") == fn) else "", PRE, w, fn, p), t, count=1)
    # a slot nobody names any more
    for v in {c[2].group("v") for c in chosen}:
        if len(re.findall(r"\b%s\b" % v, t)) == 1:
            t = re.sub(r"(?m)^ +[^\n;(]*\b%s(?:\[\d+\])?;\n" % v, "", t)
    return "\n".join(decl[w] for w in sorted(decl)) + "\n" + t


PAIR = r"\(unsigned int\)[(]*(?:\(int\)[(]*)*\*\(int\*\)\(\(char\*\)\(%s\)\)[)]*"
USE = re.compile(r"^(?P<i>\s*)(?P<t>t\d+) = \(int\)&\((?P<ref>const (?P<cls>il2c_rv\d+)&)\)(?P<e>.*);$")


def nested(text):
    """The result used where it is read: `t = (int)&(const R&)f(a); g(*(int*)t, *(int*)(t + 4))` as `g(f(a))` (a class of
    two words passed by value) and a result read in one place as the call itself in that place."""
    L = text.split("\n")
    for n in range(len(L)):
        m = USE.match(L[n])
        if not m:
            continue
        t = m.group("t")
        w = re.compile(r"\b%s\b" % t)
        if sum(bool(re.match(r"\s*%s = " % t, l)) for l in L) != 1:
            continue
        use = [j for j in range(len(L)) if j != n and w.search(L[j]) and not re.match(r"^\s+\w+ %s;$" % t, L[j])]
        if len(use) != 1 or not n < use[0] <= n + 8:
            continue
        j, e = use[0], m.group("e")
        if any(re.search(r"[{}]|^\s*(?:case|default|break|return|goto)\b", l) for l in L[n + 1:j]) or re.match(r"\s*(?:while|for)\b|\s*\} while", L[j]):
            continue
        names = set(re.findall(r"\b(?:t\d+|v_l\w+|x\d+|a\d+)\b", e))
        if any(re.match(r"\s*(?:%s)\b[^=]* = " % "|".join(names), l) for l in L[n + 1:j] if names):
            continue
        k = len(w.findall(L[j]))
        if k == 2 and m.group("cls") == PRE + "2":
            f, a = None, None
            for q in re.finditer(r"\b(FUN_\w+)\(", L[j]):
                z = _close(L[j], q.end() - 1)
                a = split_args(L[j][q.end():z]) if z > 0 else None
                at = [i for i in range(len(a or []) - 1) if w.search(a[i]) and w.search(a[i + 1])]
                if at:
                    f = (q, z, at[0])
            ps = f and re.search(r"(?m)^(extern \"C\" )(\w[\w ]*?) (__cdecl|__stdcall) %s\((\.\.\.)\);$" % f[0].group(1), "\n".join(L))
            if not ps or not re.match(PAIR % t + "$", _args(L[j], f)[f[2]]):
                continue
            q, z, i = f
            a = _args(L[j], f)
            L[j] = L[j][:q.end()] + ", ".join(a[:i] + [e] + a[i + 2:]) + L[j][z:]
        elif k == 1:
            c = re.search(r"\*\((il2c_so\d+)\*\)\(\(char\*\)\(%s\)\);$" % t, L[j])
            d = re.search(r"^(\s*)\*\((il2c_so\d+)\*\)(\(\(char\*\).*\)) = ", L[j])
            if c and d and c.group(1) == "il2c_so" + m.group("cls")[len(PRE):]:
                L[j] = "%s*(%s*)%s = %s;" % (d.group(1), m.group("cls"), d.group(3), e)
            else:
                L[j] = w.sub(lambda _: "(int)&(%s)%s" % (m.group("ref"), e), L[j])
        else:
            continue
        L[n] = None
        L = [l if l is not None else "" for l in L]
    return "\n".join(L)


def _args(l, f):
    return split_args(l[f[0].end():f[1]])


def variants(text, va=None, most=6):
    """(tag, text): every such call; then the calls of one function; then one call at a time."""
    if PRE in text:
        return
    S, seen = sites(text), set()
    names = list(dict.fromkeys(s[1].group("fn") for s in S))
    sel = [("byval", S)] + [("byval:" + f[4:], [s for s in S if s[1].group("fn") == f]) for f in names]
    sel += [("byval@%d" % s[0], [s]) for s in S]
    for tag, c in sel:
        k = tuple(s[0] for s in c)
        if not c or k in seen or len(seen) >= most:
            continue
        seen.add(k)
        t = rewrite(text, c)
        if t:
            i = nested(t)
            if i != t:
                yield tag + "+in", i
            yield tag, t
