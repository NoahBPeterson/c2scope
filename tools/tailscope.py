"""tailscope.py: a call the original leaves through by a jump, written so that cl can do the same.

cl turns a last call into a jump only when no local whose address went to someone else is still in scope there, and
when the arguments are not themselves locals in memory. The lift knows from the code which calls are jumps; the
text then says the rest: such locals live in a block that ends before the call (an inlined helper's locals, a loop's,
in the source), an argument stored into this function's own argument slots is simply the argument, and an object
read out of a local that is gone by then is read before the call (through a pointer of its own)."""
import os

import textre as re

ON = os.environ.get("L2C_TAILSCOPE", "1") == "1"
_CALL = re.compile(r"^( +)(?:(t\w+) = (?:\(\w+(?: \w+)*\))?\(?)?"
                   r"(?:\(\((il2c_vc\w+|C_\w+)\*\)\((.+?)\)\)->(s\d+|FUN_[0-9a-f]{8})|(FUN_[0-9a-f]{8}))\((.*)\)\)?;$")
_DECL = re.compile(r"^( +)(?:unsigned )?(?:int|float|char|short|double|__int64|il2c_so\w+|__m128) ([xyv]\w+)((?:\[\d+\])*);$")


def targets(lf):
    """What the function's tail jumps go to: ('F', name) of a function, ('S', n) of a vtable's slot n. {target: how many}"""
    out = {}
    for k, i in enumerate(lf.ins):
        if i.mnemonic != "jmp" or not lf.is_tailjmp(i):
            continue
        o = i.op_str
        if o.startswith("0x"):
            t = "F", "FUN_%08x" % int(o, 16)
            out[t] = out.get(t, 0) + 1
            continue
        m = re.match(r"dword ptr \[e\w\w(?: \+ (\w+))?\]$", o)
        if not m:
            for j in range(k - 1, max(k - 12, -1), -1):
                q = lf.ins[j]
                if q.op_str.startswith(o + ", "):
                    m = re.match(r"e\w\w, dword ptr \[e\w\w(?: \+ (\w+))?\]$", q.op_str)
                    break
        if m:
            t = "S", "s%d" % (int(m.group(1) or "0", 0) // 4)
            out[t] = out.get(t, 0) + 1
    return out


def _ind(l):
    return len(l) - len(l.lstrip(" "))


def _last(ls, k, v):
    """Is the call at line k the last thing the function does (its value v returned, if it has one)?"""
    j = k + 1
    while j < len(ls):
        s = ls[j].strip()
        if v and re.match(r"return (?:\([\w ]+\))?\(?%s\)?;$" % v, s):
            return True
        if s == "return;":
            return not v
        if s == "} else {":
            d = _ind(ls[j])
            j += 1
            while j < len(ls) and not (_ind(ls[j]) == d and ls[j].strip() == "}"):
                j += 1
        elif s != "}":
            return False
        elif _ind(ls[j]) == 0:
            return not v
        else:
            # (the end of a loop or a switch is not the end of what follows it)
            d = _ind(ls[j])
            h = next((x for x in range(j - 1, -1, -1) if _ind(ls[x]) == d and ls[x].strip().endswith("{") and
                      ls[x].strip() != "} else {"), None)
            if h is None or re.match(r"(?:for|while|do|switch)\b", ls[h].strip()):
                return False
        j += 1
    return False


def _args(s):
    """An argument list's items."""
    out, d, b = [], 0, 0
    for k, c in enumerate(s):
        d += (c == "(") - (c == ")")
        if c == "," and not d:
            out.append(s[b:k].strip())
            b = k + 1
    return out + [s[b:].strip()] if s.strip() else []


def _inline(ls, k):
    """`x4 = V; f(x4)` with x4 the slot the argument is passed in: `f(V)`. -> the call's line now"""
    m = _CALL.match(ls[k])
    args = _args(m.group(7))
    j = k - 1
    while j >= 0:
        q = re.match(r"^( +)\*\((int|float)\*\)&\(?([xa]\d+)\)? = (.*);$", ls[j])
        if not q or q.group(1) != m.group(1):
            if re.match(r"^ +t\w+ = \(int\)\((?:t\d+|\(int\)\(self\))\);$", ls[j]):       # (`t9 = t2;`: the object's copy)
                j -= 1
                continue
            break
        x, V = q.group(3), q.group(4)
        at = [n for n, a in enumerate(args) if re.search(r"\b%s\b" % x, a)]
        body = "\n".join(ls[k + 1:])
        if len(at) != 1 or not re.match(r"^\(*(?:(?:unsigned )?\w+\)\(*)*%s\)*$" % x, args[at[0]]) or \
                any(re.search(r"\b%s\b" % x, l) for l in ls[j + 1:k]) or re.search(r"\b%s\b" % x, m.group(4) or ""):
            break
        args[at[0]] = re.sub(r"\b%s\b" % x, lambda _h: "(%s)" % V, args[at[0]])
        del ls[j]
        k -= 1
        j -= 1
    a, b = m.span(7)
    ls[k] = m.string[:a] + ", ".join(args) + m.string[b:]
    return k


def _scope(ls, k):
    """The locals whose address is passed on and that are in scope at line k though nothing after uses them, in a
    block of their own that ends before it. -> the call's line now, or None: one of them cannot be"""
    d = _ind(ls[k])
    blocks, j = [], k                                   # the blocks around line k: their first lines, inner first
    for x in range(k - 1, -1, -1):
        if ls[x].strip() and _ind(ls[x]) < d:
            blocks.append(x)
            d = _ind(ls[x])
    for h in blocks:
        ind = _ind(ls[h]) + 4
        esc = []
        for x in range(h + 1, k):
            m = _DECL.match(ls[x])
            if m and len(m.group(1)) == ind and re.search(r"&\(?%s\b(?!\[)" % m.group(2), "\n".join(ls[x + 1:k])):
                esc.append((x, m.group(2)))
        if not esc:
            continue
        names = [v for _, v in esc]
        for l in ls[min(x for x, _ in esc):k]:            # (a pointer to one, kept in a temporary)
            m = re.match(r"^ +(t\w+) = \(int\)\((?:\(int\)&\(?(\w+)\)?|(t\w+)(?: \+ \(int\)\d+)?)\);$", l)
            if m and (m.group(2) or m.group(3)) in names and m.group(1) not in names:
                names.append(m.group(1))
        use = re.compile(r"\b(?:%s)\b" % "|".join(names))
        end = max(y for y in range(min(x for x, _ in esc), k + 1) if use.search(ls[y]))
        while end < k and not (_ind(ls[end]) == ind and re.search(r"[;}]$", ls[end]) and
                               not re.match(r"^ *\} else \{$", ls[end + 1]) and not ls[end].endswith("{")):
            end += 1
        if end >= k:
            return None
        top = min(x for x, _ in esc)
        out, keep = [], []
        after = "\n".join(ls[end + 1:])
        for x in range(top, end + 1):
            m = re.match(r"^ {%d}(?=\w)(?!return|goto|else|break|continue)[\w ]+[ *](\w+)(?:\[\d+\])*;$" % ind, ls[x])
            m2 = re.match(r"^ {%d}(?=\w)[\w ]+\* (?:__restrict )?(\w+) = " % ind, ls[x])
            if m and re.search(r"\b%s\b" % m.group(1), after):
                out.append(ls[x])
                continue
            if m2 and re.search(r"\b%s\b" % m2.group(1), after):
                return None
            keep.append("    " + ls[x] if ls[x] else ls[x])
        pad = " " * ind
        ls[top:end + 1] = out + [pad + "{"] + keep + [pad + "}"]
        k += 2
    return k


def tails(text, lf):
    if not ON or "&" not in text:
        return None
    want = targets(lf)
    if not want:
        return None
    i = text.rfind('extern "C"')
    if i < 0 or "\n{\n" not in text[i:]:
        return None
    ls = text[i:].split("\n")
    def wanted(k):
        m = _CALL.match(ls[k])
        t = m and ("S" if m.group(5) and m.group(5)[0] == "s" else "F", m.group(5) or m.group(6))
        return t if t in want and _last(ls, k, m.group(2)) else None
    seen = {}
    for k in range(len(ls)):
        t = wanted(k)
        seen[t] = seen.get(t, 0) + 1
    k, n = 0, 0
    while k < len(ls):
        t = wanted(k)
        if t and seen[t] <= want[t]:                     # (more such calls than jumps: which ones are calls there?)
            k = _inline(ls, k)
            m = _CALL.match(ls[k])
            q = _scope(ls, k)
            k = k if q is None else q
            o = m.group(4) or ""
            f = re.match(r"^\(*(?:int\)\()?(t\d+)\)*$", o)
            if f and m.group(3).startswith("il2c_vc") and not m.group(2) and \
                    re.search(r"(?m)^ +%s = \(int\)\((?:\(\*\(int\*\)&)?v_l\d+(?:\[\d+\]\))?\);$" % f.group(1), "\n".join(ls[:k])):
                n += 1
                p, T = m.group(1), m.group(3)
                ls[k:k + 1] = [p + "{", "%s    %s* __restrict il2c_tl%d = (%s*)(%s);" % (p, T, n, T, o),
                               "%s    il2c_tl%d->%s(%s);" % (p, n, m.group(5), m.group(7)), p + "}"]
                k += 3
        k += 1
    new = text[:i] + "\n".join(ls)
    return new if new != text else None
