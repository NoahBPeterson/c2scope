"""Lifted C++ rewritten so that MSVC's IL of it has fewer copies the IL of the real C++ lacks (il2c_lift.unit, /O2).

floatcasts(text): a cast to float of a value that is a float already, `(float)(a * b)` with a and b floats. c2's front
end gives such a cast its own assignment (`v7 <- = v6`, IL at Lower's entry) that no later pass removes, and every
later register and instruction moves (Spore 0101bad0: `(float)(((float)(*(int*)p)) * (float)(0.001f))` has two copies
the real `(float)*p * 0.001f` has not). A cast that converts (an int, a double) stays.
floatparens: the same for parentheses. cl keeps a floating-point expression's grouping, and each pair of parentheses
around a float or double value is one more assignment in the IL (`((t * t)) + c`: two copies of the product); an int
expression's pairs cost nothing (c2 propagates int copies). Only the pairs the order of operations needs stay.
floatfold: a float temporary assigned a computed value is one more copy too; folded where it is read once.
(All three on every variant: ilshape.variants. +1 match of 1,200 solved Spore functions alone, 0101bad0 with ifelse.)

Variants that can lose, added last (shapes): guards (`if (c) {S} return k;` as `if (!c) return k; S return k;`),
boolret (an int function whose returns are bytes and 0 / 1 values as bool), ifelse (`t = a; if (c) t = b;` as two
arms), retswap (`if (c) return a; return b;` the other way round).
"""
import textmemo
import textre as re

_DECL = re.compile(r"^\s+float (t\d+|v_\w+|x\d+);$", re.M)
_PARAM = re.compile(r"\bfloat (a\d+|p\d+)\b")
_FLIT = re.compile(r"^-?\d+\.\d*(?:e[-+]?\d+)?f$|^-?\d+(?:\.\d*)?e[-+]?\d+f$")
_IDENT = re.compile(r"^[A-Za-z_]\w*$")
_DLIT = re.compile(r"^-?\d+\.\d*(?:e[-+]?\d+)?$|^-?\d+(?:\.\d*)?e[-+]?\d+$")


def _close(s, i):
    """The index of the parenthesis closing the one at s[i]."""
    d = 0
    for j in range(i, len(s)):
        c = s[j]
        if c == "(":
            d += 1
        elif c == ")":
            d -= 1
            if d == 0:
                return j
    return -1


@textmemo.memo
def _top_ops(s):
    """[(index, operator)] of the binary operators at depth 0 of s."""
    out, d, i, prev = [], 0, 0, "op"
    while i < len(s):
        c = s[i]
        if c in "([":
            d += 1
            prev = "op"
            i += 1
            continue
        if c in ")]":
            d -= 1
            prev = "val"
            i += 1
            continue
        if c.isspace():
            i += 1
            continue
        two = s[i:i + 2]
        if two in ("->", "::"):
            i += 2
            prev = "op"
            continue
        if two in ("<<", ">>", "<=", ">=", "==", "!=", "&&", "||"):
            if d == 0:
                out.append((i, two))
            i += 2
            prev = "op"
            continue
        if c in "+-*/%<>&|^?:=,!~":
            if d == 0 and prev == "val" and c not in "!~":
                out.append((i, c))
            prev = "op"
            i += 1
            continue
        prev = "val"
        i += 1
    return out


def fptype(s, fl, dl=()):
    """"f" when expression s is a float, "d" a double, else None: casts, loads, literals, variables, and + - * / of
    them."""
    s = s.strip()
    if not s:
        return None
    ops = _top_ops(s)
    if ops:
        if any(o not in "+-*/" for _i, o in ops):
            return None
        parts, k = [], 0
        for i, _o in ops:
            parts.append(s[k:i])
            k = i + 1
        parts.append(s[k:])
        ts = [fptype(p, fl, dl) for p in parts]
        return None if None in ts else "d" if "d" in ts else "f"
    if s.startswith("-"):
        return fptype(s[1:], fl, dl)
    if s.startswith("("):
        j = _close(s, 0)
        if j < 0:
            return None
        if j == len(s) - 1:
            return fptype(s[1:-1], fl, dl)
        head = s[1:j].strip()
        return "f" if head == "float" else "d" if head == "double" else None
    if s.startswith(("*(float*)", "*(float *)")):
        return "f"
    if s.startswith(("*(double*)", "*(double *)")):
        return "d"
    if _FLIT.match(s):
        return "f"
    if _DLIT.match(s):
        return "d"
    if _IDENT.match(s):
        return "f" if s in fl else "d" if s in dl else None
    return None


def is_float(s, fl):
    return fptype(s, fl) == "f"


def _names(text, ty):
    """The variables and parameters of the lifted function declared `ty`."""
    out = set(re.findall(r"(?m)^\s+%s (t\d+|v_\w+|x\d+);$" % ty, text))
    for m in re.finditer(r"(?m)^\S[^\n]*\bFUN_[0-9a-f]{8}\(([^)]*)\)\s*$", text):
        out |= set(re.findall(r"\b%s (\w+)" % ty, m.group(1)))
    return out


@textmemo.memo
def floatcasts(text):
    fl, dl = _names(text, "float"), _names(text, "double")
    for ty, tc in (("float", "f"), ("double", "d")):
        out, i, n = [], 0, 0
        pre = "(%s)(" % ty
        while True:
            k = text.find(pre, i)
            if k < 0:
                out.append(text[i:])
                break
            j = _close(text, k + len(pre) - 1)
            inner = text[k + len(pre):j] if j > 0 else ""
            if j > 0 and fptype(inner, fl, dl) == tc and (_top_ops(inner) or PARENS[0] or
                                                          inner.lstrip("( ").startswith(ty + ")")):
                out.append(text[i:k] + "(")     # the cast dropped; the parentheses kept
                n += 1
            else:
                out.append(text[i:k + len(pre)])
            i = k + len(pre)
        text = "".join(out) if n else text
    return floatparens(text, fl, dl) if PARENS[0] else text


PARENS = [True]
_PREC = {"*": 13, "/": 13, "%": 13, "+": 12, "-": 12, "<<": 11, ">>": 11, "<": 10, "<=": 10, ">": 10, ">=": 10,
         "==": 9, "!=": 9, "&": 8, "^": 7, "|": 6, "&&": 5, "||": 4, "?": 3, ":": 3, "=": 2, ",": 1}


def _prec(e):
    """The precedence of expression e's outermost operator (16: a primary, 14: a unary or a cast)."""
    e = e.strip()
    ops = _top_ops(e)
    if ops:
        return min(_PREC.get(o, 1) for _i, o in ops)
    if e[:1] in "-!~*&":
        return 14
    if e.startswith("("):
        j = _close(e, 0)
        if j == len(e) - 1:
            return 16
        return 14                                 # a cast
    return 16


def floatparens(text, fl, dl=()):
    """Parentheses around a float value that change nothing written without them (`((a * b)) + c`: `a * b + c`).
    c2's front end keeps each pair as an assignment of its own (cl keeps a float expression's grouping: Spore
    00c88870, `x * x + y * y + z * z` against `((((x * x)) + ((y * y))))`), so only the pairs the order of operations
    needs stay, as a source has them."""
    out, fl, dl = [], frozenset(fl), frozenset(dl)
    named = re.compile("|".join(sorted(re.escape(v) for v in fl | dl)) or r"(?!)").search
    for line in text.split("\n"):
        if "(" in line and ("float" in line or "double" in line or "." in line or named(line)):
            try:
                line = _parens_line(line, fl, dl)
            except Exception:
                pass
        out.append(line)
    return "\n".join(out)


@textmemo.memo
def _parens_line(text, fl, dl):
    for _round in range(400):
        hit = None
        for m in re.finditer(r"\(", text):
            i = m.start()
            k = i - 1
            while k >= 0 and text[k] == " ":
                k -= 1
            pc = text[k] if k >= 0 else "\n"
            if (pc.isalnum() or pc in "_)]") and not text[:k + 1].endswith(" return"):
                continue                          # a call's or a cast's operand parentheses
            j = _close(text, i)
            if j < 0:
                continue
            inner = text[i + 1:j]
            if "\n" in inner or ";" in inner or "{" in inner or not inner.strip():
                continue
            if re.match(r"^\s*(?:(?:un)?signed |const |volatile |struct )*[A-Za-z_]\w*(?: \w+)?\s*\**\s*$", inner) and \
                    not inner.strip() in fl and not inner.strip() in dl:
                continue                          # a type: a cast
            if not fptype(inner, fl, dl):
                continue
            p = _prec(inner)
            # the operator to the left (the pair its right operand) and to the right (its left operand)
            left = text[max(0, k - 1):k + 1]
            lop = None
            if pc in "(,\n;{" or text[:k + 1].rstrip().endswith(("return", "= ")) or (pc == "=" and left not in ("==", "!=", "<=", ">=")):
                lop = 0
            elif left in ("<<", ">>", "<=", ">=", "==", "!=", "&&", "||"):
                lop = _PREC[left]
            elif pc in "+-*/%<>&|^":
                # binary, or unary when what precedes it is an operator too
                q = k - 1
                while q >= 0 and text[q] == " ":
                    q -= 1
                if q >= 0 and (text[q].isalnum() or text[q] in "_)]"):
                    lop = _PREC[pc]
                else:
                    lop = 14                      # a unary minus / deref: only a primary may lose its pair
            elif pc in "?:":
                lop = 3
            else:
                continue
            r = j + 1
            while r < len(text) and text[r] == " ":
                r += 1
            rc = text[r:r + 2]
            if rc[:1] in "),;]" or rc[:1] == "":
                rop = 0
            elif rc in _PREC:
                rop = _PREC[rc]
            elif rc[:1] in _PREC:
                rop = _PREC[rc[:1]]
            else:
                continue
            if lop and not (p > lop):
                continue
            if rop and not (p >= rop):
                continue
            if lop == 14 and p < 16:
                continue
            hit = (i, j)
            break
        if not hit:
            break
        i, j = hit
        text = text[:i] + text[i + 1:j] + text[j + 1:]
    return text


def floatfold(text):
    """A float temporary assigned a computed value and read once, written at its use (foldtmp's rules): c2 gives a
    named float its own assignment (`t = a * b;`: `v7 <- = v6`) where the expression has none (Spore 00c88870)."""
    import foldtmp
    return foldtmp.fold(text, "float")


def variants(vs):
    """unit()'s variants, each with its float casts and float temporaries as above (L2C_FLOATCASTS, L2C_FLOATFOLD),
    and right after it the variant as it was (`+fpgroup`, where that differs): a source may have had the grouping
    (an inlined helper's parameters, Spore 00c37890's `sqrt(((x * x) + (y * y)) + (z * z))` matches only so)."""
    import os
    out, seen = [], set()
    for n, t0 in vs:
        t = t0
        try:
            if os.environ.get("L2C_FLOATCASTS", "1") == "1":
                t = floatcasts(t)
            if os.environ.get("L2C_FLOATFOLD", "1") == "1":
                t = floatfold(t)
        except Exception:
            pass
        for n_, t_ in ((n, t), (n + "+fpgroup", t0)):
            if t_ not in seen:
                seen.add(t_)
                out.append((n_ if t_ is t or t_ != t else n, t_))
    return out


_NEG = {"==": "!=", "!=": "==", "<": ">=", ">=": "<", ">": "<=", "<=": ">"}


def negate(c):
    """!(c), a single comparison turned around (`a == b`: `a != b`), else `!(c)`."""
    c = c.strip()
    while c.startswith("(") and _close(c, 0) == len(c) - 1:
        c = c[1:-1].strip()
    ops = _top_ops(c)
    if len(ops) == 1 and ops[0][1] in _NEG:
        i, o = ops[0]
        return "%s %s %s" % (c[:i].strip(), _NEG[o], c[i + len(o):].strip())
    return "!(%s)" % c


def _block_end(ls, k):
    """The line closing the block a line `... {` at k opens (same indentation, `}`), or None."""
    ind = ls[k][:len(ls[k]) - len(ls[k].lstrip())]
    for j in range(k + 1, len(ls)):
        if ls[j].startswith(ind + "}"):
            return j
        if ls[j].strip() and not ls[j].startswith(ind + " "):
            return None
    return None


@textmemo.memo
def guards(text, deep=True):
    """`if (c) { S } T` closing the function, where S can fall out of the if and T is a short exit (a few plain
    statements and the return): `if (!c) { T } S T`, the early return the source wrote (`if (p == 0) return false;`:
    the IL has the return's block first and the branch turned around; Spore 00edcf30). deep: again inside S."""
    ls = text.split("\n")
    st = next((k for k, l in enumerate(ls) if l == "{" and k and re.search(r"\bFUN_[0-9a-f]{8}\(", ls[k - 1])), None)
    if st is None:
        return None
    en = next((k for k in range(st + 1, len(ls)) if ls[k] == "}"), None)
    if en is None:
        return None
    changed = False
    ind = "    "
    for _round in range(8 if deep else 1):
        tail_start = en
        while tail_start - 1 > st and en - tail_start < 3 and \
                re.match(r"^    (?:return\b[^;]*;|t\d+ = [^;]*;)$", ls[tail_start - 1]):
            tail_start -= 1
        tail = ls[tail_start:en]
        if not tail or not tail[-1].strip().startswith("return") or ls[tail_start - 1] != ind + "}":
            break
        k = tail_start - 2                         # the `if (c) {` whose block ends where the tail starts
        while k > st and not (ls[k].startswith(ind + "if (") and ls[k].endswith(") {")):
            if ls[k].startswith(ind) and not ls[k].startswith(ind + " "):
                k = -1
                break
            k -= 1
        if k <= st or _block_end(ls, k) != tail_start - 1:
            break
        inner = ls[k + 1:tail_start - 1]
        if not inner or re.match(r"^\s+(?:return\b|break;|continue;|goto )", inner[-1]) or any(
                re.match(r"^\s*(?:L\w+:|case |default:)", x) or re.search(r"\bgoto\b", x) for x in inner):
            break
        # a break / continue of a loop around this if would change meaning once the arm is the function's level
        if any(re.search(r"\b(?:break|continue);", x) for x in inner) and not all(
                re.search(r"^\s+(?:do|while|for|switch)\b", y) for y in []):
            loops = [x for x in inner if re.match(r"^\s+(?:do \{|while \(|for \(|switch \()", x)]
            if not loops:
                break
        # the tail must not read what S writes (it now also runs without S)
        written = set(re.findall(r"^\s+(t\d+) = ", "\n".join(inner), re.M))
        tdefs = set(re.findall(r"^\s+(t\d+) = ", "\n".join(tail), re.M))
        if (set(re.findall(r"\bt\d+\b", "\n".join(tail))) - tdefs) & written:
            break
        c = ls[k][len(ind) + 4:-3]
        new = [ind + "if (%s) {" % negate(c)] + ["    " + x for x in tail] + [ind + "}"] + \
              [x[4:] if x.startswith(ind + "    ") else x for x in inner] + tail
        ls = ls[:k] + new + ls[en:]
        en = k + len(new)
        changed = True
    return "\n".join(ls) if changed else None


@textmemo.memo
def boolret(text):
    """An int function some of whose returns are bytes (`xor al, al`: an unsigned char) and the rest 0 / 1 values
    (`x & 1`, a compare, 0 or 1) as the bool function it is, each value returned as it is (`return (x >> 2) & 1;`:
    the and stays a 4-byte and in the IL, where `(bool)(t)` narrows it; Spore 00edcf30). None when it does not fit."""
    m = re.search(r'(?m)^(extern "C" )?int (__\w+ FUN_[0-9a-f]{8}\(.*\))$', text)
    if not m:
        return None
    body = text[m.end():]
    uc = set(re.findall(r"(?m)^\s+unsigned char (t\d+);$", body))
    rets = re.findall(r"(?m)^\s+return (.+);$", body)
    if not rets:
        return None
    byte = 0

    def zero_one(e, depth=0):
        if e.startswith("(int)(") and _close(e, 5) == len(e) - 1:
            e = e[6:-1].strip()
        while e.startswith("(") and _close(e, 0) == len(e) - 1:
            e = e[1:-1].strip()
        if re.match(r"^(?:\(int\))?\(?[01]\)?$", e):
            return True
        ops = _top_ops(e)
        if ops and ops[-1][1] == "&" and re.match(r"^\s*\(?(?:\(int\))?\s*1\)?\s*$", e[ops[-1][0] + 1:]):
            return True
        if len(ops) == 1 and ops[0][1] in _NEG:
            return True
        if re.match(r"^t\d+$", e) and depth < 3:
            ds = re.findall(r"(?m)^\s+%s = (.+);$" % e, body)
            return bool(ds) and not re.search(r"\b%s (?:[-+*/|&^]|<<|>>)= " % e, body) and \
                all(zero_one(d, depth + 1) for d in ds)
        return False
    for r in rets:
        e = r
        if e.startswith("(int)(") and _close(e, 5) == len(e) - 1:
            e = e[6:-1].strip()
        if e in uc or e.startswith("(unsigned char)") and not _top_ops(e[len("(unsigned char)"):]):
            byte += 1
            continue
        if zero_one(e):
            continue
        return None
    if not byte:
        return None

    def ret(mm):
        e = mm.group(2)
        if e.startswith("(int)(") and _close(e, 5) == len(e) - 1:
            e = e[6:-1].strip()
        if e in uc or e.startswith("(unsigned char)"):
            return "%sreturn (bool)(%s);" % (mm.group(1), e)
        return "%sreturn %s;" % (mm.group(1), e)
    body = re.sub(r"(?m)^(\s+)return (.+);$", ret, body)
    return text[:m.start()] + (m.group(1) or "") + "bool " + m.group(2) + body


_IFSET = re.compile(r"(?m)^( +)(t\d+) = ([^;\n]+);\n\1if \(([^\n]*)\) \{\n\1    \2 = ([^;\n]+);\n\1\}\n")


@textmemo.memo
def ifelse(text, flip=True):
    """`t = a; if (c) { t = b; }` as the source's two arms, `if (!c) { t = a; } else { t = b; }` (flip; else
    `if (c) { t = b; } else { t = a; }`): the first value is a block of its own in the IL, not a copy ahead of the
    test (Spore 0101bad0: `p = n < 100 ? &n : &k`). Only when neither c nor b reads t and neither value calls."""
    import foldtmp

    def rep(m):
        ind, t, a, c, b = m.groups()
        if re.search(r"\b%s\b" % t, c + ";" + b) or foldtmp.calls(a) or foldtmp.calls(b) or foldtmp.calls(c):
            return m.group(0)
        if flip:
            return "%sif (%s) {\n%s    %s = %s;\n%s} else {\n%s    %s = %s;\n%s}\n" % (
                ind, negate(c), ind, t, a, ind, ind, t, b, ind)
        return "%sif (%s) {\n%s    %s = %s;\n%s} else {\n%s    %s = %s;\n%s}\n" % (ind, c, ind, t, b, ind, ind, t, a, ind)
    x = _IFSET.sub(rep, text)
    return x if x != text else None


_RETS = re.compile(r"(?m)^( +)if \(([^\n]*)\) \{\n((?:\1    t\d+ = [^;\n]+;\n)?)\1    (return [^;\n]+;)\n\1\}\n"
                   r"((?:\1t\d+ = [^;\n]+;\n)?)\1(return [^;\n]+;)\n")


@textmemo.memo
def retswap(text):
    """`if (c) { return a; } return b;` as `if (!c) { return b; } return a;`: which of two returns the source wrote
    under the if (the IL has that one's block first; Spore 0100fb00, `if (bit) return false; return true;`)."""
    def rep(m):
        ind, c, sa, ra, sb, rb = m.groups()
        sa = "".join(ind + x.strip() + "\n" for x in sa.split("\n") if x.strip())
        sb = "".join(ind + "    " + x.strip() + "\n" for x in sb.split("\n") if x.strip())
        return "%sif (%s) {\n%s%s    %s\n%s}\n%s%s%s\n" % (ind, negate(c), sb, ind, rb, ind, sa, ind, ra)
    x = _RETS.sub(rep, text)
    return x if x != text else None


def shapes(vs, fold):
    """Variants with the forms above that can lose (il2c_lift.unit adds them last): the early returns (guards), the
    bool function (boolret), the two-armed assignment (ifelse), each also folded."""
    out = []
    for n, t in vs[:3]:
        for tag, fn in (("+guard", guards), ("+bool", boolret), ("+bool+guard", lambda x: guards(boolret(x) or "")),
                        ("+ifelse", ifelse), ("+ifelse2", lambda x: ifelse(x, False)), ("+retswap", retswap),
                        ("+guard+retswap", lambda x: retswap(guards(x) or ""))):
            try:
                x = fn(t)
            except Exception:
                x = None
            if x:
                out.append((n + tag, x))
                if fold:
                    out.append((n + tag + "+fold", fold(x)))
    return out
