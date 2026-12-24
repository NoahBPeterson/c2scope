"""A call's result passed straight to the next call, written as a nested call (il2c_lift.unit, a variant).

The lifter names every call result (`t5 = FUN_a(); t9 = ((C_b*)(t5))->FUN_b();`). To cl a named variable is a
local of its own: MSVC's IL has `v1 <- = v0` after the call and the argument reads v1, where the source's
`GetEditorUI()->GetPropertyLayout()` passes the call's result itself (Spore 005c70d0). foldtmp leaves a call result
read by another call alone (`calls(rest)`), since the evaluation order may change.

cl evaluates a call's stack arguments right to left, each pushed as it is computed, and the object of a member call
last (after the pushes). So `t = f(..); g(.., t)` and `g(.., f(..))` compute in the same order when t is the
rightmost argument, and `t = f(..); t->m()` and `f(..)->m()` when m has no stack arguments. Only those fold: t
assigned once and read once, in the statement right after (same block), as the operand of that statement's outer
call. (`g(f(), x)` with x pushed before f is lift2il's nested call: il2c_lift.nest_calls.)
"""
import collections
import textmemo
import textre as re

DECL = re.compile(r"^\s+(?:int|unsigned int|short|unsigned short|char|unsigned char|bool) (t\d+);$")
DEF = re.compile(r"^(\s+)(t\d+) = (.+);$")
CALLEE = re.compile(r"(?:\bFUN_[0-9a-f]{8}|->s\d+)\($")


def _close(s, i):
    """Index of the parenthesis closing the one at s[i]."""
    d = 0
    for j in range(i, len(s)):
        if s[j] == "(":
            d += 1
        elif s[j] == ")":
            d -= 1
            if d == 0:
                return j
    return None


def _calls(s):
    """(callee start, open paren, close paren) of each direct call in s (FUN_xxxxxxxx( or ->sN()."""
    out = []
    for m in re.finditer(r"\bFUN_[0-9a-f]{8}\(|->s\d+\(", s):
        o = m.end() - 1
        c = _close(s, o)
        if c is not None:
            out.append((m.start(), o, c))
    return out


def _bare(x, t):
    """x is t alone in casts and parentheses."""
    x = x.strip()
    for _ in range(12):
        y = re.sub(r"^\((?:unsigned )?(?:int|char|short|bool)\)", "", x).strip()
        if y.startswith("(") and _close(y, 0) == len(y) - 1:
            y = y[1:-1].strip()
        if y == x:
            break
        x = y
    return x == t


def _args(s, o, c):
    """The top-level argument texts of the call whose parentheses are s[o], s[c]."""
    out, d, st = [], 0, o + 1
    for j in range(o + 1, c):
        if s[j] == "(":
            d += 1
        elif s[j] == ")":
            d -= 1
        elif s[j] == "," and d == 0:
            out.append((st, j))
            st = j + 1
    if s[st:c].strip():
        out.append((st, c))
    return out


def _outer(stmt):
    """The statement's outer call: (start, open, close), when the statement is `CALL;` or `x = (cast)CALL;`."""
    body = stmt.strip()
    m = re.match(r"^(?:t\d+|v_l\w+) = (?:\((?:unsigned )?(?:int|char|short|bool|float|double)\))?", body)
    rest = body[m.end():] if m else body
    if not rest.endswith(";"):
        return None
    rest = rest[:-1]
    cs = _calls(rest)
    if not cs:
        return None
    off = len(stmt) - len(stmt.lstrip()) + (m.end() if m else 0)
    outer = [x for x in cs if x[2] == len(rest) - 1]
    if not outer:
        return None
    return tuple(v + off for v in outer[0])


def _site(stmt, t):
    """Where t stands in the statement's outer call, when folding it keeps cl's order: (start, end) of the text to
    replace, else None."""
    oc = _outer(stmt)
    if oc is None:
        return None
    a, o, c = oc
    args = _args(stmt, o, c)
    if args and _bare(stmt[args[-1][0]:args[-1][1]], t):
        # (a virtual call's table would then be read before t's call: il2c_lift.vtable_first writes the ones that do)
        return None if stmt[a:a + 3] == "->s" else args[-1]
    if not args or stmt[a:a + 2] == "->":
        # the object: `((C_x*)(...t...))->FUN_x()` / `((il2c_vcN*)(...t...))->sN(..)` (a virtual call's object
        # comes first, its table read before the pushes: `x->n()->m(a)` calls n, then pushes a)
        if not (stmt[a:a + 2] == "->" or stmt[:a].endswith("->")):
            return None
        m = re.search(r"\(\((?:C_[0-9a-f]{8}|il2c_vc\d+)\*\)(\(.*\))\)->(?:FUN_[0-9a-f]{8}|s\d+)\($", stmt[:o + 1])
        if m and _bare(m.group(1), t):
            return m.span(1)
    return None


def _dead_after(lines, j, ind, t):
    """t's value is not read after statement j: j writes t, or the straight run after it writes t before reading it."""
    if re.match(r"^%s%s = " % (ind, t), lines[j]):
        return True
    for q in range(j + 1, len(lines)):
        s = lines[q]
        if s is None or not s.strip():
            continue
        if not s.startswith(ind) or s[len(ind)] == " " or CTL.match(s):
            return False
        if re.search(r"\b%s\b" % t, s):
            m = re.match(r"^%s%s = (.*)$" % (ind, t), s)
            return bool(m) and not re.search(r"\b%s\b" % t, m.group(1))
    return False


def _indent(s):
    return len(s) - len(s.lstrip())


def _jumps(lines):
    """Is there a goto or a label among the lines?"""
    return any(x is not None and ("goto" in x or "L" in x and ":" in x) and re.search(r"\bgoto\b|^\s*L\w+:", x)
               for x in lines)


def _indents(lines):
    """Each line's indentation, None for an empty one."""
    return [_indent(x) if x and x.strip() else None for x in lines]


def _dead_later(lines, j, t, jumps=None, inds=None):
    """Structured code, no loop around statement j and no goto: control after j only moves down the text, so t's value
    is dead after j when each later read of t has a write of t above it in its own block, after j. jumps: _jumps(lines),
    inds: _indents(lines) (a line gone since may still have its number), where the caller has them."""
    if _jumps(lines) if jumps is None else jumps:
        return False
    inds = inds or _indents(lines)
    lvl = inds[j]
    for q in range(j - 1, -1, -1):              # the blocks around j: none a loop
        n = inds[q]
        if n is None or n >= lvl:
            continue
        x = lines[q]
        if x is not None:
            lvl = n
            if re.match(r"^\s*(?:do \{|while \(|for \(|\} while)", x):
                return False
            if lvl <= 4 and re.match(r"^\S", x):  # the function's own brace
                break
    for r in range(j + 1, len(lines)):
        x = lines[r]
        if x is None or t not in x or not re.search(r"\b%s\b" % t, x):
            continue
        m = re.match(r"^\s*%s = (.*)$" % t, x)
        if m and not re.search(r"\b%s\b" % t, m.group(1)):
            continue
        ind, ok = inds[r], False             # a read: a write above it in its block, below j
        for q in range(r - 1, j, -1):
            n = inds[q]
            if n is None or n > ind or lines[q] is None:
                continue
            y = lines[q]
            if n < ind or y.strip().startswith("}"):
                break
            if t in y:
                m = re.match(r"^\s*%s = (.*)$" % t, y)
                if m and not re.search(r"\b%s\b" % t, m.group(1)):
                    ok = True
                    break
        if not ok:
            return False
    return True


CTL = re.compile(r"^\s*(?:if|while|for|switch|do|else|case|default|goto|break|continue|return|L\w+:)\b|^\s*[{}]")


GLOAD = re.compile(r"^\(int\)\(\(int\)\(\*\(int\*\)(g_[0-9a-f]{8})\)\)$|^\(int\)\(\*\(int\*\)(g_[0-9a-f]{8})\)$|"
                   r"^\(int\)\(\*\(int\*\)\(\(char\*\)\(?(g_[0-9a-f]{8})\)? \+ \d+\)\)$")
STORE = re.compile(r"^\s*(?!\s|t\d+ = |il2c_f\d+ = )[^=;]*[^=!<>]=[^=]")


@textmemo.memo
def globals_read(text):
    """A global's value loaded once into a temporary and read in several places, read again in each (`t = g; if (g -
    t) .. f(t)` -> `if (g2 - g) .. f(g)`), when no store or call lies between the load and its last reader: the source
    names the global (a FixedString16 member at exit: `mpEnd - mpBegin`, `free(mpBegin)`, Spore 013cb160), and cl's
    IL reads it at each place, which orders the loads otherwise than one temporary loaded first."""
    lines = text.split("\n")
    changed = False
    for k in range(len(lines)):
        d = lines[k] is not None and DEF.match(lines[k])
        if not d:
            continue
        ind, t, e = d.groups()
        if not GLOAD.match(e):
            continue
        live = [l for l in lines if l is not None]
        if sum(1 for l in live if re.match(r"^\s*%s = " % t, l)) != 1 or any(re.search(r"&\(?%s\b" % t, l) for l in live) \
                or not any(re.match(r"^\s+int %s;$" % t, l) for l in live):
            continue
        uses = [j for j, l in enumerate(lines) if j != k and l is not None and re.search(r"\b%s\b" % t, l) and
                not re.match(r"^\s+int %s;$" % t, l)]
        if not uses or min(uses) < k:
            continue
        mid = [l for l in lines[k + 1:max(uses)] if l is not None]
        if any(_calls(l) or "->" in l or STORE.match(l) or re.match(r"^\s*(?:do \{|while|for|\} while|case|default|L\w+:|goto)", l)
               for l in mid):
            continue
        for j in uses:
            lines[j] = re.sub(r"\b%s\b" % t, lambda _m: "(%s)" % e, lines[j])
        lines[k] = None
        lines = [None if l is not None and re.match(r"^\s+int %s;$" % t, l) else l for l in lines]
        changed = True
    return "\n".join(l for l in lines if l is not None) if changed else text


@textmemo.memo
def fold(text):
    lines = text.split("\n")
    decl = {}
    for k, l in enumerate(lines):
        m = DECL.match(l)
        if m:
            decl[m.group(1)] = decl.get(m.group(1), []) + [k]
    changed, jumps = True, None                   # (folding moves no goto and no line)
    while changed:
        changed = False
        occ = collections.Counter(re.findall(r"\bt\d+\b", "\n".join(l or "" for l in lines)))
        taken = None
        for k, l in enumerate(lines):
            m = l is not None and DEF.match(l)
            if not m or len(decl.get(m.group(2), [])) != 1:
                continue
            ind, t, e = m.groups()
            if re.search(r"\b%s\b" % t, e) or not re.match(r"^\((?:unsigned )?int\)", e) or not _calls(e) or \
                    _outer("    " + e + ";") is None:
                continue
            if taken is None:
                taken = set(re.findall(r"&\(?(t\d+)\b", "\n".join(x or "" for x in lines)))
            if t in taken:
                continue
            ev = set(re.findall(r"\b(?:t\d+|v_l\w+|a\d+)\b", e))
            j = k + 1
            while j < len(lines):                   # past plain values (`t5 = 37;`): no code of their own the call
                x = lines[j]                        # could change or be ordered against
                if x is None or not x.strip():
                    j += 1
                    continue
                p = DEF.match(x)
                if p and p.group(1) == ind and p.group(2) not in ev and not re.search(r"\b%s\b" % t, x) and \
                        not _calls(p.group(3)) and "->" not in x and not re.search(r"\*\(|\[|\bg_[0-9a-f]{8}\b|&", p.group(3)):
                    j += 1
                    continue
                break
            if j >= len(lines) or not lines[j].startswith(ind) or lines[j][len(ind)] == " ":
                continue
            rhs = re.sub(r"^%s%s = " % (ind, t), "", lines[j])
            if len(re.findall(r"\b%s\b" % t, rhs)) != 1:
                continue
            only = occ.get(t) == 3 and not re.match(r"^%s%s = " % (ind, t), lines[j])
            if not only and jumps is None:
                jumps, inds = _jumps(lines), _indents(lines)
            if not only and not _dead_after(lines, j, ind, t) and not _dead_later(lines, j, t, jumps, inds):
                continue
            cp = re.match(r"^%s(t\d+) = \(int\)\(%s\);$" % (ind, t), lines[j])
            if cp and len(decl.get(cp.group(1), [])) == 1:
                # the result's own copy (`mov esi, eax`): the copy is the call's result
                lines[j] = "%s%s = %s;" % (ind, cp.group(1), e)
                lines[k] = None
                if only:
                    lines[decl[t][0]] = None
                changed = True
                break
            sp = _site(lines[j], t)
            if sp is None or not re.search(r"\b%s\b" % t, lines[j][sp[0]:sp[1]]):
                continue
            s = lines[j]
            lines[j] = s[:sp[0]] + re.sub(r"\b%s\b" % t, lambda _m: "(%s)" % e, s[sp[0]:sp[1]]) + s[sp[1]:]
            lines[k] = None
            if only:
                lines[decl[t][0]] = None
            changed = True
            break
    return "\n".join(l for l in lines if l is not None)

