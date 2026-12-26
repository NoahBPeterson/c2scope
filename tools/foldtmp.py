"""Single-use temporaries of a lifted unit written at their use (il2c_lift.unit, /O2).

The lifter gives every register web a named variable (`t12 = f(x); if (t12 != 0)`). To cl a named variable is a
register candidate and an expression is not, and the two compile differently: `cmp var, 0` takes the register a
constant 0 is kept in (`cmp al, bl`) where `if (f(x))` is `test al, al` (docs/c2/immcand.md 2.1); a variable's load
keeps its place in the statement order where an operand's is the tree walk's. Of Spore's matched functions with a
zero register live at a tested call, 110 of 111 have the `test`.

fold(text, what) puts the expression of a temporary that is assigned once and read once into the statement that
reads it, when that statement follows in the same block and nothing between them can change the value:
  what = "call"  only a call's result, into an `if` / `switch` / `return` / `while` right after it
  what = "all"   loads and arithmetic too (no floats: a named float has its own rounding)
"""
import collections
import textmemo
import textre as re

TOK = re.compile(r"\b(?:t\d+|v_l\w+|a\d+|self|this)\b")
DECL = re.compile(r"^(\s+)(int|unsigned int|unsigned char|unsigned short|char|short|bool|float|double|__int64) (t\d+);$")
DEF = re.compile(r"^(\s+)(t\d+) = (.+);$")
CASTS = re.compile(r"\((?:(?:un)?signed )?(?:int|char|short|float|double|bool|void|__int64|__m128[id]?|__m64)(?: int)? ?\**\)")
CTL = re.compile(r"^\s*(?:if|while|for|switch|do|else|case|default|\}|\{|L\w+:|goto|break|continue|return)\b|^\s*[{}]")


@textmemo.memo
def calls(e):
    """Whether an expression makes a call (a name before a parenthesis after the casts are gone, or a call through
    an expression)."""
    if "__asm" in e or "__cdecl" in e or "__stdcall" in e or "__thiscall" in e or "->" in e:
        return True
    r = CASTS.sub("", e)
    return bool(re.search(r"\b(?!(?:sizeof|if|while|switch|return|for)\b)[A-Za-z_]\w*\s*\(", r) or re.search(r"\)\s*\(", r))


@textmemo.memo
def reads_mem(e):
    r = re.sub(r"\((?:[\w ]+)\**\)", lambda m: "" if "*" not in m.group(0) else "@", e)
    return "*" in r or "@" in r or "[" in r or bool(re.search(r"\bg_[0-9a-f]{8}\b|\bv_l|\bo\d+\.|\btls_", e))


def _scope(lines, k, ends):
    """The lines of the block a declaration at line k stands in: (first, end). ends: {indentation: (first, end)} of the
    last one asked for (declarations stand together, so mostly the answer)."""
    ind = len(lines[k]) - len(lines[k].lstrip())
    had = ends.get(ind)
    if had and had[0] <= k < had[1]:
        return k, had[1]
    j = k + 1
    while j < len(lines) and (not lines[j].strip() or len(lines[j]) - len(lines[j].lstrip()) >= ind):
        j = had[1] if had and j == had[0] else j + 1         # (the same block's, further down)
    ends[ind] = (k, j)
    return k, j


def consts(lines):
    """A variable that only ever holds one literal, written at each use (`t = 0; *p = t; q[1] = t;`): c2 finds the
    register a repeated constant is kept in by itself, and where the first use stands."""
    out = list(lines)
    for k, l in enumerate(lines):
        m = re.match(r"^\s+(t\d+) = ((?:\((?:int|float)\)|\()*-?\d[\d.]*(?:e-?\d+)?f?\)*);$", l)
        if not m:
            continue
        t, v = m.groups()
        # (written anywhere else, also inside a line: `for (; t < n; t = t + 1)`, `(t = f(), t == 1)`)
        if any(re.search(r"\b%s\b\s*(?:(?:<<|>>|[-+*/%%|&^])?=(?!=)|\+\+|--)|(?:\+\+|--)\s*%s\b" % (t, t), x)
               for q, x in enumerate(lines) if q != k) or \
                any(re.search(r"&\(?%s\b" % t, x) for x in lines) or \
                any(re.search(r"\b(?:int|char|short|bool|float|double|__int64)\b[ *&(]*\b%s\s*[,)]" % t, x) for x in lines):
            continue                             # (the last: a helper above has a parameter of that name)
        out = [None if q == k or x is None or re.match(r"^\s+(?:int|float) %s;$" % t, x) else
               re.sub(r"\b%s\b" % t, lambda _m: "(" + v + ")", x) for q, x in enumerate(out)]
    return [x for x in out if x is not None]


def _computed(e):
    """Whether e is arithmetic (an operator outside every parenthesis once its outer parentheses and casts are gone)."""
    import ilshape
    e = e.strip()
    while True:
        m = re.match(r"^\((?:float|int)\)\s*", e)
        if m:
            e = e[m.end():].strip()
            continue
        if e.startswith("(") and ilshape._close(e, 0) == len(e) - 1:
            e = e[1:-1].strip()
            continue
        break
    return any(o in "+-*/" for _i, o in ilshape._top_ops(e))


@textmemo.memo
def fold(text, what="all", only=None):
    """only: fold just these temporaries (a frozenset of names; the literal constants are then left alone)."""
    lines = text.split("\n")
    if what == "all" and only is None:
        lines = consts(lines)
    for _round in range(60):
        new = _pass(lines, what, only)
        if new is None:
            break
        lines = new
    return "\n".join(lines)


def ternary(lines):
    """`if (c) { t = a; } else { t = b; }` with t read once elsewhere: `t = (c) ? (a) : (b);` (an argument two arms
    push: `f(x, c ? a : b)`, Spore 00645260)."""
    out, k = list(lines), 0
    while k + 4 < len(out):
        m = re.match(r"^(\s+)if \((.*)\) \{$", out[k])
        a = m and re.match(r"^\s+(t\d+) = (.+);$", out[k + 1])
        b = a and out[k + 2] == m.group(1) + "} else {" and re.match(r"^\s+(t\d+) = (.+);$", out[k + 3])
        if b and out[k + 4] == m.group(1) + "}" and a.group(1) == b.group(1) and "=" not in re.sub(
                r"[=!<>]=", "", m.group(2)) and len(re.findall(r"\b%s\b" % a.group(1), "\n".join(out))) == 4 and \
                not re.search(r"\(float\)|\(double\)", a.group(2)[:8]):
            out[k:k + 5] = ["%s%s = (%s) ? (%s) : (%s);" % (m.group(1), a.group(1), m.group(2), a.group(2), b.group(2))]
        k += 1
    return out


def sink(lines):
    """`t = f(); p = load; if (t) { A } else { B }`: cl hoists a load both arms start with above the test, and a call
    tested right away is an expression (`if (f()) { p = load; A } else { p = load; B }`: Spore 0061f530)."""
    out, k = list(lines), 0
    while k + 2 < len(out):
        c = DEF.match(out[k])
        p = c and DEF.match(out[k + 1])
        m = p and re.match(r"^(\s+)if \(.*\b%s\b.*\) \{$" % c.group(2), out[k + 2])
        if m and calls(c.group(3)) and not calls(p.group(3)) and m.group(1) == c.group(1) == p.group(1) and \
                not re.search(r"\b%s\b" % p.group(2), out[k + 2]) and c.group(2) not in p.group(3) and \
                len(re.findall(r"\b%s\b" % c.group(2), "\n".join(out))) == 3:
            ind = m.group(1)
            e = next((q for q in range(k + 3, len(out)) if out[q].startswith(ind + "}")), None)
            load = "    " + out[k + 1]
            if e is not None and out[e] == ind + "} else {":
                out[e] = out[e] + "\n" + load
            elif e is not None and out[e] == ind + "}" and re.match(r"^\s+(return\b|break;|continue;)", out[e - 1]) and \
                    out[e - 1].startswith(ind + "    "):
                out[e] = out[e] + "\n" + out[k + 1]     # (the arm leaves: the other arm is what follows)
            elif e is None or out[e] != ind + "}" or any(re.search(r"\b%s\b" % p.group(2), x) for x in out[e:]):
                k += 1
                continue
            out[k + 2] = out[k + 2] + "\n" + load
            del out[k + 1]
            out = "\n".join(out).split("\n")
        k += 1
    return out


def _pass(lines, what, only=None):
    """One sweep, last definition first; None when nothing folds."""
    changed = False
    if what == "all":
        lines = ternary(lines)
    lines = sink(lines)
    decl = {}
    for k, l in enumerate(lines):
        m = DECL.match(l)
        if m:
            decl.setdefault(m.group(3), []).append((k, m.group(2)))
    occ, ends = collections.Counter(re.findall(r"\bt\d+\b", "\n".join(lines))), {}
    dead = set()
    for k in range(len(lines) - 1, -1, -1):
        m = DEF.match(lines[k])
        if not m or k in dead:
            continue
        ind, t, e = m.groups()
        if occ[t] != 3 or len(decl.get(t, ())) != 1 or only is not None and t not in only:     # declaration, definition, one use
            continue
        a, b = _scope(lines, decl[t][0][0], ends)
        if not a < k < b or ("%s" % t) in re.findall(r"\bt\d+\b", e):
            continue
        ty = decl[t][0][1]
        if what == "float":                       # (ilshape.floatfold: a float computed, not loaded)
            if ty != "float" or not _computed(e):
                continue
        elif ty in ("float", "double", "__int64"):
            continue
        call, mem = calls(e), reads_mem(e)
        if what == "call" and not call:
            continue
        vs = set(TOK.findall(e))
        j = k + 1
        use = None
        while j < b:
            if j in dead:
                j += 1
                continue
            s = lines[j]
            if not s.strip():
                j += 1
                continue
            i2 = s[:len(s) - len(s.lstrip())]
            if re.search(r"\b%s\b" % t, s):
                use = j
                break
            if i2 != ind or CTL.match(s):
                break
            # a plain statement between: does the expression commute with it?
            if call:
                break
            md = re.match(r"^\s+([^;]*?) = (?!=)(.+);$", s)
            if not md or calls(s):
                if mem or not md and not calls(s):
                    break
                wr = md.group(1) if md else ""
            else:
                wr = md.group(1)
            if "*" in wr or "[" in wr or "." in wr:
                if mem:
                    break
            elif wr and wr.strip() in vs:
                break
            if wr.strip().startswith("v_l") and mem:
                break
            if mem and "&" in s:
                break
            j += 1
        if use is None:
            continue
        s = lines[use]
        i2 = s[:len(s) - len(s.lstrip())]
        st = s.strip()
        if i2 == ind:
            if st.startswith(("if (", "switch (", "return ")):
                pass
            elif CTL.match(s):
                continue
            elif what == "call":
                continue
        elif st.startswith("} while (") and len(i2) == len(ind) - 4 and all(x in dead for x in range(k + 1, use)):
            # the do loop's test, its value computed last in the body: no `continue` in that body may skip it
            q = k - 1
            bad = False
            while q >= 0 and not (lines[q].startswith(i2) and lines[q][len(i2):] == "do {"):
                if re.search(r"\bcontinue;", lines[q]):
                    bad = True
                q -= 1
            if bad or q < 0:
                continue
        else:
            continue
        if re.match(r"^\s+%s = " % t, s):
            continue
        rest = re.sub(r"\b%s\b" % t, "", s)
        if call:
            # evaluated first: nothing else in the statement may call or read memory, and what it writes is plain
            if calls(rest) or ("&&" in rest or "||" in rest or "?" in rest):
                continue
            md = re.match(r"^\s+([^;]*?) = (?!=)(.+);$", rest)
            rhs = md.group(2) if md else rest
            if reads_mem(rhs):
                continue
            # a variable the statement reads beside the call is fixed before it (its address not taken)
            if md and ("*" in md.group(1) or "[" in md.group(1)) and re.search(r"v_l|g_[0-9a-f]{8}", md.group(1)):
                continue
        elif "&&" in rest or "||" in rest or "?" in rest:
            # only evaluated on one arm: fine for a pure value, a read moves behind the test
            if mem:
                continue
        if mem and not call and re.search(r"&\(?%s\b" % t, s):
            continue
        if re.search(r"&\(?%s\b" % t, s) or "__asm" in s:
            continue
        # `t` written through a narrower lvalue, or read as another type by address: never
        lines[use] = re.sub(r"\b%s\b" % t, lambda _m: "(" + e + ")", s)
        dead.add(k)
        dead.add(decl[t][0][0])
        changed = True
    if not changed:
        return None
    return [re.sub(r"\(\((\([^()]*\))\)\)", r"(\1)", l) for k, l in enumerate(lines) if k not in dead]
