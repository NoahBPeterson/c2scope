"""Rotated loops of an /O2 lift written as the `while` they were (il2c_lift.unit).

c2 rotates a loop whose head is tested (docs/c2/layout.md 5): `while (c) B` comes out as `if (c) do B while (c)`, and the
lift writes the latter. The two are not one to c2: it copies the head's test above the loop after the first passes have
run, so a load in the test is one expression until then, and from the rotated form it can be hoisted or joined with the
guard's (Spore 00ef7c00). whiles(text) puts the guard back where the two tests are the same, the statements in front
of the guard that the loop's end repeats (`S; if (c) do { B; S } while (c)`) inside the condition.
"""
import textre as re

IF = re.compile(r"^(\s+)if \((.*)\) \{$")
DEF = re.compile(r"^\s+(t\d+) = (.+);$")
PLAINV = re.compile(r"^(?:\(int\)|\()*(-?\w+)\)*$")
FLIP = {"<": ">", ">": "<", "<=": ">=", ">=": "<=", "==": "==", "!=": "!="}
CAST = re.compile(r"\((?:int|char\*)\)")
ATOM = re.compile(r"(?<![\w*])\((-?[\w.]+)\)")


def _norm(c):
    """A condition's canonical text: `(int)` and spare parentheses gone, the sides of one comparison in order."""
    c = CAST.sub("", c)
    for _ in range(6):
        c2 = ATOM.sub(r"\1", c)
        if c2 == c:
            break
        c = c2
    c = re.sub(r"\s+", " ", c).strip()
    d, at = 0, []
    for m in re.finditer(r"[()]|<=|>=|==|!=|&&|\|\||<<|>>|<|>|,", c):
        x = m.group(0)
        if x in "()":
            d += 1 if x == "(" else -1
        elif d == 0:
            at.append(m)
    if len(at) == 1 and at[0].group(0) in FLIP:
        m = at[0]
        a, b, o = c[:m.start()].strip(), c[m.end():].strip(), m.group(0)
        if b < a:
            a, b, o = b, a, FLIP[o]
        c = "%s %s %s" % (a, o, b)
    return c


def _sub(c, m):
    return re.sub(r"\bt\d+\b", lambda k: m.get(k.group(0), k.group(0)), c)


def finds(text):
    """`if (p != e) { while (*p != x && (p = p + 4, p != e)) { } if (p != e) { A } }`: an inlined find and the test of
    its result, the first jump past both (Spore 01022150): `for (; p != e; p = p + 4) if (*p == x) break; if (p != e)
    { A }`."""
    import degoto
    lines = text.split("\n")
    k = 0
    while k + 3 < len(lines):
        k += 1
        m = re.match(r"^(\s+)if \((t\d+) != ([^()]+)\) \{$", lines[k - 1])
        w = m and re.match(r"^\s+while \((.*) && \((%s) = (.*), \2 != (.*)\)\) \{$" % m.group(2), lines[k])
        if not w or w.group(4) != m.group(3) or lines[k + 1] != m.group(1) + "    }":
            continue
        ind, p, end = m.groups()
        e = next((q for q in range(k + 2, len(lines)) if lines[q].startswith(ind + "}")), None)
        if e is None or lines[e] != ind + "}":
            continue
        rest = lines[k + 2:e]
        if rest and not (rest[0] == "%s    if (%s != %s) {" % (ind, p, end) and
                         next(q for q in range(1, len(rest)) if rest[q].startswith(ind + "    }")) == len(rest) - 1 and
                         rest[-1] == ind + "    }"):
            continue
        # the result is compared with the container's end, read again (one load, but c2 does not see that the loop's
        # last test settles it and keeps the compare)
        d = next((x for x in (re.match(r"^\s+%s = \(int\)\((\*\(int\*\)\(\(char\*\)\(t\d+\) \+ \d+\))\);$" % re.escape(end), l)
                              for l in lines[max(0, k - 12):k]) if x), None)
        if rest and d:
            # (not through a pointer formed from another: the reads after it go through that one, and stay apart)
            g = re.match(r"^\*\(int\*\)\(\(char\*\)\((t\d+)\) \+ (\d+)\)$", d.group(1))
            b = next((x for x in (re.match(r"^\s+%s = \(int\)\((\(int\)\(self\)|t\d+) \+ \(int\)(\d+)\);$" % g.group(1), l)
                                  for l in lines[:k]) if x), None)
            at = "*(int*)((char*)(%s) + %d)" % (b.group(1), int(b.group(2)) + int(g.group(2))) if b else d.group(1)
            rest[0] = "%s    if (%s != (int)%s) {" % (ind, p, at)
        lines[k - 1:e + 1] = ["%sfor (; %s != %s; %s = %s) {" % (ind, p, end, p, w.group(3)),
                              "%s    if (%s) {" % (ind, degoto.negate(w.group(1))), ind + "        break;", ind + "    }",
                              ind + "}"] + [l[4:] for l in rest]
    return "\n".join(lines)


def whiles(text):
    return _whiles(finds(text))


def _whiles(text):
    lines = text.split("\n")
    changed = False
    k = len(lines)
    while k > 1:
        k -= 1
        m = IF.match(lines[k]) if k < len(lines) else None
        if not m or k + 1 >= len(lines) or lines[k + 1] != m.group(1) + "    do {":
            continue
        ind, guard = m.groups()
        e = next((q for q in range(k + 2, len(lines)) if lines[q].startswith(ind + "    } while (")), None)
        if e is None or e + 1 >= len(lines) or lines[e + 1] != ind + "}" or not lines[e].endswith(");"):
            continue
        bottom = lines[e][len(ind) + len("    } while ("):-2]
        body = lines[k + 2:e]
        if any(l.strip() == "continue;" for l in body):
            continue                                   # (it would pass the statements that move into the condition)
        pre = []                                       # the assignments right in front of the guard, last first
        q = k - 1
        while q > 0 and len(pre) < 8:
            d = DEF.match(lines[q])
            if not d or len(lines[q]) - len(lines[q].lstrip()) != len(ind):
                break
            pre.append((q, d.group(1), d.group(2)))
            q -= 1
        val = {}
        for _q, t, v in pre:
            p = PLAINV.match(v)
            if t not in val and p:
                val[t] = p.group(1)
        done = False
        for n in (3, 2, 1):                            # S; if (c) do { B; S } while (c)
            if len(body) <= n or len(pre) < n:
                continue
            top = [(t, v) for _q, t, v in reversed(pre[:n])]
            end = [DEF.match(l) if len(l) - len(l.lstrip()) == len(ind) + 8 else None for l in body[-n:]]
            if not all(end):
                continue
            ren, ok = {}, True
            for (t, v), x in zip(top, end):
                if _norm(_sub(x.group(2), ren)) != _norm(v):
                    ok = False
                    break
                ren[x.group(1)] = t
            if not ok or _norm(_sub(bottom, ren)) != _norm(guard):
                continue
            gone = [a for a, b in ren.items() if a != b]
            rest = "\n".join(lines[:k] + body[:-n] + lines[e + 2:])
            if any(len(re.findall(r"\b%s\b" % a, rest)) > 1 for a in gone):
                continue                               # (its declaration alone may be left)
            cond = ", ".join(["%s = %s" % x for x in top] + [guard])
            at = pre[n - 1][0]
            lines[at:e + 2] = [ind + "while (%s) {" % cond] + [l[4:] for l in body[:-n]] + [ind + "}"]
            lines = [l for l in lines if not re.match(r"^\s+[\w ]+ (%s);$" % "|".join(gone), l)] if gone else lines
            changed = True
            k = at
            done = True
            break
        if not done and _norm(guard) in (_norm(bottom), _norm(_sub(bottom, val))):
            lines[k:e + 2] = [ind + "while (%s) {" % bottom] + [l[4:] for l in body] + [ind + "}"]
            changed = True
    return "\n".join(lines) if changed else text
