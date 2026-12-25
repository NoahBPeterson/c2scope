#!/usr/bin/env python3
"""manyentry: loops with more than one entrance, without `goto` (docs/c2/lift2il.md "Loops with several entrances").

duff(body)    a dispatch (jump table, compare chain, or `if (c) goto L`) into the blocks of one loop is a switch whose case
              labels stand inside the loop: Duff's device. cl rotates such a loop (the block with the test comes first
              in the code), so the blocks are put in the order of the ring, the test last.
states(body)  the last resort for any other: each labelled stretch of the body is a case of `for (;;) switch (state)`, a
              goto sets the state. It does what the original does; it does not compile to its code.

Both take the body's statement lines and return new ones, or None where they do not apply. degoto.variants calls them.
"""
import textre as re

import degoto
from degoto import N, emit, negate, parse, walk_nodes

STEP = re.compile(r"^(t\d+) = \(int\)\((t\d+|\(int\)\((?:a\d+|self)\)) - \(int\)\(?(-?\d+)\)?\);$")
TEST = re.compile(r"^(t\d+) (==|!=) \(int\)\(?0\)?$")


def _only_goto(lst):
    return lst[0].lab if lst and len(lst) == 1 and lst[0].kind == "goto" else None


def _chain(lst, i):
    """A compare chain at lst[i]: (value, {K: label or None for what follows}, index behind it, its temporaries, what runs
    when no value fits), or None. `t = v - 0; if (t != 0) { t2 = t - 1; if (t2 == 0) goto L; .. return; }`."""
    first, cases, temps, cur, off = None, {}, [], None, 0
    follow = []                                    # (the value that skips the arm, the arm's end reached?)
    todo = [(lst, i)]
    end = None
    other = None
    while todo:
        ls, k = todo.pop()
        while k < len(ls):
            n = ls[k]
            m = STEP.match(n.text) if n.kind == "stmt" else None
            if m and (cur is None or m.group(2) == cur):
                first = first or m.group(2)
                cur, off = m.group(1), off + int(m.group(3))
                temps.append(cur)
                k += 1
                continue
            c = TEST.match(n.cond) if n.kind == "if" and n.els is None else None
            if c and c.group(1) == cur:
                L = _only_goto(n.then)
                if c.group(2) == "==" and L:
                    cases[off] = L
                    k += 1
                    continue
                if c.group(2) == "!=" and L is None:
                    follow.append((off, ls, k + 1))
                    todo.append((n.then, 0))
                    break
                if c.group(2) == "!=" and L and ls is lst:
                    follow.append((off, ls, k + 1))
                    other, end = [N("goto", lab=L)], k + 1
                    break
            if ls is lst or not cases:
                return None
            other = ls[k:]                             # what runs when no value fits
            if len(other) != 1 or other[0].kind not in ("ret", "goto"):
                return None
            break
        else:
            if ls is lst or not todo:
                return None
    if not first or other is None or len(follow) != 1:
        return None
    off, ls, k = follow[0]
    if ls is not lst or off in cases:
        return None
    cases[off] = None
    return first, cases, end or k, temps, other[0]


def _dispatches(lst):
    for i, n in enumerate(lst):
        if n.kind == "swgoto":
            cs = {}
            for vs, L in n.cases:
                for v in vs:
                    cs[int(v)] = L
            yield i, i + 1, n.cond, cs, [], N("goto", lab=n.dflt)
        elif n.kind == "stmt" and STEP.match(n.text):
            c = _chain(lst, i)
            if c:
                yield i, c[2], "(unsigned int)(%s)" % c[0], c[1], c[3], c[4]
        elif n.kind == "if" and n.els is None and _only_goto(n.then):
            yield i, i + 1, n.cond, {1: _only_goto(n.then), 0: None}, [], None


def _refs(lst):
    out = {}
    for _l, _i, n, _p in walk_nodes(lst):
        if n.kind == "goto":
            out[n.lab] = out.get(n.lab, 0) + 1
        elif n.kind == "swgoto":
            for L in [L for _v, L in n.cases] + [n.dflt]:
                out[L] = out.get(L, 0) + 1
    return out


def _blocks(lst):
    """[[labels], [statements]] of a list, a block starting at each run of labels and behind each jump."""
    out = [[[], []]]
    for n in lst:
        if n.kind == "label":
            if out[-1][1]:
                out.append([[], []])
            out[-1][0].append(n.lab)
        else:
            if out[-1][1] and out[-1][1][-1].kind in ("goto", "ret"):
                out.append([[], []])
            elif out[-1][1] and out[-1][1][-1].kind == "if" and _only_goto(out[-1][1][-1].then) and out[-1][1][-1].els is None:
                out.append([[], []])
            out[-1][1].append(n)
    return [b for b in out if b[0] or b[1]]


def duff(lines, void=False):
    lst = parse(lines)
    for i, start, cond, cases, temps, other in _dispatches(lst):
        got = _duff_at(lst, i, start, cond, cases, temps, other, void)
        if got is not None:
            return emit(got)
    return None


def _duff_at(lst, i, start, cond, cases, temps, other, void):
    rest = lst[start:]
    if lst[i].kind == "swgoto":
        while rest and rest[0].kind == "goto":         # (the lift's references to the case labels: never run)
            rest = rest[1:]
    if other is None and "(int)" not in cond:
        return None
    B = _blocks(rest)
    if not B or not rest:
        return None
    at = {L: k for k, b in enumerate(B) for L in b[0]}
    entry = {v: 0 if L is None else at.get(L) for v, L in cases.items()}
    if None in entry.values():
        return None
    if any(re.search(r"\b%s\b" % t, x) for t in temps for x in emit(rest)):
        return None

    def ends(k):
        """(condition or None, where it goes, where it falls)"""
        s = B[k][1]
        last = s[-1] if s else None
        if last is not None and last.kind == "goto":
            return None, None, at.get(last.lab, -1)
        if last is not None and last.kind == "ret":
            return None, None, -2
        nxt = k + 1 if k + 1 < len(B) else -2
        if last is not None and last.kind == "if" and last.els is None and _only_goto(last.then):
            return last.cond, at.get(_only_goto(last.then), -1), nxt
        return None, None, nxt
    into = set(entry.values())
    for t in range(len(B)):
        c, x, y = ends(t)
        if c is None:
            continue
        for head, out, test in ((x, y, c), (y, x, negate(c))):
            ring, k = [], head
            while k is not None and k >= 0 and k not in ring:
                ring.append(k)
                if k == t:
                    break
                c2, _x, k2 = ends(k)
                k = k2 if c2 is None else None
            if not ring or ring[-1] != t or k != t or len(set(ring) & into) < 2:
                continue
            # a case that goes where the loop leaves needs no label; any other target is not this shape
            if any(e not in ring and e != out for e in into):
                continue
            left = [k for k in range(len(B)) if k not in ring]
            if any(_jumps_in(B[k][1], [L for r in ring for L in B[r][0]]) for k in left) or \
                    any(_inner(B[k][1]) for k in ring):
                continue
            if left and ring[0] != 0 and 0 not in ring and out != 0:
                continue
            body, vals = [], {}
            for v, e in entry.items():
                vals.setdefault(e, []).append(v)
            sw = []
            for n, k in enumerate(ring):
                cs = [N("case", text="case %d:" % v) for v in sorted(vals.get(k, ()))]
                if n == 0:
                    sw += cs
                else:
                    body += cs
                s = B[k][1]
                body += s[:-1] if s and (s[-1].kind == "goto" or k == t) else s
            # what follows the loop, and what runs when no value fits, must be one place
            after = [out] + [k for k in left if k != out] if out >= 0 else left
            if out == -1:
                continue
            tail = [x for k in after for x in [N("label", lab=L) for L in B[k][0]] + B[k][1]]
            if out == -2 and not void:
                continue
            if other is not None:
                if other.kind == "goto" and at.get(other.lab, -1) != out:
                    if at.get(other.lab, -1) not in ring:
                        continue
                    k = at[other.lab]
                    body.insert(next(q for q, z in enumerate(body) if z is B[k][1][0]), N("case", text="default:")) if k != ring[0] else \
                        sw.append(N("case", text="default:"))
                elif other.kind == "ret":
                    s = B[out][1] if out >= 0 else []
                    if not (s and s[0].kind == "ret" and s[0].text == other.text or other.text == "return;" and out == -2):
                        continue
            # the order of the blocks left over: each falls where it fell
            for a, b in zip(after, after[1:] + [len(B)]):
                f = ends(a)[2]
                if falls_to(B[a][1]) and f != b and not (f == -2 and b == len(B)):
                    break
            else:
                sw.append(N("do", body=body, cond=test))
                new = lst[:i] + [N("switch", cond=cond, body=sw)] + tail
                r = _refs(new)
                new = [n for n in new if n.kind != "label" or n.lab in r]
                return new
    return None


def falls_to(s):
    return not s or s[-1].kind not in ("goto", "ret")


def _jumps_in(s, labs):
    return any(L in labs for L in _refs(s))


def _inner(s):
    """Something in a ring's block that a switch around the loop would change: a jump of its own, a case."""
    return any(n.kind in ("goto", "swgoto", "label", "case", "break", "continue") for x in s[:-1] for _l, _i, n, _p in walk_nodes([x]))


def states(lines, void=False):
    lst = parse(lines)
    labs = [n.lab for n in lst if n.kind == "label"]
    if not labs or len({n.lab for _l, _i, n, _p in walk_nodes(lst) if n.kind == "label"}) != len(labs):
        return None                                    # a label inside a statement
    num, k, out, at_label = {}, 0, [N("case", text="case 0:")], False
    for n in lst:
        if n.kind == "label":
            if not at_label:
                k += 1
                out.append(N("case", text="case %d:" % k))
            num[n.lab] = k
        else:
            out.append(n)
        at_label = n.kind == "label"
    go = lambda L: [N("stmt", text="il2c_at = %d;" % num[L]), N("continue")]

    def walk(ls, loop, top=False):
        new = []
        for n in ls:
            if n.kind == "goto":
                if loop or n.lab not in num:
                    raise degoto.Fail("a jump out of a loop")
                new += go(n.lab)
            elif n.kind == "swgoto":
                if loop:
                    raise degoto.Fail("a switch in a loop")
                by = {}
                for vs, L in n.cases:
                    by.setdefault(L, []).extend(vs)
                b = [x for L, vs in by.items() for x in [N("case", text="case %s:" % v) for v in vs] + go(L)]
                new.append(N("switch", cond=n.cond, body=b + [N("case", text="default:")] + go(n.dflt)))
            else:
                if n.kind in ("break", "continue") and not loop:
                    raise degoto.Fail("a stray %s" % n.kind)
                inner = loop or n.kind in ("do", "while", "for", "switch")
                if n.kind == "if":
                    n.then = walk(n.then, inner)
                    n.els = walk(n.els, inner) if n.els is not None else None
                elif n.kind in ("do", "while", "for", "switch"):
                    n.body = walk(n.body, inner)
                elif n.kind == "blk":
                    n.parts = [(h, walk(b, inner)) for h, b in n.parts]
                new.append(n)
        return new
    try:
        body = walk(out, False)
    except degoto.Fail:
        return None
    if degoto.falls(lst):
        if not void:
            return None
        body.append(N("ret", text="return;"))
    return ["    int il2c_at;"] + emit([N("stmt", text="il2c_at = 0;"), N("for", text=";;", body=[N("switch", cond="il2c_at", body=body)])])
