"""loopturn.py: loops with several ways out as the source had them, whatever the copies of their test were merged with
(il2c_lift.unit, /O2; docs/c2/lift2il.md "Loops turned back").

c2 turns `while (c) B` around: a copy of c ahead of the loop, c again at its bottom. Both copies then jump to what comes
behind the loop, and c2 sends each jump on as far as it can: past a test whose answer it knows, to a return of its own. So
the lift shows the guard and the bottom test with different ends:

    if (p == e) return p;                       for (; p != e; ++p)
    do {                                            if (*p == x) break;
        if (*p == x) break;             <-      if (p == e) return p;
        ++p;                                    ..
        if (p == e) return p;
    } while (1);
    ..

`turned(text)` follows both ways from the point where c is known to be false. When they do the same up to the next return
(or the next round of the loop around), the two tests are one: the loop's head.
"""
import copy
import os
import textre as re

import branchform, degoto, loopform
from branchform import CALL
from degoto import N, falls, negate, walk_nodes

ASG = re.compile(r"^(\w+) = (.*);$")
LOAD = re.compile(r"^(t\d+) = ((?:\(int\))*\(*\*\(int\*\)\((?:\(char\*\))?[^*]*);$")
DECL = re.compile(r"^(?!return\b)(?:struct \{[^}]*\}|(?:unsigned |signed )?\w+\*?) \w+(?:\[\d+\])*;$")
ON = os.environ.get("L2C_LOOPTURN", "1") == "1"
LOOPS = ("while", "for", "do")
FOREVER = ("1", "true")


def parts(c, op):
    """The operands of a condition's outer && (or ||)s."""
    c = degoto._strip(c)
    out, k = [], 0
    ops = [i for i, o in degoto._top_ops(c) if o == op]
    if any(o == "," for _i, o in degoto._top_ops(c)):
        return [c]
    for i in ops:
        out.append(c[k:i].strip())
        k = i + len(op)
    return [y for x in out + [c[k:].strip()] for y in (parts(x, op) if ops else [x])]


def commas(c):
    """`(a = b, c = d, e)` -> (["a = b", "c = d"], "e")."""
    c = degoto._strip(c)
    out, k, d = [], 0, 0
    for i, ch in enumerate(c):
        d += (ch == "(") - (ch == ")")
        if ch == "," and not d:
            out.append(c[k:i].strip())
            k = i + 1
    return out, c[k:].strip()


def leaves(c, end):
    """The statements of `if (!(c)) <end>`, one test after another, what c assigns between them on its own."""
    out = []
    for x in parts(c, "&&"):
        sets, e = commas(x)
        if sets:
            if not all(ASG.match(s + ";") for s in sets):
                return None
            out += [N("stmt", text=s + ";") for s in sets]
            more = leaves(e, end)
            if more is None:
                return None
            out += more
        else:
            out.append(N("if", cond=negate(x), then=copy.deepcopy(end)))
    return out


def _own_continue(lst):
    return any(x.kind == "continue" or x.kind in ("if", "switch") and any(_own_continue(s) for _r, s in degoto.children(x))
               for x in lst)


def items(w):
    """A loop's body as `for (;;)` has it, every way out an if of its own; None when it cannot be said so. The second:
    the statements a `continue` runs before the body starts again."""
    brk = [N("break")]
    b = list(w.body)
    if w.kind == "for":
        a, c, s = [x.strip() for x in w.text.split(";", 2)] if w.text.count(";") == 2 else (None,) * 3
        if a is None or a:
            return None, None
        tail = [N("stmt", text=x + ";") for x in commas("(%s)" % s)[0] + [commas("(%s)" % s)[1]]] if s else []
        head = leaves(c, brk) if c else []
        return (None, None) if head is None else (head + b + tail, tail)
    if w.kind == "while":
        head = [] if w.cond in FOREVER else leaves(w.cond, brk)
        return (None, None) if head is None else (head + b, [])
    if w.cond in FOREVER:
        return b, []
    tail = leaves(w.cond, brk)
    return (None, None) if tail is None else (b + tail, tail)


def ends(lst):
    """`X; if (a) { Y; if (b) continue; } break;` at the end: `X; if (!a) break; Y; if (!b) break;`; an if whose one arm
    leaves and is not the loop's last statement: that arm alone."""
    lst, out = list(lst), []
    while len(lst) > 1 and lst[-1].kind in ("break", "ret") and lst[-2].kind == "if" and not lst[-2].els and \
            lst[-2].then and _last(lst[-2].then) == "continue":
        n, leave = lst[-2], lst[-1]
        out += lst[:-2] + [N("if", cond=negate(n.cond), then=[copy.deepcopy(leave)])]
        if len(n.then) == 1:
            return out
        lst = n.then + [leave]
    lst = out + lst
    z = lst[-1] if lst else None
    if z is not None and z.kind == "if" and z.els and falls(z.then) != falls(z.els):
        go, off, c = (z.then, z.els, negate(z.cond)) if falls(z.then) else (z.els, z.then, z.cond)
        lst[-1:] = [N("if", cond=c, then=off)] + go
        return ends(lst)
    return lst


def _last(lst):
    while lst and lst[-1].kind == "if" and not lst[-1].els:
        lst = lst[-1].then
    return lst[-1].kind if lst else None


class Way:
    """What runs from a point on, up to a return or the end of the loop around it: texts, one per statement."""

    def __init__(self, u, false, key):
        self.u, self.false, self.key, self.out, self.n = u, false, key, [], 0
        self.met = []                              # the tests on the way whose answer was known

    def go(self, lst, k, path):
        """From lst[k] on; path as walk_nodes gives it. -> what it ends in, or None."""
        while True:
            for x in lst[k:]:
                self.n += 1
                if self.n > 60:
                    return None
                if x.kind == "ret":
                    self.out.append(x.text.strip())
                    return "ret"
                if x.kind in ("break", "continue"):
                    return self.leave(x.kind, path)
                if x.kind == "if":
                    a = self.known(x.cond)
                    if a is not None:
                        self.met.append(x)
                        arm = x.then if a else x.els or []
                        if falls(arm) and not degoto._escapes(arm):
                            sub = Way(self.u, self.false, self.key)
                            if arm and sub.go(arm, 0, ()) != "end":
                                return None
                            self.out += sub.out
                            continue
                        return self.go(arm, 0, path + ((x, "then" if a else "els", lst),))
                if x.kind == "stmt" and DECL.match(x.text):
                    continue
                if degoto._escapes([x]):
                    e = self.leave("break", path), self.leave("continue", path)     # (the same words in the same loop)
                    self.out.append(repr(e))
                self.out += [y.strip() for y in degoto.emit([x])]
                m = x.kind == "stmt" and ASG.match(x.text)
                if m or x.kind not in ("stmt", "ret"):
                    t = "\n".join(degoto.emit([x]))
                    if any(re.search(r"\b%s = " % v, t) for v in self.names()) or "*(" in "".join(self.false) and (
                            CALL.search(t) or loopform.effects([x])):
                        self.false = []
            if not path:
                if self.u is None:
                    return "end"
                if self.u.ret() == "void":
                    self.out.append("return;")
                    return "ret"
                return "end"
            n, _role, up = path[-1]
            if n.kind in LOOPS:
                return "next%d" % id(n)
            if n.kind != "if":
                return None
            lst, k, path = up, degoto._idx(up, n) + 1, path[:-1]

    def names(self):
        return {v for c in self.false for v in loopform.NAME.findall(c)}

    def leave(self, kind, path):
        for k in range(len(path) - 1, -1, -1):
            n, _role, up = path[k]
            if n.kind in LOOPS or n.kind == "switch" and kind == "break":
                if kind == "continue":
                    return "next%d" % id(n)
                return self.go(up, degoto._idx(up, n) + 1, path[:k])
        return None

    def known(self, c):
        if not self.false:
            return None
        ks = {self.key(x) for x in self.false} - {None}
        if self.key(c) in ks:
            return False
        if self.key(negate(c)) in ks:
            return True
        if any(self.key(x) in ks for x in parts(c, "&&")):
            return False
        if any(self.key(negate(x)) in ks for x in parts(c, "||")):
            return True
        return None


def canon(out):
    """A way's texts, the names of values it sets itself and reads after that made even."""
    t, names, seen = "\n".join(out), {}, set()
    for ln in out:
        m = ASG.match(ln)
        for v in re.findall(r"\bt\d+\b", m.group(2) if m else ln):
            if v not in names:
                seen.add(v)
        if m and re.match(r"^t\d+$", m.group(1)) and m.group(1) not in seen:
            names.setdefault(m.group(1), "T%d" % len(names))
    t = re.sub(r"\bt\d+\b", lambda m: names.get(m.group(0), m.group(0)), t)
    t = re.sub(r"\(int\)|\(unsigned char\)\((?=true|false|\d)", "", t)
    m = re.search(r"(?:^|\n)(T\d+) = (.*);\nreturn \(*%s\)*;$" % r"(T\d+)", t)
    if m and m.group(1) == m.group(3):
        t = t[:m.start()] + "\nreturn " + m.group(2) + ";"
    m = re.search(r"\nreturn (.*);$", "\n" + t)
    if m:
        t = ("\n" + t)[:m.start()] + "\nreturn " + re.sub(r"[()]", "", m.group(1)) + ";"
    return t.strip()


def _norm(c):
    return re.sub(r"\((?:int|char\*)\)|[() ]", "", c)


class Turn:
    """One loop w at lst[j] whose guard and bottom test may be one."""

    def __init__(self, u, lst, j, w, path):
        self.u, self.lst, self.j, self.w, self.path = u, lst, j, w, path

    def guard(self):
        """Where the guard is: (its if, the list and index of it, the statements between, how), nearest first."""
        pre = []
        for k in range(self.j - 1, -1, -1):
            x = self.lst[k]
            if x.kind == "stmt" and (DECL.match(x.text) or ASG.match(x.text) and not CALL.search(x.text)):
                pre.insert(0, x)
                continue
            if x.kind == "if" and not x.els and not falls(x.then):
                yield x, self.lst, k, pre, "before"
            return
        if self.path and self.path[-1][0].kind == "if":
            n, role, up = self.path[-1]
            yield n, up, degoto._idx(up, n), pre, role

    def run(self):
        its, again = items(self.w)
        if not its:
            return False
        its = ends(its)
        if again and _own_continue(self.w.body):
            return False
        if not any(x.kind in ("break", "ret") and not any(q[0].kind in LOOPS for q in p) for _l, _i, x, p in walk_nodes(its[:-1])):
            return False                           # (one way out: loopform.py's)
        # the tests at the bottom, last first
        k = len(its)
        while k and its[k - 1].kind == "if" and not its[k - 1].els and not falls(its[k - 1].then):
            k -= 1
        if k == len(its) or not k:
            return False
        for g in self.guard():
            for b in range(k, len(its)):
                if self.fit(its, b, *g):
                    return True
        return False

    def fit(self, its, b, g, glst, gk, pre, how):
        u, w = self.u, self.w
        body, tests = its[:b], its[b:]
        if _own_continue(body) and w.kind != "do" and w.kind != "for":
            return False                           # (a continue would run the test, it did not)
        cs = [y for t in tests for x in parts(t.cond, "||") for y in [negate(x)]]
        gs = parts(g.cond, "&&") if how == "then" else [negate(x) for x in parts(g.cond, "||")] if how == "before" else \
            [negate(x) for x in parts(g.cond, "||")]
        if len(cs) != len(gs):
            return False
        names = {v for c in cs + gs for v in loopform.NAME.findall(c)}
        ahead = glst[:gk]
        sub = _starts(ahead + pre, names)
        if any(not self.one(a, b_, sub) for a, b_ in zip(cs, gs)):
            return False
        # both ways out of the false test
        key = lambda c: loopform._key(c, u, {}) or _norm(c)
        gfalse = [gs[0]] if len(gs) == 1 else []
        outer = self.path[:-1] if how != "before" else self.path
        gw = Way(u, gfalse, key)
        if how == "before":
            ge = gw.go(g.then, 0, outer + ((g, "then", glst),))
        elif how == "then":
            ge = gw.go(g.els, 0, outer + ((g, "els", glst),)) if g.els else gw.go(glst, gk + 1, outer)
        else:
            ge = gw.go(g.then, 0, outer + ((g, "then", glst),))
        if ge is None:
            return False
        want = canon(gw.out), ge
        cfalse = [cs[0]] if len(cs) == 1 else []
        inloop = self.path + ((w, "body", self.lst),)
        again = []
        for t in tests:
            lw = Way(u, list(cfalse), key)
            e = lw.go(t.then, 0, inloop + ((t, "then", its),))
            if e is None or (canon(lw.out), e) != want and (self.even(lw.out, sub), e) != (self.even(gw.out, sub), ge):
                return False
            again += lw.met
        # what stands between the guard and the loop
        changed = {m.group(1) for _l, _i, x, _p in walk_nodes(w.body) if x.kind == "stmt" for m in [ASG.match(x.text)] if m} | \
            set(re.findall(r"[(,] ?(\w+) = ", (w.cond or "") + (w.text or "") + "".join(
                (x.cond or "") + (x.text or "") for _l, _i, x, _p in walk_nodes(w.body) if x.kind in ("if",) + LOOPS)))
        front, into = [], []
        for x in pre:
            m = ASG.match(x.text)
            if DECL.match(x.text):
                front.append(x)
                continue
            if re.search(r"\b%s\b" % re.escape(m.group(1)), "\n".join(gw.out)):
                return False                       # (the way past the loop reads what stood there before)
            reads = "*(" in m.group(2)
            still = m.group(1) not in changed and not set(loopform.NAME.findall(m.group(2))) & changed
            if m.group(1) in changed and re.search(r" [-+*/] ", m.group(2)):
                return False                       # (a pointer c2 made of an index or of another pointer: it stands behind the test)
            if m.group(1) in names or not reads and not (still and re.search(r" [-+*/] ", m.group(2))):
                if reads:
                    return False
                front.append(x)
            elif not still or reads and loopform.effects(body):
                return False
            else:
                into.append(x)
        held = {ASG.match(x.text).group(1) for x in into}
        if any(held & set(loopform.NAME.findall(x.text)) for x in front if ASG.match(x.text)):
            return False
        # what is behind the loop now, reached with the test false
        rest = self.lst[self.j + 1:]
        after = Way(u, list(cfalse), key)
        tail = rest
        up_, k_, p_ = (glst, gk + 1, outer) if how != "before" else (None, 0, None)
        brk = [N("break")]
        new = N("while", cond=" && ".join("(%s)" % c if len(cs) > 1 else c for c in cs), body=into + body)
        if how == "before":
            ae = after.go(self.lst, self.j + 1, self.path)
        else:                                      # (the rest stands in the list of the guard then)
            probe = glst[:gk] + rest + glst[gk + 1:]
            ae = after.go(probe, gk, outer)
        if ae is not None and ((canon(after.out), ae) == want or (self.even(after.out, sub), ae) == (self.even(gw.out, sub), ge)):
            if how == "els" or g.els:
                if not rest or not falls(rest):
                    pass
                else:
                    return False
        else:                                      # the statements behind the loop belong to its other ways out
            out = list(rest)
            if how != "before" and (not out or falls(out)):
                out = out + brk
            elif how == "before" and falls(out):
                return False
            if degoto._escapes(rest) or not rest:
                return False
            at = _breaks(body)
            if len(at) != 1 and sum(1 for _ in walk_nodes(rest)) > 3 or not at:
                return False
            for l_, i_ in reversed(at):
                l_[i_:i_ + 1] = copy.deepcopy(out)
            tail = list(g.then) if how != "then" else list(g.els or [])
        front = order(glst, gk, front, names)
        reread(self.u, [x for x in ahead if x not in front] + front, names, again, body)
        keep = front + [new] + tail
        if how == "before":
            glst[gk:] = keep
        else:
            glst[gk:gk + 1] = keep
        for k in range(len(glst) - 1):             # (nothing runs behind what leaves)
            if not degoto.node_falls(glst[k]) and glst[k].kind != "switch" and not any(
                    x.kind in ("case", "label") for x in glst[k + 1:]):
                del glst[k + 1:]
                break
        leave(u, glst, new, outer, key)
        return True

    def one(self, a, b, sub):
        """Is the bottom's test a the guard's b, at the values the loop starts from?"""
        if _norm(a) == _norm(b):
            return True
        ka, kb = loopform._key(a, self.u, sub), loopform._key(b, self.u, sub)
        return bool(ka) and ka == kb

    def even(self, out, sub):
        return re.sub(r"\s+", " ", canon(out))


def leave(u, lst, w, path, key):
    """A way out of the loop that does what stands behind the loop anyway, up to the return, is a break."""
    k = degoto._idx(lst, w)
    a = Way(u, [], key)
    if a.go(lst, k + 1, path) != "ret" or len(a.out) < 2:
        return
    after = canon(a.out)
    for l, _i, x, p in list(walk_nodes(w.body)):
        if x.kind == "if" and not any(q[0].kind in LOOPS or q[0].kind == "switch" for q in p):
            for arm in (x.then, x.els):
                if arm and arm[-1].kind == "ret":
                    b = Way(u, [], key)
                    if b.go(arm, 0, ()) == "ret" and canon(b.out) == after:
                        arm[:] = [N("break")]


def order(glst, gk, front, names):
    """The reads of a search's start and end right ahead of it, in the order the code has them (the lift numbers values in
    it): `find(v.begin(), v.end(), x)` reads the end first, and the guard's compare hid that."""
    whole = glst[:gk]
    a = len(whole)
    while a and whole[a - 1].kind == "stmt" and (m := LOAD.match(whole[a - 1].text)) and m.group(1) in names:
        a -= 1
    run = whole[a:]
    if len(run) > 1:
        glst[a:gk] = sorted(run, key=lambda x: int(LOAD.match(x.text).group(1)[1:]))
    return front


def reread(u, ahead, names, tests, body):
    """A test behind the loop that c2 did not skip on the way out of the loop's own test: its answer was not known yet, as
    the two compare the same place read twice (`if (it != v.end())`). A bound read ahead of the loop is read again there."""
    if not tests or loopform.effects(body):
        return
    for x in reversed(ahead):
        m = x.kind == "stmt" and LOAD.match(x.text)
        if not m:
            if x.kind == "stmt" and (DECL.match(x.text) or ASG.match(x.text) and not CALL.search(x.text)):
                continue
            return
        v, e = m.groups()
        if v in names and v not in _set(body) and not set(loopform.NAME.findall(e)) & _set(body) and "volatile" not in e:
            for t in tests:
                if t.cond and len(re.findall(r"\b%s\b" % v, t.cond)) == 1:
                    t.cond = re.sub(r"\b%s\b" % v, lambda _m: "(%s)" % e, t.cond)


def _set(lst):
    return {m.group(1) for _l, _i, x, _p in walk_nodes(lst) if x.kind == "stmt" for m in [ASG.match(x.text)] if m}


def _breaks(lst):
    out = []
    for k, x in enumerate(lst):
        if x.kind == "break":
            out.append((lst, k))
        elif x.kind == "if":
            out += _breaks(x.then) + _breaks(x.els or [])
    return out


def _starts(ahead, names):
    """{variable: its value as a sum} of the names whose last assignment stands right ahead, nothing in between that
    changes what it reads."""
    out, seen = {}, set()
    for x in reversed(ahead):
        m = x.kind == "stmt" and ASG.match(x.text)
        if not m:
            if x.kind == "stmt" and DECL.match(x.text):
                continue
            break
        v, e = m.groups()
        used = set(loopform.NAME.findall(e))
        if v in names and v not in seen and not used & seen and "*(" not in e and not CALL.search(e):
            out[v] = loopform.lin(e)
        seen.add(v)
    return out


def bounds(u):
    """A count read just ahead of a `while` and used nowhere else: read in the test (loopform.bound for a loop with ways
    out). An end that the loop compares with != stays: `find(first, last, x)` has it in a parameter."""
    done = 0
    for lst, _i, w, _p in list(walk_nodes(u.body)):
        if w.kind != "while" or not re.search(r" <=? | >=? ", w.cond) or loopform.effects(w.body):
            continue
        node = N("for", text="; %s; " % w.cond, body=w.body)
        k = degoto._idx(lst, w)
        lst[k] = node
        hit = "; " not in w.cond and loopform.bound(u, node, lst)
        if hit:
            w.cond = node.text[2:-2]
            done += 1
        lst[degoto._idx(lst, node)] = w
    return done


def bounded(text):
    """The text with its loops' bounds in their tests, or None."""
    if not ON or "while (" not in text:
        return None
    try:
        return branchform._tree(bounds)(text)
    except degoto.Fail:
        return None


def first(text):
    """Both rules, one after the other: the new text, or None."""
    x = bounded(text) or text
    x = turned(x) or x
    return x if x != text else None


def turn(u):
    done = 0
    while done < 30:
        u.consts = loopform._consts(u)
        for lst, j, w, path in sorted(walk_nodes(u.body), key=lambda x: -len(x[3])):
            if w.kind in LOOPS and Turn(u, lst, j, w, path).run():
                done += 1
                break
        else:
            break
    return done


def turned(text):
    """The text with its loops turned back, or None."""
    if not ON or "if (" not in text or "while (" not in text and "for (" not in text:
        return None
    try:
        return branchform._tree(turn)(text)
    except degoto.Fail:
        return None


if __name__ == "__main__":
    import sys
    print(turned(open(sys.argv[1]).read()))
