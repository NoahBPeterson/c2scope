"""rejoin.py: jumps that c2 sent past tests whose answer it knew, back to where the source's paths met (degoto's `src-` forms;
docs/c2/lift2il.md "Paths that meet again").

    if (p) { *p = v; if (q) goto E; }  ..            source: if (p) *p = v;  if (p && q) ..
    r = a ? f() : 0;  if (r) g(r);                   c2:     the way that sets r to 0 goes past the test

c2 follows every way to a test and, where the answer is known on it, lets the way jump to what the test leads to. In the lift
that is a goto (or an else arm) that no source has. Undone here: a jump to L is a jump to an earlier place Q when running
from Q, with what is known where the jump stands, passes known tests only, does nothing else, and comes to L.

  rejoin(t, opts)   a goto: its target becomes Q (mostly the end of the if it is in: then the goto goes)
  hoist(t, opts)    `if (c) { A; T } B` / `if (c) { A } else { B; T }` where T does nothing after the other arm: T behind the if

What is known (State): the values given to variables and to memory since the last place where paths meet, and the conditions
passed. Values are texts over the values the variables had, so `u = t; t = f();` leaves u what it was.
"""
import re as _re

import textre as re
import textmemo

_WORDS = r"(?:int|unsigned|signed|char|short|bool|float|double|long|void|const|volatile|struct|sizeof|true|false|__int64|if|return|else)\b"
_VAR = r"(?!" + _WORDS + r"|g_|ga_|FUN_)[A-Za-z_]\w*"
_NAME = re.compile(r"(?<![\w.])" + _VAR + r"(?:\." + _VAR + r")*(?!\w|\.\w|\()")
_ASSIGN = re.compile(r"^(?:(?:unsigned |signed )?\w+\*? )?(" + _VAR + r"(?:\.\w+)*) = (.*);$", _re.S)
_STORE = re.compile(r"^([*(A-Za-z_].*?) ([-+*/|&^]|<<|>>)?= (.*);$", _re.S)
_CALL = re.compile(r"\w\(|__cdecl|__stdcall|__thiscall|__fastcall|->|\bnew\b|\bvolatile\b|__asm")
_CASTS = re.compile(r"\((?:int|unsigned int|char\*|bool)\)(?=[-\w(*&])")
_OPS = {"==": lambda a, b: a == b, "!=": lambda a, b: a != b, "<": lambda a, b: a < b, ">": lambda a, b: a > b,
        "<=": lambda a, b: a <= b, ">=": lambda a, b: a >= b}
_NEG = {"==": "!=", "!=": "==", "<": ">=", ">=": "<", ">": "<=", "<=": ">"}
_SWAP = {"==": "==", "!=": "!=", "<": ">", ">": "<", "<=": ">=", ">=": "<="}
_LONG = 400                       # a value whose text is longer is one of its own


@textmemo.memo
def plain(e):
    """An expression without the casts and parentheses that say nothing."""
    e = _CASTS.sub("", e.strip())
    while True:
        n = re.sub(r"(?<![\w)])\((-?\w+)\)", r"\1", e)
        n = re.sub(r"(\((?:unsigned |signed )?(?:char|short|bool)\))\((-?\w+)\)", r"\1\2", n)
        n = re.sub(r"(?<![\w*])\((?:unsigned char|char|signed char|short|bool|unsigned short)\)(\d{1,2}|true|false)\b", r"\1", n)
        n = re.sub(r"\(\(([^()]*)\)\)", r"(\1)", n)
        if n == e:
            break
        e = n
    while e.startswith("(") and _close(e, 0) == len(e) - 1:
        e = e[1:-1].strip()
    return e


def _close(s, i):
    d = 0
    for k in range(i, len(s)):
        d += (s[k] == "(") - (s[k] == ")")
        if not d:
            return k
    return -1


class State:
    """What is known at a place."""
    fresh = [0]

    def __init__(self, own=None):
        self.val, self.mem, self.rel, self.epoch, self.own = {}, {}, [], self._new(), own

    def _new(self):
        self.fresh[0] += 1
        return self.fresh[0]

    def copy(self):
        s = State.__new__(State)
        s.val, s.mem, s.rel, s.epoch, s.own = dict(self.val), dict(self.mem), list(self.rel), self.epoch, self.own
        return s

    def forget(self):
        self.val, self.mem, self.rel, self.epoch = {}, {}, [], self._new()

    def name(self, v):
        got = self.val.get(v)
        if got is None:
            got = self.val[v] = "%sZ%d" % (v, self._new())
        return got

    def value(self, e):
        """The value of an expression, as a text over the values there were; None when it is not only read."""
        if _CALL.search(e):
            return None
        e = plain(e)
        if re.match(r"^-?\d+$", e):
            return e
        if e in ("true", "false"):
            return "1" if e == "true" else "0"
        s = _NAME.sub(lambda m: m.group(0) if m.group(0) in self.own and re.search(r"&\(?$", e[:m.start()]) else
                      self.name(m.group(0)), e)
        s = plain(re.sub(r"\*(?=\()", "*@%d" % self.epoch, s))
        if "[" in e or "->" in e:
            s = "%s@%d" % (s, self.epoch)
        got = self.mem.get(s)
        if got is not None:
            return got
        return s if len(s) <= _LONG else "eZ%d" % self._new()

    def written(self, whole=False):
        self.mem, self.epoch = {}, self._new()
        for v in [v for v in self.val if v in self.own]:
            del self.val[v]

    def run(self, text):
        """A statement."""
        if _CALL.search(text):
            m = _ASSIGN.match(text)
            self.written()
            if m:
                self.val[m.group(1)] = "%sZ%d" % (m.group(1), self._new())
            elif not re.match(r"^[\w*(]", text) or "=" in text:
                for v in _NAME.findall(text):      # (a call whose result goes where we do not look)
                    if re.search(r"&\)?\(?%s\b" % v, text):
                        self.val.pop(v, None)
            return
        m = _ASSIGN.match(text)
        if m:
            x = self.value(m.group(2))
            v = m.group(1)
            self.val[v] = x if x is not None else "%sZ%d" % (v, self._new())
            if v in self.own:
                x = self.val[v]
                self.mem, self.epoch = {}, self._new()
                self.val = {k: y for k, y in self.val.items() if k not in self.own}
                self.val[v] = x
            return
        m = _STORE.match(text)
        if m and m.group(1).count("(") == m.group(1).count(")"):
            into = re.match(r"^\*\([\w ]+\*\)&\(?(\w+)\)?$", plain(m.group(1)))
            if into:                              # a part of a variable
                self.val[into.group(1)] = "%sZ%d" % (into.group(1), self._new())
                return
            x = self.value(m.group(3)) if not m.group(2) else None
            self.written()
            if x is not None and "*" in m.group(1):
                at = self.value(m.group(1))
                if at is not None:
                    self.mem[at] = x
            return
        if re.match(r"^[\w ]+\*? ?\w+(\[\d+\])*;$", text):
            return                                # (a declaration)
        self.val, self.mem = {}, {}
        self.rel, self.epoch = [], self._new()

    # -- conditions
    def sides(self, c):
        """(value, operator, value, unsigned) of a comparison, else None"""
        import degoto
        c, no = degoto._strip(c), False
        while c.startswith("!(") and _close(c, 1) == len(c) - 1:
            c, no = degoto._strip(c[2:-1]), not no
        if _CALL.search(c):
            return None
        ops = degoto._top_ops(c)
        if len(ops) != 1 or ops[0][1] not in _OPS:
            return None
        i, op = ops[0]
        x, y = c[:i], c[i + len(op):]
        a, b = self.value(x), self.value(y)
        if a is None or b is None:
            return None
        fl = "float" in c or "double" in c or re.search(r"\d\.\d", c) is not None or any(
            v in degoto.FLOATS[0] for v in _NAME.findall(c))
        if no and fl and op not in ("==", "!="):
            return None                           # (not less is not greater or equal: NaN)
        return a, _NEG[op] if no else op, b, "f" if fl else "unsigned int)" in c

    def assume(self, c, yes):
        """The condition c came out so."""
        import degoto
        c = degoto._strip(c)
        if c.startswith("!(") and _close(c, 1) == len(c) - 1:
            return self.assume(c[2:-1], not yes)
        ops = degoto._top_ops(c)
        for w, all_ in (("||", False), ("&&", True)):
            if any(o == w for _i, o in ops):
                parts, k = [], 0
                for i, o in ops:
                    if o == w:
                        parts.append(c[k:i])
                        k = i + 2
                parts.append(c[k:])
                if yes is all_:
                    for p in parts:
                        self.assume(p, yes)
                else:
                    self.effects(c)
                return
        if any(o in (",", "=") for _i, o in ops) or _CALL.search(c):
            if any(o == "," for _i, o in ops):
                k = [i for i, o in ops if o == ","]
                for a, b in zip([0] + [x + 1 for x in k], k):
                    self.run(degoto._strip(c[a:b]) + ";")
                return self.assume(c[k[-1] + 1:], yes)
            self.effects(c)
            return
        s = self.sides(c)
        if s is None:
            return
        a, op, b, u = s
        if not yes:
            if u == "f" and op not in ("==", "!="):
                return
            op = _NEG[op]
        self.rel.append((a, op, b, u))

    def effects(self, c):
        """What evaluating a part of c may change."""
        if _CALL.search(c):
            self.written()
        for m in re.finditer(r"(" + _VAR + r"(?:\.\w+)*) = ", c):
            self.val.pop(m.group(1), None)

    def test(self, c):
        """What the condition comes to: True, False or None (not known, or it does something)."""
        import degoto
        c = degoto._strip(c)
        if c.startswith("!(") and _close(c, 1) == len(c) - 1:
            r = self.test(c[2:-1])
            return None if r is None else not r
        ops = degoto._top_ops(c)
        if any(o in ("&&", "||", ",", "=", "?") for _i, o in ops):
            for w, stop in (("||", True), ("&&", False)):
                k = next((i for i, o in ops if o == w), None)
                if k is not None:
                    a = self.test(c[:k])
                    return a if a is None or a is stop else self.test(c[k + 2:])
            return None
        s = self.sides(c)
        if s is None:
            return None
        return self.implied(*s)

    def implied(self, a, op, b, u):
        num = lambda s: int(s) if re.match(r"^-?\d+$", s) else None
        x, y = num(a), num(b)
        w = (lambda v: v & 0xffffffff) if u is True else (lambda v: v)
        if u == "f":
            for p, o, q, uu in self.rel:
                if uu == "f":
                    if (p, q) == (b, a):
                        p, o, q = q, _SWAP[o], p
                    if (p, q) == (a, b):
                        if o == op:
                            return True
                        if {o, op} == {"==", "!="} or o in ("==", "<", ">") and op in ("==", "<", ">") or \
                                o == "==" and op == "!=":
                            return False
                        if o in ("==", "<") and op == "<=" or o in ("==", ">") and op == ">=":
                            return True
            return None
        if x is not None and y is not None:
            return _OPS[op](w(x), w(y))
        if a == b:
            return op in ("==", "<=", ">=")
        if x is not None:
            a, op, b, x, y = b, _SWAP[op], a, y, x
        lo, hi, no = (0, 2 ** 32 - 1, set()) if u else (-2 ** 31, 2 ** 31 - 1, set())
        for p, o, q, uu in self.rel:
            if (p, q) == (b, a):
                p, o, q = q, _SWAP[o], p
            if (p, q) == (a, b) and (uu == u or o in ("==", "!=") or op in ("==", "!=") and o in ("<", ">")):
                hold = {"==": "==<=>=", "!=": "!=", "<": "<=!=", ">": ">=!=", "<=": "<=", ">=": ">="}[o]
                if op in _re.findall("..", hold) or o == op:
                    return True
                if op in {"==": ("!=", "<", ">"), "!=": ("==",), "<": ("==", ">", ">="), ">": ("==", "<", "<="),
                          "<=": (">",), ">=": ("<",)}[o]:
                    return False
            k = num(q)
            if p != a or k is None or y is None:
                continue
            if o == "==":
                return _OPS[op](w(k), w(y))
            if o == "!=":
                no.add(w(k))
            elif uu == u:
                k = w(k)
                lo = max(lo, k + (o == ">")) if o in (">", ">=") else lo
                hi = min(hi, k - (o == "<")) if o in ("<", "<=") else hi
        if y is None:
            return None
        y = w(y)
        while lo in no:
            lo += 1
        while hi in no:
            hi -= 1
        if op in ("==", "!="):
            if y in no or y < lo or y > hi:
                return op == "!="
            return op == "==" if lo == hi == y else None
        a, b = _OPS[op](lo, y), _OPS[op](hi, y)
        return a if a == b else None


def _taken(t):
    """The locals whose address goes somewhere (a store or a call may change them)."""
    from degoto import walk_nodes
    out = set()
    for _l, _i, n, _p in walk_nodes(t.body):
        s = (n.text or "") + ";" + (n.cond or "")
        if "&" in s:
            out |= set(re.findall(r"\((?:int|char\*|void\*)\)&\(?(\w+)", s))
            out |= set(re.findall(r"[(,] ?&\(?(\w+)\)?[,)]", s))
    return out


def _sets_any(n, st):
    """The variables a statement with others in it may set are no longer known, nor is memory it may write."""
    from degoto import walk_nodes
    w = False
    for _l, _i, x, _p in walk_nodes([n]):
        s = (x.text or "") + ";" + (x.cond or "")
        if x.kind in ("stmt", "for", "ret") or "=" in s:
            for v in re.findall(r"((?<![\w.])" + _VAR + r"(?:\.\w+)*)(?:\)|\[[^\]]*\])* (?:[-+*/|&^]|<<|>>)?= ", s):
                st.val.pop(v, None)
            for v in re.findall(r"&\(?(\w+)\)?(?:\[\d+\])?\)* (?:[-+*/|&^]|<<|>>)?= ", s):
                st.val.pop(v, None)
        if _CALL.search(s) or x.kind == "stmt" and not _ASSIGN.match(x.text or ""):
            w = True
    if w:
        st.written()


def _enters(t, n):
    """Does a jump or a switch from elsewhere land inside n?"""
    from degoto import closed, _case_entry
    return _case_entry([n]) or not closed(t, [n])


def _pass(t, n, st):
    """The state behind statement n when control runs on from it."""
    from degoto import falls
    k = n.kind
    if k == "stmt":
        st.run(n.text)
    elif k in ("label", "case"):
        if k == "case" or t.refs.get(n.lab):
            st.forget()
    elif k == "if":
        if _enters(t, n):
            st.forget()
            return
        a, b = falls(n.then), n.els is None or falls(n.els)
        if a and b:
            st.effects(n.cond)
            _sets_any(n, st)
        elif a or b:
            st.assume(n.cond, a)
            for x in (n.then if a else n.els or ()):
                _pass(t, x, st)
    elif k == "blk" and len(n.parts) == 1 and n.parts[0][0].strip() == "{" and not _enters(t, n):
        for x in n.parts[0][1]:
            _pass(t, x, st)
    elif k in ("while", "do", "for", "switch") and not _enters(t, n):
        _sets_any(n, st)
        if k in ("while", "do") and not _leaves(n.body) and "=" not in re.sub("[=!<>]=", "", n.cond):
            st.assume(n.cond, False)
    else:
        st.forget()


def _leaves(lst):
    from degoto import _has_break
    return _has_break(lst)


def known(t, lst, i, own=None):
    """What is known where lst[i] stands."""
    ways = [(lst, i)]
    o = t.owner[id(lst)]
    while o is not None:
        ways.append((o[2], next(q for q, x in enumerate(o[2]) if x is o[0])))
        o = t.owner[id(o[2])]
    ways.reverse()
    st = State(_taken(t) if own is None else own)
    for (l, k), inner in zip(ways, ways[1:] + [None]):
        for x in l[:k]:
            _pass(t, x, st)
        if inner is None:
            return st
        node, role = l[k], t.owner[id(inner[0])][1]
        if node.kind == "if":
            st.assume(node.cond, role == "then")
        elif node.kind in ("while", "for", "do") and node.cond != "0":
            holds = node.cond if node.kind == "while" or node.kind == "do" and st.test(node.cond) is True else None
            _sets_any(node, st)
            if holds:
                st.assume(holds, True)
        elif node.kind == "switch":
            st.forget()
    return st


# ------------------------------------------------------------------------------------------------- running on

def _dead(t, lst, i, v, seen):
    """Is v given a value before it is read on every way from lst[i] on?"""
    from degoto import children
    w = re.compile(r"\b%s\b" % re.escape(v))
    todo = [(lst, i)]
    while todo:
        lst, i = todo.pop()
        while True:
            if (id(lst), i) in seen:
                break
            seen.add((id(lst), i))
            if i >= len(lst):
                o = t.owner[id(lst)]
                if o is None:
                    break
                node, _r, plist = o
                if node.kind in ("do", "while", "for"):
                    if w.search((node.cond or "") + (node.text or "")):
                        return False
                    todo.append((node.body, 0))
                lst, i = plist, next(q for q, x in enumerate(plist) if x is node) + 1
                continue
            n = lst[i]
            if n.kind == "stmt":
                m = _ASSIGN.match(n.text)
                if m and m.group(1) == v:
                    if w.search(m.group(2)):
                        return False
                    break
                if w.search(n.text) and not re.match(r"^[\w ]+\*? ?\w+(\[\d+\])*;$", n.text):
                    return False
            elif n.kind == "ret":
                if w.search(n.text):
                    return False
                break
            elif n.kind == "goto":
                lst, i = t.label_at(n.lab)
                continue
            elif n.kind == "swgoto":
                if w.search(n.cond):
                    return False
                todo += [t.label_at(L) for _v, L in n.cases] + [t.label_at(n.dflt)]
                break
            elif n.kind in ("break", "continue"):
                l2 = lst
                while True:
                    o = t.owner[id(l2)]
                    if o is None:
                        return False
                    if o[0].kind in ("do", "while", "for") or n.kind == "break" and o[0].kind == "switch":
                        break
                    l2 = o[2]
                if n.kind == "continue":
                    if w.search((o[0].cond or "") + (o[0].text or "")):
                        return False
                    todo.append((o[0].body, 0))
                lst, i = o[2], next(q for q, x in enumerate(o[2]) if x is o[0]) + 1
                continue
            elif n.kind not in ("label", "case"):
                if w.search((n.cond or "") + (n.text or "")):
                    return False
                if n.kind == "switch":
                    todo += [(n.body, q) for q, x in enumerate(n.body) if x.kind == "case"]
                else:
                    todo += [(sub, 0) for _r, sub in children(n)]
            i += 1
    return True


def idle(t, lst, i, st, end):
    """Running from lst[i] on: (tests passed, {variables set}) when only known tests are passed and nothing is done until
    end(list, index) says that is the place, else None."""
    st, set_, tests = st.copy(), {}, 0
    for _step in range(60):
        if end(lst, i):
            return tests, set_
        if i >= len(lst):
            o = t.owner[id(lst)]
            if o is None or o[0].kind not in ("if", "blk") or o[0].kind == "blk" and len(o[0].parts) > 1:
                return None
            lst, i = o[2], next(q for q, x in enumerate(o[2]) if x is o[0]) + 1
            continue
        n = lst[i]
        if n.kind == "label":
            i += 1
        elif n.kind == "goto":
            lst, i = t.label_at(n.lab)
        elif n.kind == "if":
            r = st.test(n.cond)
            if r is None:
                return None
            tests += 1
            if r or n.els:
                lst, i = (n.then if r else n.els), 0
            else:
                i += 1
        elif n.kind == "while":
            if st.test(n.cond) is not False:
                return None
            tests += 1
            i += 1
        elif n.kind == "stmt":
            m = _ASSIGN.match(n.text)
            if not m:
                if re.match(r"^[\w ]+\*? ?\w+(\[\d+\])*;$", n.text):
                    i += 1
                    continue
                return None
            if _CALL.search(m.group(2)):
                return None
            v, x = m.group(1), st.value(m.group(2))
            if v in st.own:
                return None
            if x is not None and st.val.get(v) == x:
                tests += "*(" in m.group(2)       # (a value read again that is there already: a test of the same kind)
            else:
                set_[v] = True
                st.val[v] = x if x is not None else "%sZ%d" % (v, st._new())
            i += 1
        elif n.kind == "blk" and len(n.parts) == 1 and n.parts[0][0].strip() == "{":
            lst, i = n.parts[0][1], 0
        else:
            return None
    return None


def rejoin(t, opts):
    """A goto whose target is an earlier place, seen from what is known at the goto."""
    from degoto import gotos, _newlab, N
    if getattr(t, "rejoined", False):
        return False
    own = _taken(t)
    for lst, i, g, p in gotos(t):
        ll, j = t.label_at(g.lab)
        if t.order[id(ll[j])] < t.order[id(g)]:
            continue
        st = None
        at = lambda l, k: l is ll and k == j or k < len(l) and l[k] is ll[j]
        places, l, k = [], lst, i + 1
        while True:
            q = k
            while q < len(l) and q - k < 40 and l[q] is not ll[j]:
                places.append((l, q))
                q += 1
            if q >= len(l):
                places.append((l, len(l)))
            o = t.owner[id(l)]
            if l is ll or o is None or o[0].kind not in ("if", "blk"):
                break
            l, k = o[2], next(q for q, x in enumerate(o[2]) if x is o[0]) + 1
        textmemo.work(400 * len(places))
        for l, q in places:
            if q < len(l) and l[q].kind not in ("if", "stmt", "blk"):
                continue
            if st is None:
                st = known(t, lst, i, own)
            got = idle(t, l, q, st, at)
            if not got or not got[0] or any(not _dead(t, ll, j, v, set()) for v in got[1]):
                continue
            L = _newlab(g.lab)
            l.insert(q, N("label", lab=L))
            g.lab = L
            t.reindex()
            return True
    t.rejoined = True
    return False


def hoist(t, opts):
    """`if (c) { A; T } else { B }` where T does nothing behind B: T behind the if. (`x = c ? f() : 0; if (x) ..`.)"""
    from degoto import walk_nodes, falls, has_goto
    if getattr(t, "hoisted", False):
        return False
    own = _taken(t)
    for lst, i, n, p in walk_nodes(t.body):
        if n.kind != "if" or n.els is not None and not (falls(n.then) or falls(n.els)):
            continue
        for a, b, yes in ((n.then, n.els, False), (n.els, n.then, True)):
            if not a or b is not None and not falls(b) or _enters(t, n) or not any(x.kind == "if" for x in a):
                continue
            st = None
            for k in range(len(a)):
                if a[k].kind != "if":
                    continue
                if not k and b is None:
                    continue                       # (nothing would be left in the if: && is the reading)
                if any(x.kind not in ("if", "stmt", "goto", "ret") for x in a[k:]):
                    continue
                if b is None and (not has_goto(a[k:]) or falls(a[k].then) and
                                  set(_NAME.findall(a[k].cond)) <= set(_NAME.findall(n.cond))):
                    continue                       # (`if (x) { .. if (x) { .. } }`: nested is the plain reading)
                if st is None:
                    st = known(t, lst, i, own)
                    st.assume(n.cond, yes)
                    for x in b or ():
                        _pass(t, x, st)
                got = idle(t, a, k, st, lambda l, q: l is a and q >= len(a))
                if not got or not got[0]:
                    continue
                e = next(q for q, x in enumerate(lst) if x is n) + 1
                if any(not _dead(t, lst, e, v, set()) for v in got[1]):
                    continue
                tail = a[k:]
                del a[k:]
                lst[e:e] = tail
                if not n.then and n.els:
                    from degoto import negate
                    n.cond, n.then, n.els = negate(n.cond), n.els, None
                if n.els is not None and not n.els:
                    n.els = None
                if not n.then:
                    del lst[e - 1]
                t.reindex()
                return True
    t.hoisted = True
    return False
