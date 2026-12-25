#!/usr/bin/env python3
"""degoto: lifted C++ without `goto` (docs/c2/lift2il.md "No goto").

The lifter's structuring (il2c.structure, il2c_od's loop / else / || passes) leaves a `goto` where its rules do not
place a jump. This pass takes the finished unit and rewrites every function body that still has one into structured
C++ with the same jumps: early returns, break / continue, while / do / for loops, if / else, && / || conditions, a
moved or duplicated tail, and as the last resort a wrapper loop whose break or continue is the jump (`do { .. } while
(0)`, `for (;;) { .. }`). A text without goto is returned unchanged (so a lift that had none compiles as before).

Several strategies each give a complete rewrite or fail; `variants(text)` lists the distinct goto-free texts in order
of preference (the caller compiles them and keeps the first that matches), `shapes(text)` names each goto's shape:

  to-return          the label's code is a return (or the end of a void function)
  break              the label is where an enclosing loop exits
  backward           the label precedes the goto (a loop's head or its continue point)
  forward            a later label in an enclosing statement list
  forward-into-code  a label inside a statement that does not enclose the goto
  switch             a case of a jump-table switch (`switch (x) { case K: goto L; .. }`)

usage: degoto.py FILE.cpp [--all]      the first variant (--all: every variant), and the shapes
"""
import collections, copy, os, sys
import textre as re

import textmemo

KEYWORDS = ("return", "goto", "break", "continue", "if", "else", "do", "while", "for", "switch", "case", "default", "try",
            "catch", "struct", "class", "typedef", "__EH")


class N:
    """A statement: kind in stmt, label, goto, ret, break, continue, if, do, while, for, switch, case, swgoto, blk."""
    __slots__ = ("kind", "text", "cond", "then", "els", "body", "parts", "cases", "dflt", "lab", "moved", "seq")

    def __init__(self, kind, text=None, cond=None, then=None, els=None, body=None, parts=None, cases=None, dflt=None,
                 lab=None, moved=None, seq=None):
        self.kind = kind
        self.text = text
        self.cond = cond
        self.then = then
        self.els = els
        self.body = body
        self.parts = parts
        self.cases = cases
        self.dflt = dflt
        self.lab = lab
        self.moved = moved
        self.seq = seq

    def __deepcopy__(self, memo):
        return _clone(self, memo)

    def __repr__(self):
        return "N(%s %s)" % (self.kind, self.text or self.cond or self.lab or "")


class Fail(Exception):
    pass


def _clone(n, memo):
    """copy.deepcopy of a statement, without its machinery (a node or list met twice stays one)."""
    got = memo.get(id(n))
    if got is not None:
        return got
    c = N.__new__(N)
    memo[id(n)] = c
    c.kind, c.text, c.cond, c.dflt, c.lab, c.moved, c.seq = n.kind, n.text, n.cond, n.dflt, n.lab, n.moved, n.seq
    c.then = None if n.then is None else clone_list(n.then, memo)
    c.els = None if n.els is None else clone_list(n.els, memo)
    c.body = None if n.body is None else clone_list(n.body, memo)
    c.parts = None if n.parts is None else [(h, clone_list(b, memo)) for h, b in n.parts]
    c.cases = None if n.cases is None else [(list(vs), L) for vs, L in n.cases]
    return c


def fresh(lst):
    """clone_list for a tree straight from parse: no node stands in it twice."""
    out, new = [], N.__new__
    for n in lst:
        c = new(N)
        c.kind = n.kind
        c.text = n.text
        c.cond = n.cond
        c.dflt = n.dflt
        c.lab = n.lab
        c.moved = c.seq = None
        x = n.then
        c.then = x if x is None else fresh(x)
        x = n.els
        c.els = x if x is None else fresh(x)
        x = n.body
        c.body = x if x is None else fresh(x)
        x = n.parts
        c.parts = x if x is None else [(h, fresh(b)) for h, b in x]
        x = n.cases
        c.cases = x if x is None else [(list(vs), L) for vs, L in x]
        out.append(c)
    return out


def clone_list(lst, memo=None):
    """A statement list copied with everything in it."""
    memo = {} if memo is None else memo
    got = memo.get(id(lst))
    if got is None:
        got = memo[id(lst)] = []
        got += [_clone(n, memo) for n in lst]
    return got


# ------------------------------------------------------------------------------------------------------ parsing

def _pend(s, i):
    """Index of the parenthesis closing s[i] == '('."""
    d = 0
    for k in range(i, len(s)):
        if s[k] == "(":
            d += 1
        elif s[k] == ")":
            d -= 1
            if d == 0:
                return k
    raise Fail("unbalanced parentheses: %s" % s[:80])


LABEL = re.compile(r"^(L\w+):;?$")
GOTO = re.compile(r"^goto (L\w+);$")


_RETURN = re.compile(r"^return\b")
_DOEND = re.compile(r"^\} while \((.*)\);$")
_CASE = re.compile(r"^(case .*|default):$")


def _simple(s):
    """One line that is not control flow: a statement node."""
    if s[0] == "L" and LABEL.match(s):
        return N("label", lab=LABEL.match(s).group(1))
    m = s[0] == "g" and GOTO.match(s)
    if m:
        return N("goto", lab=m.group(1))
    if s == "break;":
        return N("break")
    if s == "continue;":
        return N("continue")
    if s[0] == "r" and _RETURN.match(s):
        return N("ret", text=s)
    return N("stmt", text=s)


def parse(lines):
    """The statements of a body's lines (without its own braces)."""
    lst, k = _block(lines, 0, top=True)
    return lst


def _block(lines, i, top=False):
    """Statements from lines[i] up to the line closing the block: (list, index of that line)."""
    out = []
    while i < len(lines):
        s = lines[i].strip()
        if not s:
            i += 1
            continue
        if s.startswith("}"):
            if top:
                raise Fail("unbalanced braces")
            return out, i
        node, i = _stmt(lines, i)
        out.append(node)
    if not top:
        raise Fail("unclosed block")
    return out, i


def _stmt(lines, i, s=None):
    s = lines[i].strip() if s is None else s.strip()        # (s: the rest of a `} else if` line)
    if s.startswith("if ("):
        e = _pend(s, 3)
        cond, rest = s[4:e], s[e + 1:].strip()
        if rest == "{":
            then, j = _block(lines, i + 1)
            node = N("if", cond=cond, then=then, els=None)
            c = lines[j].strip()
            if c == "} else {":
                node.els, j = _block(lines, j + 1)
                c = lines[j].strip()
                if c != "}":
                    raise Fail("else closed by %s" % c)
                return node, j + 1
            if c.startswith("} else if (") and c.endswith("{"):
                inner, j2 = _stmt(lines, j, c[len("} else "):])
                node.els = [inner]
                return node, j2
            if c != "}":
                raise Fail("if closed by %s" % c)
            return node, j + 1
        if not rest.endswith(";") or "{" in rest:
            raise Fail("if line %s" % s[:80])
        return N("if", cond=cond, then=[_simple(rest)], els=None), i + 1
    if s == "do {":
        body, j = _block(lines, i + 1)
        c = lines[j].strip()
        m = _DOEND.match(c)
        if not m:
            raise Fail("do closed by %s" % c)
        return N("do", body=body, cond=m.group(1)), j + 1
    for kw in ("while", "for", "switch"):
        if s.startswith(kw + " ("):
            e = _pend(s, len(kw) + 1)
            head, rest = s[len(kw) + 2:e], s[e + 1:].strip()
            if kw == "switch" and rest.startswith("{") and rest.endswith("}"):
                return _swgoto(head, rest), i + 1
            if rest == ";" and kw == "while":
                return N("while", cond=head, body=[]), i + 1
            if rest != "{":
                raise Fail("%s line %s" % (kw, s[:80]))
            body, j = _block(lines, i + 1)
            if lines[j].strip() != "}":
                raise Fail("%s closed by %s" % (kw, lines[j].strip()))
            if kw == "while":
                return N("while", cond=head, body=body), j + 1
            if kw == "for":
                return N("for", text=head, body=body), j + 1
            return N("switch", cond=head, body=body), j + 1
    if s[-1] == ":" and _CASE.match(s):
        return N("case", text=s), i + 1
    if s.endswith("{"):
        # a block of another kind (`try {` .. `} catch (...) {` .. `}`, a bare `{`): kept as is
        parts = []
        head = s
        j = i
        while True:
            body, j = _block(lines, j + 1)
            parts.append((head, body))
            c = lines[j].strip()
            if c in ("}", "};"):
                return N("blk", parts=parts, text=c), j + 1
            if c.startswith("}") and c.endswith("{"):
                head = c
                continue
            raise Fail("block closed by %s" % c)
    return _simple(s), i + 1


def _swgoto(head, rest):
    """`switch (x) { case 0: case 2: goto L1; default: goto L2; }` (il2c_lift's jump-table switch)."""
    cases, dflt = [], None
    for m in re.finditer(r"((?:case -?\d+: )+|default: )goto (L\w+);", rest):
        if m.group(1).startswith("default"):
            dflt = m.group(2)
        else:
            cases.append((re.findall(r"case (-?\d+):", m.group(1)), m.group(2)))
    if dflt is None:
        raise Fail("switch without a default")
    return N("swgoto", cond=head, cases=cases, dflt=dflt)


# ------------------------------------------------------------------------------------------------------ writing

def emit(lst, depth=1):
    out = []
    ind = "    " * depth
    for n in lst:
        k = n.kind
        if k in ("stmt", "ret"):
            out.append(ind + n.text)
        elif k == "label":
            out.append(ind + n.lab + ":;")
        elif k == "goto":
            out.append(ind + "goto %s;" % n.lab)
        elif k == "break":
            out.append(ind + "break;")
        elif k == "continue":
            out.append(ind + "continue;")
        elif k == "case":
            out.append("    " * (depth - 1) + "  " + n.text if depth > 1 else ind + n.text)
            if n is lst[-1] and n.text.rstrip().endswith(":"):
                out[-1] += ";"                       # (a label needs a statement: `default: }` is no C)
        elif k == "if":
            out += _emit_if(n, depth, ind)
        elif k == "do":
            out.append(ind + "do {")
            out += emit(n.body, depth + 1)
            out.append(ind + "} while (%s);" % n.cond)
        elif k == "while":
            out.append(ind + "while (%s) {" % n.cond)
            out += emit(n.body, depth + 1)
            out.append(ind + "}")
        elif k == "for":
            out.append(ind + "for (%s) {" % n.text)
            out += emit(n.body, depth + 1)
            out.append(ind + "}")
        elif k == "switch":
            out.append(ind + "switch (%s) {" % n.cond)
            out += emit(n.body, depth + 1)
            out.append(ind + "}")
        elif k == "swgoto":
            out.append(ind + "switch (%s) { %s default: goto %s; }" % (n.cond, " ".join(
                "".join("case %s: " % v for v in vs) + "goto %s;" % L for vs, L in n.cases), n.dflt))
        elif k == "blk":
            for q, (head, body) in enumerate(n.parts):
                out.append(ind + head)
                out += emit(body, depth + 1)
            out.append(ind + n.text)
        else:
            raise Fail("emit %s" % k)
    return out


def _emit_if(n, depth, ind, lead="if"):
    if not n.then and n.els:
        n = N("if", cond=negate(n.cond), then=n.els, els=None)
    out = [ind + "%s (%s) {" % (lead, n.cond)]
    out += emit(n.then, depth + 1)
    e = n.els
    while e:
        if len(e) == 1 and e[0].kind == "if" and e[0].then:
            out.append(ind + "} else if (%s) {" % e[0].cond)
            out += emit(e[0].then, depth + 1)
            e = e[0].els
        else:
            out.append(ind + "} else {")
            out += emit(e, depth + 1)
            e = None
    out.append(ind + "}")
    return out


# ------------------------------------------------------------------------------------------------- conditions

_FLIP = {"==": "!=", "!=": "==", "<": ">=", ">=": "<", ">": "<=", "<=": ">"}


def _top_ops(c):
    """Top-level (depth 0) operators of c: [(index, op)]."""
    ops, d, i = [], 0, 0
    while i < len(c):
        ch = c[i]
        if ch == "(":
            d += 1
        elif ch == ")":
            d -= 1
        elif d == 0:
            two = c[i:i + 2]
            if two in ("&&", "||", "==", "!=", "<=", ">=", "<<", ">>"):
                ops.append((i, two))
                i += 2
                continue
            if ch in "<>?=,":
                ops.append((i, ch))
        i += 1
    return ops


def _strip(c):
    c = c.strip()
    while c.startswith("(") and _pend(c, 0) == len(c) - 1:
        c = c[1:-1].strip()
    return c


FLOATS = [frozenset()]            # the float locals of the body being rewritten (set where its declarations are read)


def floats(decls, sig=""):
    FLOATS[0] = frozenset(re.findall(r"\b(?:float|double) (\w+)", "\n".join(decls) + "\n" + sig))


def negate(c):
    """!c: `!(x)` is x; a single integer comparison flips its operator (a float comparison does not: NaN); anything
    else is `!(c)`."""
    return _negate(c, not FLOATS[0].isdisjoint(_NAMES.findall(c)))


_NAMES = re.compile(r"\b[a-z]\w*")


@textmemo.memo
def _negate(c, floating):
    c = _strip(c)
    if c.startswith("!(") and _pend(c, 1) == len(c) - 1:
        return c[2:-1].strip()
    ops = _top_ops(c)
    if len(ops) == 1 and ops[0][1] in _FLIP and not floating and not re.search(r"\b(float|double)\b|\d\.\d|\d\.0f\b|\bfconst|\w\.f\b", c):
        i, op = ops[0]
        return "%s %s %s" % (c[:i].strip(), _FLIP[op], c[i + len(op):].strip())
    return "!(%s)" % c


@textmemo.memo
def _operand(c):
    """c as an operand of && / ||: parenthesized unless it is one comparison or simpler."""
    c = _strip(c)
    ops = [o for _i, o in _top_ops(c)]
    if any(o in ("&&", "||", "?", "=", ",") for o in ops):
        return "(%s)" % c
    return c


def _and(a, b):
    return "%s && %s" % (_operand(a), _operand(b))


def _or(a, b):
    return "%s || %s" % (_operand(a), _operand(b))


_KEYWORD = re.compile(r"^(%s)\b" % "|".join(KEYWORDS))
_DECLLINE = re.compile(r"^[\w ]+\*? \w+(\[\d+\])?;$")


def _expr_stmt(n):
    """The expression of an expression statement (an assignment or a call), or None."""
    if n.kind != "stmt":
        return None
    s = n.text
    if not s.endswith(";") or s.startswith(("/*", "//")) or "{" in s or _KEYWORD.match(s) or _DECLLINE.match(s):
        return None
    return s[:-1].strip()


def _comma(stmts, c):
    """`(s1, s2, c)`: the statements evaluated before the condition, inside it."""
    es = [_expr_stmt(n) for n in stmts]
    if any(e is None for e in es) or len(es) > 3:
        return None                               # (more than three: a condition nobody reads)
    if not es:
        return c
    return "(%s)" % ", ".join(["(%s)" % e if any(o == "," for _i, o in _top_ops(e)) else e for e in es] + [_operand(c)])


# --------------------------------------------------------------------------------------------------- the tree

class Tree:
    def __init__(self, body, void):
        self.body = body
        self.void = void
        self.decls = []
        self.cases = self.restored = False
        self.reindex()

    def reindex(self):
        """owner[id(list)] = (node, role, parent list); refs per label; label positions."""
        self.owner = {id(self.body): None}
        self.lists = {id(self.body): self.body}
        self.refs = {}
        self.labels = {}
        self.order = {}

        def walk(lst, owner):
            self.owner[id(lst)] = owner
            self.lists[id(lst)] = lst
            for n in lst:
                self.order[id(n)] = len(self.order)
                if n.kind == "label":
                    self.labels[n.lab] = lst
                elif n.kind == "goto":
                    self.refs[n.lab] = self.refs.get(n.lab, 0) + 1
                elif n.kind == "swgoto":
                    for _v, L in n.cases:
                        self.refs[L] = self.refs.get(L, 0) + 1
                    self.refs[n.dflt] = self.refs.get(n.dflt, 0) + 1
                for role, sub in children(n):
                    walk(sub, (n, role, lst))
        walk(self.body, None)

    def label_at(self, L):
        lst = self.labels.get(L)
        if lst is None:
            raise Fail("label %s not found" % L)
        return lst, next(i for i, n in enumerate(lst) if n.kind == "label" and n.lab == L)

    # --- where control goes
    def norm(self, lst, i, seen=()):
        while i < len(lst) and lst[i].kind in ("label", "case"):
            i += 1
        if i < len(lst):
            n = lst[i]
            if n.kind == "goto" and n.lab not in seen:
                return self.norm(*self.label_at(n.lab), seen=seen + (n.lab,))
            if n.kind == "while" or n.kind == "for" and not n.text.split(";")[0].strip():
                return ("cond", id(n))
            if n.kind == "do":
                return self.norm(n.body, 0, seen) if n.body else ("docond", id(n))
            return ("at", id(n))
        o = self.owner[id(lst)]
        if o is None:
            return ("end",)
        node, role, plist = o
        if node.kind == "while":
            return ("cond", id(node))
        if node.kind == "for":
            return ("inc", id(node)) if len(node.text.split(";")) > 2 and node.text.split(";")[2].strip() else \
                ("cond", id(node))
        if node.kind == "do":
            return ("docond", id(node))
        return self.norm(plist, _idx(plist, node) + 1, seen)

    def norm_label(self, L):
        return self.norm(*self.label_at(L))

    def node_by_id(self, i):
        for lst in self.lists.values():
            for n in lst:
                if id(n) == i:
                    return n
        return None

    def ancestors(self, lst):
        """[(node, role, parent list)] from lst's owner outwards."""
        out = []
        o = self.owner[id(lst)]
        while o is not None:
            out.append(o)
            o = self.owner[id(o[2])]
        return out

    def is_ancestor_list(self, anc, lst):
        if anc is lst:
            return True
        return any(p is anc for _n, _r, p in self.ancestors(lst))


def children(n):
    k = n.kind
    if k == "if":
        return [("then", n.then)] + ([("else", n.els)] if n.els is not None else [])
    if k in ("do", "while", "for", "switch"):
        return [("body", n.body)]
    if k == "blk":
        return [("part%d" % q, b) for q, (_h, b) in enumerate(n.parts)]
    return []


def _idx(lst, node):
    for i, n in enumerate(lst):
        if n is node:
            return i
    raise Fail("node not in its list")


def walk_nodes(lst, path=()):
    """(list, index, node, path) for every statement, path = ((node, role, list), ..) from the outside in."""
    # (one generator with a stack of the lists it is in, not a generator per level; the lists may change under it, so
    # a statement's children are taken when the walk goes on from it)
    it, todo = enumerate(lst), []
    while True:
        for i, n in it:
            yield lst, i, n, path
            k = n.kind
            if k == "stmt" or k == "ret":
                continue
            sub = children(n)
            if sub:
                todo.append((it, lst, path))
                for role, x in reversed(sub):
                    todo.append((enumerate(x), x, path + ((n, role, lst),)))
                break
        if not todo:
            return
        it, lst, path = todo.pop()


def gotos(t):
    return [(lst, i, n, p) for lst, i, n, p in walk_nodes(t.body) if n.kind == "goto"]


def falls(lst):
    """Can control reach the end of lst?"""
    reach = True
    for n in lst:
        if n.kind in ("label", "case"):
            reach = True
        elif reach or _entry_in(n):
            reach = node_falls(n)
    return reach


def _entry_in(n):
    """Can a jump or an enclosing switch land inside n (dead code before it or not)?"""
    return _case_entry([n]) or any(x.kind == "label" for _r, sub in children(n)
                                   for _l, _i, x, _p in walk_nodes(sub))


def node_falls(n):
    k = n.kind
    if k in ("goto", "ret", "break", "continue", "swgoto"):
        return False
    if k == "if":
        return n.els is None or falls(n.then) or falls(n.els)
    if k in ("while", "for"):
        cond = n.cond if k == "while" else (n.text.split(";")[1].strip() if n.text.count(";") >= 2 else "")
        if cond in ("", "1", "true"):
            return _has_break(n.body)
        return True
    if k == "do":
        return n.cond not in ("1", "true") or _has_break(n.body)
    return True


def _has_break(lst, loops=0):
    for n in lst:
        if n.kind == "break" and loops == 0:
            return True
        for role, sub in children(n):
            if _has_break(sub, loops + (n.kind in ("while", "for", "do", "switch"))):
                return True
    return False


def _escapes(lst, loops=0, breakables=0):
    """A break or continue in lst that binds outside it (not inside one of its own loops; for a break, switches)."""
    for n in lst:
        if n.kind == "break" and breakables == 0 or n.kind == "continue" and loops == 0:
            return True
        lp = n.kind in ("while", "for", "do")
        for role, sub in children(n):
            if _escapes(sub, loops + lp, breakables + (lp or n.kind == "switch")):
                return True
    return False


def has_goto(lst):
    return any(n.kind in ("goto", "swgoto") for _l, _i, n, _p in walk_nodes(lst))


def _breakables(path):
    """The innermost loop or switch and the innermost loop on path (outside in), with the nodes between."""
    br = lp = None
    for q in range(len(path) - 1, -1, -1):
        node = path[q][0]
        if node.kind in ("while", "for", "do", "switch") and br is None:
            br = path[q]
        if node.kind in ("while", "for", "do") and lp is None:
            lp = path[q]
    return br, lp


# ------------------------------------------------------------------------------------------------- the rewrites

def r_cleanup(t, opts):
    """Unreferenced labels go; a goto to the next statement goes; gotos nothing reaches (after a return) go."""
    changed = False
    for lst in list(t.lists.values()):
        k = 0
        reach = True
        while k < len(lst):
            n = lst[k]
            if n.kind == "label" and not t.refs.get(n.lab):
                del lst[k]
                changed = True
                continue
            if n.kind in ("label", "case") or not reach and _entry_in(n):
                reach = True
            if n.kind in ("label", "case"):
                pass
            elif not reach and n.kind == "goto":
                t.refs[n.lab] -= 1
                del lst[k]
                changed = True
                continue
            elif reach:
                reach = node_falls(n)
            k += 1
    if changed:
        t.reindex()
    for lst, i, n, p in gotos(t):
        if t.norm_label(n.lab) == t.norm(lst, i + 1):
            del lst[i]
            t.reindex()
            return True
    # `if (c) { } else { .. }`: an emptied arm
    for lst, i, n, p in walk_nodes(t.body):
        if n.kind == "if" and not n.then and n.els is not None and not n.els:
            n.els = None
            changed = True
        if n.kind == "if" and not n.then and n.els:
            n.cond, n.then, n.els = negate(n.cond), n.els, None
            changed = True
    if changed:
        t.reindex()
    return changed


def r_switch(t, opts):
    """A jump-table switch: the statement list after it holds the case labels; the switch's body runs from the
    first one to the default's label (when that is the last, the default is the code after the switch) or to the
    end of the list."""
    for lst, i, n, p in walk_nodes(t.body):
        if n.kind != "swgoto":
            continue
        targets = [L for _v, L in n.cases] + [n.dflt]
        # a target outside the list that is where the list's end leads: a label at the end of the list
        endlab = None
        for L in set(targets):
            if t.labels.get(L) is not lst and t.norm_label(L) == t.norm(lst, len(lst)):
                if endlab is None:
                    endlab = _newlab(L)
                    lst.append(N("label", lab=endlab))
                n.cases = [(vs, endlab if x == L else x) for vs, x in n.cases]
                if n.dflt == L:
                    n.dflt = endlab
        if endlab is not None:
            t.reindex()
            targets = [L for _v, L in n.cases] + [n.dflt]
        pos = {}
        for L in targets:
            ll = t.labels.get(L)
            if ll is not lst:
                raise Fail("switch: a case label outside the switch's statement list")
            pos[L] = t.label_at(L)[1]
        if min(pos.values()) <= i:
            raise Fail("switch: a case label before the switch")
        first = min(pos.values())
        # what lies between the switch and its first case is unreachable (il2c_lift's reference gotos)
        mid = lst[i + 1:first]
        if any(x.kind != "goto" for x in mid):
            raise Fail("switch: statements between the dispatch and the first case")
        caselast = max(pos[L] for _v, L in n.cases) if n.cases else first
        if pos[n.dflt] > caselast:
            end = pos[n.dflt]
            implicit = True
        else:
            end = len(lst)
            implicit = False
        region = lst[first:end]
        if _case_entry(region):
            raise Fail("switch: an enclosing switch's case inside its body")
        if _escapes_break(region):
            raise Fail("switch: a break inside its body that belongs to an enclosing loop")
        out = []
        bylab = {}
        for vs, L in n.cases:
            bylab.setdefault(L, []).extend(vs)
        if not implicit:
            bylab.setdefault(n.dflt, []).append("default")
        # a case value whose target is the default's needs a block of its own (cases labelling the default's
        # statement are dropped from the table: `case 0: default:` is no jump-table entry): a break when the default
        # is the code after the switch, else the default's tail when it is short
        shared = [v for v in bylab.get(n.dflt, []) if v != "default"]
        if shared:
            pre = None
            if implicit:
                pre = [N("break")]
            else:
                tl = _tail(t, *t.label_at(n.dflt), k=4)
                pre = [copy.deepcopy(x) for x in tl] if tl is not None else None
            if pre is not None:
                bylab[n.dflt] = [v for v in bylab[n.dflt] if v == "default"]
                if not bylab[n.dflt]:
                    del bylab[n.dflt]
                out += [N("case", text="case %s:" % v) for v in sorted(shared, key=int)] + pre
        for x in region:
            if x.kind == "label" and x.lab in bylab:
                for v in sorted(bylab[x.lab], key=lambda v: (v == "default", int(v) if v != "default" else 0)):
                    out.append(N("case", text="default:" if v == "default" else "case %s:" % v))
                t.refs[x.lab] = t.refs.get(x.lab, 0)
                out.append(x)
            else:
                out.append(x)
        if out and out[-1].kind in ("case", "label") and any(x.kind == "case" for x in out[-2:]):
            out.append(N("break"))                    # a case label needs a statement after it
        sw = N("switch", cond=n.cond, body=out)
        lst[i:end] = [sw]
        t.reindex()
        return True
    return False


def _gather_cases(t, lst, n):
    """Case blocks cl laid out elsewhere (after the code that follows the switch, in an outer list, before it), each
    reached only from switch n: moved back behind it, so the default can be the code after the switch (Spore
    00dee890). A block runs from its label, which nothing falls into, to the first statement that does not fall on."""
    for L in dict.fromkeys(L for _v, L in n.cases if L != n.dflt):
        ll, q = t.label_at(L)
        i = _idx(lst, n)
        dl, dq = t.label_at(n.dflt)
        if ll is lst and q > i and not (dl is lst and i < dq < q):
            continue
        if t.refs.get(L) != sum(1 for _v, x in n.cases if x == L) or q == 0 or node_falls(ll[q - 1]):
            continue
        e = q
        while e < len(ll) and node_falls(ll[e]):
            e += 1
        run = ll[q:e + 1]
        if e == len(ll) or _escapes(run) or _case_entry(run) or any(x is n for x in run) or \
                any(x is o for x in run for o, _r, _p in t.ancestors(lst)):
            continue
        if any(x.kind == "label" and x.lab == n.dflt for x in run):
            continue
        del ll[q:e + 1]
        i = _idx(lst, n)
        at = i + 1
        while at < len(lst) and lst[at].kind == "goto":
            at += 1
        if t.labels.get(n.dflt) is lst:           # just before the default, unless something falls into it
            dq = next(k for k, x in enumerate(lst) if x.kind == "label" and x.lab == n.dflt)
            if dq > i + 1 and not node_falls(lst[dq - 1]):
                at = dq
        lst[at:at] = run
        t.reindex()


def r_switch_stub(t, opts):
    """r_switch without its limits (Spore 00deb5d0): a case whose code is outside the statements after the switch
    (an outer list, or before it) is a stub in the body, `case K: goto L;`, which the jump rules make a break or a
    return; a case value that goes where the default goes is left out when it lies between other values (cl's table
    has the default's address there anyway), and the default itself when it is the code after the switch."""
    for lst, i, n, p in walk_nodes(t.body):
        if n.kind != "swgoto":
            continue
        if opts.get("gather"):
            _gather_cases(t, lst, n)
            i = _idx(lst, n)
        byl = {}
        for vs, L in n.cases:
            byl.setdefault(L, []).extend(int(v) for v in vs)
        dvals = byl.pop(n.dflt, [])
        stop = next((k for k in range(i + 1, len(lst)) if lst[k].kind == "case" or _case_entry([lst[k]])),
                    len(lst))                     # an enclosing switch's case: not in this one's body
        here = {}
        for L in list(byl) + [n.dflt]:
            ll, q = t.label_at(L)
            if ll is lst and i < q < stop:
                here[L] = q
        start = min(here.values()) if here else i + 1
        while not here and start < len(lst) and lst[start].kind == "goto":
            start += 1                            # (il2c_lift's unreachable reference gotos)
        if any(x.kind != "goto" for x in lst[i + 1:start]):
            raise Fail("switch: statements between the dispatch and the first case")
        cpos = [q for L, q in here.items() if L != n.dflt]
        dpos = here.get(n.dflt)
        end = start if not cpos else dpos if dpos is not None and dpos > max(cpos) else stop
        if opts.get("join") and cpos:             # the cases end where they jump to, not where the default goes
            tg = {x[2].lab for x in gotos_in(lst[start:end])}
            end = next((q for q in range(max(cpos) + 1, end) if lst[q].kind == "label" and lst[q].lab in tg and
                        not any(x[2].lab in {y.lab for y in lst[start:q] if y.kind == "label"}
                                for x in gotos_in(lst[q:end]))), end)
        region = lst[start:end]
        if _escapes_break(region):
            raise Fail("switch: a break inside its body that belongs to an enclosing loop")
        implicit = t.norm_label(n.dflt) == t.norm(lst, end)
        vals = [v for vs in byl.values() for v in vs]
        dvals = [v for v in dvals if not vals or v < min(vals) or v > max(vals)]
        case = lambda v: N("case", text="case %s:" % v)
        pre, at = [], {}
        for L, vs in byl.items():
            cs = [case(v) for v in sorted(vs)]
            if L in here and here[L] < end:
                at[L] = cs
            else:
                pre += cs + [N("goto", lab=L)]
        if implicit:
            if dvals:
                pre += [case(v) for v in sorted(dvals)] + [N("break")]
        elif dpos is not None and start <= dpos < end:
            at[n.dflt] = [case(v) for v in sorted(dvals)] + [N("case", text="default:")]
        else:
            pre += [case(v) for v in sorted(dvals)] + [N("case", text="default:"), N("goto", lab=n.dflt)]
        out = list(pre)
        for x in region:
            if x.kind == "label" and x.lab in at:
                out += at.pop(x.lab)
            out.append(x)
        if out and out[-1].kind in ("case", "label"):
            out.append(N("break"))                    # a case label needs a statement after it
        lst[i:end] = [N("switch", cond=n.cond, body=out)]
        t.reindex()
        return True
    return False


def _escapes_break(lst, depth=0):
    for n in lst:
        if n.kind == "break" and depth == 0:
            return True
        for role, sub in children(n):
            if _escapes_break(sub, depth + (n.kind in ("while", "for", "do", "switch"))):
                return True
    return False


def r_jump(t, opts):
    """A goto whose target is where a break, a continue or a return goes."""
    for lst, i, n, p in gotos(t):
        P = t.norm_label(n.lab)
        br, lp = _breakables(p)
        new = None
        if br is not None:
            node, role, plist = br
            if P == t.norm(plist, _idx(plist, node) + 1):
                new = N("break")
        if new is None and lp is not None and opts.get("continue", True):
            node, role, plist = lp
            cont = t.norm(node.body, len(node.body)) if node.body else (
                ("docond", id(node)) if node.kind == "do" else ("cond", id(node)))
            if P == cont:
                new = N("continue")
        if new is None and opts.get("ret"):
            if P == ("end",) and t.void:
                new = N("ret", text="return;")
            elif P[0] == "at":
                x = t.node_by_id(P[1])
                if x is not None and x.kind == "ret":
                    new = N("ret", text=x.text)
        if new is not None:
            lst[i] = new
            t.reindex()
            return True
    return False


def r_tail(t, opts):
    """A goto to a short straight run that ends in a return: the run copied to the goto."""
    k = opts.get("tail", 0)
    if not k:
        return False
    for lst, i, n, p in gotos(t):
        run = _tail(t, *t.label_at(n.lab), k=k)
        if run is not None:
            lst[i:i + 1] = _copies(run)
            t.reindex()
            return True
    return False


def _copies(run):
    """Copies of statements; N.seq negative: the place of the original."""
    run = [copy.deepcopy(x) for x in run]
    for _l, _i, n, _p in walk_nodes(run):
        n.seq = -abs(n.seq) if n.seq else None
    return run


def _tail(t, lst, i, k):
    run = []
    while True:
        while i < len(lst) and lst[i].kind in ("label", "case"):
            i += 1
        if i < len(lst):
            n = lst[i]
            if n.kind == "ret":
                return run + [n]
            if n.kind != "stmt" or len(run) >= k:
                return None
            run.append(n)
            i += 1
            continue
        o = t.owner[id(lst)]
        if o is None:
            return run + [N("ret", text="return;")] if t.void else None
        node, role, plist = o
        if node.kind not in ("if", "switch"):
            return None
        lst, i = plist, _idx(plist, node) + 1


def closed(t, region):
    """No goto from outside region reaches a label inside it (t.cases: nor the switch around it a case there)."""
    if t.cases and _case_entry(region):
        return False
    inside = collections.Counter()
    labs = []
    for _l, _i, x, _p in walk_nodes(region):
        if x.kind == "goto":
            inside[x.lab] += 1
        elif x.kind == "swgoto":
            for _v, L in x.cases:
                inside[L] += 1
            inside[x.dflt] += 1
        elif x.kind == "label":
            labs.append(x.lab)
    return all(inside[L] == t.refs.get(L, 0) for L in labs)


def _case_entry(lst):
    """Does lst hold a case label of a switch around it? That switch jumps into lst past whatever precedes it."""
    for n in lst:
        if n.kind == "case":
            return True
        if n.kind != "switch" and any(_case_entry(sub) for _r, sub in children(n)):
            return True
    return False


def r_ifneg(t, opts):
    """`if (c) goto L; S; L:` is `if (!c) { S }`; `if (c) { A; goto L; } S; L:` is `if (c) { A } else { S }`."""
    for lst, i, n, p in walk_nodes(t.body):
        if n.kind != "if":
            continue
        for arm in ("then", "els"):
            a = getattr(n, arm)
            if not a or a[-1].kind != "goto":
                continue
            L = a[-1].lab
            if t.labels.get(L) is not lst:
                continue
            j = t.label_at(L)[1]
            if j <= i:
                continue
            region = lst[i + 1:j]
            if not closed(t, region):
                continue
            if arm == "then" and len(a) == 1 and n.els is None:
                lst[i:j] = [N("if", cond=negate(n.cond), then=region, els=None)]
            elif arm == "then":
                n.then = a[:-1]
                n.els = (n.els or []) + region
                del lst[i + 1:j]
            else:
                n.els = a[:-1]
                n.then = n.then + region
                del lst[i + 1:j]
            t.reindex()
            return True
    return False


def r_shortcircuit(t, opts):
    """`if (A) { X; if (B) goto L; } S; L:` is `if (!A || (X, !B)) { S }` (X: expression statements)."""
    for lst, i, n, p in walk_nodes(t.body):
        if n.kind != "if" or n.els is not None or not n.then:
            continue
        last = n.then[-1]
        if last.kind != "if" or last.els is not None or len(last.then) != 1 or last.then[0].kind != "goto":
            continue
        L = last.then[0].lab
        if t.labels.get(L) is not lst or t.label_at(L)[1] <= i:
            continue
        c = _comma(n.then[:-1], negate(last.cond))
        if c is None:
            continue
        j = t.label_at(L)[1]
        if not closed(t, lst[i + 1:j]):
            continue
        lst[i:j] = [N("if", cond=_or(negate(n.cond), c), then=lst[i + 1:j], els=None)]
        t.reindex()
        return True
    return False


def r_while(t, opts):
    """`L: if (c) { B; goto L; }` is `while (c) { B }` (other gotos to L in B: continue; a path out of B: break);
    `L: if (c1) { X; if (c2) { B; goto L; } }` is `while (c1 && (X, c2)) { B }`."""
    for lst, i, n, p in walk_nodes(t.body):
        if n.kind != "label" or i + 1 >= len(lst) or lst[i + 1].kind != "if" or lst[i + 1].els is not None:
            continue
        L = n.lab
        f = lst[i + 1]
        inner = [x for x in gotos_in(f.then) if x[2].lab == L]
        if not inner or len(inner) != t.refs.get(L, 0):
            continue
        cond, body = f.cond, f.then
        # the && chain
        while body and body[-1].kind == "if" and body[-1].els is None and len([x for x in gotos_in(body) if
                                                                                x[2].lab == L]) == \
                len([x for x in gotos_in(body[-1].then) if x[2].lab == L]) and body[-1].then and \
                body[-1].then[-1].kind == "goto" and body[-1].then[-1].lab == L:
            c2 = _comma(body[:-1], body[-1].cond)
            if c2 is None:
                break
            cond, body = _and(cond, c2), body[-1].then
        if any(not _cont_ok(path) for _l, _i, _g, path in gotos_in(body) if _g.lab == L) or _escapes(f.then) or \
                not closed(t, f.then):
            continue
        body = list(body)
        if body and body[-1].kind == "goto" and body[-1].lab == L:
            body = body[:-1]
        elif falls(body):
            body = body + [N("break")]
        _replace_gotos(body, L, "continue")
        lst[i:i + 2] = [N("while", cond=cond, body=body)]
        t.reindex()
        return True
    return False


def gotos_in(lst):
    return [(l, i, n, p) for l, i, n, p in walk_nodes(lst) if n.kind == "goto"]


def _cont_ok(path, kinds=("while", "for", "do")):
    """No loop between the goto and the new loop (a continue / break there would bind to it)."""
    return not any(q[0].kind in kinds for q in path)


def _replace_gotos(lst, L, what, kinds=("while", "for", "do")):
    for l, i, n, p in list(walk_nodes(lst)):
        if n.kind == "goto" and n.lab == L and not any(q[0].kind in kinds for q in p):
            l[i] = N(what)


def r_dowhile(t, opts):
    """`L: S; if (c) goto L;` (L reached from there only) is `do { S } while (c);`."""
    for lst, i, n, p in walk_nodes(t.body):
        if n.kind != "if" or n.els is not None or len(n.then) != 1 or n.then[0].kind != "goto":
            continue
        L = n.then[0].lab
        if t.labels.get(L) is not lst or t.refs.get(L) != 1:
            continue
        j = t.label_at(L)[1]
        if j >= i:
            continue
        body = lst[j + 1:i]
        if _escapes(body) or not closed(t, body):
            continue
        lst[j:i + 1] = [N("do", body=body, cond=n.cond)]
        t.reindex()
        return True
    return False


def r_move(t, opts):
    """Code reached only by one goto (after a statement that does not fall through) and ending in one that does
    not: moved to the goto."""
    if not opts.get("move"):
        return False
    for lst, i, g, p in gotos(t):
        L = g.lab
        if t.refs.get(L) != 1:
            continue
        ll, j = t.label_at(L)
        prev = [x for x in ll[:j] if x.kind != "label"]
        if j == 0 or not prev or node_falls(ll[j - 1]) or ll[j - 1].kind in ("label", "case"):
            continue
        r = j + 1
        while r < len(ll) and node_falls(ll[r]) and ll[r].kind not in ("label", "case"):
            r += 1
        extra = []
        if r >= len(ll) or ll[r].kind in ("label", "case"):
            # the code runs on into what follows it (its list's end, or a label): that goes along when it is a
            # return, or where the goto's loop's break leads
            P = t.norm(ll, r)
            br, _lp = _breakables(p)
            if P == ("end",) and t.void:
                extra = [N("ret", text="return;")]
            elif P[0] == "at" and (t.node_by_id(P[1]) or N("x")).kind == "ret":
                extra = [copy.deepcopy(t.node_by_id(P[1]))]
            elif br is not None and P == t.norm(br[2], _idx(br[2], br[0]) + 1):
                extra = [N("break")]
            else:
                continue
            r -= 1
        region = ll[j + 1:r + 1]
        if _escapes(region) or any(x is g for _l, _i, x, _p in walk_nodes(region)):
            continue
        inside = set(x.lab for _l, _i, x, _p in walk_nodes(region) if x.kind == "label")
        if any(t.labels.get(x.lab) is not None and x.lab in inside for _l, _i, x, _p in walk_nodes(t.body)
               if x.kind == "goto" and not any(y is x for _a, _b, y, _c in walk_nodes(region))):
            continue
        del ll[j:r + 1]
        k = _idx(lst, g)
        o = t.owner[id(lst)]
        if k == 0 and o is not None and o[0].kind == "if" and o[1] == "then" and o[0].els is None:
            o[0].moved = True                          # (swap_moved: the arm stood behind the rest)
        lst[k:k + 1] = region + extra
        t.reindex()
        return True
    return False


def swap_moved(lst, void, top=True):
    """`if (c) { A } S` where A was moved here from behind S (r_move): S stands first again, `if (!c) { S } A` (A and S
    do not fall through), `if (!c) { S } else { A }`. cl lays the arms out in source order (docs/c2/layout.md 2)."""
    for n in list(lst):
        for _r, sub in children(n):
            swap_moved(sub, void, False)
    for k in range(len(lst) - 1, -1, -1):
        n = lst[k]
        if n.kind != "if" or not n.moved or n.els is not None and not n.els:
            continue
        n.moved = None
        if n.els is not None:
            n.cond, n.then, n.els = negate(n.cond), n.els, n.then
            continue
        rest = lst[k + 1:]
        if not rest or any(x.kind in ("label", "case") for x in rest) or falls(n.then):
            continue
        if falls(rest) and top and void:
            rest.append(N("ret", text="return;"))
        if falls(rest):
            lst[k:] = [N("if", cond=negate(n.cond), then=rest, els=n.then)]
        else:
            lst[k:] = [N("if", cond=negate(n.cond), then=rest, els=None)] + n.then
    return lst


def number(lst, k=0):
    """Each statement's place in the goto text, which follows the code's addresses (N.seq; a copy keeps it)."""
    for n in lst:
        n.seq = k = k + 1
        for _r, sub in children(n):
            k = number(sub, k)
    return k


def _first(lst):
    """The place of a list's first statement that is not a jump or a return (those are copied about), else None."""
    for n in lst:
        if n.kind in ("ret", "break", "continue", "goto"):
            return None
        if n.seq is not None and n.kind not in ("label", "case"):
            return n.seq
        for _r, sub in children(n):
            x = _first(sub)
            if x is not None:
                return x
    return None


def _before(b, B, a, A):
    """Does B stand before A in the code? A copied tail says so only against another tail."""
    if a is None or b is None:
        return False
    if (b < 0 or _before.ends) and a > 0 and B[-1].kind == "ret" and all(y.kind == "stmt" for y in B[:-1]) and len(B) <= 5:
        return _before.ends and abs(B[-1].seq or 0) < max(
            [abs(n.seq or 0) for _l, _i, n, _p in walk_nodes(A) if n.kind == "ret"] or [0])
    if a < 0 or b < 0:
        return abs(b) < abs(a) and all(len(x) <= 5 and x[-1].kind == "ret" and all(y.kind == "stmt" for y in x[:-1])
                                       for x in (A, B))
    return b < a


_before.ends = False


def spread_end(lst):
    """The return the function ends with, also at the end of each arm that falls to it (its order in the code then
    says where the source had it: Spore 0100fb00 ends with the other return)."""
    k = len(lst) - 1
    while k and lst[k - 1].kind == "stmt":
        k -= 1
    run = lst[k:]
    if k < 1 or not run or run[-1].kind != "ret" or len(run) > 4 or lst[k - 1].kind != "if":
        return

    def arm(x):
        if not falls(x):
            return
        if x and x[-1].kind == "if":
            into(x[-1])
        if falls(x):
            x += _copies(run)

    def into(n):
        arm(n.then)
        if n.els:
            arm(n.els)
    into(lst[k - 1])
    if not node_falls(lst[k - 1]):
        del lst[k:]


def _end_run(lst):
    """(index, value) of the return that ends a list, with the constant or name it returns set just before it."""
    if not lst or lst[-1].kind != "ret":
        return None
    k, v = len(lst) - 1, lst[-1].text
    m = re.match(r"^(\w+) = ([^;]*);$", lst[k - 1].text or "") if k and lst[k - 1].kind == "stmt" else None
    if m and re.search(r"\b%s\b" % re.escape(m.group(1)), v) and not re.search(r"\w\(", re.sub(r"\((?:unsigned |signed )?\w+\)\(", "((", m.group(2))):
        k, v = k - 1, re.sub(r"\b%s\b" % re.escape(m.group(1)), lambda _m: m.group(2), v)
    return k, re.sub(r"\((?:unsigned |signed )?(?:int|bool|char|short|__int64|float|double)\)|[() ]", "", v)


def gather_end(lst):
    """The return that both arms of the last if end with, once behind it."""
    if not lst or lst[-1].kind != "if" or not lst[-1].els or not lst[-1].then:
        return
    n = lst[-1]
    gather_end(n.then)
    gather_end(n.els)
    a, b = _end_run(n.then), _end_run(n.els)
    if a and b and a[1] == b[1] and a[1] != "return;":
        lst += n.els[b[0]:]
        del n.then[a[0]:], n.els[b[0]:]
        n.els = n.els or None


def addr_order(lst, void, top=True):
    """The arms of every if, and the cases of every switch that do not run into one another, in the order of the
    code: cl lays them out as the source has them (docs/c2/layout.md 2), so the source had them in that order."""
    k = 0
    while k < len(lst):
        n = lst[k]
        if n.kind == "if":
            a = _first(n.then)
            if n.els:                              # (neither arm is a tail of the other)
                b = _first(n.els)
                if _before(b, n.els, a, n.then):
                    n.cond, n.then, n.els = negate(n.cond), n.els, n.then
            elif a is not None and n.els is None and not falls(n.then):
                rest = lst[k + 1:]
                b = _first(rest)
                if _before(b, rest, a, n.then) and not any(x.kind in ("label", "case") for x in rest):
                    if falls(rest) and top and void:
                        rest.append(N("ret", text="return;"))
                    then = n.then
                    n.cond, n.then = negate(n.cond), rest
                    if falls(rest):
                        n.els = then
                        del lst[k + 1:]
                    else:
                        lst[k + 1:] = then
        elif n.kind == "switch":
            _case_order(n)
        for _r, sub in children(n):
            addr_order(sub, void, False)
        k += 1
    return lst


def _case_order(n):
    groups, cur = [], []
    for x in n.body:
        if x.kind == "case" and cur and not all(y.kind == "case" for y in cur) and not falls(cur):
            groups.append(cur)
            cur = []
        cur.append(x)
    if not cur or not groups:
        return
    if falls(cur):
        cur.append(N("break"))
    groups.append(cur)
    keys, last = [], 0
    for g in groups:                               # (a group of jumps only stays behind the one before it)
        f = _first([x for x in g if x.kind != "case"])
        f = None if f is not None and f < 0 else f
        last = last if f is None else f
        keys.append((last, len(keys)))
    n.body = [x for _k, g in sorted(zip(keys, groups), key=lambda q: q[0]) for x in g]


def r_wrap(t, opts):
    """The last resort for a forward goto: the statements from the goto's to the label wrapped in a loop that runs
    once, the goto its break (`do { .. } while (0);`, or `for (;;) { ..; break; }`). The label in the outermost
    statement list goes first (a wrapper inside another's region would come between that one's gotos and it)."""
    for lst, i, g, p in _outer_first(t):
        L = g.lab
        ll, j = t.label_at(L)
        # the statement of ll that holds the goto
        if ll is lst:
            k = i
            between = ()
        else:
            q = next((q for q in range(len(p)) if p[q][2] is ll), None)
            if q is None:
                continue
            k = _idx(ll, p[q][0])
            between = p[q:]
        if k >= j:
            continue
        if any(x[0].kind in ("while", "for", "do", "switch") for x in between):
            continue
        region = ll[k:j]
        if _escapes(region) or not closed(t, region):
            continue
        _replace_gotos(region, L, "break", ("while", "for", "do", "switch"))
        if opts.get("wrap") == "for":
            body = region + ([N("break")] if falls(region) else [])
            w = N("for", text=";;", body=body)
        else:
            w = N("do", body=region, cond="0")
        ll[k:j] = [w]
        t.reindex()
        return True
    return False


def r_loopwrap(t, opts):
    """A backward goto: the statements from the label to the goto's in `for (;;) { .. }`, the goto its continue
    (the end: `if (!c) break; ..` when the last statement is `if (c) { ..; goto L; }`)."""
    for lst, i, g, p in _outer_first(t):
        L = g.lab
        ll, j = t.label_at(L)
        if ll is lst:
            k = i
            between = ()
        else:
            q = next((q for q in range(len(p)) if p[q][2] is ll), None)
            if q is None:
                continue
            k = _idx(ll, p[q][0])
            between = p[q:]
        if k < j:
            continue
        if any(x[0].kind in ("while", "for", "do") for x in between):
            continue
        body = ll[j + 1:k + 1]
        if _escapes(body) or not closed(t, body):
            continue
        others = [x for x in gotos_in(body) if x[2].lab == L]
        if len(others) != t.refs.get(L, 0):
            continue                                  # gotos to L from outside: it stays a label
        last = body[-1]
        if last.kind == "goto" and last.lab == L:
            body = body[:-1]                          # the loop's own back edge
        elif last.kind == "if" and last.els is None and last.then and last.then[-1].kind == "goto" and \
                last.then[-1].lab == L and len(others) == 1 and not _escapes(last.then[:-1]):
            body = body[:-1] + [N("if", cond=negate(last.cond), then=[N("break")], els=None)] + last.then[:-1]
        elif falls(body):
            body = body + [N("break")]
        _replace_gotos(body, L, "continue")
        ll[j:k + 1] = [N("for", text=";;", body=body)]
        t.reindex()
        return True
    return False


_NEWLAB = [0]


def _newlab(L):
    _NEWLAB[0] += 1
    return "%s_%d" % (L, _NEWLAB[0])


def r_retarget(t, opts):
    """A goto whose label is where an enclosing statement list of the goto ends (`if (A) { X; if (B) goto L; Y; }
    L:`): the goto's target is the end of the innermost such list, so the rules above see it within that list."""
    for lst, i, g, p in gotos(t):
        ll, j = t.label_at(g.lab)
        P = t.norm(ll, j)
        if ll is lst:
            continue
        for q in range(len(p) - 1, -1, -1):
            node, role, plist = p[q]
            if node.kind in ("while", "for", "do"):
                break
            X = dict(children(node))[role] if role != "else" else node.els
            if X is lst:
                continue
            if X is ll or not t.is_ancestor_list(ll, X):
                break
            if t.norm(X, len(X)) == P:
                L2 = _newlab(g.lab)
                X.append(N("label", lab=L2))
                g.lab = L2
                t.reindex()
                return True
            if plist is ll:
                break
    return False


def r_else_push(t, opts):
    """`if (c) { A; if (x) goto L; B; return; } M; L:` (the arm does not fall through): M is the other arm, and
    the arm's gotos to L go to its own end: `if (c) { A; if (x) goto E; B; return; E:; } else { M } L:`."""
    for lst, i, n, p in walk_nodes(t.body):
        if n.kind != "if":
            continue
        for arm in ("then", "els"):
            a = getattr(n, arm)
            if not a or falls(a):
                continue
            labs = [x[2].lab for x in gotos_in(a) if t.labels.get(x[2].lab) is lst]
            labs = [L for L in labs if t.label_at(L)[1] > i + 1]
            if not labs:
                continue
            L = min(labs, key=lambda L: t.label_at(L)[1])
            j = t.label_at(L)[1]
            M = lst[i + 1:j]
            if not closed(t, M):
                continue
            other = "els" if arm == "then" else "then"
            setattr(n, other, (getattr(n, other) or []) + M)
            del lst[i + 1:j]
            L2 = _newlab(L)
            for _l, _i, x, _p in gotos_in(a):
                if x.lab == L:
                    x.lab = L2
            a.append(N("label", lab=L2))
            t.reindex()
            return True
    return False


def r_merge(t, opts):
    """`if (a) goto L; X; if (b) goto L;` is `if (a || (X, b)) goto L;`; `if (a) { X; if (b) goto L; }` is
    `if (a && (X, b)) goto L;` (X: expression statements)."""
    for lst, i, n, p in walk_nodes(t.body):
        if n.kind != "if" or n.els is not None:
            continue
        if len(n.then) == 1 and n.then[0].kind == "goto":
            L = n.then[0].lab
            k = i + 1
            while k < len(lst) and _expr_stmt(lst[k]) is not None:
                k += 1
            if k < len(lst) and lst[k].kind == "if" and lst[k].els is None and len(lst[k].then) == 1 and \
                    lst[k].then[0].kind == "goto" and lst[k].then[0].lab == L:
                c = _comma(lst[i + 1:k], lst[k].cond)
                if c is not None:
                    lst[i:k + 1] = [N("if", cond=_or(n.cond, c), then=[N("goto", lab=L)], els=None)]
                    t.reindex()
                    return True
        last = n.then[-1] if n.then else None
        if last is not None and last.kind == "if" and last.els is None and len(last.then) == 1 and \
                last.then[0].kind == "goto":
            c = _comma(n.then[:-1], last.cond)
            if c is not None:
                lst[i] = N("if", cond=_and(n.cond, c), then=last.then, els=None)
                t.reindex()
                return True
    return False


def r_loopexit(t, opts):
    """`do { B } while (c); M; L:` with gotos to L in B: M on the loop's own exit, the gotos break
    (`for (;;) { B; if (!c) { M; break; } }`; a while loop tests first)."""
    for lst, i, n, p in walk_nodes(t.body):
        if n.kind not in ("do", "while") or n.cond in ("0", "1"):
            continue
        labs = [x[2].lab for x in gotos_in(n.body) if t.labels.get(x[2].lab) is lst and
                t.label_at(x[2].lab)[1] > i + 1 and _cont_ok(x[3], ("while", "for", "do", "switch"))]
        if not labs:
            continue
        L = min(labs, key=lambda L: t.label_at(L)[1])
        j = t.label_at(L)[1]
        M = lst[i + 1:j]
        if not closed(t, M) or _escapes(M):
            continue
        if n.kind == "do" and any(x.kind == "continue" and not any(q[0].kind in ("while", "for", "do") for q in pp)
                                  for _l, _i, x, pp in walk_nodes(n.body)):
            continue
        if any(x.kind == "break" and not any(q[0].kind in ("while", "for", "do", "switch") for q in pp)
               for _l, _i, x, pp in walk_nodes(n.body)):
            continue                                   # (M runs behind that way out too)
        ex = N("if", cond=negate(n.cond), then=M + [N("break")], els=None)
        body = n.body + [ex] if n.kind == "do" else [ex] + n.body
        lst[i:j] = [N("for", text=";;", body=body)]
        t.reindex()
        return True
    return False


def r_rotate(t, opts):
    """`goto L; do { A; L: B } while (c);` (a loop entered in its middle) is `for (;;) { B; if (!c) break; A }`;
    also before the do-while is formed (`goto L; M: A; L: B; if (c) goto M;`)."""
    for lst, i, g, p in gotos(t):
        if i + 1 < len(lst) and lst[i + 1].kind == "label" and t.labels.get(g.lab) is lst and t.refs.get(g.lab) == 1:
            M = lst[i + 1].lab
            m = t.label_at(g.lab)[1]
            k = next((k for k in range(m + 1, len(lst)) if lst[k].kind == "if" and lst[k].els is None and
                      len(lst[k].then) == 1 and lst[k].then[0].kind == "goto" and lst[k].then[0].lab == M), None)
            if m > i + 1 and k is not None and t.refs.get(M) == 1:
                A, B = lst[i + 2:m], lst[m + 1:k]
                if closed(t, A) and closed(t, B) and not _escapes(A) and not _escapes(B):
                    lst[i:k + 1] = [N("for", text=";;", body=B + [N("if", cond=negate(lst[k].cond),
                                                                    then=[N("break")], els=None)] + A)]
                    t.reindex()
                    return True
        if i + 1 >= len(lst) or lst[i + 1].kind != "do" or t.refs.get(g.lab) != 1:
            continue
        d = lst[i + 1]
        m = next((k for k, x in enumerate(d.body) if x.kind == "label" and x.lab == g.lab), None)
        if m is None or any(x.kind == "continue" and not any(q[0].kind in ("while", "for", "do") for q in pp)
                            for _l, _i, x, pp in walk_nodes(d.body)):
            continue
        body = d.body[m + 1:] + [N("if", cond=negate(d.cond), then=[N("break")], els=None)] + d.body[:m]
        lst[i:i + 2] = [N("for", text=";;", body=body)]
        t.reindex()
        return True
    return False


def r_backjoin(t, opts):
    """A block that c2 put after a return and that ends by jumping back (`..; M: X; return; R: B; goto M;`), not
    reached from X: B where its jump goes, `..; goto M; R: B; M: X; return;`. The jumps to R and M are then all
    forward ones (Spore 008b8e20, 007f8d10: an else arm, a loop's found case)."""
    for lst, i, g, p in gotos(t):
        ll, m = t.label_at(g.lab)
        if ll is lst:
            k = i
        else:
            q = next((q for q in p if q[2] is ll), None)
            if q is None or q[0].kind in ("while", "for", "do", "switch"):
                continue
            k = _idx(ll, q[0])
        if k <= m:
            continue
        r = next((r for r in range(k, m, -1) if ll[r].kind == "label" and not node_falls(ll[r - 1])), None)
        if r is None:
            continue
        e = k
        while e < len(ll) and node_falls(ll[e]):
            e += 1
        if e >= len(ll) or _case_entry(ll[m:e + 1]):
            continue
        R = ll[r:e + 1]
        own = {x.lab for x in R if x.kind == "label"} | {x.lab for _l, _i, x, _p in walk_nodes(R) if x.kind == "label"}
        if any(x[2].lab in own for x in gotos_in(ll[m:r])):
            continue                              # (X reaches B: a loop)
        del ll[r:e + 1]
        ll[m:m] = ([N("goto", lab=g.lab)] if m > 0 and node_falls(ll[m - 1]) or m == 0 else []) + R
        t.reindex()
        return True
    return False


def r_casetail(t, opts):
    """A goto from one case into the middle of another, `case A: X; goto L; .. case B: Y; L: Z; break;`: Z written in
    both (cl merges the cases' equal ends: Spore 00ed74f0)."""
    for lst, i, g, p in gotos(t):
        sw = next((q for q in reversed(p) if q[0].kind == "switch"), None)
        ll, j = t.label_at(g.lab)
        if sw is None or ll is not sw[0].body or p[-1][0] is not sw[0] and any(
                q[0].kind in ("while", "for", "do") for q in p[p.index(sw) + 1:]):
            continue
        run, r = [], j + 1
        while r < len(ll) and len(run) < opts.get("tail", 0):
            n = ll[r]
            if n.kind in ("label", "case"):       # (falls into the next case)
                r += 1
                continue
            if any(x.kind in ("label", "case") for _l, _i, x, _p in walk_nodes([n])):
                run = None
                break
            run.append(n)
            if not node_falls(n):
                break
            r += 1
        if not run or r < len(ll) and node_falls(run[-1]) or sum(1 for _x in walk_nodes(run)) > opts.get("tail", 0):
            continue
        if any(x is g for _l, _i, x, _p in walk_nodes(run)):
            continue
        lst[i:i + 1] = _copies(run) + ([N("break")] if node_falls(run[-1]) else [])
        t.reindex()
        return True
    return False


def r_dupblock(t, opts):
    """A goto to a run of one or two plain statements that ends at a label (`L: t = 0; M:`): the run copied to the
    goto, which goes on to M (cl merges such identical blocks: Spore 00992480's two `p = 0` of a loop's ?: )."""
    for lst, i, g, p in gotos(t):
        ll, j = t.label_at(g.lab)
        r = j + 1
        while r < len(ll) and ll[r].kind == "stmt" and r - j <= 2:
            r += 1
        if r == j + 1 or r >= len(ll) or ll[r].kind != "label" or r - j > 3:
            continue
        lst[i:i + 1] = [copy.deepcopy(x) for x in ll[j + 1:r]] + [N("goto", lab=ll[r].lab)]
        t.reindex()
        return True
    return False


def r_flagexit(t, opts):
    """A goto out of a loop to code placed after a return (reached by that goto alone) that ends by jumping back to
    a label after the loop: `do { .. if (c) goto R; .. } while (d); X; M: ..; return; R: B; goto M;` is `f = 0;
    do { .. if (c) { f = 1; break; } .. } while (d); if (f != 0) { B } else { X } M: ..` (c2 threads the flag at
    /O2 and keeps B out of the loop's way, as the goto did: Spore 00bc51c0)."""
    for lst, i, g, p in gotos(t):
        L = g.lab
        if t.refs.get(L) != 1:
            continue
        ll, j = t.label_at(L)
        q = next((q for q in range(len(p)) if p[q][2] is ll), None)
        if q is None or not any(x[0].kind in ("while", "for", "do") for x in p[q:]):
            continue
        S = p[q][0]
        k = _idx(ll, S)
        if _case_entry(ll[k:j]) or not closed(t, [S]):
            continue
        if j <= k or node_falls(ll[j - 1]) if j > 0 else True:
            continue
        r = j + 1
        while r < len(ll) and node_falls(ll[r]) and ll[r].kind not in ("label", "case"):
            r += 1
        if r >= len(ll) or ll[r].kind in ("label", "case"):
            continue
        R = ll[j + 1:r + 1]
        if not closed(t, R) or _escapes(R):
            continue
        last = R[-1]
        f = "il2c_f%d" % (len(t.decls) + 1)
        if last.kind == "goto" and t.labels.get(last.lab) is ll and k < t.label_at(last.lab)[1] < j:
            m = t.label_at(last.lab)[1]
            X = ll[k + 1:m]
            if not closed(t, X):
                continue
            t.decls.append(f)
            del ll[j:r + 1]
            _flag_out(t, lst, _idx(lst, g), list(p[q:]), f)
            ll[k + 1:m] = [N("if", cond="%s != 0" % f, then=R[:-1], els=X or None)]
        else:
            t.decls.append(f)
            del ll[j:r + 1]
            _flag_out(t, lst, _idx(lst, g), list(p[q:]), f)
            ll.insert(k + 1, N("if", cond="%s != 0" % f, then=R, els=None))
        ll.insert(k, N("stmt", text="%s = 0;" % f))
        t.reindex()
        return True
    return False


def _flag_out(t, lst, i, chain, f):
    """The goto at lst[i] (inside chain[0]'s statement S, chain the path from S down) becomes `f = 1;` and a way out
    of S: a break out of the loops it crosses (`if (f != 0) break;` after an inner one), the statements it skipped
    guarded by `if (f == 0)`."""
    brk = [x for x in range(len(chain)) if chain[x][0].kind in ("while", "for", "do", "switch")]

    def guard(X, pos):
        rest = X[pos + 1:]
        if rest:
            X[pos + 1:] = [N("if", cond="%s == 0" % f, then=rest, els=None)]
    if brk:
        lst[i:i + 1] = [N("stmt", text="%s = 1;" % f), N("break")]
        cur = brk[-1]
    else:
        lst[i:i + 1] = [N("stmt", text="%s = 1;" % f)]
        guard(lst, i)
        cur = len(chain) - 1
    # control has left chain[cur]'s node: what follows it is skipped, up to S
    while cur > 0:
        node, role, X = chain[cur]
        pos = _idx(X, node)
        above = [x for x in brk if x < cur]
        if above:
            X.insert(pos + 1, N("if", cond="%s != 0" % f, then=[N("break")], els=None))
            cur = max(above)
        else:
            guard(X, pos)
            cur -= 1


def r_flag(t, opts):
    """The last resort for a forward goto out of nested statements (across a loop, or past a wrapper's region): a
    flag set where the goto was, break out of the loops it crosses, the statements it skipped guarded by the flag
    (`f = 0; S{ .. f = 1; break; .. } if (f == 0) { M } L:`)."""
    if not opts.get("flag", True):
        return False
    for lst, i, g, p in _outer_first(t):
        L = g.lab
        ll, j = t.label_at(L)
        q = next((q for q in range(len(p)) if p[q][2] is ll), None)
        if q is None:
            continue
        S = p[q][0]
        k = _idx(ll, S)
        if k >= j or not closed(t, ll[k + 1:j]) or not closed(t, [S]) or _case_entry(ll[k:j]):
            continue                              # (entered past `f = 0;`: the flag would be read unset)
        f = "il2c_f%d" % (len(t.decls) + 1)
        t.decls.append(f)
        _flag_out(t, lst, i, list(p[q:]), f)
        k = _idx(ll, S)
        j = t.label_at(L)[1]
        if j > k + 1:
            ll[k + 1:j] = [N("if", cond="%s == 0" % f, then=ll[k + 1:j], els=None)]
        ll.insert(k, N("stmt", text="%s = 0;" % f))
        t.reindex()
        return True
    return False


def _outer_first(t):
    gs = gotos(t)
    def key(x):
        ll, j = t.label_at(x[2].lab)
        return (len(t.ancestors(ll)), -t.order[id(ll[j])])
    return sorted(gs, key=key)


RULES = dict(backjoin=r_backjoin, casetail=r_casetail, flagexit=r_flagexit, dupblock=r_dupblock, flag=r_flag, merge=r_merge, loopexit=r_loopexit, rotate=r_rotate, retarget=r_retarget, elsepush=r_else_push, cleanup=r_cleanup, switch=r_switch, swstub=r_switch_stub, jump=r_jump, tail=r_tail, ifneg=r_ifneg, sc=r_shortcircuit,
             whilel=r_while, dowhile=r_dowhile, move=r_move, wrap=r_wrap, loopwrap=r_loopwrap,
             unthread=lambda t, o: _srcflow().unthread(t, o), splitexit=lambda t, o: _srcflow().split_exit(t, o),
             sametest=lambda t, o: _srcflow().same_test(t, o), andelse=lambda t, o: _srcflow().and_else(t, o), retest=lambda t, o: _srcflow().retest(t, o), backret=lambda t, o: _srcflow().back_return(t, o),
             rejoin=lambda t, o: _rejoin().rejoin(t, o), hoist=lambda t, o: _rejoin().hoist(t, o))


def _rejoin():
    import rejoin
    return rejoin


def _srcflow():
    import srcflow
    return srcflow


# (name, rules in order of preference, options): each a complete rewrite or a failure
STRATEGIES = [
    ("natural", ["cleanup", "switch", "jump", "ifneg", "sc", "whilel", "dowhile", "retarget", "elsepush", "merge",
                 "move", "loopexit", "rotate", "tail", "loopwrap", "wrap", "dupblock", "flag"],
     dict(ret=True, move=True, tail=4)),
    # the same with a moved block behind the code it stood behind; every goto to a short return the return itself
    ("swapped", ["cleanup", "switch", "jump", "ifneg", "sc", "whilel", "dowhile", "retarget", "elsepush", "merge",
                 "move", "loopexit", "rotate", "tail", "loopwrap", "wrap", "dupblock", "flag"],
     dict(ret=True, move=True, tail=4, swap=True)),
    ("tails", ["cleanup", "switch", "jump", "tail", "ifneg", "sc", "whilel", "dowhile", "retarget", "elsepush",
               "merge", "move", "loopexit", "rotate", "loopwrap", "wrap", "dupblock", "flag"],
     dict(ret=True, move=True, tail=4, swap=True)),
    ("structured", ["cleanup", "switch", "jump", "ifneg", "sc", "whilel", "dowhile", "retarget", "elsepush",
                    "loopexit", "rotate", "loopwrap", "wrap", "flag"],
     dict(ret=False)),
    ("structured-ret", ["cleanup", "switch", "ifneg", "sc", "whilel", "dowhile", "retarget", "elsepush", "jump",
                        "loopexit", "rotate", "loopwrap", "wrap", "flag"],
     dict(ret=True)),
    ("moved", ["cleanup", "switch", "jump", "merge", "move", "ifneg", "sc", "whilel", "dowhile", "retarget",
               "elsepush", "loopexit", "rotate", "tail", "loopwrap", "wrap", "dupblock", "flag"],
     dict(ret=True, move=True, tail=4)),
    ("flagexit", ["cleanup", "switch", "jump", "ifneg", "sc", "whilel", "dowhile", "retarget", "elsepush", "merge",
                  "flagexit", "move", "loopexit", "rotate", "tail", "loopwrap", "wrap", "dupblock", "flag"],
     dict(ret=True, move=True, tail=4)),
    # the jumps kept where they are: a wrapper's break, a loop's continue, a flag
    ("wrapped-ret", ["cleanup", "switch", "jump", "dowhile", "rotate", "loopwrap", "wrap", "flag"], dict(ret=True)),
    ("wrapped", ["cleanup", "switch", "jump", "dowhile", "rotate", "loopwrap", "wrap", "flag"], dict(ret=False)),
    ("wrapped-for", ["cleanup", "switch", "jump", "dowhile", "rotate", "loopwrap", "wrap", "flag"],
     dict(ret=False, wrap="for")),
    # every forward jump a flag (at /O2 c2 threads a flag that is set and tested at once away: the original jumps)
    ("flagged", ["cleanup", "switch", "jump", "dowhile", "rotate", "loopwrap", "flag"], dict(ret=False)),
]


# a block behind the return moved to its join, and a tail that cases share written in each of them
JOINED = [("join-" + n, ["cleanup", "switch", "jump", "casetail", "backjoin"] + [x for x in r if x not in ("cleanup", "switch", "jump")],
           dict(o, tail=12, tidy=True)) for n, r, o in STRATEGIES if n in ("natural", "tails", "structured-ret")]


# the source's own flow, where the jumps show it (srcflow.py): tests c2 threaded put back, a switch's body to its default
MET = os.environ.get("L2C_REJOIN", "hoist@unthread rejoin@move").split()      # rule@the rule it comes before


def _src(rules, met=()):
    out = ["cleanup", "unthread", "retest", "sametest", "backret", "swstub"]
    for x in rules:
        if x not in ("cleanup", "switch"):
            out += [x, "splitexit", "andelse"] if x == "sc" else [x]
    for w in met:
        r, at = w.split("@")
        if at in out:
            out.insert(out.index(at), r)
    return out


# (met-: with the paths rejoin.py brings back to where they met; the plain ones come behind, for where that ends in flags)
SRC = [("src-" + met + tag, _src(r, MET if met else ()), dict(o, tidy=True, gather=True, cases=True, **more))
       for met in (("met-", "") if MET else ("",)) for tag, base, more in (
    ("swapped", "natural", dict(swap=True)), ("natural", "natural", {}), ("structured", "structured", {}),
    ("ends", "natural", dict(addr=True, ends=True))) for n, r, o in STRATEGIES if n == base]

# a switch whose cases share a tail among themselves (each case's own end in the source), when the above have no form
SRC += [("src-" + met + "joined", _src(["casetail", "backjoin"] + [x for x in r if x not in ("cleanup", "switch")], MET if met else ()),
         dict(o, tidy=True, gather=True, cases=True, tail=12)) for met in (("met-", "") if MET else ("",))
        for n, r, o in STRATEGIES if n == "natural"]


def _made_up(text):
    """How much of a rewrite no source has: flags of ours, loops that run once, endless loops."""
    return 3 * len(set(re.findall(r"\bil2c_f\d+\b", text))) + 2 * text.count("while (0);") + text.count("for (;;)")


def tidy(lst):
    """Cosmetics on a goto-free body, leaving the jumps alone: in a loop, `X; if (c) { Y } break;` with Y not
    falling through is `X; if (!c) break; Y`; a continue that ends the loop's body goes, and `if (c) { A; continue; }
    B` at the end of a body is `if (c) { A } else { B }`; `for (;;) { if (!c) break; .. }` is `while (c) { .. }`."""
    for n in lst:
        for _role, sub in children(n):
            tidy(sub)
    for k, n in enumerate(lst):
        if n.kind not in ("for", "while", "do"):
            continue
        b = n.body
        if len(b) >= 2 and b[-1].kind == "break" and b[-2].kind == "if" and b[-2].els is None and \
                not falls(b[-2].then) and not _escapes_break(b[-2].then):
            c = b[-2]
            n.body = b = b[:-2] + [N("if", cond=negate(c.cond), then=[N("break")], els=None)] + c.then
        _drop_tail_continue(b)
        if n.kind == "for" and n.text.strip() == ";;" and b and b[0].kind == "if" and b[0].els is None and \
                len(b[0].then) == 1 and b[0].then[0].kind == "break":
            lst[k] = N("while", cond=negate(b[0].cond), body=b[1:])
    return lst


def search_loops(lst, void, top=True, cont=False):
    """`while (c) { B; if (e) { X } } Y` (X leaves) is `do { if (!c) { Y } B } while (!e); X`: a search that deals with
    what it found in the loop and leaves (c2 puts Y, which does not come back, behind the loop: Spore 009cb460).
    Y: the statements after the loop, to the first that leaves or to the end of a void function. -> how many."""
    n_ = 0
    for k, n in enumerate(lst):
        for _role, sub in children(n):
            if n.kind == "if":                    # (what follows the if is the function's end: its arms end there)
                n_ += search_loops(sub, void, False, (top or cont) and all(x.kind == "ret" and x.text.strip() == "return;"
                                                                         for x in lst[k + 1:]))
            else:
                n_ += search_loops(sub, void, False, False)
    for k in range(len(lst) - 1, -1, -1):
        n = lst[k]
        if n.kind != "while" or n.cond in ("1", "0") or len(n.body) < 2:
            continue
        x = n.body[-1]
        if x.kind == "if":                        # (nothing behind the statement that leaves)
            q = next((q for q, y in enumerate(x.then) if y.kind == "ret"), None)
            if q is not None and not _case_entry(x.then[q + 1:]):
                del x.then[q + 1:]
        if x.kind != "if" or x.els is not None or falls(x.then) or _escapes(x.then) or \
                any(_l is n.body and q.kind in ("break", "continue") or q.kind == "continue" for _l, _i, q, _p in
                    walk_nodes(n.body[:-1])) or _escapes_break(n.body[:-1]):
            continue
        e = k + 1
        while e < len(lst) and node_falls(lst[e]):
            e += 1
        Y = lst[k + 1:e + 1]
        if e >= len(lst):
            if not (void and (top or cont)):
                continue
            Y = Y + [N("ret", text="return;")]
        if _escapes(Y) or _case_entry(Y) or sum(1 for _ in walk_nodes(Y)) > 40:
            continue
        body = [N("if", cond=negate(n.cond), then=Y, els=None)] + n.body[:-1]
        lst[k:e + 1] = [N("do", body=body, cond=negate(x.cond))] + x.then
        n_ += 1
    return n_


def _drop_tail_continue(b):
    while b and b[-1].kind == "continue":
        b.pop()
    if not b:
        return
    last = b[-1]
    if last.kind == "if":
        _drop_tail_continue(last.then)
        if last.els is not None:
            _drop_tail_continue(last.els)
    # `if (c) { A; continue; } B` (the if not the last): `if (c) { A } else { B }`
    for k in range(len(b) - 2, -1, -1):
        x = b[k]
        if x.kind == "if" and x.els is None and x.then and x.then[-1].kind == "continue" and \
                all(y.kind not in ("label", "case") for y in b[k + 1:]):
            x.then.pop()
            x.els = b[k + 1:]
            del b[k + 1:]
            _drop_tail_continue(x.then)
            _drop_tail_continue(x.els)
            if not x.then:
                x.cond, x.then, x.els = negate(x.cond), x.els, None
            break


RESTORED = set()        # the strategies of the last variants() that wrote a return again c2 had merged (srcflow.py)
STEP = 100                        # textmemo.work: a step of the rules, per line
_KEPT = textmemo.table()          # run_strategy: (lines, void, rules, options the rules read) -> the tree, or its Fail
_FORMS = ("addr", "ends", "swap", "tidy", "search", "until", "name")     # options only run_strategy's last part reads


def _goto_free(body_lines, void, rules, opts, limit):
    """The tree without its gotos. Strategies that only differ in what is done to the finished tree (_FORMS) share it:
    each gets a copy."""
    key = ("\n".join(body_lines), void, tuple(rules), tuple(sorted((k, v) for k, v in opts.items() if k not in _FORMS)), limit)
    got = _KEPT.get(key)
    if got is None:
        try:
            t = _goto_free1(body_lines, void, rules, opts, limit)
            got = (t.body, t.decls, getattr(t, "restored", False))
        except Fail as ex:
            if "until" in opts and str(ex) == "took too long":
                raise
            got = ex
        _KEPT[key] = got
    if isinstance(got, Fail):
        raise got.with_traceback(None)
    t = Tree(clone_list(got[0]), void)
    t.decls = list(got[1])
    t.cases, t.restored = opts.get("cases"), got[2]
    return t


def _goto_free1(body_lines, void, rules, opts, limit):
    t = Tree(fresh(_parsed("\n".join(body_lines))), void)
    number(t.body)                                # (read by the +addr forms only)
    t.cases = opts.get("cases")
    steps = 0
    while has_goto(t.body):
        steps += 1
        if steps > limit:
            raise Fail("no progress")
        textmemo.work(STEP * len(body_lines))
        if opts.get("until") and textmemo.spent() > opts["until"]:
            raise Fail("took too long")
        for r in rules:
            if RULES[r](t, opts):
                break
        else:
            raise Fail("no rule applies")
    while r_cleanup(t, opts):
        pass
    return t


@textmemo.memo
def _parsed(body):
    return parse(body.split("\n"))


def run_strategy(body_lines, void, rules, opts, limit=400):
    t = _goto_free(body_lines, void, rules, opts, limit)
    if opts.get("swap"):
        swap_moved(t.body, t.void)
    if opts.get("cases") and _srcflow().own_ends(t.body) or t.restored:
        RESTORED.add(opts.get("name"))
    if opts.get("tidy"):
        tidy(t.body)
    if opts.get("search"):
        if not search_loops(t.body, t.void):
            raise Fail("no search loop")
    if opts.get("addr"):
        _before.ends = bool(opts.get("ends"))
        if opts.get("ends"):
            spread_end(t.body)
        addr_order(t.body, t.void)
        if opts.get("ends"):
            gather_end(t.body)
    return ["    int %s;" % f for f in t.decls] + emit(t.body)


# ------------------------------------------------------------------------------------------------- the shapes

def body_shapes(body_lines, void):
    """The shape of each goto (module doc), in this order: switch, backward, break, to-return, forward-into-code
    (the label inside a statement, or inside a loop's back-edge span, that does not hold the goto), forward."""
    t = Tree(parse(body_lines), void)
    # the spans of backward gotos (a loop before il2c wrote it as one): (label order, goto order)
    spans = []
    for lst, i, n, p in walk_nodes(t.body):
        if n.kind == "goto":
            ll, j = t.label_at(n.lab)
            if t.order[id(ll[j])] < t.order[id(n)]:
                spans.append((t.order[id(ll[j])], t.order[id(n)]))
    out = []
    for lst, i, n, p in walk_nodes(t.body):
        if n.kind == "swgoto":
            out += ["switch"] * (len(n.cases) + 1)
            continue
        if n.kind != "goto":
            continue
        ll, j = t.label_at(n.lab)
        lo, go = t.order[id(ll[j])], t.order[id(n)]
        if lo < go:
            out.append("backward")
            continue
        P = t.norm(ll, j)
        if any(q[0].kind in ("while", "for", "do") and P == t.norm(q[2], _idx(q[2], q[0]) + 1) for q in p):
            out.append("break")
            continue
        if P == ("end",) or P[0] == "at" and (t.node_by_id(P[1]) or N("x")).kind == "ret":
            out.append("to-return")
            continue
        if not t.is_ancestor_list(ll, lst) or any(a < lo < b and not a <= go <= b for a, b in spans):
            out.append("forward-into-code")
            continue
        out.append("forward")
    return out


# ------------------------------------------------------------------------------------------------- the unit

def _bodies(lines):
    """(signature line index, first body line, closing line) of each function body: `{` and `}` at column 0."""
    out = []
    k = 0
    while k < len(lines):
        if lines[k] == "{" and k > 0:
            e = next((q for q in range(k + 1, len(lines)) if lines[q] == "}"), None)
            if e is None:
                break
            out.append((k - 1, k + 1, e))
            k = e + 1
        else:
            k += 1
    return out


def _void(sig):
    return bool(re.match(r"^(?:extern \"C\" )?(?:static )?(?:__forceinline )?(?:inline )?void\b", sig.strip()))


HAS_GOTO = re.compile(r"\bgoto\b")


def shapes(text):
    lines = text.split("\n")
    out = []
    for s, a, e in _bodies(lines):
        if any(HAS_GOTO.search(l) for l in lines[a:e]):
            try:
                out += body_shapes(lines[a:e], _void(lines[s]))
            except Fail as ex:
                out.append("unparsed (%s)" % ex)
    return out


def _decls_split(body):
    """The declarations at the top of a body stay as they are (a rewrite only moves statements)."""
    k = 0
    while k < len(body) and re.match(r"^    (?!return\b|goto\b)[\w ]+\*?\s*\**\w+(\[\d+\])?;$", body[k]):
        k += 1
    floats(body[:k])
    return body[:k], body[k:]


SWGOTO = re.compile(r"^\s*switch \(.*\{ case .*\bgoto L", re.M)


ADDR = [False]                    # variants(): only the forms in the code's order (addr_order)


_MOD = re.compile(r"(?m)^( *)(t\d+) = \(int\)\((.*) & \(int\)\(?(-21474\d+)\)?\);\n *if \(\2 < \(int\)0\) \{\n *(t\d+) = \(int\)\(\2 - \(int\)1\);\n"
                  r" *(t\d+) = \(int\)\(\5 \| \(int\)\(?(-\d+)\)?\);\n *\2 = \(int\)\(\6 \+ \(int\)1\);\n *\}\n")


def signed_mod(text):
    """`and x, 80000007h; jns; dec x; or x, -8; inc x` is what cl makes of a signed `x % 8`."""
    def one(m):
        n = (int(m.group(4)) & 0x7FFFFFFF) + 1
        if n & (n - 1) or int(m.group(7)) != -n or any(
                len(re.findall(r"\b%s\b" % t, text)) != 3 for t in (m.group(5), m.group(6))):     # declared, set, read
            return m.group(0)
        return "%s%s = (int)(%s %% (int)%d);\n" % (m.group(1), m.group(2), m.group(3), n)
    return _MOD.sub(one, text)


def _many(lines, bodies, how):
    """[(how, text)] with every body that manyentry's rule `how` rewrites, when that leaves no goto; else []."""
    import manyentry
    new = list(lines)
    for s, a, e in reversed(bodies):
        try:
            decl, rest = _decls_split(lines[a:e])
            floats(decl, lines[s])
            got = getattr(manyentry, how)(rest, _void(lines[s]))
        except Fail:
            return []
        if got is None:
            return []
        new[a:e] = decl + got
    tx = "\n".join(new)
    return [] if HAS_GOTO.search(tx) else [(how, tx)]


def variants(text, strategies=None):
    """[(strategy name, text)]: the distinct goto-free rewrites, in order of preference (the text itself when it has
    no goto); raises Fail naming the shapes when no strategy removes them all."""
    lines = text.split("\n")
    bodies = [b for b in _bodies(lines) if any(HAS_GOTO.search(l) for l in lines[b[1]:b[2]])]
    if not bodies:
        return [("as-is", text)]
    out, seen, why = [], set(), []
    given = strategies
    strategies = strategies or [(n + "+tidy", r, dict(o, tidy=True)) for n, r, o in STRATEGIES] + STRATEGIES
    if given is None and os.environ.get("L2C_SWSTUB", "1") == "1" and SWGOTO.search(text):
        strategies = strategies + [(pre + n + "+tidy", ["swstub" if x == "switch" else x for x in r],
                                    dict(o, tidy=True, gather=g)) for g, pre in ((True, "swg-"), (False, "sw-"))
                                   for n, r, o in STRATEGIES]
    if given is None and os.environ.get("L2C_BACKJOIN", "1") == "1":
        strategies = strategies + ([(pre + n, ["swstub" if x == "switch" else x for x in r], dict(o, gather=g, join=True))
                                    for g, pre in ((True, "swg-"), (False, "sw-")) for n, r, o in JOINED]
                                   if SWGOTO.search(text) else []) + JOINED
    if given is None and os.environ.get("L2C_SEARCHLOOP", "1") == "1":
        strategies = strategies + [("search-" + n, r, dict(o, tidy=True, search=True)) for n, r, o in STRATEGIES
                                   if n in ("natural", "tails", "structured-ret")]
    if given is None and os.environ.get("L2C_SRCFLOW", "1") == "1":
        strategies = SRC + strategies
    if given is None and ADDR[0]:                  # the code's own order of the arms, and its last return last
        strategies = [(n + "+addr", r, dict(o, addr=True)) for n, r, o in strategies if o.get("tidy")] + [
            ("ends-" + n, r, dict(o, addr=True, ends=True, tidy=True)) for n, r, o in STRATEGIES if n in ("natural", "tails")]
    RESTORED.clear()
    t0, cap = textmemo.spent(), float(os.environ.get("L2C_DEGOTO_SECS", "15"))
    for name, rules, opts in strategies:
        if textmemo.spent() - t0 > (cap if out else 2 * cap):    # thousands of bytes: the forms found so far
            why.append("%s: took too long" % name)
            break
        if opts.get("join") and textmemo.spent() - t0 > cap / 3:     # (the joined forms only where the others were quick:
            why.append("%s: no time" % name)                          # they doubled the lifts lbench cut off at 60 seconds)
            continue
        opts = dict(opts, until=t0 + 2 * cap, name=name)
        new = list(lines)
        try:
            for s, a, e in reversed(bodies):
                decl, rest = _decls_split(lines[a:e])
                floats(decl, lines[s])
                got = run_strategy(rest, _void(lines[s]), rules, opts)
                new[a:e] = decl + got
        except Fail as ex:
            why.append("%s: %s" % (name, ex))
            continue
        tx = "\n".join(new)
        if HAS_GOTO.search(tx):                   # (a goto in a comment, or a body the scan missed: never emitted)
            why.append("%s: a goto left" % name)
            continue
        if tx not in seen:
            seen.add(tx)
            out.append((name, tx))
    n = sum(1 for name, _t in out if name.startswith("src-"))
    joined = sum(name.endswith("joined") for name, _t in out[:n])
    out[:n] = sorted((v for v in out[:n] if not v[0].endswith("joined") or n == joined and not _made_up(v[1])), key=lambda v: _made_up(v[1]))
    if given is None and os.environ.get("L2C_MANYENTRY", "1") == "1":
        d = _many(lines, bodies, "duff")              # (first; `seen` also has the forms left out just above)
        out = d + [v for v in out if not d or v[1] != d[0][1]] or _many(lines, bodies, "states")
    if not out:
        sh = sorted(set(shapes(text)))
        raise Fail("goto shapes %s: no structured form (%s)" % (", ".join(sh), "; ".join(why[:2])))
    return out


def main(argv):
    if not argv:
        sys.exit(__doc__)
    text = open(argv[0]).read()
    print("// shapes: %s" % ", ".join(shapes(text)))
    try:
        vs = variants(text)
    except Fail as ex:
        print("// %s" % ex)
        return 1
    for name, tx in (vs if "--all" in argv else vs[:1]):
        print("// ---- %s" % name)
        print(tx)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
