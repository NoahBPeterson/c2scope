#!/usr/bin/env python3
"""c1w: C++ from IL by running c1xx's lowering backwards (docs/c2/c1_inverse.md).

The writer has the four steps of c1_inverse.md section 3:
  N  normalise (lifted IL only; not here yet)
  S  statements: the IL's items (statement roots, condition leaves, gotos, labels, returns, switches) are parsed by
     `Inv`, the exact inverse of c1xx's statement grammar (stmts.md section 3: 320 of 320 random programs)
  T  expressions: a reader temp with one definition and one use is folded into its user when the user takes it off
     the top of the pending stack in its own evaluation order (rules E1 + E4); otherwise it stays a local
  W  spelling: tools/il2c.py's Emitter spells single tuples

    uv run tools/c1rt.py SRC.. --writer c1     the round trip (C++ -> IL -> c1w -> C++ -> IL, same?)

Input is the IL at MscRVO (the first c2 hook after the reader), as `c2trace.py il` dumps it.
"""
import collections, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import itertools
import il2c
from il2c import Unsupported, strip_reg

il2c.BINOP.setdefault("OPREM", "%")

_UID = itertools.count(1)          # per-function prefix for the writer's helper classes (one unit, many functions)


# ------------------------------------------------------------------------------------------------- S: the parser

class Inv:
    """IL items in c1xx's own layout -> statement tree. A parser of the language c1xx's statement lowering generates
    (work/c1inv/stmts.md section 3), over index ranges fixed by label positions. Raises ValueError where the stream
    is not one c1xx could have written.

    Items: ('S', k) a statement, ('C', k, cc, L) a condition leaf branching to L when (cc == 'ne') leaf k is true,
    ('G', L), ('L', L), ('R', k) a return (followed by ('G', 'exit')), ('W', k, {value: L}, default L).
    Tree: ('s', k) | ('if', c, then, else|None) | ('while', c, body) | ('for', None, c|None, inc k|None, body)
    | ('do', body, c) | ('break',) | ('continue',) | ('ret', k|None) | ('switch', k, [(value|'default', body)])
    | ('goto', L) | ('label', L); c: ('p', k) | ('not', c) | ('and', a, b) | ('or', a, b)."""

    def __init__(self, items, ret):
        self.it, self.ret = items, ret
        self.refs = {}
        for j, x in enumerate(items):
            for L in self.targets(x):
                self.refs.setdefault(L, []).append(j)
        self.pos = {x[1]: j for j, x in enumerate(items) if x[0] == 'L'}

    @staticmethod
    def targets(x):
        if x[0] == 'G':
            return [x[1]]
        if x[0] == 'C':
            return [x[3]]
        if x[0] == 'W':
            return list(x[2].values()) + [x[3]]
        return []

    def back_refs(self, L):
        return [j for j in self.refs.get(L, []) if j > self.pos[L]]

    # -- conditions: the inverse of cbranch
    def parse_cond(self, lo, hi, L, sense):
        if hi - lo == 1 and self.it[lo][0] == 'C':
            x = self.it[lo]
            if x[3] != L:
                raise ValueError("leaf to %s, expected %s" % (x[3], L))
            return ('p', x[1]) if x[2] == ('ne' if sense else 'e') else ('not', ('p', x[1]))
        if hi - lo < 2 or self.it[lo][0] != 'C':
            raise ValueError("not a condition")
        last = self.it[hi - 1]
        if last[0] == 'L' and last[1] != L:
            S = last[1]
            for m in range(lo + 1, hi - 1):
                if self.it[m][0] != 'C':
                    continue
                try:
                    a = self.parse_cond(lo, m, S, 1 - sense)
                    b = self.parse_cond(m, hi - 1, L, sense)
                    return ('and' if sense == 1 else 'or', a, b)
                except ValueError:
                    pass
        for m in range(lo + 1, hi):
            if self.it[m][0] != 'C':
                continue
            try:
                a = self.parse_cond(lo, m, L, sense)
                b = self.parse_cond(m, hi, L, sense)
                return ('and' if sense == 0 else 'or', a, b)
            except ValueError:
                pass
        raise ValueError("no condition parse")

    def cond_end(self, lo, L, sense):
        e = lo
        while e < len(self.it) and self.it[e][0] in ('C', 'L'):
            e += 1
        for h in range(e, lo, -1):
            if self.it[h - 1][0] == 'L' and self.it[h - 1][1] == L:
                continue
            inner = {self.it[j][1] for j in range(lo, h) if self.it[j][0] == 'L'}
            if any(self.it[j][0] == 'C' and self.it[j][3] != L and self.it[j][3] not in inner
                   for j in range(lo, h)):
                continue
            if any(not (lo <= r < h) for x in inner for r in self.refs.get(x, [])):
                continue
            try:
                return self.parse_cond(lo, h, L, sense), h
            except ValueError:
                pass
        raise ValueError("no condition at %d" % lo)

    # -- statements
    def stmts(self, lo, hi, brk, cont):
        out, k = [], lo
        while k < hi:
            st, k = self.stmt(k, hi, brk, cont)
            out.append(st)
        if k != hi:
            raise ValueError("overran %d > %d" % (k, hi))
        return out

    def stmt(self, k, hi, brk, cont):
        x = self.it[k]
        kind = x[0]
        if kind == 'S':
            return ('s', x[1]), k + 1
        if kind == 'R':
            if k + 1 >= hi or self.it[k + 1] != ('G', 'exit'):
                raise ValueError("ret without goto exit")
            return ('ret', x[1]), k + 2
        if kind == 'G':
            if x[1] == 'exit':
                return ('ret', None, k), k + 1
            if x[1] == brk:
                return ('break', k), k + 1
            if x[1] == cont:
                return ('continue', k), k + 1
            Lt = x[1]
            if k + 1 < hi and self.it[k + 1][0] == 'L' and self.back_refs(self.it[k + 1][1]) and \
                    self.pos.get(Lt, -1) > k + 1:
                try:
                    return self.loop(k + 1, hi, Lt)
                except ValueError:
                    if not self.loose:
                        raise
            if not self.loose:
                raise ValueError("goto %s" % x[1])
            return self.goto(k, hi)
        if kind == 'W':
            return self.switch(k, hi, cont)
        if kind == 'C':
            try:
                return self.if_(k, hi, brk, cont)
            except ValueError:
                if not self.loose:
                    raise
                return self.if_goto(k, hi, brk, cont)
        if kind == 'L':
            if self.back_refs(x[1]):
                try:
                    return self.loop(k, hi, None)
                except ValueError:
                    if not self.loose:
                        raise
            if not self.loose:
                raise ValueError("label %s" % x[1])
            return self.label(k, hi)
        raise ValueError("item %r at %d" % (x, k))

    # S16: c1xx writes a forward `goto L` as `goto P` to a pad `P: goto L` placed right before L
    def goto(self, k, hi):
        L = self.it[k][1]
        p = self.pos.get(L)
        if p is not None and p > k and p + 1 < len(self.it) and self.it[p + 1][0] == 'G' and \
                self.refs.get(L) == [k] and p + 2 < len(self.it) and self.it[p + 2] == ('L', self.it[p + 1][1]):
            self.pads = getattr(self, "pads", set()) | {L}
            return ('goto', self.it[p + 1][1]), k + 1
        return ('goto', L), k + 1

    def label(self, k, hi):
        L = self.it[k][1]
        if L in getattr(self, "pads", set()):           # the pad of a forward goto: `P: goto X;` is not source
            if k + 1 < hi and self.it[k + 1][0] == 'G':
                return ('nop',), k + 2
        return ('label', L), k + 1

    def if_goto(self, k, hi, brk, cont):
        """A condition run whose target is not a statement end: `if (c) goto L;`."""
        L = self.it[k][3]
        c, r = self.cond_end(k, L, 1)
        return ('if', c, [('goto', L)], None), r

    def if_(self, k, hi, brk, cont):
        cands = []
        j = k
        while j < len(self.it) and self.it[j][0] in ('C', 'L'):
            if self.it[j][0] == 'C' and self.it[j][3] not in cands and self.pos.get(self.it[j][3], -1) > k:
                cands.append(self.it[j][3])
            j += 1
        for Le in sorted(cands, key=lambda L: -self.pos[L]):
            e = self.pos[Le]
            if e >= hi:
                continue
            try:
                c, r = self.cond_end(k, Le, 0)
            except ValueError:
                continue
            g = self.it[e - 1]
            try:
                if g[0] == 'G' and g[1] not in (brk, cont, 'exit') and self.pos.get(g[1], -1) > e and \
                        len(self.refs[g[1]]) == 1 and self.pos[g[1]] < hi:
                    X = self.pos[g[1]]
                    return ('if', c, self.stmts(r, e - 1, brk, cont), self.stmts(e + 1, X, brk, cont)), X + 1
                return ('if', c, self.stmts(r, e, brk, cont), None), e + 1
            except ValueError:
                continue
        raise ValueError("if at %d" % k)

    def loop(self, k, hi, Ltest):
        Lt = self.it[k][1]
        j = max(self.back_refs(Lt))
        last = self.it[j]
        if Ltest is not None:
            inc = self.it[k + 1]
            if inc[0] != 'S' or self.it[k + 2] != ('L', Ltest):
                raise ValueError("for increment")
            Le = self.it[j + 1][1]
            b0, c = k + 3, None
            if self.it[b0][0] == 'C':
                try:
                    c, b0 = self.cond_end(b0, Le, 0)
                except ValueError:
                    c = None
            body = self.stmts(b0, j, Le, Lt)
            return ('for', None, c, inc[1], body), j + 2
        if last[0] == 'G':
            if j + 1 >= len(self.it) or self.it[j + 1][0] != 'L':
                raise ValueError("loop end")
            Le = self.it[j + 1][1]
            b0, c = k + 1, None
            if self.it[b0][0] == 'C':
                try:
                    c, b0 = self.cond_end(b0, Le, 0)
                except ValueError:
                    c = None
            body = self.stmts(b0, j, Le, Lt)
            if c is None:
                return ('for', None, None, None, body), j + 2
            return ('while', c, body, Le), j + 2
        if last[0] == 'C':
            for q in range(j - 1, k, -1):
                if self.it[q][0] != 'L' or self.it[q + 1][0] != 'C':
                    continue
                try:
                    c, e = self.cond_end(q + 1, Lt, 1)
                except ValueError:
                    continue
                if e <= j or e >= len(self.it) or self.it[e][0] != 'L':
                    continue
                Lc, Le = self.it[q][1], self.it[e][1]
                try:
                    body = self.stmts(k + 1, q, Le, Lc)
                except ValueError:
                    continue
                return ('do', body, c), e + 1
        raise ValueError("loop at %d" % k)

    def switch(self, k, hi, cont):
        W = self.it[k]
        P = max([self.pos[L] for L in W[2].values()] + [k])
        for m in range(P + 1, hi):
            x = self.it[m]
            if not (x[0] == 'L' and self.it[m - 1] == ('G', x[1])):
                continue
            Lb = x[1]
            if W[3] != Lb and not (k < self.pos.get(W[3], -1) < m):
                continue
            labs = set(W[2].values()) | ({W[3]} if W[3] != Lb else set())
            order = sorted((self.pos[L], L) for L in labs)
            byl = {}
            for v, L in W[2].items():
                byl.setdefault(L, []).append(v)
            cases = []
            try:
                if order and order[0][0] != k + 1:
                    raise ValueError("code before the first case")
                for i, (p0, L) in enumerate(order):
                    p1 = order[i + 1][0] if i + 1 < len(order) else m - 1
                    vals = sorted(byl.get(L, [])) + (['default'] if L == W[3] else [])
                    cases.append((vals, self.stmts(p0 + 1, p1, Lb, cont)))
            except ValueError:
                continue
            return ('switch', W[1], cases), m + 1
        raise ValueError("switch at %d" % k)

    loose = False

    def func(self):
        """The strict grammar first (c1's own statements); only if that fails, with gotos and labels."""
        try:
            return self.func1()
        except ValueError:
            self.loose = True
            self.pads = set()
            return self.func1()

    def func1(self):
        items = self.it
        n = len(items)
        if not items or items[-1] != ('L', 'exit'):
            raise ValueError("no exit label")
        end = n - 1
        if not self.ret:
            if items[-2] != ('G', 'exit'):
                raise ValueError("void without falloff goto")
            end = n - 2
        return self.stmts(0, end, None, None)


# ---------------------------------------------------------------------------------------------- T + W: the writer

class Writer(il2c.Emitter):
    """il2c.Emitter's per-tuple spelling, with reader temps folded into their users (E1 + E4) and statements
    parsed by Inv."""

    def __init__(self, il, params, ret, member):
        il = [re.sub(r"\b[ts]\d+~([ts]\d+):", r"\1:", l) for l in il]   # a narrow view tA~tB reads tB (E21)
        super().__init__(il, params, ret, member)
        self.il = [self.parse(l) for l in il if l.startswith("I ")]
        defs, uses = collections.Counter(), collections.Counter()
        for L in self.il:
            for t in L["dsts"]:
                tk = strip_reg(t)
                m = re.match(r"^(t\d+):", tk)
                if m:
                    defs[m.group(1)] += 1
                elif tk.startswith("["):
                    uses.update(re.findall(r"\b(t\d+):", tk))
            for t in L["srcs"]:
                uses.update(re.findall(r"\b(t\d+):", strip_reg(t)))
        self.single = {t for t in defs if defs[t] == 1 and uses[t] == 1}
        self.defl = {}
        for L in self.il:
            for t in L["dsts"]:
                m = re.match(r"^(t\d+):[0-9a-f]+$", strip_reg(t))
                if m:
                    self.defl[m.group(1)] = L
        for i, L in enumerate(self.il[:-1]):
            # S17: the reader's switch selector copy `tA <- tB` compared with a constant is a switch, not a fold
            N = self.il[i + 1]
            m = re.match(r"^(t\d+):", strip_reg(L["dsts"][0])) if L["op"] == "OPASSIGN" and L["dsts"] else None
            if m and len(L["srcs"]) == 1 and re.match(r"^t\d+:", strip_reg(L["srcs"][0])) and N["op"] == "OPCMP" \
                    and N["srcs"] and strip_reg(N["srcs"][0]).split(":")[0] == m.group(1) and \
                    re.match(r"^-?\d+:", strip_reg(N["srcs"][1])):
                self.single.discard(m.group(1))
        self.dups = self.find_dups(uses)
        self.copy_seen = set()     # variables copied to a temp since the last label (E7)
        self.out = None
        self.postfix = {}          # variable -> "++" / "--" waiting for its compare's branch (S4)
        self.parens = set()        # OPPAREN temps among the aliases: written `( e )`
        self.alias = {}            # promotion temp -> the float operand it widens (placed by the reader)
        self.fprec = {}            # folded float temp -> precedence of its expression (no parentheses: E22)
        self.expr = {}
        self.stack = []
        self._pend = {}
        self.vslot_temps = set()   # `vptr + slot` temps a virtual call reads as [vp+D] (never written out)

    @staticmethod
    def parse(l):
        """il2c.parse_line, and at MscRVO a call through memory lists the target's address register right after
        it (`OPCALL t <- [tV+0] tV this args`): dropped, so the sources are the target and the arguments."""
        L = il2c.parse_line(l)
        s = L["srcs"]
        if L["op"] == "OPCALL" and len(s) > 1 and strip_reg(s[0]).startswith("["):
            m = re.match(r"^\[([ts]\d+):[0-9a-f]+\+-?\d+\]", strip_reg(s[0]))
            if m and strip_reg(s[1]).split(":")[0] == m.group(1):
                L["srcs"] = [s[0]] + s[2:]
        return L

    def find_dups(self, uses):
        """E10: `OPASSIGN tA <- tB` with tA read twice is one C++ expression that the construct reading it needs
        twice: the object of a virtual call (the vptr load and `this`) or the address of `x op= v` (the load and
        the store). The reader made the copy; the C++ writes the expression once."""
        out = set()
        for t, L in self.defl.items():
            if uses[t] != 2 or L["op"] != "OPASSIGN" or len(L["srcs"]) != 1 or \
                    not re.match(r"^t\d+:", strip_reg(L["srcs"][0])):
                continue
            rd = [M for M in self.il if M is not L and any(re.search(r"\b%s:" % t, strip_reg(x)) for x in M["srcs"] + M["dsts"])]
            kinds = sorted(M["op"] for M in rd)
            loads = [M for M in rd if M["op"] == "OPASSIGN" and M["srcs"] and
                     strip_reg(M["srcs"][0]).startswith("[%s:" % t)]
            args = [M for M in rd if M["op"] == "OPARG"]
            stores = [M for M in rd if M["dsts"] and strip_reg(M["dsts"][0]).startswith("[%s:" % t)]
            if len(loads) == 1 and len(args) == 1 and len(rd) == 2:
                out.add(t)                         # vcall: [t+0] is the vptr, the OPARG is `this`
            elif len(stores) == 1 and len(rd) == 2:
                out.add(t)                         # op=: the other reader is the operation's load
        return out

    # --- T: folding
    def order(self, L):
        """The pending temps L reads, in the order C++ evaluates its operands (E4)."""
        def temps(tok):
            return re.findall(r"\b(t\d+):", strip_reg(tok))
        op = L["op"]
        srcs = [s for s in L["srcs"] if not re.match(r"^pas\d+", s)]
        dst_addr = [t for d in L["dsts"] if strip_reg(d).startswith("[") for t in temps(d)]
        if op == "OPCALL":
            tgt = temps(srcs[0]) if srcs else []
            args = [t for s in srcs[1:] for t in temps(s)]
            seq = tgt + list(reversed(args))
        else:
            seq = [t for s in srcs for t in temps(s)] + dst_addr
        def base(t):
            """The pending temps an alias stands for: its source temp, or the address temps of a memory operand
            (a float load widened at the operator: the address is computed first, the load at the operator)"""
            while t in self.alias:
                a = strip_reg(self.alias[t])
                m = re.match(r"^(t\d+):", a)
                if not m:
                    return temps(a) if a.startswith("[") else []
                t = m.group(1)
            return [t]
        seq = [b for t in seq for b in base(t)]
        seen = set()
        return [t for t in seq if t and t in self.stack and not (t in seen or seen.add(t))]

    def vptr_of_next_call(self, L):
        """The temp holding the vptr-slot base of the call right after OPARG L (a virtual call), or None."""
        i = next((k for k, M in enumerate(self.il) if M is L), None)
        if i is None:
            return None
        for M in self.il[i + 1:]:
            if M["op"] == "OPARG":
                continue
            if M["op"] == "OPCALL" and M["srcs"]:
                m = re.match(r"^\[(t\d+):", strip_reg(M["srcs"][0]))
                return m.group(1) if m else None
            return None
        return None

    def materialise(self):
        for t in list(self.stack):
            self._pend[t][0] = "keep"
            self.decl.setdefault(t, self._pend[t][2])
        self.stack.clear()

    def consume(self, L):
        seq = self.order(L)
        if seq:
            if self.stack[-len(seq):] == seq:
                for t in seq:
                    self.stack.remove(t)
                    self._pend[t][0] = "drop"
            elif len(seq) == 1 and len(self.stack) >= 2 and self.stack[-2] == seq[0] and (
                    self.expr.get(self.stack[-1]) == self.expr.get(seq[0]) or
                    L["op"] == "OPARG" and self.vptr_of_next_call(L) == self.stack[-1]):
                # E9 / O1: the vptr's object and `this` are two chains; c1 loads the vptr before passing `this`
                # E9: two identical pure chains (the vptr's object and `this`): the deeper one goes first
                self.stack.pop(-2)
                self._pend[seq[0]][0] = "drop"
            else:
                self.materialise()
                for t in seq:
                    self.expr.pop(t, None)

    def stmt(self, L):
        if L["op"] == "OPPAREN" and len(L["dsts"]) == 1 and len(L["srcs"]) == 1:
            dm = re.match(r"^(t\d+):([0-9a-f]+)$", strip_reg(L["dsts"][0]))
            if dm and dm.group(1) in self.single and dm.group(2) in self.FT:
                # E22: written parentheses around a float expression are their own tuple: `( e )`, no cast
                self.consume(L)
                self.alias[dm.group(1)] = L["srcs"][0]
                self.parens.add(dm.group(1))
                return None
        if L["op"] == "OPCONVERT" and len(L["dsts"]) == 1 and len(L["srcs"]) == 1:
            dm = re.match(r"^(t\d+):(5008|4008)$", strip_reg(L["dsts"][0]))
            if dm and dm.group(1) in self.single and self.ty(L["srcs"][0]) in ("5004", "4004"):
                # E22: the reader widens each float operand to double at the operator, after both operands
                self.alias[dm.group(1)] = L["srcs"][0]
                return None
            dm = re.match(r"^(t\d+):(5004|4004)$", strip_reg(L["dsts"][0]))
            if dm and dm.group(1) in self.single and self.ty(L["srcs"][0]) in ("5008", "4008") and \
                    os.environ.get("C1W_NARROW_ALIAS", "1") == "1":
                # E22: the narrowing back to float is the reader's, at the store / argument that takes the value
                self.alias[dm.group(1)] = L["srcs"][0]
                return None
        self.consume(L)
        pf = self.postfix_event(L)
        if pf:
            return None
        if L["op"] == "OPASSIGN" and len(L["srcs"]) == 1 and L["dsts"]:
            ms = re.match(r"^(_\w+|\?[^:]+):[0-9a-f]+$", strip_reg(L["srcs"][0]))
            if ms and re.match(r"^t\d+:", strip_reg(L["dsts"][0])):
                self.copy_seen.add(ms.group(1))        # E7's marker: the old value of a postfix operand
        if L["op"] == "OPSWITCH":
            s = [t for t in L["srcs"] if not re.match(r"^pas\d+", t)]
            return ("switch", self.rvalue(s[0], L), L["notes"].get("default"))
        d = [strip_reg(x) for x in L["dsts"]]
        m = re.match(r"^(t\d+):[0-9a-f]+$", d[0]) if len(d) == 1 else None
        if m and (m.group(1) in self.single or m.group(1) in self.dups) and L["op"] not in ("OPCMP", "OPARG"):
            t = m.group(1)
            had = t in self.decl
            st = self.spell(L)
            mm = re.match(r"^%s = (.*);$" % t, st or "", re.S)
            if mm:
                ty = self.decl.get(t, "int")
                if not had:
                    self.decl.pop(t, None)
                if self.ty(L["dsts"][0]) in self.FT and L["op"] in il2c.BINOP:
                    self.expr[t] = mm.group(1)
                    self.fprec[t] = 13 if il2c.BINOP[L["op"]] in ("*", "/", "%") else 12
                elif self.ty(L["dsts"][0]) in self.FT and L["op"] in il2c.UNOP:
                    self.expr[t] = mm.group(1)
                    self.fprec[t] = 14
                elif self.ty(L["dsts"][0]) in self.FT and L["op"] in ("OPASSIGN", "OPCONVERT") and \
                        mm.group(1).split("(")[0] not in ("",) and not mm.group(1).startswith("("):
                    self.expr[t] = mm.group(1)
                    self.fprec[t] = 16 if re.match(r"^[\w.]+$", mm.group(1)) else 2
                else:
                    self.expr[t] = "(" + mm.group(1) + ")"
                self.stack.append(t)
                self._pend[t] = ["pending", st, ty]
                return ("pend", t)
            return st
        return self.spell(L)

    FT = ("4004", "4008", "5004", "5008", "e004", "e008")

    def fval(self, tok, L, prec=0):
        """A float operand with no cast: an explicit cast to a floating type on an expression, and parentheses
        around one, are OPPAREN (E22). prec: the precedence the operand needs (parentheses only below it)."""
        t = strip_reg(tok)
        m = re.match(r"^(t\d+):([0-9a-f]+)$", t)
        if m and m.group(1) in self.alias:
            if m.group(1) in self.parens:
                return "(%s)" % self.fval(self.alias[m.group(1)], L, 0)
            return self.fval(self.alias[m.group(1)], L, prec)
        if m and m.group(1) in self.expr and self._pend.get(m.group(1), [None])[0] == "drop":
            e = self.expr[m.group(1)]
            p = self.fprec.get(m.group(1), 16)
            return e if p >= prec else "(%s)" % e
        if t.startswith("["):
            return self.mem(t)
        if t.split(":")[0] == "fconst":
            txt = il2c.Emitter.rvalue(self, tok, L)
            if t.endswith((":5008", ":4008")) and os.environ.get("C1W_FCONST_F", "1") == "1":
                # a float operand's constant, widened with it: written as float (`0.5f`) the expression stays
                # float and the reader narrows at the store, as c1 did for the source's float constant
                mv = re.match(r"^\(?(-?[\d.]+(?:e[-+]?\d+)?)\)?$", txt.strip())
                if mv:
                    v = float(mv.group(1))
                    import struct
                    if struct.unpack("<f", struct.pack("<f", v))[0] == v:
                        for k in range(1, 18):
                            r = "%.*g" % (k, v)
                            if struct.unpack("<f", struct.pack("<f", float(r)))[0] == v:
                                break
                        if "." not in r and "e" not in r:
                            r += ".0"
                        return r + "f"
            return txt
        mm = re.match(r"^(.+):([0-9a-f]+)$", t)
        if mm and re.match(r"^-?\d+$", mm.group(1)):
            return mm.group(1)
        if mm and mm.group(1).startswith(("?", "@")):
            t2, q = il2c.parse_data(il2c.undname([mm.group(1)])[mm.group(1)])
            if q:
                return q
        if mm:
            nm = self.name_of(mm.group(1))
            if mm.group(2) in il2c.CTYPE and nm not in ("this",) and not (mm.group(1).startswith("_") and
                                                                          mm.group(1)[1:] in self.params):
                self.decl.setdefault(nm, il2c.CTYPE[mm.group(2)])
            return nm
        return il2c.Emitter.rvalue(self, tok, L)

    def fspell(self, L):
        """Tuples of a floating type, written with implicit conversions only (no OPPAREN)."""
        op, d = L["op"], L["dsts"]
        s = [t for t in L["srcs"] if not re.match(r"^pas\d+", t)]
        if op == "OPRET" and s:
            return "return %s;" % self.fval(s[0], L)
        if not d:
            return None
        dt = self.ty(d[0])
        lhs = self.mem(strip_reg(d[0])) if strip_reg(d[0]).startswith("[") else self.lvalue(d[0])
        if op in ("OPASSIGN", "OPCONVERT") and len(s) == 1:
            if dt not in self.FT and self.ty(s[0]) in self.FT:
                return "%s = (%s)(%s);" % (lhs, il2c.CTYPE.get(dt, "int"), self.fval(s[0], L))
            return "%s = %s;" % (lhs, self.fval(s[0], L))
        if op in il2c.BINOP and len(s) == 2:
            p = 13 if il2c.BINOP[op] in ("*", "/", "%") else 12
            return "%s = %s %s %s;" % (lhs, self.fval(s[0], L, p), il2c.BINOP[op], self.fval(s[1], L, p + 1))
        if op in il2c.UNOP and len(s) == 1:
            return "%s = %s%s;" % (lhs, il2c.UNOP[op], self.fval(s[0], L, 14))
        return None

    def postfix_event(self, L):
        """E7: `tX = v +- 1; v = tX` after a full expression that read v, marked by the reader's copy (of v, or
        of the expression's value), is the postfix `v++` / `v--` inside that expression."""
        if L["op"] != "OPASSIGN" or len(L["srcs"]) != 1 or not L["dsts"]:
            return False
        v = strip_reg(L["dsts"][0])
        ms = re.match(r"^(t\d+):", strip_reg(L["srcs"][0]))
        D = self.defl.get(ms.group(1)) if ms else None
        if not (D and D["op"] in ("OPADD", "OPSUB") and len(D["srcs"]) == 2 and strip_reg(D["srcs"][0]) == v and
                re.match(r"^1:", strip_reg(D["srcs"][1])) and re.match(r"^_\w+:", v)):
            return False
        n = v.split(":")[0]
        nm = self.name_of(n)
        op = "++" if D["op"] == "OPADD" else "--"
        pat = re.compile(r"\b%s\b(?![+-]{2})" % re.escape(nm))
        if self.stack:
            top = self.defl.get(self.stack[-1])
            if top and top["op"] == "OPASSIGN" and re.match(r"^t\d+:", strip_reg(top["srcs"][0])):
                for t in self.stack:
                    if pat.search(self.expr.get(t, "")):
                        self.expr[t] = pat.sub(nm + op, self.expr[t], 1)
                        self._pend[t][1] = pat.sub(nm + op, self._pend[t][1], 1)
                        return True
        elif n in self.copy_seen and self.out:
            k = len(self.out) - 1
            while k >= 0 and self.out[k][0] == "pend" and self._pend[self.out[k][1]][0] == "drop":
                k -= 1
            if k >= 0 and self.out[k][0] == "stmt" and pat.search(self.out[k][1]):
                self.out[k] = ("stmt", pat.sub(nm + op, self.out[k][1], 1))
                self.copy_seen.discard(n)
                return True
        return False

    def relation(self, ftok, cc):
        """(cond, negated cond) texts of the compare that set flags temp ftok, read with condition code cc."""
        if cc not in il2c.CC:
            raise Unsupported("condition code %s" % cc)
        a, b, ty, LC = self.flags.pop(strip_reg(ftok).rsplit(":", 1)[0])
        if ty in self.FT:
            x, y = self.fval(a, LC), self.fval(b, LC)
            cond = "%s %s %s" % (x, il2c.CC[cc], y)
            return cond, "!(%s)" % cond
        want = ty
        if ty[0] == "1" and cc in il2c.UNSIGNED_CC:
            want = "2" + ty[1:]
        x, y = self.rvalue(a, LC, want), self.rvalue(b, LC, want)
        for tok, side in ((a, 0), (b, 1)):                 # S4: a postfix op between the compare and the branch
            n = strip_reg(tok).split(":")[0]
            if n in self.postfix:
                e = "(%s%s)" % (self.name_of(n) if not n.startswith("?") else il2c.parse_data(
                    il2c.undname([n])[n])[1], self.postfix.pop(n))
                if side == 0:
                    x = e
                else:
                    y = e
        cond = "%s %s %s" % (x, il2c.CC[cc], y)
        neg = "%s %s %s" % (x, il2c.CC[il2c.NEG[cc]], y) if il2c.CTYPE.get(ty, "int") not in ("float", "double") \
            else "!(%s)" % cond
        return cond, neg

    def spell(self, L):
        """One tuple as C++ (W): il2c.Emitter's spelling, plus the tuples it does not write."""
        op = L["op"]
        if op == "OPASSIGN" and L["dsts"] and L["srcs"] and L["notes"].get("s0") == "&" and \
                strip_reg(L["srcs"][0]).startswith("??_7") and re.match(r"^\[_this:", strip_reg(L["dsts"][0])):
            return None          # O7: the vptr store of a constructor / destructor; c1 writes it itself
        if op == "OPBRANCH":
            s = [t for t in L["srcs"] if not re.match(r"^pas\d+", t)]
            f = next((t for t in s if t.endswith((":9000", ":8000"))), None)
            lab = next((v for k, v in L["notes"].items() if v.startswith("L")), None)
            if not f or not lab:
                raise Unsupported("branch")
            cond, neg = self.relation(f, L["notes"].get("cc"))
            return ("br", cond, neg, lab)
        if op == "OPASSIGN" and self.flags and len(L["srcs"]) == 1 and L["dsts"]:
            # between a compare and its branch: `v = v +- 1` is the postfix `v++` / `v--` of the leaf (S4)
            v = strip_reg(L["dsts"][0])
            ms = re.match(r"^(t\d+):", strip_reg(L["srcs"][0]))
            D = self.defl.get(ms.group(1)) if ms else None
            if D and D["op"] in ("OPADD", "OPSUB") and len(D["srcs"]) == 2 and strip_reg(D["srcs"][0]) == v and \
                    re.match(r"^1:", strip_reg(D["srcs"][1])) and not v.startswith("["):
                self.postfix[v.split(":")[0]] = "++" if D["op"] == "OPADD" else "--"
                return None
        fl = [self.ty(x) for x in L["dsts"][:1] + [t for t in L["srcs"] if not re.match(r"^pas\d+", t)]]
        if op in ("OPASSIGN", "OPCONVERT", "OPRET") + tuple(il2c.BINOP) + tuple(il2c.UNOP) and \
                any(t in self.FT for t in fl) and op not in ("OPCMP",):
            if op == "OPRET" and self.ret.strip() not in ("float", "double"):
                pass
            else:
                st = self.fspell(L)
                if st:
                    return st
        if op == "OPRET" and self.ret.strip().endswith("&"):
            s = [t for t in L["srcs"] if not re.match(r"^pas\d+", t)]
            return "return *(%s*)(%s);" % (self.ret.strip()[:-1].strip(), self.rvalue(s[0], L))
        if op == "OPQUESTION":                       # S20: a relation used as a value (`c ? 1 : 0` is the same IL)
            s = [t for t in L["srcs"] if not re.match(r"^pas\d+", t)]
            cond, _neg = self.relation(s[0], L["notes"].get("cc"))
            dt = self.ty(L["dsts"][0])
            a, b = (self.rvalue(x, L, dt) for x in s[1:3])
            ia, ib = (re.sub(r"[()\s]|\b(int|unsigned char|bool)\b", "", x) for x in (a, b))
            v = "(%s)" % cond if (ia, ib) == ("1", "0") else "(%s) ? %s : %s" % (cond, a, b)
            return "%s = (%s)(%s);" % (self.lvalue(L["dsts"][0]), il2c.CTYPE.get(dt, "int"), v)
        if op == "OPASSIGN" and L["dsts"] and len(L["srcs"]) == 1:
            dt = strip_reg(L["dsts"][0])
            mb = re.match(r"^\[(t\d+):", dt)
            ms = re.match(r"^(t\d+):[0-9a-f]+$", strip_reg(L["srcs"][0]))
            D = self.defl.get(ms.group(1)) if ms else None
            if mb and mb.group(1) in self.dups and D and D["op"] in il2c.BINOP and len(D["srcs"]) == 2 and \
                    strip_reg(D["srcs"][0]) == dt:
                # E8 with E10: `x op= v` on an address with side effects (the address is written once)
                ty = self.ty(dt)
                b = self.rvalue(D["srcs"][1], D, ty if il2c.BINOP[D["op"]] not in ("<<", ">>") else None)
                return "%s %s= %s;" % (self.mem(dt), il2c.BINOP[D["op"]], b)
        return super().stmt(L)

    def var(self, n, ty):
        if n in self.expr and self._pend.get(n, [None])[0] == "drop":
            e = self.expr[n]
            return e if ty in ("1004", None) else "(%s)%s" % (il2c.CTYPE.get(ty, "int"), e)
        return super().var(n, ty)

    def rvalue(self, tok, line, want=None):
        n = re.match(r"^(t\d+):([0-9a-f]+)$", strip_reg(tok))
        a = re.match(r"^(_\w+):([0-9a-f]+)$", strip_reg(tok))
        if a and line["notes"].get("s0") == "&" and a.group(1)[1:] not in self.params and a.group(1) != "_this":
            # the address of a local: an object of its own on the frame (its size is not in the tuples)
            nm = self.name_of(a.group(1))
            self.decl.setdefault(nm, il2c.CTYPE.get(a.group(2), "int"))
            return "(int)&%s" % nm
        if n and n.group(1) in self.alias:
            return self.fval(tok, line)
        if n and n.group(1) in self.expr and self._pend.get(n.group(1), [None])[0] == "drop":
            e = self.expr[n.group(1)]
            D = self.defl.get(n.group(1))
            if D and self.ty(D["dsts"][0]) != n.group(2) and n.group(2) in il2c.CTYPE:
                e = "((%s)%s)" % (il2c.CTYPE[n.group(2)], e)      # E21: a narrow view of the value
            return "(%s)%s" % (il2c.CTYPE[want], e) if want and want in il2c.CTYPE else e
        return super().rvalue(tok, line, want)

    # --- items for Inv
    def items(self):
        """[(kind, ...)]: ('stmt', text) | ('label', L) | ('br', cond, neg, L) | ('goto', L) |
        ('switch', sel, default, {value: L})."""
        seq = []
        tups = iter(self.il)
        for l in self.raw:
            if l.startswith("L "):
                seq.append(("label", "L" + l.split()[1]))
            elif l.startswith("I "):
                seq.append(("tup", next(tups)))
            elif l.startswith("C "):
                seq.append(("case", l.split()))
            elif re.match(r"^P \S+ OPBLKSTART", l):
                seq.append(("blk", 0 if l.split()[-1] == "0" else 1))
            elif re.match(r"^P \S+ OPBLKEND", l):
                seq.append(("blkend", None))
        out = self.out = []
        self.nb, nbc = {}, 0           # S22: scope markers opened before each root item (braces, if scopes)
        self.nbd, nbdc = {}, 0         # of those, scopes that declare a variable
        fblk = next((i for i, (kind, _x) in enumerate(seq) if kind == "blk"), None)
        if fblk is not None:
            seq.pop(fblk)              # the function's own block: not a statement's scope
        self.ne_label, last_label = {}, None     # scope ends right after a label (before the next item)
        for kind, x in seq:
            if kind == "blkend":
                if last_label:
                    self.ne_label[last_label] = self.ne_label.get(last_label, 0) + 1
                continue
            last_label = x if kind == "label" else None
            if kind == "blk":
                nbc += 1
                nbdc += x
                continue
            if kind == "label":
                self.copy_seen.clear()
                self.materialise()          # F12: a reader temp never crosses a label in c1's own IL
                out.append(("label", x))
            elif kind == "case":
                _c, _a, lo, hi, lab = x
                sw = next(o for o in reversed(out) if o[0] == "switch")
                for v in range(int(lo), int(hi) + 1):
                    sw[3][v] = lab
            else:
                st = self.stmt(x)
                n0 = len(out)
                if isinstance(st, tuple) and st[0] == "pend":
                    out.append(st)
                    continue
                elif isinstance(st, tuple) and st[0] == "switch":
                    self.materialise()
                    out.append(("switch", st[1], st[2], {}))
                elif isinstance(st, tuple):
                    self.materialise()
                    out.append(st)
                elif st:
                    out.append(("stmt", st))
                if len(out) > n0:
                    self.nb[id(out[-1])] = nbc
                    self.nbd[id(out[-1])] = nbdc
                    nbc = nbdc = 0
        self.materialise()
        fin = []
        for it in out:
            if it[0] == "pend":
                if self._pend[it[1]][0] == "keep":
                    fin.append(("stmt", self._pend[it[1]][1]))
            else:
                fin.append(it)
        return fin

    def values(self, fin):
        """S18/S19: `cb-run(Lf, 0); t = X; goto J; Lf: t = Y; J:` with t a reader temp is the value `c ? X : Y`
        (`c` / `!c` for X, Y = 1, 0 / 0, 1), put into the one statement after J that reads t. Innermost first."""
        def num(x):
            return re.sub(r"[()\s]|\b(int|unsigned char|bool|signed char|short)\b", "", x)
        changed = True
        while changed:
            changed = False
            refs = collections.Counter(it[-1] for it in fin if it[0] in ("br", "goto"))
            for i in range(len(fin) - 5, 0, -1):
                a, g, lf, b, j = fin[i:i + 5]
                if not (a[0] == "stmt" and g[0] == "goto" and lf[0] == "label" and b[0] == "stmt" and
                        j[0] == "label" and g[1] == j[1] and refs[j[1]] == 1 and i + 5 < len(fin)):
                    continue
                ma, mb = (re.match(r"^(t\d+) = (.*);$", x[1], re.S) for x in (a, b))
                if not (ma and mb and ma.group(1) == mb.group(1)):
                    continue
                t = ma.group(1)
                use = fin[i + 5]
                txt = use[1] if use[0] in ("stmt", "switch") else use[1] + " " + use[2] if use[0] == "br" else ""
                if len(re.findall(r"\b%s\b" % t, txt)) != (2 if use[0] == "br" else 1):
                    continue
                if any(re.search(r"\b%s\b" % t, str(x)) for x in fin[:i - 0] + fin[i + 6:]
                       if x[0] in ("stmt", "br", "switch") and x is not a and x is not b):
                    continue
                Lf = lf[1]
                for lo in range(i - 1, -1, -1):
                    if fin[lo][0] not in ("br", "label"):
                        lo = None
                        break
                    if fin[lo][0] != "br":
                        continue
                    run = fin[lo:i]
                    if any(x[0] == "br" and x[3] != Lf and x[3] not in {y[1] for y in run if y[0] == "label"}
                           for x in run):
                        continue
                    conds = [(x[1], x[2]) for x in run if x[0] == "br"]
                    k = iter(range(len(conds)))
                    mini = [('C', next(k), 'ne', x[3]) if x[0] == "br" else ('L', x[1]) for x in run]
                    mini.append(('L', Lf))
                    try:
                        inv = Inv(mini, True)
                        c, h = inv.cond_end(0, Lf, 0)
                    except ValueError:
                        continue
                    if h != len(run):
                        continue
                    if any(refs[y[1]] != sum(1 for x in run if x[0] == "br" and x[3] == y[1])
                           for y in run if y[0] == "label"):
                        continue
                    if refs[Lf] != sum(1 for x in run if x[0] == "br" and x[3] == Lf):
                        continue
                    cs = self.cond(c, conds)
                    X, Y = ma.group(2), mb.group(2)
                    if (num(X), num(Y)) == ("1", "0"):
                        v = "(%s)" % cs
                    elif (num(X), num(Y)) == ("0", "1"):
                        v = "!(%s)" % cs
                    else:
                        v = "((%s) ? %s : %s)" % (cs, X, Y)
                    sub = lambda x: re.sub(r"\b%s\b" % t, lambda m: v, x)
                    if use[0] == "br":
                        new = ("br", sub(use[1]), sub(use[2]), use[3])
                    else:
                        new = (use[0], sub(use[1])) + tuple(use[2:])
                    self.nb[id(new)] = self.nb.get(id(fin[lo]), 0)
                    fin[lo:i + 6] = [new]
                    self.decl.pop(t, None)
                    changed = True
                    break
                if changed:
                    break
        return fin

    def switches(self, fin):
        """S17: `t = sel;` (a reader temp) and a dispatch on t only (compares with constants, a tree of
        range splits, an OPSWITCH for a dense part, a last goto to the default) is one `switch (sel)`."""
        i = 0
        while i < len(fin):
            it = fin[i]
            m = re.match(r"^(t\d+) = (.*);$", it[1], re.S) if it[0] == "stmt" else None
            if not m:
                i += 1
                continue
            t, sel = m.group(1), m.group(2)
            rel = re.compile(r"^(?:\([\w ]+\)\()?%s\)? (==|!=|<|<=|>|>=) \([\w ]+\)\(?(-?\d+)\)?$" % t)
            rebase = re.compile(r"^%s = \(int\)\(\(\(int\)\(%s - \(int\)(\d+)\)\)\);$" % (t, t))
            cases, default, splits, j, seen_any, off = {}, None, set(), i + 1, False, 0
            ok_end = None
            while j < len(fin):
                x = fin[j]
                if x[0] == "br" and rel.match(x[1]):
                    mm = rel.match(x[1])
                    if mm.group(1) == "==":
                        cases.setdefault(int(mm.group(2)) + off, x[3])
                    else:
                        splits.add(x[3])
                    seen_any = True
                elif x[0] == "stmt" and rebase.match(x[1]):
                    off += int(rebase.match(x[1]).group(1))      # the dense part, rebased to 0
                elif x[0] == "switch" and x[1] == t:
                    for v, L in x[3].items():
                        cases.setdefault(v + off, L)
                    default = default or "L" + x[2].lstrip("L") if x[2] else default
                    seen_any = True
                    ok_end = j
                elif x[0] == "label" and x[1] in splits and x[1] not in cases.values() and x[1] != default and \
                        not any(y[0] == "switch" and x[1] == "L" + (y[2] or "").lstrip("L") for y in fin[i:j]):
                    off = 0                    # a split is taken before any rebase of a dense part

                elif x[0] == "goto" and seen_any and fin[j - 1][0] in ("br", "switch"):
                    default = default or x[1]
                    if default != x[1]:
                        break
                    ok_end = j
                else:
                    break
                j += 1
            if ok_end is None or not cases or any(re.search(r"\b%s\b" % t, str(y)) for y in fin[ok_end + 1:]):
                i += 1
                continue
            if fin[ok_end][0] == "switch" and default is None:
                i += 1
                continue
            new = ("switch", sel, default, cases)
            self.nb[id(new)] = self.nb.get(id(it), 0)
            fin[i:ok_end + 1] = [new]
            self.decl.pop(t, None)
            i += 1
        return fin

    def body(self):
        fin = self.switches(self.values(self.items()))
        self.ctor = False
        if len(fin) >= 2 and fin[-2][0] == "label" and fin[-1][0] == "stmt" and \
                re.match(r"^return .*\bthis\b[^,]*;$", fin[-1][1]):
            # a constructor: c1 returns `this` after the exit label (the source has no return)
            fin = fin[:-1]
            self.ctor = True
        if self.flags:
            raise Unsupported("compare without branch")
        texts, conds, inv = [], [], []
        labs = [it[1] for it in fin if it[0] == "label"]
        if not labs:
            raise Unsupported("no exit label")
        exit_ = labs[-1]
        ren = lambda L: "exit" if L == exit_ else L
        self.nbS, self.nbC, self.nbI, self.nbdS, self.firstS = {}, {}, {}, {}, None
        for it in fin:
            k = it[0]
            nb = self.nb.get(id(it), 0)
            if k == "br" and inv and inv[-1][0] == 'S' and nb == 0 and self.nbS.get(inv[-1][1], 0) >= 1 and \
                    not texts[inv[-1][1]].lstrip().startswith("return"):
                # E6 + S22: the if's scope opened before the statement: an embedded assignment in the condition
                e = texts[inv[-1][1]].rstrip().rstrip(";")
                conds.append(("(%s, %s)" % (e, it[1]), "(%s, %s)" % (e, it[2])))
                self.nbC[len(conds) - 1] = self.nbS[inv[-1][1]]
                inv[-1] = ('C', len(conds) - 1, 'ne', ren(it[3]))
                continue
            self.nbI[len(inv)] = nb
            if k == "stmt":
                self.nbS[len(texts)] = nb
                self.nbdS[len(texts)] = self.nbd.get(id(it), 0)
                if self.firstS is None and all(x[0] == 'L' for x in inv):
                    self.firstS = len(texts)
                texts.append(it[1])
                inv.append(('R' if it[1].lstrip().startswith("return") else 'S', len(texts) - 1))
            elif k == "label":
                inv.append(('L', ren(it[1])))
            elif k == "goto":
                inv.append(('G', ren(it[1])))
            elif k == "br":
                self.nbC[len(conds)] = nb
                conds.append((it[1], it[2]))
                inv.append(('C', len(conds) - 1, 'ne', ren(it[3])))
            elif k == "switch":
                self.nbS[len(texts)] = nb
                texts.append(it[1])
                inv.append(('W', len(texts) - 1, {v: ren(L) for v, L in it[3].items()},
                            ren("L" + it[2].lstrip("L")) if it[2] else None))
        ret = self.ret.strip() != "void" and not self.ctor
        # E6 inside a condition: a statement right before a leaf, after a label or another leaf, may be an
        # embedded assignment / prefix op of that leaf: `(s, c)`. Both parses are tried; the one with fewer
        # gotos and labels wins (c1's grammar has none of them unless the source wrote them)
        inv2, conds2, merged = [], list(conds), False
        for x in inv:
            if x[0] == 'C' and inv2 and inv2[-1][0] == 'S' and len(inv2) >= 2 and inv2[-2][0] in ('L', 'C'):
                e = texts[inv2[-1][1]].rstrip().rstrip(";")
                c, n = conds2[x[1]]
                conds2[x[1]] = ("(%s, %s)" % (e, c), "(%s, %s)" % (e, n))
                inv2[-1] = x
                merged = True
            else:
                inv2.append(x)
        best, err = None, None
        for cand, cc in ((inv, conds), (inv2, conds2)) if merged else ((inv, conds),):
            try:
                t = Inv(cand, ret).func()
            except (ValueError, IndexError, KeyError) as ex:
                err = ex
                continue
            sc = self.unstructured(t)
            if best is None or sc < best[0]:
                best = (sc, t, cc)
        if best is None:
            raise Unsupported("structure: %s" % str(err)[:60])
        _sc, tree, conds = best
        self.decl_in_for = set()
        self.decl_top = any(n not in self.params and n != "this" for n in self.decl)
        body = self.render(tree, texts, conds, "    ")
        for v in self.decl_in_for:
            self.decl.pop(v, None)
        uid = next(_UID)
        ren_cls = lambda x: re.sub(r"\bil2c_vc(\d+)\b", lambda m: "il2c_vc%d_%s" % (uid, m.group(1)), x)
        self.prelude = [ren_cls(x) for x in self.prelude]
        body = [ren_cls(x) for x in body]
        decl = ["%s %s;" % (t, n) for n, t in self.decl.items() if n not in self.params and n != "this"]
        return "{\n" + "".join("    %s\n" % x for x in decl) + "".join("%s\n" % x for x in body) + "}"

    def special_call(self, L):
        """A call to a constructor, destructor or operator, written as an explicit call (`p->K::K(a)` is an MSVC
        extension; `p->K::~K()`, `a.operator<(b)`, `operator<(a, b)` are C++)."""
        d = [t for t in L["dsts"] if not re.match(r"^pas\d+", t)]
        srcs = [t for t in L["srcs"] if not re.match(r"^pas\d+", t)]
        tgt = strip_reg(srcs[0]).rsplit(":", 1)[0]
        if re.match(r"^s\d+$", tgt):
            tgt = L["notes"][tgt]
        f = il2c.parse_func(il2c.undname([tgt])[tgt])
        if not f:
            raise Unsupported("callee %s" % tgt)
        argv = [self.rvalue(a, L) for a in srcs[1:]]
        if f["kind"] == "member":
            this, argv = argv[0], argv[1:]
        if len(argv) != len(f["params"]):
            raise Unsupported("argument count")
        cast = []
        for a, p in zip(argv, f["params"]):
            if p.endswith("&"):
                cast.append("*(%s*)(%s)" % (p[:-1].strip(), a))
            elif re.match(r"^(class|struct|union) [^*]*$", p):
                cast.append("*(%s*)(%s)" % (p, a)) if False else cast.append(None)
            else:
                cast.append("(%s)(%s)" % (p, a))
        if None in cast:
            raise Unsupported("class argument by value")
        if f["kind"] == "member":
            e = "((%s*)(%s))->%s(%s)" % (f["cls"], this, f["name"], ", ".join(cast))
        else:
            e = "%s(%s)" % (f["name"], ", ".join(cast))
        if d:
            if re.match(r"^(class|struct|union) [^*]*$", f["ret"]):
                raise Unsupported("class returned by value")
            amp = "&" if f["ret"].endswith("&") else ""
            return "%s = (%s)%s(%s);" % (self.lvalue(d[0]), il2c.CTYPE.get(self.ty(d[0]), "int"), amp, e)
        return e + ";"

    func_name = ""

    def call(self, L):
        """A callee returning a reference gives its address (the IL reads through it)."""
        srcs = [t for t in L["srcs"] if not re.match(r"^pas\d+", t)]
        tgt = strip_reg(srcs[0]).rsplit(":", 1)[0] if srcs else ""
        if re.match(r"^s\d+$", tgt):
            tgt = L["notes"].get(tgt, tgt)
        if self.func_name.startswith("??0") and tgt.startswith("??0") and len(srcs) > 1:
            this = self.args.get(strip_reg(srcs[1]).rsplit(":", 1)[0], "")
            if re.search(r"\bthis\b", this) and not L["dsts"]:
                return None      # a base or member constructor: c1 calls it itself, in declaration order (O7)
        try:
            txt = super().call(L)
        except Unsupported as ex:
            if "constructor / destructor / operator" not in str(ex):
                raise
            return self.special_call(L)
        srcs = [t for t in L["srcs"] if not re.match(r"^pas\d+", t)]
        tgt = strip_reg(srcs[0]).rsplit(":", 1)[0] if srcs else ""
        if re.match(r"^s\d+$", tgt):
            tgt = L["notes"].get(tgt, tgt)
        f = il2c.parse_func(il2c.undname([tgt])[tgt]) if tgt.startswith("?") else None
        if f and f["ret"].endswith("&") and txt:
            txt = re.sub(r"^(\S+) = \(([\w ]+)\)(.*);$", r"\1 = (\2)&(\3);", txt, flags=re.S)
        return txt

    def indirect(self, L, d, srcs):
        tok = strip_reg(srcs[0])
        # c1 adds a slot's offset to the vptr in its own tuple (`tX <- [obj+0] + D`, call `[tX+0]`): read it as
        # il2c's `[vp+D]` with vp loaded from `[obj+0]`
        m = re.match(r"^\[([ts]\d+):([0-9a-f]+)\+0\]:([0-9a-f]+)$", tok)
        A = self.defl.get(m.group(1)) if m else None
        a0t = re.match(r"^(t\d+):", strip_reg(srcs[1])) if len(srcs) > 1 else None
        P = self.defl.get(a0t.group(1)) if a0t else None
        ix = {id(M): k for k, M in enumerate(self.il)}
        if P is not None and A is not None and ix.get(id(A), 0) > ix.get(id(P), 0):
            A = None        # `this` passed before the slot's address: a call through a function pointer, not virtual
        if A is not None and A["op"] == "OPADD" and len(A["srcs"]) >= 2:
            a, b = strip_reg(A["srcs"][0]), strip_reg(A["srcs"][1])
            mb = re.match(r"^(\d+):[0-9a-f]+$", b)
            if re.match(r"^\[[^+\]]+:[0-9a-f]+\+0\]:1004$", a) and mb and int(mb.group(1)) % 4 == 0:
                self.loads[m.group(1)] = a
                tok = "[%s:%s+%s]:%s" % (m.group(1), m.group(2), mb.group(1), m.group(3))
                srcs = [tok] + list(srcs[1:])
                self.vslot_temps.add(m.group(1))
        # E9: the vptr's object and `this` are two identical chains; the call is virtual on that one object
        m = re.match(r"^\[([ts]\d+):[0-9a-f]+\+(\d+)\]:[0-9a-f]+$", tok)
        if m and len(srcs) > 1 and m.group(1) in self.loads:
            mm = re.match(r"^\[([ts]\d+):[0-9a-f]+\+0\]:", self.loads[m.group(1)])
            a0 = strip_reg(srcs[1]).rsplit(":", 1)[0]
            a0src = self.argsrc.get(a0, a0)
            if mm and a0src != mm.group(1) and a0src in self.expr and \
                    self.expr.get(a0src) == self.expr.get(mm.group(1)):
                self.argsrc[a0] = mm.group(1)
        old = os.environ.get("L2C_DELETE")
        os.environ["L2C_DELETE"] = "0"        # c1's IL keeps `delete p` as its own form (O11), never a vcall
        try:
            return super().indirect(L, d, srcs)
        finally:
            if old is None:
                os.environ.pop("L2C_DELETE")
            else:
                os.environ["L2C_DELETE"] = old

    def first_nb(self, st):
        """Scope markers before statement st's first item, or None if not known."""
        k = st[0]
        if k in ('s',) or k == 'ret' and st[1] is not None:
            return self.nbS.get(st[1])
        if k in ('break', 'continue') or k == 'ret':
            return self.nbI.get(st[-1])
        if k in ('if', 'while') or k == 'for' and st[2] is not None:
            c = st[1] if k != 'for' else st[2]
            while c[0] != 'p':
                c = c[1]
            return self.nbC.get(c[1])
        if k == 'do' or k == 'for':
            body = st[1] if k == 'do' else st[4]
            return self.first_nb(body[0]) if body else None
        if k == 'switch':
            return self.nbS.get(st[1])
        return None

    OPENS = {'if': 1, 'while': 1, 'for': 1, 'do': 1, 'switch': 1}

    def opens(self, st):
        """Scope markers a statement opens before its first item (S22)."""
        n = self.OPENS.get(st[0], 0)
        if st[0] in ('do',) or st[0] == 'for' and st[2] is None:
            body = st[1] if st[0] == 'do' else st[4]
            n += (self.opens(body[0]) if body else 0)
        return n

    def braced(self, arm, base=1):
        """S22: an if arm is one scope (base 1), a loop body none (base 0); written braces open one more (and
        several statements need them)."""
        if not arm:
            return False
        if len(arm) != 1:
            return True
        nb = self.first_nb(arm[0])
        if nb is None:
            return True
        return nb - self.opens(arm[0]) >= base + 1

    def unstructured(self, ss):
        n = 0
        for st in ss:
            if st[0] in ('goto', 'label'):
                n += 1
            for x in st[1:]:
                if isinstance(x, list):
                    n += self.unstructured(x if not (x and isinstance(x[0], tuple) and len(x[0]) == 2 and
                                                     isinstance(x[0][1], list) and not isinstance(x[0][0], str))
                                           else [y for _v, b in x for y in b])
        return n

    # --- W: the tree as C++
    def cond(self, c, conds, top=True):
        k = c[0]
        if k == 'p':
            return conds[c[1]][0]
        if k == 'not':
            if c[1][0] == 'p':
                return conds[c[1][1]][1]
            return "!(%s)" % self.cond(c[1], conds)
        op = " && " if k == 'and' else " || "
        a, b = c[1], c[2]
        sa = self.cond(a, conds) if a[0] in ('p', 'not') or a[0] == k else "(%s)" % self.cond(a, conds)
        sb = self.cond(b, conds) if b[0] in ('p', 'not') else "(%s)" % self.cond(b, conds)
        if a[0] == 'p' or (a[0] == 'not' and a[1][0] == 'p'):
            sa = "(%s)" % sa
        if b[0] == 'p' or (b[0] == 'not' and b[1][0] == 'p'):
            sb = "(%s)" % sb
        return sa + op + sb

    def for_init(self, ss, j, texts):
        """S10 + S22: a statement with a scope of its own right before a loop is the loop's `for` init (its
        variable declared there when that scope declares one). (init text, declared name) or None."""
        st = ss[j]
        if st[0] != 's' or j + 1 >= len(ss) or ss[j + 1][0] not in ('while', 'for') or \
                ss[j + 1][0] == 'for' and ss[j + 1][1] is not None:
            return None
        extra = self.nbS.get(st[1], 0)
        if extra < 1:
            return None
        txt = texts[st[1]].rstrip().rstrip(";")
        m = re.match(r"^(\w+) = (.*)$", txt, re.S)
        if m and self.nbdS.get(st[1], 0) >= 1 and \
                m.group(1) in self.decl and not any(re.search(r"\b%s\b" % m.group(1), t)
                                                    for i, t in enumerate(texts) if i not in self.loop_texts(ss[j + 1]) | {st[1]}):
            return "%s %s = %s" % (self.decl[m.group(1)], m.group(1), m.group(2)), m.group(1)
        return txt, None

    def loop_texts(self, st):
        out = set()
        def walk(x):
            if isinstance(x, tuple):
                if x and x[0] in ('s', 'ret') and len(x) > 1 and isinstance(x[1], int):
                    out.add(x[1])
                if x and x[0] == 'for' and isinstance(x[3], int):
                    out.add(x[3])
                for y in x[1:]:
                    walk(y)
            elif isinstance(x, list):
                for y in x:
                    walk(y)
        walk(st)
        return out

    def render(self, ss, texts, conds, ind):
        out = []
        skip = set()
        for j, st in enumerate(ss):
            if j in skip:
                continue
            k = st[0]
            fi = self.for_init(ss, j, texts) if k == 's' else None
            if fi:
                nx = ss[j + 1]
                init, var = fi
                if var:
                    self.decl_in_for.add(var)
                if nx[0] == 'while':
                    nx = ('for', init, nx[1], None, nx[2])
                else:
                    nx = ('for', init) + nx[2:]
                out += self.render([nx], texts, conds, ind)
                skip.add(j + 1)
                continue
            if k == 's':
                out.append(ind + texts[st[1]])
            elif k == 'ret':
                out.append(ind + (texts[st[1]] if st[1] is not None else "return;"))
            elif k == 'if':
                out.append(ind + "if (%s)%s" % (self.cond(st[1], conds), " {" if self.braced(st[2]) else ""))
                out += self.render(st[2], texts, conds, ind + "    ") or ([] if self.braced(st[2]) else [ind + "    ;"])
                if st[3] is not None:
                    b = self.braced(st[3])
                    out.append(ind + ("} else" if self.braced(st[2]) else "else") + (" {" if b else ""))
                    out += self.render(st[3], texts, conds, ind + "    ") or ([] if b else [ind + "    ;"])
                    if b:
                        out.append(ind + "}")
                elif self.braced(st[2]):
                    out.append(ind + "}")
            elif k == 'while' and len(st) > 3 and not self.ne_label.get(st[3]):
                # S7 + S22: `for (; c; )` keeps its scope to the end of the enclosing block; `while` closes it
                # right after its end label
                out += self.render([('for', None, st[1], None, st[2])], texts, conds, ind)
            elif k == 'while':
                b = self.braced(st[2], 0)
                out.append(ind + "while (%s)%s" % (self.cond(st[1], conds), " {" if b else ""))
                out += self.render(st[2], texts, conds, ind + "    ") or ([] if b else [ind + "    ;"])
                if b:
                    out.append(ind + "}")
            elif k == 'for':
                _i, c, n, b = st[1:]
                br = self.braced(b, 0)
                out.append(ind + "for (%s; %s; %s)%s" % (_i or "", self.cond(c, conds) if c is not None else "",
                                                      texts[n].rstrip().rstrip(";") if n is not None else "",
                                                      " {" if br else ""))
                out += self.render(b, texts, conds, ind + "    ") or ([] if br else [ind + "    ;"])
                if br:
                    out.append(ind + "}")
            elif k == 'do':
                b = self.braced(st[1], 0)
                out.append(ind + "do%s" % (" {" if b else ""))
                out += self.render(st[1], texts, conds, ind + "    ") or ([] if b else [ind + "    ;"])
                out.append(ind + "%swhile (%s);" % ("} " if b else "", self.cond(st[2], conds)))
            elif k == 'break':
                out.append(ind + "break;")
            elif k == 'continue':
                out.append(ind + "continue;")
            elif k == 'goto':
                out.append(ind + "goto %s;" % st[1])
            elif k == 'label':
                out.append(ind + "%s:;" % st[1])
            elif k == 'nop':
                pass
            elif k == 'switch':
                out.append(ind + "switch (%s) {" % texts[st[1]])
                for vals, body in st[2]:
                    for v in vals:
                        out.append(ind + ("default:" if v == 'default' else "case %d:" % v))
                    out += self.render(body, texts, conds, ind + "    ")
                out.append(ind + "}")
        return out
