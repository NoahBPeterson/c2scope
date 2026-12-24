"""vecone.py: a vector's insertion of one value (push_back's slow half), written as the library writes it (il2c_lift, /O2).

The sibling of vecinsert.py, on the same evaluation of the lifted tree. The algorithm: with room, the value's address
stepped by one element if the value stands behind the position, the last element constructed one place on, the rest
moved up, the value assigned; without, new storage of twice the size, the elements in front moved over, the value
constructed, the elements behind moved, the old storage freed.

What the function's own code gives: the element's size, how one is constructed and assigned (called, or written out:
then an inline function of the two addresses holds what the code does with them), the functions that move, how the old
storage is freed. The rest is the algorithm's. rewrite(text, ctx) returns the new unit or None; why(text) the reason.
"""
import os
import textre as re

import branchform
import degoto
import vecinsert
from vecinsert import No, add, atom, atoms, con, evaluate, flat, mem, mul, one, quotient, split_top, strip, test, unwrapped

ON = os.environ.get("L2C_VECONE", "1") == "1"
P, O = ("p", "p"), ("p", "o")                      # the two addresses an inline function of an element has


def about(x, near, k):
    """x with every address inside an element of k bytes at one of near [(value, atom)] as that atom and an offset."""
    if isinstance(x, list):
        return [about(y, near, k) for y in x]
    if not isinstance(x, tuple):
        return x
    if len(x) == 2 and isinstance(x[0], int) and isinstance(x[1], tuple):
        for v, a in near:
            d = add(x, v, -1)
            if not d[1] and 0 <= d[0] < k:
                return add(atom(a), d)
        out = con(x[0])
        for a, f in x[1]:
            out = add(out, atom(about(a, near, k)), f)
        return out
    return tuple(about(y, near, k) for y in x)


def leaves(v, on):
    """The value v takes where the conditions are as on says: on(op, x, y) -> bool"""
    a = one(v)
    if a and a[0] == "phi":
        return leaves(a[2] if on(*test(a[1])) else a[3], on)
    return v


class One(vecinsert.Insert):
    """The parts of an insertion of one value."""

    def __init__(self, text):
        self.u = branchform.Unit(unwrapped(text))
        self.params = re.findall(r"\b(?:int|unsigned int) (a\d+)\b", self.u.sig)
        if len(self.params) != 2 or "self" not in self.u.sig:
            raise No("signature")
        self.pos, self.val = self.params
        out = evaluate(self.u)
        if any(x[0] == "ret" and x[1] != "return;" for x in flat(out)):
            raise No("returns a value")
        out = [x for x in out if x[0] != "store" or x[1][0] != "s"]
        if not out or out[0][0] != "if" or strip(out[1:]):
            raise No("no test for room")
        op, x, y = test(out[0][1])
        room, grow = strip(out[0][2]), strip(out[0][3])
        if op == "==":
            room, grow = grow, room
        if op not in ("==", "!=") or not (mem(x, 4) and mem(y, 8) or mem(x, 8) and mem(y, 4)):
            raise No("test for room")
        self.grow(grow)
        self.room(room)

    def room(self, out):
        out = [x for x in out if x[0] != "store" or x[1][0] != "s"]
        k, pos = self.k, atom(("p", self.pos))
        last = out[-1] if out else ("",)
        if last[0] != "store" or last[1] != ("m", 4) or last[4] != "+" or last[3][0] != k:
            raise No("the end's step")
        at = [i for i, x in enumerate(out) if x[0] == "call" and self.is_back(x)]
        if len(at) != 1:
            raise No("no move up")
        self.first, self.back, self.put = out[:at[0]], out[at[0]], out[at[0] + 1:-1]
        # the value's address, one element on if it stands behind the position
        self.at = None
        val, moved = atom(("p", self.val)), add(atom(("p", self.val)), con(k))
        for a in sorted(atoms(self.put), key=lambda a: -len(repr(a))):
            if a[0] != "phi":
                continue
            seen = set()

            def on(behind, inside):
                def f(op, x, y):
                    if (op, x, y) == ("<=", pos, val):
                        seen.add(0)
                        return behind
                    if (op, x, y) == ("<", val, pos):
                        seen.add(0)
                        return not behind
                    if op == "<" and x == val and mem(y, 4):
                        seen.add(1)
                        return inside
                    if op == "<=" and y == val and mem(x, 4):
                        seen.add(1)
                        return not inside
                    raise No("a test of the value's place")
                return f
            try:
                got = [leaves(atom(a), on(b, i)) for b in (True, False) for i in (True, False)]
            except No:
                continue
            if got == [moved, val, val, val] and seen == {0, 1}:
                self.at = atom(a)
                break
        if not self.at:
            raise No("the value's place")

    def is_back(self, x):
        a = x[3]
        if len(a) != 3 or x[2]:
            return False
        if a[0] == atom(("p", self.pos)) and mem(a[2], 4) and add(a[1], a[2], -1) == con(-self.k):
            return True
        return (x[1] == "memmove" or x[1].startswith("import_")) and a[1] == atom(("p", self.pos))

    def grow(self, out):
        out = [x for x in out if x[0] != "store" or x[1][0] != "s"]
        out = [("if", x[1], [y for y in x[2] if y[0] != "store" or y[1][0] != "s"], [y for y in x[3] if y[0] != "store" or y[1][0] != "s"]) if x[0] == "if" else x
               for x in out]
        out = [x for x in out if x[0] != "if" or x[2] or x[3]]
        if not out or out[0][0] != "if":
            raise No("no allocation")
        op, ns, z = test(out[0][1])
        yes, no = out[0][2], out[0][3]
        if op == "==":
            yes, no = no, yes
        a = one(ns)
        if z != con(0) or op not in ("!=", "==") or no or len(yes) != 1 or yes[0][0] != "call" or yes[0][2] or not a or a[0] != "phi":
            raise No("allocation")
        op, x, y = test(a[1])
        if op == "<" and x == con(0):
            ps, twice, first = y, a[2], a[3]
        elif op in ("!=", "==") and y == con(0) or op == "<=" and y == con(0):
            ps, twice, first = (x,) + (a[2:4] if op == "!=" else a[:1:-1][:2])
        else:
            raise No("new size")
        q = quotient(ps, 4)
        if not q or q[2][:2] != ("m", 0) or twice != mul(ps, 2) or first != con(1):
            raise No("twice the size")
        self.k, self.div = q[0], q[1]
        if yes[0][3][0] != mul(ns, self.k):
            raise No("bytes allocated")
        self.ns, self.alloc = ns, yes[0]
        self.nd = [atom(("phi", out[0][1], yes[0][4], con(0))), atom(("phi", out[0][1], con(0), yes[0][4]))]
        self.rest = out[1:]


class Write(vecinsert.Write):
    def sizes(self, d):
        self.add(d, "unsigned int ns = ps > 0 ? 2 * ps : 1;")

    def step(self, x, d):
        """(the end in the new storage steps inside the call)"""

    def grow(self, d):
        super().grow(d)
        # one variable for the end in the new storage: `++end; end = move(.., end);`
        ls = [i for i, l in enumerate(self.lines) if re.match(r"^ +int r\d+ = ", l)]
        if len(ls) == 2:
            a, b = (re.match(r"^ +int (r\d+) = ", self.lines[i]).group(1) for i in ls)
            l = self.lines[ls[1]].replace("int %s = " % b, "%s = " % a)
            m = re.match(r"^( +)(.*), %s \+ (\d+)\);$" % a, l)
            if m:
                l = "%s%s += %s;\n%s%s, %s);" % (m.group(1), a, m.group(3), m.group(1), m.group(2), a)
            self.lines[ls[1]] = l
            self.lines[ls[1] + 1:] = [re.sub(r"\b%s\b" % b, a, l) for l in self.lines[ls[1] + 1:]]

    def members(self, out):
        """The effects on an element with what is done to one member under a test as an inline function of the two members
        (a pointer's assignment, which counts references), cl's own scope for its loads."""
        res = []
        for x in out:
            off = {a[2] if len(a) > 2 else a[1] for a in atoms([x]) if a[0] == "l"} if x[0] == "if" else ()
            at = {o[0] for o in off if len(o[1]) == 1 and o[1][0] in ((P, 1), (O, 1))}
            if x[0] == "if" and self.p.k > 4 and len(at) == 1 and {o[1][0][0] for o in off} == {P, O} and all(len(o[1]) == 1 for o in off):
                k = at.pop()
                near = [(add(atom(P), con(k)), P), (add(atom(O), con(k)), O)]
                res.append(("member", k, about([x], near, 4)))
            else:
                res.append(x)
        return res

    def element(self, out, near, d, null):
        """What the code does with an element at one address from one at another, as an inline function of the two."""
        args = [self.t.of(v) for v, _a in near]
        body = self.inline(about(out, near, self.p.k))
        name = "il2c_el%d" % (sum(" il2c_el" in h for h in self.helpers) + 1)
        self.helpers.append("static __forceinline void %s(int p, int o) { %s }" % (name, "if (p) { %s }" % body if null else body))
        self.add(d, "%s(%s);" % (name, ", ".join(args)))

    def inline(self, out):
        """The text of what is done with the element at p and the one at o."""
        names, lines = self.t.names, self.lines
        seen, self.t.seen = self.t.seen, []
        self.t.names, self.lines = {atom(P): "p", atom(O): "o"}, []
        runs = []
        for x in self.members(out):                      # (what stands between two members stays together: its loads are shared)
            if x[0] == "member" or not runs or runs[-1][0] == "member":
                runs.append(x if x[0] == "member" else [x])
            else:
                runs[-1].append(x)
        for x in runs:
            if x[0] == "member":
                keep, self.lines = self.lines, []
                self.effects(x[2], 0)
                body, self.lines = " ".join(l.strip() for l in self.lines), keep
                name = "il2c_as%d" % (sum(" il2c_as" in h for h in self.helpers) + 1)
                self.helpers.append("static __forceinline void %s(int p, int o) { %s }" % (name, body))
                self.add(0, "%s(p + %d, o + %d);" % (name, x[1], x[1]))
            else:
                self.effects(x, 0)
        body = " ".join(l.strip() for l in self.lines)
        self.t.names, self.lines, self.t.seen = names, lines, seen
        return body

    def construct(self, out, to, fr, d):
        """An element constructed at `to` from the one at `fr`."""
        if len(out) == 1 and out[0][0] == "new" and out[0][2] == to:
            x = out[0]
            if self.copies(x, fr) or self.built(x, fr):
                x = x[:3] + ([fr],) + x[4:]
            self.add(d, "(int)(new ((void*)%s) %s(%s));" % (self.t.wrap(self.t.of(to)), x[1], ", ".join(self.t.of(a) for a in x[3])))
            return True
        if len(out) == 1 and out[0][0] == "if":
            op, x, y = test(out[0][1])
            yes, no = out[0][2:]
            if op == "==":
                yes, no = no, yes
            if op in ("==", "!=") and x == to and y == con(0) and not strip(no):
                self.element(strip(yes), [(to, P), (fr, O)], d, True)
                return True
        return False

    def copies(self, x, fr):
        """`new (to) N(..)` whose inline constructor only calls the element's own copy constructor: N is given that one as
        its own, declared, so that cl makes the call (and reads the operand) where `new T(*from)` does."""
        m = re.search(r"    __forceinline %s\(([^)]*)\) \{\n((?:        int t\d+;\n)*)((?:        [^\n]*;\n)+?)    \}\n" % x[1], self.head)
        if not m:
            return False
        ls = [l.strip() for l in m.group(3).split("\n") if l.strip()]
        call = re.match(r"^\(\(C_\w+\*\)\(\(int\)this\)\)->FUN_\w+\((.*)\);$", ls[-1])
        if not call or len(split_top(call.group(1))) != 1:
            return False
        ev = vecinsert.Eval([p.split()[-1] for p in m.group(1).split(",") if p.strip()])
        ev.env["this"] = x[2]
        for p, v in zip([p.split()[-1] for p in m.group(1).split(",") if p.strip()], x[3]):
            ev.env[p] = v
        for l in ls[:-1]:
            a = vecinsert.ASG.match(l)
            if not a or a.group(2) or "FUN_" in l:
                return False
            ev.env[a.group(1)] = ev.value(a.group(3))
        if ev.value(call.group(1)) != fr:
            return False
        self.head = self.head[:m.start()] + "    %s(unsigned int);\n" % x[1] + self.head[m.end():]
        return True

    def built(self, x, fr):
        """`new (to) N(..)` whose inline constructor copies the element's members: written again as a constructor that is
        given the address of the element it copies."""
        m = re.search(r"    __forceinline %s\(([^)]*)\) \{\n(.*?)\n    \}\n" % x[1], self.head, re.S)
        if not m:
            return False
        ps = [p.split()[-1] for p in m.group(1).split(",") if p.strip()]
        u = branchform.Unit("void __cdecl FUN_00000000(int il2c_this)\n{\n%s\n}\n" % re.sub(r"(?m)^    ", "", m.group(2)).replace("(int)this", "il2c_this"))
        ev = vecinsert.Eval(["il2c_this"])
        ev.env["il2c_this"] = x[2]
        for p, v in zip(ps, x[3]):
            ev.env[p] = v
        w = vecinsert.Walk(ev)
        w.run(u.body)
        out = vecinsert.nest(w.out)
        if any(y[0] not in ("store", "call", "if") for y in flat(out)):
            return False
        body = self.inline(about(strip(out), [(x[2], P), (fr, O)], self.p.k))
        if re.search(r"\bM\(", body):
            return False
        self.head = self.head[:m.start()] + "    __forceinline %s(int o) { const int p = (int)this; %s }\n" % (x[1], body) + self.head[m.end():]
        return True

    def made(self, x, rest, d):
        to = x[2] if x[0] == "new" else test(x[1])[1] if x[0] == "if" else None
        if to is None or not self.t.names.get(to, "").startswith("r"):
            return False
        if not self.construct([x], to, atom(("p", self.p.val)), d):
            raise No("the value in the new storage")
        return True

    def unit(self):
        p, t = self.p, self.t
        self.tmp = self.slot = None
        self.head = p.u.head
        self.add(1, "if (M(4) != M(8)) {")
        self.add(2, "int v = %s;" % p.val)
        self.add(2, "if ((unsigned int)v >= (unsigned int)%s && (unsigned int)v < (unsigned int)M(4)) v += %d;" % (p.pos, p.k))
        end = next((a for a in sorted(atoms(p.first), key=repr) if a[:2] == ("m", 4)), None)
        if not end or not self.construct(p.first, atom(end), add(atom(end), con(-p.k)), 2):
            raise No("the last element's copy")
        for x in p.first:
            self.passed(x)
        p.end = next(a for a in sorted(atoms([p.back]), key=repr) if a[:2] == ("m", 4))
        if not self.moved(p.back, 2):
            if p.back[3][0] != atom(("p", p.pos)):
                raise No("the move up")
            self.call(p.back, 2)
        self.passed(p.back)
        if len(p.put) == 1 and p.put[0][0] == "call":
            t.names[p.at] = "v"
            self.call(p.put[0], 2)
        else:
            t.names[p.at] = "v"
            self.element(p.put, [(atom(("p", p.pos)), P), (p.at, O)], 2, False)
        self.add(2, "M(4) += %d;" % p.k)
        self.add(1, "} else {")
        self.grow(2)
        self.add(1, "}")
        return self.finish(self.head)


def why(text):
    try:
        Write(One(text)).unit()
    except (No, degoto.Fail) as ex:
        return str(ex) or type(ex).__name__
    return None


def rewrite(text, ctx=None):
    if "+ 8) = " not in text or " self" not in text or not vecinsert.SHAPE.search(text) or len(text) > 60000:
        return None
    try:
        return Write(One(text)).unit()
    except (No, degoto.Fail):
        return None
