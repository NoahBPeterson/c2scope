"""vecrange.py: a vector's insertion of the elements [first, last), written as the library writes it (il2c_lift, /O2).

The third sibling of vecinsert.py: insert(position, first, last, tag). With room, the elements behind the position move up
in one of two ways and the new ones are copied into the gap; without, new storage is filled from the three parts. The
number of elements is what the function computes first. (With fewer elements behind the position than new ones, EASTL
copies the first of them backward; whichever function does it, and on which operands, is the code's.)
rewrite(text, ctx) returns the new unit or None; why(text) the reason.
"""
import os
import textre as re

import branchform
import degoto
import vecinsert
from vecinsert import No, add, atom, atoms, con, evaluate, flat, mul, one, strip, test, unwrapped

ON = os.environ.get("L2C_VECRANGE", "1") == "1"


class Range(vecinsert.Insert):
    """The parts of an insertion of a range."""

    def __init__(self, text):
        self.u = branchform.Unit(unwrapped(text))
        self.params = re.findall(r"\b(?:int|unsigned int) (a\d+)\b", self.u.sig)
        if len(self.params) not in (3, 4) or "self" not in self.u.sig:
            raise No("signature")
        self.pos, self.first, self.last = self.params[:3]
        out = evaluate(self.u)
        if any(x[0] == "ret" and x[1] != "return;" for x in flat(out)):
            raise No("returns a value")
        out = strip([x for x in out if x[0] != "store" or x[1][0] != "s"])
        ends = {atom(("p", self.first)), atom(("p", self.last))}
        if len(out) != 1 or out[0][0] != "if" or set(test(out[0][1])[1:]) != ends or test(out[0][1])[0] not in ("==", "!="):
            raise No("no test for an empty range")
        self.head(strip(out[0][2]) or strip(out[0][3]))

    def head(self, out):
        out = [x for x in out if x[0] != "store" or x[1][0] != "s"]
        if not out or out[0][0] != "if":
            raise No("no test for room")
        op, x, y = test(out[0][1])
        room, grow = strip(out[0][2]), strip(out[0][3])
        if op == "<":
            op, x, y, room, grow = "<=", y, x, grow, room
        q, n = vecinsert.quotient(y, 8), one(x)
        if op != "<=" or not q or q[2][:2] != ("m", 4) or not n or n[0] != "d" or (n[2], n[3]) != q[1] or \
                n[1] != add(atom(("p", self.last)), atom(("p", self.first)), -1) or strip(out[1:]):
            raise No("test for room")
        self.k, self.div = q[0], q[1]
        self.n, self.nv = "n", x
        self.room([x for x in room if x[0] != "store" or x[1][0] != "s"])
        self.grow(grow)
        if self.before or self.after:
            raise No("something beside the two ways")

    def others(self, left):
        self.val = None
        return True


class Write(vecinsert.Write):
    def known(self, d):
        self.t.names[self.p.nv] = "n"

    def copy(self, d):
        self.tmp = self.slot = None

    def made(self, x, rest, d):
        """The new elements copied into the new storage: the copy's iterator is where the rest goes."""
        if x[0] != "call" or x[2] or len(x[3]) not in (4, 5) or not self.is_slot(x[3][0]):
            return False
        args, (it, tag) = self.args(x)
        slot = one(x[3][0])[1]
        later = sorted({a for y in rest for a in atoms([y]) if a[0] == "s" and a[1] == slot and a[2] == 0 and a[-1] > x[5]}, key=repr)
        was = self.t.names.get(x[3][3])
        if not it or not later or not was or not was.startswith("r"):
            raise No("the range in the new storage")
        body = "il2c_it r; " + ("il2c_tag t; " if tag else "") + "%s(%s); return r.p;" % (x[1], ", ".join(["(int)&r", "p0", "p1", "p2"] + ["t"] * tag))
        f = self.helper("cr", x[1], 3, body, "int")
        self.add(d, "%s = %s(%s);" % (was, f, ", ".join(self.t.of(a) for a in args)))
        del self.t.names[x[3][3]]
        for a in later:
            self.t.names[atom(a)] = was
        return True

    def step(self, x, d):
        """(the end in the new storage is what the copy returned)"""

    def grow(self, d):
        super().grow(d)
        self.one_end()

    def unit(self):
        p = self.p
        self.tmp = None
        self.find_tags(p.arms[0] + p.arms[1] + p.rest)
        self.add(1, "if (%s != %s) {" % (p.first, p.last))
        self.add(2, "unsigned int n = (%s - %s) %s %d;" % ((p.last, p.first) + p.div))
        self.known(2)
        self.add(2, "if (n <= (unsigned int)((M(8) - M(4)) %s %d)) {" % p.div)
        self.room(3)
        self.add(2, "} else {")
        self.grow(3)
        self.add(2, "}")
        self.add(1, "}")
        return self.finish(p.u.head)


def why(text):
    try:
        Write(Range(text)).unit()
    except (No, degoto.Fail) as ex:
        return str(ex) or type(ex).__name__
    return None


def rewrite(text, ctx=None):
    if "+ 8) = " not in text or " self" not in text or not vecinsert.SHAPE.search(text) or len(text) > 60000:
        return None
    try:
        return vecinsert.bodies(Write(Range(text)).unit(), ctx)
    except (No, degoto.Fail):
        return None
