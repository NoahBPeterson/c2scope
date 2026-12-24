"""vecinsert.py: a vector's insertion of n copies of a value, written as the library writes it (il2c_lift, /O2).

`insert(position, n, value)` of a vector {begin, end, capacity} is one algorithm in every C++ library: with room, a copy
of the value, the elements behind the position moved up in one of two ways, the gap filled; without, new storage of
twice the size or what is needed, the elements before and behind moved over, the old storage freed. cl inlines the
helpers it is made of (max, allocate, the copies that take an iterator tag by value) and the lift writes what came of
them: a dozen temporaries and loads whose order decides cl's registers. No rewrite of one statement gets that right; the
whole does. So the lifted tree is evaluated (Eval: every temporary as a sum of parameters, members and results), the
algorithm's parts are looked up in it (`Roles`), and the function is written again from them:

  what the function's own code gives    the element's size, the functions it calls and in which order they take their
                                        operands, whether a copy returns an iterator through a pointer or takes a tag, the
                                        copy and the end of the local value, how the old storage is freed
  what is the algorithm's               names, scopes, which member is read again and which is kept

rewrite(text) returns the new unit or None; why(text) says what was not understood (for a new kind of element).
"""
import os
import textre as re

import branchform
import degoto
from degoto import walk_nodes

ON = os.environ.get("L2C_VECINSERT", "1") == "1"


class No(Exception):
    pass


# ---- expressions --------------------------------------------------------------------------------------------------
# A value is a sum: (constant, ((atom, factor), ..)) with the atoms sorted. Atoms are tuples: ('p', name) a parameter,
# ('m', offset, version) a member of the object, ('s', name, offset, version) a slot of the frame, ('l', type, address,
# version) another load, ('r', n) the n-th call's result, ('d', value, op, k) a quotient, ('o', op, a, b) what is left,
# ('phi', condition, a, b), ('a', name, offset) an address in the frame, ('g', name).

TOK = re.compile(r"\s*(0x[0-9a-fA-F]+|\d+\.\d*f?|\d+u?|[A-Za-z_]\w*|->|<<=|>>=|<<|>>|<=|>=|==|!=|&&|\|\||\+\+|--|[-+*/%&|^~!<>=?:.,()\[\]])")
TYPES = {"int", "unsigned", "char", "short", "float", "double", "void", "volatile", "const", "bool", "signed"}


def tokens(s):
    out, i = [], 0
    while i < len(s):
        if s[i:].isspace():
            break
        m = TOK.match(s, i)
        if not m:
            raise No("token " + s[i:i + 20])
        out.append(m.group(1))
        i = m.end()
    return out


def con(k):
    return (k, ())


def atom(a):
    return (0, ((a, 1),))


def add(x, y, f=1):
    d = dict(x[1])
    for a, c in y[1]:
        d[a] = d.get(a, 0) + c * f
    return (x[0] + y[0] * f, tuple(sorted(((a, c) for a, c in d.items() if c), key=repr)))


def mul(x, k):
    return (x[0] * k, tuple((a, c * k) for a, c in x[1] if k))


IMPORT = re.compile(r"\(\((?:\w+ )+\(__\w+\*\)\([^()]*\)\)(?:\(?\*\(int\*\)(g_\w+)\)?|\(?(t\d+)\)?)\)\(")


def same_type(a, b):
    return a.replace("unsigned ", "") == b.replace("unsigned ", "")


class Eval:
    """Values of expressions, as the statements before them left the variables."""

    def __init__(self, params):
        self.env = {p: atom(("p", p)) for p in params}
        self.env["self"] = atom(("p", "self"))
        self.ver = {}
        self.n = 0
        self.at = 0
        self.calls = []
        self.quiet = set()              # the times of copies into the frame: no member changed then
        self.dirty = {}                 # a local whose address a call was given: when

    # -- reading
    def value(self, s):
        self.t, self.i = tokens(IMPORT.sub(lambda m: "import_%s(" % (m.group(1) or m.group(2)), s)), 0
        v = self.tern()
        if self.i != len(self.t):
            raise No("rest of " + s[:60])
        return v

    def peek(self, k=0):
        return self.t[self.i + k] if self.i + k < len(self.t) else ""

    def take(self, x=None):
        c = self.peek()
        if x is not None and c != x:
            raise No("%s, not %s" % (c, x))
        self.i += 1
        return c

    def tern(self):
        c = self.binary(0)
        if self.peek() == "?":
            self.take()
            a = self.tern()
            self.take(":")
            return phi(c, a, self.tern())
        return c

    LEVELS = (("||",), ("&&",), ("|",), ("^",), ("&",), ("==", "!="), ("<", ">", "<=", ">="), ("<<", ">>"), ("+", "-"), ("*", "/", "%"))

    def binary(self, n):
        if n == len(self.LEVELS):
            return self.unary()
        u = self.t[self.i:self.i + 3] == ["(", "unsigned", "int"]
        x = self.binary(n + 1)
        while self.peek() in self.LEVELS[n]:
            op = self.take()
            y = self.binary(n + 1)
            x = self.op(op, x, y, u)
        return x

    def op(self, op, x, y, u):
        if op == "+":
            return add(x, y)
        if op == "-":
            return add(x, y, -1)
        if op == "*" and not y[1]:
            return mul(x, y[0])
        if op == "*" and not x[1]:
            return mul(y, x[0])
        if op == "<<" and not y[1]:
            return mul(x, 1 << y[0])
        if op in ("/", ">>") and not y[1]:
            return atom(("d", x, op, y[0]))
        return atom(("o", op + ("u" if u and op in ("<", ">", "<=", ">=") else ""), x, y))

    def cast(self):
        """The cast at the cursor as (words, stars), or None."""
        if self.peek() != "(" or self.peek(1) not in TYPES and not (self.peek(1).startswith(("il2c_", "C_", "G")) and self.peek(2) == "*"):
            return None
        j, words = 1, []
        while self.peek(j) in TYPES or j == 1:
            words.append(self.peek(j))
            j += 1
        stars = 0
        while self.peek(j) == "*":
            stars += 1
            j += 1
        if self.peek(j) != ")":
            return None
        self.i += j + 1
        return [w for w in words if w not in ("volatile", "const")], stars

    def unary(self):
        c = self.cast()
        if c:
            v = self.unary()
            if c[0] in (["int"], ["unsigned", "int"], ["char"], ["void"], ["unsigned", "char"]) and (c[1] or c[0][-1] == "int"):
                self.last = c
                return v
            if c[1]:
                self.last = c
                return v
            a, ty = one(v), " ".join(c[0])
            if a and a[0] == "l" and same_type(a[1], ty) or a and a[0] == "cast" and same_type(a[1], ty):
                return v
            return atom(("cast", ty, v))
        t = self.peek()
        if t == "*":
            self.take()
            self.last = None
            v = self.unary()
            ty = self.last
            if not ty or ty[1] != 1:
                raise No("load of no type")
            self.last = None
            return self.load(v, " ".join(ty[0]))
        if t == "&":
            self.take()
            return self.address()
        if t == "-":
            self.take()
            return mul(self.unary(), -1)
        if t in ("!", "~"):
            self.take()
            return atom(("o", t, self.unary(), con(0)))
        return self.post()

    def address(self):
        n = 0
        while self.peek() == "(":
            self.take()
            n += 1
        name = self.take()
        off = 0
        while self.peek() in (".", "["):
            if self.take() == ".":
                name += "." + self.take()
            else:
                k = self.tern()
                if k[1]:
                    raise No("index")
                off += k[0] * 4
                self.take("]")
        for _ in range(n):
            self.take(")")
        if not re.match(r"[A-Za-z_]", name):
            raise No("address of " + name)
        self.last = None
        return atom(("a", name, 0)) if not off else (off, ((("a", name, 0), 1),))

    def post(self):
        t = self.take()
        if t == "(":
            v = self.tern()
            self.take(")")
        elif re.match(r"\d+\.", t):
            v = atom(("k", t))
        elif re.match(r"\d", t):
            v = con(int(t.rstrip("u"), 0))
        elif re.match(r"[A-Za-z_]", t):
            if self.peek() == "(":
                v = self.call(t, None)
            else:
                v = self.name(t)
        else:
            raise No("operand " + t)
        while self.peek() in ("->", "["):
            if self.peek() == "[":
                raise No("index")
            self.take()
            f = self.take()
            v = self.call(f, (" ".join(self.last[0]) if self.last else "", v))
        return v

    def name(self, t):
        if self.ver.get((t, 0)) is not None:
            return self.ver[t, 0]
        if t in self.dirty:
            return atom(("s", t, 0, "int", self.at))
        if t in self.env:
            return self.env[t]
        if t.startswith("g_") or t.startswith("FUN_"):
            return atom(("g", t))
        return self.load(atom(("a", t, 0)), "int")

    def call(self, f, this):
        self.take("(")
        args = []
        while self.peek() != ")":
            args.append(self.tern())
            if self.peek() == ",":
                self.take()
        self.take(")")
        if f in ("__min", "__max"):
            raise No(f)
        if f.startswith("import_t"):
            a = one(self.env.get(f[7:], con(0)))
            a = a and a[0] in "lm" and len(a) > 2 and a[0] == "l" and one(a[2])
            if not a or a[0] != "g":
                raise No("a call of a value")
            f = "import_" + a[1]
        self.n += 1
        r = atom(("r", self.n))
        self.calls.append((f, this, args, r, self.at))
        if into_frame(f, args):
            self.quiet.add(self.at)
        self.at += 1
        for v in args + ([this[1]] if this else []):
            a = one(v) if not v[0] else v[1][0][0] if len(v[1]) == 1 else None
            if a and a[0] == "a":
                self.dirty[a[1]] = self.at
                for k in [k for k in self.ver if k[0] == a[1]]:
                    del self.ver[k]
        return r

    # -- memory
    def place(self, p):
        """The kind of place the address p is: ('m', off) of the object, ('s', name, off) of the frame, ('l', p)."""
        if len(p[1]) == 1 and p[1][0][1] == 1:
            a = p[1][0][0]
            if a == ("p", "self"):
                return ("m", p[0])
            if a[0] == "a":
                return ("s", a[1], p[0])
        return ("l", p)

    def load(self, p, ty):
        q = self.place(p)
        if q[0] == "s":
            k = (q[1], q[2])
            if k in self.ver and self.ver[k] is not None and (
                    ty in ("int", "unsigned int") or one(self.ver[k]) and one(self.ver[k])[0] == "l" and same_type(one(self.ver[k])[1], ty)):
                return self.ver[k]
            if q[1] in self.env and q[2] == 0 and k not in self.ver and q[1] not in self.dirty:
                return self.env[q[1]]
            return atom(("s", q[1], q[2], ty, self.at))
        if q[0] == "m":
            t = self.at
            while t - 1 in self.quiet:
                t -= 1
            return atom(("m", q[1], t)) if ty in ("int", "unsigned int") else atom(("l", ty, p, self.at))
        return atom(("l", ty, p, self.at))

    def store(self, p, ty, v):
        q = self.place(p)
        if q[0] == "s":
            self.ver[q[1], q[2]] = v
        else:
            self.at += 1
        return q


def into_frame(f, args):
    """memcpy(&local, ..)"""
    a = args and len(args[0][1]) == 1 and args[0][1][0][0]
    return f in ("memcpy", "memmove", "memset") and bool(a) and a[0] == "a"


def phi(c, a, b):
    return a if a == b else atom(("phi", c, a, b))


def test(v):
    """A condition as (op, x, y) with > and >= turned round, `x` alone as x != 0."""
    if v[0] == 0 and len(v[1]) == 1 and v[1][0][1] == 1 and v[1][0][0][0] == "o":
        _o, op, x, y = v[1][0][0]
        u = op.endswith("u")
        op = op.rstrip("u")
        if op in (">", ">="):
            op, x, y = {">": "<", ">=": "<="}[op], y, x
        if op in ("<", "<=", "==", "!="):
            return op, x, y
        if op == "!":
            return "==", x, con(0)
    return "!=", v, con(0)


# ---- the statements -------------------------------------------------------------------------------------------------

ASG = re.compile(r"^([A-Za-z_][\w.]*) ([-+|&]?)= (.*);$")
STO = re.compile(r"^(\(?\*\((?:volatile )?((?:unsigned )?\w+)\*\).*?) ([-+]?)= (.*);$")
FILL = re.compile(r"^\{ (\w+)\* il2c_p = \(\w+\*\)(.*?); for \(unsigned int il2c_n = (.*?); il2c_n; --il2c_n, \+\+il2c_p\) \*il2c_p = (.*); \}$")


def twice(v, ty):
    """The value of which v is two side by side: (x | x << 16)"""
    a = one(v)
    if a and a[0] == "cast" and same_type(a[1], ty):
        v = a[2]
        a = one(v)
    if ty == "short" and a and a[0] == "o" and a[1] == "|":
        for x, y in ((a[2], a[3]), (a[3], a[2])):
            if mul(x, 1 << 16) == y:
                return x
    return v


LOCD = re.compile(r"^(?:unsigned )?(?:int|float|char|short|double) \*?\w+(?:\[\d+\])?;$")


class Walk:
    """Runs a list of statements: what they do besides setting temporaries, in order (self.out)."""

    def __init__(self, ev):
        self.ev = ev
        self.out = []

    def run(self, lst):
        i = 0
        while i < len(lst):
            if i + 2 < len(lst) and lst[i + 1].kind == "do" and self.flagged(*lst[i:i + 3]):
                i += 3
                continue
            self.node(lst[i])
            i += 1

    def flagged(self, set0, do, last):
        """`f = 0; do { if (a) { t = x; if (t == 0) break; } else t = 1; S; f = 1; break; } while (0); if (f == 0) Z`,
        which stands for a jump into the else of `if (t != 0) S else Z`."""
        m = re.match(r"^(il2c_f\d+) = 0;$", set0.text or "") if set0.kind == "stmt" else None
        if not m or do.cond.strip() not in ("0", "(0)") or last.kind != "if" or last.els or last.cond.strip("() ") != m.group(1) + " == 0" or len(do.body) < 3:
            return False
        one_, brk = do.body[-2:]
        first = do.body[0]
        if one_.kind != "stmt" or one_.text != m.group(1) + " = 1;" or not is_break(brk) or first.kind != "if":
            return False
        for a, b in ((first.then, first.els), (first.els, first.then)):
            t = a and b and a[-1].kind == "if" and not a[-1].els and len(a[-1].then) == 1 and is_break(a[-1].then[0]) and re.match(
                r"^(\w+) == (?:\(int\))?0$", a[-1].cond)
            if t:
                break
        else:
            return False
        rest = do.body[1:-2]
        if any(is_break(n) for l, _i, n, _p in walk_nodes(rest + (b or []))):
            return False
        self.node(degoto.N("if", cond=first.cond, then=[n for n in first.then if n is not a[-1]], els=[n for n in first.els if n is not a[-1]]))
        v = one(self.ev.env.get(t.group(1), con(0)))
        other = v and v[0] == "phi" and (v[3] if a is first.then else v[2])
        if not other or other[1] or not other[0]:
            raise No("a jump into an else")
        self.node(degoto.N("if", cond=t.group(1) + " != 0", then=rest, els=last.then))
        return True

    def node(self, n):
        ev = self.ev
        if n.kind == "stmt":
            return self.stmt(n.text)
        if n.kind == "if":
            return self.branch(n)
        if n.kind == "blk":
            if len(n.parts) != 1 or n.parts[0][0].strip() not in ("", "{"):
                raise No("a block " + n.parts[0][0])
            return self.run(n.parts[0][1])
        if n.kind == "ret":
            self.out.append(("ret", n.text))
            return
        if n.kind in ("do", "for", "while"):
            return self.loop(n)
        raise No("a " + n.kind)

    def loop(self, n):
        """A loop that fills or copies elements, as one effect; its pointers have gone all the way after it."""
        ev = self.ev
        head = []
        if n.kind == "for":
            parts = n.text.split(";")
            if len(parts) != 3:
                raise No("a for")
            if parts[0].strip():
                self.stmt(parts[0].strip() + ";")
            cond = parts[1]
            head = [degoto.N("stmt", text=x.strip() + ";") for x in split_top(parts[2])]
        else:
            cond = n.cond
        env, ver, dirty, out, at = dict(ev.env), dict(ev.ver), dict(ev.dirty), self.out, ev.at
        body = [x for x in n.body] + head
        names = [m.group(1) for x in body if x.kind == "stmt" for m in [ASG.match(x.text)] if m and not m.group(3).startswith("*(") or m and m.group(1) in cond]
        step = [v for v in dict.fromkeys(names) if v in env]
        for v in step:
            ev.env[v] = atom(("v", v))
        self.out = []
        if n.kind != "do":
            c = test(ev.value(cond))
        self.run(body)
        if n.kind == "do":
            by = {v: add(ev.env[v], atom(("v", v)), -1) for v in step}
            c = test(ev.value(cond))
            # the test sees the pointers after their step
            c = (c[0],) + tuple(shift(x, by) for x in c[1:])
        did, self.out = self.out, out
        by = {v: add(ev.env[v], atom(("v", v)), -1) for v in step}
        by = {v: k[0] for v, k in by.items() if not k[1] and k[0]}
        ev.env, ev.ver, ev.dirty = env, ver, dirty
        null = None
        if len(did) == 1 and did[0][0] == "if":
            op, x, y = test(did[0][1])
            if op != "!=" or y != con(0) or did[0][3]:
                raise No("a loop with a branch")
            null, did = x, did[0][2]
        if not did or any(x[0] != "store" or x[1][0] != "l" or x[4] for x in did):
            raise No("a loop that does more")
        stores, to = [], None
        for x in did:
            vs = [a for a, f in x[1][1][1] if a[0] == "v" and f == 1]
            if len(x[1][1][1]) != 1 or not vs or to not in (None, vs[0]):
                raise No("a loop's store")
            to = vs[0]
            stores.append((x[1][1][0], x[2], x[3]))
        stores = tuple(sorted(stores))
        if to[1] not in by or null is not None and null != atom(to):
            raise No("a loop's pointer")
        inside = {a for x in stores for a in atoms(x[2]) if a[0] == "v"}
        op, x, y = c
        k = by[to[1]]
        ev.at = at + 1
        if inside and len(inside) == 1 and inside != {to}:          # b[..] = a[..] while a != end
            fr = next(iter(inside))
            if op != "!=" or {x, y} != {atom(fr), y if x == atom(fr) else x} or by.get(fr[1]) != k:
                raise No("a loop's copy")
            end = y if x == atom(fr) else x
            for o, ty, v in stores:
                a = one(v)
                if not a or a[0] != "l" or a[2] != add(atom(fr), con(o)):
                    raise No("a loop's copy")
            first, dest = env[fr[1]], env[to[1]]
            self.out.append(("ucopy", first, end, dest, tuple((o, ty) for o, ty, _v in stores), null is not None, at))
            ev.env[fr[1]], ev.env[to[1]] = end, add(dest, add(end, first, -1))
        elif not inside and atom(to) in (x, y) and op == "!=":
            end = y if x == atom(to) else x
            self.out.append(("fill", env[to[1]], end, stores, null is not None, at))
            ev.env[to[1]] = end
        elif not inside:
            m = [v for v in by if by[v] == -1 and ((op, x, y) in (("<", con(0), atom(("v", v))), ("!=", atom(("v", v)), con(0)), ("!=", con(0), atom(("v", v)))))]
            if len(m) != 1:
                raise No("a loop's count")
            self.out.append(("filln", env[to[1]], env[m[0]], stores, null is not None, at))
            ev.env[to[1]] = add(env[to[1]], mul(env[m[0]], k))
            ev.env[m[0]] = con(0)
        else:
            raise No("a loop")
        for v in step:
            if v not in by and v in ev.env:
                del ev.env[v]

    def stmt(self, s):
        ev = self.ev
        if LOCD.match(s):
            return
        k = len(ev.calls)
        m = FILL.match(s)
        if m:
            ty = m.group(1)
            q, n, v = ev.value(m.group(2)), ev.value(m.group(3)), ev.value(m.group(4))
            self.out.append(("filln", q, n, ((0, ty, twice(v, ty)),), False, ev.at))
            ev.at += 1
            return
        m = STO.match(s)
        if m:
            lhs, ty, op, rhs = m.groups()
            v = ev.value(rhs)
            self.flush(k)
            while lhs.startswith("(") and degoto._pend(lhs, 0) == len(lhs) - 1:
                lhs = lhs[1:-1]
            p = self.target(lhs)
            if op:
                old = ev.load(p, ty)
                v = add(old, v, 1 if op == "+" else -1)
            q = ev.store(p, ty, v)
            self.out.append(("store", q, ty, v, op, ev.at - 1 if q[0] != "s" else ev.at))
            return
        m = ASG.match(s)
        if m and m.group(1) in ev.ver or m and not re.match(r"^(t|p?a|hv|x|vq|il2c_)", m.group(1)):
            v = ev.value(m.group(3))
            self.flush(k)
            if m.group(2):
                raise No("op= of a slot")
            q = ev.store(atom(("a", m.group(1), 0)), "int", v)
            self.out.append(("store", q, "int", v, "", ev.at))
            return
        if m:
            name, op, rhs = m.groups()
            v = ev.value(rhs)
            self.flush(k)
            if op:
                if op not in "+-" or name not in ev.env:
                    raise No("op= " + s[:40])
                v = add(ev.env[name], v, 1 if op == "+" else -1)
            ev.env[name] = v
            return
        m = re.match(r"^(?:int|float|unsigned int|char ?\*|int ?\*) ?(\w+) = (.*);$", s)
        if m:
            v = ev.value(m.group(2))
            self.flush(k)
            ev.env[m.group(1)] = v
            return
        m = re.match(r"^\(int\)\(new \(\(void\*\)\((.*)\)\) (N\d+_\w+)\((.*)\)\);$", s)
        if m:
            to, args = ev.value(m.group(1)), [ev.value(x) for x in split_top(m.group(3))]
            self.flush(k)
            self.out.append(("new", m.group(2), to, args, None, ev.at))
            ev.at += 1
            return
        m = re.match(r"^((G\d+)_\w+) (\w+)\((.*)\);$", s)
        if m:
            self.out.append(("object", m.group(1), m.group(3), ev.value(m.group(4)) if m.group(4) else None))
            return
        ev.value(s[:-1] if s.endswith(";") else s)
        self.flush(k)

    def target(self, lhs):
        """The address a store's left side `*(type*)address` names."""
        ev = self.ev
        ev.t, ev.i = tokens(lhs), 0
        ev.take("*")
        ev.last = None
        v = ev.unary()
        if ev.i != len(ev.t):
            raise No("target " + lhs[:40])
        return v

    def flush(self, k):
        for f, this, args, r, at in self.ev.calls[k:]:
            self.out.append(("call", f, this, args, r, at))

    def branch(self, n):
        ev = self.ev
        k = len(ev.calls)
        c = ev.value(n.cond)
        self.flush(k)
        env, ver, dirty = dict(ev.env), dict(ev.ver), dict(ev.dirty)
        outs = []
        for arm in (n.then, n.els or []):
            w = Walk(ev)
            ev.env, ev.ver, ev.dirty = dict(env), dict(ver), dict(dirty)
            w.run(arm)
            outs.append((w.out, ev.env, ev.ver, ev.dirty))
        (o1, e1, v1, d1), (o2, e2, v2, d2) = outs
        self.out.append(("if", c, o1, o2))
        done1, done2 = ends(o1), ends(o2)
        if not o2 and guards(test(c), o1) or not o1 and test(c)[0] == "==" and guards(("!=",) + test(c)[1:], o2):
            ev.env, ev.ver, ev.dirty = (e1, v1, d1) if o1 else (e2, v2, d2)       # (the loop's own test ahead of it)
            return
        if done1 and not done2:
            ev.env, ev.ver, ev.dirty = e2, v2, d2
        elif done2 and not done1:
            ev.env, ev.ver, ev.dirty = e1, v1, d1
        else:
            ev.dirty = dict(d1, **d2)
            ev.env = {x: phi(c, e1.get(x), e2.get(x)) for x in e1 if x in e2}
            ev.ver = {x: phi(c, v1[x], v2[x]) if v1.get(x) is not None and v2.get(x) is not None else None for x in set(v1) | set(v2)}


def is_break(n):
    return n.kind == "break" or n.kind == "stmt" and n.text == "break;"


def ends(out):
    """Does every way through the effects return?"""
    return bool(out) and (out[-1][0] == "ret" or out[-1][0] == "if" and ends(out[-1][2]) and ends(out[-1][3]))


def split_top(s):
    out, d, at = [], 0, 0
    for i, c in enumerate(s):
        d += (c == "(") - (c == ")")
        if c == "," and not d:
            out.append(s[at:i])
            at = i + 1
    return [x for x in out + [s[at:]] if x.strip()]


def shift(v, by):
    """v with the loop's variables as they are before their step"""
    out = v
    for a, f in v[1]:
        if a[0] == "v" and a[1] in by:
            out = add(out, by[a[1]], -f)
    return out


def nest(out):
    """`if (c) return; S` as `if (c) {} else S`: what is skipped stands in the arm that does it."""
    res = []
    for i, x in enumerate(out):
        if x[0] == "if":
            a, b = nest(x[2]), nest(x[3])
            da, db = ends(a), ends(b)
            if da != db and out[i + 1:]:
                rest = nest(out[i + 1:])
                res.append(("if", x[1], a, b + rest) if da else ("if", x[1], a + rest, b))
                return res
            if a or b:
                res.append(("if", x[1], a, b))
        else:
            res.append(x)
    return res


def evaluate(u):
    ps = re.findall(r"\b(?:int|unsigned int|float|char\*) (a\d+|self)\b", u.sig)
    ev = Eval([p for p in ps if p != "self"])
    w = Walk(ev)
    w.run(u.body)
    return nest(w.out)


# ---- the algorithm's parts, and the text ----------------------------------------------------------------------------

def one(v):
    """The atom v is, or None."""
    return v[1][0][0] if v[0] == 0 and len(v[1]) == 1 and v[1][0][1] == 1 else None


def mem(v, off):
    a = one(v)
    return bool(a) and a[0] == "m" and a[1] == off


def quotient(v, a_off):
    """(K, the atom's op, x) of v = (member a_off - x) / K, or None."""
    a = one(v)
    if not a or a[0] != "d" or a[1][0] or len(a[1][1]) != 2:
        return None
    k = a[3] if a[2] == "/" else 1 << a[3]
    pos = [x for x, c in a[1][1] if c == 1]
    neg = [x for x, c in a[1][1] if c == -1]
    if len(pos) != 1 or len(neg) != 1 or pos[0][:2] != ("m", a_off):
        return None
    return k, (a[2], a[3]), neg[0]


class Text:
    """Writes values with the names the parts have."""

    def __init__(self, k):
        self.k = k
        self.names = {}                 # value -> text
        self.own = ()                   # the locals that are in the text
        self.slot = self.whole = None   # the frame's place of the copy; its fields
        self.fields = {}
        self.seen = []                  # the times of the calls and stores the text already has

    def slots(self, name, off, ty):
        """The copy's field that stands at name + off, or None."""
        if self.slot and name == self.slot[0]:
            return self.whole if off == self.slot[1] and self.whole else self.fields.get(off - self.slot[1])

    def of(self, v, top=False):
        if v in self.names:
            return self.names[v]
        c, terms = v
        if not terms:
            return str(c)
        ks = {abs(f) for _a, f in terms}
        if len(terms) > 1 and not c and ks == {self.k} and self.k > 1:
            return "%s * %d" % (self.wrap(self.of((0, tuple((a, f // self.k) for a, f in terms)))), self.k)
        order = sorted(terms, key=lambda x: (x[1] < 0, abs(x[1]) != 1, x[0][0] == "p", repr(x)))
        # what a sum names already: nd + n * k
        for whole, name in self.names.items():
            if len(whole[1]) > 1 and len(terms) >= len(whole[1]) and set(whole[1]) <= set(terms):
                rest = add(v, whole, -1)
                return name if rest == con(0) else "%s + %s" % (name, self.of(rest))
        out = ""
        for a, f in order:
            t = self.atom(a)
            if abs(f) != 1:
                t = "%s * %d" % (t, abs(f))
            out += (" - " if f < 0 else " + ") + t if out else ("-" if f < 0 else "") + t
        if c:
            out += " %s %d" % ("-" if c < 0 else "+", abs(c))
        return out

    def wrap(self, t):
        return "(%s)" % t if re.search(r"[ ?]", t) else t

    def atom(self, a):
        if atom(a) in self.names:
            return self.names[atom(a)]
        if a[0] == "p":
            return a[1]
        if a[0] == "g":
            return "(int)" + a[1]
        if a[0] == "m":
            if any(a[2] <= t for t in self.seen):
                raise No("a member as it was before a call or store")
            return "M(%d)" % a[1]
        if a[0] == "a" and a[1] in self.own:
            return "(int)&" + a[1]
        if a[0] == "s" and a[1] in self.own and a[3] in ("int", "float"):
            return "*(%s*)((char*)&%s + %d)" % (a[3], a[1], a[2])
        if a[0] == "s" and self.slots(a[1], a[2], a[3]):
            return self.slots(a[1], a[2], a[3])
        if a[0] == "l" and a[1] in ("int", "unsigned int"):
            return "*(int*)(%s)" % self.of(a[2])
        if a[0] == "l" and (a[1] in NUMBER or a[1].startswith("il2c_so")):
            return "*(%s*)(%s)" % (a[1], self.of(a[2]))
        if a[0] == "cast" and a[1] in NUMBER and a[1] != "float":
            return "(%s)%s" % (a[1], self.wrap(self.of(a[2])))
        if a[0] == "o" and a[1] in ("==", "!=", "<", ">", "<=", ">=", "&", "|"):
            return "(%s %s %s)" % (self.wrap(self.of(a[2])), a[1], self.wrap(self.of(a[3])))
        raise No("no name for " + repr(a)[:80])


NUMBER = ("float", "short", "unsigned short", "char", "unsigned char")


def storable(ty, v):
    """May v be written as the value of a store of this type: is it one, or a number that is made one?"""
    a = one(v)
    kinds = {a[1] for a in atoms(v) if a[0] == "l"}
    if ty.startswith("il2c_so"):
        return bool(a) and a[0] == "l" and a[1] == ty
    if ty == "float":
        return bool(a) and a[0] == "l" and a[1] == "float"
    return "float" not in kinds and not any(k.startswith("il2c_so") for k in kinds)


WRAP = re.compile(r"(?m)^static __forceinline \w+ (il2c_w\w+)\(([^)]*)\) \{ (?:return (?:\(int\))?)?(FUN_\w+)\(([^)]*)\); \}\n")


def unwrapped(text):
    """The lift's inline functions that only pass their operands on, as the call."""
    for m in list(WRAP.finditer(text)):
        if [x.split()[-1] for x in m.group(2).split(",")] == [x.strip() for x in m.group(4).split(",")]:
            text = re.sub(r"\b%s\b" % m.group(1), m.group(3), text.replace(m.group(0), ""))
    return text


class Insert:
    """The parts of an insertion of n values, read from what the function does."""

    def __init__(self, text):
        text = unwrapped(text)
        self.u = branchform.Unit(text)
        out = evaluate(self.u)
        self.params = re.findall(r"\b(?:int|unsigned int) (a\d+)\b", self.u.sig)
        if len(self.params) != 3 or "self" not in self.u.sig:
            raise No("signature")
        if any(x[0] == "ret" and x[1] != "return;" for x in flat(out)):
            raise No("returns a value")
        self.head(out)

    def head(self, out):
        if not out or out[0][0] != "if":
            raise No("no test for room")
        op, x, y = test(out[0][1])
        room, grow, rest = out[0][2], out[0][3], out[1:]
        if op == "<":
            op, x, y, room, grow = "<=", y, x, grow, room
        q = quotient(y, 8)
        n = one(x)
        if op != "<=" or not q or not n or n[0] != "p" or q[2][:2] != ("m", 4):
            raise No("test for room")
        self.k, self.div = q[0], q[1]
        self.n, self.nv = n[1], x                    # (its name in the text, its value)
        if strip(rest):
            raise No("something after both")
        self.room(strip(room))
        self.grow(strip(grow))

    # -- with room
    def room(self, out):
        if out and out[0][0] == "if":
            op, x, y = test(out[0][1])
            nn = self.nv
            if (op, x, y) in (("<=", nn, con(0)), ("==", nn, con(0))) and not strip(out[0][2]):
                out = out[1:] or strip(out[0][3])
            elif (op, x, y) in (("<", con(0), nn), ("!=", nn, con(0))) and not strip(out[0][3]) and not out[1:]:
                out = strip(out[0][2])
        at = next((i for i, x in enumerate(out) if x[0] == "if" and self.is_extra(x[1])), None)
        if at is None:
            raise No("no test of the elements behind")
        self.before = out[:at]
        x = out[at]
        a, b, after = strip(x[2]), strip(x[3]), out[at + 1:]
        if self.turned:
            a, b = b, a
        after = strip(after)
        # what both arms end in was merged by cl: the operands differ by the arm
        while after and after[0][0] == "call" and any(y[:2] == ("phi", x[1]) for y in atoms(after[0])):
            a, b = a + [pick(after[0], x[1], not self.turned)], b + [pick(after[0], x[1], self.turned)]
            after = after[1:]
        self.arms, self.after = (a, b), after

    def is_extra(self, c):
        op, x, y = test(c)
        self.turned = op == "<="
        if self.turned:
            x, y = y, x
        q = quotient(y, 4)
        if op not in ("<", "<=") or x != self.nv or not q or q[0] != self.k or q[2][0] != "p":
            return False
        self.pos, self.extra, self.end = q[2][1], y, [a for a, f in one(y)[1][1] if f == 1][0]
        return self.others([p for p in self.params if p not in (self.n, self.pos)])

    def others(self, left):
        """What the remaining parameters are."""
        if len(left) != 1:
            return False
        self.val = left[0]
        return True

    # -- without
    def grow(self, out):
        self.sizes = None
        self.moves = []
        out = list(out)
        al = next((i for i, x in enumerate(out) if x[0] == "if" and any(y[0] == "call" for y in x[2] + x[3])), None)
        if al is None:
            raise No("no allocation")
        if any(x[0] == "call" or x[0] == "store" and x[1][0] != "s" for x in flat(out[:al])):
            raise No("something before the allocation")
        op, ns, z = test(out[al][1])
        call = [y for y in out[al][2] + out[al][3] if y[0] == "call"]
        if z != con(0) or op not in ("!=", "==") or len(call) != 1 or call[0][2] or call[0][3][0] != mul(ns, self.k):
            raise No("allocation")
        a = one(ns)
        if not a or a[0] != "phi":
            raise No("new size")
        op, x, y = test(a[1])
        got = {a[2], a[3]}
        if got != {x, y} or op not in ("<", "<="):
            raise No("the larger size")
        need = next((v for v in got if dict(v[1]).get(one(self.nv)) == 1), None)
        twice = next((v for v in got if v != need), None)
        g = one(twice) if twice else None
        if not need or not g or g[0] != "phi" or con(1) not in g[2:]:
            raise No("twice the size")
        self.prev = add(need, self.nv, -1)
        q = quotient(self.prev, 4)
        if not q or q[2][:2] != ("m", 0) or mul(self.prev, 2) not in g[2:]:
            raise No("the size before")
        self.ns, self.twice, self.alloc = ns, twice, call[0]
        self.nd = [atom(("phi", out[al][1], call[0][4], con(0))), atom(("phi", out[al][1], con(0), call[0][4]))]
        self.rest = [x for x in out[al + 1:] if not (x[0] == "store" and x[1][0] == "s")]


def pick(x, c, side):
    """x with every value that depends on the condition c as it is where c holds (side) or does not."""
    if isinstance(x, list):
        return [pick(y, c, side) for y in x]
    if not isinstance(x, tuple):
        return x
    if len(x) == 2 and isinstance(x[0], int) and isinstance(x[1], tuple):        # a sum
        out = con(x[0])
        for a, f in x[1]:
            v = pick(a[2 if side else 3], c, side) if a[:2] == ("phi", c) else atom(pick(a, c, side))
            out = add(out, v, f)
        return out
    return tuple(pick(y, c, side) for y in x)


def flat(out):
    for x in out:
        yield x
        if x[0] == "if":
            yield from flat(x[2])
            yield from flat(x[3])


LOOPS = ("fill", "filln", "ucopy")


def strip(out):
    """The effects without the returns at their ends (nest() has put what a return skips in the other arm), and without
    a test ahead of a loop that the loop makes itself."""
    res = []
    for x in out:
        if x[0] == "if":
            a, b = strip(x[2]), strip(x[3])
            op, p, q = test(x[1])
            if op in ("==", "<=") and not a:
                a, b, op = b, a, {"==": "!=", "<=": "<"}[op]
                p, q = (q, p) if op == "<" else (p, q)
            if not b and guards((op, p, q), a):
                res += a
            else:
                res.append(("if", x[1], strip(x[2]), strip(x[3])))
        elif x[0] != "ret":
            res.append(x)
    return res


def guards(c, out):
    """Is out one loop that does nothing where the condition c does not hold?"""
    if len(out) != 1:
        return False
    x, (op, p, q) = out[0], c
    if x[0] in ("fill", "ucopy"):
        return op == "!=" and {p, q} == {x[1], x[2]}
    n = x[2] if x[0] == "filln" else x[3][2] if x[0] == "call" and x[1] == "memset" and len(x[3]) == 3 else None
    return n is not None and (op == "!=" and {p, q} == {n, con(0)} or op == "<" and p == con(0) and q == n)


def when(x):
    """The time of an effect that changes memory, or None."""
    if x[0] in ("call", "new") or x[0] == "store" and x[1][0] != "s":
        return x[5]
    return x[-1] if x[0] in LOOPS else None


class Write:
    """The unit's text from the parts."""

    def __init__(self, p):
        self.p, self.decl, self.tags, self.lines, self.pre = p, [], {}, [], []
        self.t = Text(p.k)
        self.structs, self.helpers = [], []
        self.nk = 0
        self.vty = None                 # the type of the value's copy, where it is a number

    def add(self, d, s):
        self.lines.append("    " * d + s)

    # -- calls
    def args(self, x):
        """(the arguments that are values, the call as an inline function of them writes it or None): an iterator returned
        through a pointer and a tag nobody set belong to that function."""
        out, args, it, tag = [], list(x[3]), False, False
        for i, a in enumerate(args):
            w = one(a)
            if i == 0 and w and w[0] == "a" and w[1] != self.tmp and len(args) > 3:
                it = True
                continue
            if i == len(args) - 1 and x[1] in self.tags:
                if self.tags[x[1]] == len(args):
                    tag = True
                    continue
                if self.tags[x[1]] != len(args) + 1:
                    raise No("a tag in one call only")
                tag = True                                # (the lift saw nothing set for it in this call)
            out.append(a)
        return out, (it, tag)

    def find_tags(self, out):
        """The functions whose last argument is nothing the algorithm has a place for, in one of their calls: a slot nobody
        set, or the home of a parameter that is not meant there."""
        for x in flat(out):
            if x[0] != "call" or x[2] or len(x[3]) < 4 or x is self.p.alloc:
                continue
            w = one(x[3][-1])
            if x[1] in ("memcpy", "memmove", "memset"):
                continue
            if len(x[3]) == 5 and self.is_slot(x[3][0]) or len(x[3]) == 4 and self.is_copy(x[3][2]) and x[3][0] == atom(self.p.end):
                self.tags[x[1]] = len(x[3])              # (first, last, place, tag) and (place, n, value, tag)
            elif w and (w[0] == "s" or w[0] == "p" and self.tag_place(x, len(x[3]) - 1, w)):
                self.tags[x[1]] = max(len(x[3]), self.tags.get(x[1], 0))

    def helper(self, kind, f, n, body, ret):
        """The name of the inline function of n values with this body."""
        name = "il2c_%s_%s" % (kind, f[4:] if f.startswith("FUN_") else f)
        ps = ["p%d" % i for i in range(n)]
        s = "static __forceinline %s %s(%s) { %s }" % (ret, name, ", ".join("int " + x for x in ps), body)
        if s not in self.helpers:
            self.helpers.append(s)
        return name

    def is_slot(self, v):
        a = one(v)
        return bool(a) and a[0] == "a" and not self.is_copy(v)

    def is_copy(self, v):
        """Is v the address of the value's copy: the one that all the fills are given?"""
        a = one(v)
        return bool(a) and a[0] == "a" and len([x for x in self.p.arms[0] + self.p.arms[1] if x[0] == "call" and v in x[3][1:]]) > 1

    def tag_place(self, x, i, w):
        """Is the last argument, which reads as a parameter, one too many for what the call does?"""
        n = i - (one(x[3][0]) is not None and one(x[3][0])[0] == "a")
        return n == 3 and w[1] != self.p.val or n == 3 and x[3][i - 1] == atom(w)

    def call(self, x, d, ret=None):
        args, (it, tag) = self.args(x)
        f = x[1]
        if x[2]:
            f = "((%s*)%s)->%s" % (x[2][0], self.t.wrap(self.t.of(x[2][1])), f)
        elif it or tag:
            ps = ["p%d" % i for i in range(len(args))]
            inner = (["(int)&r"] if it else []) + ps + (["t"] if tag else [])
            body = ("il2c_it r; " if it else "") + ("il2c_tag t; " if tag else "") + "%s%s(%s);" % ("return " if ret else "", f, ", ".join(inner))
            f = self.helper("cp" if it else "fn", f, len(args), body, "int" if ret else "void")
        s = "%s(%s);" % (f, ", ".join(self.t.of(a) for a in args))
        self.add(d, "%s = %s" % (ret, s) if ret else s)

    def early(self, out):
        """{place in out: [atoms]}: loads of the frame or of memory whose value is used behind a call or store that comes
        after the load are kept in a local, made where the load stood."""
        at = [when(x) for x in flat(out) if when(x) is not None]
        uses, res = {}, {}
        for i, top in enumerate(out):
            for x in flat([top]):
                for a in atoms([y for y in x if not isinstance(y, list) or x[0] == "call"]):
                    if a[0] in "sl" and len(a) > 3 and atom(a) not in self.t.names:
                        uses.setdefault(a, []).append((i, x is top, when(x)))
        for a in sorted(uses, key=repr):
            t, u = a[-1], uses[a]
            last = max((h for _i, _t, h in u if h is not None), default=None)
            if (last is None or not any(t <= k < last for k in at)) and (a[0] == "s" or len(u) < 2):
                continue
            if len({i for i, _t, _h in u}) == 1 and not u[0][1]:
                continue                                     # (used inside one branch only: made there)
            i = next(i for i, x in enumerate(out) if any(when(y) is not None and when(y) >= t for y in flat([x])) or i == u[0][0])
            if a[0] == "l" and not any(top and (h is None or h >= t) for _i, top, h in u):
                raise No("a load under a condition")
            res.setdefault(i, []).append(a)
        return res

    def effects(self, out, d):
        keep = self.early(out)
        for i, x in enumerate(out):
            if i:
                self.passed(out[i - 1])
            for a in keep.get(i, ()):
                self.nk += 1
                self.add(d, "%s k%d = %s;" % (a[1] if a[0] == "l" and (a[1] in NUMBER or a[1].startswith("il2c_so")) else "float" if "float" in a[1:] else "int", self.nk, self.t.of(atom(a))))
                self.t.names[atom(a)] = "k%d" % self.nk
            if x[0] in LOOPS:
                self.loop(x, d)
            elif x[0] == "call" and x[1] in ("memcpy", "memmove") and x[3][2][1] and not (one(x[3][0]) or "a")[0] == "a" and not self.moved(x, d, True):
                self.move(x, d)
            elif x[0] == "call" and self.moved(x, d):
                pass
            elif x[0] == "call":
                self.call(x, d)
            elif x[0] == "store" and x[1][0] == "s" and x[1][1] not in self.t.own:
                continue                                 # (a value kept in the frame: read by what it is)
            elif x[0] == "store" and x[1][0] == "m":
                a = one(x[3])
                old = [t for t, f in x[3][1] if t[:2] == ("m", x[1][1]) and f == 1 and t != self.p.end]
                if x[4] == "+" and old:
                    self.add(d, "M(%d) += %s;" % (x[1][1], self.t.of(add(x[3], atom(old[-1]), -1))))
                elif x[4]:
                    raise No("how a member changes")
                else:
                    self.add(d, "M(%d) = %s;" % (x[1][1], self.t.of(x[3])))
            elif x[0] == "store":
                if x[1][0] == "s":                           # (a field of the copy beside its constructor)
                    lhs = "*(%s*)((char*)&%s + %d)" % (x[2], x[1][1], x[1][2])
                else:
                    lhs = "*(%s*)(%s)" % (x[2], self.t.of(x[1][1]))
                if x[2] not in ("int", "float", "unsigned int") and not storable(str(x[2]), x[3]):
                    raise No("a store of " + str(x[2]))
                if x[2] in ("int", "unsigned int") and any(a[0] == "l" and (a[1] == "float" or a[1].startswith("il2c_so")) and atom(a) not in self.t.names
                                                           for a in atoms(x[3])):
                    raise No("a store of " + str(x[2]))
                old = [t for t, f in x[3][1] if t[0] == "l" and f == 1 and t[2] == x[1][-1]]
                if x[4] and old:
                    v = add(x[3], atom(old[-1]), -1)
                    neg = all(f < 0 for _a, f in v[1]) and v[0] <= 0
                    self.add(d, "%s %s= %s;" % (lhs, "-" if neg else "+", self.t.of(mul(v, -1) if neg else v)))
                elif x[4]:
                    raise No("how a place changes")
                else:
                    self.add(d, "%s = %s;" % (lhs, self.t.of(x[3])))
            elif x[0] == "if":
                op, a, b = test(x[1])
                c = "%s %s %s" % (self.t.wrap(self.t.of(a)), op, self.t.wrap(self.t.of(b)))
                yes, no = strip(x[2]), strip(x[3])
                if not yes:
                    c, yes, no = degoto.negate(c), no, yes
                self.add(d, "if (%s) {" % c)
                seen = list(self.t.seen)
                self.effects(yes, d + 1)
                if no:
                    self.t.seen = seen
                    self.add(d, "} else {")
                    self.effects(no, d + 1)
                self.t.seen = seen
                self.add(d, "}")
            else:
                raise No("effect " + str(x[0]))

    def passed(self, x):
        """The text has the effect x: members read before it are not to be written as reads behind it."""
        self.t.seen += [when(y) for y in flat([x]) if when(y) is not None and not (y[0] == "call" and into_frame(y[1], y[3]))]

    # -- the value's copy
    def copy(self, d):
        p = self.p
        self.tmp = self.slot = None
        whole = next((x for x in p.before if x[0] == "call" and x[1] in ("memcpy", "memmove")), None)
        if whole and whole[3][1:] == [atom(("p", p.val)), con(p.k)] and one(whole[3][0]) and one(whole[3][0])[0] == "a":
            self.slot = self.tmp = one(whole[3][0])[1]
            self.structs.append("struct il2c_el { int x[%d]; };" % (p.k // 4))
            self.add(d, "il2c_el tmp = *(il2c_el*)%s;" % p.val)
            self.t.names[whole[3][0]] = "(int)&tmp"
            self.effects([x for x in p.before if x is not whole], d)
            return
        st = [x for x in p.before if x[0] == "store" and x[1][0] == "s"]
        used = {a[1] for x in flat(p.arms[0] + p.arms[1] + p.after) for a in atoms(x) if a[0] == "a"}
        if any(x[1][1] in used for x in st) or len({x[1][1] for x in st}) > 1:
            st = [x for x in st if x[1][1] in used]              # (the others: values kept in the frame)
        rest = [x for x in p.before if x[0] != "store" or x[1][0] != "s"]
        obj = [x for x in rest if x[0] == "object"]
        ctor = [x for x in rest if x[0] == "call" and x[2] and one(x[2][1]) and one(x[2][1])[0] == "a"]
        if st and ctor and one(ctor[0][2][1])[1] == st[0][1][1]:
            st, rest = [], p.before
        if obj:
            if len(obj) != 1 or len(rest) != 1 or st or obj[0][3] != atom(("p", p.val)):
                raise No("the copy's object")
            self.tmp = obj[0][2]
            self.t.own = {a[1] for x in flat(p.arms[0] + p.arms[1] + p.after) for a in atoms(x) if a[0] in "as" and str(a[1]).startswith(self.tmp + ".")}
            self.add(d, "%s %s(%s);" % (obj[0][1], obj[0][2], p.val))
            return
        if st:
            name = st[0][1][1]
            if any(x[1][1] != name for x in st):
                raise No("a copy in two places")
            fields = {}
            wide = {}
            for x in st:
                wide.update(split_copy(x, p.u.head))
            for x in [("store", ("s", name, o), None, v) for o, v in sorted(wide.items())]:
                a = one(x[3])
                if not a or a[0] != "l" or a[1] not in ("int", "float") + (("unsigned short", "unsigned char", "short", "char") if p.k < 4 else ()) or a[2] != add(atom(("p", p.val)), con(x[1][2] - st0(st))):
                    raise No("the copy of a field")
                fields[x[1][2] - st0(st)] = a[1]
            if sorted(fields) != list(range(0, p.k, 4)) or p.k < 4 and self.elem(fields) == "il2c_el":
                raise No("a copy of a part")
            self.tmp = self.slot = name
            if p.k <= 4:
                self.vty = fields[0]
                self.add(d, "%s tmp = *(%s*)%s;" % (fields[0], fields[0], p.val))
                self.t.whole = "tmp"
            elif any(y in p.before[:p.before.index(st[-1])] for y in rest):
                # each member's own copy, with what it does besides
                fs = sorted(fields.items())
                self.t.fields = {o: "tmp.f%d" % o for o in fields}
                self.t.slot = (name, st0(st))
                self.structs.append("struct il2c_el { %s };" % " ".join("%s f%d;" % (ty, o) for o, ty in fs))
                self.t.names[add(atom(("a", name, 0)), con(st0(st)))] = "(int)&tmp"
                self.add(d, "il2c_el tmp;")
                self.members(p.before, d)
                return
            else:
                fs = sorted(fields.items())
                own = ""
                if "float" in fields.values():       # (a copy constructor of its own: cl copies a plain one as dwords)
                    own = " __forceinline il2c_el(const il2c_el& o) : %s {}" % ", ".join("f%d(o.f%d)" % (o, o) for o, _ty in fs)
                self.structs.append("struct il2c_el { %s%s };" % (" ".join("%s f%d;" % (ty, o) for o, ty in fs), own))
                self.add(d, "il2c_el tmp = *(il2c_el*)%s;" % p.val)
                self.t.fields = {o: "tmp.f%d" % o for o in fields}
            self.t.slot = (name, st0(st))
            for x in [("store", ("s", name, o), None, v) for o, v in wide.items()]:
                self.t.names[x[3]] = self.t.slots(name, x[1][2], None)
            self.t.names[add(atom(("a", name, 0)), con(st0(st)))] = "(int)&tmp"
            self.effects(rest, d)
            return
        if ctor:
            self.tmp = one(ctor[0][2][1])[1]
            self.t.own = {self.tmp}
            m = next((l for l in p.u.decls + [n.text for _l, _i, n, _p in walk_nodes(p.u.body) if n.kind == "stmt"]
                      if re.search(r"\b%s(?:\[\d+\])?;" % self.tmp, l)), None)
            if not m:
                raise No("the copy's declaration")
            self.add(d, m.strip())
            self.effects(rest, d)
            return
        fields = {}
        for a in {a for x in flat(p.arms[0] + p.arms[1] + p.after) for a in atoms(x)}:
            if a[0] == "l":
                o = add(a[2], atom(("p", p.val)), -1)
                if not o[1]:
                    fields[o[0]] = a
        if not rest and fields:
            ty = self.elem({o: a[1] for o, a in fields.items()})
            self.vty = ty if ty != "il2c_el" else None
            self.add(d, "const %s tmp = *(%s*)%s;" % (ty, ty, p.val))
            for o, a in fields.items():
                self.t.names[atom(a)] = "tmp" if ty != "il2c_el" else "tmp.f%d" % o
            return
        raise No("no copy of the value")

    def members(self, out, d):
        """The copy's effects in their order, its members set one after another."""
        for x in out:
            if x[0] == "store" and x[1][0] == "s" and self.t.slots(x[1][1], x[1][2], None):
                f = self.t.slots(x[1][1], x[1][2], None)
                self.add(d, "%s = %s;" % (f, self.t.of(x[3]).replace("*(int*)", "*(%s*)" % x[2])))
                self.t.names[x[3]] = f
            else:
                self.effects([x], d)

    def room(self, d):
        p, t = self.p, self.t
        self.copy(d)
        dv = "%s %d" % p.div
        self.add(d, "unsigned int ex = (M(4) - %s) %s;" % (p.pos, dv))
        self.add(d, "int e = M(4);")
        t.names[p.extra], t.names[atom(p.end)] = "ex", "e"
        self.add(d, "if ((unsigned int)%s < ex) {" % p.n)
        seen = list(t.seen)
        self.effects(p.arms[0], d + 1)
        t.seen = seen
        self.add(d, "} else {")
        self.effects(p.arms[1], d + 1)
        self.add(d, "}")
        t.seen = seen
        for x in p.arms[0] + p.arms[1]:
            self.passed(x)
        self.effects(p.after, d)

    def grow(self, d):
        p, t = self.p, self.t
        t.names, t.fields, t.own, t.slot = {}, {}, (), None
        self.known(d)
        self.add(d, "unsigned int ps = (M(4) - M(0)) %s %d;" % p.div)
        self.sizes(d)
        t.names[p.ns] = "ns"
        self.storage(d, [t.of(a) for a in p.alloc[3][1:]])
        for v in p.nd:
            t.names[v] = "nd"
        self.tmp = self.slot = None
        stores, rest, x = [], list(p.rest), None
        t.seen = []
        while rest:
            if x:
                self.passed(x)
            x = rest.pop(0)
            if x[0] == "store":
                if x[1][0] != "m" or x[4]:
                    raise No("a store in the growth")
                stores.append(x)
                continue
            if x[0] in ("if", "new", "ptr") and not stores:
                if not self.made(x, rest, d):
                    self.freed(x, d)
                continue
            if x[0] in LOOPS and not stores:
                self.step(x, d)
                self.loop(x, d)
                continue
            if stores or x[0] != "call":
                raise No("order of the growth")
            if x[1] in ("memcpy", "memmove"):
                self.move(x, d)
                continue
            if self.made(x, rest, d):
                continue
            r = "r%d" % one(x[4])[1]
            if not any(one(x[4]) in atoms(y) for y in p.rest if y is not x):
                self.call(x, d)
                continue
            also = ""
            if len(x[3]) == 3 and not x[2]:
                ps = "p0, p1, p2"
                if rest and rest[0][0] == "call" and rest[0][3] == x[3] and not rest[0][2] and x[4] not in rest[0][3]:
                    y = rest.pop(0)
                    also = " %s(%s);" % (y[1], ps)
                body = "return %s(%s);" % (x[1], ps) if not also else "int r = %s(%s);%s return r;" % (x[1], ps, also)
                f = self.helper("mv", x[1], 3, body, "int")
                self.step(x, d)
                self.add(d, "int %s = %s(%s);" % (r, f, ", ".join(t.of(v) for v in x[3])))
            else:
                self.add(d, "int %s;" % r)
                self.call(x, d, r)
            t.names[x[4]] = r
        got = {x[1][1]: x[3] for x in stores}
        if set(got) != {0, 4, 8} or len(stores) != 3 or got[0] not in p.nd or got[8] != add(got[0], mul(p.ns, p.k)):
            raise No("the members at the end")
        self.add(d, "M(0) = nd;")
        self.add(d, "M(4) = %s;" % t.of(got[4]))
        self.add(d, "M(8) = nd + ns * %d;" % p.k)

    def known(self, d):
        """Names that hold in both halves."""

    def storage(self, d, args):
        """(the number of bytes is a variable of its own: with `ns * k` as the operand cl multiplies elsewhere)"""
        self.add(d, "int nd;")
        self.add(d, "if (ns != 0) {")
        self.add(d + 1, "const unsigned int nb = ns * %d;" % self.p.k)
        self.add(d + 1, "nd = %s(%s);" % (self.p.alloc[1], ", ".join(["nb"] + args)))
        self.add(d, "} else {")
        self.add(d + 1, "nd = 0;")
        self.add(d, "}")

    def sizes(self, d):
        self.add(d, "unsigned int g = ps > 0 ? 2 * ps : 1;")
        self.add(d, "unsigned int ns = g > ps + %s ? g : ps + %s;" % (self.p.n, self.p.n))

    def made(self, x, rest, d):
        """An element constructed in the new storage by itself (vecone)."""
        return False

    def one_end(self):
        """One variable for the end in the new storage: `++end; end = move(.., end);`"""
        ls = [i for i, l in enumerate(self.lines) if re.match(r"^ +int r\d+ = ", l)]
        if len(ls) == 2:
            a, b = (re.match(r"^ +int (r\d+) = ", self.lines[i]).group(1) for i in ls)
            l = self.lines[ls[1]].replace("int %s = " % b, "%s = " % a)
            m = re.match(r"^( +)(.*), %s \+ (\d+)\);$" % a, l)
            if m:
                l = "%s%s += %s;\n%s%s, %s);" % (m.group(1), a, m.group(3), m.group(1), m.group(2), a)
            self.lines[ls[1]] = l
            self.lines[ls[1] + 1:] = [re.sub(r"\b%s\b" % b, a, l) for l in self.lines[ls[1] + 1:]]

    def freed(self, x, d):
        """What is done with the old storage, as an inline function of its address."""
        was = {a for a in atoms([x[1], x[2], x[3]]) if a[0] == "m"}
        if len(was) != 1 or next(iter(was))[1] != 0:
            raise No("the old storage")
        a = atom(next(iter(was)))
        lines, self.lines = self.lines, []
        self.t.names[a] = "p"
        self.effects([x], 0)
        body, self.lines = " ".join(l.strip() for l in self.lines), lines
        del self.t.names[a]
        self.helpers.append("static __forceinline void il2c_free(int p) { %s }" % body)
        self.add(d, "il2c_free(M(0));")

    def elem(self, fields=None):
        """The element's type: a number of its size, or a structure of its fields {offset: type}."""
        k = self.p.k
        if fields is None or len(fields) == 1:
            ty = (fields or {}).get(0, {1: "char", 2: "short", 4: "int"}.get(k))
            if ty and {"char": 1, "short": 2, "int": 4, "float": 4}.get(ty.replace("unsigned ", "")) == k:
                return ty
        if fields is None:
            if any(s.startswith("struct il2c_el ") for s in self.structs):
                return "il2c_el"
            s, ty = "struct il2c_mv { char c[%d]; };" % k, "il2c_mv"
        else:
            if sorted(fields) != list(range(0, k, 4)):
                raise No("an element's fields")
            s, ty = "struct il2c_el { %s };" % " ".join("%s f%d;" % (t, o) for o, t in sorted(fields.items())), "il2c_el"
            if any(x.startswith("struct il2c_el ") for x in self.structs):
                return ty
        if s not in self.structs:
            self.structs.append(s)
        return ty

    def loop(self, x, d):
        kind, null = x[0], x[-2]
        ty = self.elem({s[0]: s[1] for s in x[4 if kind == "ucopy" else 3]})
        if kind != "ucopy" and self.vty:
            ty = self.vty                                # (cl fills with dwords what are floats)
        put = "*p = %s;" if not null else "if (p) *p = %s;"
        if kind == "ucopy":
            f = "il2c_ucopy"
            s = "static __forceinline int %s(int a, int b, int c) { %s* f = (%s*)a; %s* p = (%s*)c; for (; f != (%s*)b; ++f, ++p) %s return (int)p; }" % (
                f, ty, ty, ty, ty, ty, put % "*f")
            args = [self.t.of(v) for v in x[1:4]]
            if s not in self.helpers:
                self.helpers.append(s)
            r = "u%d" % x[-1]
            self.add(d, "int %s = %s(%s);" % (r, f, ", ".join(args)))
            self.t.names[add(x[3], add(x[2], x[1], -1))] = r
            return
        val = self.val(x[3], ty)
        if kind == "fill":
            s = "static __forceinline void il2c_fill(%s* p, %s* e, const %s& v) { for (; p != e; ++p) %s }" % (ty, ty, ty, put % "v")
            self.add(d, "il2c_fill((%s*)(%s), (%s*)(%s), %s);" % (ty, self.t.of(x[1]), ty, self.t.of(x[2]), val))
        else:
            s = "static __forceinline void il2c_filln(%s* p, unsigned int n, const %s& v) { %sfor (; n > 0; --n, ++p) %s }" % (
                ty, ty, "" if null else "const %s t = v; " % ty, put % ("v" if null else "t"))
            self.add(d, "il2c_filln((%s*)(%s), %s, %s);" % (ty, self.t.of(x[1]), self.t.of(x[2]), val))
        if s not in self.helpers:
            self.helpers.append(s)

    def val(self, stores, ty):
        """What is stored in every element: the copy, or the value the function was given."""
        vs = [self.t.names.get(v) for _o, _t, v in stores]
        if vs == ["tmp"] or all(vs) and vs == ["tmp.f%d" % o for o, _t, _v in stores]:
            return "tmp"
        for o, _t, v in stores:
            a = one(v)
            if not a or a[0] != "l" or a[2] != add(atom(("p", self.p.val)), con(o)):
                raise No("the value of a loop")
        return "*(%s*)%s" % (ty, self.p.val)

    def moved(self, x, d, ask=False):
        """`copy_backward(first, last, end)` of plain elements: memmove(end - (last - first), first, bytes)."""
        if x[2] or len(x[3]) != 3 or not (x[1].startswith("import_") or x[1] == "memmove"):
            return False
        to, fr, size = x[3]
        k = self.p.k
        n = mul(atom(("d", size) + self.p.div), k) if k > 1 else size
        end = add(to, n)
        if end != atom(self.p.end) or to == end:
            return False
        if ask:
            return True
        ty = self.elem()
        f = "((void (__cdecl*)(...))(*(int*)%s))" % x[1][7:] if x[1].startswith("import_") else x[1]
        s = "static __forceinline void il2c_back(int a, int b, int c) { %s((%s*)c - ((%s*)b - (%s*)a), a, (char*)b - (char*)a); }" % (f, ty, ty, ty)
        if s not in self.helpers:
            self.helpers.append(s)
        self.add(d, "il2c_back(%s, %s, %s);" % (self.t.of(fr), self.t.of(add(fr, size)), self.t.of(end)))
        return True

    def step(self, x, d):
        """`end += n;` in front of the call that takes the first copy's end and n elements on."""
        gap = self.gap()
        for v in x[3] if x[0] == "call" else x[1:4] if x[0] == "ucopy" else ():
            was = add(v, gap, -1)
            if v not in self.t.names and self.t.names.get(was, "")[:1] in ("r", "u") and self.t.names[was] != "ns":
                name = self.t.names.pop(was)
                self.add(d, "%s += %s;" % (name, self.t.of(gap)))
                self.t.names[v] = name

    def gap(self):
        return mul(self.p.nv, self.p.k)

    def move(self, x, d):
        """A copy of whole elements by memcpy: its result and as many elements on."""
        t, (to, fr, size) = self.t, x[3]
        r = "r%d" % one(x[4])[1]
        ty = "int" if self.p.k == 4 else self.elem()
        self.step(x, d)
        f = self.helper("mv", x[1], 3, "return (int)((%s*)%s((void*)p2, (const void*)p0, (unsigned int)p1 - (unsigned int)p0) + ((%s*)p1 - (%s*)p0));" % (ty, x[1], ty, ty), "int")
        self.add(d, "int %s = %s(%s, %s, %s);" % (r, f, t.of(fr), t.of(add(size, fr)), t.of(to)))
        t.names[add(x[4], size)] = r
        k = self.p.k
        t.names[add(x[4], mul(atom(("d", size) + self.p.div), k))] = r

    def own_end(self, head):
        """An object whose end the lift wrote without its tests, which stand empty behind the arms: `if (p) if (p[-1])` around
        what the destructor does."""
        conds, out = [], self.p.after
        while len(out) == 1 and out[0][0] == "if" and not (out[0][2] and out[0][3]):
            op, a, b = test(out[0][1])
            if not out[0][2]:
                op = {"==": "!=", "!=": "=="}.get(op) or No
            conds.append((op, a, b))
            out = out[0][2] or out[0][3]
            if not out:
                break
        if out or not conds or not self.tmp or "." not in str(sorted(self.t.own)) or any(c[0] is No for c in conds):
            return head
        m = re.search(r"~G0_\w+\(\) \{\n([^\n]*;)\n    \}", head)
        if not m:
            return head
        t = Text(self.p.k)
        t.own = self.t.own
        test_ = " && ".join("%s %s %s" % (t.wrap(t.of(a)), op, t.wrap(t.of(b))) for op, a, b in conds).replace(self.tmp + ".", "")
        self.p.after = []
        return head[:m.start(1)] + "        if (%s)\n    %s" % (test_, m.group(1)) + head[m.end(1):]

    def unit(self):
        p = self.p
        name = next((x[2] for x in p.before if x[0] == "object"), None)
        head = p.u.head
        if name and p.after:
            self.tmp, self.t.own = name, {a[1] for a in atoms([tuple(p.after)]) | {b for x in flat(p.after) for b in atoms(x)} if a[0] in "as" and str(a[1]).startswith(name + ".")}
            head = self.own_end(head)
        self.find_tags(p.before + p.arms[0] + p.arms[1] + p.after + p.rest)
        self.add(1, "if ((unsigned int)%s <= (unsigned int)((M(8) - M(4)) %s %d)) {" % ((p.n,) + p.div))
        self.add(2, "if ((unsigned int)%s > 0) {" % p.n)
        self.room(3)
        self.add(2, "}")
        self.add(1, "} else {")
        self.grow(2)
        self.add(1, "}")
        return self.finish(head)

    def finish(self, head):
        """The unit: the declarations with what the text needs, the function's lines."""
        p = self.p
        for f, n in self.tags.items():
            m = re.search(r"(?m)^((?:extern \"C\" )?)(\w+) (__\w+) %s\(\.\.\.\)([^;]*);\n" % f, head)
            if not m:
                raise No("declaration of " + f)
            head = head[:m.start()] + "%s %s %s(%s)%s;\n" % (m.group(2), m.group(3), f, ", ".join(["int"] * (n - 1) + ["il2c_tag"]), m.group(4)) + head[m.end():]
        pre = ""
        if self.tags:
            head = "struct il2c_tag {};\n" + head
        if any("il2c_it r;" in l for l in self.helpers):
            pre += "struct il2c_it { int p; il2c_it() {} };\n"
        pre += "".join(s + "\n" for s in self.structs + self.helpers)
        body = [re.sub(r"\bM\((\d+)\)", lambda m: "*(int*)((char*)self + %s)" % m.group(1), l) for l in self.lines]
        return head + pre + p.u.sig + "\n{\n" + "\n".join(body) + p.u.tail


def split_copy(x, head):
    """{offset: value} of the dwords a store into the frame sets: a structure's one by one."""
    a, off = one(x[3]), x[1][2]
    m = a and a[0] == "l" and re.search(r"struct %s \{ ((?:int \w+; )+)\}" % re.escape(a[1]), head)
    if not m:
        return {off: x[3]}
    return {off + 4 * i: atom(("l", "int", add(a[2], con(4 * i)), a[3])) for i in range(m.group(1).count(";"))}


def st0(st):
    return min(x[1][2] for x in st)


def atoms(x):
    """Every atom that stands anywhere in an effect or value."""
    out = set()

    def go(y):
        if isinstance(y, tuple):
            if y and isinstance(y[0], str) and not any(isinstance(z, list) for z in y):
                out.add(y)
            for z in y:
                go(z)
        elif isinstance(y, list):
            for z in y:
                go(z)
    go(x)
    return out


SHAPE = re.compile(r"= \(int\)\((t\d+) \+ \1\)|\* (?:\(int\))?2\)|<< (?:\(int\))?1\)")


def why(text):
    try:
        Write(Insert(text)).unit()
    except (No, degoto.Fail) as ex:
        return str(ex) or type(ex).__name__
    return None


def quiet(text, ctx):
    """The unit with the copy's destructor declared throw() where the function never writes its exception state back to
    `no object`: what cl leaves out when the destructor cannot throw."""
    m = re.search(r"~G0_\w+\(\) \{\n[^\n]*->(FUN_\w+)\(\);\n    \}", text)
    if ctx is None or not m:
        return text
    import callregs
    code, _whole = callregs.body(ctx.img, ctx.va)
    if any(re.match(r"^dword ptr \[e[bs]p[^\]]*\], 0xffffffff$", i.op_str) for i, _n, _f in code.values() if i.mnemonic == "mov"):
        return text
    return re.sub(r"(\b%s\(\))(; \};)" % m.group(1), r"\1 throw()\2", text, count=1)


LOOP = re.compile(
    r"mov (?P<d>\w+), dword ptr \[(?P<it>\w+)\];(?: mov dword ptr \[esp[^;]*;)* test (?P=d), (?P=d); je \w+; push (?P<s>\w+); call 0x(?P<f>\w+); "
    r"(?:mov (?P=s), dword ptr \[esp[^;]*; )?add dword ptr \[(?P=it)\], (?P<k>\w+); add (?P=s), (?P=k); (?:mov dword ptr \[esp[^;]*; )*"
    r"cmp (?P=s), dword ptr \[esp[^;]*; jne")


def constructs(img, va):
    """(the constructor, the element's size) of a function `it copy(first, last, place, tag)` that does nothing but construct
    each element from the one it copies, or None."""
    import callregs
    code, whole = callregs.body(img, va)
    if not whole or len(code) > 60:
        return None
    s = "; ".join("%s %s" % (i.mnemonic, i.op_str) for _a, (i, _n, _f) in sorted(code.items()))
    m = LOOP.search(s)
    if not m or s.count("call ") != 1:
        return None
    for i, _n, _f in code.values():                       # (nothing else is written)
        if i.mnemonic == "mov" and i.op_str.startswith("dword ptr") and not re.match(r"dword ptr (?:fs:|\[(?:esp|%s)[ \]])" % m.group("it"), i.op_str):
            return None
    return int(m.group("f"), 16), int(m.group("k"), 0)


def bodies(text, ctx):
    """The copy that returns its iterator through a pointer with its body, in a function with an exception frame: cl gives
    the result's slot to other values only where it sees that the copy does not keep the slot's address."""
    if ctx is None or "~G0_" not in text:
        return text
    for f in sorted(set(re.findall(r"il2c_it r; il2c_tag t; FUN_([0-9a-f]{8})\(\(int\)&r", text))):
        got = constructs(ctx.img, int(f, 16))
        m = re.search(r"(?m)^(?:extern \"C\" )?void __cdecl FUN_%s\(int, int, int, int, il2c_tag\)[^\n]*;\n" % f, text)
        if not got or not m:
            continue
        c, k = "%08x" % got[0], got[1]
        decl = "struct C_%s { void FUN_%s(unsigned int); };\n" % (c, c)
        body = ("__declspec(noinline) void __cdecl FUN_%s(il2c_it* r, int a, int b, int c, il2c_tag) "
                "{ r->p = c; for (; a != b; a += %d, r->p += %d) if (r->p) ((C_%s*)r->p)->FUN_%s(a); }\n") % (f, k, k, c, c)
        if re.search(r"\bstruct C_%s \{" % c, text):
            if not re.search(r"struct C_%s \{ \w+ FUN_%s\(unsigned int\)" % (c, c), text):
                continue
            decl = ""
        text = text[:m.start()] + text[m.end():]
        at = text.index("static __forceinline")
        text = text[:at] + decl + body + text[at:]
        text = text.replace("FUN_%s((int)&r" % f, "FUN_%s(&r" % f)
    return text


def rewrite(text, ctx=None):
    if "+ 8) = " not in text or " self" not in text or not SHAPE.search(text) or len(text) > 60000:
        return None
    try:
        return bodies(quiet(Write(Insert(text)).unit(), ctx), ctx)
    except (No, degoto.Fail):
        return None
