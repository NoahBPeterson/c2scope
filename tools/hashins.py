"""hashins.py: a hash table's insertion of a value, written as the library writes it (il2c_lift, /O2).

insert(value) of a table {buckets, number of buckets, number of elements, rehash policy} with chained nodes: hash the key,
look for it in its bucket, ask the policy whether the table must grow, make a node, grow, put the node in front, return
{node, bucket, inserted}. The hash (words of the key, or a string's characters), the comparison (words, a function, or a
search that is a call), the allocator, the element's copy, the members' places and the node's size are read from the code;
everything else must be the algorithm's. Values are vecinsert.Eval's. rewrite(text, ctx) returns the new unit or None.
"""
import os
import textre as re

import argref
import branchform
import degoto
import vecinsert
from vecinsert import No, add, atom, atoms, con, mul, one, strip, test, unwrapped

ON = os.environ.get("L2C_HASHINS", "1") == "1"
RET = re.compile(r"^return il2c_R\((.*)\);$")


def untimed(v):
    """v without the times of its loads"""
    if isinstance(v, tuple) and v and v[0] == "m" and len(v) == 3:
        return v[:2]
    if isinstance(v, tuple) and v and v[0] == "l" and len(v) == 4:
        return ("l", v[1], untimed(v[2]))
    if isinstance(v, tuple) and v and v[0] == "s" and len(v) == 5:
        return v[:4]
    if isinstance(v, tuple) and len(v) == 2 and isinstance(v[0], int) and isinstance(v[1], tuple):
        return (v[0], tuple(sorted(((untimed(a), f) for a, f in v[1]), key=repr)))
    return tuple(untimed(x) for x in v) if isinstance(v, tuple) else v


def plain(v):
    """v without casts of the whole of it"""
    while one(v) and one(v)[0] == "cast":
        v = one(v)[2]
    return v


def bare(s):
    """A line without the casts to int and the parentheses around one name."""
    s = s.replace("(unsigned int)", "").replace("(int)", "")
    for _ in range(4):
        s = re.sub(r"(?<!\w)\((\(?[\w&*]+\)?)\)", r"\1", s)
    return s


def packed(s):
    """A line of one operation without casts to int, parentheses and blanks."""
    return re.sub(r"[()\s]", "", s.replace("(unsigned int)", "").replace("(int)", "").replace("(char*)", ""))


class Walk(vecinsert.Walk):
    """Statements with the two loops of a lookup."""

    def __init__(self, ev, val):
        super().__init__(ev)
        self.val = val

    def node(self, n):
        ev = self.ev
        if n.kind == "ret":
            m = RET.match(n.text)
            self.out.append(("ret", tuple(ev.value(x) for x in vecinsert.split_top(m.group(1))) if m else (n.text,)))
            return None
        if n.kind == "if" and len(n.then) == 1 and n.then[0].kind == "do" or n.kind == "if" and n.then and n.then[0].kind == "do" and not n.els:
            if self.hash(n) or self.find(n):
                return None
        return super().node(n)

    def branch(self, n):
        w = self.val
        ev, k = self.ev, len(self.ev.calls)
        c = ev.value(n.cond)
        self.flush(k)
        env, ver, dirty, outs = dict(ev.env), dict(ev.ver), dict(ev.dirty), []
        for arm in (n.then, n.els or []):
            x = Walk(ev, w)
            ev.env, ev.ver, ev.dirty = dict(env), dict(ver), dict(dirty)
            x.run(arm)
            outs.append((x.out, ev.env, ev.ver))
        (o1, e1, v1), (o2, e2, v2) = outs
        self.out.append(("if", c, o1, o2))
        phi = vecinsert.phi
        ev.env = {x: phi(c, e1.get(x), e2.get(x)) for x in e1 if x in e2}
        ev.ver = {x: phi(c, v1[x], v2[x]) for x in v1 if x in v2 and v1[x] is not None and v2[x] is not None}

    def hash(self, n):
        """`if (c != 0) do { h = h * K ^ c; c = *++p; } while (c != 0);`, a string's hash: the body run on names."""
        ev, do = self.ev, n.then[0]
        c = re.match(r"^(\w+) != 0$", bare(n.cond))
        if len(n.then) != 1 or not c or bare(do.cond) != c.group(0) or any(x.kind != "stmt" for x in do.body):
            return False
        env, c = dict(ev.env), c.group(1)
        names = [v for v in env if any(x.text.startswith(v + " = ") for x in do.body)]
        for v in names:
            ev.env[v] = atom(("v", v))
        w = vecinsert.Walk(ev)
        w.run(do.body)
        now, ev.env = ev.env, env
        ch = plain(now.get(c, con(0)))
        ch = one(ch) or ("",)
        size = {"unsigned char": 1, "unsigned short": 2}.get(ch[1] if ch[0] == "l" else "")
        p = [v for v in names if size and ch[2] == add(atom(("v", v)), con(size)) == now[v]]
        if w.out or len(p) != 1 or p[0] == c:
            return False
        for h in names:
            a = one(now[h])
            if not a or a[:2] != ("o", "^") or atom(("v", c)) not in a[2:]:
                continue
            x = a[2] if a[3] == atom(("v", c)) else a[3]
            f = one(plain(env[c]))
            if x[0] or len(x[1]) != 1 or x[1][0][0] != ("v", h) or env[h][1] or not f or f[:3] != ("l", ch[1], env[p[0]]):
                return False
            seed, key = env[h][0], env[p[0]]
            for v in names:
                ev.env.pop(v, None)
            ev.env[h] = atom(("hash", key, ch[1], seed, x[1][0][1]))
            return True
        return False

    def find(self, n):
        """The walk along a bucket's chain, with the return of what it finds."""
        ev = self.ev
        c = re.match(r"^(\w+) != 0$", bare(n.cond))
        do = n.then[0]
        if not c or not c.group(1) in ev.env:
            return False
        p = c.group(1)
        at, node = ev.env[p], atom(("n",))
        ev.env[p] = node
        got = None
        if len(n.then) == 2 and n.then[1].kind == "if" and len(do.body) == 1 and do.body[0].kind == "stmt":
            # do { t = f(value, p); } while (t == 0 && (p = p->next, p != 0)); if (p != 0) return ..
            m = re.match(r"^(\w+)=(FUN_\w+?)(%s,%s);$" % (self.val, p), packed(do.body[0].text).replace(self.val + "," + p, self.val + "," + p, 1))
            w = re.match(r"^(.*?) && \(%s = (.*), %s != (?:\(int\))?0\)$" % (p, p), do.cond)
            r = n.then[1]
            if m and w and packed(w.group(1).replace("(unsigned char)", "")) == m.group(1) + "==0" and bare(r.cond) == p + " != 0" and not r.els:
                got = ("call", m.group(2)), self.next(w.group(2), node), r.then
        elif len(n.then) == 1 and bare(do.cond) == p + " != 0":
            body = do.body[:]
            while body and body[0].kind == "stmt":                              # (loads ahead of the test)
                self.stmt(body.pop(0).text)
            if len(body) == 1 and body[0].kind == "if" and body[0].els:
                q = body[0]
                m = re.match(r"^!\((.*)\)$", q.cond) or "&&" not in q.cond and "||" not in q.cond and re.match(r"^(.* != .*)$", q.cond)
                nx = q.then[0].text if len(q.then) == 1 and q.then[0].kind == "stmt" else ""
                w = re.match(r"^%s = (.*);$" % p, nx)
                if m and w:
                    got = ("words", self.words(m.group(1).replace(" != ", " == "), node)), self.next(w.group(1), node), q.els
        if not got or not got[0][1]:
            raise No("the search of a bucket")
        x = Walk(ev, self.val)
        x.run(got[2])
        if len(x.out) != 1 or x.out[0][0] != "ret":
            raise No("what a search returns")
        ev.env[p] = con(0)
        ev.at += got[0][0] == "call"
        self.out.append(("find", at, got[0], got[1], x.out[0][1]))
        return True

    def next(self, s, node):
        a = one(self.ev.value(s))
        if not a or a[0] != "l" or a[1] != "int" or one(add(a[2], con(a[2][0]), -1)) != ("n",):
            raise No("a node's next")
        return a[2][0]

    def words(self, s, node):
        """The offsets of the words that `a == p[0] && (t = b, (t == p[4] && ..))` compares."""
        ev, out = self.ev, []
        s = re.sub(r"\((t\d+) = ", r"(\1 =: ", s)
        t = s
        while True:
            m = re.search(r"\((t\d+) =: ", t)
            if not m:
                break
            d, j = 1, m.end()
            while d and not (d == 1 and t[j] == ","):
                d += (t[j] == "(") - (t[j] == ")")
                j += 1
                if j >= len(t):
                    raise No("a comparison")
            ev.env[m.group(1)] = ev.value(t[m.end():j])
            t = t[:m.start()] + "(" + t[j + 1:].lstrip()
        v = [ev.value(t)]
        while v:
            a = one(v.pop())
            if not a or a[0] != "o" or a[1] not in ("&&", "=="):
                raise No("a comparison")
            if a[1] == "&&":
                v += [a[3], a[2]]
                continue
            x, y = one(a[2]), one(a[3])
            if not x or not y or x[0] != "l" or y[0] != "l" or x[1] != "int" or y[1] != "int":
                raise No("what is compared")
            if one(add(x[2], con(x[2][0]), -1)) == ("n",):
                x, y = y, x
            o = y[2][0]
            if y[2] != add(node, con(o)) or x[2] != add(atom(("p", self.val)), con(o)):
                raise No("what is compared")
            out.append(o)
        return tuple(out)


class Table:
    """The parts of an insertion, read from what the function does."""

    def __init__(self, text):
        text = re.sub(r"\*\(int\*\)&\(?(t\d+)\)? = ", r"\1 = ", unwrapped(text))
        for m in re.findall(r"int\* (lq\d+) = (.*);", text):                      # (a member read through a pointer of its own)
            text = re.sub(r"\*%s\b" % m[0], lambda _m: "*(int*)(%s)" % m[1], re.sub(r"\n *int\* %s = .*;" % m[0], "", text))
        self.u = u = branchform.Unit(text)
        self.va = re.search(r"FUN_([0-9a-f]{8})\(", u.sig).group(1)
        ps = re.findall(r"\b(?:int|unsigned int) (a\d+)\b", u.sig)
        self.direct = " __fastcall " in u.sig and "self" in u.sig                 # (the result's address is the first parameter)
        if self.direct and len(ps) == 3:
            self.res, self.val = ps[0], ps[1]
        elif not self.direct and len(ps) == 2 and u.sig.startswith("il2c_R D_"):
            self.res, self.val = None, ps[0]
        else:
            raise No("signature")
        self.last = ps[-1]
        ev = vecinsert.Eval(ps)
        ev.env["this"] = ev.env["self"]
        w = Walk(ev, self.val)
        body = u.body
        while body and body[-1].kind == "ret" and body[-1].text in ("return;",):
            body = body[:-1]
        w.run(body)
        self.read(w.out)

    def member(self, v, what):
        a = one(v)
        if not a or a[0] != "m":
            raise No(what)
        return a[1]

    def read(self, out):
        me = atom(("p", "self"))
        out = [x for x in out if not (x[0] == "store" and x[1][0] == "s")]
        self.search = None
        if out and out[0][0] == "find":
            _f, at, self.eq, self.next, found = out.pop(0)
            if len(found) != 3 or found[0] != atom(("n",)) or plain(found[2]) != con(0):
                raise No("what a search returns")
        else:                                                           # the search is a call, and both ends store the result
            if len(out) < 3 or out[0][0] != "call" or not out[0][2] or out[0][2][1] != me or len(out[0][3]) != 3 or out[1][0] != "if" or \
                    out[-1] != ("ret", ("return (int)(%s);" % self.tail(out[-1]),)) or len(out) != 3 or not self.direct:
                raise No("no search")
            _c, f, this, (at, v, h), got, _t = out[0]
            op, x, y = test(out[1][1])
            none, some = (out[1][2], out[1][3]) if op == "==" else (out[1][3], out[1][2])
            if v != atom(("p", self.val)) or x != got or y != con(0) or op not in ("==", "!="):
                raise No("a search by call")
            self.search, self.eq, self.next = f, None, None
            found = self.result(some, len(some))
            if found[0] != got or found[2] != con(0):
                raise No("what a search returns")
            self.h = h
            out = none
        a = one(at)
        place = a[2] if a and a[0] == "l" and a[1] == "int" else None
        if place is None or found[1] != place or len(place[1]) != 2 or place[0]:
            raise No("a bucket's place")
        rem = [x for x, f in place[1] if f == 4 and x[0] == "o" and x[1] == "%"]
        arr = [x for x, f in place[1] if f == 1 and x[0] == "m"]
        if len(rem) != 1 or len(arr) != 1:
            raise No("a bucket's place")
        self.arr, self.count = arr[0][1], self.member(rem[0][3], "the number of buckets")
        if self.search and self.h != rem[0][2]:
            raise No("a search by call")
        self.h = rem[0][2]
        n0 = atom(rem[0])
        # the policy's answer
        if not out or out[0][0] != "call" or not out[0][2] or len(out[0][3]) != 4 or out[0][3][3] != con(1):
            raise No("no policy")
        _c, self.policy, this, args, _r, _t = out.pop(0)
        d = one(args[0])
        if not d or d[0] != "a" or this[1] != add(me, con(this[1][0])) or untimed(args[1]) != untimed(rem[0][3]):
            raise No("the policy's operands")
        self.once = args[1] == rem[0][3]                                  # (the number of buckets is one load)
        self.rule, self.size = this[1][0], self.member(args[2], "the number of elements")
        # the node
        self.made = self.free = None
        x = out[0] if out else ("",)
        if x[0] == "call" and x[2] and x[2][1] == me and x[3] == [atom(("p", self.val))]:                  # a member that makes one
            self.made, node = x[1], x[4]
            self.by = None
            out.pop(0)
        else:
            node = self.new(out)
        self.node = node
        # growing
        x = out.pop(0) if out else ("",)
        if x[0] != "if" or strip(x[3]):
            raise No("no growth")
        y, c = strip(x[2]), untimed(x[1])
        if len(y) != 1 or y[0][0] != "call" or not y[0][2] or y[0][2][1] != me or len(y[0][3]) != 1:
            raise No("no growth")
        new = one(y[0][3][0])
        op, l, r = test(x[1])
        l = one(l)
        while l and l[0] == "cast":
            l = one(l[2])
        if op != "!=" or r != con(0) and one(r) != ("cast", "unsigned char", con(0)) or not new or not l or l[:3] != ("s", d[1], 0) or new[:3] != ("s", d[1], 4):
            raise No("the policy's answer")
        self.grown, since = y[0][1], y[0][5]
        # the node put in front
        n1 = self.index(out, x[1], n0, new)
        got = self.result(out, 3) if self.direct else None
        if got is None:
            if len(out) != 4 or out[3][0] != "ret" or len(out[3][1]) != 3:
                raise No("what is returned")
            got = out[3][1]
        at = lambda t: add(atom(("m", self.arr)), mul(untimed(n1), 4))
        put, front, more = out[:3]
        k = self.next
        if k is None and put[0] == "store" and put[1][0] == "l":
            k = self.next = add(put[1][1], node, -1)[0]
        if put[0] != "store" or put[1] != ("l", add(node, con(k))) or untimed(put[3]) != atom(("l", "int", at(0))) or \
                front[0] != "store" or front[1][0] != "l" or untimed(front[1][1]) != at(0) or front[3] != node or \
                more[0] != "store" or more[1] != ("m", self.size) or untimed(more[3]) != add(atom(("m", self.size)), con(1)):
            raise No("a node put in front")
        if got[0] != node or untimed(got[1]) != at(0) or plain(got[2]) != con(1):
            raise No("what is returned")
        for v in (put[3], front[1][1], got[1]):
            if any(a[0] == "m" and a[1] == self.arr and a[2] <= since for a in atoms(v)):
                raise No("the buckets before the growth")
        self.key()

    def new(self, out):
        """A node allocated, filled from the value and given no next one, taken out of out."""
        x = out[0] if out else ("",)
        if x[0] == "if":                                                # from the list of free ones, else from the allocator
            op, a, z = test(x[1])
            some, none = (strip(x[2]), strip(x[3])) if op == "!=" else (strip(x[3]), strip(x[2]))
            m = one(a)
            if op not in ("==", "!=") or z != con(0) or not m or m[0] != "m" or len(some) != 1 or some[0][0] != "store" or some[0][1] != ("m", m[1]) or \
                    untimed(some[0][3]) != atom(("l", "int", untimed(a))) or len(none) != 1 or none[0][0] != "call":
                raise No("a list of free nodes")
            out.pop(0)
            self.free, x = m[1], none[0]
            node = None
        elif x[0] == "call":
            out.pop(0)
            node = x[4]
        else:
            raise No("no node")
        _c, self.alloc, self.by, self.args, _r, _t = x
        t = test(out[0][1]) if out and out[0][0] == "if" else ("",)
        if t[0] == "!=" and one(t[1]) and one(t[1])[0] == "phi" and self.free is not None:
            node = t[1]                                                  # (the two ways' value, as the code has it)
            if {one(node)[2], one(node)[3]} != {atom(("m", self.free, m[2])), x[4]}:
                raise No("a node's test")
        if t != ("!=", node, con(0)) or strip(out[0][3]):
            raise No("a node's test")
        self.elem = strip(out.pop(0)[2])
        x = out.pop(0) if out else ("",)
        k = x[1][1][0] if x[0] == "store" and x[1][0] == "l" else None
        if k is None or x[1][1] != add(node, con(k)) or x[3] != con(0) or self.next not in (None, k):
            raise No("a node's next")
        self.next = k
        return node

    def tail(self, x):
        m = re.match(r"^return \(int\)\(+(?:\(int\)\(?)?(\w+)\)+;$", x[1][0]) if x[0] == "ret" and isinstance(x[1][0], str) else None
        return m.group(1) if m else ""

    def result(self, out, at):
        """The three parts of the result stored through its address, taken out of out."""
        res, got = atom(("p", self.res)), {}
        for x in [x for x in out if x[0] == "store" and x[1][0] == "l"]:
            o = add(x[1][1], res, -1)
            if not o[1]:
                got[o[0]] = x[3]
                out.remove(x)
        if set(got) != {0, 4, 8}:
            raise No("what is returned")
        return got[0], got[4], plain(got[8])

    def index(self, out, c, n0, new):
        """The bucket the node goes to: the grown table's when it grew."""
        put = out[1][1][1] if len(out) > 2 and out[1][0] == "store" and out[1][1][0] == "l" else None
        phi = [a for a, f in put[1] if f == 4 and a[0] == "phi"] if put else []
        if len(phi) != 1 or phi[0][1] != c:
            raise No("the node's bucket")
        x = one(phi[0][2])
        if not x or x[:2] != ("o", "%") or x[2] != self.h or untimed(one(x[3])) != untimed(new) or phi[0][3] != n0:
            raise No("the node's bucket")
        return atom(phi[0])

    def key(self):
        """The hash of the key: ('words', offsets) xored, or ('text', offset, type, seed, factor)."""
        v, me = self.h, atom(("p", self.val))

        def word(v):
            a = one(v)
            if not a or a[0] != "l" or a[1] not in ("int", "unsigned int") or a[2] != add(me, con(a[2][0])):
                raise No("a hash")
            return a[2][0]
        a = one(v)
        if a and a[0] == "hash":
            self.hash = ("text", word(a[1])) + a[2:]
            return
        if len(v[1]) > 1 or v[1][0][1] != 1:                             # (a sum of words, each times a number)
            self.hash = ("sum", tuple(sorted((word(atom(a)), k) for a, k in v[1])), v[0])
            return
        todo, out = [v], []
        while todo:
            v = todo.pop(0)
            a = one(v)
            if a and a[0] == "o" and a[1] == "^":
                todo = [a[2], a[3]] + todo
            else:
                out.append(word(v))
        self.hash = ("words", tuple(out))


def nested(ctx, va):
    """Does the result hold an iterator object? The bucket's place is a temporary's word then, and cl adds it up in the
    register that held the object: `mov esi, [esi + 4]; add esi, eax`, where one constructor of all three takes eax."""
    if ctx is None:
        return False
    import callregs
    code, whole = callregs.body(ctx.img, va)
    s = "; ".join("%s %s" % (i.mnemonic, i.op_str) for _a, (i, _n, _f) in sorted(code.items()))
    return whole and bool(re.search(r"mov (e[sdb][ipx]), dword ptr \[\1 \+ \w+\]; add \1, e\w\w;", s))


class Write:
    def __init__(self, p, ctx=None):
        self.p = p
        self.ctx = ctx
        self.nested = nested(ctx, int(p.va, 16))
        self.t = vecinsert.Text(1)
        self.t.names[atom(("p", p.val))] = "o"
        self.t.names[p.node] = "p"

    def element(self):
        """(declarations, the statement that builds the element at p from o)"""
        p, did = self.p, self.p.elem
        o, at = atom(("p", p.val)), p.node
        n = p.next
        if len(did) == 1 and did[0][0] == "call" and did[0][1] == "memcpy" and did[0][3] == [at, o, con(n)]:
            return "struct il2c_el { int m[%d]; };\n" % (n // 4), "*(il2c_el*)p = *(il2c_el*)o;"
        words, out = [], []
        for x in did:
            if x[0] == "store" and x[1][0] == "l" and not x[4]:
                k = add(x[1][1], at, -1)
                a = one(x[3])
                if k[1] or not a or a[0] != "l" or not vecinsert.same_type(a[1], x[2]) or a[2] != add(o, k):
                    raise No("an element's copy")
                words.append((k[0], x[2]))
                out.append("*(%s*)(p + %d) = *(%s*)(o + %d);" % (x[2], k[0], x[2], k[0]))
            elif x[0] == "call" and x[2] and len(x[3]) == 1 and x[2][0].startswith("C_"):
                k = add(x[2][1], at, -1)
                if k[1] or x[3][0] != add(o, k):
                    raise No("an element's copy")
                out.append("((%s*)(p + %d))->%s(o + %d);" % (x[2][0], k[0], x[1], k[0]))
            else:
                raise No("an element's copy")
        if not out:
            raise No("an element's copy")
        if words == [(4 * i, "int") for i in range(len(did))] and len(words) * 4 == n or len(did) == 1 and words and words[0][0] == 0:
            ty = words[0][1]
            if ty.startswith("il2c_so"):
                return "", "*(%s*)p = *(%s*)o;" % (ty, ty)
            return "struct il2c_el { int m[%d]; };\n" % (n // 4), "*(il2c_el*)p = *(il2c_el*)o;" if n > 4 else "*(int*)p = *(int*)o;"
        return "", " ".join(out)

    def unit(self):
        p = self.p
        decl, make = self.element() if not p.made else ("", "")
        head = p.u.head
        va = p.va
        # the object, with the policy as a member that returns its answer
        m = re.search(r"(?m)^struct C_%s \{ void %s\(unsigned int, unsigned int, unsigned int, unsigned int\); \};\n" % (p.policy[4:], p.policy), head)
        if not m:
            raise No("the policy's declaration")
        head = head.replace(m.group(0), "")
        head = re.sub(r"(?m)^struct il2c_R \{.*\n|^struct D_%s \{.*\n" % va, "", head)
        out = [decl + "struct il2c_rq { bool b; unsigned int n; };",
               "struct C_%s { il2c_rq %s(unsigned int, unsigned int, unsigned int); };" % (p.policy[4:], p.policy),
               "struct il2c_I { int p; int b; __forceinline il2c_I(int p_, int b_) : p(p_), b(b_) {} };\n"
               "struct il2c_R { il2c_I a; bool i; __forceinline il2c_R(const il2c_I& a_, bool i_) : a(a_), i(i_) {} };" if self.nested else
               "struct il2c_R { int p; int b; bool i; __forceinline il2c_R(int p_, int b_, bool i_) : p(p_), b(b_), i(i_) {} };",
               "struct D_%s { il2c_R FUN_%s(int %s, int %s); };" % (va, va, p.val, p.last),
               "#define M(o) (*(int*)((char*)this + o))"]
        wide = p.hash == ("words", (0,)) and p.eq == ("words", (0, 4))              # (an integer of 64 bits, its low word hashed)
        if wide:
            out.append("static __forceinline unsigned int il2c_h(int o) { return (unsigned int)*(unsigned __int64*)o; }")
        elif p.hash[0] == "words":
            h = " ^ ".join("*(unsigned int*)(o + %d)" % x for x in p.hash[1])
            out.append("static __forceinline unsigned int il2c_h(int o) { return %s; }" % h)
        elif p.hash[0] == "sum":
            h = " + ".join("*(unsigned int*)(o + %d)" % x + (" * %d" % k if k != 1 else "") for x, k in p.hash[1])
            out.append("static __forceinline unsigned int il2c_h(int o) { return %s%s; }" % (h, " + %d" % p.hash[2] if p.hash[2] else ""))
        else:
            _t, off, ty, seed, k = p.hash
            out.append("static __forceinline unsigned int il2c_h(int o) { const %s* s = *(const %s**)(o + %d); unsigned int c, h = %du; "
                       "while ((c = *s++) != 0) h = (h * %d) ^ c; return h; }" % (ty, ty, off, seed & 0xffffffff, k))
        if p.eq:
            if wide:
                e = "*(unsigned __int64*)o == *(unsigned __int64*)p"
            elif p.eq[0] == "words":
                e = " && ".join("*(int*)(o + %d) == *(int*)(p + %d)" % (x, x) for x in p.eq[1])
            else:
                e = "%s(o, p)" % p.eq[1]
                head = re.sub(r"(?m)^(extern \"C\" )\w+( __cdecl %s\()" % p.eq[1], r"\1bool\2", head)
                import leafbody
                full = leafbody.reader(self.ctx.img, int(p.eq[1][4:], 16)) if self.ctx else None
                if full:                                                 # (cl saw that it writes nothing)
                    head = re.sub(r"(?m)^extern \"C\" bool __cdecl %s\(.*\n" % p.eq[1], "", head) + full
            out.append("static __forceinline bool il2c_eq(int o, int p) { return %s; }" % e)
            out.append("static __forceinline int il2c_find(int p, int o) { for (; p; p = *(int*)(p + %d)) if (il2c_eq(o, p)) return p; return 0; }" % p.next)
            find = "il2c_find(%s, a)"
        else:
            f = p.search
            find = "((C_%s*)this)->%s(%%s, a, h)" % (f[4:], f)
        if not p.made:
            out.append("static __forceinline void il2c_new(int p, int o) { if (p) { %s } }" % make)
        if p.made:
            node = "((C_%s*)this)->%s(a)" % (p.made[4:], p.made)
            head = re.sub(r"(?m)^(struct C_%s \{ )\w+ (%s\()" % (p.made[4:], p.made), r"\1int \2", head)
        else:
            mine = p.by or p.free is not None or any(a[0] == "m" for x in p.args for a in atoms(x))
            self.t.names[atom(("p", "self"))] = "(int)self" if mine else "(int)this"
            al = "%s(%s)" % (p.alloc, ", ".join(self.t.of(x) for x in p.args))
            if p.by:
                al = "((%s*)%s)->%s" % (p.by[0], self.t.wrap(self.t.of(p.by[1])), al)
            al = re.sub(r"\bM\((\d+)\)", r"*(int*)((char*)self + \1)", al)
            node = "il2c_node(%s)" % ("this, a" if mine else "a")
        ptr = not p.eq or p.eq[0] == "call"           # (what the bucket's place is outlives the call: a variable)
        cnt = "c" if p.once and ptr else "M(%d)" % p.count
        ret = "il2c_R(il2c_I(%s, %s), %s)" if self.nested else "il2c_R(%s, %s, %s)"
        body = ["il2c_R D_%s::FUN_%s(int %s, int %s)" % (va, va, p.val, p.last), "{",
                "    const int a = %s;" % p.val,
                "    const unsigned int h = il2c_h(a);",
                *["    const unsigned int c = M(%d);" % p.count] * (cnt == "c"),
                "    unsigned int n = h %% %s;" % (cnt if cnt == "c" else "(unsigned int)" + cnt),
                *["    int* const q = (int*)M(%d) + n;" % p.arr] * ptr,
                "    const int f = %s;" % (find % ("*q" if ptr else "((int*)M(%d))[n]" % p.arr)),
                "    if (f == 0) {",
                "        const il2c_rq r = ((C_%s*)((char*)this + %d))->%s(%s, M(%d), 1);" % (p.policy[4:], p.rule, p.policy, cnt, p.size),
                "        const int p = %s;" % node,
                "        if (r.b) {",
                "            n = h % r.n;",
                "            ((C_%s*)this)->%s(r.n);" % (p.grown[4:], p.grown),
                "        }",
                "        *(int*)(p + %d) = ((int*)M(%d))[n];" % (p.next, p.arr),
                "        ((int*)M(%d))[n] = p;" % p.arr,
                "        ++M(%d);" % p.size,
                "        return %s;" % (ret % ("p", "M(%d) + n * 4" % p.arr, "true")),
                "    }",
                "    return %s;" % (ret % ("f", "(int)q" if ptr else "M(%d) + n * 4" % p.arr, "false")),
                "}", ""]
        if not p.made:
            get = "const int p = (int)%s;" % al
            if p.free is not None:                                       # (an allocator that keeps the nodes it got back)
                m = "*(int*)((char*)self + %d)" % p.free
                rest = al[al.index("(") + 1:]
                first = rest[slice(*argref._split(rest)[0])]             # (the size is the parameter of `operator new`)
                if "self" in first:
                    out.append("static __forceinline int il2c_alloc(int z) { return (int)%s; }" % al.replace(first, "z", 1))
                    al = "il2c_alloc(%s)" % first
                out.append("static __forceinline int il2c_get(D_%s* self) { int p = %s; if (p) %s = *(int*)p; else p = (int)%s; return p; }" % (va, m, m, al))
                get = "const int p = il2c_get(self);"
            out.append("static __forceinline int il2c_node(%sint o) { %s il2c_new(p, o); *(int*)(p + %d) = 0; return p; }" %
                       ("D_%s* self, " % va if mine else "", get, p.next))
        return head.rstrip("\n") + "\n" + "\n".join(out) + "\n" + "\n".join(body)


def why(text):
    try:
        Write(Table(text)).unit()
    except (No, degoto.Fail) as ex:
        return str(ex) or type(ex).__name__
    return None


def rewrite(text, ctx=None):
    if " % " not in text or "il2c_R(" not in text and " + 8) = (unsigned char)" not in text or len(text) > 60000:
        return None
    try:
        return Write(Table(text), ctx).unit()
    except (No, degoto.Fail):
        return None
