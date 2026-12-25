"""branchform.py: source shapes of branches and joins that c2 merges or splits, put back in a lifted unit's text
(il2c_lift.unit's last variants; docs/codegen.md "Branches and joins in lifted code").

The lift follows the machine's blocks. c2 made those from other blocks: it moved the common start of two arms ahead of
the branch, merged their common ends, sent a constant arm past the test that follows it, and turned `while` around.
Each rule below undoes one of these on the goto-free text, as a tree of statements (degoto's):

  headdup   `t = f(); if (c) g(t); else h(t);`            the call written in both arms (inline getters: 01075810)
  nullarm   `if (p) { t = init(p); if (t) S } else t = 0;`  `t = p ? init(p) : 0; if (t) S` (0058a950: new's null arm)
  unrotate  `if (c) { while (d) { B; if (!c) break; } }`   `while (c) { if (!d) break; B }` (00e4ac90)
  retexpr   `if (a) { if (b) return 1; } return 0;`        `return a && b;` in a bool function, flags as bools (00c24560)
  cmpcalls  `u = f(); t = g(); if (t != u)`                `if (g() != f())` (00cfee00)
  keepadd   `t = p + 4;` after which p is not used          `p = p + 4;` (008e3230, 0074eb70: `add ebx, 4`, not a lea)
  zerosplit c2's one register of 0 as the constant in what reads it, and the counter that lives on in it set at its loop
  swbreak   a switch's returns as breaks to one after it; storeorder: stores in the order of their values (009e67c0)
  switchzero `if (x != 0) switch (x - 1) ..`, S after it: one switch, S in each case (007e06b0)
  retflip   the last return's constant the other one, the arms turned round (0100fb00)
  nullsplit `if (p) { S; m = p; R(m) } else m = 0;`          R under its own `if (m)` after (00ada110)
  calldup   a call after both arms on what each set         in each arm (0096bb80)
  retvar    `return 99; .. return 0;`                       one result variable, 0 from the start (00863f90, 00c4f460)
  slotscope a slot passed by address to call after call     declared in a block per use (00c008c0)
  slotblock the frame's slots                             in one block that ends at their last use (01045190, 00e893a0)
  earlyret  `if (a) { if (b) { .. } } return K;`            if (!a) return K; if (!b) return K; .. (00e22550)
  reread    a member kept in a variable                     read again at each use (007f3b70, 00e22550)
  sentinel  an arm that returns while the others set v      v = 0 there, `if (v == 0) return` after (00ebfd50)
  join      arrays of the frame that touch                  one array (00e9a470, 00764430)
  flagchar, paramslot, retarm                               a flag read as a byte; a byte in a parameter's home;
            `if (c) return e; return p;`
  ldswap    two loads after one another                     the other first (00ba30c0, 00e6a250)
  sparam    a parameter only passed on                      an object of one dword (00f09120)
  unreduce  `n = (K - q) + c` beside a stepped `c`          the pointer itself steps: `for (; 1 < p - q; --p)`
  accum     `n = (v + e) - 2;`                              `v += e; ..; v -= 2;` (0085bb90)
  callargs  `a = f(); b = g(); h(b, a);`                    h(g(), f()) (00fe7d70, 00a51cf0)
  signbit, bitfield, bytelocal, bytesof, partint, u64       how a flag, a field, a byte, a bool in an int, a 64-bit
            count were declared (00a51cf0, 00874c00, 00863f90, 00814b80, 01045190)
  altaddr   one place read twice in a row                   the first through the address's own definition (00a80b80)
  postinc   `t = e; n = e + 12; end = n;`                   `t = end++;` through a pointer to 12 bytes (00c44940)
  retlast   a void function whose last call's result is in eax at every return: it returns it (00c8b1b0)

Every function takes the unit's text and returns a new text, or None when it changes nothing.
"""
import collections, copy, os
import textre as re

import degoto
import textmemo
from degoto import N, children, walk_nodes, falls, negate
from whileloop import _norm

CALL = re.compile(r"\bFUN_[0-9a-f]{8}\(|->s\d+\(|->f\d*\(|\b_Interlocked|\bmem(?:cpy|set|move)\(|\)\)\(|__asm|\bnew\b|\bdelete\b")
ASG = re.compile(r"^(t\d+) = (.*);$")
VAR = re.compile(r"\bt\d+\b")
_DECLT = re.compile(r"^\s+[\w ]+ (t\d+);$")
CAST = r"(?:unsigned int|unsigned char|unsigned short|int|char|short|bool)"


@textmemo.memo
def core(e):
    """e without its outer casts and parentheses."""
    e = e.strip()
    while True:
        x = re.sub(r"^\(%s\)(?=[\w(*&-])" % CAST, "", e).strip()
        if x.startswith("("):
            try:
                if degoto._pend(x, 0) == len(x) - 1:
                    x = x[1:-1].strip()
            except degoto.Fail:
                return e
        if x == e:
            return e
        e = x


_READ = textmemo.table()          # text -> what Unit reads of it, or its Fail


class Unit:
    """The lifted function's body as a tree, its declarations apart."""

    def __init__(self, text):
        got = self.read(text)
        self.head, self.sig, self.tail = got[:3]           # (every rule changes a tree of its own)
        self.decls, self.body = list(got[3]), degoto.fresh(got[4])
        degoto.floats(self.decls, self.sig)

    @classmethod
    def read(cls, text):
        """What there is of the text, kept: (head, signature, tail, declarations, body); not to be changed."""
        got = _READ.get(text)
        if got is None:
            try:
                got = cls._read(text)
            except degoto.Fail as ex:
                got = ex
            if len(_READ) >= 64:                   # (large; a text's rules run one after another)
                _READ.clear()
            _READ[text] = got
        if isinstance(got, degoto.Fail):
            raise got.with_traceback(None)
        return got

    @staticmethod
    def _read(text):
        m = None
        for m in re.finditer(r"(?m)^(?P<sig>[^\n;]*\bFUN_[0-9a-f]{8}\([^;\n]*\))\n\{\n", text):
            pass
        if not m:
            raise degoto.Fail("no function")
        e = text.find("\n}", m.end() - 1)
        if e < 0:
            raise degoto.Fail("no end")
        decls, rest = degoto._decls_split(text[m.end():e].split("\n"))
        body = degoto.parse(rest)
        if any(n.kind in ("label", "goto", "swgoto") for _l, _i, n, _p in walk_nodes(body)):
            raise degoto.Fail("gotos")
        return text[:m.start()], m.group("sig"), text[e:], decls, body

    def text(self):
        out = "\n".join(degoto.emit(self.body))
        used = set(VAR.findall(out))
        decls = [d for d in self.decls if not (m := _DECLT.match(d)) or m.group(1) in used]
        return self.head + self.sig + "\n{\n" + "\n".join(decls + [out]) + self.tail

    def type(self, t):
        for d in self.decls:
            m = re.match(r"^\s+([\w ]+) %s;$" % t, d)
            if m:
                return m.group(1)

    def ret(self):
        m = re.match(r"^(?:extern \"C\" )?(.*?) ?__\w+ ", self.sig)
        return m.group(1) if m else None

    def flat(self):
        """[(position, text, node, path)] of every text a variable can stand in, in the order of the text."""
        out = []

        def go(lst, path):
            for n in lst:
                if n.kind in ("stmt", "ret"):
                    out.append((len(out), n.text, n, path))
                elif n.kind == "do":
                    go(n.body, path + (n,))
                    out.append((len(out), n.cond, n, path + (n,)))
                elif n.kind == "for":
                    out.append((len(out), n.text, n, path + (n,)))
                    go(n.body, path + (n,))
                elif n.kind in ("if", "while", "switch"):
                    out.append((len(out), n.cond, n, path + ((n,) if n.kind == "while" else ())))
                    for _r, sub in children(n):
                        go(sub, path + (n,))
                else:
                    for _r, sub in children(n):
                        go(sub, path + (n,))
        go(self.body, ())
        return out


def _rename(lst, ren):
    def s(x):
        return VAR.sub(lambda m: ren.get(m.group(0), m.group(0)), x) if x else x
    for _l, _i, n, _p in walk_nodes(lst):
        n.text, n.cond = s(n.text), s(n.cond)


def _count(lst, t):
    r, c = re.compile(r"\b%s\b" % t).findall, 0
    for _l, _i, n, _p in walk_nodes(lst):
        if n.text and t in n.text:
            c += len(r(n.text))
        if n.cond and t in n.cond:
            c += len(r(n.cond))
    return c


def _txt(n):
    return (n.text or "") + (n.cond or "")


# ---------------------------------------------------------------------------------------------------- the rules

def headdup(u):
    """The call (and the constants) right ahead of an if that only its two arms use, at the start of each arm."""
    changed = False
    for lst, i, n, _p in list(walk_nodes(u.body)):
        if n.kind != "if" or not n.els or not n.then:
            continue
        i = degoto._idx(lst, n)
        if len(n.els) == 1 and n.els[0].kind == "if" and not n.els[0].els:
            continue
        k, names, call = i, [], False
        while k > 0 and i - k < 8:
            s = lst[k - 1]
            m = s.kind == "stmt" and re.match(r"^(t\d+|v_\w+|\*\(int\*\)&v_\w+) = (.*);$", s.text)
            if not m:
                break
            v = re.sub(r"^\*\(int\*\)&", "", m.group(1))
            c = CALL.search(m.group(2))
            e = core(m.group(2))
            if not c and not re.match(r"^(?:-?[\d.]+f?|g_\w+)$", e) and e not in [None] and not (
                    re.match(r"^t\d+$", e) and (not call or v in names)):
                break
            if c and (call or "*(" in n.cond or "*(" in m.group(2)):
                break
            if re.search(r"\b%s\b" % v, n.cond):
                break
            r = re.compile(r"\b%s\b" % v)
            inarm = [sum(len(r.findall(_txt(x))) for _l, _i, x, _q in walk_nodes(a)) for a in (n.then, n.els)]
            run = sum(len(r.findall(x.text)) for x in lst[k:i])
            if not all(inarm) and not run:
                break
            if v.startswith("t"):
                if _count(u.body, v) != sum(inarm) + run + 1:
                    break
            elif _count(lst[i + 1:], v):
                break
            names.append(v)
            call = call or bool(c)
            k -= 1
            if call:
                break
        if k == i or not (call or any(v.startswith("v_") for v in names)):
            continue
        run = lst[k:i]
        for a in (n.then, n.els):
            a[:0] = copy.deepcopy(run)
            if call:
                _nestobj(u, a, len(run))
        del lst[k:i]
        changed = True
    return changed


def _nestobj(u, a, n):
    """`t = f(); o = t; r = ((C*)(o))->m(x, 1)` at the start of a: the call in the object's place (x a plain value)."""
    m = ASG.match(a[0].text)
    t, e = m.groups()
    j = 1
    while j < n and ASG.match(a[j].text) and core(ASG.match(a[j].text).group(2)) == t and _count(a, t) == 2:
        t = ASG.match(a[j].text).group(1)
        j += 1
    if j != n or j >= len(a) or a[j].kind != "stmt" or _count(a, t) != 2:
        return
    x = re.match(r"^((?:t\d+ = (?:\(\w[\w ]*\))?)?\(\(\w+\*\)\()%s(\)\)->\w+\((.*)\);)$" % t, a[j].text)
    if not x or "*(" in x.group(3) or CALL.search(x.group(3)):
        return
    a[j].text = x.group(1) + e + x.group(2)
    del a[:j]


def calldup(u):
    """One call after an if / else on a variable each arm sets: the call in each arm (c2 merged the ends:
    0096bb80's `if (o) o->Release();` in both)."""
    changed = False
    for lst, i, n, _p in reversed(list(walk_nodes(u.body))):
        if n.kind != "if" or not n.els:
            continue
        i = degoto._idx(lst, n)
        if i + 1 >= len(lst) or lst[i + 1].kind != "stmt" or not CALL.search(lst[i + 1].text):
            continue
        t = lst[i + 1]
        arms = [a for a in (n.then, n.els) if falls(a)]
        if len(arms) < 2 or any(a[-1].kind != "stmt" for a in arms):
            continue
        vs = [v for v in VAR.findall(t.text) if all(any(x.kind == "stmt" and x.text.startswith(v + " = ") for x in a)
                                                    for a in arms)]
        if not vs:
            continue
        for a in arms:
            a.append(copy.deepcopy(t))
        del lst[i + 1]
        changed = True
    return changed


def unwrap(u):
    """`do { .. if (c) { A; break; } R } while (0);` without the loop, where every break ends what is left."""
    changed = False
    for lst, i, n, _p in list(walk_nodes(u.body)):
        if n.kind != "do" or n.cond.strip() != "0":
            continue
        b = copy.deepcopy(n.body)
        if not _tailbreaks(b) or degoto._escapes(b):
            continue
        i = degoto._idx(lst, n)
        lst[i:i + 1] = b
        changed = True
    return changed


def _tailbreaks(b):
    """Breaks in tail position of b removed, the rest of a list they skipped in an else. False when one is elsewhere."""
    while b and b[-1].kind == "break":
        b.pop()
    for k, x in enumerate(b):
        if x.kind == "if" and k + 1 < len(b) and (degoto._has_break(x.then) or degoto._has_break(x.els or [])):
            rest = b[k + 1:]
            if x.els is None and not falls(x.then):
                del b[k + 1:]
                x.els = rest
            elif x.els is not None and not falls(x.then) and falls(x.els):
                del b[k + 1:]
                x.els += rest
            elif x.els is not None and falls(x.then) and not falls(x.els):
                del b[k + 1:]
                x.then += rest
            else:
                return False
            break
    if b and b[-1].kind == "if":
        x = b[-1]
        if not _tailbreaks(x.then) or x.els is not None and not _tailbreaks(x.els):
            return False
        if x.els == []:
            x.els = None
        if not x.then and x.els:
            x.cond, x.then, x.els = negate(x.cond), x.els, None
    return not degoto._has_break(b)


def _zero(u, e):
    e = core(e)
    if e == "0":
        return True
    if re.match(r"^t\d+$", e):
        ds = [x for _l, _i, x, _p in walk_nodes(u.body) if x.kind == "stmt" and x.text.startswith(e + " = ")]
        return len(ds) == 1 and core(ds[0].text.split(" = ", 1)[1][:-1]) == "0"
    return False


def nullarm(u):
    """`if (p != 0) { ..; t = v; if (t != 0) { S } } else { t = 0; }`: S's test after both arms."""
    changed = False
    for lst, i, n, _p in list(walk_nodes(u.body)):
        if n.kind != "if" or not n.els or not n.then:
            continue
        for a, b, flip in ((n.then, n.els, False), (n.els, n.then, True)):
            m = len(b) == 1 and b[0].kind == "stmt" and ASG.match(b[0].text)
            x = a[-1]
            if not m or not _zero(u, m.group(2)) or x.kind != "if" or x.els is not None or len(a) < 2:
                continue
            t = m.group(1)
            ops = degoto._top_ops(x.cond)
            if len(ops) != 1 or ops[0][1] != "!=" or core(x.cond[:ops[0][0]]) != t or \
                    not _zero(u, x.cond[ops[0][0] + 2:]):
                continue
            if not any(ASG.match(y.text or "") and ASG.match(y.text).group(1) == t for y in a[:-1]):
                continue
            a.pop()
            if flip:
                n.cond, n.then, n.els = negate(n.cond), a, b
            lst.insert(degoto._idx(lst, n) + 1, x)
            changed = True
            break
    return changed


def _falls_to_ret(lst, i):
    return i + 1 < len(lst) and lst[i + 1].kind == "ret"


def unrotate(u, rets=False):
    """Loops turned around by c2, in the form the source had (module doc); rets: their breaks ahead of a return as it."""
    changed = False
    go = True
    while go:
        go = False
        for lst, i, n, _p in walk_nodes(u.body):
            if n.kind == "if" and not n.els and n.then and n.then[0].kind in ("do", "while") and \
                    (len(n.then) == 1 or not falls([n.then[-1]]) and _falls_to_ret(lst, i) and len(n.then) == 2 and
                     n.then[1].kind == "ret" and n.then[1].text == lst[i + 1].text):
                c, w, rest = n.cond, n.then[0], n.then[1:]
            elif n.kind == "if" and not n.els and len(n.then) == 1 and n.then[0].kind == "ret" and i + 2 < len(lst) and \
                    lst[i + 1].kind == "do" and lst[i + 2].kind == "ret" and lst[i + 2].text == n.then[0].text:
                c, w, rest = negate(n.cond), lst[i + 1], None
            else:
                continue
            if w.kind == "do":
                if _norm(w.cond) != _norm(c) or degoto._escapes(w.body) and any(
                        x.kind == "continue" for _l, _i, x, _q in walk_nodes(w.body)):
                    continue
                new = N("while", cond=w.cond, body=w.body)
            else:
                b = list(w.body)
                if w.cond in ("1", "true") or len(b) < 2 or any(x.kind == "continue" for _l, _i, x, _q in walk_nodes(b[:-2])):
                    continue
                last = b[-1]
                if last.kind == "if" and not last.els and len(last.then) == 1 and last.then[0].kind == "break" and \
                        _norm(negate(last.cond)) == _norm(c):
                    cc, b = negate(last.cond), b[:-1]
                elif last.kind == "break" and b[-2].kind == "if" and not b[-2].els and len(b[-2].then) == 1 and \
                        b[-2].then[0].kind == "continue" and _norm(b[-2].cond) == _norm(c):
                    cc, b = b[-2].cond, b[:-2]
                else:
                    continue
                if any(x.kind == "continue" for _l, _i, x, _q in walk_nodes(b)):
                    continue
                new = N("while", cond=cc, body=[N("if", cond=negate(w.cond), then=[N("break")], els=None)] + b)
            if rest is None:
                lst[i:i + 2] = [new]
            else:
                lst[i:i + 1] = [new]
            changed = go = True
            break
    if rets:
        for lst, i, n, _p in list(walk_nodes(u.body)):
            if n.kind in ("while", "for", "do") and _falls_to_ret(lst, degoto._idx(lst, n)):
                r = lst[degoto._idx(lst, n) + 1]

                def sub(b):
                    ch = False
                    for k, x in enumerate(b):
                        if x.kind == "break":
                            b[k] = copy.deepcopy(r)
                            ch = True
                        elif x.kind == "if":
                            ch |= sub(x.then) | (sub(x.els) if x.els else False)
                    return ch
                changed |= sub(n.body)
    return changed


def _const01(e):
    e = core(e)
    return {"0": "false", "1": "true", "false": "false", "true": "true"}.get(e)


def _retval(n):
    return n.text[len("return"):].rstrip(";").strip() if n.kind == "ret" else None


def retexpr(u):
    """A bool function: its 0 / 1 byte flags as bools, two returns of 1 and 0 under nested ifs as one expression."""
    if u.ret() not in ("bool", "int"):
        return False
    changed = False
    if u.ret() == "bool":
        for d in list(u.decls):
            m = re.match(r"^(\s+)unsigned char (t\d+);$", d)
            if not m:
                continue
            t, ok, defs, use = m.group(2), True, [], []
            for _l, _i, n, _p in walk_nodes(u.body):
                for x in (n.text, n.cond):
                    if not x or not re.search(r"\b%s\b" % t, x):
                        continue
                    a = ASG.match(x)
                    if a and a.group(1) == t and _const01(a.group(2)):
                        defs.append(n)
                    elif n.kind == "ret" and core(_retval(n)) == t:
                        use.append(n)
                    else:
                        ok = False
            if not ok or not defs or not use:
                continue
            for n in defs:
                n.text = "%s = %s;" % (t, _const01(ASG.match(n.text).group(2)))
            for n in use:
                n.text = "return %s;" % t
            u.decls[u.decls.index(d)] = "%sbool %s;" % (m.group(1), t)
            changed = True
    for lst, i, n, _p in reversed(list(walk_nodes(u.body))):
        if n.kind != "if" or n.els:
            continue
        i = degoto._idx(lst, n)
        if i + 1 >= len(lst) or lst[i + 1].kind != "ret":
            continue
        z = _const01(_retval(lst[i + 1]))
        c, x = [n.cond], n.then
        while len(x) == 1 and x[0].kind == "if" and not x[0].els:
            c.append(x[0].cond)
            x = x[0].then
        if len(x) != 1 or x[0].kind != "ret":
            continue
        o = _const01(_retval(x[0]))
        if not o or not z or o == z:
            continue
        e = c[0]
        for y in c[1:]:
            e = degoto._and(e, y)
        if o == "false":
            e = negate(e) if len(c) == 1 else "!(%s)" % e
        lst[i:i + 2] = [N("ret", text="return %s;" % e)]
        changed = True
    return changed


def cmpcalls(u):
    """Two calls' results compared, the calls written in the comparison: the one computed first on the left. cl runs the
    left one first (compiled 2026-12-24: 13.10, 14.00 and 15.00, members and functions, signed, unsigned, ==), but 13.10
    the right one when both are plain functions without arguments."""
    changed = False
    for lst, _i, n, _p in list(walk_nodes(u.body)):
        if n.kind != "if":
            continue
        ops = degoto._top_ops(n.cond)
        if len(ops) != 1 or ops[0][1] not in degoto._FLIP:
            continue
        o, op = ops[0]
        a, b = core(n.cond[:o]), core(n.cond[o + len(op):])
        if not re.match(r"^t\d+$", a) or not re.match(r"^t\d+$", b) or a == b:
            continue
        i = degoto._idx(lst, n)
        got, at = {}, i
        while at > 0 and len(got) < 2:             # t = (int)(copy); between the two calls is the second's object
            m = lst[at - 1].kind == "stmt" and ASG.match(lst[at - 1].text)
            if not m:
                break
            t, e = m.groups()
            if t in (a, b) and CALL.search(e) and _count(u.body, t) == 2:
                got[t] = e
            elif re.match(r"^t\d+$", core(e)) and not re.search(r"char|short|bool|float|double", e) and _count(u.body, t) == 2 and got:
                done = False
                for k in got:
                    if re.search(r"\b%s\b" % t, got[k]):
                        got[k] = re.sub(r"\b%s\b" % t, core(e), got[k])
                        done = True
                if not done:
                    break
            else:
                break
            at -= 1
        if len(got) != 2:
            continue
        order = list(got)                          # the last call computed first in `got`
        # each call in its variable's place, under the casts the comparison had: `(unsigned int)(t1) >= ..` is not a
        # signed one (Spore 00cd6130)
        full = {t: re.sub(r"\b%s\b" % t, lambda _m: got[t], x.strip()) for t, x in ((a, n.cond[:o]), (b, n.cond[o + len(op):]))}
        plain = all(re.match(r"^(?:\(int\))?\(?FUN_\w+\(\)\)?$", got[t]) for t in (a, b))
        if (order[0] == b) != (plain and os.environ.get("C2_BUILD", "").startswith("13.10")):
            c = "%s %s %s" % (full[a], op, full[b])
        else:
            sw = {"==": "==", "!=": "!=", "<": ">", ">": "<", "<=": ">=", ">=": "<="}[op]
            c = "%s %s %s" % (full[b], sw, full[a])
        n.cond = c
        del lst[at:i]
        changed = True
    return changed


_NAME = re.compile(r"\b(?:t\d+|a\d+)\b")
_DEF = re.compile(r"^(t\d+|a\d+) = (.*);$")


class _Bits(dict):
    """name -> its bit in a set of names."""
    def __missing__(self, name):
        b = self[name] = 1 << len(self)
        return b


class _After(dict):
    """{id(node): the names live after it, as bits}: `v in after[id(n)]` as with sets."""
    def __init__(self, bits):
        self.bits = bits

    def __getitem__(self, k):
        return _Names(self.bits, dict.__getitem__(self, k))

    def get(self, k, other=None):
        return self[k] if k in self else other


class _Names:
    def __init__(self, bits, n):
        self.bits, self.n = bits, n

    def __contains__(self, name):
        return name in self.bits and bool(self.n & self.bits[name])


@textmemo.memo
def _uses(x):
    return tuple(set(_NAME.findall(x or "")))


@textmemo.memo
def _def(x):
    """(variable, expression) of an assignment to a variable, else None."""
    m = _DEF.match(x)
    return m and m.groups()


def definitions(u):
    """[(variable, expression, statement)] in the order of the text (what liveness gives second, without the first)."""
    return [d + (n,) for _l, _i, n, _p in walk_nodes(u.body) if n.kind == "stmt" and (d := _def(n.text))]


def liveness(u):
    """{id(statement or loop or if): variables live after it} and the same before it, over the tree."""
    bits, used, live_ = _Bits(), {}, {}

    def uses(x):
        n = used.get(x)
        if n is None:
            n = 0
            for v in _uses(x):
                n |= bits[v]
            used[x] = n
        return n

    def seq(lst, out, brk, cont):
        k = len(lst)
        live = out
        for n in reversed(lst):
            k -= 1
            live = node(n, live, brk, cont, lst, k)
        return live

    def node(n, out, brk, cont, lst, k):
        kd = n.kind
        q = id(n)
        live_[q] = live_.get(q, 0) | out
        if kd == "stmt":
            d = _def(n.text)
            if d:
                return out & ~bits[d[0]] | uses(d[1])
            return out | uses(n.text)
        if kd == "ret":
            return uses(n.text)
        if kd == "break":
            return brk
        if kd == "continue":
            return cont
        if kd == "if":
            a = seq(n.then, out, brk, cont)
            b = seq(n.els, out, brk, cont) if n.els else out
            return a | b | uses(n.cond)
        if kd in ("while", "for", "do"):
            c = uses(n.cond if kd != "for" else n.text)
            head = out | c
            while True:
                if kd == "do":
                    bottom = out | c | head
                    top = seq(n.body, bottom, out, bottom)
                else:
                    top = seq(n.body, head, out, head) | out | c
                if not top & ~head:
                    return top if kd == "do" else head
                head = head | top
        if kd == "switch":
            live, entry = out, out | uses(n.cond)
            for x in reversed(n.body):
                if x.kind == "case":
                    entry |= live
                else:
                    live = node(x, live, out, cont, n.body, 0)
            return entry
        r = out
        for _role, sub in children(n):
            r = r | seq(sub, out | r, brk, cont)
        return r | uses(n.text)
    seq(u.body, 0, 0, 0)
    after = _After(bits)
    after.update(live_)
    return after, definitions(u)


def _params(u):
    return {m.group(1) for m in re.finditer(r"\bint (a\d+)\b", u.sig)}


def keepadd(u, params=False):
    """`t = p + K;` after which p is not read: p itself goes on (c2 then adds in place), where the two never live at
    the same time."""
    changed = False
    ints = {m.group(1) for d in u.decls for m in [re.match(r"^\s+int (t\d+);$", d)] if m}
    pars = _params(u) if params else set()
    for _round in range(16):
        after, defs = None, definitions(u)
        hit = None
        for t, e, n in defs:
            d = re.match(r"^\(?(?:\(int\))?\(?(t\d+|a\d+)\)? [+-] (?:\(int\))?\(?-?\d+\)?$", core(e))
            if not d or t not in ints:
                continue
            q = d.group(1)
            if q == t or q not in ints and q not in pars:
                continue
            if after is None:                      # (only where there is such a step)
                after, allt = liveness(u)[0], "\n".join(degoto.emit(u.body))
            if q in after[id(n)]:
                continue
            if re.search(r"&\(?(?:%s|%s)\b" % (t, q), allt):
                continue
            if any(v == t and q in after[id(x)] or v == q and t in after[id(x)] for v, _e, x in defs):
                continue
            if re.search(r"(?:[(,] ?)(?:%s|%s) = " % (t, q), allt):
                continue                           # (set inside a condition: not followed)
            hit = (t, q)
            break
        if not hit:
            break
        _rename(u.body, {hit[0]: hit[1]})
        changed = True
    return changed


def accum(u):
    """`n = (v + e) - K;` after which v is not read, as steps of one variable: `v += e; v -= K;` (0085bb90, the length
    a jpeg marker reads a byte at a time); c2 folds the two into a lea otherwise."""
    changed = False
    ints = {m.group(1) for d in u.decls for m in [re.match(r"^\s+int (t\d+);$", d)] if m}
    for _round in range(8):
        after, defs = None, definitions(u)
        hit = None
        for t, e, n in defs:
            x = core(e)
            m = re.match(r"^(.*\)) ([+-]) \(int\)(\d+)$", x)
            if not m or t not in ints:
                continue
            y = core(m.group(1))
            d = re.match(r"^(t\d+) \+ (.*)$", y)
            if not d or d.group(1) not in ints or re.search(r"\b%s\b" % d.group(1), d.group(2)) or CALL.search(d.group(2)):
                continue
            q = d.group(1)
            after = after or liveness(u)[0]
            if q == t or q in after[id(n)] or any(v == t and q in after[id(z)] or v == q and t in after[id(z)]
                                                  for v, _e, z in defs if z is not n):
                continue
            hit = (t, q, d.group(2), m.group(2), m.group(3), n)
            break
        if not hit:
            break
        t, q, e, op, k, n = hit
        for lst, i, z, _p in walk_nodes(u.body):
            if z is n:
                n.text = "%s = (int)(%s + %s);" % (q, q, e)
                j = degoto._idx(lst, n) + 1            # (right after it c2 folds the two again)
                while j < len(lst) and lst[j].kind == "stmt" and not CALL.search(lst[j].text) and \
                        not re.search(r"\b(?:%s|%s)\b" % (t, q), lst[j].text):
                    j += 1
                lst.insert(j, N("stmt", text="%s = (int)(%s %s (int)%s);" % (q, q, op, k)))
                break
        _rename(u.body, {t: q})
        changed = True
    return changed


def zerosplit(u):
    """`t = 0;` where c2 kept one register for every 0 and the code went on with it as a counter: each read of the
    constant as 0, the variable set where its own life starts (005c0a60)."""
    changed = False
    for lst, i, n, _p in list(walk_nodes(u.body)):
        m = n.kind == "stmt" and re.match(r"^(t\d+) = \(int\)\(\(int\)0\);$", n.text)
        if not m or u.type(m.group(1)) != "int":
            continue
        t = m.group(1)
        if re.search(r"&\(?%s\b" % t, "\n".join(degoto.emit(u.body))):
            continue
        r, w = re.compile(r"\b%s\b" % t), re.compile(r"\b%s (?:[-+*/|&^]|<<|>>)?= (?!=)" % t)

        def writes(x):
            return bool(w.search("\n".join(degoto.emit([x]))))

        def zero(x):
            c = 0
            for _l, _i, y, _q in walk_nodes([x]):
                for at in ("text", "cond"):
                    v = getattr(y, at)
                    if v and r.search(v):
                        setattr(y, at, r.sub("(int)0", v))
                        c += 1
            return c

        def go(b, k):
            """Reads in b[k:] as 0 up to t's first write; (reads replaced, is t still the constant at b's end)."""
            c = 0
            while k < len(b):
                x = b[k]
                if not writes(x):
                    c += zero(x)
                    k += 1
                    continue
                later = any(r.search("\n".join(degoto.emit([y]))) for y in b[k + 1:])
                if x.kind == "if" and not later and not (r.search(x.cond) and x.then and
                                                         x.then[0].kind in ("do", "while", "for")):
                    if not w.search(x.cond) and r.search(x.cond):
                        x.cond = r.sub("(int)0", x.cond)
                        c += 1
                    for a in (x.then, x.els):
                        if a is not None and any(writes(y) for y in a):
                            c += go(a, 0)[0]
                        elif a is not None:
                            c += sum(zero(y) for y in a)
                    return c, False
                a = x.kind == "stmt" and ASG.match(x.text)
                if a and a.group(1) == t and not r.search(a.group(2)):
                    return c, False                # set to something else: nothing left of the 0
                b.insert(k, N("stmt", text="%s = (int)((int)0);" % t))
                return c, False
            return c, True
        i = degoto._idx(lst, n)
        # (a read after the list n stands in: the constant must reach it)
        whole = _count(u.body, t)
        if whole != _count(lst, t):
            continue
        if not go(copy.deepcopy(lst), i + 1)[0]:
            continue
        del lst[i]
        go(lst, i)
        changed = True
    return changed


def _groups(b):
    """A switch body as [(case texts, statements)], or None when it does not start with a case."""
    out = []
    for x in b:
        if x.kind == "case":
            if out and not out[-1][1]:
                out[-1][0].append(x)
            else:
                out.append(([x], []))
        elif not out:
            return None
        else:
            out[-1][1].append(x)
    return out


def _tailrets(b, r, act):
    """The returns r in tail position of b (through ifs): counted, or made breaks (act)."""
    if not b:
        return 0
    x = b[-1]
    if x.kind == "ret":
        if x.text != r:
            return 0
        if act:
            b[-1] = N("break")
        return 1
    if x.kind == "if":
        return _tailrets(x.then, r, act) + (_tailrets(x.els, r, act) if x.els else 0)
    return 0


def swbreak(u):
    """The returns that end a switch's cases as breaks to one return after it, a default that only returns gone; the
    cases of a switch in the order another switch over the same cases has (c2 merged their ends: 009e67c0)."""
    changed = False
    seen = {}
    for lst, i, n, p in list(walk_nodes(u.body)):
        if n.kind != "switch":
            continue
        g = _groups(n.body)
        if not g:
            continue
        key = frozenset(frozenset(c.text for c in cs if not c.text.startswith("default")) for cs, _b in g) - {frozenset()}
        order = [frozenset(c.text for c in cs if not c.text.startswith("default")) for cs, _b in g]
        if key in seen and [x for x in order if x] != seen[key] and not any(falls(b) and not degoto._has_break(b)
                                                                          for _c, b in g[:-1]):
            rank = {x: k for k, x in enumerate(seen[key])}
            g.sort(key=lambda q: rank.get(frozenset(c.text for c in q[0] if not c.text.startswith("default")), 99))
            n.body = [x for cs, b in g for x in cs + b]
            changed = True
        seen.setdefault(key, [x for x in order if x])
        i = degoto._idx(lst, n)
        nxt = lst[i + 1] if i + 1 < len(lst) else None
        rets = {}
        for _c, b in g:
            for r in {x.text for _l, _i, x, _q in walk_nodes(b) if x.kind == "ret"}:
                k = _tailrets(b, r, False)
                if k:
                    rets[r] = rets.get(r, 0) + k
        if nxt is not None and nxt.kind == "ret":
            r = nxt.text
        elif nxt is None and not p and u.ret() == "void":
            r = "return;"
        elif rets and not node_falls_switch(n, g):
            r = max(rets, key=rets.get)
        else:
            continue
        if not rets.get(r):
            continue
        for _c, b in g:
            _tailrets(b, r, True)
        if len(g) > 1:
            g = [(cs, b) for cs, b in g if not (len(cs) == 1 and cs[0].text.startswith("default") and len(b) == 1 and
                                                b[0].kind == "break")]
        n.body = [x for cs, b in g for x in cs + b]
        if not (nxt is not None and nxt.kind == "ret"):
            lst.insert(i + 1, N("ret", text=r))
        changed = True
    return changed


def node_falls_switch(n, g):
    """Whether control can go on after switch n."""
    return not any(c.text.startswith("default") for cs, _b in g for c in cs) or falls(g[-1][1]) or \
        any(degoto._has_break(b) for _c, b in g)


_STORE = re.compile(r"^\*\((\w[\w ]*)\*\)\(\(char\*\)(\(.*?\)+)(?: \+ (\d+))?\) = (.*);$")


def storeorder(u):
    """A run of stores to one object in the order their values are computed in (c2's scheduler moved them)."""
    changed = False
    for lst in {id(l): l for l, _i, _n, _p in walk_nodes(u.body)}.values():
        k = 0
        while k < len(lst):
            e = k
            while e < len(lst) and lst[e].kind == "stmt" and _STORE.match(lst[e].text) and \
                    _STORE.match(lst[e].text).group(2) == _STORE.match(lst[k].text).group(2) and \
                    "*(" not in _STORE.match(lst[e].text).group(4) and not CALL.search(lst[e].text):
                e += 1
            if e - k > 1:
                run = lst[k:e]
                offs = [_STORE.match(x.text).group(3) for x in run]
                pos = []
                for x in run:
                    v = VAR.findall(_STORE.match(x.text).group(4))
                    d = [q for q in range(k) if lst[q].kind == "stmt" and ASG.match(lst[q].text) and
                         ASG.match(lst[q].text).group(1) in v]
                    pos.append(max(d) if d else None)
                known = [(q, x) for q, x in zip(pos, run) if q is not None]
                if len(set(offs)) == len(offs) and len(known) > 1:
                    it = iter([x for _q, x in sorted(known, key=lambda y: y[0])])
                    new = [x if q is None else next(it) for q, x in zip(pos, run)]
                    if any(a is not b for a, b in zip(new, run)):
                        lst[k:e] = new
                        changed = True
            k = max(e, k + 1)
    return changed


def postinc(text):
    """`t = e; n = e + K; *end = n;` with e read from *end: `t = (*(T**)end)++`, T of K bytes."""
    sizes = set()

    def rep(m):
        ind, t, e, n, e2, k, loc, n2 = m.groups()
        if e != e2 or n != n2 or len(re.findall(r"\b%s\b" % n, text)) != 3:
            return m.group(0)
        if not re.search(r"(?m)^\s+%s = \(int\)\(*(?:\(int\)\()?%s\)+;$" % (e, re.escape(loc)), text):
            return m.group(0)
        sizes.add(int(k))
        ty = "int" if k == "4" else "il2c_e%s" % k
        return "%s%s = (int)((%s)++);\n" % (ind, t, loc.replace("*(int*)", "*(%s**)" % ty, 1))
    x = re.sub(r"(?m)^( +)(t\d+) = \(int\)\((t\d+)\);\n +(t\d+) = \(int\)\((t\d+) \+ \(int\)(\d+)\);\n"
               r" +(\*\(int\*\)[^;=\n]*) = \(int\)\((t\d+)\);\n", rep, text)
    if not sizes:
        return None
    d = "".join("struct il2c_e%d { char b[%d]; };\n" % (k, k) for k in sorted(sizes) if k != 4)
    return d + x


def retlast(u):
    """A void function where the result of the last call, at the top level, is still in eax at every return."""
    if u.ret() != "void":
        return False
    k = next((k for k in range(len(u.body) - 1, -1, -1) if CALL.search("\n".join(degoto.emit([u.body[k]])))), None)
    if k is None or u.body[k].kind != "stmt":
        return False
    m = ASG.match(u.body[k].text)
    if not m or u.type(m.group(1)) != "int" or any(x.kind == "ret" for _l, _i, x, _p in walk_nodes(u.body[:k])):
        return False
    t = m.group(1)
    if any(x.kind == "stmt" and x.text.startswith(t + " = ") for _l, _i, x, _p in walk_nodes(u.body[k + 1:])):
        return False
    for _l, _i, x, _p in walk_nodes(u.body):
        if x.kind == "ret":
            x.text = "return (int)(%s);" % t
    if falls(u.body):
        u.body.append(N("ret", text="return (int)(%s);" % t))
    u.sig = u.sig.replace("void ", "int ", 1)
    return True


_LDP = re.compile(r"^(t\d+) = \((unsigned char|char|signed char|short|unsigned short|int)\)\(\*\(((?:un)?(?:signed )?\w+)\*\)"
                  r"\(\(char\*\)\((\w+)\)\)\);$")
_SZ = {"char": 1, "short": 2, "int": 4}


def altaddr(u):
    """Two reads of one place side by side (`a = *p; b = *p;`, which c2 left as a copy): the first by p's own
    definition, `*(q + K)` (00a80b80: `first = mList.mNext; node = anchor->mNext`)."""
    changed = False
    defs = definitions(u)
    for lst, i, n, _p in walk_nodes(u.body):
        m = i and n.kind == "stmt" and lst[i - 1].kind == "stmt" and re.match(
            r"^(t\d+) = (.*\(\(char\*\)\((t\d+)\)(?: \+ (\d+))?\).*);$", n.text)
        q = m and _DEF.match(lst[i - 1].text)
        if not q or q.group(2) != m.group(2) or CALL.search(m.group(2)) or q.group(1) in m.group(2):
            continue
        d = [e for v, e, _n in defs if v == m.group(3)]
        w = re.match(r"^(t\d+) \+ \(int\)(\d+)$", core(re.sub(r"^\(int\)", "", d[0]))) if len(d) == 1 else None
        if not w or sum(v == w.group(1) for v, _e, _n in defs) > 1:
            continue
        lst[i - 1].text = lst[i - 1].text.replace(
            "((char*)(%s)%s)" % (m.group(3), " + " + m.group(4) if m.group(4) else ""),
            "((char*)(%s) + %d)" % (w.group(1), int(w.group(2)) + int(m.group(4) or 0)))
        changed = True
    return changed


def bytelocal(text):
    """One byte of an int slot of the frame read through the byte (c2 loads the whole int for a narrowed int read:
    00874c00, a byte buffer)."""
    x = re.sub(r"\(unsigned char\)\(\(\*\(int\*\)&(v_\w+(?:\[\d+\])?)\)\)", r"(*(unsigned char*)&\1)", text)
    return x if x != text else None


def bytesof(u):
    """`w = slot; .. (unsigned char)w .. (unsigned char)(w >> 8)`: the first two bytes of a char buffer, which c2 loads
    as one int (00863f90, a file's magic number)."""
    changed = False
    defs = definitions(u)
    for lst, _i, n, _p in list(walk_nodes(u.body)):
        m = n.kind == "stmt" and re.match(r"^(t\d+) = \(int\)\(*(?:\(int\)\()*(?:\*\(int\*\)&)?((?:v_\w+|[ax]\d+)(?:\[\d+\])?)\)*;$", n.text)
        if not m or sum(v == m.group(1) for v, _e, _n in defs) != 1:
            continue
        w, slot = m.groups()
        hi = [(v, z) for v, e, z in defs if re.match(r"^\(int\)\(*\(unsigned int\)\(*%s\)* >> \(int\)8\)*$" % w, e)]
        hi = [(v, z) for v, z in hi if sum(v == v2 for v2, _e, _n in defs) == 1]
        at = {"0": "(*(unsigned char*)&%s)" % slot, "1": "(*(unsigned char*)((char*)&%s + 1))" % slot}
        hit = False
        for _l, _j, z, _q in walk_nodes(u.body):
            for f in ("text", "cond"):
                y = getattr(z, f)
                if not y or not isinstance(y, str) or "(unsigned char)(" not in y:
                    continue
                for v, b in [(w, "0")] + [(v, "1") for v, _z in hi]:
                    y = re.sub(r"\(unsigned char\)\(%s\)" % v, lambda _m: at[b], y)
                if y != getattr(z, f):
                    setattr(z, f, y)
                    hit = True
        if not hit:
            continue
        changed = True
        for v, z in hi + [(w, n)]:
            if len(re.findall(r"\b%s\b" % v, "\n".join(degoto.emit(u.body)))) == 1:
                for l2, _j, q, _q in walk_nodes(u.body):
                    if q is z:
                        del l2[degoto._idx(l2, z)]
                        break
    return changed


def retvar(u):
    """One result variable, set to 0 ahead and returned at the end: `r = 0; .. if (c) { return 99; } return r;` as
    `r = 0; .. if (c) r = 99; return r;` (00863f90: the 0 stays in a register over the calls)."""
    b = u.body
    m = b and b[-1].kind == "ret" and re.match(r"^return (?:\(\w+\))?\(?(t\d+|-?\d+|false)\)?;$", b[-1].text)
    if not m:
        return False
    v, cut = m.group(1), 1
    if len(b) > 1 and b[-2].kind == "stmt" and v.startswith("t"):
        d = re.match(r"^%s = (?:\(\w+\))?\(*(?:\(int\))?(t\d+|0|false)\)*;$" % v, b[-2].text)
        if d:
            v, cut = d.group(1), 2
    defs = definitions(u)
    if v.startswith("t"):
        d = [e for q, e, _n in defs if q == v]
        if len(d) != 1 or not re.match(r"^(?:\(int\))?\(*(?:\(int\))?0\)*$", d[0]):
            return False
    elif v not in ("0", "false"):
        return False
    last = b[-cut:]
    del b[-cut:]
    n = [0]
    boo = u.ret() == "bool"
    new = v if v.startswith("t") and not boo else "t89999"

    def go(lst):
        if not lst:
            return
        x = lst[-1]
        if x.kind == "ret":
            e = re.match(r"^return (.*);$", x.text).group(1)
            t = re.match(r"^(?:\(\w+\))?\(?(t\d+)\)?$", e)
            d = t and len(lst) > 1 and lst[-2].kind == "stmt" and re.match(r"^%s = (.*);$" % t.group(1), lst[-2].text)
            if d:
                lst[-2:] = [N("stmt", text="%s = %s;" % (new, d.group(1)))]
            else:
                lst[-1] = N("stmt", text="%s = (%s)(%s);" % (new, "bool" if boo else "int", e))
            n[0] += 1
        elif x.kind == "if":
            go(x.then)
            go(x.els or [])
    go(b)
    if not n[0]:
        b.extend(last)
        return False
    if new != v:
        u.decls.append("    %s %s;" % ("bool" if boo else "int", new))
        b.insert(0, N("stmt", text="%s = %s;" % (new, "false" if boo else "(int)0")))
    b.append(N("ret", text="return (%s)(%s);" % (u.ret() or "int", new)))
    return True


def signbit(text):
    """`test al, al; jns` as a test of bit 7 of the word it is in, which a flag is, not as a signed char (00a51cf0)."""
    x = re.sub(r"\(signed char\)\(\(unsigned char\)\((\w+)\)\) (>=|<) \(signed char\)(?:\(0\)|0\b)",
               lambda m: "(%s & 128) %s 0" % (m.group(1), "==" if m.group(2) == ">=" else "!="), text)
    return x if x != text else None


def callargs(u):
    """Calls each passed on by the next call, as its arguments: `a = f(); b = g(); h(b, a);` is h(g(), f()), the
    last argument first."""
    changed = False
    for lst in list({id(l): l for l, _i, _n, _p in walk_nodes(u.body)}.values()):
        k = 1
        while k < len(lst):
            n = lst[k]
            if n.kind != "stmt" or not CALL.search(n.text):
                k += 1
                continue
            while k:
                m = lst[k - 1].kind == "stmt" and re.match(r"^(t\d+) = (\(int\)FUN_[0-9a-f]{8}\(.*\));$", lst[k - 1].text)
                if not m or len(re.findall(r"\b%s\b" % m.group(1), "\n".join(degoto.emit(u.body)))) != 2:
                    break
                at = n.text.find("(%s)" % m.group(1))
                inner = [c.start() for c in re.finditer(r"FUN_[0-9a-f]{8}\(|->\w+\(", n.text)][1:]
                if at < 0 or any(c > at for c in inner):
                    break
                n.text = n.text[:at] + "(" + m.group(2) + ")" + n.text[at + len(m.group(1)) + 2:]
                del lst[k - 1]
                k -= 1
                changed = True
            k += 1
    return changed


def bitfield(text):
    """`w = *(int*)p; .. (w & 3) == 1` as a bit field of the word: c2 loads a field's whole word, but only the byte of
    a masked int (00a51cf0)."""
    u = Unit(text)
    ks = set()
    for lst, i, n, _p in list(walk_nodes(u.body)):
        m = n.kind == "stmt" and re.match(r"^(t\d+) = \(int\)\(\*\(int\*\)\((\(char\*\).*)\)\);$", n.text)
        if not m or CALL.search(n.text):
            continue
        i = degoto._idx(lst, n)
        b = i + 1 < len(lst) and lst[i + 1].kind == "stmt" and re.match(
            r"^(t\d+) = \((?:int|unsigned char)\)\((?:\(unsigned char\)\(%s\)|%s) & \((?:int|unsigned char)\)(\d+)\);$" %
            (m.group(1), m.group(1)), lst[i + 1].text)
        if not b:
            continue
        M, t = int(b.group(2)), b.group(1)
        j = i + 2
        while j < len(lst) and lst[j].kind == "stmt" and not CALL.search(lst[j].text) and \
                re.match(r"^t\d+ = (?:\(\w+\))?\(t\d+\);$", lst[j].text):
            j += 1
        allt = "\n".join(degoto.emit(u.body))
        if M < 3 or M & (M + 1) or j >= len(lst) or lst[j].kind != "if" or \
                any(len(re.findall(r"\b%s\b" % v, allt)) != 2 for v in (t, m.group(1))):
            continue
        k = M.bit_length()
        c = re.sub(r"(?:\(unsigned char\)\(%s\)|\b%s\b) (==|!=) \((?:int|unsigned char)\)(\d+)" % (t, t),
                   lambda q: "((il2c_bf%d*)(%s))->f %s %s" % (k, m.group(2), q.group(1), q.group(2)), lst[j].cond)
        if c == lst[j].cond:
            continue
        lst[j].cond = c
        del lst[i:i + 2]
        ks.add(k)
    return "".join("struct il2c_bf%d { unsigned f : %d; };\n" % (k, k) for k in sorted(ks)) + u.text() if ks else None


def flagword(text):
    x = signbit(text) or text
    x = bitfield(x) or x
    x = _tree(callargs)(x) or x
    return x if x != text else None


_METH = re.compile(r"(?ms)^( +)(__forceinline (?:void )?[~\w]+\([^\n]*\)[^\n;]*\{\n)(.*?)^\1\}")


def switchzero(u):
    """`t = x - 0; if (t != 0) { switch (t - 1) { .. } } S; return;` (c2's chain of subtractions, with cases whose
    code it found the same made one) as one switch over x, S in each case that came to it (007e06b0)."""
    for lst, i, n, p in list(walk_nodes(u.body)):
        if p or n.kind != "if" or n.els or not n.then or n.then[-1].kind != "switch" or falls(lst[i + 1:]):
            continue
        m = re.match(r"^(t\d+) != \(?(?:\(int\))?0\)?$", core(n.cond))
        if not m or any(x.kind != "stmt" for x in n.then[:-1]):
            continue
        v, k, x = m.group(1), i - 1, None
        drop = []
        while k >= 0 and lst[k].kind == "stmt":
            d = _DEF.match(lst[k].text)
            if not d or d.group(1) != v:
                break
            e = core(re.sub(r"^\(int\)", "", d.group(2)))
            drop.append(lst[k])
            if re.match(r"^t\d+$", e):
                v, k = e, k - 1
                continue
            z = re.match(r"^(.*) - \(int\)0$", e)
            x = z.group(1) if z else None
            break
        if not x:
            continue
        env, off = {m.group(1): 0}, None
        for q in n.then[:-1]:
            d = _DEF.match(q.text)
            z = d and re.match(r"^(t\d+)(?: - \(int\)(\d+))?$", core(re.sub(r"^\(int\)", "", d.group(2))))
            if not z or z.group(1) not in env:
                break
            env[d.group(1)] = env[z.group(1)] + int(z.group(2) or 0)
        else:
            z = re.search(r"\bt\d+\b", n.then[-1].cond)
            off = env.get(z.group(0)) if z else None
        g = _groups(n.then[-1].body)
        if not off or not g or any(falls(b) and not (b and b[-1].kind == "break") for _c, b in g):
            continue
        rest = lst[i + 1:]
        out = []
        for cs, b in g:
            for c in cs:
                c.text = re.sub(r"\d+", lambda q: str(int(q.group(0)) + off), c.text)
            out.append((cs, copy.deepcopy(rest) if len(b) == 1 and b[0].kind == "break" else b))
        if not any(c.text.startswith("default") for cs, _b in g for c in cs):
            out.append(([N("case", text="default:")], copy.deepcopy(rest)))
        c0 = copy.deepcopy(g[0][0][0])
        c0.text = re.sub(r"default|case \d+", "case 0", c0.text)
        out.insert(0, ([c0], copy.deepcopy(rest)))
        num = lambda q: min([int(re.search(r"\d+", c.text).group(0)) for c in q[0] if re.search(r"\d", c.text)] or [1 << 30])
        out.sort(key=num)
        end = N("ret", text="return;") if u.ret() == "void" else None
        if end:
            for _c, b in out:
                _tailrets(b, "return;", True)
            out = [(cs, b) for cs, b in out if not (cs[0].text.startswith("default") and len(b) == 1 and
                                                    b[0].kind == "break")]
        sw = n.then[-1]
        sw.cond, sw.body = x, [y for cs, b in out for y in cs + b]
        lst[:] = [y for y in lst[:i] if not any(y is q for q in drop)] + [sw] + ([end] if end else [])
        return True
    return False


_KRET = re.compile(r"^return (?:\((?:bool|int|unsigned char|char)\))?\(?(t\d+|true|false|-?\d+)\)?;$")


def retflip(u):
    """The other constant's return last: `if (!c) { S; return 1; } T; return 0;` as `if (c) { T; return 0; } S;
    return 1;`, through the arms that end the function (c2 puts the arm that falls into the shared return last:
    0100fb00)."""
    def const(b):
        """(value, nodes) of the constant return that ends b."""
        m = b and b[-1].kind == "ret" and _KRET.match(b[-1].text)
        if not m:
            return None, 0
        if not m.group(1).startswith("t") or m.group(1) == "true":
            return m.group(1), 1
        d = len(b) > 1 and b[-2].kind == "stmt" and re.match(r"^%s = (?:\(\w+\))?\(?(?:\(\w+\))?(true|false|-?\d+)\)?;$" %
                                                           m.group(1), b[-2].text)
        return (d.group(1), 2) if d else (None, 0)
    b = u.body
    k1, n1 = const(b)
    if k1 is None or len(b) < n1 + 1:
        return False
    tail = b[-n1:]
    del b[-n1:]
    found = {}

    def scan(lst):
        for x in lst:
            if x.kind == "if":
                for a in (x.then, x.els or []):
                    k, _n = const(a)
                    if k is not None and k != k1:
                        found[k] = a[-_n:]
                    scan(a)
    scan(b[-1:] + b[:0])
    last = next((x for x in reversed(b) if x.kind == "if"), None)
    if last is not None:
        scan([last])
    if len(found) != 1:
        b.extend(tail)
        return False
    (k2, other), = found.items()

    def strip(lst):
        k, n = const(lst)
        if k == k2:
            del lst[-n:]
            if lst and lst[-1].kind == "if":
                strip(lst[-1].then)
                strip(lst[-1].els or [])

    def flip(lst):
        k, n = const(lst)
        if k == k2:
            strip(lst)
            return
        if not falls(lst):
            return
        fliplast(lst)

    def fliplast(lst):
        j, x, hit = len(lst) - 1, None, []

        def has(q):
            if const(q)[0] == k2:
                hit.append(1)
            for y in q:
                if y.kind == "if":
                    has(y.then)
                    has(y.els or [])
        while j >= 0 and not hit:                  # the last test with the other return in it
            x = lst[j]
            if x.kind == "if":
                has(x.then)
                has(x.els or [])
            j -= not hit
        if not hit:
            lst.extend(copy.deepcopy(tail))
            return
        rest = lst[j + 1:]
        if not rest:
            if x.els is None and not falls(x.then):
                x.cond = degoto.negate(x.cond)
                new = x.then
                x.then = copy.deepcopy(tail)
                del lst[j + 1:]
                flip(new)
                lst.extend(new)
                return
            flip(x.then)
            if x.els is not None:
                flip(x.els)
            else:
                x.els = copy.deepcopy(tail)
            return
        if x.els or falls(x.then):
            lst.extend(copy.deepcopy(tail))
            return
        x.cond = degoto.negate(x.cond)
        new = x.then
        x.then = rest + copy.deepcopy(tail)
        del lst[j + 1:]
        flip(new)
        lst.extend(new)
    fliplast(b)
    if not falls(b):
        return False
    b.extend(copy.deepcopy(other))
    return True


def nullsplit(u):
    """`if (p == 0) { m = 0; } else { S; m = p; R }` as `if (p != 0) { S; m = p; } else { m = 0; } if (m != 0) { R }`:
    the null arm of a new sent past the test that follows it (00ada110's `if (m) m->AddRef()`)."""
    changed = False
    for lst, _i, n, _p in list(walk_nodes(u.body)):
        if n.kind != "if" or not n.els:
            continue
        m = re.match(r"^(t\d+) (==|!=) (?:\(int\))?\(?0\)?$", core(n.cond))
        if not m:
            continue
        nul, full = (n.then, n.els) if m.group(2) == "==" else (n.els, n.then)
        z = len(nul) == 1 and nul[0].kind == "stmt" and re.match(r"^(t\d+) = (?:\(int\))?\(*(?:\(int\))?0\)*;$", nul[0].text)
        if not z:
            continue
        v = z.group(1)
        k = [j for j, x in enumerate(full) if x.kind == "stmt" and
             re.match(r"^%s = (?:\(int\))?\(*%s\)*;$" % (v, m.group(1)), x.text)]
        if not k or k[0] + 1 == len(full) or any(x.kind not in ("stmt", "if") for x in full[k[0] + 1:]):
            continue
        R = full[k[0] + 1:]
        _rename(R, {m.group(1): v})
        n.cond, n.then, n.els = "%s != (int)0" % m.group(1), full[:k[0] + 1], nul
        i = degoto._idx(lst, n)
        lst.insert(i + 1, N("if", cond="%s != (int)0" % v, then=R))
        changed = True
    return changed


_SLOTDECL = re.compile(r"^\s*(int|float|unsigned char|char|bool|short|unsigned short|double) (v_\w+|x\d+)(\[\d+\])?;$")


def slotscope(u):
    """A slot whose address goes to one call after another, declared in a block of its own round each (00c008c0: `{ void*
    val; if (get(id, &val)) .. }`): c2 then gives the slots in that order and can end the function in a jump."""
    decl = {}
    for d in u.decls:
        m = _SLOTDECL.match(d)
        if m:
            decl[m.group(2)] = (d, None)
    for lst, _i, n, _p in walk_nodes(u.body):
        m = n.kind == "stmt" and _SLOTDECL.match(n.text)
        if m:
            decl[m.group(2)] = (n.text, n)
    changed = False
    for v, (d, node) in decl.items():
        rx, ad = re.compile(r"\b%s\b" % v), re.compile(r"(?<!\*\))&\(?%s\b(?!\[[1-9])" % v)
        lst = u.body
        while True:
            at = [k for k, x in enumerate(lst) if x is not node and rx.search("\n".join(degoto.emit([x])))]
            if len(at) == 1 and lst[at[0]].kind in ("if", "do", "while", "for"):
                x = lst[at[0]]
                if rx.search(x.cond or x.text or ""):
                    break
                subs = [q for q in (x.then, x.els, x.body) if q and rx.search("\n".join(degoto.emit(q)))]
                if len(subs) == 1:
                    lst = subs[0]
                    continue
            break
        if len(at) < 2:
            continue
        own = lambda x: (x.text or "") if x.kind == "stmt" else (x.cond or "")
        st = [k for k in at if ad.search(own(lst[k]))]
        if len(st) < 2 or st[0] != at[0]:
            continue
        if any(x.kind == "stmt" and re.match(r"^(?:%s(?:\[\d+\])?|\*\([\w ]+\*\)&\(?%s\)?) = " % (v, v), x.text) for _l, _i, x, _p in walk_nodes(u.body)):
            continue                  # (the program sets it itself: a value may pass from one use to the next)
        groups = [(a, max(k for k in at if k < b)) for a, b in zip(st, st[1:] + [len(lst)])]
        for a, b in reversed(groups):
            lst[a:b + 1] = [N("blk", text="}", parts=[("{", [N("stmt", text=d.strip())] + lst[a:b + 1])])]
        if node is None:
            u.decls.remove(d)
        else:
            for l2, _i, n, _p in walk_nodes(u.body):
                if n is node:
                    del l2[degoto._idx(l2, n)]
                    break
        changed = True
    return changed


def slotblock(u):
    """The frame's arrays and slots in one block that ends at their last use: a last call after it can be a jump
    (00e893a0: a local's address given out keeps the frame alive while the local is in scope)."""
    ds = [(d, m.group(2)) for d in u.decls if (m := _SLOTDECL.match(d))]
    if not ds:
        return False
    rx = re.compile(r"\b(?:%s)\b" % "|".join(v for _d, v in ds))
    has = lambda q: rx.search("\n".join(degoto.emit(q)))
    lst = u.body
    while True:
        at = [k for k, x in enumerate(lst) if has([x])]
        if len(at) == 1 and lst[at[0]].kind == "if" and not rx.search(lst[at[0]].cond or ""):
            subs = [q for q in (lst[at[0]].then, lst[at[0]].els) if q and has(q)]
            if len(subs) == 1:
                lst = subs[0]
                continue
        break
    if not at or at[-1] + 1 == len(lst) or any(x.kind == "case" for x in lst[at[0]:at[-1] + 1]):
        return False
    if os.environ.get("L2C_W2STRUCT", "1") == "1":
        # an address kept in a temporary that is read after the block (`t = &v; ..; } f(t)`): the slot is gone by then,
        # and cl drops its stores (00939950)
        body = "\n".join(degoto.emit(lst[at[0]:at[-1] + 1]))
        body = re.sub(r"\*\([\w ]+\*+\)\s*&(?=v_)", "", body)      # (a value read from the slot is no address: 01045190)
        rest = "\n".join(degoto.emit(lst[at[-1] + 1:]))
        if any(re.search(r"\b%s\b" % t, rest) for t in
               re.findall(r"\b(t\d+) = [^;\n]*&(?:%s)\b" % "|".join(v for _d, v in ds), body)):
            return False
    lst[at[0]:at[-1] + 1] = [N("blk", text="}", parts=[("{", [N("stmt", text=d.strip()) for d, _v in ds] +
                                                       lst[at[0]:at[-1] + 1])])]
    u.decls = [d for d in u.decls if not any(d is x for x, _v in ds)]
    return True


def partint(text):
    """A local int slot set one byte (or short) at a time and read as an int: a volatile read, which c2 does not put off
    past the pushes (00814b80's bool passed on as an int)."""
    out = text
    for m in set(re.findall(r"\*\(unsigned (?:char|short)\*\)&(v_\w+(?:\[\d+\])?) = ", text)):
        out = re.sub(r"= \(int\)\(\((?:\*\(int\*\)&)?%s\)\);" % re.escape(m), "= *(volatile int*)&%s;" % m, out)
    return out if out != text else None


def _tree(*fns):
    """The rules on a text's tree, one after another; None where they change nothing."""
    def run(text):
        need = NEED.get(fns)
        Unit.read(text)                           # (its Fail first, as without need)
        if need and not need(text):
            return None
        u = Unit(text)
        ch = False
        for f in fns:
            ch |= bool(f(u))
        x = u.text() if ch else None
        return x if x != text else None
    return run


def flagchar(text):
    """An int read only as `(unsigned char)(t)`, set by a byte call or a comparison: a char itself (00e26a90,
    `cond = (char)(f() == n)`: sete al, no xor ahead)."""
    ch = False
    for v in re.findall(r"(?m)^    int (t\d+);$", text):
        if "(unsigned char)(%s)" % v not in text:
            continue
        rx = r"\b%s\b" % v
        n = len(re.findall(rx, text))
        sets = len(re.findall(r"(?m)^\s*%s = \(int\)" % v, text))
        reads = len(re.findall(r"\(unsigned char\)\(%s\)" % v, text))
        if sets < 2 or not reads or 1 + sets + reads != n or not re.search(
                r"(?m)^\s*%s = \(int\)\(.*(?:==|!=|<|>) .*\);$" % v, text):
            continue
        text = re.sub(r"(?m)^    int %s;$" % v, "    unsigned char %s;" % v, text)
        text = re.sub(r"(?m)^(\s*)%s = \(int\)" % v, r"\1%s = (unsigned char)" % v, text)
        ch = True
    return text if ch else None


def paramslot(text):
    """A byte local c2 put in a dead parameter's home (`*(unsigned char*)&(a4) = ..`): a local that starts as the
    parameter, which then keeps its own register (008dde50)."""
    m = re.search(r"(?m)^\{\n", text[text.find("FUN_", text.rfind("\nextern \"C\"")):])
    at = text.find("FUN_", text.rfind("\nextern \"C\"")) + m.end() if m else -1
    ch = False
    for a in dict.fromkeys(re.findall(r"\*\(unsigned char\*\)&\((a\d+)\) = ", text)):
        if at < 0 or not re.search(r"\bint %s[,)]" % a, text[:at]):
            continue
        b = text[at:].replace("*(unsigned char*)&(%s)" % a, "*(unsigned char*)&(hs_%s)" % a)
        b = b.replace("(unsigned char)(%s)" % a, "(unsigned char)(hs_%s)" % a)
        text = text[:at] + "    int hs_%s = %s;\n" % (a, a) + b
        ch = True
    return text if ch else None


def retarm(u):
    """`if (c) p = e; return p;` as `if (c) return e; return p;` (c2 makes a cmov of the first: 00ebfd50)."""
    ch = False
    for lst, i, n, _p in list(walk_nodes(u.body)):
        if n.kind != "ret" or not i or lst[i - 1].kind != "if" or lst[i - 1].els or len(lst[i - 1].then) != 1:
            continue
        r = re.match(r"^return (?:\(\w+\))?\((\w+)\);$", n.text)
        x = lst[i - 1].then[0]
        m = r and x.kind == "stmt" and re.match(r"^%s = (.*);$" % r.group(1), x.text)
        if m:
            lst[i - 1].then[0] = N("ret", text="return %s;" % m.group(1))
            ch = True
    return ch


def sentinel(u, flip=False):
    """`if (c) { if (d) v = 1; else return E; } else v = 2;` as the search for a value with 0 for none: `else v = 0;`,
    then `if (v == 0) return E;` (c2 sends the arm that knows past the test: 00ebfd50). flip: the arms turned round."""
    for lst, i, n, _p in list(walk_nodes(u.body)):
        if n.kind != "if" or not n.els or not falls([n]):
            continue
        ends = []

        def leaves(x):
            for a in (x.then, x.els or []):
                if a and a[-1].kind == "if" and a[-1].els:
                    leaves(a[-1])
                else:
                    ends.append(a)
        leaves(n)
        rets = [a for a in ends if a and a[-1].kind == "ret"]
        rest = [a for a in ends if not any(a is r for r in rets)]
        ms = [a and a[-1].kind == "stmt" and re.match(r"^(t\d+) = \(int\)\(*(?:\(int\))?\(?(-?\d+)\)*;$", a[-1].text) for a in rest]
        if not rets or len(rest) < 2 or not all(ms) or len({m.group(1) for m in ms}) != 1 or \
                any(int(m.group(2)) == 0 for m in ms) or len({r[-1].text for r in rets}) != 1 or any(len(r) != 1 for r in rets):
            continue
        v, back = ms[0].group(1), rets[0][0]
        for r in rets:
            r[0] = N("stmt", text="%s = (int)0;" % v)
        i = degoto._idx(lst, n)
        lst.insert(i + 1, N("if", cond="%s == (int)0" % v, then=[back], els=None))
        if flip:
            n.then, n.els, n.cond = n.els, n.then, degoto.negate(n.cond)
        return True
    return False


def joinslots(text):
    """Arrays of the frame that touch, one array: the pieces of one struct (a message whose end the callee reads: kept
    apart, c2 drops the stores of a piece nobody takes the address of: 00e9a470)."""
    i = text.rfind("\nextern \"C\"")
    head, t = text[:i], text[i:]
    dx = r"(?m)^ +int v_l(\d+)\[(\d+)\];\n"
    d = {int(a): int(n) for a, n in re.findall(dx, t)}
    if len(d) != len(re.findall(dx, t)):
        return None                                   # (a name declared in two blocks)
    ch = False
    for o in sorted(d, reverse=True):
        while o in d and o - 4 * d[o] in d:
            q, n = o - 4 * d[o], d[o]
            k = d.pop(q)
            d[o] = n + k
            t = re.sub(r"(?m)^ +int v_l%d\[\d+\];\n" % q, "", t)
            m = re.search(r"(?m)^ +int v_l%d\[\d+\];\n" % o, t)
            t = t[:m.start()] + t[m.end():]
            t = re.sub(r"(?<![&\w])v_l%d\b(?!\[)" % o, "(*(int(*)[%d])&v_l%d[0])" % (n, o), t)
            b = t.index("{\n") + 2
            t = t[:b] + "    int v_l%d[%d];\n" % (o, d[o]) + t[b:]
            t = re.sub(r"\bv_l%d\[(\d+)\]" % q, lambda m: "v_l%d[%d]" % (o, n + int(m.group(1))), t)
            t = re.sub(r"&v_l%d\b(?!\[)" % q, "&v_l%d[%d]" % (o, n), t)
            t = re.sub(r"\bv_l%d\b(?!\[)" % q, "(*(int(*)[%d])&v_l%d[%d])" % (k, o, n), t)
            ch = True
    return head + t if ch else None


_CONSTRET = re.compile(r"^\(*(?:\(\w+\)\(*)?(-?\d+|true|false)\)*$")


def earlyret(u):
    """`if (a) { if (b) { .. } } return K;` as `if (!a) return K; if (!b) return K; ..`, a switch's breaks returns too
    (00e22550: c2 then saves each register where it is first needed, not all at the top)."""
    b, void = u.body, u.ret() == "void"
    if b and b[-1].kind == "ret" and b[-1].text != "return;":
        e = re.match(r"^return (.*);$", b[-1].text).group(1)
        cut, t = 1, re.match(r"^(?:\(\w+\))?\(*(t\d+)\)*$", e)
        if t and len(b) > 1 and b[-2].kind == "stmt" and (m := _DEF.match(b[-2].text)) and m.group(1) == t.group(1):
            cut, e = 2, m.group(2)
        m = _CONSTRET.match(e)
        if not m:
            return False
        ret = N("ret", text="return %s;" % m.group(1))
    elif void:
        cut, ret = int(bool(b) and b[-1].kind == "ret"), N("ret", text="return;")
    else:
        return False
    n = [0]

    def brk(lst):
        for k, x in enumerate(lst):
            if x.kind == "break":
                lst[k] = copy.deepcopy(ret)
                n[0] += 1
            elif x.kind == "if":
                brk(x.then)
                brk(x.els or [])

    def go(lst):
        while lst and lst[-1].kind == "if":
            x = lst[-1]
            if x.els:
                go(x.then)
                go(x.els)
                return
            if len(x.then) < 2 and x.then[0].kind == "stmt":
                break
            lst[-1:] = [N("if", cond=degoto.negate(x.cond), then=[copy.deepcopy(ret)], els=None)] + x.then
            n[0] += 1
        if lst and lst[-1].kind == "switch":
            brk(lst[-1].body)
        if falls(lst):
            lst.append(copy.deepcopy(ret))
    last = b[len(b) - cut:]
    del b[len(b) - cut:]
    go(b)
    if not n[0]:
        b.extend(last)
        return False
    return True


_FIELD = re.compile(r"^\(int\)\(*(?:\(int\))?\(*\*\(int\*\)\(\(char\*\)\((?:t\d+|self|a\d+)\) \+ \d+\)\)*$")


def reread(u):
    """A member read once and kept, read again at each use where no call comes between (c2 makes the one load of it)."""
    after, defs, every = None, definitions(u), None
    sets = collections.Counter(q for q, _e, _n in defs)
    ch = False
    for v, e, n in defs:
        e = _DEF.match(n.text).group(2)          # (as it is now: a member read before it may be written into it)
        if sets[v] != 1 or not _FIELD.match(e):
            continue
        base = re.search(r"\(char\*\)\((\w+)\)", e).group(1)
        if sets[base] > 1:
            continue
        after = after or liveness(u)[0]          # (before the first change)
        rx = re.compile(r"\b%s\b" % v)
        if every is None:                        # (as they are since the last change)
            every = [x for _l, _i, x, _p in walk_nodes(u.body)]
            calls = [after[id(x)] for x in every if id(x) in after and CALL.search(
                (x.text if x.kind == "stmt" else x.cond) or "")]
            stores = [x for x in every if id(x) in after and x.kind == "stmt" and x.text.startswith("*(")]
        if any(v in a for a in calls):           # (n itself makes no call and is no store)
            continue
        at = re.search(r"\(char\*\)\(\w+\) \+ (\d+)\)", e).group(1)
        st = re.compile(r"^\*\(\w[\w ]*\*\)\(\(char\*\)\(.*?\) \+ %s\) [-+|&^]?= " % at)
        if any(st.match(x.text) and v in after[id(x)] for x in stores):
            continue                                 # (written while the old value is still wanted: 00c446d0)
        nodes = [x for x in every if x is not n and (x.text and v in x.text or x.cond and v in x.cond)]
        if sum(len(rx.findall(getattr(x, f) or "")) for x in nodes for f in ("text", "cond")) < 2:
            continue
        for x in nodes:
            for f in ("text", "cond"):
                if getattr(x, f):
                    setattr(x, f, rx.sub(lambda _m: "(%s)" % e, getattr(x, f)))
        for lst, _i, x, _p in walk_nodes(u.body):
            if x is n:
                del lst[degoto._idx(lst, n)]
                break
        ch, every = True, None
    return ch


_LOAD = re.compile(r"^(\s*)(t\d+) = \(\w+\)\(+(?:\(int\)\(?)?\*\((?:unsigned )?(?:int|short|char)\*\)\(\(char\*\)[^;]*;$")


def ldswap(text, which=None):
    """Two loads after one another, the other one first (which: only the k-th pair; None: every pair). c2 gives the
    registers in this order (00ba30c0, 00e6a250)."""
    at = _loadpairs(text)
    if not at or which is not None and which > len(at):
        return None
    ls = text.split("\n")
    for k in at if which is None else at[which - 1:which]:
        ls[k], ls[k + 1] = ls[k + 1], ls[k]
    return "\n".join(ls)


@textmemo.memo
def _loadpairs(text):
    """The lines that start such a pair."""
    ls, k, out = text.split("\n"), 0, []
    loads = [_LOAD.match(l) for l in ls]
    while k + 1 < len(ls):
        a, b = loads[k], loads[k + 1]
        if a and b and a.group(1) == b.group(1) and not CALL.search(ls[k] + ls[k + 1]) and \
                not re.search(r"\b%s\b" % a.group(2), ls[k + 1]) and not re.search(r"\b%s\b" % b.group(2), ls[k]):
            out.append(k)
            k += 2
        else:
            k += 1
    return tuple(out)


def sparam(text):
    """A parameter only passed on to calls as an object of one dword (a predicate: c2 then pushes it from its home
    each time, with no register for it over a loop: 006df120)."""
    i = text.rfind("\nextern \"C\"")
    if i < 0:
        return None
    head, t = text[:i], text[i:]
    sig = t[:t.find("{")]
    ps = []
    for a in re.findall(r"\bint (a\d+)\b", sig):
        n = len(re.findall(r"\b%s\b" % a, t)) - 1
        uses = re.findall(r"\bFUN_[0-9a-f]{8}\([^;]*?\(unsigned int\)\(\(int\)\(%s\)\)" % a, t)
        if n and n == len(uses) == len(re.findall(r"\(unsigned int\)\(\(int\)\(%s\)\)" % a, t)):
            ps.append(a)
    if not ps:
        return None
    for m in re.finditer(r"\b(FUN_[0-9a-f]{8})\(", t[len(sig):]):         # (the callees' declarations)
        q = len(sig) + m.end() - 1
        args = _split(t[q + 1:degoto._pend(t, q)])
        ks = [k for k, x in enumerate(args) if core(x) in ps]
        d = ks and re.search(r"\b%s\(([\w ,*&]+)\);" % m.group(1), head)
        if d:
            ts = d.group(1).split(",")
            for k in ks:
                if k < len(ts):
                    ts[k] = " il2c_dw" if k else "il2c_dw"
            head = head[:d.start(1)] + ",".join(ts) + head[d.end(1):]
    for a in ps:
        t = re.sub(r"\(unsigned int\)\(\(int\)\(%s\)\)" % a, a, t)
        t = t.replace("int " + a, "il2c_dw " + a, 1)
    return "struct il2c_dw { int x; };\n" + head + t


def _split(x):
    """The arguments of a call's text."""
    out, d, a = [], 0, 0
    for k, c in enumerate(x):
        d += (c in "([") - (c in ")]")
        if c == "," and not d:
            out.append(x[a:k])
            a = k + 1
    return out + [x[a:]]


def unreduce(u):
    """`c = p - 4; d = 4 - q; do { .. c .. c = c - 4; n = (d + c) >> 2; } while (n > 1);`: p itself goes down and n is
    `(p - q) >> 2` each time (006df120, a sort_heap: `for (; 1 < last - first; --last)`)."""
    one = lambda x, rx: x.kind == "stmt" and re.match(rx, x.text)
    for lst, i, n, _p in list(walk_nodes(u.body)):
        if n.kind != "if" or n.els or not n.then or n.then[-1].kind != "do":
            continue
        lp, pre = n.then[-1], n.then[:-1]
        b = lp.body
        if len(b) < 4 or lp.cond != n.cond:
            continue
        st = one(b[-3], r"^(t\d+) = \(int\)\((t\d+) - \(int\)(\d+)\);$")
        su = one(b[-2], r"^(t\d+) = \(int\)\((t\d+) \+ (t\d+)\);$")
        sh = one(b[-1], r"^(t\d+) = \(int\)\((t\d+) >> \(int\)(\d+)\);$")
        if not (st and su and sh) or st.group(1) != st.group(2) or sh.group(2) != su.group(1) or su.group(3) != st.group(1):
            continue
        c, k, cnt = st.group(1), st.group(3), sh.group(1)
        txt = {m.group(1): m.group(2) for x in pre if (m := one(x, r"^(t\d+) = (.*);$"))}
        if len(txt) != 3 or len(pre) != 3:
            continue
        m1 = re.match(r"^\(int\)\(\(int\)\((a\d+)\) \+ \(int\)\(-(\d+)\)\)$", txt.get(c, ""))
        m2 = re.match(r"^\(int\)\((t\d+) - \(int\)\((a\d+)\)\)$", txt.get(su.group(2), ""))
        if not m1 or not m2 or m1.group(2) != k or core(txt.get(m2.group(1), "")) != k:
            continue
        P, Q = m1.group(1), m2.group(2)
        if len(re.findall(r"\b%s\b" % P, "\n".join(degoto.emit(b)))):
            continue
        div = 1 << int(sh.group(3))
        num = "(int)((int*)%s - (int*)%s)" % (P, Q) if div == 4 else "((%s - %s) >> %s)" % (P, Q, sh.group(3))
        rest = b[:-3]
        for _l, _j, x, _q in walk_nodes(rest):
            for f in ("text", "cond"):
                y = getattr(x, f)
                if y:
                    y = re.sub(r"\b%s\b" % c, "(%s - %s)" % (P, k), y)
                    setattr(x, f, re.sub(r"\b%s\b" % cnt, num, y))
        i = degoto._idx(lst, n)
        cond = re.sub(r"\b%s\b" % cnt, num, lp.cond)
        a = i
        while a and lst[a - 1].kind == "stmt" and (m := _DEF.match(lst[a - 1].text)) and i - a < 3:
            a -= 1
        lst[a:i + 1] = [N("for", text="; %s; %s = %s - %s" % (cond, P, P, k), body=rest)]
        return True
    return False


def u64(text):
    """A 64-bit call result whose high half is read with `>> 32`: unsigned (no sign extension of edx)."""
    if not re.search(r"\(t\d+ >> \(int\)32\)", text) or "unsigned __int64" in text:
        return None
    return text.replace("__int64", "unsigned __int64")


_BT = re.compile(r"\(unsigned char\)\(\(unsigned char\)\((t\d+)\) & \(unsigned char\)(\d+)\)")


def _fold(text):
    import callfold
    return callfold.fold(text)


def _twice(text):
    """Do two lines after one another set variables to the same expression?"""
    last = None
    for l in text.split("\n"):
        k = l.find(" = ")
        e = l[k:] if k > 0 else None
        if e is not None and e == last:
            return True
        if l.strip():
            last = e
    return False


def _has(rx):
    return lambda t, rx=re.compile(rx, re.M): rx.search(t) is not None


# Rules -> need(text): False where they cannot change anything, so that no tree is made. Each asks for something every
# change of the rule starts from, and can only err on the side of True. (A rule without one always gets its tree; two
# rules that run on one tree are listed together.)
_ELSE = lambda t: "} else" in t
_SWITCH = lambda t: "switch (" in t
_STORES = _has(r"^\s*\*\(\w[\w ]*\*\)\(\(char\*\).*\n\s*\*\(\w[\w ]*\*\)\(\(char\*\)")
_SLOTS = _has(r"^\s*(?:int|float|unsigned char|char|bool|short|unsigned short|double) (?:v_\w+|x\d+)(?:\[\d+\])?;$")
_ONCE = _has(r"while \(\s*0\s*\)")
NEED = {
    (zerosplit,): lambda t: "= (int)((int)0);" in t,
    (keepadd,): _has(r"^\s*[ta]\d+ = .* [+-] (?:\(int\))?\(?-?\d+\)*;$"),
    (accum,): _has(r"^\s*[ta]\d+ = .*\) [+-] \(int\)\d+\)*;$"),
    (slotscope,): lambda t: "&" in t and _SLOTS(t),
    (slotblock,): _SLOTS,
    (altaddr,): _twice,
    (switchzero,): _SWITCH,
    (swbreak,): _SWITCH,
    (storeorder,): _STORES,
    (swbreak, storeorder): lambda t: _SWITCH(t) or _STORES(t),
    (retflip,): lambda t: t.count("return") > 1,
    (retvar,): lambda t: t.count("return") > 1,
    (retexpr,): lambda t: t.count("return") > 1 or "unsigned char t" in t,
    (nullsplit,): _ELSE,
    (nullarm,): _ELSE,
    (headdup,): _ELSE,
    (calldup, unwrap): lambda t: _ELSE(t) or _ONCE(t),
    (unwrap,): _ONCE,
    (unrotate,): lambda t: "do {" in t or "while (" in t,
    (bytesof,): lambda t: "(unsigned char)(" in t,
    (callargs,): _has(r"^\s*t\d+ = \(int\)FUN_[0-9a-f]{8}\("),
    (reread,): _has(r"^\s*[ta]\d+ = \(int\)\(*(?:\(int\))?\(*\*\(int\*\)\(\(char\*\)\((?:t\d+|self|a\d+)\) \+ \d+\)\)*;$"),
}


RULES = [("+zsplit", _tree(zerosplit)), ("+keepadd", _tree(keepadd)), ("+postinc", postinc), ("+partint", partint),
         ("+slotscope", _tree(slotscope)), ("+slotblock", _tree(slotblock)),
         ("+join+slotblock", lambda t: _tree(slotblock)(joinslots(t) or t)), ("+accum", _tree(accum)),
         ("+altaddr", _tree(altaddr)), ("+swzero", _tree(switchzero)), ("+retflip", _tree(retflip)),
         ("+nullsplit", _tree(nullsplit)), ("+bytelocal", bytelocal), ("+bytes", _tree(bytesof)),
         ("+retvar", _tree(retvar)), ("+bytes+retvar", _tree(bytesof, retvar)), ("+signbit", signbit),
         ("+bitfield", bitfield), ("+callargs", _tree(callargs)), ("+flagword", flagword),
         ("+nullarm", _tree(nullarm)), ("+headdup", lambda t: _tree(headdup)(t)),
         ("+cmpcalls", lambda t: _tree(cmpcalls)(_fold(t))), ("+unrot", _tree(unrotate)),
         ("+unrot-ret", _tree(lambda u: unrotate(u, True))), ("+retexpr", _tree(retexpr)),
         ("+retlast", _tree(retlast)), ("+calldup", _tree(calldup, unwrap)), ("+unwrap", _tree(unwrap)),
         ("+swbreak", _tree(swbreak)), ("+storeord", _tree(storeorder)),
         ("+swbreak+storeord", _tree(swbreak, storeorder)), ("+flagchar", flagchar), ("+paramslot", paramslot),
         ("+earlyret", _tree(earlyret)), ("+reread", _tree(reread)), ("+earlyret+reread", _tree(earlyret, reread)),
         ("+ldswap", ldswap), ("+ldswap1", lambda t: ldswap(t, 1)), ("+ldswap2", lambda t: ldswap(t, 2)),
         ("+sparam", sparam), ("+unreduce", _tree(unreduce)),
         ("+unreduce+sparam", lambda t: sparam(_tree(unreduce)(t) or t)), ("+join", joinslots),
         ("+sentinel-flip", _tree(lambda u: sentinel(u, True), retarm)), ("+u64", u64),
         ("+u64+slotblock", lambda t: _tree(slotblock)(u64(t)))]
# (a text goes through a rule once: ALL and ALLE below start with the same rules, and so do the single ones)
RULES = [(tag, textmemo.memo(fn)) for tag, fn in RULES]
# rules that go together: each applied to what the one before left
ALL = ["+u64", "+flagchar", "+paramslot", "+partint", "+accum", "+altaddr", "+bytelocal", "+bytes", "+signbit", "+bitfield",
       "+callargs", "+zsplit", "+postinc", "+keepadd", "+nullarm", "+headdup", "+calldup", "+unwrap", "+cmpcalls",
       "+swbreak", "+unrot", "+retexpr"]
ALLE = ALL[:-1] + ["+join", "+earlyret", "+reread"]       # early returns instead of a joined one


def chain(text, tags):
    fn = dict(RULES)
    n = 0
    for g in tags:
        try:
            x = fn[g](text)
        except Exception:
            x = None
        if x and x != text:
            text = x
            n += 1
    return text, n


def variants(vs, limit=220, late=lambda: False):
    """[(name, text)]: each rule on the first readings of vs, the rules together on every reading, then each rule on
    the rest. late(): no time for more, what there is so far is kept (00d070f0: 50 of its 60 seconds went here)."""
    out, have = [], {t for _n, t in vs}

    def add(n, t):
        if t and t not in have and len(out) < limit:
            have.add(t)
            out.append((n, t))

    def single(rs):
        for name, t in rs:
            for tag, fn in RULES:
                if late():
                    return
                try:
                    add(name + tag, fn(t))
                except Exception:
                    continue
    st = [x for x in vs if x[0].startswith("swg") or not re.search(
        r"\+(?:void|value|raise|x87var|switch)\b", x[0])]
    st = st[:3] + sorted(st[3:], key=lambda x: (not x[0].startswith("regs")) + 2 * bool(re.search(
        r"rsall|fpgroup", x[0])))
    single(st[:3])
    for name, t in st:
        for tag, tags in (("+bf", ALL), ("+bfe", ALLE)):
            x, n = chain(t, tags)
            if n > 1:
                add(name + tag, x)
        if len(out) > limit // 2 or late():
            break
    single(st[3:])
    return out
