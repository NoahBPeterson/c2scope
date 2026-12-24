"""refptr.py: reference-counted pointers as objects (il2c_lift, /O2 C++).

A smart pointer's constructor, destructor and assignment are small inline functions; what they leave is always the same:

    copy        if (p) p->AddRef();
    destroy     if (p) p->Release();
    assign      if (q != p) { old = p; if (q) q->AddRef(); p = q; if (old) old->Release(); }

The lift writes those out as loads, tests and calls. The behaviour is the original's, but cl gives values, objects and
their scopes other numbers, and copies, registers and frame slots come out otherwise. Here the text uses one class for
each pair of virtual functions (AddRef in slot K, Release in slot L):

    assign      `*(il2c_rp0_1*)(..) = *(il2c_rp0_1*)(..);`
    by value    an AddRef right before a call that is given the pointer, and no Release for it here: the callee's
                parameter is the class, copied into the argument's place, and the callee destroys it
    local       an AddRef (or a zero, and the address given away) whose Release stands at every way out of the block:
                an object with that scope

A function without an exception frame has callees that throw nothing (`throw()` on their declarations), or an object
with a destructor would bring one.

L2C_REFPTR=0 turns the file off, L2C_REFPTR=assign,value,.. keeps those rules only.
"""
import os

import objforms
import textre as re

_SET = os.environ.get("L2C_REFPTR", "1")
ON = _SET != "0"
STEPS = ("assign", "value", "local") if _SET in ("0", "1") else tuple(_SET.split(","))
PAIRS = 1                                          # Release's slot is AddRef's + 1

_IF = re.compile(r"^( *)if \((.+) != \(int\)0\) \{$")
_VCALL = re.compile(r"^ *(?:t\d+ = \(\w[\w ]*\))?\(\(il2c_vc\d+\*\)\((.+)\)\)->s(\d+)\(\);$")
_MCALL = re.compile(r"^ *(?:t\d+ = \(\w[\w ]*\))?\(\(C_[0-9a-f]+\*\)\((?=.*\)->(FUN_[0-9a-f]+)\(\);$)(.+)\)\)->FUN_[0-9a-f]+\(\);$")
_SET1 = re.compile(r"^( *)(t\d+|v_l\d+) = \(int\)\((.*)\);$")
_LOAD = re.compile(r"^\*\((?:volatile )?int\*\)(\(.*\))$")
_VAR = r"(?:t\d+|a\d+)"
_CTRL = re.compile(r"^ *(?:\}|\} else \{|(?:else )?if \([^;]*\{|\{|return.*;|break;|il2c_r[pf]\w+ rp\d+.*;)$")
_MEM = re.compile(r"^ *(?:(?:\*\(int\*\)&\()?(v_l\d+|x\d+|a\d+)\)?|(\(\*\(int\*\)&v_l\d+\[\d+\]\))) = \(int\)\((.*)\);$")
_JUMP = re.compile(r"\b(?:goto|return|break|continue)\b")
_PURE = re.compile(r"^ *(?:t\d+|(?:v_l\d+)|\(\*\([\w ]+\*\)&v_l\d+\[\d+\]\)|\*\([\w ]+\*\)&\([vxa]\w*\)) = ")
_CALL = re.compile(r"->|\b[A-Za-z_]\w*\(|__(?:cdecl|stdcall|thiscall|fastcall)\b")


def ind(l):
    return len(l) - len(l.lstrip(" "))


def un(e):
    return objforms.strip(e)


def close(ls, i):
    """The line that ends the block opened on line i (a `}` of the same indentation), or None."""
    n = ind(ls[i])
    for j in range(i + 1, len(ls)):
        if ls[j].strip() and ind(ls[j]) <= n:
            return j if ls[j].strip() == "}" else None
    return None


def called(l):
    """(pointer, function) of `p->f();` or None: a virtual function by its slot, a member function by its name."""
    v = _VCALL.match(l)
    if v:
        return un(v.group(1)), int(v.group(2))
    v = _MCALL.match(l)
    return v and (un(v.group(2)), v.group(1))


def guard(ls, i):
    """(pointer, function, last line, returned) of `if (p != 0) { p->sN(); }` at line i, or None. returned: a `return;`
    stands inside (the function's last statement, which cl reached by a jump of its own)."""
    m = _IF.match(ls[i]) if i < len(ls) else None
    if not m:
        return None
    x, j, al = un(m.group(2)), i + 1, None
    s = _SET1.match(ls[j])
    if s and un(s.group(3)) == x:
        al, j = s.group(2), j + 1
    v = called(ls[j]) if j < len(ls) else None
    if not v or v[0] not in (x, al):
        return None
    j += 1
    ret = ls[j].strip() == "return;"
    j += ret
    if ls[j].strip() != "}" or ind(ls[j]) != len(m.group(1)):
        return None
    return x, v[1], j, ret


def _uses(ls, v, skip=()):
    r = re.compile(r"\b%s\b" % re.escape(v))
    return [k for k, l in enumerate(ls) if k not in skip and v in l and r.search(l) and not re.match(r"^\s*\w[\w ]* %s(?:\[\d+\])?;$" % re.escape(v), l)]


def _write(l):
    """The variable a plain line sets, or None."""
    m = re.match(r"^ *(?:\*\([\w ]+\*\)&\()?(t\d+|v_l\d+|a\d+|x\d+)\)? = ", l)
    return m and m.group(1)


def _pure(l):
    """A line that only sets a variable of the function from values and loads."""
    return _PURE.match(l) is not None and not _CALL.search(l)


_LAST = re.compile(r"(?m)^( *)if \((t\d+) == \(int\)0\) \{\n\1    return;\n\1\}\n((?:\1t\d+ = \(int\)\(\2\);\n)?)"
                   r"(\1\(\([CI]?\w+\*\)\((?:t\d+)\)\)->\w+\(\);\n)\1return;$")


_AGAIN = re.compile(r"(?m)^(( *)if \(t\d+ != \(int\)0\) \{\n(?:\2    t\d+ = \(int\)\(t\d+\);\n)?\2    \(\(\w+\*\)\(t\d+\)\)->\w+\(\);\n)"
                    r"((?:\2    t\d+ = \(int\)\((?:v_l\d+|\(int\)\(a\d+\))\);\n)+)\2\}\n")


_ADDR = re.compile(r"(?m)^( *t\d+ = \(int\)\(\(int\)&(v_l\d+|x\d+|a\d+)\);\n)( *(?:\*\(int\*\)&\()?\2\)? = \(int\)\(.*\);\n)")


def last_release(text):
    """`if (p == 0) { return; } p->Release(); return;` at the end: the test every other release has. What cl kept in
    registers is read again after the test's end, not inside."""
    text = _AGAIN.sub(lambda m: m.group(1) + m.group(2) + "}\n" + re.sub(r"(?m)^    ", "", m.group(3)), text)
    return _LAST.sub(lambda m: "%sif (%s != (int)0) {\n%s%s}\n%sreturn;" % (
        m.group(1), m.group(2), re.sub(r"(?m)^(?=.)", "    ", m.group(3) + m.group(4)), m.group(1), m.group(1)), text)


def homes(ls):
    """A variable cl kept in a register and in its stack home: two names that always hold the same value (every line
    that sets one is followed by the copy to the other) are one."""
    k = 0
    while k < len(ls):
        m = re.match(r"^ *(t\d+) = \(int\)\((t\d+)\);$", ls[k])
        k += 1
        if not m or m.group(1) == m.group(2):
            continue
        v, h = m.groups()
        cp = lambda a, b: r"^ *%s = \(int\)\(%s\);$" % (a, b)
        ok = n = 0
        for a, b in ((v, h), (h, v)):
            for q, l in enumerate(ls):
                if a in l and _write(l) == a or re.search(r"\(%s = " % a, l) or "&" + a in l:
                    n += 1
                    ok += bool(re.match(cp(a, b), l) or re.match(cp(b, a), ls[q + 1]) and _write(l) == a)
        if n != ok or n < 3:
            continue
        r = re.compile(r"\b%s\b" % v)
        ls = [r.sub(h, l) for l in ls if not re.match(cp(v, h), l) and not re.match(cp(h, v), l) and
              not re.match(r"^ *int %s;$" % v, l)]
        k = 0
    return ls


class Unit:
    def __init__(self, text, lf):
        self.ls = text.split("\n")
        self.lf = lf
        self.used = set()                          # the classes to declare: AddRef's names
        self.rel = {}                              # AddRef (slot or function) -> Release
        self.n = 0
        self.jumped = jump_slots(lf)               # (a Release the code jumps to: tail_calls, not a destructor)
        ins = getattr(lf, "ins", None) or []
        self.eh = any("fs:[" in i.op_str for i in ins)
        self.slots = {guard(self.ls, i)[1] for i in range(len(self.ls)) if "!= (int)0) {" in self.ls[i] and guard(self.ls, i)}

    def pair(self, k, r, sure=False):
        """Is r the Release of AddRef k? Virtual ones stand side by side; functions are known by an assignment."""
        if type(k) is int or type(r) is int:
            if type(k) is not int or type(r) is not int or r != k + PAIRS:
                return False
        elif not sure and self.rel.get(k) != r:
            return False
        return self.rel.setdefault(k, r) == r

    def cls(self, k):
        self.used.add(k)
        return "il2c_rp%d" % k if type(k) is int else "il2c_rf%s" % k[4:]

    # ---- if (q != p) { .. } ------------------------------------------------------------------------------------

    def assign(self):
        i = 0
        while i < len(self.ls):
            if " != t" in self.ls[i] or " != (int)" in self.ls[i]:
                self._assign(i)
            i += 1

    def _assign(self, i):
        ls = self.ls
        m = re.match(r"^( *)if \((%s|\(int\)\(a\d+\)) != (t\d+)\) \{$" % _VAR, ls[i])
        e = m and close(ls, i)
        if not e:
            return False
        n = len(m.group(1))
        for a, b in ((un(m.group(2)), m.group(3)), (m.group(3), un(m.group(2)))):
            j, al, k = i + 1, None, None
            s = _SET1.match(ls[j])
            if s and un(s.group(3)) == a and not guard(ls, j) and not called(ls[j + 1]):
                al, j = s.group(2), j + 1
            g = guard(ls, j)
            if g and g[0] == a and not g[3]:
                k, j = g[1], g[2] + 1
            else:                                  # (a pointer known to be there: no test)
                s = _SET1.match(ls[j])
                q = j + 1 if s and un(s.group(3)) == a else j
                v = called(ls[q])
                if not v or v[0] not in (a, s and s.group(2)):
                    continue
                k, j = v[1], q + 1
            st = re.match(r"^ *\*\(int\*\)(\(.*\)) = \(int\)\((.*)\);$", ls[j])
            if not st:
                continue
            at = {}                                # what was read right before
            for q in range(i - 1, max(-1, i - 8), -1):
                d = _SET1.match(ls[q])
                if not d or ind(ls[q]) != n or not _pure(ls[q]):
                    break
                at.setdefault(d.group(2), q)
            c = un(st.group(2))
            if c not in (a, al) and not (al is None and c in at and un(_SET1.match(ls[at[c]]).group(3)) == a):
                continue
            g = guard(ls, j + 1)
            if not g or g[0] != b or g[3] or not self.pair(k, g[1], True):
                continue
            rest = ls[g[2] + 1:e]                  # (values cl kept in registers, read again after the calls)
            if any(not re.match(r"^ *t\d+ = \(int\)\((?:v_l\d+|\(int\)\(a\d+\)|t\d+)\);$", l) for l in rest):
                continue
            dst, src = st.group(1), None
            if b not in at:
                continue
            ld = _LOAD.match(_SET1.match(ls[at[b]]).group(3).strip())
            if not ld or objforms.addr(ld.group(1)) != objforms.addr(dst) or objforms.addr(dst) is None and \
                    un(ld.group(1)) != un(dst):
                continue
            inside, drop = set(range(i, e + 1)), {at[b]}
            if al is None and un(st.group(2)) != a:
                al = un(st.group(2))
            if al in at:
                inside.add(at[al])
                drop.add(at[al])
            if _uses(ls, b, inside | {at[b]}) or al and _uses(ls, al, inside):
                continue
            if a in at and not _uses(ls, a, inside | {at[a]}):
                x = _LOAD.match(_SET1.match(ls[at[a]]).group(3).strip())
                if x:
                    src = "*(%s*)%s" % (self.cls(k), x.group(1))
                    drop.add(at[a])
            c = self.cls(k)
            new = [m.group(1) + "*(%s*)%s = %s;" % (c, dst, src or "(int)(%s)" % a)] + [m.group(1) + l.strip() for l in rest]
            self.ls = [l for q, l in enumerate(ls[:i]) if q not in drop] + new + ls[e + 1:]
            return True
        return False

    # ---- f(p) with the class by value --------------------------------------------------------------------------

    def value(self):
        i = 0
        while i < len(self.ls):
            if "!= (int)0) {" in self.ls[i]:
                self._value(i)
            i += 1

    def _value(self, i):
        ls = self.ls
        g = guard(ls, i)
        if not g or g[3] or not re.match(r"^t\d+$", g[0]):
            return False
        t, k, e, _r = g
        gs = [(q, x) for q in range(len(ls)) if q != i and "!= (int)0) {" in ls[q] for x in [guard(ls, q)] if x and x[0] == t]
        if not any(q < i and x[1] == k for q, x in gs) and any(q > i and self.pair(k, x[1]) for q, x in gs):
            return False                           # (this one is the object's own)
        if not any(self.pair(k, s) for s in self.slots) and not any(x[1] == k for _q, x in gs):
            return False
        n, j = ind(ls[i]), e + 1
        while j < len(ls) and ind(ls[j]) == n and _pure(ls[j]):
            if _write(ls[j]) == t:
                return False
            j += 1
        if j >= len(ls) or ind(ls[j]) != n:
            return False
        arg = "(unsigned int)(%s)" % t
        if ls[j].count(arg) != 1 or "FUN_" not in ls[j]:
            return False
        c = self.cls(k)
        got = self._typed(j, arg, c)
        if not got:
            return False
        ls = got
        ls[j] = ls[j].replace(arg, "%s((int)(%s))" % (c, t))
        for q in range(j - 1, e, -1):              # what is computed after the copy is an argument to its left
            m = re.match(r"^ *(t\d+) = (\((?:int|unsigned char)\)\(.*\));$", ls[q])
            if m and len(_uses(ls, m.group(1))) == 2 and len(re.findall(r"\b%s\b" % m.group(1), ls[j])) == 1:
                ls[j] = re.sub(r"\b%s\b" % m.group(1), lambda _m: "(%s)" % m.group(2), ls[j])
                del ls[q]
                j -= 1
        self.ls = ls[:i] + ls[e + 1:]
        return True

    def _typed(self, j, arg, c):
        """The lines with the called function's declaration taking class c where line j passes arg, or None."""
        ls = self.ls
        p = ls[j].index(arg)
        ms = [m for m in re.finditer(r"\b(FUN_[0-9a-f]{8})\(", ls[j][:p])]
        if not ms:
            return None
        f, o = ms[-1].group(1), ms[-1].end() - 1
        z = objforms._close(ls[j], o)
        if z < p:
            return None
        args, d, s = [], 0, o + 1
        for q in range(o + 1, z + 1):
            ch = ls[j][q]
            if q == z or ch == "," and d == 0:
                args.append(ls[j][s:q].strip())
                s = q + 1
            d += (ch == "(") - (ch == ")")
        tys = []
        for a in args:
            m = re.match(r"^\(((?:unsigned |signed )?\w+\**)\)", a) or re.match(r"^\(?(il2c_\w+)\(", a)
            if not m:
                return None
            tys.append(m.group(1))
        at = args.index(arg)
        tys[at] = c
        uses = _uses(ls, f)
        decl = [q for q in uses if ls[q].startswith("extern \"C\" ") and ls[q].endswith(";") or ls[q].startswith("struct C_") or
                re.match(r"^\w[\w ]* __\w+ %s\(" % f, ls[q]) and ls[q].endswith(";")]
        if len(decl) != 1 or len(uses) != 2:
            return None
        q = decl[0]
        a = ls[q].index(f + "(") + len(f)
        b = objforms._close(ls[q], a)
        out = list(ls)
        out[q] = ls[q][:a + 1] + ", ".join(tys) + ls[q][b:]
        return out

    # ---- objects -----------------------------------------------------------------------------------------------

    def local(self):
        i = len(self.ls) - 1
        while i >= 0:
            if i < len(self.ls) and ("!= (int)0) {" in self.ls[i] and self._copy(i) or
                                     _MEM.match(self.ls[i]) and self._out(i)):
                pass
            i -= 1

    def _scope(self, i, groups, k, first):
        """The lines an object lives in whose counted pointers (groups: the names each is known by) are all released
        with k's Release: (last line, lines to drop, open) from line `first` in the block of line i, or None. open: its
        scope is the rest of the block."""
        ls, n = self.ls, ind(self.ls[i])
        end = next((q for q in range(first, len(ls)) if ls[q].strip() and ind(ls[q]) < n), len(ls))
        rel, clusters = {}, []
        for q in range(first, end):
            if "!= (int)0) {" in ls[q]:
                g = guard(ls, q)
                w = g and next((z for z, x in enumerate(groups) if g[0] in x), None)
                if w is not None and self.pair(k, g[1]):
                    rel[q] = g[2], w, g[3]
        q = first
        while q < end:                             # the releases of one way out stand together
            if q not in rel:
                q += 1
                continue
            z, got, lines = q, [], []
            while z < end and (z in rel or _pure(ls[z]) and ind(ls[z]) == ind(ls[q])):
                if z in rel:
                    got.append(rel[z][1])
                    lines += range(z, rel[z][0] + 1)
                    z = rel[z][0] + 1
                else:
                    z += 1
            if sorted(got) != list(range(len(groups))):
                return None
            clusters.append((q, lines, z))
            q = z
        if not clusters:
            return None
        drop, okret, stop, opened = set(), set(), None, False
        for q, lines, z in clusters:
            drop |= set(lines)
            ret = z < end and ls[z].strip().startswith("return") and ind(ls[z]) == ind(ls[q])
            if ret:
                okret.add(z)
            if ind(ls[q]) == n and (q, lines, z) == clusters[-1]:
                stop = max(lines)
                if ret and z + 1 >= end:           # only a return after it: the scope is the block's
                    opened, stop = True, z
                elif ret:
                    return None
            elif not ret:
                return None
        last = stop is None                        # (every way out returned)
        if last:
            stop, opened = end - 1, True
            while stop > first and not ls[stop].strip():
                stop -= 1
            if ind(ls[stop]) != n or stop not in okret and not self._leaves(first, stop, n):
                return None
        for q in range(first, stop + 1):
            if q in drop:
                continue
            if "goto " in ls[q] or re.match(r"^\s*L\w+:", ls[q]):
                return None
            if ls[q].strip().startswith("return") and q not in okret:
                return None
            if re.search(r"\b(?:break|continue);", ls[q]):     # (one that leaves the block the object is in)
                w, inside = ind(ls[q]), False
                for z in range(q - 1, first - 1, -1):
                    if ls[z].strip() and ind(ls[z]) < w:
                        w = ind(ls[z])
                        if re.match(r"^\s*(?:for|while|do|switch)\b", ls[z]):
                            inside = True
                            break
                if not inside:
                    return None
        return stop, drop, opened

    def _leaves(self, first, stop, n):
        """Does the `}` at line stop end an if / else whose two arms return?"""
        ls = self.ls
        o = next((q for q in range(stop - 1, first - 1, -1) if ind(ls[q]) <= n), None)
        return o is not None and ls[o].strip() == "} else {" and ls[stop - 1].strip().startswith("return") and \
            ls[o - 1].strip().startswith("return")

    def _caches(self, v, i, stop, given=(), drop=()):
        """The variables that hold what is in memory at v (`t = v;`, read again wherever it may have changed) in the
        lines i..stop, or None when one is used after a call without having been read again: a variable of its own.
        given: those that hold it at line i."""
        ls = self.ls
        rd = re.compile(r"^ *(t\d+) = \(int\)\((?:\(int\))?\(?%s\)?\)?;$" % re.escape(v))
        ts, own = set(given), set()
        for q in range(i, stop + 1):
            m = rd.match(ls[q])
            ts |= {m.group(1)} if m else set()
        for t in ts:
            r = re.compile(r"\b%s\b" % t)
            if t not in given and _uses(ls, t, set(range(i, stop + 1))):
                return None
            for q in range(i, stop + 1):
                if t not in ls[q] or not r.search(ls[q]):
                    continue
                m = rd.match(ls[q])
                if _write(ls[q]) == t:
                    if not m or m.group(1) != t:
                        return None
                    continue
                for z in range(q - 1, i - 1, -1):
                    m = rd.match(ls[z])
                    if m and m.group(1) == t:
                        break
                    if not (_pure(ls[z]) or _CTRL.match(ls[z])):
                        return None
                    m = _MEM.match(ls[z])
                    if m and m.group(1) == v:      # (`old = p; p = 0; old->Release();`: the value it had)
                        if t in given:
                            return None
                        own.add(t)
                        break
                else:
                    if t not in given:
                        return None
        if own and any(re.search(r"\b(?:%s)\b" % "|".join(own), ls[q]) for q in drop):
            return None
        return ts - own

    def _before(self, a, i, drop, names):
        """The line the object is made at: the lines from a to i that do not name it stay before it."""
        ls = self.ls
        r = re.compile(r"\b(?:%s)\b" % "|".join(map(re.escape, names)))
        keep = [ls[q] for q in range(a, i) if q not in drop and not r.search(ls[q])]
        rest = [ls[q] for q in range(a, i) if q in drop or r.search(ls[q])]
        dr = {q for q in drop if q >= i}
        for q, l in enumerate(rest):
            if any(l is ls[z] for z in drop if a <= z < i):
                dr.add(a + len(keep) + q)
        self.ls = ls[:a] + keep + rest + ls[i:]
        return a + len(keep), dr

    def _place(self, a, b, drop, opened, decl, names, obj):
        """Lines a..b become the object's scope: decl first, names written obj."""
        ls, n = self.ls, ind(self.ls[a])
        body = []
        r = re.compile(r"\b(?:%s)\b" % "|".join(map(re.escape, names)))
        for q in range(a, b + 1):
            if q in drop:
                continue
            l = re.sub(r"\b(il2c_r[pf]\w+)\(\(int\)\((?:%s)\)\)" % "|".join(map(re.escape, names)), obj, ls[q])
            l = re.sub(r"(\*\(il2c_r[pf]\w+\*\).* = )\(int\)\((?:%s)\);$" % "|".join(map(re.escape, names)), r"\g<1>%s;" % obj, l)
            body.append(r.sub(obj + ".p", l))
        pad = " " * n
        whole = opened and (a == 0 or ls[a - 1].strip() in ("{",) or ls[a - 1].strip().endswith("{"))
        new = [pad + decl] + body if opened else [pad + "{"] + ["    " + l for l in [pad + decl] + body] + [pad + "}"]
        self.ls = ls[:a] + new + ls[b + 1:]
        return True

    def _copy(self, i):
        ls = self.ls
        g = guard(ls, i)
        if not g or g[3] or not re.match(r"^t\d+$", g[0]):
            return False
        t, k, e, _r = g
        n, mem = ind(ls[i]), None
        for q in range(i - 1, max(-1, i - 6), -1):  # kept in memory too: its address is given away
            m = _MEM.match(ls[q])
            if ind(ls[q]) != n or not _pure(ls[q]):
                break
            if m and un(m.group(3)) == t:
                mem = m.group(1) or m.group(2), q
                break
        if mem and (mem[0].startswith("(*") or type(k) is int and k + PAIRS in self.jumped):
            return False                           # (a member of an object in the frame: frame())
        names = [{t}]
        if mem:
            names = [{t, mem[0]} | {m.group(1) for q in range(e + 1, len(ls)) for m in [re.match(
                r"^ *(t\d+) = \(int\)\((?:\(int\))?\(?%s\)?\);$" % mem[0], ls[q])] if m}]
        sc = self._scope(i, names, k, e + 1)
        if not sc:
            return False
        stop, drop, opened = sc
        r = set(range(i, stop + 1))
        if any(_write(ls[q]) == t and q > e and not mem for q in r):
            return False
        out = _uses(ls, t, r | ({mem[1]} if mem else set()))
        names, dropb, val = [t], set(range(i, e + 1)), "(int)(%s)" % t
        if mem:
            ts = self._caches(mem[0], e + 1, stop, (t,), drop)
            if ts is None or _uses(ls, mem[0], set(range(mem[1], stop + 1))):
                return False
            names += [mem[0]] + sorted(ts - {t})
            dropb.add(mem[1])
            drop |= {q for q in r if re.match(r"^ *(?:%s) = \(int\)\((?:\(int\))?\(?%s\)?\);$" % ("|".join(ts), mem[0]), ls[q])}
        c = self.cls(k)
        d = next((q for q in range(i - 1, max(-1, i - 6), -1) if _write(ls[q]) == t), None)
        if d is not None and out == [d] and ind(ls[d]) == n and all(_pure(ls[q]) for q in range(d, i)):
            m = _SET1.match(ls[d])
            x = m and _LOAD.match(m.group(3).strip())
            if x:
                val = "*(%s*)%s" % (c, x.group(1))
            elif m:
                val = "(int)(%s)" % m.group(3)
            if m:
                dropb.add(d)
        self.n += 1
        obj = "rp%d" % self.n
        a, dr = self._before(min(dropb), i, dropb, names)
        return self._place(a, stop, drop | dr, opened, "%s %s(%s);" % (c, obj, val), names, obj)

    def _out(self, i):
        ls = self.ls
        m = _MEM.match(ls[i])
        if not m or m.group(2):
            return False
        v, z = m.group(1), un(m.group(3))
        given = ()
        if z != "0":                               # `t = 0; v = t;`
            d = next((q for q in range(i - 1, max(-1, i - 6), -1) if _write(ls[q]) == z), None)
            if d is None or not re.match(r"^ *t\d+ = \(int\)\(\(int\)0\);$", ls[d]) or not all(_pure(x) for x in ls[d:i]):
                return False
            given = (z,)
        if not any("&" + v in l or "&(%s)" % v in l for l in ls[i + 1:]):
            return False
        names = {v} | set(given) | {x.group(1) for l in ls[i:] for x in [re.match(
            r"^ *(t\d+) = \(int\)\((?:\(int\))?\(?%s\)?\);$" % v, l)] if x}
        for k in self.counts():
            sc = self._scope(i, [names], k, i + 1)
            if not sc:
                continue
            stop, drop, opened = sc
            r = set(range(i, stop + 1))
            after = _uses(ls, v, r)
            if v[0] != "a" and after or any(q > stop for q in after):
                return False
            if any(x and r & set(_uses(ls, x.group(1), (q,))) for q in after for x in [
                    re.match(r"^ *(t\d+) = \(int\)\(\(int\)&\(?%s\)?\);$" % v, ls[q])]):
                return False                       # (`p = &a8; q = a4; a8 = 0; q->Get(p);`: the address is the object's)
            ts = self._caches(v, i + 1, stop, given, drop)
            if ts is None or any(_uses(ls, t, r | ({d} if given else set())) for t in ts):
                return False
            drop = drop | {i} | {q for q in r if ts and re.match(r"^ *(?:%s) = \(int\)\((?:\(int\))?\(?%s\)?\);$" % ("|".join(ts), v), ls[q])}
            c = self.cls(k)
            self.n += 1
            obj = "rp%d" % self.n
            a = i
            while a > 0 and ind(ls[a - 1]) == ind(ls[i]):      # (a value read for the statement after it)
                x = _SET1.match(ls[a - 1])
                if a - 1 not in drop and not (x and _pure(ls[a - 1]) and not any(re.search(r"\b%s\b" % re.escape(w), ls[a - 1]) for w in names)
                                              and len(_uses(ls, x.group(2), {a - 1})) == 1):
                    break
                a -= 1
            return self._place(a, stop, drop, opened, "%s %s;" % (c, obj), [v] + sorted(ts), obj)
        return False

    def counts(self):
        """The AddRefs an object here may have."""
        return sorted({s - PAIRS for s in self.slots if type(s) is int and s >= PAIRS and s not in self.jumped}) + \
            sorted(k for k in self.rel if type(k) is str)

    @staticmethod
    def far(c, t):
        """A copy of an object whose address is itself loaded or indexed: cl reads that object once and forgets the address.
        So it does a local object. One at a displacement from a variable is read by the copy itself, which lets the object assigned to go first in
        the choice of registers."""
        once = lambda v: v and len(re.findall(r"\b%s\b" % v.group(1), t)) == 3 and re.search(r"(?m)^ *%s = .*\*\(int\*\)" % v.group(1), t)
        if re.search(r"(?m)^ *\*\(%s\*\)\(.*\) = r[po]\d+;$" % c, t):
            return True
        return any("*(int*)" in s or ")*" in s or once(re.match(r"\((t\d+)\)", s)) for s in re.findall(r"(?m) = \*\(%s\*\)\(\(char\*\)(.*);$" % c, t))

    def text(self):
        t = "\n".join(self.ls)
        for v in set(re.findall(r"(?m)^    (?:int|bool|float|unsigned char) (t\d+|v_l\d+|x\d+)(?:\[\d+\])?;$", t)):
            if len(re.findall(r"\b%s\b" % v, t)) == 1:
                t = re.sub(r"(?m)^    (?:int|bool|float|unsigned char) %s(?:\[\d+\])?;\n" % v, "", t)
        for v in set(re.findall(r"\bil2c_vc\d+\b", t)):
            if len(re.findall(r"\b%s\b" % v, t)) == 1:
                t = re.sub(r"(?ms)^struct %s \{\n.*?^\};\n" % v, "", t)
        thr = "" if self.eh else " throw()"
        d, tail = "", ""
        fs = [k for k in self.used if type(k) is str]
        for f in sorted(set(fs) | {self.rel[k] for k in fs}):      # their declarations stand before the class
            m = re.search(r"(?m)^struct C_%s \{.*\n" % f[4:], t)
            t = t[:m.start()] + t[m.end():]
            d += m.group(0)
        top = max([self.rel[k] if k in self.rel else k + PAIRS for k in self.used if type(k) is int] or [-1])
        if top >= 0:
            d += "struct il2c_ro {\n%s};\n" % "".join("    virtual void s%d()%s;\n" % (q, thr) for q in range(top + 1))
        call = lambda f, p: "((il2c_ro*)%s)->s%d();" % (p, f) if type(f) is int else "((C_%s*)%s)->%s();" % (f[4:], p, f)
        for k in sorted(self.used, key=str):
            c, l = self.cls(k), self.rel[k] if k in self.rel else k + PAIRS
            d += ("struct %s {\n    int p;\n"
                  "    __forceinline %s() : p(0) {}\n"
                  "    __forceinline %s(int q) : p(q) { if (p) %s }\n"
                  "    __forceinline %s(const %s& o) : p(o.p) { if (p) %s }\n"
                  "    __forceinline ~%s() { if (p) %s }\n"
                  "    __forceinline %s& operator=(int q) { if (q != p) { int old = p; if (q) %s p = q; "
                  "if (old) %s } return *this; }\n"
                  "    __forceinline %s& operator=(const %s& o) { %s }\n"
                  "};\n") % (c, c, c, call(k, "p"), c, c, call(k, "p"), c, call(l, "p"), c, call(k, "q"), call(l, "old"), c, c,
                             "return *this = o.p;" if self.far(c, t) else
                             "if (o.p != p) { int old = p; int q = o.p; if (q) %s p = q; if (old) %s } return *this;" % (call(k, "q"), call(l, "old")))
        if thr and self.n:
            t = nothrow(t)
        return d + t


def mend(text):
    """A later step's block for a local that also took in the declaration of an object used after it: the block goes on
    to the end of the one it stands in, which is the object's scope."""
    ls = text.split("\n")
    for _ in range(20):
        for k, l in enumerate(ls):
            m = re.match(r"^( *)il2c_r[pfs]\w+ (r[po]\d+)(?:\(.*\))?;$", l)
            if not m:
                continue
            n = len(m.group(1))
            e = next((q for q in range(k, len(ls)) if ls[q].strip() and ind(ls[q]) < n), None)
            use = _uses(ls, m.group(2), set(range(k, (e or k) + 1)))
            o = next((q for q in range(k, -1, -1) if ls[q].strip() and ind(ls[q]) < n), None)
            if e is None or not use or ls[o].strip() != "{" or ls[e].strip() != "}":
                continue
            z = next((q for q in range(e + 1, len(ls)) if ls[q].strip() and ind(ls[q]) < n - 4), None)
            if z is None or z <= use[-1]:
                return text
            ls = ls[:e] + ["    " + x if x.strip() else x for x in ls[e + 1:z]] + [ls[e]] + ls[z:]
            break
        else:
            break
    return "\n".join(ls)


_FREED = re.compile(r"    if \(\(int\)\((a\d+)\) != \(int\)0\) \{\n        \(\((il2c_vc\d+)\*\)\(\(int\)\(\1\)\)\)->s(\d+)\(\);\n"
                   r"        return;\n    \}\n    return;\n\}\n?$")


def by_value(text):
    """A parameter the function lets go of last (`if (v) v->Release();` before its only return) is an object passed by
    value: its class's destructor does that."""
    m = _FREED.search(text) if ON else None
    e = text.find("\n{\n")
    if not m or e < 0 or re.search(r"\breturn\b", text[e:m.start()]):
        return None
    a, slot = m.group(1), m.group(3)
    head, body = text[:e], text[e:m.start()]
    f = head.rfind("\n") + 1
    if not re.search(r"\bint %s\b" % a, head[f:]) or re.search(r"(?m)^ *%s = |[(,] ?%s = |&\(?%s\b" % (a, a, a), body):
        return None
    c = next((x for x, b in re.findall(r"(?ms)^struct (il2c_rp\d+) \{\n(.*?)^\};", text)
              if re.search(r"~%s\(\) \{ if \(p\) \(\(il2c_ro\*\)p\)->s%s\(\);" % (x, slot), b)), None)
    if not c:
        c = "il2c_rv"
        v = re.search(r"(?ms)^struct %s \{\n.*?^\};\n" % m.group(2), text)
        if not v:
            return None
        own = v.group(0).replace(m.group(2), "il2c_rw")
        head = head[:f] + own + "struct il2c_rv {\n    int p;\n    __forceinline ~il2c_rv() { if (p) ((il2c_rw*)p)->s%s(); }\n};\n" % slot + head[f:]
        f = head.rfind("\n") + 1
    head = head[:f] + re.sub(r"\bint %s\b" % a, "%s %s" % (c, a), head[f:])
    body = re.sub(r"\b%s\b" % a, a + ".p", body)
    return head + body + "}\n"


def nothrow(t):
    """The declarations of functions with C++ names, and virtual ones, throwing nothing."""
    t = re.sub(r"(?m)^(struct C_\w+ \{ .*\)); \};$", r"\1 throw(); };", t)
    t = re.sub(r"(?m)^(    virtual .*\));$", r"\1 throw();", t)
    return re.sub(r"(?m)^((?!extern|struct| ).*\bFUN_[0-9a-f]{8}\(.*\));$", r"\1 throw();", t)


def raised(text, lf):
    """text with its reference counts as objects, or None."""
    if not ON or "!= (int)0) {" not in text or "->" not in text or "__asm" in text:
        return None
    u = Unit(last_release(_ADDR.sub(r"\3\1", text)), lf)   # (an address taken before its variable is set: behind that)
    if not u.slots:
        return None
    for s in STEPS:
        getattr(u, s)()
    if u.used:
        u.ls = homes(u.ls)
    return u.text() if u.used and u.ls != text.split("\n") else None


# ---- a virtual call the function ends with ---------------------------------------------------------------------

_TAILV = re.compile(r"(?m)^( +)((?:t\d+ = \(\w[\w ]*\))?\(?)\(\((il2c_vc\d+)\*\)\(((?:\(int\))?\(?t\d+\)?)\)\)->s(\d+)\((.*)\)(\)?);\n"
                    r"(?=\1return\b(?: ?\(\w+\)\(t\d+\)| ?t\d+)?;\n)")


def jump_slots(lf):
    """The virtual functions the code jumps to instead of calling them and returning (`mov eax, [edx + 4]; .. jmp eax`)
    in a function that gives away the address of a local."""
    ins, out = getattr(lf, "ins", None) or [], set()
    if not any(i.mnemonic == "lea" and "[esp" in i.op_str and not i.op_str.startswith("esp") for i in ins):
        return out
    for k, i in enumerate(ins):
        if i.mnemonic != "jmp" or i.op_str not in ("eax", "ecx", "edx"):
            continue
        for j in reversed(ins[max(0, k - 12):k]):
            m = re.match(r"^%s, dword ptr \[e\w\w(?: \+ (\w+))?\]$" % i.op_str, j.op_str) if j.mnemonic == "mov" else None
            if m:
                out.add(int(m.group(1) or "0", 0) // 4)
                break
    return out


def jump_functions(lf):
    """The functions such a function jumps to at its end, by name."""
    ins, out = getattr(lf, "ins", None) or [], set()
    if not any(i.mnemonic == "lea" and "[esp" in i.op_str and not i.op_str.startswith("esp") for i in ins):
        return out
    lo, hi = ins[0].address, ins[-1].address
    for i in ins:
        if i.mnemonic == "jmp" and re.match(r"^0x[0-9a-f]+$", i.op_str) and not lo <= int(i.op_str, 16) <= hi:
            out.add("FUN_%08x" % int(i.op_str, 16))
    return out


_DECL = re.compile(r"^    (?:unsigned )?\w+ (v_l\d+|x\d+)(?:\[\d+\])?;$")
_NAMED = re.compile(r"^    (?!return\b|else\b|goto\b)(?:unsigned )?\w+[\w :]*[*&]* ?(?:__restrict )?(\w+)(?:\[\d+\])?(?: = .*|\(.*\))?;$")


def closed(text, at):
    """text with the locals of the function in memory in a block of their own that ends before line `at`, the last call:
    their lives are over there, and cl makes that call a jump. None when a line from there on names one."""
    ls = text.split("\n")
    o = next((q for q in range(at, -1, -1) if ls[q] == "{"), None)
    e = next((q for q in range(at, len(ls)) if ls[q] == "}"), None)
    if o is None or e is None or ind(ls[at]) != 4:
        return None
    ds = [q for q in range(o + 1, at) if _DECL.match(ls[q])]
    names = [_DECL.match(ls[q]).group(1) for q in ds]
    if not ds or not any("&" + v in l or "&(%s)" % v in l for v in names for l in ls[o + 1:at]):
        return None
    plain = [q for q in range(o + 1, at) if q not in ds and re.match(r"^    (?!return\b|goto\b)\w[\w ]*[* ]+\w+(?:\[\d+\])?;$", ls[q])]
    k = o + 1
    while k < at and (k in ds or k in plain):
        k += 1
    inner = names + [m.group(1) for q in range(k, at) if q not in ds and q not in plain for m in [_NAMED.match(ls[q])] if m]
    if any(re.search(r"\b%s\b" % re.escape(v), l) for v in inner for l in ls[at:e]):
        return None
    if any(re.match(r"^\s*(?:L\w+|case .*|default):", l) for l in ls[k:at]) or any(re.search(r"\bgoto\b", l) for l in ls[at:e]):
        return None
    keep = [ls[q] for q in plain]
    body = [ls[q] for q in ds if q < k] + [ls[q] for q in range(k, at) if q not in plain]
    return "\n".join(ls[:o + 1] + keep + ["    {"] + ["    " + l if l.strip() else l for l in body] + ["    }"] + ls[at:])


def tail_calls(text, lf):
    """The last call of a function with a local whose address went elsewhere. cl makes it a jump only when that local
    is dead there (its block has ended) and, for a virtual call, when what the call reads cannot be the local: the
    object behind a `__restrict` pointer."""
    if os.environ.get("L2C_TAILCALL", "1") != "1" or "->" not in text and "FUN_" not in text:
        return None
    import objforms
    ks, fs = jump_slots(lf), jump_functions(lf)
    if not ks and not fs:
        return None
    n = [0]

    def one(m):
        if int(m.group(5)) not in ks:
            return m.group(0)
        L = text[:m.start()].split("\n")[:-1]
        if objforms.stored_before(L, len(L) - 1, len(m.group(1))):
            return m.group(0)                      # (the vtable's load would pass that store too)
        n[0] += 1
        p, v = m.group(1), m.group(3)
        return "%s{\n%s    %s* __restrict rz%d = (%s*)(%s);\n%s    %srz%d->s%s(%s)%s;\n%s}\n" % (
            p, p, v, n[0], v, m.group(4), p, m.group(2), n[0], m.group(5), m.group(6), m.group(7), p)
    out = _TAILV.sub(one, text) if ks and "il2c_vc" in text else text
    ls = out.split("\n")
    e = next((q for q in range(len(ls) - 1, -1, -1) if ls[q] == "}"), None)
    if e is None:
        return None
    q = e - 1
    while q > 0 and (not ls[q].strip() or re.match(r"^    return(?: \(\w[\w ]*\)\(t\d+\)| t\d+)?;$", ls[q])):
        q -= 1
    if ls[q] == "    }" and "__restrict rz" in ls[q - 2]:
        out = closed(out, q - 3) or out
    elif ind(ls[q]) == 4 and (any(f + "(" in ls[q] for f in fs) or any(
            re.search(r"->s%d\(" % k, ls[q]) for k in ks)):
        out = closed(out, q) or out
    return out
