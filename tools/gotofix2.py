"""gotofix2.py: control flow the lift wrote one way and the source another (il2c_lift.unit's versions, 2026-12-17).

od_variants: /Od. cl keeps every jump and every temporary there, so the machine code says which source form it was:

  boolfield  a byte local returned with `mov al, [ebp-1]`, set with `sbb; neg`: a bool (0056d080, 004a7e60, 004f7a70)
  ternary    `if (C) { S; t = a; } else { t = 0; } X = t;`     X = C ? (S, a) : 0: t is cl's own temporary (0056d080)
  retlogic   `mov [ebp-N], 1; jmp; mov [ebp-N], 0; mov al, [ebp-N]`   `return A && B;`, one expression (004c58b0)
  retcond    the same with values                              `return C ? a : b;` (0056ef30)
  forstep    `i = e; do { break; i = e; } while (0); while ..` `for (i = e; ..; i = e)`, the step the code jumps over
  loopcond   no `jcc over; jmp out` in the code                a loop's exits are its condition (004f7a70, 00552af0)
  twojmp     two jumps after one another                       a way out of the arm of an if that has an else (0041e990)
  pair64     two halves compared through two pointer slots     one 64-bit comparison (00552af0)
  foldt      a temporary the code has no slot for              its expression where it is used (004f7a70)
  fieldrun   neighbours copied one after another               one structure copied (004f7a70)
"""
import os
import textre as re
import degoto
from degoto import N, negate, walk_nodes, children
from branchform import Unit


# ------------------------------------------------------------------------------------------------ the machine code

def _mem(op):
    """(base register name, displacement) of a plain frame operand text, else None."""
    m = re.match(r"^(?:(byte|word|dword|qword) ptr )?\[ebp - (0x[0-9a-f]+|\d+)\]$", op.strip())
    return (int(m.group(2), 0), m.group(1)) if m else None


class Code:
    """What a function's instructions say about its source."""

    def __init__(self, lf):
        self.ins = list(lf.ins)
        self.at = {i.address: k for k, i in enumerate(self.ins)}
        self.stores = {}
        for i in self.ins:
            if i.mnemonic in ("mov", "movss", "fstp") and "," in i.op_str or i.mnemonic == "fstp":
                d = _mem(i.op_str.split(",")[0])
                if d:
                    self.stores.setdefault(d[0], []).append(i)

    def target(self, k):
        i = self.ins[k]
        if i.mnemonic[0] == "j" and re.match(r"^0x[0-9a-f]+$", i.op_str):
            return self.at.get(int(i.op_str, 16))
        return None

    def joins(self):
        """[(slot, its two stores' values, index of the read)]: `mov [s], a; jmp L; mov [s], b; L: mov r, [s]`."""
        out = []
        for k in range(len(self.ins) - 2):
            a, j, b = self.ins[k:k + 3]
            if a.mnemonic not in ("mov", "movss", "fstp") or j.mnemonic != "jmp":
                continue
            s, t = _mem(a.op_str.split(",")[0]), self.target(k + 1)
            if not s or t is None or t < k + 3:
                continue
            z = self.ins[t - 1]
            if z.mnemonic in ("mov", "movss", "fstp") and _mem(z.op_str.split(",")[0]) and \
                    _mem(z.op_str.split(",")[0])[0] == s[0]:
                r = self.ins[t]
                q = _mem(r.op_str.split(",")[-1])
                if q and q[0] == s[0]:
                    out.append((s[0], a.op_str.split(",")[-1].strip(), z.op_str.split(",")[-1].strip(), t))
        return out

    def overs(self):
        """`jcc over; jmp out; over:` pairs: an if whose arm is a jump (break)."""
        return sum(1 for k in range(len(self.ins) - 2) if self.ins[k].mnemonic[0] == "j" and
                   self.ins[k].mnemonic != "jmp" and self.ins[k + 1].mnemonic == "jmp" and self.target(k) == k + 2)

    def epilogue(self, k):
        """Whether instruction k is where the last `mov esp, ebp` / `pop ebp` / ret run starts."""
        return all(i.mnemonic in ("mov", "pop", "ret", "leave") and (i.mnemonic != "mov" or i.op_str == "esp, ebp")
                   for i in self.ins[k:])


# ------------------------------------------------------------------------------------------- statements as expressions

def _ops(e):
    return degoto._top_ops(e.replace("->", "::"))


def _paren(e):
    return "(%s)" % e if any(o in (",", "=", "?") for _i, o in _ops(e)) else e


def exprs(lst):
    """The statements of lst as expressions to put before a comma, or None."""
    out = []
    for n in lst:
        if n.kind == "if":
            a, b = exprs(n.then), exprs(n.els or [])
            if a is None or b is None or not a:
                return None
            f = lambda x: "(void)(%s)" % ", ".join(map(_paren, x)) if x else "(void)0"
            out.append("((%s) ? %s : %s)" % (n.cond, f(a), f(b)))
            continue
        e = degoto._expr_stmt(n)
        if e is None:
            return None
        out.append(_paren(e))
    return out


def seq(lst, e):
    """(S, e), or e alone."""
    x = exprs(lst)
    if x is None:
        return None
    return "(%s)" % ", ".join(x + [_paren(e)]) if x else e


# ------------------------------------------------------------------------------------------------------- the rules

_UC = r"\((?:unsigned char|bool)\)"


def _unparen(e):
    """e without outer byte casts and parentheses."""
    e = e.strip()
    while True:
        x = re.sub(r"^%s" % _UC, "", e).strip()
        if x.startswith("(") and degoto._pend(x, 0) == len(x) - 1:
            x = x[1:-1].strip()
        if x == e:
            return e
        e = x


def boolfield(text, code):
    """A byte local that holds a truth value, declared bool."""
    m = None
    for m in re.finditer(r"(?m)^[^\n;]*\bFUN_[0-9a-f]{8}\([^;\n]*\)\n\{\n", text):
        pass
    if not m:
        return None
    ret_bool = re.search(r"\bbool\b", m.group(0))
    out = text
    for d in re.finditer(r"(?m)^    unsigned char (v_l\d+\w*);$", text):
        v = d.group(1)
        ref = r"(?:\bfb\.)?\b%s\b" % v
        body = out[out.index(m.group(0)):]
        if re.search(r"&\(?%s" % ref, body):
            continue
        sets = re.findall(r"(?m)^\s+%s = (.*);$" % ref, body)
        if not sets:
            continue
        kinds = set()
        for e in sets:
            e = _unparen(e)
            kinds.add("k" if re.match(r"^(?:\(int\))?[01]$", e) else "c" if re.search(r" (?:==|!=|<=|>=|<|>) [^()]*(?:\(.*\))?[^()]*$", e) and
                      len([o for _i, o in _ops(e) if o in degoto._FLIP]) == 1 else "f" if re.search(r"FUN_[0-9a-f]+\(|->s\d+\(", e) else "x")
        if "x" in kinds:
            continue
        returned = ret_bool and re.search(r"return (?:\(bool\))?\(*(?:\(unsigned char\)|\()*%s\)*;" % ref, body)
        if not returned and "c" not in kinds:
            continue
        new = body.replace("    unsigned char %s;" % v, "    bool %s;" % v)

        def st(mm):
            e = _unparen(mm.group(3))
            if re.match(r"^(?:\(int\))?[01]$", e):
                e = "true" if e.endswith("1") else "false"
                return "%s%s = %s;" % (mm.group(1), mm.group(2), e)
            if re.search(r"FUN_[0-9a-f]+\(|->s\d+\(", e) and not any(o in degoto._FLIP for _i, o in _ops(e)):
                return "%s*(unsigned char*)&%s = %s;" % (mm.group(1), mm.group(2), mm.group(3))
            return "%s%s = %s;" % (mm.group(1), mm.group(2), e)
        new = re.sub(r"(?m)^(\s+)(%s) = (.*);$" % ref, st, new)
        new = re.sub(r"return (?:\(bool\))?\(*(?:\(unsigned char\)|\()*(%s)\)*;" % ref, r"return \1;", new)
        head = out[:out.index(m.group(0))].replace("    unsigned char %s;" % v, "    bool %s;" % v)
        out = head + new
    return out if out != text else None


def _reads(lst, t):
    find, c = re.compile(r"\b%s\b" % t).findall, 0
    for _l, _i, n, _p in walk_nodes(lst):
        for x in (n.text, n.cond):
            if x and t in x:
                c += len(find(x))
    return c


def _arm_set(lst):
    """(statements before, variable, value) of an arm that ends in `t = e;`."""
    if not lst or lst[-1].kind != "stmt":
        return None
    m = re.match(r"^(t\d+) = (.*);$", lst[-1].text)
    return (lst[:-1], m.group(1), m.group(2)) if m else None


def ternary(u, code):
    """Both arms set one temporary the next statement reads: cl's slot for `C ? a : b`."""
    hit = 0
    slots = {j[0] for j in code.joins()}

    def _arm_set(lst):
        m = re.match(r"^(t\d+|v_l(\d+)\w*) = (.*);$", lst[-1].text) if lst and lst[-1].kind == "stmt" else None
        return (lst[:-1], m.group(1), m.group(3)) if m and (not m.group(2) or int(m.group(2)) - 4 in slots) else None
    for lst, i, n, _p in list(walk_nodes(u.body)):
        if n.kind != "if" or not n.els or i + 1 >= len(lst) or lst[i] is not n:
            continue
        a, b = _arm_set(n.then), _arm_set(n.els)
        if not a or not b or a[1] != b[1] or _reads(u.body, a[1]) != 3:
            continue
        t, x = a[1], lst[i + 1]
        f = "cond" if x.kind in ("if", "switch") else "text"
        if not getattr(x, f) or len(re.findall(r"\b%s\b" % t, getattr(x, f))) != 1:
            continue
        ea, eb = seq(a[0], a[2]), seq(b[0], b[2])
        if ea is None or eb is None:
            continue
        e = "((%s) ? %s : %s)" % (n.cond, ea, eb)
        setattr(x, f, re.sub(r"\b%s\b" % t, lambda _m: e, getattr(x, f)))
        del lst[i]
        hit += 1
    return hit


_K = re.compile(r"^(?:\((?:int|bool|unsigned char)\)|\()*([01])\)*$")


def _kret(n):
    m = re.match(r"^return (.*);$", n.text or "") if n.kind == "ret" else None
    m = m and _K.match(m.group(1))
    return m and m.group(1)


def _logic(lst, cont):
    """The truth value the statements of lst return (cont: the constant after them), as an expression, or None."""
    if not lst:
        return cont
    n, rest = lst[0], lst[1:]
    if n.kind == "ret":
        return _kret(n) or _retexpr(n)
    if n.kind == "stmt":
        e = _logic(rest, cont)
        x = degoto._expr_stmt(n)
        if e is None or x is None:
            return None
        e = {"1": "true", "0": "false"}.get(e, e)
        return "(%s, %s)" % (_paren(x), _paren(e))
    if n.kind != "if":
        return None
    c = _logic(rest, cont)
    falls = degoto.falls(n.then) or (degoto.falls(n.els) if n.els else True)
    if c is None and falls or c not in ("0", "1", None) and (degoto.falls(n.then) and (not n.els or degoto.falls(n.els))):
        return None
    if c not in ("0", "1", None) and n.els:
        return None
    a, b = _logic(n.then, c), _logic(n.els or [], c)
    if a is None or b is None:
        return None
    C = n.cond
    if (a, b) == ("1", "0"):
        return C
    if (a, b) == ("0", "1"):
        return negate(C)
    if b == "0":
        return degoto._and(C, a)
    if a == "0":
        return degoto._and(negate(C), b)
    if a == "1":
        return degoto._or(C, b)
    if b == "1":
        return degoto._or(negate(C), a)
    return None


def _retexpr(n):
    """A comparison that is returned."""
    m = re.match(r"^return (.*);$", n.text or "")
    e = _unparen(m.group(1)) if m else ""
    return e if len([o for _i, o in _ops(e) if o in degoto._FLIP]) == 1 else None


def retlogic(u, code):
    """`if (A) { if (B) { return 1; } } return 0;` where the code keeps the answer in one slot: return A && B;"""
    js = [j for j in code.joins() if {j[1], j[2]} == {"0", "1"} and code.ins[j[3]].mnemonic == "mov" and
          code.ins[j[3]].op_str.startswith("al, byte") and code.epilogue(j[3] + 1)]
    if not js or not (u.ret() == "bool" or re.match(r"^bool ", u.sig)):
        return 0
    for k in range(len(u.body)):
        if u.body[k].kind != "if":
            continue
        e = _logic(u.body[k:], None)
        if e and e not in ("0", "1"):
            u.body[k:] = [N("ret", text="return %s;" % e)]
            return 1
    return 0


def retcond(u, code):
    """`if (C) { S; return a; } return b;` where the code keeps the answer in one slot: return C ? (S, a) : b;"""
    js = [j for j in code.joins() if code.epilogue(j[3] + 1) and code.ins[j[3]].op_str.startswith("eax, ")]
    b = u.body
    if not js or len(b) < 2 and not (b and b[-1].kind == "if" and b[-1].els):
        return 0
    if b[-1].kind == "if" and b[-1].els:
        n, x, y, k = b[-1], b[-1].then, b[-1].els, len(b) - 1
    elif b[-2].kind == "if" and not b[-2].els and b[-1].kind == "ret":
        n, x, y, k = b[-2], b[-2].then, b[-1:], len(b) - 2
    else:
        return 0
    if not x or not y or x[-1].kind != "ret" or y[-1].kind != "ret":
        return 0
    vx, vy = [re.match(r"^return (.*);$", z[-1].text) for z in (x, y)]
    if not vx or not vy:
        return 0
    ex, ey = seq(x[:-1], vx.group(1)), seq(y[:-1], vy.group(1))
    if ex is None or ey is None:
        return 0
    b[k:] = [N("ret", text="return (%s) ? %s : %s;" % (n.cond, ex, ey))]
    return 1


def forstep(u, code):
    """`i = e; do { break; S } while (0); while (c) { B; S }`: for (i = e; c; S) { B }."""
    hit = 0
    for lst, i, n, _p in list(walk_nodes(u.body)):
        if n.kind != "do" or n.cond != "0" or i + 1 >= len(lst) or lst[i] is not n or len(n.body) < 2 or \
                n.body[0].kind != "break":
            continue
        w, st = lst[i + 1], n.body[1:]
        if w.kind not in ("while", "for") or len(w.body) < len(st):
            continue
        if w.kind == "for" and [x.strip() for x in w.text.split(";")][0::2] != ["", ""]:
            continue
        s = exprs(st)
        if s is None or degoto.emit(w.body[-len(st):]) != degoto.emit(st):
            continue
        if any(x.kind == "continue" for _l, _i, x, _p in walk_nodes(w.body)):
            continue
        c = w.cond if w.kind == "while" else w.text.split(";")[1].strip()
        c = "" if c in ("1", "true") else c
        init = ""
        if i and lst[i - 1].kind == "stmt" and degoto._expr_stmt(lst[i - 1]):
            init = degoto._expr_stmt(lst[i - 1])
        lst[i + 1] = N("for", text="%s; %s; %s" % (init, c, ", ".join(s)), body=w.body[:-len(st)])
        del lst[i]
        if init:
            del lst[i - 1]
        hit += 1
    return hit


def loopcond(u, code):
    """A loop's leading `if (c) break;` as its condition, what stands before it inside a comma."""
    n_ = sum(1 for _l, _i, n, _p in walk_nodes(u.body) if n.kind == "if" and len(n.then) == 1 and
             n.then[0].kind == "break")
    if not n_ or code.overs() >= n_:
        return 0
    hit = 0
    for _l, _i, w, _p in list(walk_nodes(u.body)):
        if w.kind not in ("while", "for"):
            continue
        ps = w.text.split(";") if w.kind == "for" else ["", w.cond, ""]
        if len(ps) != 3:
            continue
        c = ps[1].strip()
        c = "" if c in ("1", "true") else c
        while True:
            k = next((k for k, x in enumerate(w.body) if x.kind not in ("stmt", "if") or x.kind == "if" and
                      len(x.then) == 1 and x.then[0].kind == "break" and not x.els), None)
            if k is None or w.body[k].kind != "if":
                break
            t = seq(w.body[:k], negate(w.body[k].cond))
            if t is None:
                break
            c = degoto._and(c, t) if c else t
            del w.body[:k + 1]
            hit += 1
        if w.kind == "for":
            w.text = ";".join([ps[0], " " + c, ps[2]])
        else:
            w.cond = c or "1"
    return hit


_HALF = r"\(?(?:\(int\))?\*\(int\*\)\(char\*\)(\w[\w.]*)\)? == \(?(?:\(int\))?\*\(int\*\)\(char\*\)(\w[\w.]*)\)?"


def pair64(u, code):
    """Both halves of two places compared, the code holding two pointers for it: one comparison of 64 bits."""
    seen = 0
    for k in range(len(code.ins) - 4):
        a, b, c, d = code.ins[k:k + 4]
        if all(x.mnemonic == "mov" for x in (a, b, c, d)) and _mem(a.op_str.split(",")[0]) and \
                _mem(b.op_str.split(",")[0]) and \
                [a.op_str.split(",")[0], b.op_str.split(",")[0]] == [c.op_str.split(", ")[-1], d.op_str.split(", ")[-1]]:
            seen += 1
    if not seen:
        return 0
    hit = [0]

    def go(x):
        if not x:
            return x

        def sub(m):
            p, q = m.group(1), m.group(2)
            hit[0] += 1
            return "*(__int64*)%s == *(__int64*)%s" % (p, q)
        x = re.sub(_HALF + r" && \(?(?:\(int\))?\*\(int\*\)\(\(char\*\)\1 \+ 4\)\)? == "
                   r"\(?(?:\(int\))?\*\(int\*\)\(\(char\*\)\2 \+ 4\)\)?", sub, x)
        return x
    for _l, _i, n, _p in walk_nodes(u.body):
        n.text, n.cond = go(n.text), go(n.cond)
    return hit[0]


_PLACE = (re.compile(r"^\*\(int\*\)\(\(char\*\)(\(int\)this|[\w.]+) \+ (\d+)\)$"), re.compile(r"^\*\(int\*\)(?:\(char\*\))?(\(int\)this|[\w.]+)$"),
          re.compile(r"^\*\(int\*\)(&[\w.]+)\[(\d+)\]$"))


def _place(e):
    """(base, offset) of an int read or written as text, or None."""
    e = _unparen(re.sub(r"^(?:\(int\))+", "", e.strip()))
    e = re.sub(r"^(?:\(int\))+", "", e)
    m = re.match(r"^a(\d+)$", e)
    if m:
        return "&a", int(m.group(1))
    m = re.match(r"^fb\.v_l(\d+)\w*$", e)
    if m:
        return "&fb", -int(m.group(1))
    for k, r in enumerate(_PLACE):
        m = r.match(e)
        if m:
            return m.group(1), int(m.group(2)) * (4 if k == 2 else 1) if m.lastindex > 1 else 0
    return None


def fieldrun(u, code):
    """`*(int*)t = a16; t[1] = a20; t[2] = a24;`: a structure passed by value, copied whole (and a local one filled from
    a place read field by field: 004f79d0)."""
    hit = 0
    for lst, i, n, _p in list(walk_nodes(u.body)):
        if n.kind != "stmt" or i >= len(lst) or lst[i] is not n:
            continue

        def pair(x):
            m = x.kind == "stmt" and re.match(r"^(.*?) = (.*);$", x.text)
            a = m and _place(m.group(1))
            b = m and _place(m.group(2))
            return (a, b) if a and b and a[0] != "&a" and b[0] != "&fb" else None
        p = pair(n)
        if not p:
            # (two words: both read, then both written: 0050e200)
            m = re.match(r"^(t\d+) = (.*);$", n.text)
            b = m and _place(m.group(2))
            if b and i + 2 < len(lst) and _reads(u.body, m.group(1)) == 2:
                q, r = pair(lst[i + 1]), re.match(r"^(.*) = %s;$" % m.group(1), lst[i + 2].text or "")
                d = r and _place(r.group(1))
                if q and d and q[1] == (b[0], b[1] - 4) and d == (q[0][0], q[0][1] + 4):
                    p, k = q, 2
                    lst[i:i + 3] = [lst[i + 1], N("stmt", text="")]
                else:
                    continue
            else:
                continue
        else:
            k = 1
            while i + k < len(lst) and pair(lst[i + k]) == ((p[0][0], p[0][1] + 4 * k), (p[1][0], p[1][1] + 4 * k)):
                k += 1
            if k < 2 or k == 2 and p[1][0] != "&a":
                continue
        s = "il2c_run%d" % k
        if "struct %s " % s not in u.head:
            u.head = "struct %s { int m[%d]; };\n" % (s, k) + u.head

        def at(q):
            if q[0] in ("&a", "&fb"):
                return "*(%s*)%s%d" % (s, "&a" if q[0] == "&a" else "&fb.v_l", abs(q[1]))
            return "*(%s*)%s" % (s, "((char*)%s + %d)" % q if q[1] else q[0])
        lst[i:i + k] = [N("stmt", text="%s = %s;" % (at(p[0]), at(p[1])))]
        hit += 1
    return hit


def flipcmp(text, code):
    """A returned float comparison the other way round (`b <= a`): the operands' registers differ (004f95e0)."""
    m = re.search(r"(?m)^( +return (?:\((?:bool|unsigned char|int)\))*\()(\*.*?) (>=|>) (.*?)( \? 1 : 0\)*;|\)*;)$", text)
    if not m or not any(i.mnemonic == "comiss" for i in code.ins) or m.group(2).count("(") != m.group(2).count(")"):
        return None
    return text[:m.start()] + "%s%s %s %s%s" % (m.group(1), m.group(4), {">=": "<=", ">": "<"}[m.group(3)], m.group(2),
                                               m.group(5)) + text[m.end():]


def movend(text, code):
    """`mov esi, n; ..; call memmove; add eax, esi`: an inlined copy that returns where it ended (00475bd0)."""
    c = code.ins
    if not any(c[k].mnemonic == "call" and any(x.mnemonic == "add" and re.match(r"^eax, e(?:si|di|bx)$", x.op_str)
                                               for x in c[k + 1:k + 3]) for k in range(len(c) - 1)):
        return None
    u_ = r"(?:\(unsigned int\))?"
    w = r"([\w.]+)"
    m = re.search(r"\((?:\(int\))*FUN_([0-9a-f]{8})\(%s%s, %s%s, %s\(%s - \3\)\) \+ \(\4 - \3\)\)" % (u_, w, u_, w, u_, w), text)
    if not m:
        return None
    f = "__forceinline char* il2c_mv(int a, int b, int c) { return (char*)FUN_%s(c, a, b - a) + (b - a); }\n" % m.group(1)
    x = text[:m.start()] + "(int)il2c_mv(%s, %s, %s)" % (m.group(3), m.group(4), m.group(2)) + text[m.end():]
    q = list(re.finditer(r"(?m)^extern \"C\" .* FUN_%s\(.*\);\n" % m.group(1), x))
    return x[:q[0].end()] + f + x[q[0].end():] if q else None


def armret(u, code):
    """`if (a) { ..; return x; } else { ..; t = y; } return t;`: the arm's own return (00485110)."""
    b = u.body
    m = len(b) > 1 and b[-1].kind == "ret" and b[-2].kind == "if" and re.search(r"\bt\d+\b", b[-1].text)
    if not m or not b[-2].els:
        return 0
    t, hit = m.group(0), 0
    ends = [a for a in (b[-2].then, b[-2].els) if degoto.falls(a)]
    for a in ends:
        q = _arm_set(a)
        if not q or q[1] != t:
            return 0
    if _reads(u.body, t) != len(ends) + 1:
        return 0
    for a in ends:
        q = _arm_set(a)
        a[-1] = N("ret", text=re.sub(r"\b%s\b" % t, lambda _m: "(%s)" % q[2], b[-1].text))
        hit += 1
    del b[-1]
    return hit


def compound(u, code):
    """`t = place; *t = x | *t;`: cl's slot for the address of a compound assignment, `place |= x` (00483350)."""
    hit = 0
    for lst, i, n, _p in list(walk_nodes(u.body)):
        if n.kind != "stmt" or i + 1 >= len(lst) or lst[i] is not n or lst[i + 1].kind != "stmt":
            continue
        m = re.match(r"^(t\d+) = (.*);$", n.text)
        q = m and _reads(u.body, m.group(1)) == 3 and re.match(
            r"^(\*\((?:unsigned )?\w+\*\)(?:\(char\*\))?)%s = (.*);$" % m.group(1), lst[i + 1].text)
        if not q:
            continue
        place, e = q.group(1) + m.group(1), q.group(2)
        while True:                                        # (casts of the whole value say nothing about the width)
            c = re.match(r"^\((?:int|unsigned int)\)", e)
            x = _unparen(e[c.end():] if c else e)
            if x == e:
                break
            e = x
        r = re.match(r"^(.*) ([|&^+*]) (?:\((?:unsigned )?int\))?%s$" % re.escape(place), e) or None
        op, x = (r.group(2), r.group(1)) if r else (None, None)
        if not r:
            r = re.match(r"^(?:\((?:unsigned )?int\))?%s ([|&^+*]|-|<<) (.*)$" % re.escape(place), e)
            op, x = (r.group(1), r.group(2)) if r else (None, None)
        if not r or x.count("(") != x.count(")") or re.search(r"\b%s\b" % m.group(1), x):
            continue
        lst[i:i + 2] = [N("stmt", text="%s %s= %s;" % (
            "il2c_ref(%s)" % m.group(2) if q.group(1).startswith("*(int*)") else q.group(1) + "(%s)" % m.group(2), op, x))]
        if "il2c_ref(int" not in u.head:
            u.head = "__forceinline int& il2c_ref(int p) { return *(int*)p; }\n" + u.head
        hit += 1
    return hit


def zeros(u, code):
    """`xor eax, eax; mov ecx, p; mov [ecx], eax; mov [ecx+4], eax; ..`: an aggregate value-initialized in place
    (00568110)."""
    hit = 0
    c = code.ins
    if not any(c[k].mnemonic == "xor" and c[k].op_str == "eax, eax" and
               sum(x.mnemonic == "mov" and x.op_str.startswith("dword ptr [e") and x.op_str.endswith("], eax") and
                   "ebp" not in x.op_str for x in c[k + 1:k + 6]) >= 2 for k in range(len(c) - 3)):
        return 0
    for lst, i, n, _p in list(walk_nodes(u.body)):
        if n.kind != "stmt" or i >= len(lst) or lst[i] is not n:
            continue
        m = re.match(r"^(t\d+) = (.*);$", n.text)
        if not m:
            continue
        k = 0
        while i + 1 + k < len(lst) and lst[i + 1 + k].kind == "stmt":
            q = re.match(r"^(.*) = 0;$", lst[i + 1 + k].text)
            if not q or _place(q.group(1)) != (m.group(1), 4 * k):
                break
            k += 1
        if k < 2 or _reads(u.body, m.group(1)) != k + 1:
            continue
        b = re.match(r"^(.*?)(?: \+ (\d+))?$", _unparen(re.sub(r"^\(int\)(?=\()", "", m.group(2))))
        off = int(b.group(2) or 0)
        s = "il2c_zero%d_%d" % (k, off)
        if "struct %s " % s not in u.head:
            u.head = "struct %s { %sstruct Z { int m[%d]; } z; __forceinline %s() : z() {} };\n" % (
                s, "char p[%d]; " % off if off else "", k, s) + u.head
        lst[i:i + 1 + k] = [N("stmt", text="((%s*)(%s))->%s::%s();" % (s, b.group(1), s, s))]
        hit += 1
    return hit


def placed(text):
    """The slots the rules left, as separate variables named so that cl's own order puts each where it was."""
    m = None
    for m in re.finditer(r"(?m)^[^\n;]*\bFUN_([0-9a-f]{8})\([^;\n]*\)\n\{\n", text):
        pass
    if not m:
        return None
    head, body = text[:m.start()], text[m.start():]
    f = re.search(r"(?s)(?:#pragma pack\(push, 1\)\n)?struct (Fr0_\w+) \{\n(.*?)\n\};\n(?:#pragma pack\(pop\)\n)?", head)
    if f:
        if re.search(r"&fb\b(?!\.)|\*\)&fb\.", body):
            return None
        rows = [x for x in re.findall(r"(?m)^    ([\w ]+?) (v_l\d+\w*)(\[\d+\])?;", f.group(2))
                if re.search(r"\bfb\.%s\b" % x[1], body)]
        body = re.sub(r"\bfb\.", "", re.sub(r"(?m)^    Fr0_\w+ fb;\n", "".join("    %s %s%s;\n" % x for x in rows), body))
        head = head.replace(f.group(0), "")
    for nm in set(re.findall(r"\bv_l\d+_\w+\b", body)):
        body = re.sub(r"\b%s\b" % nm, nm.split("_")[0] + "_" + nm.split("_")[1], body)
    body = re.sub(r"(?m)^    (?:int|char) dead_\w+(?:\[\d+\])?;\n", "", body)
    ns = [int(x) for x in re.findall(r"(?m)^    [\w ]+ v_l(\d+)(?:\[\d+\])?;", body)]
    if not ns:
        return None
    from invert import odframe as inv_odframe
    b = inv_odframe.place_locals(body, (max(ns) - 4 + 3) & ~3)
    return head + b if b else None


def fieldrun_wanted(text):
    """Three slots in a row filled from three words in a row: a structure copied, if the slots were one."""
    f = re.findall(r"(?m)^ +v_l(\d+)\w* = ([^;\n]*);$", text)
    return any(int(a[0]) - 4 == int(b[0]) == int(c[0]) + 4 and _place(a[1]) and _place(c[1]) and
               _place(c[1]) == (_place(a[1])[0], _place(a[1])[1] + 8) for a, b, c in zip(f, f[1:], f[2:]))


def foldt(u, code):
    """t = e; read once by the next statement (or the next but one, past another such): e there."""
    hit = 0
    for _r in range(40):
        for lst, i, n, _p in list(walk_nodes(u.body)):
            m = n.kind == "stmt" and re.match(r"^(t\d+) = (.*);$", n.text)
            if not m or _reads(u.body, m.group(1)) != 2 or i + 1 >= len(lst):
                continue
            t, e = m.groups()
            pure = not re.search(r"\w\(|\)\(|--|\+\+|\) ?->", re.sub(r"\((?:unsigned |signed )?(?:int|char|short|float|double|S\d+|__int64)\s*\**\)", "", e))
            x = lst[i + 1]
            j = i + 1
            if not re.search(r"\b%s\b" % t, (x.text or "") + (x.cond or "")):
                if not pure or i + 2 >= len(lst) or not re.match(r"^t\d+ = ", x.text or ""):
                    continue
                j, x = i + 2, lst[i + 2]
            if x.kind in ("do", "while", "for"):
                continue
            f = "cond" if x.kind in ("if", "switch") else "text"
            s = getattr(x, f)
            if not s or len(re.findall(r"\b%s\b" % t, s)) != 1:
                continue
            setattr(x, f, re.sub(r"\b%s\b" % t, lambda _m: "(%s)" % e, s))
            del lst[i]
            hit += 1
            break
        else:
            break
    return hit


def norecv(text, code):
    """`if (f) g()->m();` behind `movzx ecx, [..]; test ecx, ecx; je`: cl loads `this` right before its call, so an
    ecx that was read since it was set is nobody's argument: g is a plain function (00537ea0, 00410dd0)."""
    out = text
    for x in sorted(set(re.findall(r"\(\(C_([0-9a-f]{8})\*\)(?:\(int\))?\w+\)->FUN_\1\(", text))):
        calls = [k for k, i in enumerate(code.ins) if i.mnemonic == "call" and i.op_str == "0x%x" % int(x, 16)]
        dead = 0
        for k in calls:
            for j in range(k - 1, max(-1, k - 14), -1):
                i = code.ins[j]
                if i.mnemonic == "call":
                    dead += 1
                    break
                reads = re.search(r"\b(?:ecx|cx|cl)\b", i.op_str if i.mnemonic in (
                    "cmp", "test", "push", "or", "and", "add", "sub") else i.op_str.split(",", 1)[-1] if "," in i.op_str else "")
                writes = re.match(r"^(?:ecx|cx|cl)\b", i.op_str) and i.mnemonic not in ("cmp", "test", "push")
                reads = reads or re.search(r"\[[^]]*\becx\b", i.op_str)
                if writes and not reads:
                    break
                if reads and not writes:
                    dead += 1
                    break
        if not calls or dead < len(calls):
            continue
        out = re.sub(r"\(\(C_%s\*\)(?:\(int\))?(\w+)\)->FUN_%s\(" % (x, x), "FUN_%s(" % x, out)
        out = re.sub(r"(?m)^struct C_%s \{.*\};$" % x, 'extern "C" int __cdecl FUN_%s(...);' % x, out)
    if out == text:
        return None
    # (an unused declaration takes a slot of its own at /Od: dropped below)
    # the variable that only stood for the object: its value where it is read
    for t, e in re.findall(r"(?m)^\s+(t\d+) = (.*);$", out):
        n = len(re.findall(r"\b%s\b" % t, out))
        out = re.sub(r"(?m)^\s+%s = %s;\n" % (t, t), "", out)
        if e in ("(int)this", "this") and not re.search(r"&%s\b" % t, out):
            out = re.sub(r"(?m)^\s+%s = \(?(?:int\))?this;\n" % t, "", out)
            out = re.sub(r"(?m)^    int %s;\n" % t, "", out)
            out = re.sub(r"\b%s\b" % t, "(int)this", out)
        elif n == 3 and text.count(t) > 3:
            m = re.search(r"(?m)^\s+%s = .*;\n(\s+(?:\} else )?if \()%s\b" % (t, t), out)
            if m:
                out = out[:m.start()] + m.group(1).lstrip("\n") + e + out[m.end():]
    for t in re.findall(r"(?m)^    int (t\d+);$", out):
        if len(re.findall(r"\b%s\b" % t, out)) == 1:
            out = re.sub(r"(?m)^    int %s;\n" % t, "", out)
    return out


def swvar(u, code):
    """`t = a8; switch (v_u_eax)`: the table's index is read from cl's copy of the switch value (0047e980)."""
    hit = 0
    for lst, i, n, _p in list(walk_nodes(u.body)):
        if n.kind != "switch" or not i or lst[i - 1].kind != "stmt" or lst[i] is not n:
            continue
        v = re.search(r"\bv_u_e[a-d]x\b", n.cond)
        m = re.match(r"^(t\d+) = (.*);$", lst[i - 1].text)
        if v and m and _reads(u.body, m.group(1)) == 1:
            n.cond = m.group(2)
            del lst[i - 1]
            u.decls = [d for d in u.decls if not d.endswith(" %s;" % v.group(0))]
            hit += 1
    return hit


_SZ = {"char": 1, "short": 2, "bool": 1, "double": 8, "__int64": 8}


def _size(rows):
    n = 0
    for r in rows:
        m = re.match(r"^    ([\w ]+?) (\w+)(?:\[(\d+)\])?;$", r)
        n += _SZ.get(m.group(1).split()[-1], 4) * int(m.group(3) or 1)
    return n


def bvpad(text, code):
    """Classes passed by value through a copy constructor: cl keeps a pointer to each copy in the frame that nothing
    reads, so that much of the padding is cl's own (0056a350, 00410dd0)."""
    m = None
    for m in re.finditer(r"(?m)^[^\n;]*\bFUN_[0-9a-f]{8}\([^;\n]*\)\n\{\n", text):
        pass
    if not m:
        return None
    body = text[m.end():]
    n = sum(len(re.findall(r"[,(] ?\*\(%s\*\)" % c, body)) for c in
            re.findall(r"(?m)^struct (FUN_[0-9a-f]{8}) \{.*\1\(const \1&\);", text))
    if not n:
        return None
    s = re.search(r"(?m)^struct Fr0_\w+ \{\n((?:    .*\n)*)", text)
    if s:
        rows, left = s.group(1).split("\n")[:-1], 4 * n
        while rows and left:
            q = re.match(r"^    (int|char) (dead\w*)(?:\[(\d+)\])?;$", rows[0])
            if not q:
                return None
            w, k = 4 if q.group(1) == "int" else 1, int(q.group(3) or 1)
            take = min(k, left // w)
            if not take:
                return None
            left -= take * w
            if take == k:
                del rows[0]
            else:
                rows[0] = "    %s %s[%d];" % (q.group(1), q.group(2), k - take)
        if left:
            return None
        if not rows:                             # nothing left of it
            t = text.replace(s.group(0), "").replace("    Fr0_" + s.group(0).split()[1][4:] + " fb;\n", "")
            return re.sub(r"#pragma pack\(push, 1\)\n\};\n#pragma pack\(pop\)\n", "", t)
        out = text[:s.start(1)] + "\n".join(rows) + "\n" + text[s.end(1):]
        if _size(rows) % 8 == 4:                 # (cl rounds a structure's place up to 8: one word outside it)
            q = re.match(r"^    int (dead\w*)\[(\d+)\];$", rows[0])
            if q and int(q.group(2)) > 1:
                out = out.replace(rows[0], "    int %s[%d];" % (q.group(1), int(q.group(2)) - 1), 1)
                out = re.sub(r"(?m)^(    Fr0_\w+ fb;\n)", r"\1    int dead_w;\n", out, count=1)
        return out
    for q in sorted(re.finditer(r"(?m)^    int (dead_\d+)\[(\d+)\];\n", body), key=lambda q: -int(q.group(2))):
        k = int(q.group(2)) - n
        if k >= 0 and len(re.findall(r"\b%s\b" % q.group(1), body)) == 1:
            return text[:m.end()] + body[:q.start()] + ("    int %s[%d];\n" % (q.group(1), k) if k else "") + body[q.end():]
    return None


def strless(text, code):
    """`wcscmp(a, b) < 0` inside an inlined comparison (a map's less): the strings are its parameters (00547520)."""
    x = text
    for op, sym in re.findall(r"(?m)^__forceinline bool il2c_cc_(\w+)\(int a, int b\) \{ return a (\S+) b; \}$", text):
        for fn, ch in (("wcscmp", "const wchar_t*"), ("strcmp", "const char*")):
            i = 0
            while True:
                m = re.compile(r"il2c_cc_%s\(" % op).search(x, i)
                if not m:
                    break
                e = degoto._pend(x, m.end() - 1)
                k = x.find(fn + "(", m.end(), e)
                i = m.end()
                if k < 0 or not re.match(r"^[()int ]*$", x[m.end():k]):
                    continue
                z = degoto._pend(x, k + len(fn))
                if not re.match(r"^\)*, ?\(?0\)?$", x[z + 1:e]):
                    continue
                w = "il2c_%s_%s" % (fn[0], op)
                x = x[:m.start()] + w + x[k + len(fn):z + 1] + x[e + 1:]
                if " %s(" % w not in x[:m.start()].split("FUN_")[0] and "bool %s(" % w not in x:
                    d = "__forceinline bool %s(%s a, %s b) { return %s(a, b) %s 0; }" % (w, ch, ch, fn, sym)
                    x = x.replace("\nstruct D_", "\n" + d + "\nstruct D_", 1) if "\nstruct D_" in x else \
                        re.sub(r"(?m)^(__forceinline bool il2c_cc_%s\(.*)$" % op, lambda q: q.group(1) + "\n" + d, x, count=1)
                i = m.start() + len(w)
    return x


def step16(text, code):
    """`mov dx, [m]; add dx, 1`: ++ of a 16-bit place (through a conversion it is added as an int: 0045af60)."""
    if not any(i.mnemonic in ("add", "sub") and re.match(r"^[a-d]x, 1$", i.op_str) for i in code.ins):
        return None
    out = []
    for l in text.split("\n"):
        m = re.match(r"^(\s+)(.*?) = (?:\(unsigned short\))+\(\(unsigned short\)\((.*)\) ([+-]) \(unsigned short\)1\);$", l)
        a = m and m.group(2)
        if m and a.startswith("(") and degoto._pend(a, 0) == len(a) - 1:
            a = a[1:-1]
        if m and (a == m.group(3) or m.group(2) == m.group(3)):
            l = "%s%s%s;" % (m.group(1), m.group(4) * 2, m.group(2))
        out.append(l)
    return "\n".join(out)


def structset(text, code):
    """A local's structure filled through its address (`lea ecx, [ebp-N]; mov [ecx], ..`): an inlined setter (0045af60)."""
    n = set()
    for k, i in enumerate(code.ins[:-3]):
        m = i.mnemonic == "lea" and re.match(r"^(e\w\w), \[ebp - (\w+)\]$", i.op_str)
        if m and any(x.mnemonic == "mov" and x.op_str.startswith("dword ptr [%s], " % m.group(1))
                     for x in code.ins[k + 1:k + 4]):
            n.add(int(m.group(2), 0) + 4)
    if not n:
        return None
    used = set()

    def sub(m):
        v = re.search(r"&(?:fb\.)?v_l(\d+)", m.group(3))
        if v and int(v.group(1)) not in n:
            return m.group(0)
        used.add(m.group(2))
        return "%s((il2c_set%s*)(%s))->set(*(il2c_set%s*)(%s));" % (m.group(1), m.group(2), m.group(3), m.group(2), m.group(5))
    out = re.sub(r"(?m)^(\s+)\*\((?:S|il2c_run)(\d)\*\)((?:\(int\))?\(.*&fb \+ \d+\)\)|\(?(?:\(int\))*\(?&[\w.]+\)*) = \*\(((?:S|il2c_run)\2)\*\)(.*);$", sub, text)
    if not used:
        return None
    return "".join("struct il2c_set%s { int m[%s]; __forceinline void set(const il2c_set%s& o) { *this = o; } };\n" % (
        k, k, k) for k in sorted(used)) + out


def fieldcopy(text, code):
    """A structure copied with both pointers loaded again for each field: its copy is written field by field (005677a0)."""
    n = 0
    for k in range(len(code.ins) - 7):
        w = code.ins[k:k + 8]
        if all(i.mnemonic == "mov" for i in w) and w[0].op_str == w[4].op_str.replace(w[4].op_str[:3], w[0].op_str[:3], 1) and \
                w[1].op_str[5:] == w[5].op_str[5:] and "[ebp" in w[0].op_str and "[ebp" in w[1].op_str and \
                w[3].op_str.startswith("dword ptr [e") and w[7].op_str.startswith("dword ptr [e") and "+ 4]" in w[7].op_str:
            n += 1
    if not n:
        return None

    def sub(m):
        k = int(m.group(2))
        a, b = m.group(3), m.group(4)
        if not re.match(r"^(?:\(int\))?[\w.]+$", a) or not re.match(r"^(?:\(int\))?[\w.]+$", b):
            return m.group(0)
        return "\n".join("%s*(int*)((char*)%s + %d) = *(int*)((char*)%s + %d);" % (m.group(1), a, 4 * j, b, 4 * j)
                         for j in range(k))
    return re.sub(r"(?m)^(\s+)\*\(S(\d)\*\)(.*) = \*\(S\2\*\)(.*);$", sub, text)


def convget(text, code):
    """`mov eax, [ebp-A]; mov [ebp-B], eax` with nothing ever stored in A: the value that follows comes out of an
    inlined conversion (a smart pointer's operator->, a wrapped enum): its result slot is copied first (0048cc20, 0044c4d0)."""
    sites = []
    for k in range(len(code.ins) - 1):
        a, b = code.ins[k], code.ins[k + 1]
        if a.mnemonic != "mov" or b.mnemonic != "mov":
            continue
        p, q = _mem(a.op_str.split(",")[-1]), _mem(b.op_str.split(",")[0])
        if not p or not q or p[0] in code.stores or a.op_str[:3] != b.op_str[-3:] or not a.op_str.startswith("e"):
            continue
        for j in range(k + 2, min(k + 8, len(code.ins))):
            c = code.ins[j]
            if c.mnemonic == "mov" and _mem(c.op_str.split(",")[0]) == q:
                r = code.ins[j - 1]
                m = re.match(r"^%s, dword ptr \[e\w\w(?: \+ (\w+))?\]$" % c.op_str[-3:], r.op_str)
                if m:
                    sites.append((p[0], int(m.group(1) or "0", 0)))
                break
    if not sites:
        return None
    x, n = text, 0
    for off in {o for _a, o in sites}:
        e = r"\*\(int\*\)\(\(char\*\)(\(int\)this|\(?a\d+\)?) \+ %d\)" % off if off else r"\*\(int\*\)(?:\(char\*\))?(\(int\)this|a\d+)"
        w = r"(?P<p>(?:\((?:int|unsigned int)\)|\()*)"

        def sub(m):
            return "%s((il2c_pv*)((char*)%s + %d))->get()" % (m.group("h") + m.group("p"), m.group(3), off)
        for h in (r"(?P<h>\(\((?:il2c_vc\d+|C_[0-9a-f]{8})\*\))", r"(?P<h>switch \()"):
            x, c = re.subn(h + w + e, sub, x)
            n += c
    if not n:
        return None
    for a in {a for a, _o in sites}:
        v = "v_l%d" % (a + 4)
        x = re.sub(r"(?m)^\s+t\d+ = (?:\(int\)|\()*(?:fb\.)?%s\)*;\n" % v, "", x)
        if len(re.findall(r"\b%s\b" % v, x)) == 1 and re.search(r"(?m)^    int %s;\n" % v, x):
            x = re.sub(r"(?m)^    int %s;\n" % v, "", x)
        else:
            x = re.sub(r"(?m)^    int dead_\w+;\n", "", x, count=1)
    return "struct il2c_pv { int p; __forceinline int get() const { return p; } };\n" + x


def inlret(u, code):
    """Two jumps after one another, the first over the second's end: an inlined function's `return` in the arm of an if
    that has an else (cl /Od keeps both): the statements that set one slot on every path are that function
    (0041e990, 005247d0)."""
    c = code.ins
    if not any(c[k].mnemonic == c[k + 1].mnemonic == "jmp" for k in range(len(c) - 1)):
        return 0

    def leaves(lst, out):
        """[(list, text of the value)] of the assignments every path through lst ends with, or None."""
        if not lst:
            return None
        n = lst[-1]
        if n.kind == "if" and n.els:
            return leaves(n.then, out) and leaves(n.els, out)
        m = re.match(r"^((?:fb\.)?v_l(\d+)\w*) = (.*);$", n.text or "") if n.kind == "stmt" else None
        if not m or any(x.kind in ("ret", "break", "continue") for _l, _i, x, _p in walk_nodes(lst[:-1])):
            return None
        out.append((lst, m.group(1), m.group(3), int(m.group(2)) - 4))
        return out
    for lst, i, n, _p in list(walk_nodes(u.body)):
        if n.kind != "if" or not n.els or lst[i] is not n:
            continue
        out = []
        if not leaves([n], out) or len({o[1] for o in out}) != 1:
            continue
        # how many jumps follow each store of the slot
        js = []
        for k, x in enumerate(c[:-1]):
            q = x.mnemonic in ("mov", "movss", "fstp") and _mem(x.op_str.split(",")[0])
            if q and q[0] == out[0][3]:
                js.append(0 if c[k + 1].mnemonic != "jmp" else 1 if c[k + 2].mnemonic != "jmp" else 2)
        if 2 not in js or len(js) != len(out):
            continue
        V = out[0][1]
        body = degoto.emit([n])
        free = set(re.findall(r"\b(?:fb\.v_l\w+|v_l\w+|t\d+|a\d+)\b", "\n".join(body))) - {V}
        pre, args = i, []
        while pre > 0 and lst[pre - 1].kind == "stmt":     # (the parameters: set just before, read in here alone)
            m = re.match(r"^((?:fb\.)?(?:v_l|t)\d+\w*) = (.*);$", lst[pre - 1].text)
            if not m or m.group(1) not in free or \
                    len(re.findall(r"\b%s\b" % re.escape(m.group(1)), "\n".join(degoto.emit(u.body)))) != \
                    1 + len(re.findall(r"\b%s\b" % re.escape(m.group(1)), "\n".join(body))):
                break
            args.insert(0, (m.group(1), m.group(2)))
            free.discard(m.group(1))
            pre -= 1
        if free:
            continue
        for (l_, _v, val, _o), j in zip(out, js):
            l_[-1] = N("ret", text="return %s;" % val)

        def flat(l_):
            """The arm whose return jumps once has no else after it."""
            z = l_[-1]
            if z.kind == "if" and z.els:
                first = [0]
                flat(z.then)
                flat(z.els)
                a = z.then[-1]
                j = order.get(id(a), 2)
                if a.kind == "ret" and j < 2:
                    els, z.els = z.els, []
                    l_.extend(els)
        order = {id(l_[-1]): j for (l_, _v, _x, _o), j in zip(out, js)}
        one = [n]
        flat(one)
        z = one[-1]
        if any(c[k].mnemonic == c[k + 1].mnemonic == "jmp" and (code.target(k) or 0) > (code.target(k + 1) or 1 << 30)
               for k in range(len(c) - 1)) and z.kind == "if" and len(z.els) == 2 and z.els[-1].kind == "ret":
            one.append(z.els.pop())                   # (the second jump goes to the last return: it stands after all ifs)
        body = "\n".join(degoto.emit(one, 1))
        cls = re.search(r"(?m)^struct (D_[0-9a-f]{8}) \{ ", u.head)
        ps = ["p%d" % k for k in range(len(args))]
        for (v, _e), q in zip(args, ps):
            body = re.sub(r"(?<![\w.])%s\b" % re.escape(v), q, body)
        k = len(re.findall(r"\bil2c_ir\d+\(", u.head))
        fn = "__forceinline int il2c_ir%d(%s)\n{\n%s\n}\n" % (k, ", ".join("int " + q for q in ps), body)
        if cls:
            u.head = u.head.replace(cls.group(0), cls.group(0) + fn.replace("\n", " "), 1)
        else:
            u.head += fn
        lst[pre:i + 1] = [N("stmt", text="%s = (int)il2c_ir%d(%s);" % (V, k, ", ".join(e for _v, e in args)))]
        z = lst[pre + 1] if pre + 1 < len(lst) else None
        if z is not None and z.kind == "ret" and _reads(u.body, V.split(".")[-1]) == 2:
            t = z.text.replace(V, "%s" % lst[pre].text.split(" = ", 1)[1][:-1])
            lst[pre:pre + 2] = [N("ret", text=t)]
        z = u.body[-1]
        if z.kind == "if" and z.els and not degoto.falls(z.then) and js.count(2) == sum(
                c[k].mnemonic == c[k + 1].mnemonic == "jmp" for k in range(len(c) - 1)):
            els, z.els = z.els, []                    # (the one way out of this arm is its return)
            u.body.extend(els)
        return 1
    return 0


def flagreuse(u, code):
    """`t = e; v = t; if (t != 0)`: one variable, v (00547970)."""
    hit = 0
    for lst, i, n, _p in list(walk_nodes(u.body)):
        m = n.kind == "stmt" and re.match(r"^(t\d+) = (.*);$", n.text)
        if not m or i + 1 >= len(lst) or lst[i] is not n:
            continue
        t = m.group(1)
        q = re.match(r"^([\w.]+) = %s;$" % t, lst[i + 1].text or "") if lst[i + 1].kind == "stmt" else None
        if not q or sum(1 for _l, _i, x, _p2 in walk_nodes(u.body) if re.match(r"^%s = " % t, x.text or "")) != 1:
            continue
        v = q.group(1)
        lst[i] = N("stmt", text="%s = %s;" % (v, m.group(2)))
        del lst[i + 1]
        for _l, _i, x, _p2 in walk_nodes(u.body):
            x.text, x.cond = [re.sub(r"\b%s\b" % t, v, z) if z else z for z in (x.text, x.cond)]
        hit += 1
    return hit


OD = (("norecv", norecv, True), ("inlret", inlret, False), ("swvar", swvar, False), ("bvpad", bvpad, True),
      ("strless", strless, True), ("step16", step16, True),
      ("fieldcopy", fieldcopy, True), ("convget", convget, True), ("boolfield", boolfield, True), ("flagreuse", flagreuse, False), ("fieldrun", fieldrun, False), ("foldt", foldt, False), ("compound", compound, False), ("zeros", zeros, False),
      ("structset", structset, True), ("movend", movend, True),
      ("armret", armret, False),
      ("pair64", pair64, False), ("ternary", ternary, False), ("forstep", forstep, False),
      ("loopcond", loopcond, False), ("retlogic", retlogic, False), ("retcond", retcond, False))


def od_chain(text, code, only=None, rules=None):
    done = []
    framed_ = bool(re.search(r"(?m)^    Fr0_\w+ fb;$", text)) and "#pragma pack(push, 1)\nstruct Fr0_" in text[:200]
    for lab in re.findall(r"(?m)^\s*(L[0-9a-f]+):;$", text):     # (a case's own label, which nothing jumps to)
        if not re.search(r"\bgoto %s;" % lab, text):
            text = re.sub(r"(?m)^\s*%s:;\n(?!\s*\})" % lab, "", text)
    for tag, fn, raw in rules or OD:
        if only and tag not in only or tag == "bvpad" and "int dead_below[" in text:
            continue
        try:
            if raw:
                x = fn(text, code)
            else:
                u = Unit(text)
                x = u.text() if fn(u, code) else None
        except Exception:
            if os.environ.get("GF2_DEBUG"):
                import traceback
                traceback.print_exc()
            x = None
        if x and x != text:
            for t in re.findall(r"(?m)^    [\w ]+ (t\d+%s);$" % ("" if framed_ or rules else r"|v_l\d+\w*"), x):     # (an unused variable has a slot too)
                if len(re.findall(r"\b%s\b" % t, x)) == 1 and len(re.findall(r"\b%s\b" % t, text)) > 1:
                    x = re.sub(r"(?m)^    [\w ]+ %s;\n" % t, "", x)
            if re.search(r"(?m)^    Fr0_\w+ fb;$", x) and not re.search(r"\bfb\.|&fb\b", x):
                x = re.sub(r"(?m)^    Fr0_\w+ fb;\n", "", x)
            text = x
            done.append(tag)
            if os.environ.get("GF2_COUNT"):              # (how often each rule fires: one line each time)
                with open(os.environ["GF2_COUNT"], "a") as fh:
                    fh.write("%08x %s\n" % (code.ins[0].address, tag))
    return text, done


_VSZ = {"int": 4, "unsigned int": 4, "float": 4, "unsigned char": 1, "char": 1, "bool": 1, "unsigned short": 2, "short": 2,
        "double": 8, "__int64": 8, "unsigned __int64": 8}


def framed(text):
    """The locals the lift named after their frame slots, in one structure that keeps them there (cl orders separate
    variables by itself: a guess the lift made with a variable too many)."""
    if "struct Fr0_" in text:
        return None
    m = None
    for m in re.finditer(r"(?m)^[^\n;]*\bFUN_([0-9a-f]{8})\([^;\n]*\)\n\{\n", text):
        pass
    body = text[m.end():]
    rows = []
    for d in re.finditer(r"(?m)^    ([\w ]+?) (v_l(\d+)\w*)(?:\[(\d+)\])?;\n", body):
        if d.group(1) not in _VSZ:
            return None
        rows.append((int(d.group(3)) - 4, _VSZ[d.group(1)] * int(d.group(4) or 1), d.group(1), d.group(2), d.group(4), d.group(0)))
    if len(rows) < 2:
        return None
    rows.sort(reverse=True)
    dead = 4 * sum(int(x or 1) for x in re.findall(r"(?m)^    int dead_\w+(?:\[(\d+)\])?;$", body))
    for j, r in enumerate(rows):
        dead -= max(0, r[0] - r[1] - (rows[j + 1][0] if j + 1 < len(rows) else 0)) & ~3
    out, k = ["    int dead_below[%d];" % (dead // 4)] if dead > 0 else [], 0
    low = rows[0][0] + 3 & ~3
    if low != rows[0][0]:
        return None
    for j, (o, sz, ty, nm, arr, line) in enumerate(rows):
        out.append("    %s %s%s;" % (ty, "_".join(nm.split("_")[:2]), "[%s]" % arr if arr else ""))
        nxt = rows[j + 1][0] if j + 1 < len(rows) else 0
        gap = o - sz - nxt
        if gap < 0:
            return None
        if gap:
            for w in ["int %%s[%d]" % (gap // 4)] * (gap >= 4) + ["char %s"] * (gap % 4):    # (a char array: a /GS cookie)
                out.append("    %s;" % (w % ("dead%d" % k)))
                k += 1
    for r in rows:
        body = body.replace(r[5], "", 1)
    body = re.sub(r"(?m)^    (?:int|char) dead_\w+(?:\[\d+\])?;\n", "", body)
    for r in rows:
        body = re.sub(r"\b%s\b" % r[3], "fb." + r[3].split("_")[0] + "_" + r[3].split("_")[1], body)
    f = "Fr0_" + m.group(1)
    st = "#pragma pack(push, 1)\nstruct %s {\n%s\n};\n#pragma pack(pop)\n" % (f, "\n".join(out))
    return st + text[:m.end()] + "    %s fb;\n" % f + body


def od_variants(vs, lf):
    """[(name, text)] more readings of an /Od unit: all the rules together on the first few readings, then each alone."""
    if not getattr(lf, "ins", None):
        return []
    code = Code(lf)
    out, have = [], {t for _n, t in vs}
    raw, again = getattr(lf, "rawgoto", None), []
    x = raw and norecv(raw, code)
    if x:                                        # (a variable the object was read from stood between two tests)
        try:
            again = [("nr-" + n_, t_) for n_, t_ in degoto.variants(x)[:3]]
        except Exception:
            pass

    def add(n, t):
        if t and t not in have:
            have.add(t)
            out.append((n, t))
    for n_, t_ in again:
        add(n_, t_)
    try:
        x = framed(vs[0][1]) if fieldrun_wanted(vs[0][1]) else None
    except Exception:
        x = None
    if x:
        again.append((vs[0][0] + "+frame", x))
    for name, t in again + list(vs[:6]):
        x, done = od_chain(t, code)
        if done:
            add("%s+od2" % name, x)
            for nm, f in (("frame", framed), ("place", placed), ("flip", lambda y: flipcmp(y, code))):
                try:
                    add("%s+od2+%s" % (name, nm), f(x))
                except Exception:
                    if os.environ.get("GF2_DEBUG"):
                        raise
            if len(done) > 1:
                for g in done:
                    add("%s+%s" % (name, g), od_chain(t, code, {g})[0])
                    add("%s+od2-%s" % (name, g), od_chain(t, code, set(done) - {g})[0])
    for nm, f in (("frame", framed), ("place", placed)):
        try:
            add("%s+%s" % (vs[0][0], nm), f(vs[0][1]))
        except Exception:
            if os.environ.get("GF2_DEBUG"):
                raise
    return out


# ==================================================================================================== /O2

_CASTV = re.compile(r"\((?:int|unsigned int)\)(?=[\w(*&-])")


def canon(e):
    """An expression without the casts and parentheses the writer adds, comparisons with the smaller side left."""
    e = e.strip()
    uns = "u" if "(unsigned int)" in e else ""
    e = _CASTV.sub("", e)
    while True:
        x = re.sub(r"(?<![\w*])\((\*?[\w.]+|-?\d+)\)", r"\1", e)
        x = re.sub(r"\(\(([^()]*(?:\([^()]*\)[^()]*)*)\)\)", r"(\1)", x)
        if x == e:
            break
        e = x
    e = _unparen(e)
    ops = [(i, o) for i, o in _ops(e) if o in ("==", "!=", "<", ">", "<=", ">=")]
    if len(ops) == 1:
        i, o = ops[0]
        a, b = canon(e[:i]), canon(e[i + len(o):])
        if o in (">", ">=") or o in ("==", "!=") and a > b:
            a, b, o = b, a, {">": "<", ">=": "<="}.get(o, o)
        e = "%s %s %s" % (a, o, b)
    return re.sub(r"\s+", " ", e) + uns


def _sub(e, v, x):
    return re.sub(r"(?<![\w.])%s\b" % re.escape(v), lambda _m: "(%s)" % x, e)


def _set(n):
    """(variable, value) of `t = e;`."""
    m = re.match(r"^([at]\d+) = (.*);$", n.text) if n.kind == "stmt" else None
    return m and m.groups()


def _leaves(lst):
    return bool(lst) and not degoto.falls(lst) and not any(
        x.kind in ("break", "continue") for _l, _i, x, _p in walk_nodes(lst))


def _text(lst):
    return "\n".join(canon(s.strip().rstrip(";")) if s.strip()[:6] != "return" else "return " + canon(s.strip()[6:-1] or "0")
                     for s in degoto.emit(_single(lst)))


def _single(lst):
    """`t = e; return t;` as `return e;`."""
    if len(lst) >= 2 and lst[-1].kind == "ret" and _set(lst[-2]):
        v, e = _set(lst[-2])
        m = re.match(r"^return (?:\(\w[\w ]*\))*\(?%s\)?;$" % v, lst[-1].text)
        if m:
            return _single(list(lst[:-2]) + [N("ret", text="return %s;" % e)])
    return list(lst)


def _search_loop(n):
    """(before, C, step, D, not found, found) of a loop that goes on while C, steps, and goes on while D; `found` and
    `not found` are the statements on the two ways out inside the loop."""
    b = list(n.body or [])
    forever = n.kind == "for" and re.sub(r"\s", "", n.text) == ";;" or n.kind == "while" and n.cond in ("1", "true")
    if n.kind == "do":
        m = _split_and(n.cond)
        if m:                                           # do { B } while (C && (STEP, D))
            c, st, d = m
            return b, c, st, d, [], []
        for k, x in enumerate(b):                       # do { B; if (!C) { F; break } STEP } while (D)
            if x.kind == "if" and not x.els and x.then and (x.then[-1].kind == "break" or _leaves(x.then)) and \
                    all(y.kind == "stmt" for y in b[:k]) and b[k + 1:] and all(y.kind == "stmt" for y in b[k + 1:]):
                f = x.then[:-1] if x.then[-1].kind == "break" else x.then
                return b[:k], negate(x.cond), b[k + 1:], n.cond, [], f
        return None
    if n.kind == "while" and not forever:
        s = _step(b)
        return s and ([], n.cond, s[0], s[1], s[2], [])
    if not forever:
        return None
    k = 0
    while k < len(b) and b[k].kind == "stmt":
        k += 1
    if k >= len(b) or b[k].kind != "if":
        return None
    x, rest = b[k], b[k + 1:]
    if not degoto.falls(x.then) and x.then[-1].kind == "continue" and not x.els:
        return None
    if rest and rest[-1].kind == "break" or _leaves(rest):  # for (;;) { B; if (C) { STEP; if (D) continue; N } F; break; }
        s = _step(x.then)
        if s:
            f = list(x.els or []) + (rest[:-1] if rest[-1].kind == "break" else rest)
            if not x.els and len(rest) > 1:
                return None if not _leaves(s[2]) else (b[:k], x.cond, s[0], s[1], s[2], f)
            if x.els and len(rest) > 1:
                return None
            return b[:k], x.cond, s[0], s[1], s[2], f
    if not x.els and x.then and (x.then[-1].kind == "break" or _leaves(x.then)):
        s = _step(rest)                                 # for (;;) { B; if (!C) { F; break; } STEP; if (!D) { N; break; } }
        if s:
            return b[:k], negate(x.cond), s[0], s[1], s[2], x.then[:-1] if x.then[-1].kind == "break" else x.then
    return None


def _split_and(c):
    """C && (S, D) -> (C, [S], D)."""
    ops = [(i, o) for i, o in _ops(c) if o in ("&&", "||")]
    if len(ops) != 1 or ops[0][1] != "&&":
        return None
    a, b = c[:ops[0][0]].strip(), _unparen(c[ops[0][0] + 2:].strip())
    d, at = 0, []
    for k, ch in enumerate(b):
        d += (ch == "(") - (ch == ")")
        if ch == "," and d == 0:
            at.append(k)
    if not at:
        return None
    ps = [b[i:j].strip() for i, j in zip([0] + [k + 1 for k in at], at + [len(b)])]
    if not all(re.match(r"^t\d+ = ", p) for p in ps[:-1]):
        return None
    return a, [N("stmt", text=p + ";") for p in ps[:-1]], ps[-1]


def _step(b):
    """STEP; if (D) { continue; } N   or   STEP; if (!D) { N }  -> (step, D, N)."""
    k = 0
    while k < len(b) and b[k].kind == "stmt":
        k += 1
    if not k or k >= len(b) or b[k].kind != "if":
        return None
    x, rest = b[k], b[k + 1:]
    if not x.els and len(x.then) == 1 and x.then[0].kind == "continue":
        if rest and rest[-1].kind == "break":
            rest = rest[:-1]
        return b[:k], x.cond, rest
    if not x.els and not rest and x.then and (_leaves(x.then) or x.then[-1].kind == "break"):
        return b[:k], negate(x.cond), x.then[:-1] if x.then[-1].kind == "break" else x.then
    return None


_IMPURE = re.compile(r"FUN_|->\*|->s\d+\(|\(__\w+\*\)|\+\+|--")


def searchfor(u, code, inline=True):
    """A loop with two ways out, as cl leaves `for (i = a; D; step) { if (found) { F; break; } } REST` (00edcec0,
    00ee78c0, 0061dfa0): the first test of D turned into a guard, the not-found way into a copy of REST."""
    hit = 0
    for _k in range(8):
        for lst, j, n, _p in list(walk_nodes(u.body)):
            if n.kind in ("while", "for", "do") and _searchfor1(u, lst, j, n, inline):
                hit += 1
                break
        else:
            break
    return hit


def _searchfor1(u, lst, j, n, inline):
    r = _search_loop(n)
    if not r:
        return False
    pre, C, step, D, NF, F = r
    if not step or any(degoto._expr_stmt(s) is None for s in step) or not all(_set(s) for s in pre):
        return False
    ivs = [_set(s)[0] for s in step if _set(s)]
    iv = next((v for v in ivs if re.search(r"\b%s\b" % v, D)), None)
    if not iv:
        return False
    # where the loop stands: in the arm of a guard (with statements before it), or after a guard that leaves
    par = next(((l_, i_, g) for l_, i_, g, _q in walk_nodes(u.body) if g.kind == "if" and g.then is lst and not g.els), None)
    inner, A = lst[:j], lst[j + 1:]
    if not all(_set(x) for x in (inner if par else [])):
        par = None

    def init_of(L, i):
        while i > 0:
            i -= 1
            s = _set(L[i])
            if s and s[0] == iv:
                return s[1], i
            if L[i].kind != "stmt" or re.search(r"\b%s\b" % iv, L[i].text or ""):
                return None
        return None
    binds = {}
    for how in ("in", "before", "none"):
        if how == "in" and par:                         # if (D0) { PRE; LOOP; A } REST
            L, gi, g = par
            q = init_of(inner, len(inner)) or init_of(L, gi)
            x = q[0] if q else iv
            if canon(_sub(g.cond, iv, x)) != canon(_sub(D, iv, x)) and canon(_sub(g.cond, iv, x)) != canon(D):
                continue
            REST = L[gi + 1:]
            if NF:
                if not _leaves(NF) or not REST or _text(NF) != _text(REST):
                    continue
                new = F + A
            elif not A:
                new = F
            else:
                continue
            put, span, guard, keep = L, (gi, gi + 1), inner, []
        elif how == "before":                           # if (!D0) { N } PRE; LOOP; if (!D) { N } ..
            k = j
            while k > 0 and _set(lst[k - 1]):
                k -= 1
            g = lst[k - 1] if k > 0 else None
            if not g or g.kind != "if" or g.els or not _leaves(g.then):
                continue
            q = init_of(lst, j) if any(_set(s)[0] == iv for s in lst[k:j]) else init_of(lst, k - 1)
            x = q[0] if q else iv
            if canon(_sub(negate(g.cond), iv, x)) != canon(_sub(D, iv, x)):
                continue
            N_ = g.then
            if NF and _text(NF) != _text(N_):
                continue
            t = A[0] if A else None
            if t is not None and t.kind == "if" and not t.els and canon(negate(t.cond)) == canon(D) and _text(t.then) == _text(N_):
                new, tail = F, []
            elif NF and _leaves(F + A):
                new, tail = F + A, N_
                A = []
            else:
                continue
            put, span, guard, keep = lst, (k - 1, j + 1), lst[k:j], tail
        elif how == "none":
            q = init_of(lst, j)
            if not q or not _true(_sub(D, iv, q[0])):
                continue
            t = A[0] if A else None
            if NF and _leaves(NF):
                if t is not None and t.kind == "if" and not t.els and canon(negate(t.cond)) == canon(D) and \
                        _text(t.then) == _text(NF):
                    new, tail = F, []
                elif _leaves(F + A):
                    w = _unify(F + A, NF)
                    new, tail = (w, NF) if w is not None else (F + A, NF)
                    if len(A) and w is None and any(x.kind == "ret" for x in A[:-1]):
                        continue
                    A = []
                else:
                    continue
            elif not NF:
                new, tail = F, []
            else:
                continue
            put, span, guard, keep = lst, (j, j + 1), [], tail
        else:
            continue
        break
    else:
        return False
    cond, found, init = D, negate(C), None
    outs = []
    body_impure = _IMPURE.search(" ".join([C] + [s.text for s in pre + step])) or \
        any(not _set(s) for s in pre + step)
    for s in guard:
        v, e = _set(s)
        if v == iv:
            init = s
        elif inline and not body_impure and not _IMPURE.search(e) and _writes(u.body, v) == 1:
            binds[v] = e
        else:
            outs.append(s)
    rest_txt = "\n".join(degoto.emit(new))
    for v, e in list(binds.items()):
        for w in binds:
            e = _sub(e, w, binds[w]) if w != v else e
        if re.search(r"\b%s\b" % v, rest_txt):
            outs.append(next(s for s in guard if _set(s)[0] == v))
            continue
        found, cond = _sub(found, v, e), _sub(cond, v, e)
        pre = [N("stmt", text=_sub(s.text, v, e)) for s in pre]
    if inline and not body_impure:                      # the bound itself, read where it is compared
        for v in set(re.findall(r"\bt\d+\b", cond)) - {iv}:
            d = [(l_, i_, x) for l_, i_, x, _q in walk_nodes(u.body) if _set(x) and _set(x)[0] == v]
            if len(d) == 1 and not _IMPURE.search(_set(d[0][2])[1]) and not re.search(r"\bt\d+\b", _set(d[0][2])[1]) and \
                    _reads(u.body, v) - 1 <= len(re.findall(r"\b%s\b" % v, D)) + (
                        len(re.findall(r"\b%s\b" % v, g.cond)) if how != "none" else 0):
                cond = _sub(cond, v, _set(d[0][2])[1])
                d[0][2].text = ";"
    new = list(new)
    if not _leaves(new):
        new = new + [N("break")]
    b = pre + [N("if", cond=found, then=new, els=None)]
    first = init.text[:-1] if init is not None else ""
    loop = N("for", text="%s; %s; %s" % (first, cond, ", ".join(degoto._expr_stmt(s) for s in step)), body=b)
    put[span[0]:span[1]] = outs + [loop] + list(keep)
    for l_, i_, x, _q in list(walk_nodes(u.body)):
        if x.kind == "stmt" and x.text == ";" and x in l_:
            l_.remove(x)
    return True


def _writes(lst, v):
    return sum(len(re.findall(r"(?<![\w.])%s = (?!=)" % v, x or "")) for _l, _i, n, _p in walk_nodes(lst)
               for x in (n.text, n.cond))


def _true(c):
    m = re.match(r"^(-?\d+) (<|<=|==|!=) (-?\d+)u?$", canon(c))
    return bool(m) and {"<": int.__lt__, "<=": int.__le__, "==": int.__eq__, "!=": int.__ne__}[m.group(2)](
        int(m.group(1)), int(m.group(3)))


def _unify(a, b):
    """The statements a, which leave, as `v = x;` before b: [v = x], or None (00ee78c0: `return j != r` / `q != r`)."""
    a, b = _single(a), _single(b)
    while len(a) > 1 and _set(a[0]) and not _IMPURE.search(_set(a[0])[1]):
        v, e = _set(a[0])
        a = [N(x.kind, text=_sub(x.text, v, e)) if x.kind in ("stmt", "ret") else x for x in a[1:]]
    if len(a) != 1 or len(b) != 1 or a[0].kind != "ret" or b[0].kind != "ret":
        return None
    x, y = [re.findall(r"\w+|[^\w\s]", re.sub(r"\((?:int|bool)\)", "", z[0].text)) for z in (a, b)]
    x, y = [re.findall(r"\w+|[^\w\s]", re.sub(r"(?<!\w)\((\w+)\)", r"\1", re.sub(r"(?<!\w)\((\w+)\)", r"\1", "".join(
        t + " " for t in z)).replace("( ", "(").replace(" )", ")"))) for z in (x, y)]
    x, y = [[t for t in z if t not in "()"] for z in (x, y)]
    if len(x) != len(y):
        return None
    d = {(p, q) for p, q in zip(x, y) if p != q}
    if len(d) != 1:
        return None
    p, q = d.pop()
    return [N("stmt", text="%s = %s;" % (q, p))] if re.match(r"^t\d+$", q) and re.match(r"^[ta]?\d+$", p) else None


def unrotate(u, code):
    """`if (D) { do { B } while (D); }`: while (D) { B }."""
    hit = 0
    for lst, i, n, _p in list(walk_nodes(u.body)):
        if n.kind != "if" or n.els or not n.then or n.then[-1].kind != "do" or not all(_set(x) for x in n.then[:-1]):
            continue
        d = n.then[-1]
        if lst[i] is not n or any(x.kind == "continue" for _l, _i, x, _q in walk_nodes(d.body)):
            continue
        g, c = n.cond, d.cond
        for x in reversed(n.then[:-1]):
            c = _sub(c, *_set(x))
        if canon(g) not in (canon(c), canon(d.cond)):
            continue
        lst[i:i + 1] = n.then[:-1] + [N("while", cond=d.cond, body=d.body)]
        hit += 1
    return hit


def resultvar(u, code):
    """A constant put in a callee-saved register at the entry and returned: one result variable, set on the ways through
    (`bool r = false; switch (x) { case ..: r = true; } return r;` 00f25490, 00d20970)."""
    b = u.body
    k = 0

    def const(n):
        e = _set(n)
        return e and re.match(r"^(?:true|false|-?\d+)$", re.sub(r"[()]|\b(?:bool|int|unsigned char)\b", "", e[1]).strip())
    while k < len(b) and _set(b[k]) and not const(b[k]) and not _IMPURE.search(b[k].text):
        k += 1
    s = _set(b[k]) if k < len(b) and const(b[k]) else None
    if not s:
        return 0
    v = s[0]

    def conv(lst):
        """The statements with `v = e` for `return e`, or None."""
        lst = _single(lst)
        if not lst:
            return []
        for i, n in enumerate(lst):
            if n.kind == "ret":
                m = re.match(r"^return (.*);$", n.text)
                if not m or i != len(lst) - 1:
                    return None
                e = m.group(1)
                for _q in range(4):
                    e = _unparen(re.sub(r"^(?:\((?:bool|int|unsigned char|char)\))+", "", e))
                return lst[:i] + ([] if e == v else [N("stmt", text="%s = %s;" % (v, m.group(1)))])
            if n.kind == "if" and any(x.kind == "ret" for _l, _i, x, _p in walk_nodes([n])):
                if lst[i + 1:] and conv(lst[i + 1:]) == []:       # (only the variable's own return is left)
                    x, y = conv(list(n.then) + (lst[i + 1:] if degoto.falls(n.then) else [])), conv(
                        list(n.els or []) + (lst[i + 1:] if not n.els or degoto.falls(n.els) else []))
                    return None if x is None or y is None else lst[:i] + [N("if", cond=n.cond, then=x, els=y or None)]
                after = lst[i + 1:]
                f1, f2 = degoto.falls(n.then), not n.els or degoto.falls(n.els)
                if f1 and f2 and len(after) > 3 or any(y_.kind not in ("stmt", "ret") for y_ in after if f1 and f2):
                    z = conv(after)                  # (an early return in the middle stays one: 006bc420)
                    return None if z is None else lst[:i + 1] + z
                cp = lambda: [N(y_.kind, text=y_.text) if y_.kind in ("stmt", "ret") else y_ for y_ in after]
                x, y = conv(list(n.then) + (cp() if f1 else [])), conv(list(n.els or []) + (cp() if f2 else []))
                if x is None or y is None:
                    return None
                return lst[:i] + [N("if", cond=n.cond, then=x, els=y or None)]
            if n.kind == "switch" and any(x.kind == "ret" for _l, _i, x, _p in walk_nodes([n])):
                if lst[i + 1:]:
                    return None
                out, cur = [], []
                for x in n.body + [None]:
                    if x is None or x.kind == "case":
                        if cur:
                            y = conv(cur)
                            if y is None:
                                return None
                            if not y and out and out[-1].kind == "case" and out[-1].text.startswith("default"):
                                out.pop()
                            else:
                                out += y + [N("break")]
                            cur = []
                        if x is not None:
                            out.append(x)
                    else:
                        cur.append(x)
                return lst[:i] + [N("switch", cond=n.cond, body=out)]
            if any(x.kind == "ret" for _l, _i, x, _p in walk_nodes([n])):
                return None
        return None
    for l_, i_, x, _p in walk_nodes(b):
        if x.kind == "stmt":                         # (a byte of the variable's register is the variable)
            x.text = re.sub(r"^\*\(unsigned char\*\)&\(?%s\)? = " % v, "%s = " % v, x.text)
    once = _writes(b, v) == 1
    if not any(x.kind == "ret" and re.search(r"\b%s\b" % v, "\n".join(degoto.emit(_single(l_[max(0, i_ - 1):i_ + 1]))))
                                     for l_, i_, x, _p in walk_nodes(b)):
        return 0
    w = conv(b[k + 1:])
    lit = re.sub(r"^\w+ = |;$", "", b[k].text)
    rt = u.ret() or ""
    for q, d in enumerate(u.decls):
        if re.match(r"^\s+int %s;$" % v, d) and rt in ("bool", "unsigned char", "char"):
            u.decls[q] = "    %s %s;" % (rt, v)
    for l_, i_, x, _p in (walk_nodes(w) if w is not None and once else ()):    # (read on the way, it still is the constant)
        for f in ("text", "cond"):
            e = getattr(x, f)
            if e and re.search(r"\b%s\b" % v, e) and not re.match(r"^%s = " % v, e) and "&%s" % v not in e:
                setattr(x, f, _sub(e, v, lit))
    if w is None or len([x for x in walk_nodes(b) if x[2].kind == "ret"]) < 2:
        return 0
    u.body = b[:k + 1] + w + [N("ret", text="return %s;" % v)]
    return 1


def boolret(text, code):
    """`xor al, al` before a ret of a function the lift gave an int: it returns a bool, and `if (c) return 1; return 0;`
    is `return c;` (00ffdbb0)."""
    al = [k for k, i in enumerate(code.ins) if i.mnemonic == "xor" and i.op_str == "al, al" or
          i.mnemonic == "mov" and i.op_str in ("al, 1", "al, 0")]
    if not al:
        return None
    u = Unit(text)
    if u.ret() not in ("int", "bool") and not re.match(r"^int ", u.sig):
        return None
    hit = [0]

    def k_(lst):
        z = _single(lst)
        return _kret(z[0]) if len(z) == 1 else None

    def go(lst, after):
        """after: the constant returned behind lst, or None."""
        for i in range(len(lst) - 1, -1, -1):
            n = lst[i]
            rest = lst[i + 1:]
            c = after if not rest else k_(rest)
            if n.kind != "if":
                for _r, sub in children(n):
                    go(sub, None)
                continue
            go(n.then, c)
            if n.els:
                go(n.els, c)
            a, b = k_(n.then), k_(n.els) if n.els else c
            if a and b and a != b:
                lst[i:] = [N("ret", text="return %s;" % (n.cond if a == "1" else negate(n.cond)))]
                hit[0] += 1
    go(u.body, None)
    hit = hit[0]
    for lst, i, n, _p in list(walk_nodes(u.body)):
        if n.kind == "ret":
            n.text = re.sub(r"^return \(int\)\((t\d+)\);$", r"return (bool)(\1);", n.text)
    if re.search(r"\bint (?=(?:__\w+ )?(?:D_\w+::)?FUN_[0-9a-f]{8}\()", u.sig) and \
            all(_boolish(x[2].text, u.body) for x in walk_nodes(u.body) if x[2].kind == "ret"):
        va = re.search(r"FUN_([0-9a-f]{8})\(", u.sig).group(1)
        u.sig = re.sub(r"\bint (?=(?:__\w+ )?(?:D_\w+::)?FUN_[0-9a-f]{8}\()", "bool ", u.sig, count=1)
        u.head = re.sub(r"\bint (?=FUN_%s\()" % va, "bool ", u.head)
        hit += 1
    return u.text() if hit else None


def _boolish(t, body):
    e = re.sub(r"^return (?:\((?:int|bool|unsigned char)\))*", "", t)[:-1]
    e = _unparen(e)
    if _K.match(e) or any(o in ("==", "!=", "<", ">", "<=", ">=", "&&", "||") for _i, o in _ops(e)) or e.startswith("!"):
        return True
    ds = [_set(x[2])[1] for x in walk_nodes(body) if _set(x[2]) and _set(x[2])[0] == e]
    return bool(ds) and all(_K.match(_unparen(re.sub(r"^(?:\((?:int|bool|unsigned char)\))*", "", d))) or
                            len([o for _i, o in _ops(_unparen(d)) if o in degoto._FLIP]) == 1 for d in ds)


def cmpcall(u, code):
    """A loop whose last jump goes back to its test: cl does not turn a loop round whose condition is an inlined function
    (006be6e0): for (p = ..; less(v, *p); step) { B }."""
    c = code.ins
    if not any(i.mnemonic == "jmp" and (code.target(k) if code.target(k) is not None else k) < k for k, i in enumerate(c)):
        return 0
    hit = 0
    for lst, i, n, _p in list(walk_nodes(u.body)):
        if n.kind != "for" or re.sub(r"\s", "", n.text) != ";;":
            continue
        b = n.body
        k = 0
        while k < len(b) and _set(b[k]):
            k += 1
        x = b[k] if k < len(b) else None
        if x is None or x.kind != "if" or x.els or len(x.then) != 1 or x.then[0].kind != "break" or \
                not all(y.kind == "stmt" for y in b[k + 1:]):
            continue
        cond = negate(x.cond)
        ops = [(q, o) for q, o in _ops(_unparen(cond)) if o in degoto._FLIP]
        body = b[k + 1:]
        if len(ops) != 1 or k > 1:
            continue
        if k:
            v, e = _set(b[0])
            if _IMPURE.search(e) or _writes(u.body, v) != 1:
                continue
            cond = _sub(cond, v, e)
            body = [N("stmt", text=_sub(y.text, v, e)) for y in body]
            if _reads(u.body, v) != sum(len(re.findall(r"\b%s\b" % v, y.text or y.cond or "")) for y in b):
                continue
            ops = [(q, o) for q, o in _ops(_unparen(cond)) if o in degoto._FLIP]
        cond = _unparen(cond)
        q, o = ops[0]
        args, ps, sides = [], [], []
        for z, s in enumerate((cond[:q], cond[q + len(o):])):
            s = s.strip()
            m = re.match(r"^((?:\(unsigned __int64\))?\*\((?:unsigned )?\w+\*\))\(\(char\*\)(\(.*\)) \+ (\d+)\)$", s)
            if m and _unparen(m.group(2)) != m.group(2):
                args.append("(int)%s" % m.group(2))
                sides.append("%s((char*)p%d + %s)" % (m.group(1), z, m.group(3)))
            else:
                args.append("(int)(%s)" % s)
                sides.append("p%d" % z if "(unsigned int)" not in s else "(unsigned int)p%d" % z)
                if re.search(r"float|double|__int64", s):
                    break
        if len(sides) != 2 or any(re.search(r"float|double", s) for s in sides):
            continue
        st = [y for y in body if _set(y) and re.search(r"\b%s\b" % _set(y)[0], cond) or
              _set(y) and re.match(r"^\(?(?:\(int\))?\(?%s [-+]" % _set(y)[0], _set(y)[1])]
        if not st or body[-len(st):] != st:
            continue
        f = "il2c_test%d" % hit
        u.head += "__forceinline bool %s(int p0, int p1) { return %s %s %s; }\n" % (f, sides[0], o, sides[1])
        lst[i] = N("for", text="; %s(%s); %s" % (f, ", ".join(args), ", ".join(degoto._expr_stmt(y) for y in st)),
                   body=body[:-len(st)])
        hit += 1
    return hit


def _flat(b):
    """A loop's body with `if (c) { X } break;` as `if (!c) break; X; break;`."""
    b = list(b)
    for k in range(8):
        if len(b) < 2 or b[-1].kind != "break" or b[-2].kind != "if" or b[-2].els:
            break
        x = b[-2]
        if not x.then or len(x.then) == 1 and x.then[0].kind in ("continue", "break"):
            break
        b[-2:] = [N("if", cond=negate(x.cond), then=[N("break")], els=None)] + list(x.then) + (
            [N("break")] if degoto.falls(x.then) else [])
    return b


def whilebrk(u, code):
    """`if (D) for (;;) { if (a) { S; if (b) { T; step; if (D) continue; } } break; }`: the source left the loop with
    breaks: for (; D; step) { if (!a) break; S; if (!b) break; T } (006896a0)."""
    hit = 0
    for lst, j, n, _p in list(walk_nodes(u.body)):
        if n.kind != "for" or re.sub(r"\s", "", n.text) != ";;" or j >= len(lst) or lst[j] is not n:
            continue
        b = _flat(n.body)
        if len(b) < 3 or b[-1].kind != "break" or b[-2].kind != "if" or b[-2].els or len(b[-2].then) != 1 or \
                b[-2].then[0].kind != "continue" or \
                any(x.kind == "continue" for l_, _i, x, q in walk_nodes(b[:-2]) if not any(
                    a[0].kind in ("for", "while", "do") for a in q)):
            continue
        D = b[-2].cond
        b = b[:-2]
        par = next(((l_, i_, g) for l_, i_, g, _q in walk_nodes(u.body) if g.kind == "if" and g.then is lst and
                    not g.els and lst[-1] is n), None)
        pre = lst[:j] if par else []
        if not par or not all(_set(x) for x in pre):
            continue
        L, gi, g = par
        c = D
        for x in reversed(pre):
            c = _sub(c, *_set(x))
        if canon(g.cond) not in (canon(c), canon(D)):
            continue
        step = []
        while b and _set(b[-1]) and len(step) < 3 and re.match(
                r"^\(*(?:\(int\))?\(*%s [-+] " % _set(b[-1])[0], _set(b[-1])[1]):
            step.insert(0, b.pop())
        if not b:
            continue
        L[gi:gi + 1] = pre + [N("for", text="; %s; %s" % (D, ", ".join(degoto._expr_stmt(s) for s in step)), body=b)]
        hit += 1
    return hit


def bits64(u, code):
    """`t = x & K; h = 0; if (h != 0) ..; if (t != 0) ..`: the two halves of a 64-bit x & K (00cdff70)."""
    hit = 0
    for lst, i, n, _p in list(walk_nodes(u.body)):
        a = _set(n)
        m = a and re.match(r"^\((.*) & (?:\(int\))?\(?(\d+)\)?\)$", _unparen(re.sub(r"^\(int\)", "", a[1])) if False else
                           "(" + _unparen(re.sub(r"^\(int\)", "", a[1])) + ")")
        if not m or i + 2 >= len(lst) or lst[i] is not n:
            continue
        z = _set(lst[i + 1])
        x = lst[i + 2]
        if not z or not re.match(r"^[()int]*0\)*$", z[1]) or x.kind != "if" or not re.search(r"\b%s\b" % z[0], x.cond):
            continue
        src = _unparen(re.sub(r"^\(int\)", "", m.group(1)))
        if re.match(r"^t\d+$", src):
            k = i - 1
            while k >= 0 and _set(lst[k]) and _set(lst[k])[0] != src:
                k -= 1
            if k < 0 or not _set(lst[k]) or _reads(u.body, src) != 2:
                continue
            src = _unparen(re.sub(r"^\(int\)", "", _set(lst[k])[1]))
        else:
            k = None
        if not src.startswith("*(int*)"):
            continue
        u.head = u.head if "il2c_hi(" in u.head else u.head + (
            "__forceinline bool il2c_nz64(unsigned __int64 u) { return (unsigned int)(u >> 32) != 0 || (unsigned int)u != 0; }\n")
        y = lst[i + 3] if i + 3 < len(lst) else None
        e = "il2c_nz64(*(unsigned __int64*)%s & %sui64)" % (src[len("*(int*)"):], m.group(2))
        t, h = a[0], z[0]
        one = lambda c, v: canon(c) in ("%s != 0" % v, "0 != %s" % v)
        if y is not None and y.kind == "if" and one(x.cond, h) and one(y.cond, t) and not x.els and \
                _text(x.then) == _text(y.then):
            y.cond = e
            del lst[i + 2]
        elif x.kind == "if" and [canon(c) for c in re.split(r" \|\| ", _unparen(x.cond))] in (
                [canon("%s != 0" % h), canon("%s != 0" % t)],):
            x.cond = e
        else:
            continue
        del lst[i:i + 2]
        if k is not None:
            del lst[k]
        hit += 1
    return hit


def _toks(t):
    return re.findall(r"\w+|[^\w\s]", t)


def swjoin(u, code):
    """Arms that all end in the same call on another value: cl copies a short ending into every arm (`xor eax, eax; push;
    mov ecx, eax; call`, a call on the constant 0): one variable and the call after the switch (00d48b50)."""
    for lst, i, s, _p in list(walk_nodes(u.body)):
        if s.kind != "switch" or lst[i + 1:] and any(x.kind != "ret" for x in lst[i + 1:]):
            continue
        arms, cur, labs = [], [], []
        for x in list(s.body) + [None]:
            if x is None or x.kind == "case":
                if cur:
                    arms.append((labs, cur))
                    cur, labs = [], []
                if x is not None:
                    labs.append(x)
            else:
                cur.append(x)
        ends = []
        for l, c in arms:
            if c[-1].kind == "break" and lst[i + 1:]:
                c = c[:-1] + lst[i + 1:]
            if degoto.falls(c) or c[-1].kind != "ret" or any(x.kind != "stmt" for x in c[:-1]):
                break
            c = _single(c)
            ends.append((l, c, _toks(c[-1].text)))
        else:
            if len(ends) < 3 or "(" not in ends[0][1][-1].text or "FUN_" not in ends[0][1][-1].text:
                continue
            n0 = len(ends[0][2])
            if any(len(e[2]) != n0 for e in ends):
                continue
            # (a value used twice, `t->f(t)`, varies at each of its places alike)
            at = [q for q in range(n0) if len({e[2][q] for e in ends}) > 1]
            if not at or any(len({e[2][q] for q in at}) != 1 or not re.match(r"^(?:t\d+|0)$", e[2][at[0]]) for e in ends):
                continue
            r = "t79001"
            body = []
            for l, c, t in ends:
                v = t[at[0]]
                pre = c[:-1]
                if pre and _set(pre[-1]) and _set(pre[-1])[0] == v and _reads(u.body, v) <= 2 + len(at):
                    pre, v = pre[:-1], _set(pre[-1])[1]
                body += l + pre + [N("stmt", text="%s = %s;" % (r, v)), N("break")]
            txt, q, out = ends[0][1][-1].text, -1, []
            for m in re.finditer(r"\w+|[^\w\s]|\s+", txt):
                if not m.group(0).isspace():
                    q += 1
                out.append(r if q in at and not m.group(0).isspace() else m.group(0))
            s.body = body
            lst[i + 1:] = [N("ret", text="".join(out))]
            u.decls.append("    int %s;" % r)
            return 1
    return 0


def twin(u, code):
    """A variable whose address goes to a call, kept in its slot and in a register: `v_l4 = t;` after every change of t
    and `t = v_l4;` after the call: one variable (0071ec20)."""
    hit = 0
    txt = "\n".join(degoto.emit(u.body))
    for v in sorted(set(re.findall(r"&\(?(v_l\d+)\b(?!\[)", txt))):
        ts = {m.group(1) for m in re.finditer(r"(?<![\w.])(t\d+) = (?:\(int\))*\(?%s\)?;" % v, txt)} & \
            {m.group(1) for m in re.finditer(r"(?<![\w.])%s = (?:\(int\))*\(?(t\d+)\)?;" % v, txt)}
        if len(ts) != 1:
            continue
        t = ts.pop()
        # every other write of t is followed by the slot's, or both start from the same constant
        ws = [(l_, i_, x) for l_, i_, x, _p in walk_nodes(u.body) if _set(x) and _set(x)[0] == t]
        vs = [(l_, i_, x) for l_, i_, x, _p in walk_nodes(u.body) if x.kind == "stmt" and x.text.startswith(v + " = ")]
        ok, drop = True, []
        for l_, i_, x in ws:
            e = _set(x)[1]
            if re.match(r"^[()int]*%s\)*$" % v, e):
                drop.append((l_, x))
                continue
            q = i_ + 1
            while q < len(l_) and _set(l_[q]) and not _IMPURE.search(l_[q].text) and \
                    not re.search(r"\b(?:%s|%s)\b" % (v, t), l_[q].text):
                q += 1
            nx = l_[q] if q < len(l_) else None
            if nx is not None and nx.kind == "stmt" and re.match(r"^%s = [()int]*%s\)*;$" % (v, t), nx.text):
                drop.append((l_, nx))
                continue
            k = [y for _l, _i, y in vs if canon(y.text.split(" = ", 1)[1][:-1]) == canon(e)]
            if k and re.match(r"^[()int]*-?\d+\)*$", e):
                drop.append((l_, x))
                continue
            ok = False
        if not ok or len(drop) < 2 or _writes(u.body, t) != len(ws):
            continue
        for l_, x in drop:
            if x in l_:
                l_.remove(x)
        for _l, _i, x, _p in walk_nodes(u.body):
            for f in ("text", "cond"):
                if getattr(x, f):
                    setattr(x, f, re.sub(r"(?<![\w.])%s\b" % t, v, getattr(x, f)))
        hit += 1
    return hit


def _cargs(t, i):
    """The arguments of the call whose `(` is at i: ([(start, end)], index after `)`)."""
    d, out, a = 0, [], i + 1
    for q in range(i, len(t)):
        if t[q] == "(":
            d += 1
        elif t[q] == ")":
            d -= 1
            if not d:
                return out + ([(a, q)] if t[a:q].strip() else []), q + 1
        elif t[q] == "," and d == 1:
            out.append((a, q))
            a = q + 1
    return [], len(t)


def boolarg(u, code):
    """`setcc r8` with no movzx, its register pushed: the parameter is a bool, the comparison written in the call
    (00a9bea0; an int argument gives `movzx ebx, al`)."""
    low = {"al": "eax", "bl": "ebx", "cl": "ecx", "dl": "edx"}
    ev = False
    for k, i in enumerate(code.ins):
        if i.mnemonic.startswith("set") and i.op_str in low:
            r = low[i.op_str]
            zero = any(x.mnemonic == "xor" and x.op_str == "%s, %s" % (r, r) for x in code.ins[max(0, k - 6):k])
            for x in code.ins[k + 1:k + 24]:
                if x.mnemonic == "push" and x.op_str == r:
                    ev = ev or not zero
                    break
                if x.op_str.split(",")[0] == r or x.mnemonic in ("ret", "movzx") and i.op_str in x.op_str:
                    break
    if not ev:
        return 0
    hit = 0
    for _l, _i, y, _p in list(walk_nodes(u.body)):
        for at in ("text", "cond"):
            t = getattr(y, at)
            for m in reversed(list(re.finditer(r"\((\w+)\*\)(?:(?!->).)*->(\w+)(?=\()|\b(FUN_[0-9a-f]{8})(?=\()", t or ""))):
                cl, fn = (m.group(1), m.group(2)) if m.group(2) else (None, m.group(3))
                pat = r"(struct %s\b(?:(?!\};).)*?\b%s\()([^()]*)(\))" % (cl, fn) if cl else r"((?<!\w)%s\()([^()]*)(\))" % fn
                d = re.search(pat, u.head, re.S)
                args, _e = _cargs(t, m.end())
                ty = [z.strip() for z in d.group(2).split(",")] if d else []
                if not d or len(ty) != len(args):
                    continue
                for q in range(len(args) - 1, -1, -1):
                    e = _unint(t[args[q][0]:args[q][1]])
                    if ty[q] not in ("int", "unsigned int") or not re.match(r"^t\d+$", e) or _writes(u.body, e) != 1 or \
                            _reads(u.body, e) != 2:
                        continue
                    l_, n = next((l2, n2) for l2, _j, n2, _q in walk_nodes(u.body) if _set(n2) and _set(n2)[0] == e)
                    c = _unint(_set(n)[1])
                    ops = [o for _j, o in _ops(c)]
                    if len([o for o in ops if o in degoto._FLIP]) != 1 or _IMPURE.search(c) or n not in l_:
                        continue
                    if _l is not l_ and (re.search(r"\*\(", c) or any(
                            _writes(u.body, w) > 1 for w in re.findall(r"\bt\d+\b", c))):
                        continue                         # (moved into a loop: only a value the loop leaves alone)
                    if _l is l_ and any(re.search(r"\*\(.*\) = ", z.text or "") or _IMPURE.search(z.text or "")
                                        for z in l_[l_.index(n) + 1:l_.index(y)] if y in l_) and re.search(r"\*\(", c):
                        continue
                    t = t[:args[q][0]] + (" " if q else "") + c + t[args[q][1]:]
                    ty[q] = "bool"
                    l_.remove(n)
                    hit += 1
                if "bool" in ty:
                    d = re.search(pat, u.head, re.S)
                    u.head = u.head[:d.start(2)] + ", ".join(ty) + u.head[d.end(2):]
                    setattr(y, at, t)
    return hit


def fltsel(u, code):
    """Constants returned through a slot, `movss xmm0,[K]; movss [m],xmm0; fld [m]`, where a plain `return 0.0f` is
    `fldz`: one `return c ? 1.0f : 0.0f;` (00da84f0)."""
    ins = code.ins
    through = [k for k in range(len(ins) - 2) if ins[k].mnemonic in ("xorps", "movss") and ins[k + 1].mnemonic == "movss" and
               ins[k + 1].op_str.startswith("dword ptr [") and ins[k + 2].mnemonic == "fld" and
               ins[k + 2].op_str == ins[k + 1].op_str.split(", ")[0]]
    if not through or (u.ret() or "float") not in ("float", "double"):
        return 0

    def konst(lst):
        lst = _single(lst)
        if not lst or lst[-1].kind != "ret" or len(lst) > 2:
            return None
        e = re.match(r"^return (.*);$", lst[-1].text)
        e = e and e.group(1)
        if len(lst) == 2:
            z = _set(lst[0])
            if not z or not e or _unparen(re.sub(r"^\(\w+\)", "", e)) != z[0] and e != z[0]:
                return None
            e = z[1]
        return e if e and re.match(r"^\(*(?:\(float\))?\(?-?[\d.]+f?\)*$", e) else None
    hit = 0
    for lst, i, n, _p in list(walk_nodes(u.body)):
        if n.kind != "if" or n not in lst:
            continue
        i = lst.index(n)
        c, x = n.cond, n.then
        while len(_single(x)) == 1 and _single(x)[0].kind == "if" and not _single(x)[0].els and not n.els:
            c, x = degoto._and(c, _single(x)[0].cond), _single(x)[0].then
        rest = n.els or lst[i + 1:]
        if n.els and lst[i + 1:]:
            continue
        a, b = konst(x), konst(rest)
        if a and b:
            lst[i:] = [N("ret", text="return %s ? (float)%s : (float)%s;" % ("(%s)" % c, a, b))]
            hit += 1
    return hit


def rstore(u, code):
    """Stores cl keeps a register over: `if (p) *p = v;` of an inlined push_back whose v has its address taken, reread only
    on the other way (0071ec20), and `lea eax, [esi+K]; mov [m], eax` with esi dead behind it, where a plain
    `*m = x + K` is `add esi, K` (00d94440): through a local `int* __restrict`."""
    hit = 0
    txt = "\n".join(degoto.emit(u.body))
    lea = set()
    for k, i in enumerate(code.ins[:-1]):
        m = re.match(r"^(e\w\w), \[(e\w\w) \+ (0x[0-9a-f]+|\d+)\]$", i.op_str) if i.mnemonic == "lea" else None
        if m and m.group(1) != m.group(2) and any(re.match(r"^dword ptr \[.*\], %s$" % m.group(1), x.op_str) and
                                                  x.mnemonic == "mov" for x in code.ins[k + 1:k + 4]):
            lea.add(int(m.group(3), 0))
    for l_, i_, x, _p in list(walk_nodes(u.body)):
        if x.kind != "stmt" or x not in l_:
            continue
        i_ = l_.index(x)
        m = re.match(r"^\*\(int\*\)\(\(char\*\)\(+(t\d+)\)+\) = (?:\(int\))*\(*(v_l\d+)\)*;$", x.text)
        if m and re.search(r"&\(?%s\b" % m.group(2), txt) and len(l_) == 1 and \
                any(q.kind == "if" and q.then is l_ and re.search(r"\b%s\b" % m.group(1), q.cond) for _a, _b, q, _c in walk_nodes(u.body)):
            x.text = "{ int* __restrict q = (int*)%s; *q = %s; }" % m.groups()
            hit += 1
            continue
        m = re.match(r"^(\*\(int)(\*\)\(\(char\*\).*\)) = ([^;]*);$", x.text)
        if not m or not lea:
            continue
        e, drop = _unint(m.group(3)), None
        if re.match(r"^t\d+$", e) and i_ and _set(l_[i_ - 1]) and _set(l_[i_ - 1])[0] == e and _reads(u.body, e) == 2:
            drop, e = l_[i_ - 1], _unint(_set(l_[i_ - 1])[1])
        c = re.match(r"^\(*(?:\(int\))*\(*(t\d+)\)* \+ (?:\(int\))?\(?(\d+)\)*$", e)
        if not c or int(c.group(2)) not in lea or re.search(r"\b%s\b" % c.group(1), m.group(2)) or any(
                re.search(r"\b%s\b" % c.group(1), z) for z in degoto.emit(l_[i_ + 1:])):
            continue
        x.text = "{ int* __restrict q = (int*)(%s + %s); %s*%s = q; }" % (c.group(1), c.group(2), m.group(1), m.group(2))
        if drop:
            l_.remove(drop)
        hit += 1
    return hit


def zeroret(u, code):
    """`test al, al; jne L; pop; ret`: a bool function returning the zero it has just tested: `if (!f()) return false;`
    (the register is zero already; `return t` of an int t is `test eax, eax; setne al`; 007638a0, 00d6cab0)."""
    if u.ret() not in ("bool", "unsigned char", "char"):
        return 0
    hit = 0
    z0 = lambda t: r"^(?:\(unsigned char\)|\(int\))*\(*%s\)* %%s (?:\((?:unsigned char|int)\))*\(*0\)*$" % t

    def last(c, op, t):
        c = _unparen(c.strip())
        parts = [q for q, o in degoto._top_ops(c) if o == ("||" if op == "==" else "&&")]
        c = c[parts[-1] + 2:].strip() if parts else c
        for _q in range(4):
            c = _unparen(c)
            cm = [q for q, o in degoto._top_ops(c) if o == ","]
            c = c[cm[-1] + 1:].strip() if cm else c
        return re.match(z0(t) % op, c), bool(parts)
    for lst, i, n, _p in list(walk_nodes(u.body)):
        if n.kind != "ret":
            continue
        m = re.match(r"^return (.*);$", n.text)
        e = m and _unint(re.sub(r"^\(bool\)", "", m.group(1)))
        if not e or not re.match(r"^t\d+$", e):
            continue
        pre = [x for x in lst[:i] if x.text != "" or x.kind != "stmt"]
        ok = False
        if not pre:
            for _a, _b, q, _c in walk_nodes(u.body):
                if q.kind == "if" and q.then is lst:
                    r, many = last(q.cond, "==", e)
                    ok = bool(r) and not many
                elif q.kind == "if" and q.els is lst:
                    r, many = last(q.cond, "!=", e)
                    ok = bool(r) and not many
        elif pre[-1].kind == "if" and not pre[-1].els and not degoto.falls(pre[-1].then):
            r, many = last(pre[-1].cond, "!=", e)
            ok = bool(r) and not many
        if ok:
            n.text = "return false;" if u.ret() == "bool" else "return 0;"
            hit += 1
            if not any(y.kind == "ret" and re.search(r"\b%s\b" % e, y.text) for _a, _b, y, _c in walk_nodes(u.body)) and \
                    "    bool %s;" % e in u.decls:       # (an int callee's `(bool)` is another test)
                u.decls[u.decls.index("    bool %s;" % e)] = "    unsigned char %s;" % e
                for _a, _b, y, _c in walk_nodes(u.body):
                    for at in ("text", "cond"):
                        if getattr(y, at):
                            setattr(y, at, re.sub(r"\b%s = \(bool\)" % e, "%s = (unsigned char)" % e, getattr(y, at)))
    return hit


def argcall(u, code):
    """`push 1; call g; push eax; .. call f`: `f(g(), 1)`, the call in the argument list (00cfa990)."""
    ins = code.ins
    ev = any(ins[k].mnemonic == "call" and ins[k + 1].mnemonic == "push" and ins[k + 1].op_str == "eax" and
             ins[k - 1].mnemonic == "push" and re.match(r"^(?:0x[0-9a-f]+|\d+)$", ins[k - 1].op_str)
             for k in range(1, len(ins) - 1))
    if not ev:
        return 0
    hit = 0
    for lst, _i, n, _p in list(walk_nodes(u.body)):
        e = _set(n)
        if not e or n not in lst or not re.match(r"^\(*(?:\(int\)\(*)*FUN_[0-9a-f]{8}\(\)\)*$", e[1]):
            continue
        i = lst.index(n)
        if i + 1 < len(lst) and _set(lst[i + 1]) and _unint(_set(lst[i + 1])[1]) == e[0] and _writes(u.body, _set(lst[i + 1])[0]) > 1 \
                and i + 2 < len(lst):
            q, t = i + 2, _set(lst[i + 1])[0]
            cnt = None
        else:
            q, t = i + 1, e[0]
            cnt = _reads(u.body, t) == 2
        if q >= len(lst) or lst[q].kind != "stmt" or cnt is False:
            continue
        if cnt is None:                              # (what follows sets t again before it reads it)
            nx = next((y for y in lst[q + 1:] if re.search(r"\b%s\b" % t, "\n".join(degoto.emit([y])))), None)
            if nx is not None and (not _set(nx) or _set(nx)[0] != t or re.search(r"\b%s\b" % t, _set(nx)[1])) or \
                    any(re.search(r"\b%s\b" % t, z) for z in degoto.emit(lst[:i])):
                continue
        for m in re.finditer(r"FUN_[0-9a-f]{8}(?=\()", lst[q].text):
            args, _e = _cargs(lst[q].text, m.end())
            at = [z for z, (a, b) in enumerate(args) if _unint(lst[q].text[a:b]) == t or
                  re.match(r"^ *(?:\((?:unsigned )?int\))?\(%s\)$" % t, lst[q].text[a:b])]
            if len(args) > 1 and at and at[0] < len(args) - 1:
                a, b = args[at[0]]
                lst[q].text = lst[q].text[:a] + lst[q].text[a:b].replace(t, e[1]) + lst[q].text[b:]
                del lst[i:q]
                hit += 1
                break
    return hit


_U64F = re.compile(
    r"""(?P<t>t\d+) = \(__int64\)(?P<call>[^\n]*);\n\s*(?P<lo>t\d+) = \(int\)\((?P=t)\);\n\s*"""
    r"""(?P<h>t\d+) = \(__int64\)\((?P=t) >> \(int\)32\);\n\s*(?P<hi>t\d+) = \(int\)\((?P=h)\);\n"""
    r"""(?P<mid>(?:[^\n]*\n){5,10}?)\s*\(\*\(int\*\)&(?P<v>v_l\d+)\[0\]\) = \(int\)\(\(int\)0\);\n""")


def u64flt(text, code):
    """x & 7FFFFFFFh in the high half, fild; x & 80000000h with a zero low half, fild; fchs; faddp: cl's conversion of an
    unsigned __int64 to float, not two sums of the source (0100d410)."""
    hit, at = 0, 0
    while True:
        m = _U64F.search(text, at)
        if not m:
            return text if hit else None
        at = m.start() + 1
        v, mid = m["v"], m["mid"]
        d = re.search(r"(t\d+) = \(double\)\(\(\*\(__int64\*\)&%s\)\);" % v, mid)
        if not d or "& (int)2147483647" not in mid or "& (int)(-2147483648)" not in mid or re.search(r"FUN_|->|\w\)\(", mid.replace("(int)(", "(").replace("(double)(", "(")):
            continue
        rest = text[m.end():]
        u = re.search(r"(?<![\w])(?:\(%s|%s) \+ \(double\)(?=\()" % (d.group(1), d.group(1)), rest)
        tied, keep = {m["lo"], m["h"], m["hi"], d.group(1)}, ""
        for l in mid.splitlines(True):                   # (what cl scheduled in between stays)
            q = re.match(r"^\s*(t\d+) = ", l)
            if v in l or any(re.search(r"\b%s\b" % g, l) for g in tied):
                tied |= {q.group(1)} if q else set()
            else:
                keep += l
        gone = sorted(tied)
        if not u:
            continue
        e = u.end()
        while e < len(rest):                             # (the bracketed operand)
            e += 1
            if rest[u.end():e].count("(") == rest[u.end():e].count(")"):
                break
        arg = re.sub(r"\((?:float|double)\)|[()\s]", "", rest[u.end():e].replace("(*(__int64*)&%s)" % v, "@"))
        if arg != "-@":
            continue
        pre, post = rest[:u.start()], rest[e:]
        if u.group(0)[0] == "(":                         # (the bracket around the sum closes behind it)
            if post[:1] != ")":
                pre += "("
            else:
                post = post[1:]
        between = pre.split("\n")[:-1]
        if len(between) > 2 or any(v in l or not re.match(r"^\s*t\d+ = [^;]*;$", l) for l in between) or any(re.search(r"\b%s\b" % g, pre + post) for g in gone):
            continue
        text = text[:m.start()] + "%s = (__int64)%s;\n" % (m["t"], m["call"]) + keep + pre + \
            "((float)(unsigned __int64)%s)" % m["t"] + post
        hit += 1


def framefill(text, code):
    """A local handed to a callee by its address reaches up to the next local (`sub esp, 14h` with `&v_l20` and `&v_l12`
    only: 8 and 12 bytes, an iterator of three words; 00893170, 0092ce80): declared as one int the callee writes over
    the caller's frame, and the frame is too small."""
    n = next((int(i.op_str.split(", ")[1], 0) for i in code.ins[:24] if i.mnemonic == "sub" and
              re.match(r"^esp, (?:0x[0-9a-f]+|\d+)$", i.op_str)), 0)
    b = text.rindex("\n{\n")
    body = text[b:]
    dec = re.compile(r"(?m)^( +)int v_l(\d+)(?:\[(\d+)\])?;$")
    other = {int(m.group(1)) for m in re.finditer(r"\bv_l(\d+)\b", body)}
    floor = 12 if any("fs:[" in i.op_str for i in code.ins[:8]) else 4 if any(
        i.mnemonic == "xor" and i.op_str in ("eax, esp", "eax, ebp") for i in code.ins[:12]) else 0
    if not n or not other or max(other) != n + (12 if floor == 12 else 0) and max(other) > n:
        return None
    ks, hit = sorted(other | {floor}), 0
    for v in sorted({int(m.group(2)) for m in dec.finditer(body)}):
        if v <= floor:
            continue
        have = max(int(m.group(3) or 1) for m in dec.finditer(body) if int(m.group(2)) == v)
        size = v - max(k for k in ks if k < v) if min(ks) < v else v
        if size <= 4 * have or size % 4 or size > 8192 or not re.search(r"&\(?v_l%d\b(?!\[)" % v, body):
            continue
        # (its address goes to a call: as an argument, `this`, or through a variable that does)
        if have == 1:
            body = dec.sub(lambda m: m.group(0) if int(m.group(2)) != v else "%s\x01%d;" % (m.group(1), size // 4), body)
            body = re.sub(r"(?<!&)(?<!&\()\bv_l%d\b" % v, "(*(int*)&v_l%d[0])" % v, body)
            body = re.sub(r"\x01(\d+);", r"int v_l%d[\1];" % v, body)
        else:
            body = re.sub(r"(?m)^( +)int v_l%d\[%d\];$" % (v, have), r"\1int v_l%d[%d];" % (v, size // 4), body)
        hit += 1
    return text[:b] + body if hit else None


def argload(u, code):
    """`t = p->n; f(g(), x, t)`: the load written in the argument list (cl evaluates it there, before the call to its left:
    00810460, where the temporary's load stood one instruction too high)."""
    hit = 0
    for lst, _i, n, _p in list(walk_nodes(u.body)):
        e = _set(n)
        if not e or n not in lst or lst.index(n) + 1 >= len(lst) or _reads(u.body, e[0]) != 2 or _IMPURE.search(e[1]) or \
                not re.match(r"^(?:\(int\)|\()*\*\(int\*\)", e[1]):
            continue
        nx = lst[lst.index(n) + 1]
        if nx.kind not in ("stmt", "ret") or not nx.text:
            continue
        for m in re.finditer(r"FUN_[0-9a-f]{8}(?=\()", nx.text):
            args, _e = _cargs(nx.text, m.end())
            at = [q for q, (a, b) in enumerate(args) if re.search(r"\b%s\b" % e[0], nx.text[a:b])]
            if len(at) == 1 and any(_IMPURE.search(nx.text[a:b]) for a, b in args[:at[0]]) and not any(
                    _IMPURE.search(nx.text[a:b]) for a, b in args[at[0]:]):
                a, b = args[at[0]]
                nx.text = nx.text[:a] + _sub(nx.text[a:b], e[0], e[1]) + nx.text[b:]
                lst.remove(n)
                hit += 1
                break
    return hit


def vecinsert(u, code):
    """`cmp it, end; je P; ..; jge done; cmp it, end; jne I; P: cmp end, cap; je I; ..`: the same test twice in a row is
    EASTL's insert(it, v) behind `it == end || v < *it`: `if (it == mpEnd && mpEnd != mpCapacity) push else insert`, mpEnd
    read again (00f2ba80; with the first read's variable cl joins the two tests)."""
    hit = 0
    for lst, i, n, _p in list(walk_nodes(u.body)):
        if n.kind not in ("do", "blk") or n.kind == "do" and _unparen(n.cond or "") != "0" or lst[i] is not n or len(n.body) < 4:
            continue
        b = n.body
        f = _set(b[0]) or (re.match(r"^(\w+) = (0);$", b[0].text or "") or None) and b[0].text[:-1].split(" = ")
        if not f or f[1] != "0" or b[1].kind != "if" or b[1].els or b[2].kind != "if" or b[2].els or not b[3:] or \
                _unparen(b[2].cond) != "%s == 0" % f[0] or len(b[2].then) != 1 or b[2].then[0].kind != "if":
            continue
        th = b[1].then
        if len(th) < 2 or th[-1].kind != "if" or canon(th[-1].cond) != canon(b[1].cond) or len(th[-1].then) != 1 or \
                (th[-1].then[0].text or "") != "%s = 1;" % f[0] or th[-2].kind != "if" or len(th[-2].then) != 1 or \
                th[-2].then[0].kind != "break" or not all(_set(x) and not _IMPURE.search(x.text) for x in th[:-2]):
            continue
        m = re.match(r"^(t\d+) != (t\d+)$", _unparen(b[1].cond))
        if not m:
            continue
        c2 = th[-2].cond
        for x in reversed(th[:-2]):
            c2 = _sub(c2, *_set(x))
        push = b[2].then[0]
        x, y = m.groups()
        if not re.search(r"\b%s\b" % y, push.cond):
            x, y = y, x
        load = [_set(z)[1] for _l, _j, z, _q in walk_nodes(u.body) if _set(z) and _set(z)[0] == y]
        if len(load) != 1 or not re.match(r"^\(?(?:\(int\))?\(*\*\(int\*\)", load[0]) or push.els:
            continue

        def strip(a):
            """The statements with `if (c) break; rest; break` as `if (!c) { rest }`, or None."""
            a = list(a)
            if a and a[-1].kind == "break":
                a.pop()
            for q, z in enumerate(a):
                if z.kind == "if" and len(z.then) == 1 and z.then[0].kind == "break" and not z.els:
                    r = strip(a[q + 1:])
                    return None if r is None else a[:q] + [N("if", cond=negate(z.cond), then=r, els=None)]
                if z.kind != "stmt":
                    return None
            return a
        if push.then[-1].kind != "break":
            continue
        A, B = strip(push.then), strip(b[3:])
        if A is None or B is None:
            continue
        e = "t%d" % (79200 + hit)
        u.decls.append("    int %s;" % e)
        A = [N("if", cond="1", then=A, els=None)]
        _rename(A, y, e)
        cond = re.sub(r"\b%s\b" % y, e, push.cond)
        lst[i] = N("if", cond=degoto._or(negate(b[1].cond), negate(c2)), then=[
            N("stmt", text="%s = %s;" % (e, load[0])),
            N("if", cond="%s == %s && %s" % (x, e, cond), then=A[0].then, els=B)], els=None)
        hit += 1
    return hit


def boolphi(u, code):
    """`sete al; test al, al; je` where `jne` would do: the comparison was set into a bool that starts false, tested
    behind the `if` it is set in: `bool b = false; if (p) b = f() == this; if (b) ..` (00c26310, 00c236e0)."""
    ins, n_ = code.ins, 0
    for a, b, c in zip(ins, ins[1:], ins[2:]):
        n_ += a.mnemonic.startswith("set") and b.mnemonic == "test" and b.op_str == "%s, %s" % (a.op_str, a.op_str) and \
            c.mnemonic == "je"
    if not n_:
        return 0
    hit = 0
    cmpx = re.compile(r"\(\(unsigned char\)(\([^=!<>]* [=!<>]=? [^=!<>]*\))\) != \(unsigned char\)0")
    for lst, _i, n, _p in list(walk_nodes(u.body)):
        if n.kind != "if" or n.els or not n.then or n not in lst or n.then[-1].kind != "if":
            continue
        f = n.then[-1]
        m = cmpx.fullmatch(_unparen(f.cond)) or cmpx.fullmatch(f.cond)
        if not m or f.els:
            continue
        v = "t%d" % (79300 + hit)
        u.decls.append("    bool %s;" % v)
        n.then[-1] = N("stmt", text="%s = %s;" % (v, m.group(1)))
        q = lst.index(n)
        lst[q:q + 1] = [N("stmt", text="%s = false;" % v), n, N("if", cond=v, then=f.then, els=None)]
        hit += 1
    # if (a || (t = f(), c = t == this, c == 0)) { X; return; } Y: b = false; if (!a) b = ..; if (!b) { X }
    for lst, _i, n, _p in list(walk_nodes(u.body)):
        if n.kind != "if" or n.els or n not in lst or not n.then or degoto.falls(n.then):
            continue
        m = re.match(r"^(.*) \|\| \((t\d+) = (.*), (t\d+) = \(unsigned char\)(\([^=!<>]* [=!<>]=? [^=!<>]*\)), (t\d+) == \(unsigned char\)0\)$", n.cond)
        if not m or m.group(4) != m.group(6) or _reads(u.body, m.group(4)) != 2 or m.group(1).count("(") != m.group(1).count(")"):
            continue
        v = "t%d" % (79300 + hit)
        u.decls.append("    bool %s;" % v)
        q = lst.index(n)
        lst[q:q + 1] = [N("stmt", text="%s = false;" % v),
                        N("if", cond=negate(m.group(1)), then=[N("stmt", text="%s = %s;" % (m.group(2), m.group(3))),
                                                               N("stmt", text="%s = %s;" % (v, m.group(5)))], els=None),
                        N("if", cond="!%s" % v, then=n.then, els=None)]
        hit += 1
    return hit


def switchtail(u, code):
    """`if (C) { ..; if (!b) { X } switch (k) { good: break; default: X } } return K;` (X returns): the source returned K at
    once for !C and from the good cases, and X once at the end (00c236e0)."""
    b = u.body
    i = next((k for k, n in enumerate(b) if n.kind == "if"), None)
    if i is None or b[i].els or not b[i + 1:] or b[-1].kind != "ret" or any(n.kind != "stmt" for n in b[i + 1:-1]):
        return 0
    th, K = b[i].then, b[i + 1:]
    if len(th) < 3 or th[-1].kind != "switch":
        return 0
    sw, f = th[-1], th[-2]
    if sw.kind == "switch" and th[-2].kind == "stmt" and len(th) > 3:          # (t = k - 1 before the switch)
        f = th[-3]
        pre = [th[-2]]
        head = th[:-3]
    else:
        pre, head = [], th[:-2]
    if f.kind != "if" or f.els or not f.then or f.then[-1].kind != "ret":
        return 0
    X = "\n".join(degoto.emit(f.then))
    cs = sw.body
    d = next((k for k, n in enumerate(cs) if n.kind == "case" and "default" in (n.text or "")), None)
    if d is None or d + 1 != len(cs) - len(f.then) or "\n".join(degoto.emit(cs[d + 1:])) != X:
        return 0
    if any(n.kind not in ("case", "break") for n in cs[:d]) or not any(n.kind == "break" for n in cs[:d]):
        return 0

    def copy():
        return [N(n.kind, text=n.text) for n in K]
    new = []
    for n in cs[:d]:
        new += copy() if n.kind == "break" else [n]
    sw.body = new
    b[i:] = [N("if", cond=negate(b[i].cond), then=copy(), els=None)] + head + [
        N("if", cond=negate(f.cond), then=pre + [sw], els=None)] + f.then
    return 1


class _No(Exception):
    pass


def _cond_expr(lst, after, brk):
    """The value (0, 1, "R" = the rest, or an expression) a list of statements returns, every path a constant 0 or 1."""
    def pick(c, a, b):
        if a == b:
            raise _No
        nc = negate(c)
        for p, q, y, n in ((a, b, c, nc), (b, a, nc, c)):        # y ? p : q
            if p == "1" and not isinstance(q, tuple) and q != "R":
                return y if q == "0" else "(%s || %s)" % (y, q)
            if p == "0":
                if q == "1":
                    return n
                if q == "R":
                    return ("R", n)
                return ("R", "(%s && %s)" % (n, q[1])) if isinstance(q, tuple) else "(%s && %s)" % (n, q)
            if p == "R" and isinstance(q, tuple):
                return ("R", "(%s || %s)" % (y, q[1]))
        raise _No

    if not lst:
        if after is None:
            raise _No
        return after
    n, rest = lst[0], lst[1:]
    if n.kind == "ret":
        m = re.match(r"^return (.*);$", n.text)
        v = re.sub(r"\((?:int|bool)\)|[()\s]", "", m.group(1)) if m else None
        v = {"true": "1", "false": "0"}.get(v, v)
        if v not in ("0", "1"):
            raise _No
        return v
    if n.kind == "break":
        if brk is None:
            raise _No
        return brk
    if n.kind == "stmt":
        e = _set(n)
        if not e:
            raise _No
        r = _cond_expr(rest, after, brk)
        if rest and rest[0].kind == "ret" and re.search(r"\b%s\b" % e[0], rest[0].text):
            raise _No
        if r in ("0", "1", "R"):
            raise _No
        x = "(%s = %s, %s)" % (e[0], e[1], r[1] if isinstance(r, tuple) else r)
        return ("R", x) if isinstance(r, tuple) else x
    if n.kind == "if":
        t = list(n.then)
        if t and t[-1].kind == "if" and not t[-1].els and not n.els and len(t) > 1 and \
                canon(t[-1].cond) == canon(n.cond) and not _IMPURE.search(n.cond):
            # if (c) { S; if (c) J; }: if (c) S; if (c) J;
            # (a test cl left in though its answer is known: the source read the field again)
            v = re.match(r"^\(?(t\d+) [!=]=", n.cond)
            c = n.cond
            if v and v.group(1) in _cond_expr.loads:
                c = "(%s = %s, %s)" % (v.group(1), _cond_expr.loads[v.group(1)], c)
            return _cond_expr([N("if", cond=n.cond, then=t[:-1], els=None), N("if", cond=c, then=t[-1].then, els=None)] + rest, after, brk)
        if not degoto.falls(t) or n.els and not degoto.falls(n.els):
            return pick(n.cond, _cond_expr(t + ([] if not degoto.falls(t) else rest), after, brk),
                        _cond_expr(list(n.els or []) + rest, after, brk))
        a, b = _cond_expr(t, "R", None), _cond_expr(list(n.els or []), "R", None)
        x = pick(n.cond, a, b)
    elif n.kind == "do" and _unparen(n.cond or "") == "0":
        x = _cond_expr(list(n.body), "R", "R")
    else:
        raise _No
    if not isinstance(x, tuple):
        raise _No
    r = _cond_expr(rest, after, brk)
    if r == "0":
        raise _No                                        # (what x does besides its value would be lost)
    if r == "R" or isinstance(r, tuple):
        return ("R", x[1] if r == "R" else "(%s && %s)" % (x[1], r[1]))
    return x[1] if r == "1" else "(%s && %s)" % (x[1], r)


_cond_expr.loads = {}


def andret(u, code):
    """Every way out is 0 or 1 in the whole of eax: a bool function's one `return A && B && C;` (00a770a0; returns of
    their own in a bool function set al, and an int function gets a copy of the `return 0` at each)."""
    m = re.search(r"\bint (__\w+ FUN_[0-9a-f]{8}\()", u.sig)
    n_ = sum(1 for _l, _i, x, _p in walk_nodes(u.body) if x.kind == "ret")
    if not m or n_ < 2:
        return 0
    b = list(u.body)
    # `t = 0; return t;`
    def fold(lst):
        out = []
        for x in lst:
            e = _set(out[-1]) if out else None
            if x.kind == "ret" and e and re.match(r"^return (?:\(int\)|\()*%s\)*;$" % e[0], x.text) and not _IMPURE.search(e[1]):
                out[-1] = N("ret", text="return %s;" % e[1])
                continue
            if x.kind == "if":
                x = N("if", cond=x.cond, then=fold(x.then), els=fold(x.els) if x.els else x.els)
            elif x.kind == "do":
                x = N("do", cond=x.cond, body=fold(x.body))
            out.append(x)
        return out
    b = fold(b)
    i = next((k for k, x in enumerate(b) if x.kind != "stmt"), len(b))
    _cond_expr.loads = {_set(x)[0]: _set(x)[1] for x in b[:i] if _set(x) and "*(" in _set(x)[1] and not _IMPURE.search(_set(x)[1])}
    try:
        e = _cond_expr(b[i:], None, None)
    except (_No, TypeError):
        return 0
    if not isinstance(e, str) or e in ("0", "1", "R") or len(e) > 2500:
        return 0
    u.sig = u.sig[:m.start()] + "bool " + m.group(1) + u.sig[m.end():]
    u.body[:] = b[:i] + [N("ret", text="return %s;" % e)]
    return 1


def placenew(u, code):
    """EASTL's inlined push_back in an exception frame: `mov [esp], eax; mov [ecx+4], edx; mov [esp+4], eax; state = 0;
    test eax, eax`: two copies of the end pointer, its own read and operator new's result. `T* e = mpEnd; mpEnd = e + 1;
    new (e) T(v);` with the end read again (006810e0: the constructor called; 00a35ef0: the constructor inlined)."""
    hit = 0
    for lst, _i, n, _p in list(walk_nodes(u.body)):
        m = re.match(r"^(v_l\d+) = \(int\)\((t\d+)\);$", n.text or "") if n.kind == "stmt" else None
        if not m or n not in lst:
            continue
        V, T = m.groups()
        load = [_set(x)[1] for _l, _j, x, _q in walk_nodes(u.body) if _set(x) and _set(x)[0] == T]
        q = lst.index(n)
        if len(load) != 1 or _IMPURE.search(load[0]) or "*(int*)" not in load[0] or _reads(u.body, V) != 2 and _reads(
                u.body, V) != 1 or q + 2 >= len(lst):
            continue
        # the end moved: `[X = T + K;] V = T; *(m) = X;`
        st = lst[q + 1]
        w = re.match(r"^(\*\(int\*\).*?) = (.*);$", st.text or "") if st.kind == "stmt" else None
        if not w or re.sub(r"\(int\)|[()\s]", "", w.group(1)) != re.sub(r"\(int\)|[()\s]", "", load[0]):
            continue
        val, xs = w.group(2), None
        b = re.fullmatch(r"(?:\(int\)|\()*(t\d+)\)*", val)
        if b:
            xs = next((x for x in lst[:q] if _set(x) and _set(x)[0] == b.group(1)), None)
            if xs is None or _reads(u.body, b.group(1)) != 2:
                continue
            val = _set(xs)[1]
        k = re.match(r"^%s\+(\d+)$" % T, re.sub(r"\(int\)|[()\s]", "", val))
        if not k:
            continue
        e, K = "t%d" % (79400 + hit), int(k.group(1))
        rest = lst[q + 2:]
        if rest and rest[0].kind == "stmt" and re.match(r"^new \(\(void\*\)\(%s\)\) " % T, rest[0].text):
            rest[0].text = rest[0].text.replace("(void*)(%s)" % T, "(void*)(%s)" % e, 1)
            new = rest
        elif len(rest) > 1 and re.match(r"^il2c_E e\d+_\d+;$", rest[0].text or "") and rest[1].kind == "if":
            f = rest[1]
            if canon(f.cond) == canon("%s == 0" % T) and not f.els and [x.kind for x in f.then] == ["ret"] and \
                    f.then[0].text == "return;":
                R, aft = rest[2:], [N("ret", text="return;")]
            elif canon(f.cond) == canon("%s != 0" % T) and not f.els and f.then:
                R, aft = f.then, rest[2:]
                if any(re.search(r"\b%s\b" % T, "\n".join(degoto.emit([x]))) for x in aft):
                    continue
            else:
                continue
            R = list(R)
            if R and R[-1].kind == "ret" and R[-1].text == "return;":
                R.pop()
            if not R or any(x.kind == "ret" and x.text != "return;" for _l, _j, x, _q in walk_nodes(R)) or any(
                    x.kind == "stmt" and not x.text.endswith(";") for x in R):
                continue
            body = "\n".join(degoto.emit(R))
            outer = "\n".join(degoto.emit([x for x in u.body]))
            names = sorted(set(re.findall(r"\b(?:t\d+|a\d+|self|v_l\d+)\b", body)) - {T})
            own = [z for z in names if z[0] == "t" and len(re.findall(r"\b%s\b" % z, outer)) ==
                   len(re.findall(r"\b%s\b" % z, body))]
            args = [z for z in names if z not in own]
            if any(re.search(r"&\(?%s\b|\b%s\b = |^v_l" % (z, z), body) for z in args) or "self" in args:
                continue
            dec = [d for z in own for d in u.decls if re.search(r"\b%s;$" % z, d)]
            if len(dec) != len(own):
                continue
            cls = "PN%d_%s" % (hit, u.sig.split("FUN_")[1][:8])
            u.head = u.head + ("struct %s { char b[%d]; __forceinline static void* operator new(unsigned int, void* w) throw() "
                               "{ return w; } static void operator delete(void*, void*); __forceinline %s(%s) {\n%s\n%s\n} };\n" % (
                                   cls, K, cls, ", ".join("int " + z for z in args), "\n".join(dec),
                                   re.sub(r"\b%s\b" % T, "(int)this", body)))
            u.decls[:] = [d for d in u.decls if d not in dec]
            new = [N("stmt", text="new ((void*)(%s)) %s(%s);" % (e, cls, ", ".join("(int)(%s)" % z for z in args)))] + aft
        else:
            continue
        pre = [x for x in lst[:q] if x is not xs and (x.text or "") != "int %s;" % V]
        u.decls[:] = [d for d in u.decls if d.strip() != "int %s;" % V] + ["    int %s;" % e]
        lst[:] = pre + [N("stmt", text="%s = %s;" % (e, load[0])),
                        N("stmt", text="%s = (int)(%s + (int)%d);" % (w.group(1), e, K))] + new
        hit += 1
    return hit


def cmp64(u, code):
    """A 64-bit comparison cl splits into halves (`cmp lo; jne; cmp hi; je; cmp hi; jl; jg; cmp lo; jbe`) as the one it
    was: the nest of half comparisons is worked out for the nine orders of the halves (0066aa40)."""
    sets = {}
    for _l, _i, n, _p in walk_nodes(u.body):
        e = _set(n)
        if e:
            sets.setdefault(e[0], []).append(e[1])
    half = {}
    flat = lambda v: re.sub(r"\((?:unsigned )?int\)|[()\s]", "", v)
    long_ = [d for d in u.decls if "__int64 " in d]
    wide = {v for v in sets if len(sets[v]) == 1 and any(re.search(r"__int64 %s;" % v, d) for d in long_)}
    for _k in range(4):
        for v, es in sets.items():
            if len(es) != 1 or v in half:
                continue
            f = flat(es[0])
            if f in wide and v not in wide:
                half[v] = half.get(f, (f, "lo"))
            elif f in half and (half[f][1] == "hi" or v not in wide):
                half[v] = half[f]
            else:
                m = re.match(r"^__int64(t\d+)>>32$", f)
                if m and m.group(1) in wide:
                    half[v] = (m.group(1), "hi")
    if not half:
        return 0
    atom = re.compile(r"(\(unsigned int\))?\(?\b(t\d+)\b\)? ([=!<>]=?) (\(unsigned int\))?\(?\b(t\d+)\b\)?")

    def raised(conds):
        pair, uns, hi_order = None, False, False
        parts = []
        for c in conds:
            bad = []

            def one(m):
                nonlocal pair, uns, hi_order
                a, b = half.get(m.group(2)), half.get(m.group(5))
                if not a or not b or a[1] != b[1] or a[0] == b[0]:
                    bad.append(1)
                    return "0"
                pair = pair or (a[0], b[0])
                op = m.group(3)
                if (a[0], b[0]) != pair:
                    if (b[0], a[0]) != pair:
                        bad.append(1)
                        return "0"
                    op = op.replace("<", "#").replace(">", "<").replace("#", ">")
                if op[0] in "<>" and op != "==":
                    if a[1] == "hi":
                        uns, hi_order = uns or bool(m.group(1)), True
                    elif not m.group(1):
                        bad.append(1)
                return "(%s%s0)" % (a[1], op)
            x = atom.sub(one, c)
            x = x.replace("&&", " and ").replace("||", " or ")
            x = re.sub(r"!(?!=)", " not ", x)
            if bad or re.sub(r"lo|hi|and|or|not|[()\s<>=!0]", "", x):
                return None
            parts.append("(%s)" % x)
        if not pair:
            return None
        e = " and ".join(parts)
        try:
            tab = [bool(eval(e, {"__builtins__": {}}, {"lo": l, "hi": h})) for h in (-1, 0, 1) for l in (-1, 0, 1)]
        except Exception:
            return None
        sg = [-1, -1, -1, -1, 0, 1, 1, 1, 1]
        for op, f in (("==", lambda v: v == 0), ("!=", lambda v: v != 0), ("<", lambda v: v < 0), (">", lambda v: v > 0),
                      ("<=", lambda v: v <= 0), (">=", lambda v: v >= 0)):
            if tab == [f(v) for v in sg]:
                if len(op) == 1 or op in ("<=", ">="):
                    if not hi_order:
                        return None
                    t = "unsigned __int64" if uns else "__int64"
                    return "(%s)(%s) %s (%s)(%s)" % (t, pair[0], op, t, pair[1])
                return "%s %s %s" % (pair[0], op, pair[1])
        return None
    hit = 0
    for _l, _i, n, _p in list(walk_nodes(u.body)):
        if n.kind != "if" or n.els:
            continue
        cs, f, best = [n.cond], n, None
        while True:
            r = raised(cs)
            if r:
                best = (r, f)
            if len(f.then) != 1 or f.then[0].kind != "if" or f.then[0].els:
                break
            f = f.then[0]
            cs.append(f.cond)
        if best:
            n.cond, n.then = best[0], best[1].then
            hit += 1
    if hit:
        for _k in range(6):                              # (the halves nothing reads any more)
            for lst, _i, n, _p in list(walk_nodes(u.body)):
                e = _set(n)
                if e and e[0] in half and n in lst and _reads(u.body, e[0]) == 1:
                    lst.remove(n)
    return hit


def retest(u, code):
    """`if (p->n) { ..; if (p->n) return -1; }` with the inner answer known: the source asked again behind the first `if`
    (`if (p->n && q->n) {..} if (p->n) return -1;`, 0066aa40)."""
    hit = 0
    for lst, _i, n, _p in list(walk_nodes(u.body)):
        if n.kind != "if" or n.els or n not in lst or len(n.then) < 3 or n.then[-1].kind != "if" or n.then[-1].els or \
                degoto.falls(n.then[-1].then):
            continue
        f, c = n.then[-1], n.then[-1].cond
        e = _set(n.then[0])
        if not e or "*(" not in e[1] or _IMPURE.search(e[1]) or _writes(n.then[1:], e[0]):
            continue
        if flat_(_sub(c, e[0], e[1])) != flat_(n.cond) or not any(
                x.kind == "if" and not degoto.falls(x.then) for x in n.then[1:-1]):
            continue
        n.then.pop()
        lst.insert(lst.index(n) + 1, N("if", cond=n.cond, then=f.then, els=None))
        hit += 1
    return hit


def flat_(v):
    return re.sub(r"\(int\)|[()\s]", "", v)


def samearms(u, code):
    """`if (id != K1) { if (id == K2) return b; if (id != K3) return 0; } S;`: two arms of a row of `if (id == K)
    return ..;` were alike and cl kept one: `if (id == K1) S; if (id == K2) return b; if (id == K3) S; return 0;`
    (an AsInterface, 0094e340). In a switch's default: behind the switch."""
    hit = 0
    ne = re.compile(r"^(.*) != ((?:\(int\)|\()*-?\d+\)*)$")

    def copy(n):
        return N(n.kind, text=n.text, cond=n.cond, then=[copy(x) for x in n.then] if n.then else n.then,
                 els=[copy(x) for x in n.els] if n.els else n.els)
    for lst, _i, n, _p in list(walk_nodes(u.body)):
        if n.kind != "if" or n.els or n not in lst or len(n.then) < 2 or n.then[-1].kind != "if" or n.then[-1].els:
            continue
        l, a, b = n.then[-1], ne.match(_unparen(n.cond)), ne.match(_unparen(n.then[-1].cond))
        if not a or not b or canon(a.group(1)) != canon(b.group(1)) or degoto.falls(l.then) or _IMPURE.search(a.group(1)):
            continue
        q = lst.index(n)
        e = next((k for k in range(q + 1, len(lst)) if lst[k].kind == "case"), len(lst))
        tail, mid = lst[q + 1:e], n.then[:-1]
        if not 0 < len(tail) <= 4 or degoto.falls(tail) or any(x.kind not in ("stmt", "ret", "if") for x in tail) or \
                any(x.kind != "if" or x.els or degoto.falls(x.then) for x in mid):
            continue
        new = [N("if", cond=negate(n.cond), then=tail, els=None)] + mid + [
            N("if", cond=negate(l.cond), then=[copy(x) for x in tail], els=None)] + l.then
        d = next((k for k in range(q - 1, -1, -1) if lst[k].kind == "case"), None)
        sw = next(((L, w) for L, _j, w, _a in walk_nodes(u.body) if w.kind == "switch" and w.body is lst), None)
        if sw and d == q - 1 and "default" in (lst[d].text or "") and (d == 0 or not degoto.falls(lst[:d]) or
                                                                       lst[d - 1].kind != "case") and \
                sw[0].index(sw[1]) == len(sw[0]) - 1 and not any(x.kind == "break" for x in lst) and not degoto.falls(lst):
            del lst[d:e]
            sw[0].extend(new)
        else:
            lst[q:e] = new
        hit += 1
    return hit


def shortcall(text, code):
    """`mov ecx, 8000h; test cx, ax` behind a call: the callee returns a short (GetAsyncKeyState(k) & 0x8000; 00847f90)."""
    regs = {"c": "ecx", "d": "edx", "a": "eax", "b": "ebx"}
    if not any(a.mnemonic == "mov" and b.mnemonic == "test" and re.match(r"^e[abcd]x, 0x[0-9a-f]+$", a.op_str) and
               re.match(r"^%s, [abcd]x$" % a.op_str[1:3], b.op_str) for a, b in zip(code.ins, code.ins[1:])):
        return None
    hit = 0
    for m in list(re.finditer(r"(t\d+) = \(int\)\(\(int (\(__stdcall\*\)\([\w ,]*\))\)(\([^;\n]*?\))\)(\([^;\n]*?\))(?:;\n\s*|, )(t\d+) = \(int\)\(\(int\)(\d+)\)"
                              r"(?:;\n\s*|, )(t\d+) = \(unsigned short\)\(\(unsigned short\)\((t\d+)\) & \(unsigned short\)\((t\d+)\)\)", text)):
        t, sig, fn, args, k, kv, r, x, y = m.groups()
        if {x, y} != {t, k} or any(len(re.findall(r"\b%s\b" % z, text)) != 3 for z in (t, k)):
            continue
        text = text.replace(m.group(0), "%s = (((short %s)%s)%s & %s)" % (r, sig, fn, args, kv))
        text = re.sub(r"(?m)^    unsigned short %s;$" % r, "    int %s;" % r, text)
        text = re.sub(r"\b%s ([=!]=) \(unsigned short\)0" % r, r"%s \1 0" % r, text)
        hit += 1
    return text if hit else None


def strloop(u, code):
    """`T = *p; if (T) { do { .. T .. T = p[1]; p += 1; .. } while (T); }`: for (; *p; p += 1) { .. *p .. }, which cl turns
    round with the value carried in a register (0092ce80)."""
    hit = 0
    ld = r"\(*(?:\((?:unsigned )?(?:char|short|int)\)\(*)*(\*\((?:unsigned )?(?:char|short|int)\*\)\((?:\(char\*\)\()?%s\)(?: \+ (\d+)\))?)\)*"
    for lst, _i, n, _p in list(walk_nodes(u.body)):
        if n.kind != "if" or n.els or n not in lst or len(n.then) != 1 or n.then[0].kind != "do":
            continue
        d, q = n.then[0], lst.index(n)
        if canon(n.cond) != canon(d.cond) or any(x.kind in ("continue", "break") for _l, _j, x, _a in walk_nodes(d.body)):
            continue
        m = re.match(r"^(t\d+) != (?:\([\w ]+\))?0$", _unparen(d.cond))
        if not m:
            continue
        T, top = m.group(1), [(_set(x), x) for x in d.body]
        for (e, x) in top:
            if not e or e[0] != T:
                continue
            r = re.fullmatch(ld % r"(t\d+)", e[1])
            if not r:
                continue
            P, off = r.group(2), int(r.group(3) or 0)
            st = [(f, y) for f, y in top if f and f[0] == P]
            f = re.match(r"^%s\+(\d+)$" % P, re.sub(r"\(int\)|[()\s]", "", st[0][0][1])) if len(st) == 1 else None
            if not f or _writes(d.body, P) != 1 or _writes(d.body, T) != 1:
                continue
            k, sx = int(f.group(1)), st[0][1]
            ix, isx = d.body.index(x), d.body.index(sx)
            if not (off == k and ix < isx or off == 0 and isx < ix):
                continue
            # the value's and the pointer's starts stand just before
            pre = [(_set(y), y) for y in lst[max(0, q - 4):q]]
            t0 = [(a, y) for a, y in pre if a and a[0] == T]
            p0 = [(a, y) for a, y in pre if a and a[0] == P]
            if len(t0) != 1 or _reads(u.body, T) != 3 + sum(_reads([y], T) for y in d.body[:ix]) + sum(
                    _reads([y], T) for y in d.body[ix + 1:]) + 1:
                continue
            a0 = t0[0][0][1]
            slot = re.search(r"&(v_l\d+)(?:\[0\])?\)?\)*$", p0[0][0][1]) if len(p0) == 1 else None
            z = re.fullmatch(ld % re.escape(P), a0)
            if not (z and not z.group(2) or slot and re.search(r"\b%s\b" % slot.group(1), a0) and "+" not in a0 and
                    not re.search(r"\b%s\[[1-9]" % slot.group(1), a0)):
                continue
            if any(re.search(r"\b%s\b" % T, "\n".join(degoto.emit([y]))) for y in d.body[ix + 1:]) or any(
                    re.search(r"\b%s\b" % P, "\n".join(degoto.emit([y]))) for y in d.body[isx + 1:] if y is not x):
                continue
            load = re.sub(r"\((?:\(char\*\)\()%s\) \+ \d+\)" % P, "(%s)" % P, r.group(1)) if off else r.group(1)
            body = [y for y in d.body if y is not x and y is not sx]
            for y in body:
                for _l, _j, w, _a in list(walk_nodes([y])):
                    for at in ("text", "cond"):
                        if getattr(w, at, None):
                            setattr(w, at, re.sub(r"\b%s\b" % T, lambda _m: "(%s)" % load, getattr(w, at)))
            lst[q] = N("for", text="; %s != 0; %s" % (load, degoto._expr_stmt(sx)), body=body)
            lst.remove(t0[0][1])
            hit += 1
            break
    return hit


def unroll(u, code):
    """Three or more neighbouring float locals set alike from neighbouring fields, all stored and read back: a loop over
    an array cl unrolled, `float f[3]; for (i = 0; i < 3; i++) f[i] = w[i] * s;` (009b0cb0; separate variables stay in
    registers)."""
    hit = 0
    ld = re.compile(r"\(?(?:\(float\))?\*\(float\*\)\(\(char\*\)\((t\d+)\)(?: \+ (\d+))?\)\)?")
    for lst, _i, n, _p in list(walk_nodes(u.body)):
        m = re.match(r"^(v_l(\d+)) = (.*);$", n.text or "") if n.kind == "stmt" else None
        if not m or n not in lst or "    float %s;" % m.group(1) not in u.decls:
            continue
        i, top = lst.index(n), int(m.group(2))
        run, loads = [], []
        for x in lst[max(0, i - 1):i + 12]:
            if x.kind != "stmt":
                break
            c = re.match(r"^v_l(\d+) = (.*);$", x.text)
            if c and int(c.group(1)) == top - 4 * len(run) and "    float v_l%s;" % c.group(1) in u.decls:
                run.append((x, c.group(2)))
            elif _set(x) and ld.fullmatch(_set(x)[1]):
                loads.append(x)
        if len(run) < 3 or _writes(u.body, "x") or any(_IMPURE.search(e) for _x, e in run):
            continue
        shape, used = [], []
        for x, e in run:
            for y in loads:
                t, v = _set(y)
                if re.search(r"\b%s\b" % t, e) and _reads(u.body, t) == 2:
                    e = _sub(e, t, v)
                    used.append(y)
            at = [(q.group(1), int(q.group(2) or 0)) for q in ld.finditer(e)]
            shape.append((ld.sub("@", e), at))
        k = len(run)
        if len({canon(z[0]) for z in shape}) != 1 or len(shape[0][1]) != 1 or \
                any(z[1] != [(shape[0][1][0][0], shape[0][1][0][1] + 4 * q)] for q, z in enumerate(shape)):
            continue
        p, c0 = shape[0][1][0]
        names = [re.match(r"^\w+", x.text).group(0) for x, _e in run]
        txt = "\n".join(degoto.emit(u.body))
        if any(len(re.findall(r"\b%s\b = " % v, txt)) != 1 or re.search(r"&\(?%s\b" % v, txt) for v in names):
            continue
        first = lst.index(run[0][0])
        last = lst.index(run[-1][0])
        mid = [y for y in lst[first:last] if y not in [r[0] for r in run] and y not in used]
        arr, iv = "v_f%d" % top, "v_i%d" % top
        body = [N("stmt", text="%s[%s] = %s;" % (arr, iv, shape[0][0].replace("@", "((const float*)((char*)(%s) + %d))[%s]" % (p, c0, iv))))]
        lst[first:last + 1] = [N("for", text="int %s = 0; %s < %d; %s++" % (iv, iv, k, iv), body=body)] + mid
        for y in used:
            if y in lst:
                lst.remove(y)
        for q, v in enumerate(names):
            _rename(u.body, v, "%s[%d]" % (arr, q))
            u.decls.remove("    float %s;" % v)
        u.decls.append("    float %s[%d];" % (arr, k))
        hit += 1
    return hit


def _rename(b, a, v):
    for _l, _i, y, _p in walk_nodes(b):
        for at in ("text", "cond"):
            if getattr(y, at):
                setattr(y, at, re.sub(r"(?<![\w.])%s\b" % a, lambda _m: v, getattr(y, at)))


def _literals(u):
    """A variable set once, to a constant, at the function's top: the constant in its places."""
    for n in list(u.body):
        e = _set(n)
        if not e:
            break
        if re.match(r"^(?:\((?:int|unsigned char)\)|[()])*-?\d+\)*$", e[1]) and _writes(u.body, e[0]) == 1:
            txt = "\n".join(degoto.emit(u.body))
            if not re.search(r"&\(?%s\b" % e[0], txt) and re.search(r"^    int %s;$" % e[0], "\n".join(u.decls), re.M):
                u.body.remove(n)
                _rename(u.body, e[0], "(int)0" if _unint(e[1]).strip("()") == "0" else "(%s)" % e[1])


def andflag(u, code):
    """`cmp byte [ok], 0; je F; call; mov byte [ok], 1; test al, al; jne N; F: mov byte [ok], 0`: `ok = ok && f();`."""
    hit = 0
    for lst, _i, n, _p in list(walk_nodes(u.body)):
        if n.kind != "if" or n.els or len(_single(n.then)) != 1 or not _single(n.then)[0].text:
            continue
        m = re.match(r"^(v_l\d+|t\d+) = (?:\([\w ]+\)|[()])*0\)*;$", _single(n.then)[0].text)
        if not m:
            continue
        v = m.group(1)
        c = re.match(r"^%s == \(unsigned char\)0 \|\| \((.*)\)$" % v, n.cond.strip())
        if not c:
            continue
        at = [q for q, o in degoto._top_ops(c.group(1)) if o == ","]
        ps = [z.strip() for z in (c.group(1)[a + 1 if a >= 0 else 0:b] for a, b in zip([-1] + at, at + [len(c.group(1))]))]
        if len(ps) < 3 or not re.match(r"^%s = (?:\([\w ]+\)|[()])*1\)*$" % v, ps[-2]):
            continue
        d = re.match(r"^(t\d+) = (.*)$", ps[-3])
        if not d or not re.match(r"^\(unsigned char\)\(%s\) == \(unsigned char\)0$" % d.group(1), ps[-1]) or \
                _reads(u.body, d.group(1)) != 2:
            continue
        call, ok = d.group(2), True
        for z in reversed(ps[:-3]):
            f = re.match(r"^(t\d+) = (.*)$", z)
            if not f or _IMPURE.search(f.group(2)) or _reads(u.body, f.group(1)) != 2:
                ok = False
                break
            call = _sub(call, f.group(1), f.group(2))
        if not ok:
            continue
        lst[lst.index(n)] = N("stmt", text="%s = %s && (unsigned char)(%s) != 0;" % (v, v, call))
        hit += 1
        if "    unsigned char %s;" % v in u.decls and not re.search(r"&\(?%s\b" % v, "\n".join(degoto.emit(u.body))):
            u.decls[u.decls.index("    unsigned char %s;" % v)] = "    bool %s;" % v
            # al's copy at the top and at the return
            for _l, _j, y, _q in list(walk_nodes(u.body)):
                e = re.match(r"^%s = (?:\([\w ]+\)|[()])*(t\d+)\)*;$" % v, y.text or "")
                if e and "    unsigned char %s;" % e.group(1) in u.decls:
                    _rename(u.body, e.group(1), v)
                    u.decls.remove("    unsigned char %s;" % e.group(1))
            for l_, _j, y, _q in list(walk_nodes(u.body)):
                if y in l_ and re.match(r"^%s = (?:\([\w ]+\)|[()])*%s\)*;$" % (v, v), y.text or ""):
                    l_.remove(y)
            e = u.body[-1] if u.body else None
            if e is not None and e.kind == "ret" and len(u.body) > 1 and u.body[-2].kind == "if" and not u.body[-2].els and \
                    u.body[-2].then and u.body[-2].then[-1].kind == "ret" and u.body[-2].then[-1].text == e.text:
                u.body[-2].then.pop()                # (`.. return ok; } return ok;`)
            for _l, _j, y, _q in walk_nodes(u.body):
                if y.kind == "ret":
                    y.text = re.sub(r"^return \(unsigned char\)\(%s\);$" % v, "return %s;" % v, y.text)
            if re.search(r"\breturn %s;" % v, "\n".join(degoto.emit(u.body))):
                u.sig = re.sub(r"\bunsigned char (?=(?:__\w+ )?FUN_)", "bool ", u.sig, count=1)
                va = re.search(r"FUN_([0-9a-f]{8})\(", u.sig)
                u.head = re.sub(r"\bunsigned char (?=(?:__\w+ )?FUN_%s\()" % va.group(1), "bool ", u.head) if va else u.head
    return hit


def condtmp(u, code):
    """`c ? f(x) : S()` of class objects, a flag register saying which of the two temporaries to destroy (`mov ebx, 2; ..
    test bl, 2; je`): one expression with a class whose constructor and destructor are the arms' code (00f29410)."""
    if not any(i.mnemonic == "test" and re.match(r"^(?:[abcd]l|byte ptr \[.*\]), 2$", i.op_str) for i in code.ins):
        return 0
    _literals(u)
    for lst, _i, n, _p in list(walk_nodes(u.body)):
        if n.kind != "if" or not n.els:
            continue
        i = lst.index(n)
        a, b, cond = _single(n.then), _single(n.els), n.cond
        if any(x.kind != "stmt" for x in a + b):
            continue
        ea, eb = {}, {}
        for x in a:
            ea.update([_set(x)] if _set(x) else [])
        for x in b:
            eb.update([_set(x)] if _set(x) else [])
        bit = lambda e: re.sub(r"\(int\)|[()]", "", e).replace("0 + ", "").strip()
        fl = [v for v in ea if v in eb and {bit(ea[v]), bit(eb[v])} == {"1", "2"}]
        ps = [v for v in ea if v in eb and v not in fl]
        if len(fl) != 1 or len(ps) != 1:
            continue
        F, p = fl[0], ps[0]
        sides = {}
        for arm, e in ((a, ea), (b, eb)):
            sides[bit(e[F])] = (arm, e)
        if set(sides) != {"1", "2"}:
            continue
        # which arm is the call that fills its object
        call = cons = None
        for z in ("1", "2"):
            arm, e = sides[z]
            m = re.match(r"^\(int\)(FUN_[0-9a-f]{8})\((.*)\)$", e[p])
            if m:
                args, _e = _cargs(e[p], e[p].index("("  , 5))
                args = [e[p][x:y].strip() for x, y in args]
                o = re.search(r"&(v_l\d+)\b", args[0]) if args else None
                if o and len(arm) == 2:
                    call = (z, m.group(1), args[1:], o.group(1))
            else:
                o = re.search(r"&(v_l\d+)\b", e[p])
                if o:
                    cons = (z, arm, e, o.group(1))
        if not call or not cons:
            continue
        # the destructors: `if (F & bit) { .. }`, the test in a variable or not
        ds, q, uses = {}, i + 1, []
        while q < len(lst) and len(ds) < 2:
            x = lst[q]
            if _set(x) and re.search(r"\b%s\b" % F, x.text) and q + 1 < len(lst) and lst[q + 1].kind == "if":
                tst = _set(x)[1]
                body = lst[q + 1]
                q += 1
            elif x.kind == "if" and re.search(r"\b%s\b" % F, x.cond):
                tst, body = x.cond, x
            elif not ds and x.kind == "stmt":
                uses.append(x)
                q += 1
                continue
            else:
                break
            z = re.search(r"& (?:\([\w ]+\)|\()*([12])\b", tst)
            if not z or body.els:
                break
            ds[z.group(1)] = [y for y in body.then if not (_set(y) and _set(y)[0] == F)]
            q += 1
        if set(ds) != {"1", "2"} or not uses or not any(re.search(r"\b%s\b" % p, x.text) for x in uses):
            continue
        size = next((int(m.group(1)) for d in u.decls + degoto.emit(u.body) for m in [
            re.match(r"^\s+int %s\[(\d+)\];$" % cons[3], d)] if m), None)
        size2 = next((int(m.group(1)) for d in u.decls + degoto.emit(u.body) for m in [
            re.match(r"^\s+int %s\[(\d+)\];$" % call[3], d)] if m), None)
        if not size or size != size2:
            continue

        def member(lines, v):
            t = "\n".join(lines)
            t = re.sub(r"\(\*\(int\*\)&%s\[(\d+)\]\)" % v, r"m[\1]", t)
            return re.sub(r"&%s\b(?!\[)" % v, "(int)this", t)
        dt = {z: member(degoto.emit(ds[z]), v) for z, v in ((cons[0], cons[3]), (call[0], call[3]))}

        def norm(t):
            names = {}
            return re.sub(r"\bt\d+\b", lambda m: names.setdefault(m.group(0), "T%d" % len(names)), re.sub(r"\s+", " ", t))
        if norm(dt["1"]) != norm(dt["2"]) or "v_l" in dt["1"]:
            continue
        ct = member(degoto.emit([x for x in cons[1] if not (_set(x) and _set(x)[0] in (F, p))]), cons[3])
        loc = lambda t: "".join("int %s; " % v for v in sorted(set(re.findall(r"\bt\d+\b", t))))
        if re.search(r"\bv_l|\ba\d+\b|\bself\b", ct + dt["1"]):
            continue
        rest = "\n".join(degoto.emit(lst[q:]))
        if any(re.search(r"\b%s\b" % v, rest) for v in (F, p, cons[3], call[3])):
            continue
        if len(re.findall(r"\b%s\(" % call[1], "\n".join(degoto.emit(u.body)))) != 1:
            continue
        k = next((k for k, x in enumerate(uses) if re.search(r"\b%s\b" % p, x.text)), None)
        if len(re.findall(r"\b%s\b" % p, "\n".join(x.text for x in uses))) != 1:
            continue
        tmp = "%s(%s)" % (call[1], ", ".join(call[2]))
        obj = "(%s ? %s : il2c_S())" % (cond, tmp) \
            if a is sides[call[0]][0] else "(%s ? il2c_S() : %s)" % (cond, tmp)
        uses[k].text = re.sub(r"\b%s\b" % p, lambda _m: "(int)&(const il2c_S&)%s" % obj, uses[k].text)
        u.head = re.sub(r'extern "C" \w+ (?:__cdecl )?%s\([^)]*\);\n' % call[1], "", u.head)
        u.head += "struct il2c_S {\n    int m[%d];\n    __forceinline il2c_S() { %s%s }\n    il2c_S(const il2c_S&);\n" \
                  "    __forceinline ~il2c_S() { %s%s }\n};\nextern \"C\" il2c_S __cdecl %s(%s);\n" % (
                      size, loc(ct), ct.strip(), loc(dt["1"]), dt["1"].strip(), call[1], ", ".join("int" for _x in call[2]) or "void")
        new = list(uses)
        # (the object's first field and a parameter, loaded together behind the temporaries)
        r, w = lst[q:q + 2], None
        if len(r) == 2 and _set(r[0]) and _set(r[1]) and re.search(r"&v_l\d+\[0\]", r[0].text):
            w = re.match(r"^(?:\(int\)|\()*(a\d+)\)*$", _set(r[1])[1])
            if w:
                new += [N("stmt", text="%s = *(int volatile*)&%s;" % (_set(r[1])[0], w.group(1))), r[0],
                        N("stmt", text="_ReadWriteBarrier();")]
                if "_ReadWriteBarrier(" not in u.head:
                    u.head = 'extern "C" void _ReadWriteBarrier(void);\n#pragma intrinsic(_ReadWriteBarrier)\n' + u.head
                for l_, _j, y, _q in walk_nodes(lst[q + 2:]):   # (its other loads are the variable)
                    if _set(y) and re.match(r"^(?:\(int\)|\()*%s\)*$" % w.group(1), _set(y)[1]):
                        y.text = "%s = %s;" % (_set(y)[0], _set(r[1])[0])
                    elif y.text and not _set(y) or y.cond:
                        for at in ("text", "cond"):
                            if getattr(y, at):
                                setattr(y, at, re.sub(r"\(int\)\(%s\)" % w.group(1), _set(r[1])[0], getattr(y, at)))
        lst[i:q + (2 if w else 0)] = new
        txt = "\n".join(degoto.emit(u.body))
        for l_, _j, y, _q in list(walk_nodes(u.body)):   # (the flag's slot: cl's own)
            m = re.match(r"^(v_l\d+) = \(*(?:int\)|\()*0\)*;$", y.text or "")
            if m and y in l_ and len(re.findall(r"\b%s\b" % m.group(1), txt)) == 1:
                l_.remove(y)
        return 1
    return 0


def _foldrecv(b):
    """`t = f(); ((C*)(t))->g();` -> `((C*)(f()))->g();`, copies of t included (cl loads ecx from eax at once)."""
    for _q in range(3):
        for l_, i_, x, _p in list(walk_nodes(b)):
            e, nx = _set(x), l_[i_ + 1] if i_ + 1 < len(l_) else None
            if not e or x not in l_ or nx is None or nx.kind not in ("stmt", "ret") or _reads(b, e[0]) != 2 or \
                    not re.search(r"(?<!\w)%s\b" % e[0], nx.text):
                continue
            if _set(nx) and _unint(_set(nx)[1]) == e[0] or \
                    re.match(r"^(?:return )?(?:\(int\))?\(*\w+\*\)\(+%s\)+->FUN_\w+\(\);$" % e[0], nx.text):
                nx.text = re.sub(r"(?<!\w)%s\b" % e[0], lambda _m: e[1], nx.text)
                l_.remove(x)


def orflag(u, code):
    """`call; test al,al; jne L; call; test al,al; je M; L: mov al,1; M: ..`: `bool f = a() || b();`, also when its copy in
    a slot is the one passed on, `mov [esp+4],al; .. mov eax,[esp+4]; push eax` (00c471c0)."""
    for lst, i, s, _p in list(walk_nodes(u.body)):
        if s.kind != "if" or s.els or len(_single(s.then)) != 1 or not i or not _set(lst[i - 1]):
            continue
        m = re.match(r"^\*\(unsigned char\*\)&\(?(t\d+)\)? = [^;]*\b1\)*;$", _single(s.then)[0].text or "")
        if not m or _set(lst[i - 1])[0] != m.group(1):
            continue
        t = m.group(1)
        byte = r"\(unsigned char\)\(%s\) != \(unsigned char\)0" % t
        at = [q for q, o in degoto._top_ops(s.cond) if o == "||"]
        ps = [s.cond[:at[0]], s.cond[at[0] + 2:]] if len(at) == 1 else []
        if len(ps) != 2 or not re.match("^%s$" % byte, ps[0].strip()):
            continue
        c = _unparen(ps[1].strip())
        m2 = re.match(r"^((?:t\d+ = .*?, )?)%s = (.*), %s$" % (t, byte), c)
        if not m2:
            continue
        first, second = _unint(_set(lst[i - 1])[1]), _unint(m2.group(2))
        pre = m2.group(1)
        if pre:
            a = re.match(r"^(t\d+) = (.*), $", pre)
            if not a or _IMPURE.search(a.group(2)) or _reads(u.body, a.group(1)) != 2:
                continue
            second = _sub(second, a.group(1), a.group(2))
        if not all(_IMPURE.search(x_) or re.search(r"->\*|->s\d+\(", x_) for x_ in (first, second)):
            continue
        f = "t79101"
        lst[i - 1:i + 1] = [N("stmt", text="%s = (unsigned char)(%s) != 0 || (unsigned char)(%s) != 0;" % (f, first, second))]
        u.decls.append("    bool %s;" % f)
        # the variable's copy in a slot, and the slot's read for an argument
        for l_, i_, x, _q in list(walk_nodes(u.body)):
            c = re.match(r"^\*\(unsigned char\*\)&\(?(v_l\d+)\)? = [^;]*\b%s\)*;$" % t, x.text or "") if x.kind == "stmt" else None
            if c and x in l_:
                v = c.group(1)
                all_ = "\n".join(degoto.emit(u.body))
                if len(re.findall(r"(?<!\w)%s\)* = " % v, all_)) != 1 or \
                        re.search(r"&\(*%s\b" % v, all_.replace("*(unsigned char*)&", "")):
                    continue
                l_.remove(x)
                for _l, _i, y, _r in walk_nodes(u.body):
                    for a_ in ("text", "cond"):
                        if getattr(y, a_):
                            setattr(y, a_, re.sub(r"(?<![\w.])%s\b(?= *[);])" % v, f, getattr(y, a_)))
        for _l, _i, y, _r in walk_nodes(u.body):
            for a_ in ("text", "cond"):
                if getattr(y, a_):
                    setattr(y, a_, re.sub(r"(?<![\w.])%s\b" % t, f, getattr(y, a_)))
        for l_, _i, y, _r in list(walk_nodes(u.body)):
            e = _set(y)
            if e and y in l_ and _unint(e[1]) == f and _writes(u.body, e[0]) == 1:
                l_.remove(y)
                for _l, _j, z, _q in walk_nodes(u.body):
                    for a_ in ("text", "cond"):
                        if getattr(z, a_):
                            setattr(z, a_, re.sub(r"(?<![\w.])%s\b" % e[0], f, getattr(z, a_)))
        for _l, _i, y, _r in walk_nodes(u.body):          # (a bool argument: its slot's dword is pushed)
            c = re.search(r"\((il2c_vc\d+)\*\)[^;]*->s(\d+)\((?:\(int\)|[()])*%s\)*;$" % f, y.text or "")
            if c:
                u.head = re.sub(r"(struct %s\b.*?virtual \w+ s%s\()int\)" % c.groups(), r"\1bool)", u.head, 1, re.S)
        _foldrecv(u.body)
        return 1
    return 0


def _unint(e):
    """e without the outer `(int)( .. )` wrappings."""
    for _q in range(6):
        n = _unparen(re.sub(r"^(?:\((?:int|unsigned char)\))+(?=\()", "", e.strip()))
        if n == e:
            break
        e = n
    return e


def casesplit(u, code):
    """`sub eax, 0; je end; sub eax, 1; je end; sub eax, 1; jne end`: cases that only leave, each on its own, which cl
    tests one by one; written together with the default they cost no test (01045c30)."""
    n = run = 0
    for i in code.ins:
        if i.mnemonic == "sub" and re.match(r"^e\w\w, (?:[0-9]|e\w\w)$", i.op_str):
            run += 1
            n = max(n, run)
        elif i.mnemonic not in ("je", "jne", "mov"):
            run = 0
    if n < 2:
        return 0
    hit = 0
    for lst, i, s, _p in list(walk_nodes(u.body)):
        if s.kind != "switch" or not any(x.kind == "case" for x in s.body):
            continue
        rest = lst[i + 1:]
        arms, labs, cur = [], [], []
        for x in list(s.body) + [N("case", text="")]:
            if x.kind == "case":
                if cur:
                    arms.append([labs, cur])
                    labs, cur = [], []
                labs.append(x.text)
            else:
                cur.append(x)
        if not (_p and not False) and lst is not u.body:
            continue
        void = lambda c: len(c) == 1 and (c[0].kind == "break" or c[0].kind == "ret" and c[0].text == "return;")
        if rest and not (len(rest) == 1 and void(rest)) or lst is not u.body:
            continue
        if not any(void(c) and len(l) > 1 or void(c) for l, c in arms):
            continue
        body, dflt = [], False
        for l, c in arms:
            if void(c):
                for t in l:
                    if t.startswith("default"):
                        dflt = True
                    else:
                        body += [N("case", text=t), N("ret", text="return;")]
            else:
                body += [N("case", text=t) for t in l] + c + ([N("break")] if degoto.falls(c) else [])
        if not any(x.kind == "ret" for x in body):
            continue
        s.body = body + [N("case", text="default:"), N("break")]
        hit += 1
    return hit


O2 = (("samearms", samearms, False), ("cmp64", cmp64, False), ("retest", retest, False), ("placenew", placenew, False), ("andret", andret, False), ("boolphi", boolphi, False), ("switchtail", switchtail, False), ("shortcall", shortcall, True), ("strloop", strloop, False),
      ("casesplit", casesplit, False), ("search", searchfor, False), ("whilebrk", whilebrk, False), ("unrot", unrotate, False), ("bits64", bits64, False),
      ("swjoin", swjoin, False), ("orflag", orflag, False), ("boolarg", boolarg, False), ("fltsel", fltsel, False), ("zeroret", zeroret, False), ("argcall", argcall, False),
      ("u64flt", u64flt, True), ("framefill", framefill, True), ("andflag", andflag, False), ("condtmp", condtmp, False), ("twin", twin, False), ("rstore", rstore, False), ("cmpcall", cmpcall, False),
      ("vecinsert", vecinsert, False), ("unroll", unroll, False), ("argload", argload, False), ("resvar", resultvar, False), ("boolret", boolret, True))


def o2_variants(vs, lf):
    """[(name, text)]: the rules above on the first readings of an /O2 unit, where the code shows their shape."""
    if not getattr(lf, "ins", None):
        return []
    code = Code(lf)
    out, have = [], {t for _n, t in vs}

    def add(n, t):
        if t and t not in have and len(out) < 24:
            have.add(t)
            out.append((n, t))
    seen = 0
    for name, t in [v for v in vs if v[0] in ("flagged", "flagged+tidy")] + vs[:12] + \
            [v for v in vs[12:] if v[0].startswith("swg-join")][:2]:
        x, done = od_chain(t, code, rules=O2)
        if not done:
            continue
        add(name + "+g2" + "".join("." + d for d in done), x)
        if seen < 3:
            import foldtmp, sinkstep
            for tg, fn in (("+sink", sinkstep.sink), ("+callin", lambda q: sinkstep.sink_all(q, plain=True, calls=True))):
                try:
                    add(name + "+g2" + "".join("." + d for d in done) + tg, fn(x))
                except Exception:
                    pass
            add(name + "+g2" + "".join("." + d for d in done) + "+fold", foldtmp.fold(x, "all"))
        if "search" in done:
            y, d2 = od_chain(t, code, rules=tuple((n_, (lambda u, c: searchfor(u, c, False)) if n_ == "search" else f, r)
                                                  for n_, f, r in O2))
            add(name + "+g2k" + "".join("." + d for d in d2), y)
        if len(done) > 1:
            for g in done:
                add(name + "+g2." + g, od_chain(t, code, {g}, O2)[0])
        seen += 1
        if seen >= 5:
            break
    return out
