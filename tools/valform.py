#!/usr/bin/env python3
"""Which form a value had in the source, read off the code: the last steps of the first C++ (il2c_lift.first_form).

Each rule is a text -> text step that answers None where it does not apply. The evidence is the shape of the original's
instructions, which the lifted C++ keeps:

- constants: `fmul dword ptr [K]` in a chain of x87 doubles. cl writes the constant in the operation's type, so `d * 0.5f`
  with a double d loads a qword: the product was a float one, `(float)(d) * 0.5f`.
- wide: `movzx eax, byte ptr [m]; cmp eax, 4`. cl compares a byte read in the condition as a byte (`cmp al, 4`); a wide
  compare is of an int variable the byte was read into.
- ranges: `add eax, -21; cmp eax, 1; ja` is written `(unsigned int)(x - 21) > 1` (cl makes two signed compares of
  `x < 21 || x > 22`), and two compares `test; jle; cmp 10; jge` are `x > 0 && x < 10u` (of two signed ones cl makes one).
- twins: `if (p) { x = p + 4; f(x); return; } z = 0; f(z);`: cl has given each arm its own copy of what follows an if. The
  0 pushed from a register says it was a variable: `z = p ? p + 4 : 0; f(z);`.
- looptest: `while (x = f(), x != 0)` whose test the code has once, at the end of the loop.
- halves: a 16-bit value moved as 16 bits (`mov ax, [m]; mov [n], ax`): read where it is stored (a variable is movzx'd).
- hi64: the high half of a 64-bit value without the sign word cl works out for a signed `t >> 32`: an unsigned shift.
- find: find() of a sorted vector (EASTL's vector_map / vector_set) written back as its three inlined members, the lower
  bound's body in the unit: only then does cl know that the call changes no member (docs/c2/callee.md).
- chosen: `movss [esp+4], xmm0; fld [esp+4]; ret` of a constant: `return c ? 1.0f : 0.0f` (returned alone it is `fld1`).
- targets: `lea eax, [esi+K]; push eax` though esi is dead: the member's address is a `__restrict` pointer's (else cl
  adds to esi itself). tailobj: a jump to a virtual function past locals whose address was taken: a `__restrict` object.
- tested: `mov al, [m]; test al, al` with al read by nothing else: a volatile member (else `cmp byte ptr [m], 0`).
- reset: `if (m != x) { m = x; old->Release(); }` (ilcopy.reset) and a global read at each use (callfold.globals_read).

L2C_VALFORM=0 turns the module off, L2C_VF_<RULE>=0 one rule."""
import os
import sys

import textre as re
import textmemo

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

FCONST = re.compile(r" ([-+*/]) \(double\)\((-?[\d.]+(?:e[-+]?\d+)?f|\w+)\)")


def _left(s, k):
    """Where the operand that ends in front of s[k] begins: a run of casts, names, calls and dereferences."""
    q = k
    while q > 0:
        c = s[q - 1]
        if c == ")":
            d, q = 1, q - 1
            while q > 0 and d:
                q -= 1
                d += {")": 1, "(": -1}.get(s[q], 0)
            if d:
                return None
        elif c.isalnum() or c in "_.*&":
            if c in "*&" and q > 1 and s[q - 2] == " ":
                return q - 1 if s[q - 2] == " " and s[max(q - 3, 0)] in "+-*/,=(" else None
            q -= 1
        elif c == ">" and s[q - 2:q] == "->":
            q -= 2
        else:
            break
    return q


@textmemo.memo
def constants(text):
    """`d * (double)(0.5f)` -> `(float)(d) * 0.5f`; `d / (double)(v)` of a float variable (`fdiv dword ptr [m]`, where cl
    multiplies a double by 1 / v) the same."""
    if "(double)(" not in text:
        return None
    fl = set(re.findall(r"(?m)^\s+float (\w+);$", text))
    out = []
    for l in text.split("\n"):
        k = 0
        while True:
            m = FCONST.search(l, k)
            if not m:
                break
            if not m.group(2).endswith("f") or not m.group(2)[-2].isdigit():
                if m.group(1) != "/" or m.group(2) not in fl:
                    k = m.end()
                    continue
            a = _left(l, m.start())
            if a is None or a == m.start():
                k = m.end()
                continue
            if m.group(1) in "+-" and re.search(r"[*/] $", l[:a]):      # (a * b + K: the whole product)
                while True:
                    z = re.search(r"[*/] $", l[:a])
                    b = z and _left(l, z.start() - 1)
                    if b is None or b == z.start() - 1:
                        break
                    a = b
            x = "(float)(%s) %s %s" % (l[a:m.start()], m.group(1), m.group(2))
            l = l[:a] + x + l[m.end():]
            k = a + len(x)
        out.append(l)
    new = "\n".join(out)
    return new if new != text else None


_NARROW = r"\*\((?:unsigned char|unsigned short|signed char|char|short)\*\)"
_WCMP = re.compile(r"\(int\)(\(?)(" + _NARROW + r")")
_IF = re.compile(r"^(\s*)if \((.*)\) \{$")


def _expr(s, k):
    """The end of the cast's operand at s[k]: `((char*)(t1) + 338)` or `(t1)`."""
    if k >= len(s) or s[k] != "(":
        return None
    d = 0
    for q in range(k, len(s)):
        d += {"(": 1, ")": -1}.get(s[q], 0)
        if not d:
            return q + 1
    return None


@textmemo.memo
def wide(text):
    """`if ((int)*(unsigned char*)(p) == (int)4 ..)`: the byte in an int of its own."""
    if "(int)*(" not in text and "(int)(*(" not in text:
        return None
    out, n = [], 0
    for l in text.split("\n"):
        m = _IF.match(l)
        got = []
        for w in _WCMP.finditer(l) if m else ():
            e = _expr(l, w.end())
            if e is None or w.group(1) and l[e:e + 1] != ")":
                continue
            e += len(w.group(1))
            if re.match(r"\)* (?:==|!=|<|>|<=|>=) \(int\)\(?-?\d+\b", l[e:]):
                x = l[w.start():e]
                if x not in got:
                    got.append(x)
        # (only a value the condition reads first: nothing before it that calls or stores)
        if len(got) == 1 and not re.search(r"\w\(\(|->|[^=!<>]=[^=]", l[:l.index(got[0])].replace("if ((", "")):
            n += 1
            out.append("%sint vw%d = %s;" % (m.group(1), n, got[0]))
            l = l.replace(got[0], "vw%d" % n)
        out.append(l)
    return "\n".join(out) if n else None


_OUT = re.compile(r"\b(\w+) < \(int\)(?:\((-\d+)\)|(-?\d+)) \|\| \1 > \(int\)(?:\((-\d+)\)|(-?\d+)\b)")
_IN = re.compile(r"\b(\w+) >= \(int\)(?:\((-\d+)\)|(-?\d+)) && \1 <= \(int\)(?:\((-\d+)\)|(-?\d+)\b)")
_TWO = re.compile(r"\b(\w+) > \(int\)(\d+) && \1 < \(int\)(\d+)\b")


_READTWO = re.compile(r"(?m)^((\s*)(t\d+) = \(int\)\((\*\(int\*\)\(.*\))\);\n\2if \()\3 > \(int\)(\d+) && \3 < \(int\)(\d+)\b")


def fused(lf):
    """The (low, span) pairs of the code's one-compare range tests: `add r, -K` / `lea r, [x-K]` then `cmp r, N; ja/jbe`."""
    out, ins = set(), lf.ins
    for k, i in enumerate(ins):
        lo = None
        if i.mnemonic in ("add", "sub") and len(i.operands) == 2 and i.operands[1].type == 2:
            lo = i.operands[1].imm * (-1 if i.mnemonic == "add" else 1)
        elif i.mnemonic == "lea" and i.operands[1].mem.base and not i.operands[1].mem.index:
            lo = -i.operands[1].mem.disp
        if lo is None:
            continue
        r = i.op_str.split(",")[0]
        for q in range(k + 1, min(k + 6, len(ins) - 1)):
            j = ins[q]
            if j.mnemonic == "cmp" and j.op_str.startswith(r + ", ") and j.operands[1].type == 2:
                if any(z.mnemonic in ("ja", "jbe") for z in ins[q + 1:q + 4]):
                    lo &= 0xffffffff
                    out.add((lo - (1 << 32) if lo >> 31 else lo, j.operands[1].imm & 0xffffffff))
                break
    return out


def ranges(text, lf):
    if " || " not in text and " && " not in text:
        return None
    have = None
    if _OUT.search(text) or _IN.search(text) or _TWO.search(text):
        have = fused(lf)
    if have is None:
        return None

    def one(m, op):
        a, b = int(m.group(2) or m.group(3)), int(m.group(4) or m.group(5))
        if (a, b - a) not in have:
            return m.group(0)
        return "(unsigned int)(%s - (%d)) %s %du" % (m.group(1), a, op, b - a)

    def two(m):
        a, b = int(m.group(2)), int(m.group(3))
        return m.group(0) if (a + 1, b - a - 2) in have else "%s > (int)%d && %s < %du" % (m.group(1), a, m.group(1), b)
    # (the value read just before: the second compare reads the member again)
    def again(m):
        a, b = int(m.group(5)), int(m.group(6))
        return m.group(0) if (a + 1, b - a - 2) in have else "%s%s > (int)%d && (int)%s < (int)%d" % (
            m.group(1), m.group(3), a, m.group(4), b)
    text0, text = text, _READTWO.sub(again, text)
    new = _TWO.sub(two, _IN.sub(lambda m: one(m, "<="), _OUT.sub(lambda m: one(m, ">"), text)))
    return new if new != text0 else None


_DEF = re.compile(r"^(\w+) = (.*);$")
_ZERO = re.compile(r"^(t\d+) = \(int\)\(\(int\)0\);$")
_CALLS = re.compile(r"->\w+\(|\bFUN_[0-9a-f]+\(|__cdecl\*|__stdcall\*|__thiscall\*|\b_\w+\(")


def _canon(lst):
    """The statements of a run, single-use temporaries written where they are used, results nobody reads left out."""
    ls = [n.text for n in lst]
    k = 0
    while k < len(ls):
        m = re.match(r"^(t\d+|nn\d+) = (?:\(int\)|\(unsigned int\))?(.*);$", ls[k])
        if m:
            t = re.compile(r"\b%s\b" % m.group(1))
            use = [(q, len(t.findall(x))) for q, x in enumerate(ls) if q != k and t.search(x)]
            if _CALLS.search(m.group(2)):
                if not use:
                    ls[k] = m.group(2) + ";"
            elif len(use) == 1 and use[0][1] == 1 and use[0][0] > k and not any(
                    _CALLS.search(x) or not _DEF.match(x) or x.startswith("*") for x in ls[k + 1:use[0][0]]):
                ls[use[0][0]] = t.sub(lambda _m: "(%s)" % m.group(2), ls[use[0][0]])
                del ls[k]
                k = 0
                continue
        k += 1
    return ls


def twins(text):
    import degoto
    from degoto import N
    if not re.search(r"(?m)^\s+t\d+ = \(int\)\(\(int\)0\);$", text):
        return None
    lines, changed = text.split("\n"), False
    for s, a, b in reversed(degoto._bodies(lines)):
        decl, rest = degoto._decls_split(lines[a:b])
        try:
            top = degoto.parse(rest)
        except degoto.Fail:
            continue
        void = degoto._void(lines[s])
        ch = _twins(top, [], void, N)
        if ch:
            lines[a:b] = decl + degoto.emit(top)
            changed = True
    return "\n".join(lines) if changed else None


def _twins(lst, after, void, N):
    """after: what runs behind this list (None: not known, a loop's body)."""
    import joinret
    ch = False
    for k, n in enumerate(lst):
        cont = None if after is None else lst[k + 1:] + after
        if n.kind == "if":
            ch |= _twins(n.then, cont, void, N)
            if n.els:
                ch |= _twins(n.els, cont, void, N)
        elif n.kind in ("while", "do", "for") and getattr(n, "body", None):
            ch |= _twins(n.body, None, void, N)
    if after is None:
        return ch
    for k in range(len(lst) - 2, -1, -1):
        n = lst[k]
        if n.kind != "if" or n.els or not n.then or n.then[-1].kind != "ret":
            continue
        z = lst[k + 1].kind == "stmt" and _ZERO.match(lst[k + 1].text or "")
        if not z:
            continue
        R = lst[k + 2:] + after
        end = next((q for q, y in enumerate(R) if y.kind == "ret"), None)
        if end is None:
            if not void or n.then[-1].text != "return;":
                continue
            R, tail = R, []
        else:
            R, tail = R[:end], [R[end]]
        if not R or any(y.kind != "stmt" for y in R) or tail and tail[0].text != n.then[-1].text:
            continue
        r = _canon(R)
        if not any(_CALLS.search(x) for x in r):
            continue
        T = n.then[:-1]
        for q in range(1, len(T)):
            if any(y.kind != "stmt" for y in T[q:]):
                continue
            x = joinret._unify(_canon(T[q:]), r, z.group(1), "0")
            if x:
                v = z.group(1)
                n.then[q:] = [N("stmt", text="%s = %s;" % (v, x))]
                n.els = [lst[k + 1]]
                del lst[k + 1]
                ch = True
                break
    return ch


_STEP = re.compile(r"^(\s+)(\w+) = (.*);$")


@textmemo.memo
def looptest(text):
    """`do { ..; n = (e - b) >> 5; i = i + 1; p = p + 32; } while (i < n);`: what only the loop's test reads is written
    there. The scheduler puts its loads between the steps of the counters, a lift reads them as statements."""
    if "} while (" not in text:
        return None
    ls, changed = text.split("\n"), False
    k = 0
    while k < len(ls):
        m = re.match(r"^(\s*)\} while \((.*)\);$", ls[k])
        if not m:
            k += 1
            continue
        ind, cond, q = m.group(1) + "    ", m.group(2), k - 1
        later, cut = set(), []
        while q > 0 and ls[q].startswith(ind) and ls[q][len(ind):len(ind) + 1] not in (" ", "}"):
            d = _STEP.match(ls[q])
            if not d or d.group(1) != ind or _CALLS.search(d.group(3)) or re.search(r"[^=!<>]=[^=]|\+\+|--", d.group(3)):
                break
            t, e = d.group(2), d.group(3)
            tr = re.compile(r"\b%s\b" % t)
            if re.match(r"t\d+$", t) and len(tr.findall(cond)) == 1 and not tr.search(e) and \
                    not later & set(re.findall(r"\w+", e)) and \
                    not any(tr.search(x) for i, x in enumerate(ls) if i != q and i != k and i not in cut and not re.match(r"^\s+\w[\w ]* %s;$" % t, x)):
                cond = tr.sub(lambda _m: "(%s)" % e, cond)
                cut.append(q)
            else:
                later.add(t)
            q -= 1
        # (a value alone, tested as it is: `while (t != 0)` reads the same either way)
        if cut:
            ls[k] = "%s} while (%s);" % (m.group(1), cond)
            for q in sorted(cut, reverse=True):
                del ls[q]
            k -= len(cut)
            changed = True
        k += 1
    return "\n".join(ls) if changed else None


_LASTV = re.compile(r"(?m)^( +)((?:return )?)((?:\(int\))?)\(\((il2c_vc\d+)\*\)\((\w+)\)\)->(s\d+\([^\n]*\);)((?:\n +\})*\n +return;)?$")


def _escaped(text, obj):
    """Is obj read from a local of the frame whose address was handed on?"""
    return any("(int)&%s)" % v in text for v in re.findall(r"(?m)^\s+%s = .*?\b(v_l\w+)" % obj, text))


def tailobj(text, lf):
    """A virtual call the code jumps to (`add esp, N; jmp edx`) though the address of a local went to another call: cl
    jumps where the call cannot reach the frame, which a `__restrict` object says."""
    if "->s" not in text or "&v_l" not in text:
        return None
    if not any(i.mnemonic == "jmp" and re.match(r"(?:e\w\w|dword ptr \[e\w\w(?: \+ \w+)?\])$", i.op_str) for i in lf.ins):
        return None
    n = [0]

    def f(m):
        ind, ret, cast, cls, obj, call, back = m.groups()
        if not (ret or back) or not _escaped(text, obj):
            return m.group(0)
        n[0] += 1
        return "%s{\n%s    %s* __restrict rt%d = (%s*)(%s);\n%s    %s%srt%d->%s%s\n%s}%s" % (
            ind, ind, cls, n[0], cls, obj, ind, ret, cast, n[0], call, "", ind, back or "")
    new = _LASTV.sub(f, text)
    return new if n[0] else None


_W16 = re.compile(r"^(\s+)(t\d+) = \(unsigned short\)\((\*\(unsigned short\*\)\(.*\))\);$")


def halves(text, lf):
    """`mov cx, word ptr [a]; ..; mov word ptr [b], cx`: cl widens a 16-bit read (movzx) unless the very next operation
    stores it: the copy is one statement, and what stands between was moved there by the scheduler."""
    if "(unsigned short)(*(unsigned short*)" not in text or not any(
            i.mnemonic == "mov" and re.match(r"(?:[abcd]x|[sd]i|bp), word ptr \[", i.op_str) for i in lf.ins):
        return None
    ls, changed = text.split("\n"), False
    k = 0
    while k < len(ls):
        m = _W16.match(ls[k])
        if m:
            ind, t, e = m.groups()
            tr = re.compile(r"\b%s\b" % t)
            use = [q for q, x in enumerate(ls) if q != k and tr.search(x) and not re.match(r"^\s+unsigned short %s;$" % t, x)]
            if len(use) == 1 and k + 1 < use[0] < k + 8:
                q = use[0]
                w = re.match(r"^%s(\*\(unsigned short\*\)\((.*)\)) = \(unsigned short\)\(%s\);$" % (ind, t), ls[q])
                between = ls[k + 1:q]
                if w and all(x.startswith(ind) and x[len(ind)] not in " }" and x.endswith(";") and not _CALLS.search(x) and
                             "(short*)" not in x and " short*)" not in x and
                             not any(re.match(r"^\s+%s = " % y, x) for y in re.findall(r"\w+", w.group(2))) for x in between):
                    ls[k + 1:q + 1] = [ls[q]] + between
                    changed = True
        k += 1
    return "\n".join(ls) if changed else None


_FCONST = r"(?:\(float\)-?\d+|-?[\d.]+(?:e[-+]?\d+)?f)"


def _slot_const(lf):
    """`movss [esp+N], xmm0; fld [esp+N]; ret` (pops between): a result that c2 had in an xmm register."""
    st = None
    for i in lf.ins:
        if i.mnemonic == "movss" and re.match(r"dword ptr \[esp(?: \+ \w+)?\], xmm\d$", i.op_str):
            st = 0
        elif st is not None and i.mnemonic == "fld" and i.op_str.startswith("dword ptr [esp"):
            st = 1
        elif i.mnemonic.startswith("ret"):
            if st:
                return True
            st = None
        elif i.mnemonic not in ("pop", "add", "mov"):
            st = None
    return False


def chosen(text, lf):
    """`if (c) return 1.0f; return -1.0f;` whose constants go through an xmm register and a slot: `return c ? 1.0f : -1.0f`
    (a constant returned by itself is `fld1`)."""
    import degoto
    if not re.search(r"(?m)^extern \"C\" float |^float ", text) or not re.search(_FCONST, text) or not _slot_const(lf):
        return None
    lines, changed = text.split("\n"), False
    for s, a, b in reversed(degoto._bodies(lines)):
        if not re.match(r"(?:extern \"C\" )?float ", lines[s]):
            continue
        decl, rest = degoto._decls_split(lines[a:b])
        try:
            top = degoto.parse(rest)
        except degoto.Fail:
            continue
        consts = {}
        for l in rest:
            m = re.match(r"^\s*(t\d+) = (.*);$", l)
            if m:
                consts[m.group(1)] = m.group(2) if m.group(1) not in consts and re.fullmatch(_FCONST, m.group(2)) else None
        if _chosen(top, {k: v for k, v in consts.items() if v}, degoto.N):
            lines[a:b] = decl + degoto.emit(top)
            changed = True
    return "\n".join(lines) if changed else None


def _result(lst, consts):
    """The expression a run of assignments and a return gives, else None."""
    if not lst or lst[-1].kind != "ret" or any(y.kind != "stmt" for y in lst[:-1]) or len(lst) > 8:
        return None
    r = _canon(lst)
    m = len(r) == 1 and re.match(r"^return (.*);$", r[0])
    if not m:
        return None
    e = re.sub(r"\bt\d+\b", lambda x: consts.get(x.group(0), x.group(0)), m.group(1))
    while e.startswith("(") and _expr(e, 0) == len(e):
        e = e[1:-1]
    return e if e.count("(") == e.count(")") else None


def _chosen(lst, consts, N):
    ch = False
    for n in lst:
        for sub in (n.then, n.els, n.body):
            if isinstance(sub, list):
                ch |= _chosen(sub, consts, N)
    for k in range(len(lst) - 2, -1, -1):
        n = lst[k]
        if n.kind != "if" or n.els:
            continue
        x, y = _result(n.then, consts), _result(lst[k + 1:], consts)
        if x and y and (re.fullmatch(_FCONST, x) or re.fullmatch(_FCONST, y)):
            c = re.sub(r"\bt\d+\b", lambda z: consts.get(z.group(0), z.group(0)), n.cond)
            f = lambda e: e if re.fullmatch(_FCONST, e) else "(float)(%s)" % e
            lst[k:] = [N("ret", text="return (%s) ? %s : %s;" % (c, f(x), f(y)))]
            ch = True
            break
    return ch


_R8 = {"al": "eax", "bl": "ebx", "cl": "ecx", "dl": "edx", "ah": "eax", "bh": "ebx", "ch": "ecx", "dh": "edx"}
_NAMES = {"eax": r"\b(?:e?ax|a[lh])\b", "ebx": r"\b(?:e?bx|b[lh])\b", "ecx": r"\b(?:e?cx|c[lh])\b", "edx": r"\b(?:e?dx|d[lh])\b",
          "esi": r"\be?si\b", "edi": r"\be?di\b", "ebp": r"\be?bp\b"}


def dead(ins, k, reg):
    """Is the value register reg has after instruction k read by none that can run next? (A call reads ecx, edx: it may.)"""
    at = {i.address: q for q, i in enumerate(ins)}
    seen, todo, name = set(), [k + 1], re.compile(_NAMES[reg])
    while todo:
        q = todo.pop()
        while q < len(ins) and q not in seen:
            seen.add(q)
            i = ins[q]
            m, ops = i.mnemonic, i.op_str
            if name.search(ops):
                a = ops.split(", ", 1)
                if m == "pop" and ops == reg or m in ("mov", "lea", "movzx", "movsx") and a[0] == reg and not name.search(a[1]) or \
                        m == "xor" and ops == "%s, %s" % (reg, reg):
                    break
                return False
            if m == "call":
                if reg == "eax":
                    break
                if reg in ("ecx", "edx"):
                    return False
            if m.startswith("ret"):
                if reg in ("eax", "edx"):
                    return False
                break
            if m in ("cdq", "rep movsd", "rep stosd", "div", "idiv", "mul") or m.startswith("rep"):
                return False
            if m.startswith("j"):
                t = i.operands[0].imm if i.operands and i.operands[0].type == 2 else None
                if t is None:
                    return False
                if t in at:
                    if m == "jmp":
                        q = at[t]
                        continue
                    todo.append(at[t])
                elif m == "jmp":
                    if reg in ("eax", "ecx", "edx"):
                        return False
                    break
            q += 1
    return True


_LEA = re.compile(r"^(e\w\w), \[(e\w\w) \+ (0x[0-9a-f]+|\d)\]$")
_CALLARG = re.compile(r"^(\s+)\S.*;$")


def _object(ls, q):
    """Is line q `t = (int)(p + K);` with t the object of the call that follows (its address goes to ecx)?"""
    m = re.match(r"^\s+(t\d+) = \(int\)\(t\d+ \+ \(int\)\d+\);$", ls[q])
    return bool(m) and any(re.search(r"\*\)\((?:\(int\)\()?%s\)" % m.group(1), l) for l in ls[q + 1:q + 12])


def targets(text, lf):
    """`lea eax, [edi + 0xc0]; push eax` where edi is not read again: cl adds to edi itself, unless the member's address
    is a `__restrict` pointer's value (a pointer of its own)."""
    ins, want = lf.ins, {}
    for k, i in enumerate(ins[:-1]):
        m = _LEA.match(i.op_str) if i.mnemonic == "lea" else None
        if not m or m.group(1) == m.group(2) or m.group(2) in ("esp", "ebp") or m.group(1) not in ("eax", "ecx", "edx"):
            continue
        r = m.group(1)
        use = next((j for j in ins[k + 1:k + 8] if re.search(_NAMES[r], j.op_str) or j.mnemonic == "call"), None)
        if use is None or not (use.mnemonic == "push" and use.op_str == r or
                               use.mnemonic == "mov" and re.match(r"dword ptr \[(?!.*\b%s\b.*\]).*\], %s$" % (r, r), use.op_str)):
            continue
        if m.group(2) in ("esi", "edi", "ebx") and dead(ins, k, m.group(2)):
            want[int(m.group(3), 16)] = want.get(int(m.group(3), 16), 0) + 1
    if not want:
        return None
    ls, n = text.split("\n"), 0
    for c in want:
        e = re.compile(r"\(int\)\((t\d+) \+ \(int\)%d\)" % c)
        at = [(q, m) for q, l in enumerate(ls) for m in e.finditer(l)]
        at = [(q, m) for q, m in at if not re.search(r"\*\)\(+(?:\(int\))?\(*$", ls[q][:m.start()]) and not _object(ls, q)]
        if len(at) != 1:
            continue
        q, m = at[0]
        t = re.match(r"^(\s+)(t\d+) = \(int\)\(%s \+ \(int\)%d\);$" % (m.group(1), c), ls[q])
        ind = re.match(r"\s*", ls[q]).group(0)
        new = "%svoid* __restrict tp%d = (void*)(%s + (int)%d);\n" % (ind, n + 1, m.group(1), c)
        if t:
            tr = re.compile(r"\b%s\b" % t.group(2))
            use = [z for z, l in enumerate(ls) if z != q and tr.search(l) and not re.match(r"^\s+int %s;$" % t.group(2), l)]
            if len(use) != 1 or use[0] <= q or not all(l.startswith(ind) and l[len(ind)] not in " }" for l in ls[q:use[0] + 1]):
                continue
            ls[q] = new[:-1]
            ls[use[0]] = tr.sub("(int)(tp%d)" % (n + 1), ls[use[0]])
        elif ls[q].endswith(";") and not re.match(r"\s*(?:for|while|\} while|case|else)\b", ls[q]):
            ls[q] = new + ls[q].replace(m.group(0), "(int)(tp%d)" % (n + 1))
        else:
            continue
        n += 1
    return "\n".join(ls) if n else None


def tested(text, lf):
    """`mov al, [m]; ..; test al, al` with al read by nothing else: cl compares the byte in memory (`cmp byte ptr [m], 0`)
    unless it may not touch that read: a volatile member."""
    ins, want, other = lf.ins, set(), set()
    for k, i in enumerate(ins):
        m = re.match(r"^byte ptr \[(e\w\w)(?: \+ (0x[0-9a-f]+|\d))?\], 0$", i.op_str) if i.mnemonic == "cmp" else None
        if m:
            other.add(int(m.group(2) or "0", 16))
        m = re.match(r"^([abcd][lh]), byte ptr \[(e(?!sp)\w\w)(?: \+ (0x[0-9a-f]+|\d))?\]$", i.op_str) if i.mnemonic == "mov" else None
        if not m:
            continue
        r = m.group(1)
        q = next((q for q in range(k + 1, min(k + 8, len(ins))) if re.search(_NAMES[_R8[r]], ins[q].op_str) or
                  ins[q].mnemonic == "call" or ins[q].mnemonic[0] == "j"), None)
        d = int(m.group(3) or "0", 16)
        if q is not None and ins[q].mnemonic == "test" and ins[q].op_str == "%s, %s" % (r, r) and dead(ins, q, _R8[r]):
            want.add(d)
        else:
            other.add(d)
    n = 0
    for d in want - other:
        e = r"\*\(unsigned char\*\)(\(\(char\*\)\((?:\(int\)\()?\w+\)?\)%s\))(?=\)* (?:==|!=) \(unsigned char\)0)" % (
            r" \+ %d" % d if d else "")
        text, c = re.subn(e, r"*(volatile unsigned char*)\1", text)
        n += c
    return text if n else None


_HI = re.compile(r"^(\s+)(t\d+) = \(__int64\)\((t\d+) >> \(int\)32\);$", re.M)


def hi64(text, lf):
    """The high half of a 64-bit value, `(int)(t >> 32)`: with t signed cl also works out the sign word nobody reads
    (`mov ecx, edx; sar ecx, 1fh`). The code has none: an unsigned shift."""
    if ">> (int)32)" not in text or any(i.mnemonic == "cdq" or i.mnemonic == "sar" and i.op_str.endswith("0x1f") for i in lf.ins):
        return None
    n = [0]

    def f(m):
        x = m.group(2)
        if len(re.findall(r"\b%s\b" % x, text)) != 1 + len(re.findall(r"\(int\)\(%s\)|__int64 %s;" % (x, x), text)):
            return m.group(0)                                        # (used as 64 bits: the sign counts)
        n[0] += 1
        return "%s%s = (__int64)((unsigned __int64)%s >> (int)32);" % (m.group(1), m.group(2), m.group(3))
    new = _HI.sub(f, text)
    return new if n[0] else None


_MEM = r"\*\((?:int|unsigned char)\*\)\((?:\(char\*\)\((?:\(int\)\()?(\w+)\)?\)(?: \+ (\d+))?)\)"
_LBCALL = re.compile(r"^(\s+)(t\d+) = \(int\)(FUN_([0-9a-f]{8}))\(\(unsigned int\)\((.+)\), \(unsigned int\)\((t\d+)\), "
                     r"\(unsigned int\)\((.+?)\), \(unsigned int\)\((.+)\)\);$")
_VSET = '''struct il2c_prs { int a, b; il2c_prs(int x, int y) : a(x), b(y) {} };
struct il2c_vs%(n)d {
    int b, e;
    il2c_prs er(const %(K)s& k) const {
        const int it = (int)%(f)s(b, e, (int)&k, (int)*(unsigned char*)((char*)this + %(c)d));
        if (it == e || k < *(%(K)s*)it) return il2c_prs(it, it);
        return il2c_prs(it, it + %(S)d);
    }
    int find(const %(K)s& k) const { const il2c_prs p(er(k)); if (p.a != p.b) return p.a; return e; }
};
'''
_LBODY = '''extern "C" __declspec(noinline) int __cdecl %(f)s(int first, int last, int v, int) {
    int d = (last - first) / %(S)d;
    while (d > 0) {
        int i = first, h = d >> 1;
        i += h * %(S)d;
        if (*(%(K)s*)i < *(%(K)s*)v) { first = i + %(S)d; d -= h + 1; } else d = h;
    }
    return first;
}
'''


def _reads_only(img, va):
    """A small function that stores nothing, calls nothing and halves a distance: a lower_bound."""
    import dtor_info, purefn
    try:
        ins = dtor_info.code(img, va, 0x100)
    except Exception:
        return False
    fr = len(ins) > 2 and ins[0].op_str == "ebp" and ins[1].op_str == "ebp, esp"        # (unoptimised: its locals through ebp)
    return 12 < len(ins) < 70 and any(i.mnemonic == "sar" for i in ins) and any(i.mnemonic[0] == "j" for i in ins) and \
        not any(i.mnemonic == "call" or purefn.writes(i.mnemonic, i.op_str, fr) for i in ins)


def sorted_find(text, lf):
    """find() of a sorted vector (EASTL's vector_map, vector_set), inlined: the lower bound, and equal_range's pair of
    iterators compared (`lea ecx, [eax+8]; cmp eax, ecx`, never equal). Written back as the three members, with the lower
    bound's body in the unit: cl then knows the call changes no member and reads `end` once, as the original did."""
    if ">= " not in text or getattr(lf, "img", None) is None:
        return None
    ls = text.split("\n")
    for k in range(len(ls) - 2):
        c = _LBCALL.match(ls[k])
        if not c:
            continue
        ind, r, f, va, b, e, key, cmp_ = c.groups()
        if re.match(r"^\s+t\d+ = \(int\)\(\(int\)\(\w+\)\);$", ls[k + 1]):          # (the key read in between)
            ls[k], ls[k + 1] = ls[k + 1], ls[k]
            k += 1
            if k + 3 >= len(ls):
                break
        m = re.match(r"^%sif \(%s == %s \|\| (.*?) >= .*?\*\((__int64|int)\*\)\(\(char\*\)\(%s\)\) && "
                     r"\((t\d+) = \(int\)\(%s \+ \(int\)(\d+)\), %s != \3\)+ \{$" % (re.escape(ind), r, e, r, r, r), ls[k + 1])
        if not m or not re.match(r"^\s+%s = \(int\)\(%s\);$" % (r, e), ls[k + 2]) or ls[k + 3] != ind + "}":
            continue
        defs = {}
        for q in range(k - 1, max(-1, k - 7), -1):
            d = re.match(r"^\s+(t\d+) = \(int\)\((.*)\);$", ls[q])
            if not d:
                break
            defs[d.group(1)] = (q, d.group(2))
        full = lambda x: defs[x][1] if x in defs else x
        strip = lambda x: re.sub(r"^(?:\(int\)|\()+(?=\*)", "", x)
        mb, me, mc = (re.match(_MEM, strip(full(x))) for x in (b, e, cmp_))
        if e not in defs or not (mb and me and mc) or not mb.group(1) == me.group(1) == mc.group(1):
            continue
        ob, oe, oc = (int(x.group(2) or 0) for x in (mb, me, mc))
        if oe != ob + 4 or "unsigned char" not in mc.group(0) or not _reads_only(lf.img, int(va, 16)):
            continue
        body = "\n".join(ls[:k] + ls[k + 4:])
        decl = 'extern "C" int __cdecl %s(...);' % f
        if decl not in ls or f + "(" in body.replace(decl, ""):
            continue
        uns = "(unsigned " in ls[k + 1]
        K = ("unsigned " if uns else "") + m.group(2)
        v = dict(n=1, K=K, f=f, c=oc - ob, S=int(m.group(4)))
        me_ = me.group(0)
        head = next(q for q, l in enumerate(ls) if f in l and l != decl)
        new = ls[:k] + ["%s%s = ((il2c_vs1*)((char*)(%s) + %d))->find(*(const %s*)(%s));" % (ind, r, mb.group(1), ob, K, key),
                        "%s%s = (int)(%s);" % (ind, e, me_)] + ls[k + 4:]
        del new[defs[e][0]]
        if b in defs and not re.search(r"\b%s\b" % b, "\n".join(l for l in new if not re.match(r"^\s+(?:int )?%s\b" % b, l))):
            new = [l for l in new if not re.match(r"^\s+%s = " % b, l)]
        at = new.index(decl)
        new[at] = (_LBODY + _VSET) % v
        return "\n".join(new)
    return None


def rules(lf, flags):
    import callfold
    import ilcopy
    fast = not flags or "/fp:fast" in flags.split()
    return (("reset", ilcopy.reset), ("gread", callfold.globals_read),
            ("constants", constants if fast else lambda t: None), ("wide", wide),
            ("ranges", lambda t: ranges(t, lf)), ("twins", twins),
            ("looptest", looptest), ("halves", lambda t: halves(t, lf)),
            ("hi64", lambda t: hi64(t, lf)), ("find", (lambda t: sorted_find(t, lf)) if not _vc7() else lambda t: None),
            ("chosen", lambda t: chosen(t, lf)), ("targets", (lambda t: targets(t, lf)) if not _vc7() else lambda t: None),
            ("tested", (lambda t: tested(t, lf)) if not _vc7() else lambda t: None), ("tailobj", (lambda t: tailobj(t, lf)) if not _vc7() else lambda t: None))


def _vc7():
    return os.environ.get("C2_BUILD", "").startswith(("13", "3052", "9466", "vc70"))      # (no __restrict)


def on(name=None):
    return os.environ.get("L2C_VALFORM", "1") == "1" and (
        name is None or os.environ.get("L2C_VF_" + name.upper(), "1") == "1")


def apply(text, lf, flags, compiles=lambda t: True):
    """Each rule in turn; one that fails or leaves what cl would refuse counts as not there."""
    if not on():
        return text
    for name, fn in rules(lf, flags):
        if not on(name):
            continue
        try:
            new = fn(text)
        except Exception:
            if os.environ.get("L2C_RULERR"):
                raise
            continue
        if new and new != text and compiles(new):
            text = new
    return text
