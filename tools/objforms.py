"""objforms.py: objects and small inline functions, written as the source had them (il2c_lift.first_form).

cl copies a structure as one operation (OPMBASSIGN) that stands where the assignment stands; code generation splits it
into loads and stores, and only then does the scheduler move those. The same dwords copied one by one are separate
statements to every pass before that. So a run of dwords copied from consecutive offsets of one object to consecutive
offsets of another is written as one assignment here.
"""
import os
import textre as re

ON = os.environ.get("L2C_OBJFORMS", "1") == "1"

_ID = re.compile(r"^(?:t\d+|a\d+|pa\d+|x\d+|self|this|op\d+|mp\d+)$")
_CAST = re.compile(r"^\((?:int|unsigned int|char\*|int\*|void\*|const void\*)\)")
_TYPED = re.compile(r"^\*\((int|float|unsigned int)\*\)")
_DEF = re.compile(r"^( *)(t\d+) = (.*);$")


def _close(s, i):
    """Index of the parenthesis that closes the one at s[i], or -1."""
    d = 0
    for j in range(i, len(s)):
        d += (s[j] == "(") - (s[j] == ")")
        if d == 0:
            return j
    return -1


def strip(e):
    """e without the casts and parentheses around the whole of it that keep a dword's bits."""
    e = e.strip()
    while True:
        m = _CAST.match(e)
        if m:
            r = e[m.end():].strip()
            if r.startswith("(") and _close(r, 0) == len(r) - 1 or re.match(r"^[&*\w]", r) and not _top(r):
                e = r
                continue
            return e
        if e.startswith("(") and _close(e, 0) == len(e) - 1:
            e = e[1:-1].strip()
            continue
        return e


def _top(e):
    """The places of the binary operators at the top level of e: [(index, operator)]."""
    out, d = [], 0
    for m in re.finditer(r"[()\[\]]| ([-+*/%&|^<>=!?:]+) ", e):
        if m.group(0) in "([":
            d += 1
        elif m.group(0) in ")]":
            d -= 1
        elif not d:
            out.append((m.start(), m.group(1)))
    return out


def addr(e, al={}):
    """(what the address is made from, the constant added) or None. al: the pointers that stand for such a sum."""
    e = strip(e)
    if e in al:
        return al[e][1:] if al[e] else None
    ops = _top(e)
    if ops:
        p, o = ops[-1]
        k = strip(e[p + 2 + len(o):])
        if len(ops) == 1 and o in "+-" and re.match(r"^\d+$", k):
            a = addr(e[:p], al)
            return a and (a[0], a[1] + (int(k) if o == "+" else -int(k)))
        return None
    m = re.match(r"^&?(v_l\d+)(?:\[(\d+)\])?$", e)
    if m and e.startswith("&"):
        return "&" + m.group(1), 4 * int(m.group(2) or 0)
    m = re.match(r"^g_([0-9a-f]{8})$", e)
    if m:
        return "g", int(m.group(1), 16)
    return (e, 0) if _ID.match(e) else None


def cell(e, al={}):
    """(base, offset, type) of a dword of memory read or written by e alone, or None."""
    e = strip(e)
    m = _TYPED.match(e)
    if not m or _top(e):
        return None
    a = addr(e[m.end():], al)
    return a and a + (m.group(1).replace("unsigned ", ""),)


def _addr_text(b, o):
    if b == "g":
        return "g_%08x" % o
    if b[0] == "&":
        return "((char*)%s%s)" % (b, " + %d" % o if o else "")
    return "((char*)(%s)%s)" % ("(int)this" if b == "this" else b, " + %d" % o if o else "")


def _split(l):
    """(indent, left side, right side) of a plain assignment, or None."""
    m = re.match(r"^( *)(\S.*);$", l)
    if not m or "{" in l or "}" in l:
        return None
    ops = [p for p, o in _top(m.group(2)) if o == "="]
    if len(ops) != 1:
        return None
    s = m.group(2)
    return m.group(1), s[:ops[0]], s[ops[0] + 3:]


_CALLS = re.compile(r"->|\bFUN_|\b(?:mem\w+|_Inter\w+|str\w+)\(|volatile|__asm|\bnew\b|\+\+|--")
_JUMP = re.compile(r"^\s*(?:if|while|for|do|return|switch|case|default|goto|break|continue|else|\w+:)\b")


def _words(s):
    return set(re.findall(r"\b(?:t\d+|a\d+|pa\d+|x\d+|self|this|op\d+|mp\d+|v_l\d+)\b", s))


_PTR = re.compile(r"^ *(char|int)\* ((?:op|vp|vq|lq|il2c_s)\d+) = (.*);$")


def _aliases(L):
    """{name: (line, base, offset)} of the pointers another rule gave a place of its own (`char* op1 = (char*)(p) + 8;`)."""
    out = {}
    for q, l in enumerate(L):
        m = _PTR.match(l)
        if m:
            e = m.group(3)
            if m.group(1) == "int":
                x = re.match(r"^\(int\*\)\((.*)\)$", e)
                e = x.group(1) if x and _close(e, 6) == len(e) - 1 else ""
            a = addr(e, out)
            out[m.group(2)] = None if m.group(2) in out or not a else (q,) + a
    n = {}
    for l in L:
        m = re.match(r"^ *((?:t|a|pa)\d+) (?:[-+*/|&^%]|<<|>>)?= ", l)
        if m:
            n[m.group(1)] = n.get(m.group(1), 0) + 1
    for q, l in enumerate(L):                    # (t = p + 36: the same place as p + 36, while p keeps its one value)
        m = _DEF.match(l)
        if m and n[m.group(2)] == 1:
            a = addr(m.group(3), {k: v for k, v in out.items() if v})
            if a and a[1] and re.match(r"^(?:t\d+|self|this|a\d+)$", a[0]) and n.get(a[0], 0) <= (a[0][0] == "t"):
                out[m.group(2)] = (q,) + a
    return {k: v for k, v in out.items() if v}


def _functions(L):
    """per line, the first line of the function it is in"""
    out, at = [], 0
    for q, l in enumerate(L):
        if l == "{" or re.match(r"^(?: {4})?\S.*\) \{$", l) and not _JUMP.match(l):
            at = q
        out.append(at)
    return out


def _reaches(L, q, k):
    """line q was run whenever line k is: its block is still open there."""
    ind = len(L[q]) - len(L[q].lstrip())
    return q < k and all(len(l) - len(l.lstrip()) >= ind for l in L[q:k] if l.strip())


def struct_copies(text, least=3, most=16, at="store", early=False):
    """Each run of `least` or more dwords copied from consecutive places to consecutive places, as one structure
    assignment. at: where it stands, 'store' the first store of the run (loads issued early are the scheduler's) or
    'load' the first load. early: before the rules that give an element below a pointer (`e - 1`) a pointer of its own.
    The text unchanged where there is none."""
    L, sizes, k = text.split("\n"), set(), 0
    count = {}
    for l in L:
        for w in re.findall(r"\bt\d+\b", l):
            count[w] = count.get(w, 0) + 1
    every, al, fn, F = _aliases(L), {}, None, _functions(L)
    while k < len(L):
        if fn != F[k]:                            # (a temporary of another function has another value or none)
            fn = F[k]
            al = {v: x for v, x in every.items() if F[x[0]] == fn}
        s0 = _split(L[k])
        if not s0 or _CALLS.search(L[k]) or not (cell(s0[2], al)):
            k += 1
            continue
        ind, loads, pairs, writes, j = s0[0], {}, [], [], k
        while j < len(L) and j < k + 40:
            l = L[j]
            s = _split(l)
            if s and _PTR.match(l) and s[0] == ind:
                j += 1
                continue
            if not s or s[0] != ind or _JUMP.match(l) or _CALLS.search(l):
                break
            d, c = cell(s[1], al), cell(s[2], al)
            c = c if c and c[2] == "int" else None        # (a float moves as one: each field was copied by itself)
            t = s[1].strip()
            if d:
                v = strip(s[2])
                if d[2] == "float":
                    pass
                elif c:
                    pairs.append((d, c, j, j, None))
                elif v in loads:
                    pairs.append((d, loads[v][0], loads[v][1], j, v))
                writes.append((j, d))
            elif re.match(r"^t\d+$", t):
                loads.pop(t, None)
                if c:
                    loads[t] = (c, j)
            j += 1
        got = None
        for d0, c0, *_r in pairs:
            run = []
            while len(run) < most:
                q = 4 * len(run)
                x = next((p for p in pairs if p[0][:2] == (d0[0], d0[1] + q) and p[1][:2] == (c0[0], c0[1] + q)), None)
                if x is None or x[4] and count.get(x[4], 0) > 3 and "%s))->" % x[4] in text:
                    break         # (a member that is an object's pointer has a copy constructor of its own)
                run.append(x)
            if len(run) >= least and (got is None or len(run) > len(got)):
                got = run
        if got and not (early and min(got[0][0][1], got[0][1][1]) < 0) and _ok(L, got, writes, count, al):
            n, d0, c0 = len(got), got[0][0], got[0][1]
            own = {x[2] for x in got} | {x[3] for x in got}
            place = min(x[3] if at == "store" else x[2] for x in got)
            src = _addr_text(*c0[:2])
            for v, (q, b, o) in al.items():       # the source through the pointer it already has
                if v.startswith("il2c_s") and (b, o) == c0[:2] and _reaches(L, q, place) and re.search(r"\b%s\b" % v, L[got[0][2]]):
                    src = v
            dst = _addr_text(*d0[:2])
            for v, (q, b, o) in al.items():       # (an address with a name of its own)
                if v[0] == "t" and _reaches(L, q, place):
                    if (b, o) == d0[:2]:
                        dst = _addr_text(v, 0)
                    elif (b, o) == c0[:2]:
                        src = _addr_text(v, 0)
            most_ = max(own) + 1                    # both pointers must be there already, and not yet stepped to the next
            for b, i in ((d0[0], 3), (c0[0], 2)):
                for q in range(min(own), max(own) + 1):
                    m = _DEF.match(L[q])
                    if m and m.group(2) == b and q not in own:
                        if all(x[i] > q for x in got):
                            place = max(place, q + 1)
                        elif all(x[i] < q for x in got):
                            most_ = min(most_, q)
                        else:
                            most_ = -1
            if place > most_:
                k += 1
                continue
            new = "%s*(il2c_so%d*)%s = *(il2c_so%d*)%s;" % (ind, n, dst, n, src)
            sizes.add(n)
            new = [new] + ["%s%s = (int)(*(int*)%s);" % (ind, x[4], _addr_text(d0[0], d0[1] + 4 * q))
                           for q, x in enumerate(got) if x[4] and count.get(x[4], 0) > 3]
            out, zero = [], []
            for q in range(place, max(own)):      # constants stored among the copy's moves: written before it (00f749d0)
                m = _DEF.match(L[q])
                if q not in own and (m and _FCONST.match(m.group(3)) or _constant_store(L[q], L)):
                    zero.append(q)
            own |= set(zero)
            for q, l in enumerate(L):
                if q == place:
                    out += [L[x] for x in zero] + new
                    k = len(out)
                if q not in own:
                    out.append(l)
            L = out
            every, fn, F = _aliases(L), None, _functions(L)
            k = max(0, k - 1 - (max(own) - min(own)))
            while k < len(L) and L[k] in new:
                k += 1
            continue
        k += 1
    if not sizes:
        return text
    return declare("\n".join(L), sizes)


def _constant_store(l, L):
    """A plain store of a constant (or of a float temporary that holds one) or of a parameter through a pointer."""
    s = _split(l)
    if not s or not re.match(r"^\*\([\w ]+\*\)\(\(char\*\)\((?:\(int\)\()?\w+\)", s[1]):
        return False
    v = re.sub(r"\((?:unsigned )?(?:int|char|short|float|double|bool)\)|[() ]", "", s[2])
    d = [m for m in map(_DEF.match, L) if m and m.group(2) == v]
    return bool(re.match(r"^(?:-?[\d.]+f?|p?a\d+)$", v) or len(d) == 1 and _FCONST.match(d[0].group(3)))


def _whole(c, L):
    """c's offset from the object, where its base is one temporary `X + K` (X a variable that changes)."""
    d = [m for m in map(_DEF.match, L) if m and m.group(2) == c[0]]
    m = re.match(r"^\(int\)\((?:\(int\)\()?\w+\)? \+ \(int\)(\d+)\)$", d[0].group(3)) if len(d) == 1 else None
    return c[1] + (int(m.group(1)) if m else 0)


def _root(L, b, lo):
    """The variable whose value b has: through copies made once, before line lo."""
    for _n in range(8):
        d = [q for q, l in enumerate(L) if _DEF.match(l) and _DEF.match(l).group(2) == b]
        m = re.match(r"^[()]*(?:\((?:int|char\*)\)[()]*)*(t\d+|p?a\d+|self|this)\)*$", _DEF.match(L[d[0]]).group(3)) if len(d) == 1 and d[0] < lo else None
        if not m or any(re.match(r"^ *%s (?:[-+*/|&^%%]|<<|>>)?= " % m.group(1), l) for l in L[d[0] + 1:]):
            break
        b = m.group(1)
    return b


def _ok(L, run, writes, count, al):
    """The dwords' temporaries are the copy's alone, and nothing written between touches what is copied."""
    n, d0, c0 = len(run), run[0][0], run[0][1]
    own = {x[2] for x in run} | {x[3] for x in run}
    lo, hi = min(own), max(own)
    if d0[0] == c0[0] and abs(d0[1] - c0[1]) < 4 * n:
        return False
    if _whole(d0, L) == _whole(c0, L) != 0 and "&" not in d0[0] + c0[0]:     # a copy constructor's members, each by itself
        return False
    if not ("&" in d0[0] and "&" not in c0[0]) and [x[3] for x in run] != sorted(x[3] for x in run) or \
            not ("&" in d0[0] and "&" not in c0[0]) and [x[2] for x in run if x[4]] != sorted(x[2] for x in run if x[4]):
        return False      # cl splits a copy in ascending order (into the frame it has taken any order: 00d30fb0)
    again = {t for *_x, t in run if t and count.get(t, 0) != 3}
    if len(again) > 1 or any(sum(1 for l in L if re.match(r"^ *%s = " % t, l)) > 1 for t in again):
        return False
    for d, c, a, b, t in run:              # (one that is used again is read back from the copy)
        if t and count.get(t, 0) != 3 and ("&" in d0[0] or any(
                re.search(r"\b%s\b" % t, L[q]) for q in range(lo, hi + 1) if q not in own)):
            return False
    ds, cs = (d0[1], d0[1] + 4 * n), (c0[1], c0[1] + 4 * n)
    known = {_root(L, d0[0], lo), _root(L, c0[0], lo)}
    for j, w in writes:
        if j in own or not lo <= j <= hi:
            continue
        if "&" not in w[0] and _root(L, w[0], lo) not in known:
            return False      # (through a pointer that may point into the source: c2 kept the source's order there)
        if any(w[0] == b and w[1] < e and f < w[1] + 8 for b, (f, e) in ((d0[0], ds), (c0[0], cs))):
            return False
    for q in range(lo, hi + 1):
        s = _split(L[q])
        if q not in own:
            c = cell(s[2], al)
            if c and c[0] == d0[0] and ds[0] <= c[1] < ds[1]:
                return False
    return True


def declare(text, sizes):
    """The stand-in structures of `sizes` dwords, before the first declaration that is no #include."""
    sizes = [n for n in sorted(sizes) if "struct il2c_so%d " % n not in text]
    i = 0
    for m in re.finditer(r"(?m)^#include [^\n]*\n", text):
        i = m.end()
    head = "".join("struct il2c_so%d { %s };\n" % (n, " ".join("int m%d;" % q for q in range(n))) for n in sizes)
    return text[:i] + head + text[i:]


def drop_decls(text):
    """Without the declarations of temporaries that nothing names any more."""
    text = re.sub(r"(?m)^ +char\* (op\d+) = [^;\n]*;\n", lambda m: m.group(0) if len(re.findall(r"\b%s\b" % m.group(1), text)) > 1 else "", text)
    n = {}
    for w in re.findall(r"\bt\d+\b", text):
        n[w] = n.get(w, 0) + 1
    return re.sub(r"(?m)^ +(?:unsigned )?(?:int|float|short|char) (t\d+);\n", lambda m: m.group(0) if n[m.group(1)] > 1 else "", text)


def forms(text, lf=None):
    """The rules of this file on a finished first form."""
    for fn in (struct_copies, constant_members, params_stored, built_values, member_address, in_condition, member_object,
               released, appended, bit_test):
        text = drop_decls(fn(text) or text)
    return read_again(first_of(wrapped(constants_before(plain_source(text), lf), lf)), lf)


# --- objects of the frame (il2c_lift.frame_objects, on the body as lift2il's IL gives it: one local per slot) ---

_SLOT = re.compile(r"^\(*(?:\*\((int|float|unsigned int)\*\)&\(?)?v_l(\d+)\)*$")
_LOCAL = re.compile(r"^    ([\w ]+?) v_l(\d+);$")
_COPY = re.compile(r"\bmemcpy\(\(void\*\)\((t\d+)\), \(const void\*\)\(([^,;]*)\), \(unsigned int\)\(\(int\)(\d+)\)\);")
_WIDE = {"char": 1, "bool": 1, "short": 2, "int": 4, "float": 4, "double": 8, "__int64": 8}


def frame_joins(body, lf):
    """Slots that are parts of one object -> lf.aggregates (il2c_lift.fold_aggregates declares each as one array). cl
    packs the objects of a frame, not their members: an object in pieces gets a smaller frame, and a piece nothing
    reads is a dead store.

    filled  the target of a memcpy that nothing reads afterwards is a member of the object below it whose address a
            callee gets (`xform.mat = m; p->SetTransform(&xform)`)
    copied  dwords next to each other copied to dwords next to each other: a structure (`mPos = Vector3(x, y, z)`)
    mapped  slots copied to, or handed over with, the fields of one pointer at the same distances (`p->a = v.a;
            p->b.Assign(&v.b); p->c = v.c`): the pointer's structure, on the frame"""
    L = body.split("\n")
    decl = {}
    for l in L:
        m = _LOCAL.match(l)
        if m:
            decl[int(m.group(2))] = _WIDE.get(m.group(1).split()[-1], 0)
    if not decl:
        return
    code = [l for l in L if not _LOCAL.match(l) and not re.match(r"^ +[\w ]+?\*? t\d+;$", l)]
    text = "\n".join(code)
    defs, uses = {}, {}
    for q, l in enumerate(code):
        for w in re.findall(r"\bt\d+\b", l):
            uses.setdefault(w, []).append(q)
        m = _DEF.match(l)
        if m:
            defs.setdefault(m.group(2), []).append(m.group(3))
    at = {t: int(m.group(1)) for t, v in defs.items() if len(v) == 1
          for m in [re.match(r"^(?:\(int\))*\(*(?:\(int\))*&v_l(\d+)\)*$", v[0])] if m}          # t = &v_lN
    taken = {}
    for t, n in at.items():
        taken.setdefault(n, []).append(t)
    direct = {int(n) for n in re.findall(r"(?<!\*\))(?<!\w)&v_l(\d+)\b", re.sub(r"(?m)^ *t\d+ = \(int\)\(\(int\)&v_l\d+\);$", "", text))}
    into = {}                                     # slot -> bytes, for the ones that are only a memcpy's target
    for m in _COPY.finditer(text):
        n = at.get(m.group(1))
        if n is not None and len(uses[m.group(1)]) == 2:
            into.setdefault(n, []).append((m.group(1), int(m.group(3))))
    only = {n: max(k for _t, k in v) for n, v in into.items()
            if {t for t, _k in v} == set(taken[n]) and n not in direct and len(re.findall(r"\bv_l%d\b" % n, text)) == len(v)}
    escapes = {n for n in set(taken) | direct if n not in only}
    new = set()
    for n, size in only.items():
        below = [N for N in escapes if N > n]
        if below:
            N = min(below)
            if size <= n and all(not (n - size < M < n and M in escapes) for M in decl):
                new.add((-N, N - n + size))
    new |= _copied(code, decl, escapes)
    new |= _mapped(code, decl, at, escapes)
    for off, n in new:
        if any(o <= off and off + n <= o + k for o, k in lf.aggregates):
            continue
        if any(o < off < o + k < off + n or off < o < off + n < o + k for o, k in lf.aggregates):
            continue
        for x in [x for x in lf.aggregates if off <= x[0] and x[0] + x[1] <= off + n]:
            lf.aggregates.discard(x)
        lf.aggregates.add((off, n))


def _slot(e, decl):
    m = _SLOT.match(strip(e))
    return int(m.group(2)) if m and decl.get(int(m.group(2))) == 4 else None


def _copied(code, decl, escapes):
    out, k = set(), 0
    while k < len(code):
        ind = re.match(r"^ *", code[k]).group(0)
        loads, pairs, j = {}, [], k
        while j < len(code) and j < k + 40:
            s = _split(code[j])
            if not s or s[0] != ind or _JUMP.match(code[j]) or _CALLS.search(code[j]):
                break
            t, v = s[1].strip(), strip(s[2])
            c = _slot(s[2], decl)
            d = cell(s[1])
            if re.match(r"^t\d+$", t):
                loads[t] = c if c is not None and not re.search(r"^\(float\)", s[2]) else None
            elif d and d[2] == "int":
                x = c if c is not None else loads.get(v)
                if x is not None:
                    pairs.append((d[0], d[1], x))
            j += 1
        for b, o, n in pairs:
            run = 1
            while (b, o + 4 * run, n - 4 * run) in pairs:
                run += 1
            if run >= 3 and (b, o - 4, n + 4) not in pairs and not any(n - 4 * run < e <= n for e in escapes):
                out.add((-n, 4 * run))
        k = max(j, k + 1)
    return out


def _mapped(code, decl, at, escapes):
    got, val, base = {}, {}, {}
    for l in code:
        s = _split(l)
        if s and re.match(r"^t\d+$", s[1].strip()):
            t = s[1].strip()
            val.pop(t, None)
            base.pop(t, None)
            n = _slot(s[2], decl)
            if n is not None:
                val[t] = n
            a = addr(s[2])
            if a and a[1] and a[0][0] == "t":
                base[t] = a
            continue
        if s:
            d, v = cell(s[1]), strip(s[2])
            n = val.get(v, _slot(s[2], decl))
            if d and d[0][0] == "t" and n is not None:
                got.setdefault((d[0], n + d[1]), set()).add(n)
        m = re.match(r"^ *\(\(C_\w+\*\)\((t\d+)\)\)->FUN_\w+\(\(unsigned int\)\((t\d+)\)\);$", l)
        if m and m.group(1) in base and m.group(2) in at:
            b, o = base[m.group(1)]
            got.setdefault((b, at[m.group(2)] + o), set()).add(at[m.group(2)])
    out = set()
    for (b, N), ns in got.items():
        if len(ns) >= 3 and N in ns and ns & escapes:
            out.add((-N, N - min(ns) + 4))
    return out


# --- an object of constants ---

_CONST = re.compile(r"^(?:\(int\))*\(*(?:\(int\))*(g_[0-9a-f]{8}|-?\d+|&FUN_[0-9a-f]{8})\)*$")


def constant_members(text):
    """`v[6] = c; v[7] = c; v[12] = c; v[8] = d; v[14] = d;` where c and d are two constants made for these stores: the
    scheduler put the stores of one register together; the source names each constant at its member, in order."""
    L, k, changed = text.split("\n"), 0, False
    count = {}
    for l in L:
        for w in re.findall(r"\bt\d+\b", l):
            count[w] = count.get(w, 0) + 1
    while k < len(L):
        ind = re.match(r"^ *", L[k]).group(0)
        val, st, j = {}, [], k
        while j < len(L):
            s = _split(L[j])
            if not s or s[0] != ind or _JUMP.match(L[j]) or _CALLS.search(L[j]):
                break
            t, d = s[1].strip(), cell(s[1])
            m = _CONST.match(s[2].strip())
            if re.match(r"^t\d+$", t):
                val.pop(t, None)
                if m:
                    val[t] = (m.group(1), j)
                elif st:
                    break
            elif d and d[0].startswith("&v_l") and strip(s[2]) in val and (not st or st[0][1][0] == d[0]):
                st.append((j, d, strip(s[2])))
            else:
                break
            j += 1
        used = {}
        for _q, _d, v in st:
            used[v] = used.get(v, 0) + 1
        if len(used) >= 2 and min(used.values()) >= 2 and len({d[:2] for _q, d, _v in st}) == len(st) and \
                all(count[v] == n + 2 for v, n in used.items()) and \
                [d[1] for _q, d, _v in st] != sorted(d[1] for _q, d, _v in st):
            new = []
            for q, d, v in sorted(st, key=lambda x: x[1][1]):
                c = val[v][0]
                new.append(L[q][:L[q].index(" = ") + 3] + "(int)(%s);" % ("(int)" + c if not c[-1].isdigit() or c[0] in "g&" else c))
            drop = {q for q, _d, _v in st} | {val[v][1] for v in used}
            at = st[0][0]
            L = [x for q, l in enumerate(L) for x in ((new if q == at else []) + ([] if q in drop else [l]))]
            changed = True
        k = max(j, k + 1)
    return drop_decls("\n".join(L)) if changed else text


# --- the frame's own order ---

def frame_order(body, lf, top=0):
    """Slots joined until the frame is one cl would have laid out -> lf.aggregates. A frame of up to 128 bytes without
    a security cookie keeps its objects in the order they were visited, and that is by size, the smallest next to esp
    (docs/c2/slots.md, rules 2, 3 and 7). So a small slot above a larger object is no object of its own: it is a part
    of the one below or the one above. The fewest joins that leave the sizes in order are taken, when there is one such
    way, and each joined object holds a slot whose address leaves."""
    pro = sorted(getattr(lf, "pro", ()))
    sub = next((x for x in pro if lf.ins[x].mnemonic == "sub"), None)
    m = re.match(r"^esp, (?:0x)?([0-9a-f]+)$", lf.ins[sub].op_str) if sub is not None else None
    if not m or int(m.group(1), 16) > 128 or getattr(lf, "eh", None) or "__security" in body:
        return
    decl = {}
    for l in body.split("\n"):
        q = _LOCAL.match(l)
        if q:
            decl[int(q.group(2))] = _WIDE.get(q.group(1).split()[-1], 0)
    if any(w in (0, 1, 2) or N % 4 for N, w in decl.items()) or "__m128" in body:
        return
    named = set(decl) | {-o for o in lf.frame_offsets() if o < 0}
    esc = {int(n) for n in re.findall(r"(?<!\*\))&v_l(\d+)\b", body)}
    agg = {-o: n for o, n in lf.aggregates}
    items, end = [], None                          # (slot, size, address taken), from esp up
    for N in sorted(named, reverse=True):
        if N <= top or end is not None and N > end:
            continue
        n = agg.get(N, decl.get(N, 4))
        end = N - n
        items.append([N, n, N in esc or N in agg])
    for q, it in enumerate(items):                 # an object reaches to the next one
        nxt = items[q + 1][0] if q + 1 < len(items) else top
        if it[0] - it[1] < nxt:
            return
        if it[2]:
            it[1] = it[0] - nxt
    if all(a[1] <= b[1] for a, b in zip(items, items[1:])) or len(items) > 14:
        return
    best, k = [], len(items)
    for cuts in range(1 << (k - 1)):               # bit q: a border between items q and q + 1
        groups, cur = [], [items[0]]
        for q in range(1, k):
            if cuts >> (q - 1) & 1:
                groups.append(cur)
                cur = []
            cur.append(items[q])
        groups.append(cur)
        sz = [g[-1][1] + g[0][0] - g[-1][0] for g in groups]
        if all(a <= b for a, b in zip(sz, sz[1:])) and all(len(g) == 1 or any(x[2] for x in g) for g in groups):
            j = k - len(groups)
            if best and best[0][0] < j:
                continue
            if best and best[0][0] > j:
                best = []
            best.append((j, [(-g[0][0], s) for g, s in zip(groups, sz) if len(g) > 1]))
    if len(best) != 1:
        return
    for off, n in best[0][1]:
        for x in [x for x in lf.aggregates if off <= x[0] < off + n]:
            lf.aggregates.discard(x)
        lf.aggregates.add((off, n // 4 * 4))


_THROUGH = re.compile(r"^ *\*\((?:unsigned )?\w+\*\)\(\(char\*\)[^;=]* [-+|&]?= [^;]*;$")
_PLAIN = re.compile(r"^ *t\d+ = [^;*]*;$")


def stored_before(L, q, ind):
    """The last statement at or before line q that does more than set a temporary from others stores through a
    pointer."""
    while q >= 0 and len(L[q]) - len(L[q].lstrip()) == ind:
        if _THROUGH.match(L[q]):
            return "&v_l" not in L[q].split(" = ")[0]
        if not _PLAIN.match(L[q]) or _CALLS.search(L[q]) or re.search(r"\w\(\w", re.sub(r"\((?:unsigned )?\w+\)", "", L[q])):
            return False
        q -= 1
    return False


# --- inline functions around calls ---

_CALLST = re.compile(r"^( +)((?:t\d+ = \((?:int|unsigned int|float|bool|unsigned char)\)|return \(int\)|))"
                     r"(?:\(\((C_\w+)\*\)\((.*?)\)\)->)?(FUN_([0-9a-f]{8}))\((.*)\);$")
_ARGTY = re.compile(r"^\((unsigned int|int|float|unsigned char|unsigned short|bool|short|char)\)")


def split_args(s):
    """The arguments of a call's text."""
    out, d, at = [], 0, 0
    for k, ch in enumerate(s):
        d += (ch in "([") - (ch in ")]")
        if ch == "," and not d:
            out.append(s[at:k].strip())
            at = k + 1
    return out + ([s[at:].strip()] if s[at:].strip() else [])


def _before_code(L, new):
    """new, put before the first function or lifted struct with code that follows the declarations of what new calls.
    None: no such place."""
    d, need = 0, set(re.findall(r"\bFUN_\w+", "\n".join(new)))
    for k, l in enumerate(L):
        if need:
            need -= set(re.findall(r"\bFUN_\w+", l))
        elif not d and (re.match(r"^struct il2c_m\d", l) or not l.startswith("struct") and
                        re.match(r"^\w.*\)(?: const)?(?: \{)?$", l)):
            return L[:k] + new + L[k:]
        if l.startswith('extern "C" {') and not l.rstrip().endswith("}"):
            continue
        d = max(0, d + l.count("{") - l.count("}"))
    return None


def _early_args(ins):
    """{callee: [bool per direct call]}: True where a stack parameter was loaded into a scratch register for a push
    that is not the first, before the first push, and no load comes between the pushes. A call written with its
    arguments in place loads each one at its push (right to left); an inline function's arguments are all evaluated
    first."""
    import capstone.x86 as X
    res = {}
    for k, i in enumerate(ins):
        if i.mnemonic != "call" or i.operands[0].type != X.X86_OP_IMM:
            continue
        q, pushes, loads = k - 1, [], []
        while q >= 0 and not ins[q].mnemonic.startswith(("call", "j", "ret")):
            j = ins[q]
            if j.mnemonic == "push":
                pushes.append(q)
            elif j.mnemonic == "mov" and j.operands[0].type == X.X86_OP_REG and j.operands[1].type == X.X86_OP_MEM:
                loads.append(q)
            q -= 1
        ok = far = False
        if len(pushes) > 1 and all(ins[p].operands[0].type != X.X86_OP_MEM for p in pushes):
            first = min(pushes)
            for q in loads:
                r, mem = ins[q].op_str.split(", ", 1)
                p = max([p for p in pushes if ins[p].op_str == r], default=-1)
                if p > first > q and r in ("eax", "ecx", "edx") and "[esp" in mem and not any(
                        ins[x].op_str.split(",")[0] == r and ins[x].mnemonic not in ("push", "cmp", "test")
                        for x in range(q + 1, p)):
                    ok = True
                far = far or "[esp" not in mem and any(ins[p].op_str == r for p in pushes)
            ok = ok and far and all(q < first for q in loads)
        res.setdefault(i.operands[0].imm & 0xFFFFFFFF, []).append(ok)
    return res


def wrapped(text, lf):
    """A call whose arguments were all evaluated before the first push goes through an inline function with the same
    parameters (std::uninitialized_copy's shape: Spore 00b47600)."""
    if lf is None or "FUN_" not in text:
        return text
    early, L, seen, made = _early_args(lf.ins), text.split("\n"), {}, {}
    if not any(any(v) for v in early.values()):
        return text
    for k, l in enumerate(L):
        m = _CALLST.match(l)
        if not m:
            continue
        ind, pre, cls, obj, fn, va, args = m.groups()
        hits, args = early.get(int(va, 16)), split_args(args)
        if not hits:
            continue
        n = seen[va] = seen.get(va, 0) + 1
        same = len(hits) == len(re.findall(r"(?m)^ .*\b%s\(" % fn, text))
        types = [_ARGTY.match(a) for a in args]
        if not (all(hits) or same and hits[n - 1]) or len(args) < 2 or not any("*(" in a for a in args[:-1]) or \
                not all(types):
            continue
        ret = re.search(r"\(([\w ]+)\)$", pre)
        name = "il2c_w%d_%s%s" % (len(args), va, "" if ret else "v")
        ps = ["%s b%d" % (t.group(1), q) for q, t in enumerate(types)]
        call = "%s(%s);" % (fn, ", ".join("b%d" % q for q in range(len(args))))
        if cls:
            ps, args, call = ["int s"] + ps, ["(int)(%s)" % obj] + args, "((%s*)s)->%s" % (cls, call)
        made[name] = "static __forceinline %s %s(%s) { %s%s }" % (
            ret.group(1) if ret else "void", name, ", ".join(ps), "return (%s)" % ret.group(1) if ret else "", call)
        L[k] = "%s%s%s(%s);" % (ind, pre, name, ", ".join(args))
    L = _before_code(L, list(made.values())) if made else None
    return "\n".join(L) if L else text


_FIRSTOF = re.compile(r"(?m)^( *)(t\d+) = \(int\)\(\((C_\w+)\*\)\((.*)\)\)->(FUN_\w+)\((.*)\);\n"
                      r"\1if \(\2 == \(int\)0\) \{\n"
                      r"\1    \2 = \(int\)\(\(\3\*\)\((.*)\)\)->\5\(\6\);\n\1\}$")


def first_of(text):
    """x = a->F(k); if (x == 0) x = b->F(k);  ->  an inline function that returns the first answer that is not 0: its two
    returns join behind both calls, each value in its own register (Spore 005dcf90)."""
    made = {}

    def new(m):
        ind, x, cls, a, fn, args, b = m.groups()
        types = [_ARGTY.match(p) for p in split_args(args)]
        if not types or not all(types):
            return m.group(0)
        name, bs = "il2c_first_" + fn[4:], ", ".join("b%d" % q for q in range(len(types)))
        made[name] = "static __forceinline int %s(int s, int s2, %s) { if (int w = (int)((%s*)s)->%s(%s)) return w; " \
                     "return (int)((%s*)s2)->%s(%s); }" % (
                         name, ", ".join("%s b%d" % (t.group(1), q) for q, t in enumerate(types)), cls, fn, bs, cls, fn, bs)
        return "%s%s = %s((int)(%s), (int)(%s), %s);" % (ind, x, name, a, b, args)
    out = _FIRSTOF.sub(new, text)
    L = _before_code(out.split("\n"), list(made.values())) if made else None
    return "\n".join(L) if L else text


_PDEF = re.compile(r"^( *)(t\d+) = \([\w ]+\)\(\([\w ]+\)\(p?a\d+\)\);$")
_PSTORE = re.compile(r"^( *)\*\([\w ]+\*\)\(\(char\*\)\((\w+)\) \+ (\d+)\) = \([\w ]+\)\((t\d+)\);$")


def params_stored(text):
    """Parameters read together, then stored together into members in descending order: the scheduler's; the source
    stores each member in order (Spore 0081a350)."""
    L, k, done = text.split("\n"), 0, False
    while k < len(L):
        defs, q = {}, k
        while q < len(L) and _PDEF.match(L[q]):
            defs[_PDEF.match(L[q]).group(2)] = L[q]
            q += 1
        st = []
        while q < len(L) and len(st) < len(defs) and _PSTORE.match(L[q]):
            st.append(_PSTORE.match(L[q]))
            q += 1
        off = [int(s.group(3)) for s in st]
        if len(defs) > 1 and {s.group(4) for s in st} == set(defs) and len({s.group(2) for s in st}) == 1 and \
                off != sorted(off) and all(len(re.findall(r"\b%s\b" % t, text)) == 3 for t in defs):
            L[k:q] = [x for s in sorted(st, key=lambda s: int(s.group(3))) for x in (defs[s.group(4)], s.group(0))]
            done = True
        k = max(q, k + 1)
    return "\n".join(L) if done else text


_FSLOT = r"(?:v_l\d+(?:\[\d+\])?|\(\*\(float\*\)&v_l\d+(?:\[\d+\])?\))"
_FSET = re.compile(r"^( *)(%s) = ([^;=]*);$" % _FSLOT)
_FGET = re.compile(r"^\(*(?:\(int\)\(*)?\*\(int\*\)&(v_l\d+(?:\[\d+\])?)\)*$")
_FCONST = re.compile(r"^(?:\(float\))?\(*-?[\d.]+(?:e[-+]?\d+)?f?\)*$")


def _moved(L, at, value, k, own):
    """The value line `at` puts into a slot is another one, or not there yet, when it is read at line k."""
    names, mem = _words(value), "*(" in value
    for q in range(min(at, k), max(at, k)):
        if q == at or q in own and not re.match(r"^ *t\d+ = ", L[q]):
            if q in own and q != at and mem and not _FSET.match(L[q]):
                return True                       # (a member's store, then the load of the next value)
            continue
        s = _split(L[q])
        if not s or s[1].strip() in names or mem and "*(" in s[1]:
            return True
    return False


def as_fields(text):
    """The structure assignments struct_copies wrote, a member at a time again: the source may have had that."""
    def new(m):
        ind, n, d, s = m.group(1), int(m.group(2)), m.group(3), m.group(4)
        return "\n".join("%s*(int*)((char*)(%s) + %d) = *(int*)((char*)(%s) + %d);" % (ind, d, 4 * q, s, 4 * q) for q in range(n))
    return re.sub(r"(?m)^( *)\*\(il2c_so(\d+)\*\)([^;=\n]+) = \*\(il2c_so\2\*\)([^;=\n]+);$", new, text)


def built_values(text):
    """Three (or 2, 4) floats put into slots of the frame of their own, then copied as dwords to consecutive members: a
    small structure made by its constructor and assigned, `p->mPos = V3(0, 0, 0)` (Spore 00a3c5a0, 006f69c0)."""
    L, k, sizes = text.split("\n"), 0, set()

    arrays = set(re.findall(r"(?m)^ +\w+ (v_l\d+)\[\d+\];$", text))

    def slot(s):
        return s + "[0]" if s in arrays else s

    def uses(s):
        n = len(re.findall(r"\b" + re.escape(s) + r"(?![\w\[])", "\n".join(L)))
        return n + (len(re.findall(r"\b%s(?![\w\[])" % s[:-3], "\n".join(L))) if s.endswith("[0]") else 0)
    while k < len(L):
        s, al = _split(L[k]), _aliases(L)
        d = cell(s[1], al) if s else None
        if not d or "&" in d[0]:
            k += 1
            continue
        ind, sets, gets, at, q = s[0], {}, {}, {}, k
        while q >= 0 and _split(L[q]) and _split(L[q])[0] == ind:       # the straight run around the first store
            q -= 1
        lo = q + 1
        q = k
        while q < len(L) and _split(L[q]) and _split(L[q])[0] == ind and not _CALLS.search(L[q]):
            q += 1
        for j in range(lo, q):
            m = _FSET.match(L[j])
            i_, a, b = _split(L[j])
            c, g = cell(a, al), _FGET.match(strip(b))
            if m:
                x = slot(re.search(r"v_l\d+(?:\[\d+\])?", m.group(2)).group(0))
                sets[x] = (j, m.group(3), x)
            elif re.match(r"^t\d+$", a.strip()) and g:
                gets[a.strip()] = (j, sets.get(slot(g.group(1))))
            elif c and j >= k:
                v = strip(b)
                x = (None, sets.get(slot(g.group(1)))) if g else gets.get(v)
                if x and x[1] and c[0] == d[0]:                         # (member's offset: store, dword read, slot set)
                    at.setdefault(c[1], (j, x[0], x[1]))
        run = []
        while d[1] + 4 * len(run) in at:
            run.append(at[d[1] + 4 * len(run)])
        run = run[:4 if len(run) == 4 else 3]
        n = len(run)
        slots = [x[2] for x in run]
        if any(_moved(L, x[0], x[1], k, {y for r in run for y in (r[0], r[1], r[2][0])}) for x in slots):
            k += 1                                # (a member's value is not there yet at the first store)
            continue
        if n < 2 or len({x[2] for x in slots}) < n or any(
                uses(x[2]) - ("[" not in x[2]) != 2 * sum(1 for l in L if _FSET.match(l) and slot(
                    re.search(r"v_l\d+(?:\[\d+\])?", _FSET.match(l).group(2)).group(0)) == x[2]) for x in slots) or any(
                x[1] is not None and len(re.findall(r"\b%s\b" % _split(L[x[1]])[1].strip(), text)) != 3 for x in run) or \
                [x[0] for x in run] != sorted(x[0] for x in run):
            k += 1
            continue
        vals = []
        for x in slots:
            v = x[1].strip()
            c = [l for l in L if re.match(r"^ *%s = " % re.escape(v), l)] if re.match(r"^t\d+$", v) else []
            c = _split(c[0])[2] if len(c) == 1 and _split(c[0]) else ""
            vals.append(c if _FCONST.match(c) else v)
        drop = {x[0] for x in run} | {x[1] for x in run} | {x[0] for x in slots}
        new = "%s*(il2c_fv%d*)%s = il2c_fv%d(%s);" % (ind, n, _addr_text(d[0], d[1]), n, ", ".join(vals))
        sizes.add(n)
        put = k - sum(1 for q in drop if q is not None and q < k)
        L = [new if q == k else l for q, l in enumerate(L) if q == k or q not in drop]
        k = put + 1
    if not sizes:
        return text
    out, i = "\n".join(L), 0
    for v in set(re.findall(r"(?m)^ +float (v_l\d+);$", out)):
        if len(re.findall(r"\b%s\b" % v, out)) == 1:
            out = re.sub(r"(?m)^ +float %s;\n" % v, "", out)
    for v in set(re.findall(r"(?m)^ +\w+ (v_l\d+)\[\d+\];$", out)):
        if len(re.findall(r"\b%s\b" % v, out)) == 1:
            out = re.sub(r"(?m)^ +\w+ %s\[\d+\];\n" % v, "", out)
    for m in re.finditer(r"(?m)^#include [^\n]*\n", out):
        i = m.end()
    xs = "xyzw"
    return drop_decls(_unused_constants(out[:i] + "".join(
        "struct il2c_fv%d { float %s; __forceinline il2c_fv%d(%s) { %s } };\n" % (
            n, ", ".join(xs[:n]), n, ", ".join("float " + c + "_" for c in xs[:n]), " ".join("%s = %s_;" % (c, c) for c in xs[:n]))
        for n in sorted(sizes) if "struct il2c_fv%d " % n not in out) + out[i:]))


def _unused_constants(text):
    """Without `tN = constant;` nothing reads."""
    for m in list(re.finditer(r"(?m)^ +(t\d+) = ([^;=]*);\n", text)):
        if _FCONST.match(m.group(2)) and len(re.findall(r"\b%s\b" % m.group(1), text)) == 2:
            text = text.replace(m.group(0), "", 1)
    return text


# --- values written where they are used ---

def _count(name, text):
    return len(re.findall(r"\b%s\b" % name, text))


def member_address(text):
    """The address of a member that is stored to by itself and also handed to a call: `&this->m` at each use, no pointer
    of its own (c2 makes the common one)."""
    for m in list(re.finditer(r"(?m)^ *(t\d+) = \(int\)\(\(int\)\((self|this)\) \+ \(int\)(\d+)\);\n", text)):
        x = m.group(1)
        if len(re.findall(r"(?m)^ *%s = " % x, text)) != 1 or _count(x, text) < 4 or not re.search(
                r"(?m)^ *\*\([\w ]+\*\)\(\(char\*\)\(%s\)\) = " % x, text) or not re.search(r"\(int\)\(%s\)[,)]" % x, text):
            continue
        text = re.sub(r"\b%s\b" % x, "((int)(%s) + (int)%s)" % m.group(2, 3), re.sub(
            r"(?m)^ +int %s;\n" % x, "", text.replace(m.group(0), "", 1)))
    return text


def own_methods(text, on=True):
    """What class_forms.methods made, or None where a member function with a loop is handed the object its own object
    lies in (`((M*)(p + 144))->f(p, ..)`): that loop is the caller's, it works on both (Spore 00690f60, 00d194c0)."""
    if not text or not on:
        return text
    for m in re.finditer(r"(?ms)^struct (il2c_m\d+_\w+) \{\n +__forceinline [^\n]*\{\n(.*?)^\};", text):
        if not re.search(r"\b(?:do|while|for)\b", m.group(2)):
            continue
        for c in re.finditer(r"\(\(%s\*\)(.*)\)->f\((.*)\);" % m.group(1), text):
            args = {re.sub(r"^\(int\)\((\w+)\)$", r"\1", a) for a in split_args(c.group(2))}
            base = re.match(r"^\(*(?:\(int\)\(*)*(\w+)\)* \+ ", c.group(1))
            if "self" in args or base and re.match(r"^t\d+$", base.group(1)) and base.group(1) in args:
                return None
    return text


def in_condition(text):
    """x = a->F(); if ((unsigned char)(x) != 0)  ->  if (a->F()): a bool's test is the call's own."""
    for m in list(re.finditer(r"(?m)^( *)(t\d+) = (\(int\)[^\n]*->[^\n]*);\n"
                              r"\1if \(\(unsigned char\)\(\2\) != \(unsigned char\)0\) \{\n", text)):
        if _count(m.group(2), text) == 3:
            text = text.replace(m.group(0), "%sif ((unsigned char)(%s) != (unsigned char)0) {\n" % m.group(1, 3), 1)
    # (the same inside a condition: `a && (x = p->F(), (unsigned char)(x) != 0)`)
    for m in list(re.finditer(r"[(,] ?((t\d+) = (\(int\)[^;{}\n]*?->\w+\([^;{}\n]*\)), \(unsigned char\)\(\2\) != )", text)):
        if _count(m.group(2), text) == 3 and _closed(m.group(3)):
            text = text.replace(m.group(1), "(unsigned char)(%s) != " % m.group(3), 1)
    return text


def _closed(e):
    """Is e one expression: every parenthesis closed that it opens, no other, and no comma outside them?"""
    d = 0
    for ch in e:
        d += (ch == "(") - (ch == ")")
        if d < 0 or ch == "," and not d:
            return False
    return d == 0


def member_object(text):
    """x = this + K; ((C*)(x))->F()  ->  ((C*)(this + K))->F()"""
    for m in list(re.finditer(r"(?m)^( *)(t\d+) = \(int\)\((\(int\)\(\w+\) \+ \(int\)\d+)\);\n"
                              r"(\1(?:t\d+ = \(int\))?\(\(C_\w+\*\))\(\2\)\)->", text)):
        if _count(m.group(2), text) == 3:
            text = text.replace(m.group(0), "%s(((int)(%s))))->" % m.group(4, 3), 1)
    return text


def released(text):
    """if (p) { slot = 0; p->Release(); } of a smart pointer: the object through a pointer made before the slot is
    cleared (`T* old = m; m = 0; old->Release();`)."""
    n = [0]

    def new(m):
        ind, x, inner, slot, z, cls = m.groups()
        n[0] += 1
        return "%sif (%s != (int)0) {\n%s%s* rl%d = (%s*)(%s);\n%s%s = %s;\n%srl%d->" % (
            ind, x, inner, cls, n[0], cls, x, inner, slot, z, inner, n[0])
    return re.sub(r"(?m)^( *)if \((t\d+) != \(int\)\(?0\)?\) \{\n( *)([^\n]*(?:v_l\d+|\brp\d+\.p)\)*) = ([^\n;]*0\)*);\n"
                  r"\3\(\((il2c_vc\d+)\*\)\(\2\)\)->", new, text)


def read_again(text, lf):
    """A float that is tested and then stored into an array of the frame, whose neighbour comes from the next member:
    the array is filled through a pointer (`V2(const float* p) { x = p[0]; y = p[1]; }`), which reads the tested value
    again. c2 keeps the two values apart: `movaps xmm0, xmm1; movss [esp+N], xmm0` (Spore 00f749d0)."""
    ins = lf.ins if lf is not None else ()
    if not any(a.mnemonic == "movaps" and any(b.mnemonic == "movss" and b.op_str.startswith("dword ptr [esp") and
                                              b.op_str.endswith(a.op_str.split(",")[0]) for b in ins[k + 1:k + 4])
               for k, a in enumerate(ins)):
        return text
    n = [0]
    ld = r"\*\(float\*\)(?:\(\(char\*\)\((\w+)\)(?: \+ (\d+))?\))"

    def new(m):
        ind, arr, x, y, base, off = m.groups()
        d = [q for q in re.finditer(r"(?m)^ *%s = %s;$" % (x, ld), text)]
        if len(d) != 1 or d[0].group(1) != base or int(off or 0) != int(d[0].group(2) or 0) + 4 or \
                not re.search(r"if \([^\n]*\b%s\b" % x, text) or len(re.findall(r"(?m)^ *%s = " % base, text)) > 1:
            return m.group(0)
        n[0] += 1
        return "%sconst float* rf%d = (const float*)((char*)(%s) + %s);\n%s(*(float*)&%s[0]) = rf%d[0];\n%s%s = rf%d[1];\n" \
               "%s(*(float*)&%s[1]) = %s;\n" % (ind, n[0], base, d[0].group(2) or 0, ind, arr, n[0], ind, y, n[0], ind, arr, y)
    return re.sub(r"(?m)^( *)\(\*\(float\*\)&(v_l\d+)\[0\]\) = (t\d+);\n\1(t\d+) = " + ld +
                  r";\n\1\(\*\(float\*\)&\2\[1\]\) = \4;\n", new, text)


# --- two small shapes ---

def appended(text):
    """A node put at the end of a list, `n->prev = h->prev; n->next = h; h->prev = n; n->prev->next = n`: each member
    written from the list itself. Lifted, h->prev is a temporary read before, the last store goes through a temporary
    read back (Spore 00690f60)."""
    L, done = text.split("\n"), False
    for k in range(len(L) - 1):
        m, last = _DEF.match(L[k]), _split(L[k + 1])
        c = cell(m.group(3)) if m else None
        d = cell(last[1]) if c and last else None
        if not d or c[1] != 4 or d[:2] != (m.group(2), 0) or strip(last[2]) != c[0]:
            continue
        node, at, val, q = c[0], {}, {}, k - 1
        while q >= 0 and k - q < 8 and _split(L[q]) and _split(L[q])[0] == m.group(1):
            _i, a, b = _split(L[q])
            if cell(a):
                at.setdefault(cell(a)[:2], (q, strip(b)))
            else:
                val.setdefault(a.strip(), (q, b))
            q -= 1
        head = at.get((node, 0), (0, ""))[1]
        prev = at.get((node, 4), (0, ""))[1]
        if prev not in val or at.get((head, 4), (0, ""))[1] != node or len(re.findall(r"\b%s\b" % prev, text)) != 3 or \
                len(re.findall(r"\b%s\b" % m.group(2), text)) != 3 or not at[(node, 0)][0] < at[(node, 4)][0] < at[(head, 4)][0]:
            continue
        ind = m.group(1)
        L[at[(node, 0)][0]] = "%s*(int*)%s = *(int*)%s;" % (ind, _addr_text(node, 4), _addr_text(head, 4))
        L[at[(node, 4)][0]] = "%s*(int*)%s = (int)(%s);" % (ind, _addr_text(node, 0), head)
        L[k + 1] = "%s*(int*)(*(int*)%s) = (int)(%s);" % (ind, _addr_text(node, 4), node)
        L[k] = L[val[prev][0]] = None
        text, done = "\n".join(l for l in L if l is not None), True
        return appended(text)
    return text


_BITTEST = re.compile(
    r"(?m)^( *)(t\d+) = \(int\)\(\(int\)1\);\n(?:\1(t\d+) = \(int\)\((t\d+)\);\n)?"
    r"\1(t\d+) = \(int\)\(\2 << (?:\(unsigned char\))?\((\w+)\)\);\n"
    r"\1(t\d+) = \(unsigned char\)\(\(unsigned char\)\(\5\) & \(unsigned char\)(\d+)\);\n\1if \(\7 (!=|==) \(unsigned char\)0\)")


def bit_test(text):
    """((1 << n) & MASK) != 0, a set of enumerators: written in int. c2 narrows the and to the mask's byte by itself
    (`shl eax, cl; test al, MASK`), not the shift."""
    def new(m):
        ind, _one, copy, n, sh, by, r, mask, op = m.groups()
        if copy and (by != copy or _count(copy, text) != 3) or _count(sh, text) != 3 or _count(r, text) != 3:
            return m.group(0)
        return "%sif ((((int)1 << %s) & %s) %s 0)" % (ind, n if copy else by, mask, op)
    return _BITTEST.sub(new, text)


_SO = re.compile(r"^( *)\*\(il2c_so(\d+)\*\)\(\(char\*\)\((\w+)\)(?: \+ (\d+))?\) = [^;]*;$")
_AT = re.compile(r"^\*\([\w ]+\*\)\(\(char\*\)\((?:\(int\)\()?(\w+)\)*(?: \+ (\d+))?\)$")


def plain_source(text):
    """A structure copied through a pointer made for it alone (a rule for dword stores gave it one): the address in the
    assignment."""
    for m in list(re.finditer(r"(?m)^ *char\* (op\d+) = (\(char\*\)\(\w+\) \+ \d+);\n( *\*\(il2c_so(\d+)\*\)[^\n]* = "
                              r"\*\(il2c_so\4\*\))\(\1\);$", text)):
        if _count(m.group(1), text) == 2:
            text = text.replace(m.group(0), "%s(%s);" % m.group(3, 2), 1)
    return text


def constants_before(text, lf):
    """A constant stored behind a structure assignment that the original stores before the copy's last dword: written
    before the assignment (the scheduler holds a store of a constant back, never ahead of the statements before it)."""
    if lf is None or "il2c_so" not in text:
        return text
    at = {}
    for k, i in enumerate(lf.ins):
        m = re.match(r"^\w+ ptr \[(e(?!sp)[a-z]+)(?: \+ (?:0x)?([0-9a-f]+))?\], ", i.op_str)
        if m and i.mnemonic in ("mov", "movss", "movsd", "fstp", "fst"):
            at.setdefault(int(m.group(2) or "0", 16), []).append(k)
    L, k = text.split("\n"), 0
    while k < len(L):
        c = _SO.match(L[k])
        k += 1
        if not c:
            continue
        d, n = int(c.group(4) or 0), 4 * int(c.group(2))
        last, q, put = at.get(d + n - 4, []), k, k - 1
        while q < len(L) and _split(L[q]) and _split(L[q])[0] == c.group(1) and not _CALLS.search(L[q]) and not _SO.match(L[q]):
            s = _AT.match(_split(L[q])[1].strip())
            o = int(s.group(2) or 0) if s else 0
            if s and s.group(1) == c.group(3) and _constant_store(L[q], L) and not d - 8 < o < d + n and len(last) == 1 and \
                    len(at.get(o, ())) == 1 and at[o][0] < last[0] and not re.search(r"\b%d\b" % o, L[k - 1]):
                L.insert(put, L.pop(q))
                put += 1
                k += 1
            q += 1
    return "\n".join(L)
