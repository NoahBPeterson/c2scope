"""Rewrites of a lifted unit that bring it nearer to what a source has: nested expressions and structure copies. Each
is a variant that lbench compiles (il2c_lift.unit); docs/c2/lift2il.md "Answer key" has what they were read off.

Nested expressions: a lifted unit's single-use temporaries written back into the expression that uses them.

The lift has one statement per machine instruction, in the machine's order; but that order is the scheduler's. In the
source `f(a, (p->x & 1) | 2, p->y)` the arguments are evaluated right to left where they stand, and c2's scheduler
moved the loads afterwards. nest(text) puts each temporary that is computed once and read once, in the same straight run
of statements, into its reader, so that cl evaluates it in the order a nested expression has. A value read from memory
moves only past statements that neither store nor call.
"""
import textre as re

DEF = re.compile(r"^(\s+)(t\d+) = (.*);$")
CALL = re.compile(r"\bFUN_[0-9a-f]{8}\(|->s\d+\(|\bmem(?:cpy|set|cmp|move)\(|\bil2c_\w+\(|\)\)\(|__asm|\b_?[A-Za-z]\w*_?\(\(")
PLAINCALL = re.compile(r"\b(?!int\b|float\b|double\b|char\b|short\b|if\b|while\b|return\b|switch\b)[A-Za-z_]\w*\(")


FNCAST = re.compile(r"\((?:unsigned |signed )?\w+ \(__\w+\*\)\([^()]*\)\)")


def has_call(s):
    return bool(CALL.search(s) or PLAINCALL.search(s))


def is_store(l):
    """Whether a statement line writes memory (anything that is not `tN = ..` / a condition)."""
    s = l.strip()
    return not (re.match(r"t\d+ = ", s) or s.startswith(("if (", "} while (", "while (", "return", "switch (")))


LOAD = re.compile(r"^\(\w[\w ]*\*?\)\(*(?:\(\w[\w ]*\*?\)\(*)*(?:\*\(\w[\w ]*\*\)\(\(char\*\)\(t\d+\)(?: [+-] \d+)?\)|a\d+|t\d+)\)*$")


OBJCALL = re.compile(r"(?:t\d+ = \(\w[\w ]*\))?\(\(C_[0-9a-f]{8}\*\)\(\(int\)FUN_[0-9a-f]{8}\(\)\)\)->FUN_[0-9a-f]{8}\(")


def nest(text, only=None, take=None):
    """only: "args" folds into calls alone, "cond" into conditions alone, None into anything. take(t, e, reader,
    declared type): whether to write temporary t (its value e) into that statement."""
    m = re.search(r"(?m)^[^\n;]*\bFUN_[0-9a-f]{8}\([^;\n]*\)\n\{\n", text)
    if not m:
        return None
    head, body = text[:m.end()], text[m.end():]
    lines = body.split("\n")
    names = re.findall(r"\bt\d+\b", body)
    from collections import Counter
    cnt = Counter(names)
    decl = {}
    for l in lines:
        d = re.match(r"^    ([\w ]+?\*?) (t\d+);$", l)
        if d:
            decl[d.group(2)] = d.group(1)
    ndef = Counter(DEF.match(l).group(2) for l in lines if DEF.match(l))
    changed = False
    k = 0
    while k < len(lines):
        d = DEF.match(lines[k])
        k += 1
        if not d:
            continue
        ind, t, e = d.groups()
        # declared, defined once, read once
        # (only "fcall": an x87 call's float / double result alone, `t = (float)f(); .. x = t * g;`: kept in a float
        # variable, cl rounds it through memory where the source multiplied f()'s st0, Spore 0066ee50)
        fcall = only == "fcall"
        if t not in decl or ndef[t] != 1 or cnt[t] != 3 or re.search(r"\b%s\b" % t, e) or "(" + t in e or \
                has_call(e) != fcall or fcall and (decl[t] not in ("float", "double") or len(CALL.findall(e)) != 1):
            continue
        if only == "loads" and not LOAD.match(e):
            continue
        ev = set(re.findall(r"\b(?:t\d+|v_\w+|a\d+|self|fb?\w*)\b", e))
        ea = re.sub(r"&\(?v_\w+", "", e)            # (a local's address is not its value)
        inp = set(re.findall(r"\*\)&\(?(v_\w+)", e))    # (but `*(int*)&v_l8` reads it)
        mem = "*(" in e or "v_" in ea or "g_" in e
        for j in range(k, len(lines)):
            l = lines[j]
            s = l.strip()
            if re.search(r"\b%s\b" % t, l):
                if re.search(r"&\(?%s\b" % t, l) or re.match(r"\s*%s = " % t, l):
                    break
                ok = True
                if s.startswith("}") and not s.startswith("} while ("):
                    ok = False
                call = has_call(s)
                cond = s.startswith(("if (", "} while (", "while (", "return"))
                if only == "args" and not call or only == "cond" and not cond:
                    ok = False
                if mem and call and len(CALL.findall(FNCAST.sub("", s))) > 1 and not (
                        OBJCALL.match(s) and t not in s[:OBJCALL.match(s).end()]):
                    ok = False                          # (`f()->g(*p)`: the argument is evaluated before f())
                if s.startswith("while (") or s.startswith("for ("):
                    ok = False
                if fcall and (len(CALL.findall(FNCAST.sub("", s))) > 1 or
                              len(re.findall(r"\b%s\b" % t, l)) != 1):
                    ok = False                          # (two calls in the reader: which goes first; one: `f(g())`)
                if ok and take and not take(t, e, s, decl[t]):
                    ok = False
                if ok:
                    lines[j] = re.sub(r"\b%s\b" % t, lambda _m: "(%s)" % e, l)
                    for q, x in enumerate(lines):
                        if re.match(r"^    %s %s;$" % (re.escape(decl[t]), t), x):
                            lines[q] = None
                    lines[k - 1] = None
                    changed = True
                break
            if s.startswith(("if (", "} while (", "while (", "return", "switch (", "}", "do {", "else", "case ", "default")) or \
                    s.endswith(("{", ":")):
                break
            if fcall and (is_store(l) or has_call(s)):
                break
            if mem and (is_store(l) or has_call(s)):
                # (a local whose address is not taken yet is not what the load reads)
                q = re.match(r"\s*(?:\(\*\([\w ]+\*\)&(v_l\w+)(?:\[\d+\])?\)|\*\([\w ]+\*\)&\(?(v_l\w+)\)?|(v_l\w+)(?:\[\d+\])?) = ", l)
                lv = q and (q.group(1) or q.group(2) or q.group(3))
                if not lv or has_call(s) or "v_" in ea or "a" in {x[0] for x in ev if x[1:].isdigit()} and False or re.search(
                        r"(?<!\*\))&\(?%s\b(?!\[\d+\]\) = )" % lv, "\n".join(x for x in lines[:j] if x)):
                    break
            w = re.match(r"\s*(t\d+|v_\w+|a\d+)\b.* = ", l)
            if w and w.group(1) in ev:
                break
            if "v_" in ea and is_store(l):
                break
            at = set(re.findall(r"v_\w+", l.split(" = ")[0]))
            if inp and is_store(l) and (inp & at or not at):
                break
        if lines[k - 1] is None:
            kk = sum(1 for x in lines[:k] if x is None)
            lines = [x for x in lines if x is not None]
            k = max(0, k - kk)
    if not changed:
        return None
    return head + "\n".join(lines)



# ---- structure assignments

_LOAD4 = re.compile(r"^\s+(t\d+) = \(int\)\(\*\(int\*\)\(\(char\*\)\((\w+)\)(?: ([+-]) (\d+))?\)\);$")
_STORE4 = re.compile(r"^(\s+)\*\(int\*\)\(\(char\*\)\((\w+)\)(?: ([+-]) (\d+))?\) = \(int\)\((t\d+)\);$")


def _off(sign, n):
    return int(n or 0) * (-1 if sign == "-" else 1)


def _at(base, off):
    return "((char*)(%s)%s)" % (base, " %s %d" % ("-" if off < 0 else "+", abs(off)) if off else "")


def struct_copies(text):
    """Two or more dwords copied from consecutive offsets of one pointer to consecutive offsets of another (`t =
    s[0]; d[0] = t; t = s[1]; d[1] = t; ..`) as the structure assignment they are in the source: `*(S*)d = *(S*)s`.
    c2 keeps that as one OPMBASSIGN through register allocation's first steps and expands it late, so each dword's
    register is picked otherwise than for separate loads and stores. -> the text or None"""
    m = re.search(r"(?m)^[^\n;]*\bFUN_[0-9a-f]{8}\([^;\n]*\)\n\{\n", text)
    if not m:
        return None
    lines = text[m.end():].split("\n")
    sizes = set()

    def dead_after(t, j):
        """Is t not read after line j before it is written again (or at all)?"""
        for l in lines[j + 1:]:
            if l is None or not re.search(r"\b%s\b" % t, l):
                continue
            q = re.match(r"^\s*%s = (.*)$" % t, l)
            return bool(q) and not re.search(r"\b%s\b" % t, q.group(1))
        return True

    k = 0
    while k < len(lines):
        # a straight run: assignments alone (no call, brace, label, return)
        e = k
        while e < len(lines) and lines[e] is not None and (
                _LOAD4.match(lines[e]) or _STORE4.match(lines[e]) or
                (re.match(r"^\s+(?:t\d+|\*\(\w[\w ]*\*\)\(\(char\*\)\(\w+\)[^=;]*\)) = [^;]*;$", lines[e]) and not has_call(lines[e]))):
            e += 1
        if e - k < 4:
            k = max(e, k + 1)
            continue
        loads, pairs = {}, []                          # t -> (line, base, offset); (load line, store line, S, k, D, j)
        for n in range(k, e):
            q = _LOAD4.match(lines[n])
            if q:
                loads[q.group(1)] = (n, q.group(2), _off(q.group(3), q.group(4)))
                continue
            q = _STORE4.match(lines[n])
            if q and q.group(5) in loads:
                ln, s, o = loads[q.group(5)]
                reads = sum(1 for x in range(ln + 1, n) if re.search(r"\b%s\b" % q.group(5), lines[x]))
                if not reads and dead_after(q.group(5), n):
                    pairs.append((ln, n, s, o, q.group(2), _off(q.group(3), q.group(4))))
                continue
            q = re.match(r"^\s+(t\d+) = ", lines[n])
            if q:
                loads.pop(q.group(1), None)
        pairs.sort(key=lambda p: (p[2], p[4], p[3] - p[5], p[5]))
        groups, cur = [], []
        for p in pairs:
            if cur and (p[2], p[4], p[3] - p[5], p[5]) == (cur[-1][2], cur[-1][4], cur[-1][3] - cur[-1][5], cur[-1][5] + 4):
                cur.append(p)
            else:
                groups.append(cur)
                cur = [p]
        groups.append(cur)
        for g in groups:
            if len(g) < 2:
                continue
            first, last = min(p[0] for p in g), max(p[1] for p in g)
            at = min(p[1] for p in g)
            own = {p[0] for p in g} | {p[1] for p in g}
            s, d = g[0][2], g[0][4]
            ok = True
            for n in range(first, last + 1):
                if n in own or lines[n] is None:
                    continue
                w = re.match(r"^\s+(t\d+) = ", lines[n])
                if w:
                    if w.group(1) == s or (w.group(1) == d and n > at):
                        ok = False
                    if n > at and re.search(r"\*\(\w[\w ]*\*\)\(\(char\*\)\(%s\)" % d, lines[n]):
                        ok = False                     # reads what the copy writes
                    continue
                z = re.match(r"^\s+\*\(\w[\w ]*\*\)\(\(char\*\)\((\w+)\)(?: ([+-]) (\d+))?\) = ", lines[n])
                if not z or z.group(1) != d or g[0][5] <= _off(z.group(2), z.group(3)) < g[-1][5] + 4:
                    ok = False                         # a store that may reach the source
            if not ok:
                continue
            n4 = 4 * len(g)
            sizes.add(n4)
            ind = re.match(r"\s*", lines[at]).group(0)
            for n in own:
                lines[n] = None
            lines[at] = "%s*(il2c_s%d*)%s = *(il2c_s%d*)%s;" % (ind, n4, _at(d, g[0][5]), n4, _at(s, g[0][3]))
        k = e
    if not sizes:
        return None
    decl = "".join("struct il2c_s%d { int d[%d]; };\n" % (n, n // 4) for n in sorted(sizes))
    return decl + text[:m.end()] + "\n".join(l for l in lines if l is not None)


# ---- vtable stores

_VTSTORE = re.compile(r"^(\s+)\*\(int\*\)\(\(char\*\)\((?:t\d+|\(int\)\(self\))\)(?: \+ \d+)?\) = \(int\)\(\(int\)g_[0-9a-f]{8}\);$")


def vtable_barrier(text, volatile=False):
    """The stores of vtable pointers (a constructor's, a destructor's) kept ahead of what follows them: c2 moves a
    member's load above the plain store, where the original (whose store comes from a class of its own) has it below.
    A _ReadWriteBarrier() after the last of each run of them, or the stores volatile. -> the text or None"""
    lines = text.split("\n")
    out, n = [], 0
    for k, l in enumerate(lines):
        m = _VTSTORE.match(l)
        if m and volatile:
            l = l.replace("*(int*)", "*(int volatile*)", 1)
            n += 1
        out.append(l)
        if m and not volatile and not (k + 1 < len(lines) and _VTSTORE.match(lines[k + 1])):
            out.append(m.group(1) + "_ReadWriteBarrier();")
            n += 1
    if not n:
        return None
    t = "\n".join(out)
    if not volatile:
        t = 'extern "C" void _ReadWriteBarrier(void);\n#pragma intrinsic(_ReadWriteBarrier)\n' + t
    return t


_PSTORE = re.compile(r"^(\s+)\(?\*\(\w[\w ]*\*\)\(\(char\*\)\([^;=]*\) = [^;]*;$")
_PLOAD = re.compile(r"\*\(\w[\w ]*\*\)")


def store_barrier(text, which=None):
    """A _ReadWriteBarrier() after a run of stores through pointers that a statement reading memory follows (which:
    after all such runs, or only the which-th): the loads stay below the stores, as in the original's order."""
    lines = text.split("\n")
    out, n, done = [], 0, 0
    for k, l in enumerate(lines):
        out.append(l)
        m = _PSTORE.match(l)
        if not m or k + 1 >= len(lines):
            continue
        nx = lines[k + 1]
        if _PSTORE.match(nx):
            continue
        rhs = nx.split(" = ", 1)[1] if re.match(r"^\s+t\d+ = ", nx) else nx
        if not _PLOAD.search(rhs) and "->s" not in rhs and not rhs.strip().startswith("delete"):
            continue
        if which is None or which == n:
            out.append(m.group(1) + "_ReadWriteBarrier();")
            done += 1
        n += 1
    if not done:
        return None
    return 'extern "C" void _ReadWriteBarrier(void);\n#pragma intrinsic(_ReadWriteBarrier)\n' + "\n".join(out)


# ---- temporaries with several readers

_COPY = re.compile(r"^\(int\)\((?:\(int\)\((\w+)\)|(t\d+))\)$")
_ADDR = re.compile(r"^\(int\)\((?:\(int\)\((\w+)\)|(t\d+)) \+ \(int\)(?:\d+|\(-\d+\))\)$")
_READ = re.compile(r"^\(int\)\(\*\(int\*\)\(\(char\*\)\((?:\(int\)\((\w+)\)|(t\d+))\)(?: [+-] \d+)?\)\)$")


def spread(text, kind):
    """Temporaries set once written out at each of their readers: kind "copy" (a parameter's or another temporary's
    value under a second name), "addr" (a member's address, `t = p + 8`), "read" (a load, read again at each use; only
    when no store or call lies between it and its last reader). cl merges what it finds repeated, in its own order.
    -> the text or None"""
    pat = {"copy": _COPY, "addr": _ADDR, "read": _READ}[kind]
    m = re.search(r"(?m)^[^\n;]*\bFUN_[0-9a-f]{8}\(([^;\n]*)\)\n\{\n", text)
    if not m:
        return None
    head, body = text[:m.end()], text[m.end():]
    params = set(re.findall(r"(\w+)\s*(?:,|$)", m.group(1)))
    lines = body.split("\n")
    changed = False
    for k in range(len(lines)):
        d = DEF.match(lines[k] or "")
        if not d:
            continue
        ind, t, e = d.groups()
        q = pat.match(e)
        if not q:
            continue
        src = q.group(1) or q.group(2)
        live = "\n".join(l for l in lines if l is not None)
        if len(re.findall(r"(?m)(?:^|[;(,&|?:] ?)\s*\(?%s = " % t, live)) != 1 or re.search(r"&\(?%s\b" % t, live):
            continue
        if not re.search(r"(?m)^    int %s;$" % t, live):
            continue
        # what it is made of is not written again
        n = len(re.findall(r"\b%s = " % src, live))
        if src in params:
            if n or re.search(r"&\(?%s\b" % src, live):
                continue
        elif n != 1 or re.search(r"&\(?%s\b" % src, live):
            continue
        uses = [j for j, l in enumerate(lines) if j != k and l is not None and re.search(r"\b%s\b" % t, l) and
                l.strip() != "int %s;" % t]
        if not uses or min(uses) < k:
            continue
        if kind == "read":
            mid = [l for l in lines[k + 1:max(uses)] if l is not None]
            if any(has_call(l) or (is_store(l) and " = " in l) or l.strip().startswith(("do {", "}", "while", "case", "default"))
                   for l in mid):
                continue
        for j in uses:
            lines[j] = re.sub(r"\b%s\b" % t, lambda _m: "(%s)" % e, lines[j])
        lines[k] = None
        for j, l in enumerate(lines):
            if l == "    int %s;" % t:
                lines[j] = None
        changed = True
    if not changed:
        return None
    return head + "\n".join(l for l in lines if l is not None)


# ---- the frame's locals as one structure

_SZ = {"int": 4, "float": 4, "unsigned int": 4, "double": 8, "__int64": 8, "unsigned char": 1, "unsigned short": 2,
       "short": 2, "char": 1, "bool": 1}


def frame_struct(text, addressed=False, split=None):
    """The function's locals in memory (`v_lN`, the slot N bytes below the return address) as the members of one
    structure, at their places: an object whose own address and whose members' addresses are both passed, which the
    lift cuts into separate locals (c2 then drops the stores it cannot see read, and places the pieces in its own
    order). addressed: only the run from the lowest local whose address is taken up. split: "gap" a structure per run
    of slots without unused bytes between, "taken" one per local whose address is taken, up to the next such one.
    -> the text or None"""
    m = re.search(r"(?m)^[^\n;]*\bFUN_[0-9a-f]{8}\([^;\n]*\)\n\{\n", text)
    if not m:
        return None
    head, body = text[:m.end()], text[m.end():]
    ds = []
    for d in re.finditer(r"(?m)^    ([\w ]+?) v_l(\d+)(?:\[(\d+)\])?;\n", body):
        if d.group(1) not in _SZ:
            return None
        ds.append((int(d.group(2)), d.group(1), int(d.group(3) or 0), d.group(0)))
    if len(re.findall(r"(?m)^    [\w ]+? v_l\w+(?:\[\d+\])?;$", body)) != len(ds) or len(ds) < 2:
        return None
    tak = [n for n, _t, c, _l in ds if c or re.search(r"&\(?v_l%d\b" % n, body)]
    if not tak:
        return None
    if addressed:
        ds = [x for x in ds if x[0] <= max(tak)]
        if len(ds) < 2:
            return None
    ds.sort(key=lambda x: -x[0])
    blocks, at = [], None                              # [[(slot, type, count)], ..], the next free slot
    for n, ty, c, _l in ds:
        if n % 4 or at is not None and n > at:
            return None                                # overlaps
        if at is None or split == "gap" and n < at or split == "taken" and n in tak:
            blocks.append([])
        blocks[-1].append((n, ty, c))
        at = (n - _SZ[ty] * (c or 1)) // 4 * 4
    if split and (len(blocks) < 2 or all(len(b) == 1 for b in blocks)):
        return None
    decls, vars_ = "", ""
    for q, b in enumerate(blocks):
        if len(b) == 1:
            continue
        mem, at, pads = [], b[0][0], 0
        for n, ty, c in b:
            if n < at:
                mem.append("    char pad%d[%d];" % (pads, at - n))
                pads += 1
            mem.append("    %s v_l%d%s;" % (ty, n, "[%d]" % c if c else ""))
            at = n - _SZ[ty] * (c or 1)
            if at % 4:
                mem.append("    char pad%d[%d];" % (pads, at % 4))
                pads += 1
                at -= at % 4
            line = next(x[3] for x in ds if x[0] == n)
            body = body.replace(line, "", 1)
            body = re.sub(r"\bv_l%d\b" % n, "fr%d.v_l%d" % (q, n), body)
        decls += "struct il2c_fr%d {\n%s\n};\n" % (q, "\n".join(mem))
        vars_ += "    il2c_fr%d fr%d;\n" % (q, q)
    k = re.search(r"(?m)^(?:    [\w ]+?\*? \w+(?:\[\d+\])?;\n)*", body)
    body = body[:k.end()] + vars_ + body[k.end():]
    return decls + head + body



# ---- one variable for several values

def reuse(text):
    """One variable for values whose lives follow each other (`p = m_a; if (p) free(p); p = m_b; if (p) free(p);`),
    where the lift has a variable for each: c2 colours one symbol's ranges together. -> the text or None"""
    m = re.search(r"(?m)^[^\n;]*\bFUN_[0-9a-f]{8}\([^;\n]*\)\n\{\n", text)
    if not m:
        return None
    head, lines = text[:m.end()], text[m.end():].split("\n")
    ty = {}
    for l in lines:
        d = re.match(r"^    (int|float) (t\d+);$", l)
        if d:
            ty[d.group(2)] = d.group(1)
    occ = {}
    for k, l in enumerate(lines):
        for t in set(re.findall(r"\bt\d+\b", l)):
            if l != "    %s %s;" % (ty.get(t), t):
                occ.setdefault(t, []).append(k)
    loops, stack = [], []                              # (start, end) of each loop
    for k, l in enumerate(lines):
        if l.rstrip().endswith("{"):
            stack.append((k, bool(re.match(r"\s*(do|for|while)\b", l))))
        if l.strip().startswith("}"):
            if stack:
                s, lp = stack.pop()
                if lp:
                    loops.append((s, k))
            if l.rstrip().endswith("{"):
                stack.append((k, False))

    def life(t):
        a, b = min(occ[t]), max(occ[t])
        for s, e in loops:                             # a value of a loop's inside and outside lives through it all
            if s <= a <= e < b or a < s <= b <= e:
                a, b = min(a, s), max(b, e)
        return a, b
    cand = []
    body = "\n".join(lines)
    for t in occ:
        if t not in ty or re.search(r"&\(?%s\b" % t, body):
            continue
        if not re.match(r"^\s*%s = " % t, lines[min(occ[t])]):
            continue
        cand.append((life(t), t))
    cand.sort()
    pool, ren = [], {}                                 # [(end of its life, variable)]
    for (a, b), t in cand:
        hit = next((p for p in pool if p[0] < a and ty[p[1]] == ty[t]), None)
        if hit:
            ren[t] = hit[1]
            pool.remove(hit)
            pool.append((b, hit[1]))
        else:
            pool.append((b, t))
    if not ren:
        return None
    out = []
    for l in lines:
        d = re.match(r"^    (?:int|float) (t\d+);$", l)
        if d and d.group(1) in ren:
            continue
        out.append(re.sub(r"\bt\d+\b", lambda q: ren.get(q.group(0), q.group(0)), l))
    return head + "\n".join(out)
