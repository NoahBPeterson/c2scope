"""Lifted IL brought closer to the IL MSVC had: what the machine code adds to it (registers, instruction forms) taken out.

notation(f)  both ILs: the same thing written one way. Nothing here hides a real difference: a static's number for a name,
             0 for 0.0, the signedness of a plain copy (the machine code does not hold it), a void return.
raise_(f)    lifted IL only: a value a register merely carries is read where it is used.
Works on liftkey.Func (blocks of statements)."""
import collections, os
import textre as re
import liftkey as K

PLAIN = {"=", "arg", "call", "OPRET", "add", "sub", "and", "or", "xor", "shl", "neg", "not", "br", "cvt", "OPCMP", "OPARG"}


OPS = {"OPSUB": "sub", "OPADD": "add", "OPAND": "and", "OPOR": "or", "OPXOR": "xor", "OPNEG": "neg", "OPNOT": "not", "OPSHL": "shl",
       "OPCOM": "not"}


def lines(ls, reorder=True):
    """The dump's lines, one notation: op names; (reorder) a call's arguments next to it, in its order."""
    out = []
    for l in ls:
        if l.startswith("I "):
            f = l.split(None, 3)
            op = f[2]
            if op == "OPSHR":
                m = re.search(r"\| \S+?:(\w)", l)
                op = "sar" if m and m.group(1) == "1" else "shr"
            l = "I %s %s %s" % (f[1], OPS.get(op, op), f[3])
        out.append(l)
    if not reorder:
        return out
    res, pend = [], {}
    for l in out:
        if l.startswith("I ") and l.split()[2] == "OPARG":
            t = re.search(r"\| (t\d+):", l)
            if t:
                pend[t.group(1)] = l
                continue
        if l.startswith("I ") and l.split()[2] == "OPCALL":
            for q in l.split("<- ", 1)[1].split(" ; ")[0].split()[1:]:
                n = q.split(":")[0]
                if n in pend:
                    res.append(pend.pop(n))
        res.append(l)
    return res


def notation(f):
    defd, read = collections.Counter(), collections.Counter()
    for s in f.stmts():
        for d in s.dst:
            if d[0] == "v":
                defd[d[1]] += 1
        for u in K.all_vars(s):
            read[u[1]] += 1
    def stat(n):                       # a static (`s39`): read and never set here, or set and never read
        return re.match(r"^s\d+$", n) and not (defd[n] and read[n])

    lit = True

    def g(o):
        if o[0] == "v" and o[1].startswith("_FC"):
            v = __import__("struct").unpack(">d", bytes.fromhex(o[1][3:]))[0]
            return ("g", o[2]) if v != 0.0 else ("f", v, o[2])
        if o[0] == "v" and stat(o[1]):
            return ("g", o[2])
        if o[0] == "v" and o[1] == "_GADDR":
            return ("G",)
        if o[0] == "&" and stat(o[1]):
            return ("G",)
        if o[0] == "v" and o[1].startswith("_FC"):
            return ("f", __import__("struct").unpack(">d", bytes.fromhex(o[1][3:]))[0], o[2])
        if o[0] == "n" and o[2][:1] in "45e":
            return ("f", float(o[1]), o[2])
        if o[0] == "f":
            try:
                if float(o[1]) != 0.0 and lit:
                    return ("g", o[2])
                return ("f", float(o[1]), o[2])
            except (TypeError, ValueError):
                return o
        return o

    def sg(o):
        if o[0] in ("v", "n", "g", "m", "x") and isinstance(o[-1], str) and re.match(r"^[2b]00[1248]$", o[-1]):
            return o[:-1] + ("100" + o[-1][-1],)
        return o
    # a compare's sign is in its operands' types (MSVC) or in the jump (the lifter): in the jump
    U = {"l": "b", "ge": "ae", "g": "a", "le": "be"}
    for b in f.blocks:
        cmp_ = None
        for s in b.st:
            if s.op in ("OPCMP", "OPTEST"):
                cmp_ = s
            elif cmp_ is not None and s.cc and s.op in ("br", "OPQUESTION"):
                ts = [o[-1] for o in cmp_.src if o[0] in ("v", "g", "m", "x") and isinstance(o[-1], str)]
                if ts and any(t[:1] in "28" for t in ts):
                    s.cc = U.get(s.cc, s.cc)
                elif any(t[:1] in "45e" for t in ts):
                    s.cc = {v: k for k, v in U.items()}.get(s.cc, s.cc)
    for b in f.blocks:
        out = []
        for s in b.st:
            if s.op == "OPRET" and not s.src:
                continue
            K.subst(s, g)
            s.dst = [g(d) for d in s.dst]
            s.op = {"OPPAREN": "=", "mov": "="}.get(s.op, s.op)
            wide = any(isinstance(o[-1], str) and o[-1] in ("2001", "2002", "1001", "1002", "b001") for o in s.src + s.dst)
            if not wide or s.op not in ("=", "cvt"):      # (a byte widened is movzx or movsx: the sign counts)
                K.subst(s, sg)
                s.dst = [sg(d) for d in s.dst]
            out.append(s)
        b.st = out
    MIRROR = {"l": "g", "g": "l", "le": "ge", "ge": "le", "b": "a", "a": "b", "be": "ae", "ae": "be"}
    NOT = {"ne": "e", "g": "le", "ge": "l", "a": "be", "ae": "b"}
    seen = {}
    for b in f.blocks:
        flip = False
        for s in b.st:
            if s.op == "OPCMP":                          # the constant second
                flip = len(s.src) == 2 and s.src[0][0] == "n" and s.src[1][0] != "n"
                if flip:
                    s.src = s.src[::-1]
            elif flip and s.cc and s.op in ("br", "OPQUESTION"):
                s.cc = MIRROR.get(s.cc, s.cc)
            if s.op == "OPQUESTION" and len(s.src) == 3 and s.cc in NOT:
                s.cc = NOT[s.cc]
                s.src = [s.src[0], s.src[2], s.src[1]]
            if s.op == "=" and len(s.src) == 1 and s.src[0][0] == "a" and all(k == 1 for _t, k in s.src[0][1]):
                t, c = [x for x, _k in s.src[0][1]], s.src[0][2]      # (lea or add: the register allocator's choice)
                if len(t) == 1 and c:
                    s.op, s.src = "add", [t[0], ("n", c, "1004")]
                elif len(t) == 2 and not c:
                    s.op, s.src = "add", t
            if s.op == "sub" and len(s.src) == 2 and s.src[1][0] == "n" and isinstance(s.src[1][1], int):
                s.op, s.src = "add", [s.src[0], ("n", -s.src[1][1], s.src[1][2])]
            if s.op in ("add", "and", "or", "xor", "OPMUL") and len(s.src) == 2 and s.src[0][0] == s.src[1][0] == "v":
                s.src = sorted(s.src, key=lambda o: seen.get(o[1], -1))
            for u in list(K.all_vars(s)) + [d for d in s.dst if d[0] == "v"]:
                seen.setdefault(u[1], len(seen))
    # an empty block at the end is the end
    live = [b for b in f.blocks if b.st or b is f.entry]
    ends = [b for b in f.blocks if not b.st and not b.succ]
    for b in f.blocks:
        b.succ = [ends[0] if ends and any(x is y for y in ends) else x for x in b.succ]
    for _k in range(3):
        for b in f.blocks:
            b.succ = [x.succ[0] if not x.st and len(x.succ) == 1 and x.succ[0] is not x else x for x in b.succ]
    tgt = {id(x) for b in f.blocks for x in b.succ}
    f.blocks = [b for b in f.blocks if b.st or b is f.entry or (id(b) in tgt and not b.succ)]
    used = collections.Counter(u[1] for s in f.stmts() for u in K.all_vars(s))
    for s in f.stmts():
        if s.op == "call":
            s.dst = [d for d in s.dst if d[0] != "v" or used[d[1]]]
    return f


def fconst(img, m):
    """A float read from read-only data is that constant (not as a destination: nothing stores there)."""
    import struct
    va, n = int(m.group(1), 16), 8 if m.group(2)[-1] == "8" else 4
    for sec in img.pe.sections:
        lo = sec.VirtualAddress + img.base
        if lo <= va < lo + sec.Misc_VirtualSize and not sec.Characteristics & 0x80000000:
            o = img.off(va)
            if o is not None:
                return "_FC%s:%s" % (struct.pack(">d", struct.unpack("<f" if n == 4 else "<d", img.data[o:o + n])[0]).hex(), m.group(2))
    return m.group(0)


def addresses(ls, img=None):
    """Lifted lines: `?ga_X` and a function's name are addresses, as MSVC's `s0=&` / `s0=name` say."""
    out = []
    for l in ls:
        if img is not None and l.startswith("I ") and "?g_" in l:
            l = re.sub(r"(?<=[ ])\?g_([0-9a-f]{8})@@3HA:([45e]00[48])\b", lambda m: fconst(img, m), l)
        if l.startswith("I "):
            h, _, nt = l.partition(" ; ")
            if l.split()[2] != "OPCALL":       # an address, not a value
                d = re.split(r"(\[[^\]]*\])", h)
                h = "".join(x if x.startswith("[") else re.sub(r"(?<=[ ])\?(?:ga|FUN)_[0-9a-f]{8}@@\w+:(?:1004|2004)", "_GADDR:1004", x) for x in d)
                l = h + (" ; " + nt if nt else "")
            left, sep, right = h.partition("<- ")
            toks = right.split()
            if sep and toks and re.match(r"^\?(ga_|FUN_)", toks[0]) and "s0=" not in nt and len(toks) == 1:
                l = h + " ; " + (nt + " " if nt else "") + "s0=" + toks[0].rsplit(":", 1)[0]
        out.append(l)
    return out


def machine(ls, lf, writer=False):
    """Lifted lines with what the machine code shows and the lifter wrote out: a `lea` is one address, not adds and shifts;
    a narrow load widened is a conversion; a jump table has its bound check; memcpy / memset are the operations."""
    mn = {i.address: i for i in lf.ins}
    out, k = [], 0
    argval = {}
    while k < len(ls):
        l = ls[k]
        if not l.startswith("I "):
            out.append(l)
            k += 1
            continue
        f = l.split(None, 5)
        a, op = int(f[1], 16), f[2]
        i = mn.get(a)
        if i is not None and i.mnemonic == "lea" and op in ("add", "sub", "shl"):
            j = k
            while j < len(ls) and ls[j].startswith("I ") and ls[j].split()[1] == f[1] and ls[j].split()[2] in ("add", "sub", "shl"):
                j += 1
            got = _lea(ls[k:j])
            if got:
                out.append(got)
                k = j
                continue
        if op == "OPASSIGN" and not writer:
            m = re.match(r"^(I \w+) OPASSIGN (\S+ \S+ \|) (t\d+:1004) <- (\[[^\]]*\]|[\w?@$]+):([12b]00[12])$", l)
            if m:
                l = "%s OPCONVERT %s %s <- %s:%s" % m.groups()
        if op == "OPARG":
            m = re.match(r"^.*\| (t\d+):\w+ <- (\S+)", l)
            if m:
                argval[m.group(1)] = (len(out), m.group(2))
        if op == "OPCALL" and "__lift_mem" in l and not writer:
            t = [x.split(":")[0] for x in l.split("<- ")[1].split(" ; ")[0].split()[1:]]
            vs = [argval.get(x, (None, ""))[1] for x in t]
            n = re.match(r"^(\d+):", vs[2]) if len(vs) == 3 else None
            if n and "__lift_memcpy" in l and all(re.match(r"^t\d+:", v) for v in vs[:2]) and int(n.group(1)) < 4096:
                for x in t:
                    out[argval[x][0]] = None
                ty = "6%03x" % int(n.group(1))
                out.append("I %s OPMBASSIGN 0 0 | [%s]:%s <- [%s]:%s" % (f[1], vs[0], ty, vs[1], ty))
                k += 1
                continue
        if op == "OPBRANCH" and " fneg=1" in l and not writer:        # (not >=: <)
            NEG = {"e": "ne", "ne": "e", "g": "le", "le": "g", "l": "ge", "ge": "l", "a": "be", "be": "a", "b": "ae", "ae": "b"}
            l = re.sub(r"cc=(\w+)", lambda m: "cc=" + NEG.get(m.group(1), m.group(1)), l.replace(" fneg=1", ""))
        if op == "OPSWITCH" and not writer:
            m = re.match(r"^I (\w+) OPSWITCH 0 0 \|\s+<- (\S+) ; sw=(\S+)(?: def=L(\w+))?", l)
            if m:
                cs = [x.split(":") for x in m.group(3).split(",")]
                if m.group(4):
                    mx = max(int(v) for v, _t in cs)
                    out.append("I %s OPCMP 0 0 | t9%s:9000 <- %s %d:2004" % (f[1], f[1], m.group(2), mx))
                    out.append("I %s OPBRANCH 0 0 |  <- s0:0 t9%s:9000 -> ; cc=a s0=L%s" % (f[1], f[1], m.group(4)))
                out.append("I %s OPSWITCH 0 0 |  <- %s ; default=L%s cases=%d" % (f[1], m.group(2), m.group(4) or "0", len(cs)))
                for v, t in cs:
                    out.append("C %s %s %s %s" % (f[1], v, v, t))
                k += 1
                continue
        out.append(l)
        k += 1
    return [x for x in out if x is not None]


def _lea(group):
    """`shl t1 <- x 2; add t2 <- y t1; add t3 <- t2 7` as `lea t3 <- [y + x*4 + 7]`."""
    val = {}

    def get(t):
        n = t.rsplit(":", 1)[0]
        if re.match(r"^-?\d+$", n):
            return {None: int(n)}
        return dict(val.get(n) or {n: 1})
    last = None
    for l in group:
        m = re.match(r"^I \w+ (\w+) \S+ \S+ \| (t\d+):1004 <- (\S+) (\S+)$", l)
        if not m:
            return None
        op, d, x, y = m.groups()
        a, b = get(x), get(y)
        if op == "shl":
            if set(b) != {None}:
                return None
            r = {k: v << b[None] for k, v in a.items()}
        else:
            r = dict(a)
            for k, v in b.items():
                r[k] = r.get(k, 0) + (v if op == "add" else -v)
        val[d] = r
        last = d
    r = val[last]
    c = r.pop(None, 0)
    if len(r) > 2 or not r or any(v not in (1, 2, 3, 4, 5, 8, 9) for v in r.values()):
        return None
    ts = sorted(r.items(), key=lambda x: x[1])
    if len(ts) == 1 and ts[0][1] in (3, 5, 9):
        ts = [(ts[0][0], 1), (ts[0][0], ts[0][1] - 1)]
    if any(v not in (1, 2, 4, 8) for _n, v in ts) or any(re.match(r"^\?", n) for n, _v in ts):
        return None
    e = "+".join(n + ":1004" + ("*%d" % v if v != 1 else "") for n, v in ts)
    return "%s lea 0 0 | %s:1004 <- [%s+%d]:1004 ; s0=&" % (" ".join(group[0].split()[:2]), last, e, c)


def writes(s):
    return s.op == "call" or s.op.startswith(("intrin", "OPMB", "MB")) or any(d[0] in ("m", "g") for d in s.dst)


def reads_mem(o):
    return any(x[0] in ("m", "g") for x in K.walk(o))


def may_touch(s, e):
    """May statement s change what e reads?"""
    if not reads_mem(e):
        return False
    if s.op == "call" or s.op.startswith(("intrin", "OPMB", "MB")):
        return True
    # cl's scheduler moved loads up over stores it knew apart; only a store to the very same place stops one
    return any(d[:-1] == e[:-1] for d in s.dst if d[0] == "m" and e[0] == "m")


def copies(f):
    """(a local in memory keeps its stores; so does a parameter read before the store, which has two values: 0114e8f0)"""
    early, two = set(), set()
    for s in f.stmts():
        early |= {u[1] for u in K.all_vars(s) if re.match(r"^_(a\d+|this)$", u[1])}
        two |= {d[1] for d in s.dst if d[0] == "v" and d[1] in early}
    keep = [(s, s.dst[0]) for s in f.stmts() if s.op == "=" and s.dst and s.dst[0][0] == "v" and
            (s.dst[0][1].startswith("_l") or s.dst[0][1] in two or any(o[0] == "v" and o[1] in two for o in s.src) or
             any(o[0] == "v" and (o[2][0] == "e") != (s.dst[0][2][0] == "e") for o in s.src))]
    # (the last: `cvttss2si` is a conversion, not a copy: 00efe510 passed the float itself)
    for s, _d in keep:
        s.op = "=keep"
    K.n_copies(f)
    for s, _d in keep:
        s.op = "="


def addresses_of(f):
    constants(f, ("G", "&"))


def addresses_g(f):
    constants(f, ("G",))


def values(f):
    """constants, not the addresses of locals (the writer's memory operands cannot hold `&local`)"""
    constants(f, ("n", "G"))


def constants(f, kinds=("n", "f", "G", "&")):
    """`t = 0` read where it is used."""
    nd, _nu = K.counts(f)
    env, gone = {}, set()
    for s in f.stmts():
        if s.op == "=" and len(s.src) == 1 and s.dst and s.dst[0][0] == "v" and nd[s.dst[0][1]] == 1 and s.src[0][0] in kinds and not s.dst[0][1].startswith("_l"):
            env[s.dst[0][1]] = s.src[0]
            gone.add(id(s))
    if not env:
        return
    nd2 = {k for k in env}

    def ty(o, want):
        return o
    for s in f.stmts():
        def r(o):
            if o[0] == "v" and o[1] in env:
                e = env[o[1]]
                return (e[:-1] + (o[2],)) if e[0] in ("n", "f") else e
            return o
        s.src = [K.mapop(o, r) for o in s.src]
        s.dst = [d if d[0] == "v" else K.mapop(d, r) for d in s.dst]
    for b in f.blocks:
        b.st = [s for s in b.st if id(s) not in gone]


def fold(f, multi=False):
    """A load used once, read by the statement that uses it."""
    for _k in range(6):
        nd, nu = K.counts(f)
        n = 0
        for b in f.blocks:
            i = 0
            while i < len(b.st):
                s = b.st[i]
                i += 1
                if s.op != "=" or len(s.dst) != 1 or s.dst[0][0] != "v" or len(s.src) != 1 or s.src[0][0] not in ("m", "g", "v"):
                    continue
                d, e = s.dst[0], s.src[0]
                if nd[d[1]] != 1 or nu[d[1]] != 1 or d[2] != e[-1]:
                    continue
                basevars = {x[1] for x in K.walk(e) if x[0] == "v"}
                for j in range(i, len(b.st)):
                    q = b.st[j]
                    if any(u[1] == d[1] for u in K.all_vars(q)):
                        # an address is made of variables only; a mem-to-mem statement MSVC has too
                        direct = any(o[0] == "v" and o[1] == d[1] for o in q.src)
                        if direct and q.op == "cvt" and d[1].startswith("_l"):
                            break                     # (the slot `cvttss2si` read: il2c_lift.spill_convert)
                        if direct:
                            q.src = [e if o[0] == "v" and o[1] == d[1] else o for o in q.src]
                            b.st.pop(i - 1)
                            i -= 1
                            n += 1
                        break
                    if may_touch(q, e) or any(x[0] == "v" and x[1] in basevars for x in q.dst):
                        break
        if not n:
            return


def globals_in_place(f):
    """A global (or constant table entry) loaded once and stored several times: read at each."""
    nd, nu = K.counts(f)
    for b in f.blocks:
        for i, s in enumerate(list(b.st)):
            if s.op == "=" and len(s.src) == 1 and s.src[0][0] == "g" and s.src[0][1][:1] == "e" and s.dst and s.dst[0][0] == "v":
                d = s.dst[0]
                us = [q for q in f.stmts() if any(u[1] == d[1] for u in K.all_vars(q))]
                if nd[d[1]] == 1 and us and all(q in b.st and q.op == "=" and q.src[:1] and q.src[0][:2] == ("v", d[1]) for q in us):
                    for q in us:
                        q.src = [s.src[0]]
                    b.st.remove(s)


def doubles(f):
    """`a = t + t` is a shift; a shift of a shift one shift."""
    nd, nu = K.counts(f)
    for s in f.stmts():
        if s.op == "add" and len(s.src) == 2 and s.src[0] == s.src[1] and s.src[0][0] == "v" and s.src[0][2][:1] in "12":
            s.op, s.src = "shl", [s.src[0], ("n", 1, "1004")]
    nd, nu = K.counts(f)
    for b in f.blocks:
        i = 0
        while i < len(b.st):
            s = b.st[i]
            if s.op == "shl" and s.src[0][0] == "v" and s.src[1][0] == "n":
                for j in range(i - 1, -1, -1):
                    q = b.st[j]
                    if any(d[:2] == s.src[0][:2] for d in q.dst):
                        if q.op == "shl" and q.src[1][0] == "n" and nu[s.src[0][1]] == 1 and nd[s.src[0][1]] == 1:
                            s.src = [q.src[0], ("n", q.src[1][1] + s.src[1][1], "1004")]
                            b.st.pop(j)
                            i -= 1
                        break
            i += 1


def widths(f):
    """A constant has the width of what it is stored to or compared with."""
    for s in f.stmts():
        if s.op == "=" and len(s.src) == 1 and s.src[0][0] == "n" and s.dst and s.dst[0][0] in ("m", "g", "v"):
            s.src = [s.src[0][:2] + (s.dst[0][-1],)]
        if s.op == "OPCMP" and len(s.src) == 2 and s.src[1][0] == "n" and s.src[0][0] in ("m", "g", "v", "x"):
            s.src = [s.src[0], s.src[1][:2] + (s.src[0][-1],)]
        if s.op in ("and", "or", "xor", "add", "sub", "OPMUL") and len(s.src) == 2 and s.src[1][0] == "n" and s.dst and s.dst[0][0] in ("m", "g", "v"):
            s.src = [s.src[0], s.src[1][:2] + (s.dst[0][-1],)]


def booleans(f):
    """setcc is a compare and a choice of 1 or 0."""
    k = 0
    for b in f.blocks:
        out = []
        for s in b.st:
            if s.op == "OPSETCC" and s.dst and len(s.src) == 2:
                k += 1
                c = K.Stmt("OPCMP", [("v", "cc%d" % k, "9000")], s.src, ty="9000")
                ty = "1004"
                s.dst = [s.dst[0][:-1] + ("1004",)]
                q = K.Stmt("OPQUESTION", s.dst, [("v", "cc%d" % k, "9000"), ("n", 1, ty), ("n", 0, ty)], s.cc, ty=ty)
                out += [c, q]
            elif s.op == "OPSELECT" and s.dst and len(s.src) == 4:
                k += 1
                out += [K.Stmt("OPCMP", [("v", "cc%d" % k, "9000")], s.src[:2], ty="9000"),
                        K.Stmt("OPQUESTION", s.dst, [("v", "cc%d" % k, "9000")] + s.src[2:], s.cc, ty=s.ty)]
            else:
                out.append(s)
        b.st = out


def leas(f):
    """A constant added to a pointer, into another variable, is an address formed."""
    ptr = set()
    for s in f.stmts():
        for o in s.src + s.dst:
            for x in K.walk(o):
                if x[0] in ("m", "a"):
                    ptr |= {y[1] for y, _k in x[1] if y[0] == "v"}
    ch = True
    while ch:
        ch = False
        for s in f.stmts():
            if s.op == "=" and s.dst and s.dst[0][0] == "v" and s.src and s.src[0][0] == "v":
                a, b = s.dst[0][1], s.src[0][1]
                if (a in ptr) != (b in ptr):
                    ptr |= {a, b}
                    ch = True
    for s in f.stmts():
        if s.op in ("add", "sub") and len(s.src) == 2 and s.src[0][0] == "v" and s.src[1][0] == "n" and s.dst and s.dst[0][0] == "v" \
                and s.dst[0][1] != s.src[0][1] and s.dst[0][2][:1] in "12" and (s.op == "add" or s.src[0][1] in ptr):
            k = s.src[1][1] if s.op == "add" else -s.src[1][1]
            if s.src[0][1] in ptr or s.dst[0][1] in ptr or s.src[0][1] in ("_this",) or used_as_arg(f, s.dst[0][1]):
                s.op, s.src = "=", [("a", ((s.src[0], 1),), k)]


def used_as_arg(f, v):
    return any(q.op == "arg" and any(o[0] == "v" and o[1] == v for o in q.src) for q in f.stmts())


def dead(f):
    """What nothing reads."""
    for _k in range(4):
        nd, nu = K.counts(f)
        n = 0
        for b in f.blocks:
            k = [s for s in b.st if not (s.op not in ("call", "arg") and not s.op.startswith(("intrin", "OPMB")) and len(s.dst) == 1 and
                                         s.dst[0][0] == "v" and not s.dst[0][1].startswith("_") and not nu[s.dst[0][1]] and nd[s.dst[0][1]] < 100)]
            n += len(b.st) - len(k)
            b.st = k
        if not n:
            return


def thunk(f):
    """An adjustor thunk: the IL holds the adjusted `this` only."""
    st = f.stmts()
    ops = [s.op for s in st]
    if len(ops) == 3 and ops[0] in ("add", "sub") and ops[1:] == ["arg", "call"] and st[0].src[1][0] == "n" and st[0].src[0][:2] == ("v", "_this") and not st[2].dst:
        g = ("g", "1004")
        f.blocks[0].st = [K.Stmt(ops[0], [g], [g, st[0].src[1]], ty="1004")]


def negatives(f):
    for s in f.stmts():
        if s.op in ("add", "sub") and len(s.src) == 2 and s.src[1][0] == "n" and isinstance(s.src[1][1], int) and s.src[1][1] < 0 and s.op == "sub":
            s.op, s.src = "add", [s.src[0], ("n", -s.src[1][1], s.src[1][2])]


def casts(f):
    """`cvttss2si`: an int set from a float is a conversion before any rule takes it for a copy (Spore 00ce6660, where
    the float itself was passed on)."""
    if os.environ.get("L2C_RAISECAST", "1") != "1":
        return
    for s in f.stmts():
        if s.op == "=" and s.dst and len(s.src) == 1 and isinstance(s.dst[0][-1], str) and isinstance(s.src[0][-1], str) and \
                s.src[0][0] in ("v", "m", "g") and (s.dst[0][-1][:1] in "45e") != (s.src[0][-1][:1] in "45e"):
            s.op = "cvt"


def conversions(f):
    """An int operand of a float operation is converted first."""
    k = 0
    for b in f.blocks:
        out = []
        for s in b.st:
            if s.dst and isinstance(s.dst[0][-1], str) and s.dst[0][-1][:1] in "45e" and s.op in ("add", "sub", "OPMUL", "OPDIV"):
                for i, o in enumerate(s.src):
                    if o[0] in ("v", "m", "g") and o[-1] in ("1004", "2004"):
                        k += 1
                        t = ("v", "cv%d" % k, s.dst[0][-1])
                        out.append(K.Stmt("cvt", [t], [o], ty=t[-1]))
                        s.src = s.src[:i] + [t] + s.src[i + 1:]
            elif s.op == "=" and s.dst and len(s.src) == 1 and isinstance(s.dst[0][-1], str) and isinstance(s.src[0][-1], str) and \
                    (s.dst[0][-1][:1] in "45e") != (s.src[0][-1][:1] in "45e") and s.src[0][0] in ("v", "m", "g", "f"):
                s.op = "cvt"
            out.append(s)
        b.st = out


def structures(f):
    """Three or more dwords copied between consecutive offsets: one structure assignment."""
    nd, _nu = K.counts(f)
    lea = {}
    for s in f.stmts():
        if s.dst and s.dst[0][0] == "v" and nd[s.dst[0][1]] == 1 and s.src:
            if s.op == "=" and s.src[0][0] == "a" and len(s.src[0][1]) == 1:
                lea[s.dst[0][1]] = s.src[0][1:3]
            elif s.op == "add" and s.src[0][0] == "v" and s.src[1][0] == "n":
                lea[s.dst[0][1]] = (((s.src[0], 1),), s.src[1][1])

    def base(o, k=0):
        if k < 6 and o[0] == "m" and len(o[1]) == 1 and o[1][0][0][0] == "v" and o[1][0][0][1] in lea:
            t, c = lea[o[1][0][0][1]]
            if len(t) == 1 and t[0][1] == 1:
                return base(("m", t, o[2] + c, o[3]), k + 1)
        return o
    for b in f.blocks:
        i = 0
        while i < len(b.st):
            run = []
            j = i
            while j < len(b.st):
                s = b.st[j]
                if not (s.op == "=" and len(s.src) == 1 and s.src[0][0] in ("m", "g") and s.dst and s.dst[0][0] in ("m", "g") and
                        s.src[0][-1] == "1004" and s.dst[0][-1] == "1004" and not (s.src[0][0] == "m" and s.dst[0][0] == "m" and s.src[0][1] == s.dst[0][1])):
                    break
                if run:
                    p = run[-1]
                    ok = all((x[0] == y[0] == "g") or (x[0] == y[0] == "m" and x[1] == y[1] and y[2] - x[2] == 4)
                             for x, y in ((base(p.src[0]), base(s.src[0])), (base(p.dst[0]), base(s.dst[0]))))
                    if not ok:
                        break
                run.append(s)
                j += 1
            if len(run) >= 3:
                ty = "60%02x" % (4 * len(run))
                g = lambda o: o[:-1] + (ty,)
                b.st[i:j] = [K.Stmt("OPMBASSIGN", [g(run[0].dst[0])], [g(run[0].src[0])], ty=ty)]
            i += 1


INTRIN = {}


def rename(f):
    for s in f.stmts():
        if s.op == "OPMOD":
            s.op = "OPREM"


def homes(f):
    """A parameter's slot reused (a tail call's argument) is another variable; a register a parameter lives in is it."""
    k = 0
    for b in f.blocks:
        for i, s in enumerate(b.st):
            d = s.dst[0] if s.dst else None
            if d and d[0] == "v" and re.match(r"^_a\d+$", d[1]) and s.op == "=" and not any(b2.st and b2 is not b for b2 in b.succ):
                k += 1
                new = "h%d" % k
                s.dst = [("v", new, d[2])]
                for q in b.st[i + 1:]:
                    K.subst(q, lambda o: ("v", new) + o[2:] if o[0] == "v" and o[1] == d[1] else ("&", new) if o[0] == "&" and o[1] == d[1] else o)
    nd, nu = K.counts(f)
    reads = collections.defaultdict(list)
    for s in f.stmts():
        for u in K.all_vars(s):
            reads[u[1]].append(s)
    for b in f.blocks:
        for s in list(b.st):
            if s.op == "=" and s.dst and s.dst[0][0] == "v" and len(s.src) == 1 and s.src[0][0] == "v" and \
                    re.match(r"^_(a\d+|this)$", s.src[0][1]) and nd[s.src[0][1]] == 0 and nd[s.dst[0][1]] > 1 and nd[s.dst[0][1]] < 100 and \
                    len(reads[s.src[0][1]]) == 1 and \
                    any(q is not s and any(d[:2] == s.dst[0][:2] for d in q.dst) and any(u[1] == s.dst[0][1] for u in K.all_vars(q)) for q in f.stmts()):
                a, t = s.src[0][1], s.dst[0][1]
                b.st.remove(s)
                for q in f.stmts():
                    K.subst(q, lambda o: ("v", a) + o[2:] if o[0] == "v" and o[1] == t else o)


def globs(f):
    """A global (or a float parameter, in memory too) is read at each use, up to the next call or store to one."""
    nd, _nu = K.counts(f)
    for b in f.blocks:
        for s in list(b.st):
            if not (s.op == "=" and s.dst and s.dst[0][0] == "v" and len(s.src) == 1 and s.src[0][0] == "g" and nd[s.dst[0][1]] == 1):
                continue
            d, e = s.dst[0], s.src[0]
            if d[2] != e[-1]:
                continue
            uses = [q for q in f.stmts() if any(u[1] == d[1] for u in K.all_vars(q))]
            if d[1].startswith("_l") and any(q.op == "cvt" for q in uses):
                continue                                  # (the slot `cvttss2si` read)
            if not uses or any(any(x[0] == "v" and x[1] == d[1] for o in q.src + q.dst if o[0] != "v" for x in K.walk(o)) for q in uses):
                continue                                  # in an address it needs the register
            ok, seen, todo = set(), set(), [(b, b.st.index(s) + 1)]
            while todo:
                c, i = todo.pop()
                stop = False
                for q in c.st[i:]:
                    if any(u[1] == d[1] for u in K.all_vars(q)):
                        ok.add(id(q))
                    if q.op == "call" or q.op.startswith(("intrin", "OPMB")) or (any(x[0] == "g" for x in q.dst) and e[-1][:1] in "12"):
                        stop = True
                        break
                if not stop:
                    for n in c.succ:
                        if id(n) not in seen:
                            seen.add(id(n))
                            todo.append((n, 0))
            if all(id(q) in ok for q in uses):
                for q in uses:
                    q.src = [e if o[0] == "v" and o[1] == d[1] else o for o in q.src]
                b.st.remove(s)


def float_params(f):
    """A float parameter is read from memory."""
    nd, _nu = K.counts(f)

    def g(o):
        if o[0] == "v" and re.match(r"^_a\d+$", o[1]) and not nd[o[1]] and isinstance(o[-1], str) and o[-1][:1] in "45e":
            return ("g", o[2])
        return o
    for s in f.stmts():
        s.src = [g(o) for o in s.src]


def multiplies(f):
    """`x * 3` ..: cl's own expansion copies x in, forms it, and copies the product out."""
    k = 0
    nd, nu = K.counts(f)
    for b in f.blocks:
        i = 0
        while i < len(b.st):
            s = b.st[i]
            i += 1
            if not (s.op == "=" and s.src and s.src[0][0] == "a" and len(s.src[0][1]) == 2 and not s.src[0][2] and
                    s.src[0][1][0][0] == s.src[0][1][1][0] and s.src[0][1][0][0][0] == "v" and s.dst and s.dst[0][0] == "v"):
                continue
            x = s.src[0][1][0][0]
            k += 1
            pre = []
            cur = x
            if re.match(r"^_a\d+$", x[1]):
                t = ("v", "mi%d" % k, x[2])
                pre.append(K.Stmt("=", [t], [cur], ty=x[2]))
                cur = t
            t = ("v", "mj%d" % k, x[2])
            pre.append(K.Stmt("=", [t], [cur], ty=x[2]))
            s.src = [("a", tuple((t, z) for _o, z in s.src[0][1]), 0)]
            b.st[i - 1:i - 1] = pre
            i += len(pre)
            d, j = s.dst[0], i
            while j < len(b.st) and nu[d[1]] == 1:                      # the rest of the product
                q = b.st[j]
                if any(u[1] == d[1] for u in K.all_vars(q)):
                    if q.op == "shl" and q.src[1][0] == "n" and q.dst[0][0] == "v":
                        d = q.dst[0]
                        i = j + 1
                    else:
                        break
                j += 1
            if j < len(b.st) and nd[d[1]] == 1:
                q = b.st[j]
                if any(o[0] == "v" and o[1] == d[1] for o in q.src):     # (in an address it is used as it is)
                    t = ("v", "mo%d" % k, d[2])
                    b.st.insert(i, K.Stmt("=", [t], [d], ty=d[2]))
                    for q in b.st[i + 1:]:
                        q.src = [t if o[0] == "v" and o[1] == d[1] else o for o in q.src]
                    i += 1


def shift_copies(f):
    """A parameter shifted right by a constant is copied first."""
    k = 0
    for b in f.blocks:
        out = []
        for s in b.st:
            if s.op in ("sar", "shr") and len(s.src) == 2 and s.src[1][0] == "n" and s.src[0][0] == "v" and re.match(r"^_a\d+$", s.src[0][1]):
                k += 1
                t = ("v", "sc%d" % k, s.src[0][2])
                out.append(K.Stmt("=", [t], [s.src[0]], ty=t[2]))
                s.src = [t, s.src[1]]
            out.append(s)
        b.st = out


def selects(f):
    """(c ? 1 : 0) << 2 + 5 is c ? 9 : 5."""
    nd, nu = K.counts(f)
    for b in f.blocks:
        for i, s in enumerate(list(b.st)):
            if s.op != "OPQUESTION" or s.src[1][0] != "n" or s.src[2][0] != "n" or not s.dst:
                continue
            while True:
                d = s.dst[0]
                n = b.st.index(s) + 1
                if n >= len(b.st) or nu[d[1]] != 1 or nd[d[1]] != 1:
                    break
                q = b.st[n]
                a = None
                if q.op == "=" and q.src and q.src[0][0] == "a" and len(q.src[0][1]) == 1 and q.src[0][1][0][0][:2] == d[:2]:
                    sc, kk = q.src[0][1][0][1], q.src[0][2]
                    a = lambda v: v * sc + kk
                elif len(q.src) == 2 and q.src[0][:2] == d[:2] and q.src[1][0] == "n":
                    c = q.src[1][1]
                    a = {"shl": lambda v: v << c, "add": lambda v: v + c, "sub": lambda v: v - c, "and": lambda v: v & c, "or": lambda v: v | c}.get(q.op)
                elif q.op in ("cvt", "=") and len(q.src) == 1 and q.src[0][:2] == d[:2]:
                    a = lambda v: v
                if a is None or not q.dst or q.dst[0][0] != "v":
                    break
                ty = q.dst[0][-1]
                s.src = [s.src[0], ("n", a(s.src[1][1]), ty), ("n", a(s.src[2][1]), ty)]
                s.dst = q.dst
                b.st.remove(q)


def rmw(f):
    """`p->x |= 16`: the address is formed once."""
    k = 0
    for b in f.blocks:
        out = []
        for s in b.st:
            if s.op not in ("=", "call", "cvt") and s.dst and s.dst[0][0] == "m" and s.dst[0][2] and s.src and s.src[0] == s.dst[0]:
                k += 1
                t = ("v", "ra%d" % k, "1004")
                m = s.dst[0]
                out.append(K.Stmt("=", [t], [("a", m[1], m[2])], ty="1004"))
                z = ("m", ((t, 1),), 0, m[3])
                s.dst = [z]
                s.src = [z] + s.src[1:]
            elif s.op == "OPMBASSIGN":
                for o, put in ((s.src[0], "src"), (s.dst[0], "dst")):
                    if o[0] == "m" and o[2]:
                        k += 1
                        t = ("v", "ra%d" % k, "1004")
                        out.append(K.Stmt("=", [t], [("a", o[1], o[2])], ty="1004"))
                        setattr(s, put, [("m", ((t, 1),), 0, o[3])])
            out.append(s)
        b.st = out


def frame(f):
    """A stack object's fields: MSVC's are symbols of their own, as a static's."""
    defd, read, addr = set(), set(), collections.defaultdict(set)
    for s in f.stmts():
        for d in s.dst:
            if d[0] == "v":
                defd.add(d[1])
        for o in s.src + s.dst:
            for x in K.walk(o):
                if x[0] == "&":
                    addr[x[1]].add(s.op)
                elif x[0] == "v" and o not in s.dst:
                    read.add(x[1])
        for o in s.src + s.dst:
            for x in K.walk(o):
                if x[0] == "m":
                    for y, _k in x[1]:
                        if y[0] == "&":
                            addr[y[1]].add(s.op)
    loc = {n for n in defd | read | set(addr) if re.match(r"^_l\d+$", n)}
    out = {n for n in loc if (n in defd) != (n in read) and addr[n] <= {"OPMBASSIGN"}} | {n for n in loc if addr[n] and n in read and n not in defd}

    def g(o):
        if o[0] == "v" and o[1] in out:
            return ("g", o[2])
        if o[0] == "m" and len(o[1]) == 1 and o[1][0][0][0] in ("&", "G") and o[3][:1] == "6":
            return ("g", o[3])
        return o
    for s in f.stmts():
        s.src = [K.mapop(o, g) if o[0] != "m" else g(o) for o in s.src]
        s.dst = [g(d) for d in s.dst]


def tests(f):
    """`p->flags & 4`: loaded, then tested (34 of 39 in MSVC's IL)."""
    k = 0
    for b in f.blocks:
        out = []
        for s in b.st:
            if s.op == "and" and len(s.src) == 2 and s.src[0][0] in ("m", "g") and s.src[1][0] == "n" and s.dst and s.dst[0][0] == "v":
                k += 1
                t = ("v", "te%d" % k, "1004")
                out.append(K.Stmt("=", [t], [s.src[0][:-1] + ("1004",)], ty="1004"))
                s.src = [("v", t[1], s.dst[0][-1]), s.src[1]]
            out.append(s)
        b.st = out


def byte_results(f):
    """A call's result only ever read as a byte is one."""
    nd, nu = K.counts(f)
    ty = collections.defaultdict(set)
    for s in f.stmts():
        for u in K.all_vars(s):
            ty[u[1]].add(u[2])
    for s in f.stmts():
        if s.op == "call" and s.dst and s.dst[0][0] == "v" and nd[s.dst[0][1]] == 1 and ty[s.dst[0][1]] and ty[s.dst[0][1]] <= {"1001", "2001"}:
            s.dst = [s.dst[0][:-1] + ("1001",)]
            s.ty = "1001"


def variables(f):
    """A result used twice or more was kept in a variable: computed, then copied to it (call: 502 of 600 in MSVC's IL; used
    once, 662 of 767 are not). A scalar deleting destructor's flags are copied too (inlined operator delete)."""
    nd, _nu = K.counts(f)
    use = collections.defaultdict(set)
    for s in f.stmts():
        for u in K.all_vars(s):
            use[u[1]].add(id(s))
    rets = [s for s in f.stmts() if s.op == "OPRET" and s.src]
    k = 0
    for b in f.blocks:
        out = []
        for s in b.st:
            if s.op == "and" and s.src[0][0] == "v" and re.match(r"^_a\d+$", s.src[0][1]) and s.src[1][:2] == ("n", 1) and s.src[0][2][1:] == "001" \
                    and rets and all(q.src[0][:2] == ("v", "_this") for q in rets):
                k += 1
                t = ("v", "fl%d" % k, "1004")
                out.append(K.Stmt("=", [t], [s.src[0][:-1] + ("1004",)], ty="1004"))
                s.src = [t[:-1] + (s.src[0][2],), s.src[1]]
            out.append(s)
            if s.dst and s.dst[0][0] == "v" and len(use[s.dst[0][1]]) >= 2 and not s.dst[0][1].startswith("_") and \
                    (s.op == "call" or s.op in ("sar", "sub", "shr") or s.op.startswith("intrin")):
                d = s.dst[0]
                k += 1
                t = ("v", "va%d" % k, d[2])
                s.dst = [t]
                out.append(K.Stmt("=", [d], [t], ty=d[2]))
        b.st = out


def argtypes(f):
    for s in f.stmts():
        if s.op == "arg" and s.src and isinstance(s.src[0][-1], str) and s.src[0][-1][:1] in "45e" and s.dst:
            s.dst = [s.dst[0][:-1] + (s.src[0][-1],)]


def param_returns(f):
    """`ret` with a pointer parameter still in eax: a void function's."""
    based = {x[1] for s in f.stmts() for o in s.src + s.dst if o[0] == "m" for y, _z in o[1] for x in [y] if x[0] == "v"}
    for b in f.blocks:
        b.st = [s for s in b.st if not (s.op == "OPRET" and s.src and s.src[0][0] == "v" and re.match(r"^_a\d+$", s.src[0][1]) and s.src[0][1] in based)]


STEPS = [thunk, addresses_of, frame, float_params, homes, constants, copies, constants, fold, globs, globals_in_place, doubles, fold, dead, booleans, selects, rename,
         negatives, conversions, structures, leas, multiplies, shift_copies, frame, tests, rmw, argtypes, byte_results, variables, param_returns, widths]


def raise_(f, steps=None):
    for fn in STEPS if steps is None else steps:
        fn(f)
    return f


# ---------------------------------------------------------------------------------------------- for the C++ writer
# The same rules on lift2il's own lines, and the result written back as lift2il lines for il2c_lift's emitter: only the
# rules that change what the program does at the IL level the writer reads (not the comparison's notation), and only
# operations the writer knows.

WRITER_STEPS = ["machine", "casts", "addresses_g", "homes", "values", "copies", "values", "fold", "globs", "globals_in_place", "doubles",
                "fold", "dead", "negatives", "conversions", "leas", "rmw", "byte_results", "variables"]
BACK = {"=": "OPASSIGN", "cvt": "OPCONVERT", "arg": "OPARG", "call": "OPCALL", "br": "OPBRANCH", "OPQUESTION": None}


def for_writer(il, lf, steps=None):
    """lift2il lines -> the same function's lines with the rules applied; None where it cannot be written back."""
    if any(l.startswith("I ") and l.split()[2] in ("OPSWITCH", "OPEHSTATE", "OPEHRESUME", "OPINLINE", "OPUNSUP") for l in il):
        return None
    steps = WRITER_STEPS if steps is None else steps
    ls = machine(il, lf, writer=True) if "machine" in steps else il
    f = K.Func(lines(ls, reorder=False), views=False)
    for s in f.stmts():                          # an intrinsic (`__lift_sqrt t7`) reads its operands itself, not through
        if s.op == "call" and s.orig and len(s.orig[1]["srcs"]) > 1 and "__lift_" in s.orig[1]["srcs"][0]:    # OPARGs:
            nt = s.orig[1]["notes"]                # without them its operand's computation was dropped as dead (009d3530)
            s.src = s.src[:1] + [K.operand(t, nt.get("s%d" % (j + 1))) for j, t in enumerate(s.orig[1]["srcs"][1:])]
            s.orig = s.orig[:4] + (list(s.src),) + s.orig[5:]
    for n in steps:
        if n != "machine":
            globals()[n](f)
    return write(f)


def _ot(o, ren):
    """An operand as lift2il spells it, and its note (or None)."""
    k = o[0]
    info = getattr(o, "info", None)
    if k == "v":
        return "%s:%s" % (ren(o[1]), o[2]), None
    if k == "n":
        return "%d:%s" % (o[1], o[2]), None
    if k == "g":
        if not info or not info[0]:
            raise ValueError("a global without its name")
        return "%s:%s" % (info[0], o[1]), None
    if k == "G":
        if not info or not info[0]:
            raise ValueError("an address without its name")
        return "%s:1004" % info[0], info[1]
    if k == "&":
        return "%s:1004" % ren(o[1]), "&"
    if k in ("m", "a"):
        parts, disp = [], o[2]
        for x, sc in o[1]:
            if x[0] == "G":
                xi = getattr(x, "info", None)
                if not xi or not xi[0]:
                    raise ValueError("an address without its name")
                parts.append("%s:1004" % xi[0])
                disp += xi[2]
            elif x[0] == "v":
                parts.append("%s:%s%s" % (ren(x[1]), x[2], "*%d" % sc if sc != 1 else ""))
            else:
                raise ValueError("address term " + repr(x))
        t = "+".join(parts) + ("+%d" % disp if disp else "")
        return "[%s]:%s" % (t, o[3] if k == "m" else "1004"), "&" if k == "a" else None
    raise ValueError("operand " + repr(o))


def write(f):
    names = {}

    def ren(n):
        if re.match(r"^(_\w+|t\d+)$", n):
            return n
        return names.setdefault(n, "t%d" % (90000 + len(names)))
    lab, out, k = {}, [], [0]
    order = [b for b in f.blocks]
    for i, b in enumerate(order):
        lab[id(b)] = (getattr(b, "labs", None) or ["%x" % (0xf0000000 + i)])[0]

    def addr(s):
        if s.orig:
            return s.orig[0].split()[1]
        return "%x" % (0xe0000000 + len(out))
    tgt = {id(b.succ[0]) for b in order if b.st and b.st[-1].op == "br"}
    for i, b in enumerate(order):
        last = b.st[-1] if b.st else None
        fall = b.succ[1] if last is not None and last.op == "br" else (b.succ[0] if b.succ else None)
        if fall is not None and (last is None or last.op != "OPRET") and (i + 1 >= len(order) or fall is not order[i + 1]):
            tgt.add(id(fall))
    for i, b in enumerate(order):
        if getattr(b, "labs", None) or id(b) in tgt:
            out.append("L %s" % lab[id(b)])
        if not b.st and not b.succ:                  # the end
            continue
        for s in b.st:
            if s.orig and (s.op, s.dst, s.src, s.cc) == tuple(s.orig[2:]) and not any(
                    x[0] in ("v", "&") and not re.match(r"^(_\w+|t\d+)$", x[1]) for o in s.src + s.dst for x in K.walk(o)):
                if s.op != "br":
                    out.append(s.orig[0])
                    continue
            out.append(_line(s, addr(s), ren, b, lab))
        nxt = order[i + 1] if i + 1 < len(order) else None
        last = b.st[-1] if b.st else None
        if last is not None and last.op == "OPRET":
            continue
        fall = b.succ[1] if last is not None and last.op == "br" else (b.succ[0] if b.succ else None)
        if fall is not None and fall is not nxt:
            out.append("I %s OPGOTO 0 0 |  <- s0:0 -> ; s0=L%s" % (addr(last) if last else "e0000000", lab[id(fall)]))
    return out


def _line(s, a, ren, b, lab):
    if s.op == "br":
        c, _n = _ot(s.src[0], ren)
        more = "".join(" %s=%s" % kv for kv in (s.orig[1]["notes"].items() if s.orig else ()) if kv[0] not in ("cc", "s0"))
        return "I %s OPBRANCH 0 0 |  <- s0:0 %s -> ; cc=%s s0=L%s%s" % (a, c, s.cc, lab[id(b.succ[0])], more)
    op = BACK.get(s.op, s.op)
    if op is None or s.op.startswith(("intrin", "OPMB", "MB")) or s.op in ("switch", "goto"):
        raise ValueError("op " + s.op)
    if s.op == "=" and s.src and s.src[0][0] == "a":
        op = "lea"
    elif s.op == "=" and s.orig and s.orig[1]["op"] in ("mov",) and s.src and s.src[0][0] == "m":
        op = "mov"
    notes = []
    srcs = []
    for j, o in enumerate(s.src):
        t, n = _ot(o, ren)
        srcs.append(t)
        if n:
            notes.append("s%d=%s" % (j, n))
    if s.op == "call" and s.orig and len(s.src) == 1:    # the call's arguments, as the line listed them
        srcs += s.orig[1]["srcs"][1:]
    dsts = [_ot(d, ren)[0] for d in s.dst]
    if s.cc:
        notes.insert(0, "cc=%s" % s.cc)
    if s.orig:
        notes += ["%s=%s" % kv for kv in s.orig[1]["notes"].items() if not re.match(r"^(s\d+|cc|d\d+)$", kv[0])]
    return "I %s %s 0 0 | %s <- %s%s" % (a, op, " ".join(dsts), " ".join(srcs), " ; " + " ".join(notes) if notes else "")
