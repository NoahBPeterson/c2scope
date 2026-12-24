"""Loads the original does twice where cl would load once (il2c_lift.unit, /O2).

c2 turns two reads of one location into one load when nothing between them can write it (docs/c2/loadcse.md, opt.md
section 5). So where the retail code reads `[esi+0x3c]` again with no call and no store in between, its source read
the location through two spellings c2 does not know to be one: a container's inline `size()` (two reads through its
`this`: an alias variable) and then `v[i]`, a null test and a dereference of the pointer. The lift, which has one
spelling for both, loads once, and everything after it changes: registers, the block's length, every later offset.

mark(il) finds those reads in lift2il's IL (available-loads dataflow with c2's kill table) and adds the note `rl=1`
to their lines; il2c_lift writes them as volatile reads, which c2 never joins. `sizes(text)` then writes the commonest
one as its source has it: `p = this + 60; (p[1] - p[0]) >> 4`, the two reads of an inline size() through one pointer
variable, where the later read needs no volatile.
"""
import collections, os
import textre as re

INT = {"1004": 4, "2004": 4, "1001": 1, "2001": 1, "1002": 2, "2002": 2, "b001": 1, "e004": 4}
MEM = re.compile(r"\[([^\]]+)\]:([0-9a-f]{4})")
GLOB = re.compile(r"(\?g_[0-9a-f]{8})@@3HA:([0-9a-f]{4})")
PLAIN = {"OPASSIGN", "OPCMP", "OPBRANCH", "OPGOTO", "OPARG", "OPSETCC", "OPSELECT", "OPRET", "OPSWITCH", "lea"}


def _split(l):
    """(address, op, the dst text, the src text, notes text) of an `I` line."""
    f = l.split(None, 5)
    rest = f[5] if len(f) > 5 else ""
    rest = rest.split("|", 1)[1] if "|" in rest else rest
    rest, _, nt = rest.partition(" ; ")
    d, _, s = rest.partition("<-")
    return f[1], f[2], d.strip(), s.strip(), nt


def _blocks(il):
    """Blocks as (first, end) line ranges, and the successors."""
    starts = {0}
    lab = {}
    for k, l in enumerate(il):
        if l.startswith("L "):
            starts.add(k)
            lab["L" + l.split()[1]] = k
        elif l.startswith("I ") and l.split(None, 3)[2] in ("OPBRANCH", "OPGOTO", "OPRET", "OPSWITCH"):
            starts.add(k + 1)
    s = sorted(x for x in starts if x < len(il))
    bl = [(a, b) for a, b in zip(s, s[1:] + [len(il)])]
    at = {a: n for n, (a, _b) in enumerate(bl)}
    succ = [[] for _ in bl]
    for n, (a, b) in enumerate(bl):
        last = next((il[k] for k in range(b - 1, a - 1, -1) if il[k].startswith("I ")), "")
        op = last.split(None, 3)[2] if last else ""
        tg = re.findall(r"\bs0=(L[0-9a-f]+)", last)
        if op in ("OPBRANCH", "OPGOTO"):
            succ[n] += [at[lab[t]] for t in tg if t in lab]
        if op == "OPSWITCH":
            for t in set(re.findall(r":(L[0-9a-f]+)", last)) | set(re.findall(r"\bdef=(L[0-9a-f]+)", last)):
                if t in lab:
                    succ[n].append(at[lab[t]])
        if op not in ("OPGOTO", "OPRET", "OPSWITCH") and n + 1 < len(bl):
            succ[n].append(n + 1)
    return bl, succ


class _State:
    def __init__(self, avail=(), copy=(), plus=()):
        self.avail = set(avail)                  # location keys a load would find: (base text, offset, size)
        self.copy = dict(copy)                   # temporary -> the variable it copies
        self.plus = dict(plus)                   # temporary -> (the variable it is a constant past, the constant)
        self.last = None                         # the location the line before wrote
        self.taken = ()                          # frame slots whose address is taken (mark)

    def clone(self):
        st = _State(self.avail, self.copy, self.plus)
        st.taken = self.taken
        return st

    def meet(self, o):
        a = self.avail & o.avail
        c = {k: v for k, v in self.copy.items() if o.copy.get(k) == v}
        p = {k: v for k, v in self.plus.items() if o.plus.get(k) == v}
        ch = a != self.avail or c != self.copy or p != self.plus
        self.avail, self.copy, self.plus = a, c, p
        return ch

    def root(self, t):
        return self.copy.get(t, t)

    def key(self, inner, ty):
        m = re.match(r"^(.*?)\+(-?\d+)$", inner)
        base, off = (m.group(1), int(m.group(2))) if m else (inner, 0)
        base = re.sub(r"\b(t\d+|_this|_a\d+|_l\d+):1004", lambda q: self.root(q.group(1)), base)
        if base in self.plus:                           # (`lea ecx, [this+28]`: [ecx+4] is [this+32])
            base, off = self.plus[base][0], off + self.plus[base][1]
        return base, off, INT[ty]

    def define(self, t):
        for k in [k for k, v in self.copy.items() if v == t or k == t]:
            del self.copy[k]
        self.plus = {k: v for k, v in self.plus.items() if k != t and v[0] != t}
        self.avail = {x for x in self.avail if not re.search(r"(?<!\w)%s(?!\w)" % re.escape(t), x[0])}
        if t[0] == "_":
            self.avail.discard(("&" + t, 0, 4))

    def store(self, key):
        b, o, n = key
        if b.startswith("?g"):
            self.avail = {x for x in self.avail if x[0].startswith("?g") and x[0] != b}
        else:
            const = re.match(r"^(t\d+|_this|_a\d+)$", b)
            self.avail = {x for x in self.avail if const and x[0] == b and (x[1] + x[2] <= o or o + n <= x[1])}
            # (a frame slot: the store may reach it)
        self.avail.add(key)


def _walk(st, l, marks=None, k=None):
    """One line's effect on the state; marks (a set) takes k when the line reads an available location."""
    if not l.startswith("I "):
        return
    _a, op, d, s, _nt = _split(l)
    dm, dg = MEM.match(d), GLOB.match(d)
    if op == "OPCALL":
        reads = MEM.findall(s.split(" ")[0])
    else:
        reads = MEM.findall(s)
    keys = [st.key(i, t) for i, t in reads if t in INT]
    keys += [(g, 0, INT[t]) for g, t in GLOB.findall(s) if t in INT]
    if st.taken and "s0=&" not in _nt:               # a frame slot whose address is taken: memory too
        keys += [("&" + v, 0, INT[t]) for v, t in re.findall(r"(?<!\S)(_[al]\d+):([0-9a-f]{4})", s) if v in st.taken and t in INT]
    wr = None
    if dm and dm.group(2) in INT:
        wr = st.key(dm.group(1), dm.group(2))
    elif dg and dg.group(2) in INT:
        wr = (dg.group(1), 0, INT[dg.group(2)])
    for key in keys:
        # (a compare right after a write of the location reads the flags that write left, `add [m], -1; jne`)
        if key in st.avail and key != wr and marks is not None and not (op == "OPCMP" and key == st.last):
            marks.add(k)
        st.avail.add(key)
    st.last = wr
    if op == "OPCALL" or not (op in PLAIN or op.islower()):
        st.avail = set()
        st.copy = {a: b for a, b in st.copy.items() if not b.startswith("_l")}
    if dm or dg:
        if wr is None:
            st.avail = set()
        else:
            st.store(wr)
    for t in re.findall(r"(?:^|\s)(t\d+|_this|_a\d+|_l\d+):[0-9a-f]{4}", re.sub(r"\[[^\]]*\]:\w+", "", d)):
        st.define(t)
        if op == "OPASSIGN":
            m = re.match(r"^(t\d+|_this|_a\d+):1004$", s)
            if m and m.group(1) != t and re.match(r"^t\d+:1004$", d):
                st.copy[t] = st.root(m.group(1))
        if op == "add" and os.environ.get("L2C_RLPLUS", "0") == "1":     # (off: c2 reloads through such an alias by itself)
            m = re.match(r"^(t\d+|_this|_a\d+):1004 (-?\d+):1004$", s)
            if m and m.group(1) != t and re.match(r"^t\d+:1004$", d):
                r = st.root(m.group(1))
                st.plus[t] = (st.plus[r][0], st.plus[r][1] + int(m.group(2))) if r in st.plus else (r, int(m.group(2)))


def mark(il):
    """(the lines with `rl=1` on every read of a location still available, how many)."""
    bl, succ = _blocks(il)
    IN = [None] * len(bl)
    IN[0] = _State()
    IN[0].taken = {m.group(1) for l in il if "s0=&" in l for m in [re.search(r"<- (_[al]\d+):", l)] if m}
    work = [0]
    n = 0
    while work and n < 20000:
        n += 1
        b = work.pop(0)
        st = IN[b].clone()
        for k in range(*bl[b]):
            _walk(st, il[k])
        for q in succ[b]:
            if IN[q] is None:
                IN[q] = st.clone()
                ch = True
            else:
                ch = IN[q].meet(st)
            if ch and q not in work:
                work.append(q)
    marks = set()
    for b, (a, e) in enumerate(bl):
        if IN[b] is None:
            continue
        st = IN[b].clone()
        for k in range(a, e):
            _walk(st, il[k], marks, k)
    for k in sorted(marks):                       # a second jump on one cmp's flags (`cmp; jb; ja`): not a reload
        q = [x for x in range(max(0, k - 4), k) if il[x].startswith("I ")][-2:]
        if " OPCMP " in il[k] and len(q) == 2 and " OPCMP " in il[q[0]] and " OPBRANCH " in il[q[1]] and \
                il[q[0]].split(" <- ")[1] == il[k].split(" <- ")[1] and q[0] not in marks:
            marks.discard(k)
    out = [l + (" rl=1" if " ; " in l else " ; rl=1") if k in marks else l for k, l in enumerate(il)]
    return out, len(marks)


# ---- in the C++ text

_A = r"\(char\*\)\((?P<%s>(?:\(int\)\(self\)|t\d+|a\d+))\)"
_LD = r"\*\(int\*\)\(" + _A + r"(?: \+ (?P<%s>\d+))?\)"


def sizes(text):
    """`t1 = [B+K+4]; t2 = t1 - [B+K];` where a later volatile read (mark's) is of [B+K]: the two reads through one
    pointer variable (an inline size()'s `this`), the volatile dropped."""
    lines = text.split("\n")
    p1 = re.compile(r"^(\s+)(t\d+) = \(int\)\(" + _LD % ("b", "k") + r"\);$")
    n = 0
    k = 0
    while k + 1 < len(lines):
        m1 = p1.match(lines[k])
        m2 = m1 and re.match(r"^\s+(t\d+) = \(int\)\(%s - \(int\)" % m1.group(2) + _LD % ("b", "k") + r"\);$", lines[k + 1])
        if not m2 or m1.group("b") != m2.group("b") or int(m1.group("k") or 0) != int(m2.group("k") or 0) + 4:
            k += 1
            continue
        b, o = m2.group("b"), int(m2.group("k") or 0)
        vol = "*(volatile int*)((char*)(%s)%s)" % (b, " + %d" % o if o else "")
        rest = [q for q in range(k + 2, len(lines)) if vol in lines[q]]
        # up to the function's end
        end = next((q for q in range(k, len(lines)) if lines[q] == "}"), len(lines))
        rest = [q for q in rest if q < end]
        if not rest or not o:
            k += 1
            continue
        v = "il2c_v%d" % n
        n += 1
        ind = m1.group(1)
        new = [ind + "%s = (char*)(%s) + %d;" % (v, b, o),
               ind + "%s = (int)(*(int*)(%s + 4) - *(int*)%s);" % (m2.group(1), v, v)]
        if len(re.findall(r"\b%s\b" % m1.group(2), "\n".join(lines))) > 3:
            new.insert(1, ind + "%s = (int)(*(int*)(%s + 4));" % (m1.group(2), v))
            new[2] = ind + "%s = (int)(%s - *(int*)%s);" % (m2.group(1), m1.group(2), v)
        for q in rest:
            lines[q] = lines[q].replace(vol, vol.replace("volatile ", ""))
        lines[k:k + 2] = new
        # its declaration: at the body's head
        h = next((q for q in range(k, -1, -1) if lines[q] == "{"), None)
        if h is None:
            return text
        lines.insert(h + 1, "    char* %s;" % v)
        k += 3
    return "\n".join(lines) if n else text


def selfsub(text):
    """`t1 = [B+K]; t2 = t1 - t1` (`mov edx, esi; sub edx, esi`: the end of a range less itself, an inline `erase(begin,
    end)` copying nothing) with [B+K-4] loaded beside it: the two loads through one pointer (a vector read through its
    inline method's `this`) and the first operand straight, which c2 does not know to be equal (Spore 0084b1f0)."""
    lines = text.split("\n")
    n = 0
    for k in range(len(lines)):
        m = re.match(r"^(\s+)(t\d+) = \(int\)\((t\d+) - (t\d+)\);$", lines[k])
        if not m or m.group(3) == m.group(4):
            continue
        ind, d, c, a = m.groups()
        near = range(max(0, k - 8), k)
        kc = next((q for q in near if lines[q] == "%s%s = (int)(%s);" % (ind, c, a)), None)
        ka = next((q for q in near if re.match(r"^%s%s = \(int\)\(" % (ind, a) + _LD % ("b", "k") + r"\);$", lines[q])), None)
        if kc is None or ka is None or len(re.findall(r"\b%s\b" % c, text)) != 3:
            continue
        ma = re.search(_LD % ("b", "k"), lines[ka])
        b, o = ma.group("b"), int(ma.group("k") or 0)
        kb = next((q for q in near if q != ka and (x := re.match(r"^%s(t\d+) = \(int\)\(" % ind + _LD % ("b", "k") + r"\);$",
                                                                lines[q])) and x.group("b") == b and
                   int(x.group("k") or 0) == o - 4), None)
        h = next((q for q in range(k, -1, -1) if lines[q] == "{"), None)
        if o < 4 or kb is None or h is None:
            continue
        v = "il2c_e%d" % text.count("char* il2c_e")
        n += 1
        lines[k] = "%s%s = (int)(*(int*)((char*)(%s) + %d) - %s);" % (ind, d, b, o, a)
        lines[ka] = "%s%s = (int)(*(int*)(%s + 4));" % (ind, a, v)
        lines[kb] = re.match(r"^\s+t\d+ = ", lines[kb]).group(0) + "(int)(*(int*)%s);" % v
        lines[kc] = None
        f = min(ka, kb)
        lines[f] = "%s%s = (char*)(%s) + %d;\n%s" % (ind, v, b, o - 4, lines[f])
        lines[h] = lines[h] + "\n    char* %s;" % v
        return selfsub("\n".join(l for l in lines if l is not None and l != "    int %s;" % c)) if n < 6 else text
    return text


def keep(il):
    """(il, n): the loads kept in a register although their one use could read memory (`mov eax, [m]; test eax, eax`)
    read in the compare itself, marked rl=1. c2 folds a single-use load into the compare (docs/c2/isel.md 7.1), so the
    source read it in a way it does not fold (Spore 0113f9b0, 0112c880, 008dcb70)."""
    out, n = list(il), 0
    cnt = collections.Counter(re.findall(r"\bt\d+(?=:)", "\n".join(x for x in il if x.startswith("I "))))
    for k, l in enumerate(il):
        m = re.match(r"^I \S+ OPASSIGN \S+ \S+ \| (t\d+):(1004|2001|1001) <- (?:\[[^\]]+\]|\?g_[0-9a-f]{8}@@3HA):(1004|2001|1001)"
                     r"\s*$", l)
        if not m or m.group(2) != m.group(3) or cnt[m.group(1)] != 2:
            continue
        t = m.group(1)
        for q in range(k + 1, min(k + 12, len(il))):
            x = il[q]
            if not x.startswith("I "):
                break
            _a, op, d, s, _nt = _split(x)
            if re.search(r"\b%s:" % t, x):
                ops = s.split(" ")
                if op == "OPCMP" and "[" not in s and ops[0].startswith(t + ":"):
                    # (read in the operand itself: cl folds the volatile load of a variable's initializer again)
                    mem = re.search(r"<- (\S+)\s*$", l).group(1)
                    if not any(re.search(r"\| %s:" % b, il[p]) for p in range(k + 1, q)
                               for b in re.findall(r"\bt\d+|_\w+", mem)):
                        out[q] = re.sub(r"(?<!\S)%s:\w+" % t, lambda _m: mem, x.rstrip()) + (
                            " rl=1" if " ; " in x else " ; rl=1")
                        out[k] = None
                        n += 1
                break
            if op == "OPCALL" or "[" in d or d.startswith("?g") or op in ("OPBRANCH", "OPRET", "OPGOTO"):
                break
    return [x for x in out if x is not None], n


def muls(text):
    """`t = u << K` written `u * 2**K`. An element address or a size is a multiplication in the source, and c2 treats
    the two apart although both end as `shl`: `(x >> 5) << 5` is one `and`, `(x >> 5) * 32` stays `sar; shl`, and the
    mask of `(x & 0x3fffffff) << 6` goes while that of `* 64` stays (Spore 00d05140, 010f1a10). Bits put together
    with `|` stay shifts."""
    def one(m):
        if int(m.group(4)) > 12 or int(m.group(4)) == 8 or re.search(r"(?m)^.*(?:\| *\(*%s\b|\b%s\)* *\|).*$" % (m.group(2), m.group(2)), text):
            return m.group(0)
        return "%s%s = (int)(%s * (int)%d);" % (m.group(1), m.group(2), m.group(3), 1 << int(m.group(4)))
    return re.sub(r"(?m)^(\s+)(t\d+) = \(int\)\((t\d+|\(int\)\(\w+\)) << \(int\)(\d+)\);$", one, text)


def registrar(text):
    """An inline method of a member object that stores two pointers and tests both (`r.p = f(); r.q = this; r.ids = ..;
    if (r.p && r.q) r.p->add(r.q, ..)`: EA's message registration). cl drops a null test of a pointer the function
    has read through before; read through the object's `this`, an alias of the member, the test stays (Spore 00e03620,
    00e010c0). The stores and the two tests go through one pointer."""
    lines = text.split("\n")
    st = re.compile(r"^(\s+)\*\(int\*\)\(\(char\*\)\((t\d+|\(int\)\(self\))\) \+ (\d+)\) = \(int\)\((t\d+|\(int\)\(self\))\);$")
    n = 0
    for k in range(len(lines)):
        a = st.match(lines[k])
        if not a:
            continue
        b = next((x for x in (st.match(l) for l in lines[k + 1:k + 4]) if x and x.group(2) == a.group(2) and
                  int(x.group(3)) == int(a.group(3)) + 4), None)
        if not b or a.group(4) == b.group(4):
            continue
        P, Q, B, K = a.group(4), b.group(4), a.group(2), int(a.group(3))
        zero = r"(?:\(int\)0|t\d+)"
        for q in range(k + 1, min(k + 12, len(lines) - 1)):
            m = re.match(r"^(\s+)if \(%s != (%s)\) \{$" % (re.escape(P), zero), lines[q])
            m2 = m and re.match(r"^\s+if \(%s != (%s)\) \{$" % (re.escape(Q), zero), lines[q + 1])
            m3 = re.match(r"^(\s+)if \(%s != (%s) && %s != (%s)\) \{$" % (re.escape(P), zero, re.escape(Q), zero), lines[q])
            if not (m2 or m3):
                if "if (" in lines[q] or lines[q].strip() in ("}", "{"):
                    break
                continue
            h = next((x for x in range(k, -1, -1) if lines[x] == "{"), None)
            if h is None:
                break
            v = "il2c_r%d" % text.count("char* il2c_r")
            at = lambda d: "*(int*)(%s%s)" % (v, " + %d" % d if d else "")
            if m2:
                lines[q] = "%sif (%s != %s) {" % (m.group(1), at(0), m.group(2))
                lines[q + 1] = re.sub(r"if \(.* != ", lambda _m: "if (%s != " % at(4), lines[q + 1])
            else:
                lines[q] = "%sif (%s != %s && %s != %s) {" % (m3.group(1), at(0), m3.group(2), at(4), m3.group(3))
            for x in range(k, q):
                for d in (0, 4, 8, 12, 16):
                    w = "*(int*)((char*)(%s) + %d) = " % (B, K + d)
                    if lines[x].strip().startswith(w):
                        lines[x] = lines[x].replace(w, "%s = " % at(d), 1)
            lines[k] = "%s%s = (char*)(%s) + %d;\n%s" % (a.group(1), v, B, K, lines[k])
            lines[h] += "\n    char* %s;" % v
            return registrar("\n".join(lines)) if n < 3 else "\n".join(lines)
    return text


def twice(text):
    """`t = [m]; if (t) { .. if (t) .. }`: cl drops the second test of a variable it has tested. Tested in memory first
    and loaded after (one load all the same), it stays: a smart pointer's `if (p) p->release()`, whose inline
    `delete this` tests again (Spore 006f1e20)."""
    lines = text.split("\n")
    for k in range(len(lines) - 2):
        d = re.match(r"^(\s+)(t\d+) = \(int\)\((\*\(int\*\)\(.*\))\);$", lines[k])
        if not d or not (m := re.match(r"^%sif \(%s != \(int\)0\) \{$" % (d.group(1), d.group(2)), lines[k + 1])):
            continue
        ind, t, load = d.groups()
        e = next((q for q in range(k + 2, len(lines)) if lines[q].startswith(ind + "}")), None)
        if e is None or not any(re.match(r"^\s+if \(%s != \(int\)0\) \{$" % t, x) for x in lines[k + 2:e]) or \
                any(re.search(r"\b%s\b" % t, x) for x in lines[:k] + lines[e:] if not re.match(r"^\s+int %s;$" % t, x)):
            continue
        lines[k:k + 2] = ["%sif (%s != (int)0) {" % (ind, load), "    " + lines[k]]
    return "\n".join(lines)


_RET = re.compile(r"^\s+return ?([^;]*);$")


def _ret_at(lines, q):
    """The value returned from line q on (through closing braces, `t = v; return (bool)(t);`), and the lines it takes."""
    n = q
    while n < len(lines) and lines[n].strip() == "}" and lines[n] != "}":
        n += 1
    d = re.match(r"^\s+(t\d+) = ([^;]*);$", lines[n]) if n < len(lines) else None
    r = _RET.match(lines[n + 1]) if d and n + 1 < len(lines) else None
    if d and r and re.search(r"\b%s\b" % d.group(1), r.group(1)):
        return r.group(1).replace(d.group(1), "(%s)" % d.group(2)), n + 2
    if n < len(lines) and lines[n] == "}":
        return "", q                                   # the end of a void function
    r = _RET.match(lines[n]) if n < len(lines) else None
    return (r.group(1), n + 1) if r else (None, q)


def _plain(l):
    """A statement's text without int casts, spare parentheses and the numbers of the stand-in classes."""
    l = re.sub(r"\((?:unsigned )?int\)", "", l.strip())
    for _ in range(4):
        l = re.sub(r"(?<![\w*>])\((-?\w+)\)", r"\1", l)
    return re.sub(r"il2c_vc\d+", "il2c_vc", l)


def joinzero(text):
    """`if (p) { t = p->f(); g(t); return r; } z = 0; g(z); return r;`: `g(p ? p->f() : 0)`, whose short tail cl copied
    into both arms (docs/c2/il_fg.md 8) after the 0 had its register; written twice the 0 is an immediate (Spore
    01064f00, 00efc120, 00cf17b0). The tail may be several statements."""
    lines = text.split("\n")
    for k in range(4, len(lines)):
        z = re.match(r"^(\s+)(t\d+) = \(int\)\(\(int\)0\);$", lines[k])
        if not z or lines[k - 1] != z.group(1) + "}" or k + 1 >= len(lines):
            continue
        ind, t0 = z.groups()
        f = next((q for q in range(k - 2, -1, -1) if lines[q].startswith(ind) and lines[q][len(ind)] != " "), None)
        if f is None or not lines[f].startswith(ind + "if ("):
            continue
        arm = lines[f + 1:k - 1]
        if len(arm) < 2:
            continue
        nr = 1
        if len(arm) > 1 and re.match(r"^\s+t\d+ = ", arm[-2]) and _RET.match(arm[-1]) and \
                re.match(r"^\s+(t\d+) = ", arm[-2]).group(1) in arm[-1]:
            nr = 2
        v1, _e = _ret_at(arm, len(arm) - nr)
        core = arm[:-nr]
        if v1 is None:
            continue
        tail = []
        for l in lines[k + 1:k + 9]:
            if not l.startswith(ind) or l[len(ind):len(ind) + 1] in (" ", "}", "") or not l.endswith(";") or \
                    l.strip().startswith("return"):
                break
            tail.append(l)
        for n in range(min(len(tail), len(core) - 1), 0, -1):
            A, Z = core[-n:], tail[:n]
            if "(" not in _plain(Z[-1]) or not any(re.search(r"\b%s\b" % t0, x) for x in Z):
                continue
            mp, t1, ok, nested = {}, set(), True, None
            for q_, (x, y) in enumerate(zip(A, Z)):
                if nested is None and len(re.findall(r"\b%s\b" % t0, y)) == 1:     # g(.., p->f()): the value in place
                    m_ = re.match("^" + re.escape(y.strip()).replace("\\(%s\\)" % t0, t0).replace(t0, r"\((.+)\)") + "$",
                                  x.strip())
                    if m_ and "(" in m_.group(1) and m_.group(1).count("(") == m_.group(1).count(")") and not any(
                            re.search(r"\b%s\b" % t0, w) for w in Z[q_ + 1:]):
                        nested = m_.group(1)
                        t1.add(t0)
                        A = A[:q_] + [x[:len(x) - len(x.lstrip())] + y.strip()] + A[q_ + 1:]
                        x = A[q_]
                        x, y = x.replace(t0, "0"), y.replace(t0, "0")
                x, y = _plain(x), _plain(y)
                rx, ry = re.match(r"^t\d+ = ", x), re.match(r"^t\d+ = ", y)
                if ry and not rx:                       # (a call's result, read by nobody)
                    y = y[ry.end():]
                elif rx and not ry:
                    x = x[rx.end():]
                a, b = re.findall(r"\w+|\W", x), re.findall(r"\w+|\W", y)
                if len(a) != len(b):
                    ok = False
                    break
                for p, q in zip(a, b):
                    if q == t0:
                        if p != "0":
                            t1.add(p)
                    elif p != q and not (re.match(r"^t\d+$", p) and re.match(r"^t\d+$", q) and mp.setdefault(q, p) == p):
                        ok = False
                        break
                if not ok:
                    break
            if not ok or len(t1) != 1 or not re.match(r"^t\d+$", next(iter(t1))):
                continue
            t = t1.pop()
            early = core[:-n]
            if nested is not None:
                early = early + ["%s    %s = (int)(%s);" % (ind, t, nested)]
            mine = {m.group(1) for m in (re.match(r"^\s+(t\d+) = ", x) for x in A) if m}
            armdefs = {m.group(1) for m in (re.match(r"^\s+(t\d+) = ", x) for x in early) if m}
            used = set(re.findall(r"\bt\d+\b", "\n".join(A))) - mine
            if t not in armdefs or (used & armdefs) - {t}:
                continue
            e = k + 1 + n
            v2, _e = _ret_at(lines, e)
            if v1 != v2:
                continue
            new = [lines[f]] + early + [ind + "} else {", "%s    %s = (int)((int)0);" % (ind, t), ind + "}"] + \
                [x[4:] for x in A]
            return joinzero("\n".join(lines[:f] + new + lines[e:]))
    return text


def element(text):
    """`x = *(a + i); p = a + i; .. *(p + 4)`: an element's address, whose first use cl folds into `[a + i]` and whose
    sum it keeps for the others (`mov ebx, [ecx+edx]; add ecx, edx`): p first, every read through it (Spore
    00c62750)."""
    lines = text.split("\n")
    n = 0
    for k in range(len(lines)):
        m = re.match(r"^(\s+)(t\d+) = \(int\)\((t\d+) \+ (t\d+)\);$", lines[k])
        if not m:
            continue
        ind, p, a, b = m.groups()
        use = re.compile(r"\*\((unsigned char|unsigned short|short|char|int|float)\*\)\(\(char\*\)\((%s|%s)\) \+ (%s|%s)( \+ \d+)?\)"
                         % (a, b, a, b))
        first = None
        for q in range(k - 1, max(0, k - 5), -1):
            l = lines[q]
            if not l.startswith(ind) or l[len(ind)] == " " or not re.match(r"^\s+t\d+ = [^;]*;$", l) or \
                    re.match(r"^\s+(%s|%s|%s) = " % (a, b, p), l) or re.search(r"\b%s\b" % p, l):
                break
            u = use.search(l)
            if u and u.group(2) != u.group(3):
                first = q
        if first is None:
            continue
        mv = lines.pop(k)
        for q in range(first, k):
            lines[q] = use.sub(lambda u: "*(%s*)((char*)(%s)%s)" % (u.group(1), p, u.group(4) or "")
                               if u.group(2) != u.group(3) else u.group(0), lines[q])
        lines.insert(first, mv)
        n += 1
    return "\n".join(lines) if n else text


def ranges(text):
    """`t = x + -27; if ((unsigned)t <= 1)` is `x >= 27 && x <= 28`: cl writes the range test as `add x, -27; cmp x, 1;
    ja` and the subtraction, spelled out, as `sub x, 27` (Spore 00834f30; of 4,606 rows 21 hold a range test and no
    `sub` one)."""
    def one(m):
        ind, t, x, k, pre, op, n = m.groups()
        if len(re.findall(r"\b%s\b" % t, text)) != 3:
            return m.group(0)
        lo = -int(k.strip("()"))
        hi = lo + int(n)
        c = "%s >= (int)%d && %s <= (int)%d" if op == "<=" else "%s < (int)%d || %s > (int)%d"
        return "%sif (%s) {" % (pre, c % (x, lo, x, hi))
    return re.sub(r"(?m)^(\s+)(t\d+) = \(int\)\((t\d+) \+ \(int\)(\(?-?\d+\)?)\);\n(\s+)if \(\(unsigned int\)\(\2\) (<=|>) "
                  r"\(unsigned int\)(\d+)\) \{$", one, text)


_ARG = re.compile(r"^dword ptr \[esp \+ (0x[0-9a-f]+|\d+)\]$")


def copied_params(ins):
    """The parameters (a4 ..) the function's first block loads and stores back to their own places unchanged: the
    place belongs to a second variable, a copy of the parameter (`for (T* p = first; ..)` with p spilled). The
    parameter itself would only be loaded."""
    depth, reg, out = 0, {}, set()
    for i in ins:
        m, ops = i.mnemonic, i.op_str.split(", ")
        if m[0] == "j" or m in ("ret", "call"):
            break
        if m == "push":
            depth += 4
            continue
        if m == "sub" and ops[0] == "esp" and ops[1][:1].isdigit():
            depth += int(ops[1], 0)
            continue
        if m == "mov":
            s, d = (x and int(x.group(1), 0) - depth for x in (_ARG.match(ops[1]), _ARG.match(ops[0])))
            if s is not None and s > 0:
                reg[ops[0]] = s
                continue
            if d is not None and d > 0 and reg.get(ops[1]) == d:
                out.add("a%d" % d)
                continue
            if ops[1] in reg and len(ops[0]) == 3:
                reg[ops[0]] = reg[ops[1]]
                continue
        reg.pop(ops[0], None)
    return out


def params(text, va, own=()):
    """`t = a8; .. t = t + 2; ..` with a8 read nowhere else: the parameter itself, changed (its spill is its own
    slot; a copy of it is a second variable, Spore 00920c60). own: the parameters copied_params names."""
    m = re.search(r"(?m)^.*\bFUN_%08x\(([^;]*)\)\n\{$" % va, text)
    if not m:
        return text
    head, body = text[:m.end()], text[m.end():]
    for a in re.findall(r"\bint (a\d+)\b", m.group(1)):
        ds = re.findall(r"(?m)^    (t\d+) = \(int\)\(\(int\)\(%s\)\);\n" % a, body)
        if len(ds) != 1 or len(re.findall(r"\b%s\b" % a, body)) != 1:
            continue
        t = ds[0]
        if len(re.findall(r"(?m)^\s+%s [-+*/|&^]?= " % t, body)) < 2 or not re.search(r"(?m)^    int %s;\n" % t, body):
            continue
        if a in own:                               # (`pa8`: the name the other rules know a copy by)
            body = re.sub(r"\b%s\b" % t, "p" + a, body)
            continue
        body = re.sub(r"(?m)^    %s = \(int\)\(\(int\)\(%s\)\);\n" % (t, a), "", body)
        body = re.sub(r"(?m)^    int %s;\n" % t, "", body)
        body = re.sub(r"\b%s\b" % t, a, body)
    return head + body


_ST = re.compile(r"^(\s+)\*\(int\*\)\((\(char\*\)\((?:t\d+|\(int\)\(self\)|self)\)(?: \+ \d+)?)\) = ([^;]*);$")


def deadstores(text):
    """A store the next ones overwrite, kept in the code (`mov [eax+4], A::vftable; mov [eax], ..; mov [eax+4],
    B::vftable`: a base's constructor, then the class's): cl drops a plain one, a vtable pointer's it keeps. Written
    volatile (Spore 00991380, 007d7ed0)."""
    lines = text.split("\n")
    for k, l in enumerate(lines):
        m = _ST.match(l)
        if not m:
            continue
        ind, at = m.group(1), m.group(2)
        base = re.match(r"\(char\*\)\((.*?)\)+(?: \+ \d+)?$", at).group(1)
        for q in range(k + 1, min(k + 40, len(lines))):
            x = lines[q]
            if not x.startswith(ind) or x[len(ind):len(ind) + 1] in (" ", "}", ""):
                break
            n = _ST.match(x)
            if n and n.group(2) == at:
                if "*" not in n.group(3):
                    lines[k] = l.replace("*(int*)(", "*(volatile int*)(", 1)
                break
            s = re.match(r"^\s+([^=;]+?) = ([^;]*);$", x)
            if not s or re.match(r"^t\d+$", s.group(1)) and s.group(1) in at:
                break
            r = re.sub(r"\((?:unsigned )?(?:int|char|short|float|bool)\*?\)", "", s.group(2))
            if re.search(r"\w\s*\(|->|\)\s*\(", r) or "volatile" in x:
                break                                   # a call
            if any(b != at.replace("(char*)", "") and not b.startswith("((char*)(%s" % base) for b in re.findall(
                    r"\*\([\w ]+\*\)(\([^;]*)", s.group(2))):
                break                                   # a read of something else, which may be it
    return "\n".join(lines)


def int64s(text):
    """`t = [m]; u = t | [m+4]; if (u != 0)`: an __int64 tested against 0 (as two ints cl loads the second first)."""
    def one(m):
        ind, t, b, k, u, k2, op = m.groups()
        if int(k2) != int(k or 0) + 4 or any(len(re.findall(r"\b%s\b" % x, text)) != n for x, n in ((t, 3), (u, 3))):
            return m.group(0)
        return "%sif (*(__int64*)((char*)(%s)%s) %s 0) {" % (ind, b, " + " + k if k else "", op)
    return re.sub(r"(?m)^(\s+)(t\d+) = \(int\)\(\*\(int\*\)\(\(char\*\)\(([^()]+|\(int\)\(self\))\)(?: \+ (\d+))?\)\);\n"
                  r"\1(t\d+) = \(int\)\(\2 \| (?:\(int\))?\*\(int\*\)\(\(char\*\)\(\3\) \+ (\d+)\)\);\n"
                  r"\1if \(\5 (!=|==) \(int\)0\) \{$", one, text)


def empties(text):
    """`t = [B+K]; if (t != [B+K+4])` where the second is a reload (mark's volatile): a container's inline empty(),
    both read through its `this`. Volatile, the compare's operand is a load of its own (Spore 00c8f310)."""
    n = [0]

    def one(m):
        ind, t, b, k, op, k2 = m.groups()
        if int(k2) != int(k) + 4:
            return m.group(0)
        v = "il2c_q%d" % n[0]
        n[0] += 1
        return "%s%s = (char*)(%s) + %s;\n%s%s = (int)(*(int*)%s);\n%sif (%s %s (int)*(int*)(%s + 4)) {" % (
            ind, v, b, k, ind, t, v, ind, t, op, v)
    out = re.sub(r"(?m)^(\s+)(t\d+) = \(int\)\(\*\(int\*\)\(\(char\*\)\((t\d+)\) \+ (\d+)\)\);\n"
                 r"\1if \(\2 (!=|==) \(int\)\*\(volatile int\*\)\(\(char\*\)\(\3\) \+ (\d+)\)\) \{$", one, text)
    if n[0]:
        lines = out.split("\n")
        at = next(q for q, l in enumerate(lines) if "il2c_q0 = " in l)
        h = next(q for q in range(at, -1, -1) if lines[q] == "{")
        lines[h] += "".join("\n    char* il2c_q%d;" % q for q in range(n[0]))
        out = "\n".join(lines)
    return out



def vtstores(text):
    """`*p = vftable; ..; p->f()`: cl would call the function of the stored table without loading it; the original
    loads it (its store is a constructor's). The store is written volatile (Spore 00e8f0b0)."""
    lines = text.split("\n")
    for k, l in enumerate(lines):
        m = re.match(r"^(\s+)\*\(int\*\)\(\(char\*\)\((t\d+|\(int\)\(self\))\)\) = \(int\)\(\(int\)g_[0-9a-f]{8}\);$", l)
        if not m:
            continue
        ind, p = m.groups()
        names = {p}
        for x in lines[k + 1:k + 30]:
            if not x.startswith(ind) or x[len(ind):len(ind) + 1] in (" ", "}", ""):
                break
            c = re.match(r"^\s+(t\d+) = \(int\)\((t\d+|\(int\)\(self\))\);$", x)
            if c and c.group(2) in names:
                names.add(c.group(1))
            v = re.search(r"\(\(il2c_vc\d+\*\)\((t\d+|\(int\)\(self\))\)\)->", x)
            if v and v.group(1) in names:
                lines[k] = l.replace("*(int*)(", "*(volatile int*)(", 1)
                break
            if re.search(r"->FUN_|\bFUN_[0-9a-f]{8}\(", x):
                break
    return "\n".join(lines)
