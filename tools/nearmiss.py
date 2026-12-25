#!/usr/bin/env python3
"""nearmiss: a bounded, guided rewrite search on a lifted unit that compiles close to the original.

usage: nearmiss.py CORPUS.jsonl VA... [--src DIR] [--budget N] [--json OUT] [--save DIR] [--jobs N] [-v]

lbench calls improve() on the near misses of a run (`--search N`: up to N extra compiles a row). The search compiles
the unit, aligns our instructions with the original's (registers and displacements kept), maps every differing
instruction back to its source line (/Z7 line numbers) and tries the rewrites those lines suggest:

  frame     the frame's size or a slot differs: an object whose address leaves gets the room up to the next slot the
            function uses (frame_objects), or becomes one array with the slots above it
  void      our code ends with a return value the original does not compute
  struct    a run of dword copies from one object to another is one structure assignment (structcopy)
  copy      a temporary that only copies a parameter / variable is that variable (copyprop); a spill slot the lifter
            wrote out (`v_lN = t; .. t = v_lN`) is dropped (unspill)
  move      two adjacent independent statements (or statement pairs) exchanged; a statement moved to where its value
            is used (sink), or written into that use (inline)
  cmp/comm  a comparison's / a commutative operator's operands exchanged
  invert    if / else arms exchanged under the negated condition
  const     a constant kept in a variable is written where it is used
  web       one of a variable's unrelated values gets a variable of its own (symbol keys, register ties)
  ref/bind  the reference alias levers of l2c_search (symbol keys: register ties)

Every rewrite keeps what the function computes: statements move only past statements that neither write what they read
nor read what they write (no call is crossed by a memory access; two memory accesses, one a store, only at disjoint
offsets of the same base), and a load is repeated or delayed only over code that stores nothing.
The rewrites are compiled in groups of up to 60 in one cl process, ahead of the search (tools/clbatch.py; CLBATCH=1 in the
environment compiles them one by one); --budget counts the ones the search looked at.
"""
import argparse, collections, itertools, json, os, struct, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import seqmatch
import textre as re

# ---- the instruction diff ----


def _norm(i):
    if i.mnemonic[0] == "j" or i.mnemonic == "call" and i.op_str.startswith("0x"):
        return i.mnemonic
    return "%s %s" % (i.mnemonic, re.sub(r"fs:\[0x\w+\]", "fs:[0]", i.op_str))


def _blank(data, offs):
    """The dwords at `offs` (relocated fields) set to one address, so both sides disassemble alike."""
    b = bytearray(data)
    for k in offs:
        b[k:k + 4] = b"\x11\x11\x11\x0d"[:max(0, len(b) - k)]
    return bytes(b)


def mask_fields(mask):
    """The starts of the 4-byte fields a byte mask covers."""
    out, last = [], -9
    for k in sorted(mask):
        if k >= last + 4:
            out.append(k)
            last = k
    return out


class Diff:
    """Our function against the original's: hunks of differing instructions, the distance, our source lines."""

    def __init__(self, obj, va, size, theirs, mask):
        import w8_diff
        mine, rels = w8_diff.ours_bytes(obj, va)[:2]
        mine = bytes(mine).rstrip(b"\xcc")
        self.A = list(w8_diff.dis(_blank(theirs, mask_fields(mask)), va))
        self.B = list(w8_diff.dis(_blank(mine, rels), va))
        a, b = [_norm(i) for i in self.A], [_norm(i) for i in self.B]
        self.ops = [o for o in seqmatch.SequenceMatcher(None, a, b, autojunk=False).get_opcodes() if o[0] != "equal"]
        self.dist = sum(max(o[2] - o[1], o[4] - o[3]) for o in self.ops)
        self.size = (size, len(mine))
        self.va = va
        self.obj = obj
        self.bdiff = sum(1 for k in range(min(size, len(mine))) if k not in mask and theirs[k] != mine[k])

    def key(self):
        return (self.dist, abs(self.size[0] - self.size[1]), self.bdiff)

    def frames(self):
        def fr(L):
            return next((int(i.op_str.split(", ")[1], 0) for i in L
                         if i.mnemonic == "sub" and i.op_str.startswith("esp, 0x") or
                         i.mnemonic == "sub" and re.match(r"esp, \d+$", i.op_str)), 0)
        return fr(self.A), fr(self.B)

    def stack_differs(self):
        fa, fb = self.frames()
        if fa != fb:
            return True
        for _t, a0, a1, b0, b1 in self.ops:
            if a1 - a0 != b1 - b0:
                continue
            for x, y in zip(self.A[a0:a1], self.B[b0:b1]):
                if x.mnemonic == y.mnemonic and "esp" in x.op_str and "esp" in y.op_str and \
                        re.sub(r"0x[0-9a-f]+|\b\d+\b", "", x.op_str) == re.sub(r"0x[0-9a-f]+|\b\d+\b", "", y.op_str):
                    return True
        return False

    def float_differs(self):
        return any("xmm" in i.op_str or i.mnemonic[0] == "f" for _t, a0, a1, b0, b1 in self.ops
                   for i in self.A[a0:a1] + self.B[b0:b1])

    def extra_return(self):
        """Ours ends with an eax / st0 move the original does not have."""
        for _t, a0, a1, b0, b1 in self.ops:
            mine = [_norm(i) for i in self.B[b0:b1]]
            orig = [_norm(i) for i in self.A[a0:a1]]
            if any(m.startswith(("mov eax,", "mov al,", "xor eax, eax", "fld", "xor al, al", "movzx eax")) and
                   m not in orig for m in mine):
                return True
        return False

    def line_table(self):
        t = line_table(self.obj, self.va)
        return t

    def focus(self):
        """Source lines of our differing instructions, the first hunk's first."""
        t = self.line_table()
        if not t:
            return []
        out = []

        def line_of(j):
            if not self.B:
                return None
            o = self.B[min(max(j, 0), len(self.B) - 1)].address - self.va
            ln = None
            for off, l in t:
                if off > o:
                    break
                ln = l
            return ln
        for _t, _a0, _a1, b0, b1 in self.ops:
            for j in range(b0, max(b1, b0 + 1)):
                l = line_of(j)
                if l is not None and l not in out:
                    out.append(l)
            l = line_of(b0 - 1)
            if b1 == b0 and l is not None and l not in out:
                out.append(l)
        return out


def line_table(obj, va):
    """[(code offset, source line)] of FUN_<va> from the object's /Z7 line records (.debug$S, subsection 0xf2)."""
    import coff
    from w8_score import undecorate
    secs, syms, idx = coff.parse_coff(obj, sizes=True)
    want = {nm for nm in syms if undecorate(nm) == "FUN_%08x" % va}
    for s in secs:
        d = s["data"]
        if not s["name"].startswith(".debug$S") or len(d) < 4 or struct.unpack_from("<I", d)[0] != 4:
            continue
        p = 4
        while p + 8 <= len(d):
            t, n = struct.unpack_from("<II", d, p)
            q = p + 8
            if t == 0xF2 and any(q <= v < q + 4 and idx.get(si) in want for v, si, _t in s["relocs"]):
                out, k = [], q + 12
                while k + 12 <= q + n:
                    _f, cnt, blk = struct.unpack_from("<III", d, k)
                    out += [(struct.unpack_from("<I", d, k + 12 + 8 * m)[0],
                             struct.unpack_from("<I", d, k + 16 + 8 * m)[0] & 0xFFFFFF) for m in range(cnt)]
                    k += max(blk, 12)
                return sorted(x for x in out if x[1] < 0xF00000)
            p += 8 + n + (-n & 3)
    return []


# ---- the lifted text ----

VAR = re.compile(r"\b(?:t\d+|v_[la]\w+|a\d+|self|il2c_f\w+|vf_\d+|this)\b")
PURE_FN = re.compile(r"\b(?:fabs|sqrt|sqrtf|fabsf|Sse\w+|_mm_\w+|il2c_k|il2c_nz|_rot[lr])\s*\(")
CALL = re.compile(r"\b[A-Za-z_]\w*\s*\(|->|__\w+\*\)|\)\)\(\(|\bnew\b|\bdelete\b")
KEYWORD = re.compile(r"^\s*(?:if|else|while|do|for|switch|case|default|return|goto|break|continue|try|catch|throw)\b")
NOTSTMT = re.compile(r"^\s*(?:[{}]|\w+:|//|/\*|#|__EH|$)")
TYPES = r"(?:unsigned |signed )?(?:int|char|short|float|double|bool|long|__int64|void)\*?"


def is_call(s):
    s = PURE_FN.sub("", s)
    s = re.sub(r"\((?:%s)\)" % TYPES, "", s)
    s = re.sub(r"\(char\*\)|\(int\)", "", s)
    return bool(CALL.search(s))


class Stmt:
    """One line of the body as an assignment `lhs = rhs` (lhs a variable or a memory place), a call, or opaque."""

    def __init__(self, line, escaped=()):
        self.line = line
        self.indent = len(line) - len(line.lstrip())
        s = line.strip()
        self.simple = bool(s.endswith(";") and not KEYWORD.match(line) and not NOTSTMT.match(line) and
                           not re.match(r"^(?:struct|extern|typedef|static)\b", s) and
                           not re.match(r"^%s&? [A-Za-z_]\w*(?:\[\d+\])?(?:\([^()]*\))?;$" % TYPES, s) and
                           not re.match(r"^[A-Za-z_]\w*\*?&? [A-Za-z_]\w*(?:\[\d+\])?;$", s))
        self.lhs = self.rhs = None
        self.defs, self.uses = set(), set()
        self.call = self.rmem = self.wmem = False
        self.refs = []                                  # (write, base, lo, hi) or (write, None, 0, 0)
        if not self.simple:
            return
        s = s[:-1]
        k = split_assign(s)
        if k:
            l, op, r = k
            self.lhs, self.rhs = l, r
            if VAR.fullmatch(l) and op == "=":
                self.defs = {l}
                self.uses = set(VAR.findall(r))
                if l in escaped:
                    self.wmem = True
                    self.refs.append((True, "&" + l, 0, 1 << 20))
            elif VAR.fullmatch(l):
                self.defs = {l}
                self.uses = set(VAR.findall(r)) | {l}
            else:
                self.uses = set(VAR.findall(l)) | set(VAR.findall(r))
                # a compound store or `(*(int*)&v_l8[1]) = x`: memory
                self.wmem = True
                self.refs.append(self._ref(l, True))
                if op != "=":
                    self.rmem = True
        else:
            self.uses = set(VAR.findall(s))
            if re.match(r"^(?:\+\+|--)|(?:\+\+|--)$", s):
                self.simple = False
        self.call = is_call(s)
        body = self.rhs if self.rhs is not None else s
        for m in re.finditer(r"\*\(([\w ]+?)\*\)", body):
            self.rmem = True
            self.refs.append(self._ref(body[m.start():], False))
        for v in self.uses:
            if v in escaped and re.search(r"(?<![&\w])%s\b" % re.escape(v), body):
                self.rmem = True
                self.refs.append((False, "&" + v, 0, 1 << 20))
        if self.lhs and not VAR.fullmatch(self.lhs):
            inner = self.lhs[1:]
            if re.search(r"\*\([\w ]+\*\)", inner[1:] if inner else ""):
                if len(re.findall(r"\*\([\w ]+?\*\)", self.lhs)) > 1:
                    self.rmem = True
                    self.refs.append((False, None, 0, 0))

    @staticmethod
    def _ref(s, write):
        m = re.match(r"^\(?\*\(([\w ]+?)\*\)\(\(char\*\)\(([^()]+|\(int\)\(\w+\))\)(?: \+ (\d+))?\)", s)
        if m:
            sz = {"char": 1, "bool": 1, "short": 2, "double": 8, "__int64": 8}.get(m.group(1).split()[-1], 4)
            b = re.sub(r"\(int\)|[()]", "", m.group(2))
            lo = int(m.group(3) or 0)
            if re.fullmatch(r"\w+", b):
                return (write, b, lo, lo + sz)
        m = re.match(r"^\(?\*\(([\w ]+?)\*\)&?\(?&?(v_l\w+)\)?(?:\[(\d+)\])?", s)
        if m:
            lo = int(m.group(3) or 0) * 4
            return (write, "&" + m.group(2), lo, lo + 8)
        return (write, None, 0, 0)


def split_assign(s):
    depth = 0
    for k, c in enumerate(s):
        if c in "([":
            depth += 1
        elif c in ")]":
            depth -= 1
        elif depth == 0 and c == "=" and s[k - 1] == " ":
            return (s[:k].strip(), "=", s[k + 1:].strip()) if s[k + 1:k + 2] == " " else None
        elif depth == 0 and c in "+-*&|^/%" and s[k + 1:k + 2] == "=":
            return s[:k].strip(), c + "=", s[k + 2:].strip()
    return None


def independent(a, b, escaped=()):
    """Whether two simple statements may be exchanged."""
    if not (a.simple and b.simple) or a.call and b.call:
        return False
    if a.defs & (b.uses | b.defs) or b.defs & a.uses:
        return False
    if a.call or b.call:
        c, o = (a, b) if a.call else (b, a)
        return not (o.rmem or o.wmem) and not (c.uses | o.uses | o.defs) & set(escaped)
    for wa, ba, la, ha in a.refs:
        for wb, bb, lb, hb in b.refs:
            if not (wa or wb):
                continue
            if ba is None or bb is None:
                return False
            if ba == bb:
                if la < hb and lb < ha:
                    return False
            elif not (ba.startswith("&v_l") and bb.startswith("&v_l")):
                return False
    if (a.wmem and (b.rmem or b.wmem) or b.wmem and a.rmem) and not (a.refs and b.refs):
        return False
    return True


class Unit:
    """A lifted unit's text: the function's body lines, parsed."""
    fast = False                                              # /fp:fast: a float sum has no order

    def __init__(self, text, va):
        self.text, self.va = text, va
        self.lines = text.split("\n")
        self.ok = False
        vs = "%08x" % (va if isinstance(va, int) else int(va, 16))
        for k, l in enumerate(self.lines):
            if re.match(r"^[^\s/#].*\bFUN_%s\(" % vs, l) and not l.rstrip().endswith(";") and \
                    k + 1 < len(self.lines) and self.lines[k + 1].strip() == "{":
                try:
                    e = self.lines.index("}", k + 1)
                except ValueError:
                    return
                self.sig, self.lo, self.hi, self.ok = k, k + 2, e, True
                break
        if not self.ok:
            return
        body = "\n".join(self.lines[self.lo:self.hi])
        self.escaped = set(re.findall(r"&\(?((?:t|a)\d+|v_[la]\w+)\b", body))
        self.arrays = set(re.findall(r"(?m)^    [\w ]+?\*? (v_l\w+)\[\d+\];$", body))
        self.escaped |= self.arrays
        self.escaped |= set(re.findall(r"(?m)^    [A-Za-z_]\w* (v_l\w+)(?:\(.*\))?;$", body)) - set(
            re.findall(r"(?m)^    %s (v_l\w+);$" % TYPES, body))
        self.st = {k: Stmt(self.lines[k], self.escaped) for k in range(self.lo, self.hi)}
        self.defs = collections.defaultdict(list)
        self.use = collections.defaultdict(list)
        for k in range(self.lo, self.hi):
            s = self.st[k]
            if s.simple:
                for v in s.defs:
                    self.defs[v].append(k)
                for v in s.uses:
                    self.use[v].append(k)
            elif not re.match(r"^    [\w ]+?\*? \w+(?:\[\d+\])?;$", self.lines[k]) or KEYWORD.match(self.lines[k]):
                l = self.lines[k]
                md = re.match(r"^\s+%s&? (\w+) = (.*);$" % TYPES, l)
                if md:
                    self.defs[md.group(1)].append(k)
                    l = md.group(2)
                for v in re.findall(r"\b(\w+) = [^=]", l):    # an assignment inside a condition
                    if VAR.fullmatch(v):
                        self.defs[v].append(k)
                for v in set(VAR.findall(l)):
                    self.use[v].append(k)

    def with_lines(self, body):
        return "\n".join(self.lines[:self.lo] + body + self.lines[self.hi:])

    def body(self):
        return self.lines[self.lo:self.hi]

    def replace(self, start, stop, new):
        return "\n".join(self.lines[:start] + new + self.lines[stop:])


# ---- rewrites: each yields (tag, text) ----

def _ind(u, i, j):
    return independent(u.st[i], u.st[j], u.escaped)


def _group(u, k):
    """The statement at k with the definition right above it that only it reads: a unit that moves together."""
    s = u.st[k]
    if k - 1 in u.st and u.st[k - 1].simple and len(u.st[k - 1].defs) == 1:
        v = next(iter(u.st[k - 1].defs))
        if u.use[v] == [k] and len(u.defs[v]) == 1:
            return k - 1
    return k


def rw_moves(u, focus):
    """Adjacent independent statements exchanged, also as pairs (a definition with the statement that reads it)."""
    seen = set()
    for k in focus:
        for hi in (k, k + 1):
            if hi not in u.st or not u.st[hi].simple:
                continue
            b0 = _group(u, hi)
            lo = b0 - 1
            for a0 in ([lo] if lo not in u.st or not u.st[lo].simple else sorted({lo, _group(u, lo)}, reverse=True)):
                for b1 in sorted({hi, b0}):
                    if b1 != hi:
                        continue
                    for bs in sorted({b0, hi}):
                        ae = bs - 1
                        for as_ in sorted({ae, _group(u, ae) if ae in u.st else ae}):
                            if as_ not in u.st or ae not in u.st or (as_, bs, hi) in seen:
                                continue
                            seen.add((as_, bs, hi))
                            A, B = range(as_, ae + 1), range(bs, hi + 1)
                            if any(u.st[x].indent != u.st[hi].indent for x in list(A) + list(B)):
                                continue
                            if all(_ind(u, x, y) for x in A for y in B):
                                yield "swap@%d" % as_, u.replace(as_, hi + 1, [u.lines[x] for x in B] +
                                                                 [u.lines[x] for x in A])


def rw_far(u, focus):
    """A statement moved up or down over several independent ones: to its first use, or as far as it goes."""
    for k in focus:
        s = u.st.get(k)
        if not s or not s.simple:
            continue
        for step in (1, -1):
            j, stops = k + step, []
            while j in u.st and u.st[j].simple and u.st[j].indent == s.indent and _ind(u, k, j):
                stops.append(j)
                j += step
            for j in stops[-1:] + stops[1:2]:
                if abs(j - k) < 2:
                    continue
                if step > 0:
                    yield "sink@%d" % k, u.replace(k, j + 1, u.lines[k + 1:j + 1] + [u.lines[k]])
                else:
                    yield "hoist@%d" % k, u.replace(j, k + 1, [u.lines[k]] + u.lines[j:k])


FLIP = {"<": ">", ">": "<", "<=": ">=", ">=": "<=", "==": "==", "!=": "!="}
NEG = {"<": ">=", ">": "<=", "<=": ">", ">=": "<", "==": "!=", "!=": "=="}


def top_split(e, ops):
    """e split at its only top-level operator among ops -> (left, op, right) or None."""
    depth, hit = 0, None
    i = 0
    while i < len(e):
        c = e[i]
        if c in "([":
            depth += 1
        elif c in ")]":
            depth -= 1
        elif depth == 0 and c == " ":
            for op in ops:
                if e.startswith(" %s " % op, i):
                    if hit:
                        return None
                    hit = (i, op)
                    break
        i += 1
    if not hit:
        return None
    i, op = hit
    return e[:i], op, e[i + len(op) + 2:]


COND = re.compile(r"^(\s*(?:\} else )?(?:if|while|\} while) \()(.*)(\)(?: \{|;)?)\s*$")


def rw_cmp(u, focus):
    for k in focus:
        m = COND.match(u.lines[k]) if u.lo <= k < u.hi else None
        if not m:
            continue
        e = m.group(2)
        if is_call(e) and len(re.findall(r"\bFUN_|->", e)) > 1:
            continue
        sp = top_split(e, ["<=", ">=", "==", "!=", "<", ">"])
        if sp and not re.search(r"&&|\|\|", e):
            yield "cmp@%d" % k, u.replace(k, k + 1, ["%s%s %s %s%s" % (m.group(1), sp[2], FLIP[sp[1]], sp[0],
                                                                      m.group(3))])


def parens(s):
    """Every parenthesised group of s: (start, end) of the text inside."""
    st, out = [], []
    for k, c in enumerate(s):
        if c == "(":
            st.append(k)
        elif c == ")" and st:
            out.append((st.pop() + 1, k))
    return sorted(out, key=lambda x: (x[1] - x[0]))


def rw_comm(u, focus):
    """The operands of a commutative operator exchanged, wherever a whole parenthesised group is `x op y`."""
    for k in focus:
        l = u.lines[k] if u.lo <= k < u.hi else ""
        if not l.strip() or is_call(re.sub(r"\bFUN_\w+\(", "(", l)) and l.count("FUN_") > 1:
            continue
        for a, b in parens(l):
            e = l[a:b]
            sp = None
            for op in ("*", "+", "&", "|", "^"):
                sp = top_split(e, [op])
                if sp:
                    break
            if not sp or re.search(r" (?:[<>]=?|[=!]=|&&|\|\||<<|>>|-|/|%%|\?) ", re.sub(r"\([^()]*\)", "", e)):
                continue
            x, op, y = sp
            if re.match(r"^\(int\)-?\d+$|^-?\d+$", y) or x.startswith("(char*)") or is_call(x) or is_call(y):
                continue
            yield "comm@%d" % k, u.replace(k, k + 1, [l[:a] + "%s %s %s" % (y, op, x) + l[b:]])


def _strip_cast(e):
    m = re.match(r"^\((?:%s)\)\((.*)\)$" % TYPES, e)
    while m and parens("(" + m.group(1) + ")")[-1] == (1, len(m.group(1)) + 1) and _balanced(m.group(1)):
        e = m.group(1)
        m = re.match(r"^\((?:%s)\)\((.*)\)$" % TYPES, e)
    return e


def _balanced(s):
    d = 0
    for c in s:
        d += c == "("
        d -= c == ")"
        if d < 0:
            return False
    return d == 0


def rw_inline(u, focus):
    """A temporary defined and read once, the reader in the same straight run: its expression at the reader."""
    for k in _near_defs(u, focus):
        s = u.st.get(k)
        if not s or not s.simple or s.call or len(s.defs) != 1 or s.rhs is None:
            continue
        v = next(iter(s.defs))
        if not v.startswith("t") or len(u.defs[v]) != 1 or len(u.use[v]) != 1 or v in u.escaped:
            continue
        j = u.use[v][0]
        if j <= k:
            continue
        l = u.lines[j]
        if len(re.findall(r"\b%s\b" % v, l)) != 1:
            continue
        ok = all(x in u.st and u.st[x].simple and _ind(u, k, x) for x in range(k + 1, j))
        sj = u.st[j]
        if not ok or (not sj.simple and not re.match(r"^\s*(?:if|return|switch)\b", l)):
            continue
        if sj.simple and sj.indent != s.indent or not sj.simple and len(l) - len(l.lstrip()) != s.indent:
            continue
        if s.rmem and len(re.findall(r"\bFUN_\w+\(|->\w+\(|\)\)\(", l)) > 1:
            continue
        if re.search(r"&\(?%s\b" % v, l):
            continue
        yield "inline@%d" % k, u.replace(k, j + 1, u.lines[k + 1:j] + [re.sub(
            r"\b%s\b" % v, lambda m: "(%s)" % s.rhs, l)])


def rw_copy(u, focus):
    """`t = (int)(x)` with x a parameter, `self` or another temporary, both written once: x itself."""
    body = "\n".join(u.body())
    for k in _near_defs(u, focus):
        s = u.st.get(k)
        if not s or not s.simple or len(s.defs) != 1 or s.rhs is None:
            continue
        v = next(iter(s.defs))
        m = re.fullmatch(r"(?:\(int\)|\()*\b(self|[at]\d+)\)*", s.rhs)
        if not v.startswith("t") or not m or len(u.defs[v]) != 1 or v in u.escaped:
            continue
        x = m.group(1)
        if x in u.escaped or len(u.defs[x]) > (1 if x.startswith("t") else 0):
            continue
        if not re.search(r"(?m)^    int %s;$" % v, body) or x.startswith("t") and not re.search(
                r"(?m)^    int %s;$" % x, body):
            continue
        rep = "(int)(%s)" % x if not x.startswith("t") else x
        out = []
        for q in range(u.lo, u.hi):
            if q == k or u.lines[q] == "    int %s;" % v:
                continue
            out.append(re.sub(r"\b%s\b" % v, rep, u.lines[q]))
        yield "copy@%d" % k, u.with_lines(out)


def _apply_all(u, rw, n=200):
    """A rewrite applied wherever it can be, one site after another."""
    text = u.text
    for _ in range(n):
        x = next(rw(u, range(u.lo, u.hi)), None)
        if x is None:
            break
        text = x[1]
        u = Unit(text, u.va)
    return text


def rw_all(u):
    """The lift's temporaries folded everywhere at once: copies, then single reads, then both (which values are
    variables decides the allocator's priorities and the scratch registers' rotation, regalloc.md 0.4 and 0.6)."""
    i = _apply_all(u, rw_inline)
    if i != u.text:
        yield "inlineall", i


LOOPLINE = re.compile(r"^\s*(?:do|for|while)\b|^\s*\} while\b")


def _repeatable(u, k):
    """The variable statement k defines, when its expression may stand at every use instead: one definition, pure,
    and nothing from k to the last use writes what it reads."""
    s = u.st.get(k)
    if not s or not s.simple or s.call or len(s.defs) != 1 or s.rhs is None or s.wmem:
        return None
    v = next(iter(s.defs))
    if not v.startswith("t") or len(u.defs[v]) != 1 or v in u.escaped or not u.use[v] or v in s.uses:
        return None
    if min(u.use[v]) <= k:
        return None
    last = max(u.use[v])
    ends = False
    for x in range(k + 1, last + 1):
        l, sx = u.lines[x], u.st[x]
        if sx.indent < s.indent and l.strip():
            return None                                    # the use is not under the definition
        if sx.simple:
            if sx.defs & s.uses and x < last:
                return None
            if s.rmem and x < last and (sx.call or sx.wmem):
                if sx.call:
                    return None
                for wa, ba, la, ha in sx.refs:
                    for _wb, bb, lb, hb in s.refs:
                        if wa and (ba is None or bb is None or ba != bb and not (
                                ba.startswith("&v_l") and bb.startswith("&v_l")) or ba == bb and la < hb and lb < ha):
                            return None
                if not s.refs:
                    return None
            if sx.call and s.rmem and x == last and len(re.findall(r"\bFUN_\w+\(|->\w+\(|\)\)\(", l)) > 1:
                return None
        elif LOOPLINE.match(l) or re.match(r"^\s*(?:case|default|switch|__EH)\b|^\s*\w+:", l):
            return None
        elif l.strip() and (is_call(re.sub(r"^\s*(?:\} else )?(?:if|return)\b", "", l)) or re.search(r"\w = [^=]", l)):
            if s.rmem and is_call(re.sub(r"^\s*(?:\} else )?(?:if|return)\b", "", l)) and x < last:
                return None
            for d in s.uses:
                if re.search(r"\b%s = [^=]" % re.escape(d), l):
                    return None
    del ends
    return v


def _loopy(u, k):
    return any(LOOPLINE.match(u.lines[x]) for x in range(u.lo, u.hi))


def dup(u, kinds, limit=200):
    """Every repeatable temporary of the given kinds ("float" loads, "load", "expr") written out at its uses: what
    the source says where the lift names a common subexpression; cl finds it again."""
    n = 0
    k = u.lo
    while k < u.hi and n < limit:
        s = u.st.get(k)
        v = None
        if s and s.simple and s.rhs is not None and len(s.defs) == 1:
            x = next(iter(s.defs))
            fl = bool(re.match(r"^\((?:float|double)\)", s.rhs))
            load = bool(re.match(r"^\((?:int|float|double)\)\(\*\([\w ]+\*\)\(\(char\*\)\([^()]*(?:\(int\)\(self\))?\)"
                                 r"(?: \+ \d+)?\)\)$", s.rhs))
            kind = "const" if not s.uses and not load else "float" if fl and load else "fexpr" if fl else "load" if load else "expr"
            if kind in kinds and x.startswith("t") and (kind != "expr" or len(u.use[x]) == 1) and not (
                    kind == "fexpr" and any(not u.st[q].simple for q in u.use[x])):
                v = _repeatable(u, k)
        if v is None:
            k += 1
            continue
        n += 1
        rep = "(%s)" % s.rhs
        if s.rhs.startswith("(float)(") and "double" not in s.rhs:   # a float already: the cast is a node of its own
            rep = re.sub(r"\(float\)(?=\()", "", rep)
            while rep.startswith("((") and _balanced(rep[2:-2]) and rep.endswith("))"):
                rep = rep[1:-1]
        out = []
        for q in range(u.lo, u.hi):
            if q == k or re.fullmatch(r"    [\w ]+?\*? %s;" % v, u.lines[q]):
                continue
            out.append(re.sub(r"\b%s\b" % v, lambda m: rep, u.lines[q]) if q > k else u.lines[q])
        lo, off = u.lo, k
        u = Unit(u.with_lines(out), u.va)
        k = max(lo, off - 1)
    return u.text


def _decl_types(u):
    ty = {}
    for l in u.body():
        m = re.fullmatch(r"    ([\w ]+?\*?) (\w+);", l)
        if m:
            ty[m.group(2)] = m.group(1)
    for m in re.finditer(r"(?:unsigned )?(\w+\*?) (a\d+)\b", u.lines[u.sig]):
        ty[m.group(2)] = m.group(1)
    return ty


def _type_of(n, ty):
    k = n[0]
    if k == "grp":
        return _type_of(n[1], ty)
    if k == "atom":
        if re.fullmatch(r"\d+", n[1]):
            return "int"
        if re.fullmatch(r"[\d.]+(?:e-?\d+)?f", n[1]):
            return "float"
        return ty.get(n[1])
    if k == "cast":
        return n[1]
    if k == "un":
        if n[1] == "*":
            x = n[2]
            while x[0] == "grp":
                x = x[1]
            return x[1][:-1].strip() if x[0] == "cast" and x[1].endswith("*") else None
        return _type_of(n[2], ty) if n[1] in "-+~" else None
    if k == "bin" and n[1] in ("+", "-", "*", "/", "&", "|", "^", "%", "<<", ">>"):
        a, b = _type_of(n[2], ty), _type_of(n[3], ty)
        return a if a == b and a in ("int", "float", "double") else None
    if k == "mem" and n[3] in "xyzw" and n[2][0] == "atom" and n[2][1].startswith("il2c_v"):
        return "float"
    return None


def _strip(n, ty):
    """The expression without casts to the type a value already has (and, through _pr, without the parentheses
    precedence does not need: c1xx keeps a float expression's parentheses as nodes, which changes the operand order)."""
    k = n[0]
    if k == "cast":
        x = _strip(n[2], ty)
        if n[1] in ("int", "float", "double") and _type_of(x, ty) == n[1]:
            return x
        return ("cast", n[1], x)
    if k in ("atom",):
        return n
    return tuple(_strip(x, ty) if isinstance(x, tuple) else [_strip(y, ty) for y in x] if isinstance(x, list) else x
                 for x in n)


def plain_expr(e, ty):
    import il2c_od
    try:
        p = il2c_od._P(il2c_od._tokens(e))
        n = p.expr(3)
        if p.peek() is not None:
            return e
        kc = set(il2c_od.KCONST)
        r = il2c_od._pr(_strip(n, ty))
        il2c_od.KCONST.clear()
        il2c_od.KCONST.update(kc)
        return e if "il2c_k" in r and "il2c_k" not in e else r
    except (il2c_od._NoParse, RecursionError, IndexError, KeyError, AttributeError):
        return e


def plain(u):
    """Every line of the body with the casts and the parentheses a source file would have."""
    ty = _decl_types(u)
    out = []
    for k in range(u.lo, u.hi):
        l = u.lines[k]
        ind, t = l[:len(l) - len(l.lstrip())], l.strip()
        m = re.match(r"^((?:\} else )?if|while|\} while) \((.*)\)( \{|;)$", t)
        mr = re.match(r"^return (.+);$", t)
        if m:
            t = "%s (%s)%s" % (m.group(1), plain_expr(m.group(2), ty), m.group(3))
        elif mr:
            t = "return %s;" % plain_expr(mr.group(1), ty)
        elif u.st[k].simple:
            a = split_assign(t[:-1])
            if a:
                t = "%s %s %s;" % (plain_expr(a[0], ty), a[1], plain_expr(a[2], ty))
            else:
                t = plain_expr(t[:-1], ty) + ";"
        out.append(ind + t)
    return u.with_lines(out)


def copyprop(u):
    """Copies of a parameter or `this` that nothing assigns again, as the parameter itself."""
    def rw(u, focus):
        for tag, t in rw_copy(u, focus):
            k = int(tag.split("@")[1])
            if re.search(r"\b(?:self|a\d+)\b", u.st[k].rhs):
                yield tag, t
    return _apply_all(u, rw)


def rw_plain(u, floats):
    """The lift written as a source file has it: common subexpressions at each use, few casts and parentheses."""
    sets = [("plainfp", ("float", "fexpr"))] if floats else []
    for tag, kinds in sets + [("plainall", ("float", "fexpr", "load", "expr"))]:
        t = plain(Unit(dup(u, kinds), u.va))
        if t != u.text:
            yield tag, t
        if tag == "plainall":
            f = _apply_all(Unit(_apply_all(u, rw_copy), u.va), rw_inline)
            g = _apply_all(Unit(f, u.va), lambda x, _f: rw_nest(x))
            if g != f:
                yield "nestall", plain(Unit(g, u.va))
                yield from itertools.islice(rw_nest(Unit(f, u.va)), 3)
            c = copyprop(u)
            if c != u.text:
                yield "plaincopy", plain(Unit(dup(Unit(c, u.va), kinds), u.va))


FST = re.compile(r"^\s+\*\((float|int)\*\)\(\(char\*\)\((\w+|\(int\)\(self\))\)(?: \+ (\d+))?\) = \(\1\)\((t\d+)\);$")
FLD = re.compile(r"^\s+(t\d+) = \((float|int)\)\(\*\(\2\*\)\(\(char\*\)\((\w+|\(int\)\(self\))\)(?: \+ (\d+))?\)\);$")
FLV = re.compile(r"^\s+(v_l\d+) = \(float\)\((t\d+)\);$")


def vec_groups(u):
    """Temporaries that are one small vector's components: stored to (or loaded from) consecutive dwords of one base in
    consecutive statements. -> [(kind, type, [names by offset])]"""
    runs = []
    for kind in "SL":
        cur = []
        for k in range(u.lo, u.hi + 1):
            l = u.lines[k] if k < u.hi else ""
            m = (FST if kind == "S" else FLD).match(l)
            if m:
                g = (m.group(1), m.group(2), int(m.group(3) or 0), m.group(4)) if kind == "S" else \
                    (m.group(2), m.group(3), int(m.group(4) or 0), m.group(1))
                if cur and (g[:2] != cur[-1][:2]):
                    runs.append((kind, cur))
                    cur = []
                cur.append(g)
                continue
            if cur and not (u.st.get(k) and u.st[k].simple and not u.st[k].call):
                runs.append((kind, cur))
                cur = []
    out, taken = [], set()
    for kind, r in runs:
        r = sorted({g[2]: g for g in r}.values(), key=lambda g: g[2])
        seg = []
        for g in r + [None]:
            if g and (not seg or g[2] == seg[-1][2] + 4) and len(seg) < 4:
                seg.append(g)
                continue
            names = [x[3] for x in seg]
            if 2 <= len(seg) <= 4 and len(set(names)) == len(names) and not set(names) & taken and \
                    not set(names) & u.escaped and all(u.defs[n] for n in names):
                ty = seg[0][0]
                if all(re.search(r"(?m)^    %s %s;$" % (ty, n), "\n".join(u.body())) for n in names):
                    out.append((kind, ty, names))
                    taken |= set(names)
            seg = [g] if g else []
    return out


def vec_apply(u, groups):
    ren = {}
    decls = {}
    for q, (_k, ty, names) in enumerate(groups):
        for j, n in enumerate(names):
            ren[n] = "il2c_v%d.%s" % (q, "xyzw"[j])
        decls[names[0]] = "    il2c_V%s il2c_v%d;" % ("f" if ty == "float" else "i", q)
    out = []
    for l in u.body():
        m = re.fullmatch(r"    (?:float|int) (\w+);", l)
        if m and m.group(1) in ren:
            if m.group(1) in decls:
                out.append(decls[m.group(1)])
            continue
        out.append(re.sub(r"\b(?:t|v_l)\d+\b", lambda m: ren.get(m.group(0), m.group(0)), l))
    L = u.with_lines(out).split("\n")
    ins = u.sig
    st = []
    if any(g[1] == "float" for g in groups):
        st.append("struct il2c_Vf { float x, y, z, w; };" if max(len(g[2]) for g in groups) > 3 else
                  "struct il2c_Vf { float x, y, z; };")
    if any(g[1] == "int" for g in groups):
        st.append("struct il2c_Vi { int x, y, z, w; };")
    return "\n".join(L[:ins] + st + L[ins:])


def rw_vec(u):
    """A small vector's components as the members of one local structure (`Vector3 v(..); *out = v;`): cl then keeps
    the order the source computes them in, where it would compute a lone float at its store."""
    g = vec_groups(u)
    fs, fl, i = [x for x in g if x[:2] == ("S", "float")], [x for x in g if x[:2] == ("L", "float")], \
        [x for x in g if x[1] == "int"]
    done = []
    for tag, sel in (("vecS", fs), ("vecL", fl), ("vecSL", fs + fl), ("vecI", i)):
        if sel and sel not in done:
            done.append(sel)
            yield tag, vec_apply(u, sel)


def rw_volatile(u):
    """`t = v_lN` of a slot a callee fills, t read twice before the next call: c2 copies the slot into t's uses, so
    the load gets a register of its own and t a copy of it (regalloc.md 3.6.10). A volatile read is loaded once."""
    for k in range(u.lo, u.hi):
        m = re.match(r"^(\s+)(t\d+) = \(int\)\((v_l\d+|\(\*\(int\*\)&v_l\d+(?:\[\d+\])?\))\);$", u.lines[k])
        if not m or re.match(r"v_l\d+$", m.group(3)) and m.group(3) not in u.escaped:
            continue
        at = m.group(3)
        src = "*(volatile int*)&" + (at if at.startswith("v_l") else re.sub(r"^\(\*\(int\*\)&|\)$", "", at))
        yield "volatile@%d" % k, u.replace(k, k + 1, ["%s%s = %s;" % (m.group(1), m.group(2), src)])


VST = re.compile(r"^(\s*)\*\((int|float)\*\)(\(\(char\*\)\((?:\w+|\(int\)\(\w+\))\)(?: \+ \d+)?\)|\(char\*\)\w+) = (.*;)$")


def rw_volstore(u):
    """A store that a later one to the same place overwrites: the original kept it (a base class's vtable pointer in
    a constructor, whose address c2 did not see as the same place); a volatile store is kept."""
    at = collections.defaultdict(list)
    for k in range(u.lo, u.hi):
        m = VST.match(u.lines[k])
        if m:
            at[m.group(3)].append((k, m))
    early = [(k, m) for x in at.values() if len(x) > 1 for k, m in x[:-1]]
    if not early:
        return
    sets = [early, [(k, m) for x in at.values() if len(x) > 1 for k, m in x]] + ([[x] for x in early] if len(early) > 1 else [])
    off0 = [x for x in early if " + " in x[1].group(3)]           # the first vtable pointer's store does go
    if off0 and len(off0) < len(early):
        sets.insert(0, off0)
    for q in sets[:7]:
        L = list(u.lines)
        for k, m in q:
            L[k] = "%s*(volatile %s*)%s = %s" % (m.group(1), m.group(2), m.group(3), m.group(4))
        yield "volstore", "\n".join(L)


PLACE = re.compile(r"\*\(((?:unsigned )?(?:int|float|char|short))\*\)(\(\(char\*\)\((?:\w+|\(int\)\(\w+\))\)(?: \+ \d+)?\)|"
                   r"\(char\*\)\w+)")


def _by_pointer(u, k, which=0):
    """Line k with its which-th memory place reached through a pointer variable of its own."""
    l = u.lines[k]
    if not (u.st[k].simple or re.match(r"^\s*(?:if|return)\b", l)):
        return None
    ms = list(PLACE.finditer(l))
    if which >= len(ms):
        return None
    m = ms[which]
    if u.st[k].call and not u.st[k].simple:
        return None
    n = 1
    while "hs_p%d" % n in u.text:
        n += 1
    ind = re.match(r"\s*", l).group(0)
    return ["%s%s* hs_p%d = (%s*)%s;" % (ind, m.group(1), n, m.group(1), m.group(2)),
            l[:m.start()] + "*hs_p%d" % n + l[m.end():]]


def rw_ptr(u, focus):
    """A member reached through a pointer variable (`int* q = &s->m; *q = 0;`, what a member object's inlined
    constructor or method is): c2 takes it for a place that may overlap the object's other members, so loads and
    stores keep their order around it, and a store before it is not dead (sched.md rule 4a)."""
    done = set()
    for k in focus:
        for q in (k, k - 1, k + 1, k - 2, k - 3):
            if q in done or q not in u.st:
                continue
            done.add(q)
            for w in range(2):
                r = _by_pointer(u, q, w)
                if r:
                    yield "ptr@%d" % q, u.replace(q, q + 1, r)


BARRIER = 'extern "C" void _ReadWriteBarrier(void);\n#pragma intrinsic(_ReadWriteBarrier)\n'


def rw_order(u, focus):
    """The same instructions in another order: a compiler barrier (no code) or one volatile load where they differ,
    so that a load does not rise above a store (or a store sink below one)."""
    head = "" if "_ReadWriteBarrier(void)" in u.text else BARRIER
    done, spots = set(), []
    for d in (0, 1, -1, 2):
        for k in focus:
            if k + d not in done and u.lo < k + d < u.hi:
                done.add(k + d)
                spots.append(k + d)
    for k in spots:
        l = u.lines[k]
        if k in u.st and l.strip() not in ("", "{", "}") and not re.match(r"^\s*(?:[\w ]+\*? \w+(?:\[\d+\])?;|\}|else|case |default:)", l):
            ind = " " * (len(l) - len(l.lstrip()))
            yield "barrier@%d" % k, head + u.replace(k, k, [ind + "_ReadWriteBarrier();"])
    for k in spots:
        l = u.lines[k]
        m = re.match(r"^(\s*\w+ = .*?)\*\(((?:unsigned )?(?:int|char|short|float))\*\)(\(\(char\*\).*)$", l)
        if m and "volatile" not in l:
            yield "volload@%d" % k, u.replace(k, k + 1, ["%s*(volatile %s*)%s" % m.groups()])


def rw_ptrstores(u):
    """rw_ptr for every store that a later one to the same place overwrites (rw_volstore's)."""
    at = collections.defaultdict(list)
    for k in range(u.lo, u.hi):
        m = VST.match(u.lines[k])
        if m:
            at[m.group(3)].append(k)
    early = sorted(k for x in at.values() if len(x) > 1 for k in x[:-1])
    late = sorted(k for x in at.values() if len(x) > 1 for k in x[-1:])
    for sel in ([early, late, early + late] if early else []):
        t = u
        for k in sorted(sel, reverse=True):
            r = _by_pointer(t, k)
            if r:
                t = Unit(t.replace(k, k + 1, r), u.va)
        if t is not u:
            yield "ptrstore", t.text


def rw_reload(u, focus):
    """A value the original loads into a scratch register, uses, and copies into a kept one: the source reads the
    place again until the next call (c2 loads it once, and the variable is a copy: regalloc.md 3.6.10). The reverse of
    rw_volatile: `t = *p; f(t)` as `t = *p; f(*p)`, t kept for what follows."""
    for k in _near_defs(u, focus):
        s = u.st.get(k)
        if not s or not s.simple or s.call or s.rhs is None or len(s.defs) != 1:
            continue
        v = next(iter(s.defs))
        param = re.fullmatch(r"(?:\(int\)|\()*(a\d+)\)*", s.rhs)
        if not v.startswith("t") or v in u.escaped or v in s.uses or not (s.rmem or param):
            continue
        if param and u.defs[param.group(1)]:
            continue
        spots, q = [], k + 1
        while q < u.hi:
            l, x = u.lines[q], u.st[q]
            if not l.strip() or x.defs & (s.uses | {v}):
                break
            ctl = not x.simple
            if ctl and not re.match(r"^\s*(?:if \(.*\) \{|\}|return\b.*)$", l):
                break
            if re.search(r"\b%s\b" % v, l) and not (x.simple and x.wmem and s.rmem and False):
                spots.append(q)
            if x.call or x.wmem or ctl and (is_call(re.sub(r"^\s*(?:if|return)\b", "", l)) or l.strip() == "}"):
                break
            q += 1
        if not spots:
            continue
        rep = "(%s)" % s.rhs
        for sel in ([spots] + ([spots[:1]] if len(spots) > 1 else [])):
            if set(sel) >= set(u.use[v]):
                continue
            yield "reload@%d" % k, u.with_lines([re.sub(r"\b%s\b" % v, lambda m: rep, u.lines[q]) if q in sel
                                                 else u.lines[q] for q in range(u.lo, u.hi)])


def _param_local(u, a):
    """The unit with what is stored in parameter a's home as a local of its own (cl puts a local in a dead
    parameter's home by itself: slots.md rule 4); None when nothing is."""
    ref = re.compile(r"\b%s\b" % a)
    store = re.compile(r"^\s*(?:\*\(([\w ]+)\*\)&\(?%s\)?|%s) (?:[-+*|&^]|<<|>>)?= " % (a, a))
    first = next((k for k in range(u.lo, u.hi) if store.match(u.lines[k])), None)
    if first is None:
        return None
    loops, inloop = [], False
    for k in range(u.lo, first):
        l = u.lines[k]
        ind = len(l) - len(l.lstrip())
        loops = [x for x in loops if not (l.strip().startswith("}") and ind <= x)]
        if re.match(r"^\s*(?:do|for \(.*\)|while \(.*\)) \{$", l):
            loops.append(ind)
    inloop = bool(loops) or any(re.match(r"^\s*\w+:", l) for l in u.body())
    start = u.lo if inloop else first
    after = [k for k in range(start, u.hi) if ref.search(u.lines[k])]
    if not after:
        return None
    base, low, dominated = u.st[first].indent, 0, not inloop
    for k in range(first + 1, after[-1] + 1):
        if u.lines[k].strip() and len(u.lines[k]) - len(u.lines[k].lstrip()) < base:
            dominated = False
    del low
    nm = "hs_" + a
    tys = set()
    for k in after:
        for m in ref.finditer(u.lines[k]):
            q = re.search(r"\*\(([\w ]+)\*\)&\(?$", u.lines[k][:m.start()])
            tys.add(q.group(1) if q else "&" if re.search(r"&\(?$", u.lines[k][:m.start()]) else "int")
    ty = tys.copy().pop() if len(tys) == 1 and tys <= {"float", "unsigned char", "bool"} else "int"
    if "&" in tys and len(tys - {"&"}) == 1 and tys - {"&"} <= {"unsigned char", "float"}:
        ty = (tys - {"&"}).pop()
    decl = next((m.group(1) for m in re.finditer(r"((?:unsigned )?\w+\*?) %s\b" % a, u.lines[u.sig])), "int")
    if decl not in ("int", "unsigned int", "float", "bool", "unsigned char"):
        return None
    out = []
    for k in range(u.lo, u.hi):
        l = u.lines[k]
        if k in after:
            if ty != "int":
                l = re.sub(r"\*\(%s\*\)&(?:\(%s\)|%s\b)" % (ty, a, a), nm, l)
            l = ref.sub(nm, l)
        out.append(l)
    init = "    %s %s;" % (ty, nm) if dominated else "    %s %s = *(%s*)&%s;" % (ty, nm, ty, a) if ty != decl else \
        "    %s %s = %s;" % (ty, nm, a)
    if ty == "int" and decl == "float" and not dominated:
        init = "    int %s = *(int*)&%s;" % (nm, a)
    return u.with_lines([init] + out)


def rw_params(u):
    """What the function keeps in its dead parameters' homes, as locals."""
    names = re.findall(r"\b(a\d+)\b", u.lines[u.sig])
    t, did = u, []
    for a in names:
        x = _param_local(t, a)
        if x and x != t.text:
            t = Unit(x, u.va)
            did.append(a)
    if not did:
        return
    yield "params", t.text
    if len(did) > 1:
        for a in did:
            yield "params:" + a, _param_local(u, a)


def kept_stores(u):
    """The unit with each store that a later one overwrites, nothing between them that might read it, made through a
    pointer variable: the original has both, and cl would drop the first (a base class's vtable pointer)."""
    if not u.ok:
        return u.text
    todo = []
    for k in range(u.lo, u.hi):
        m = VST.match(u.lines[k])
        if not m:
            continue
        mine = u.st[k].refs[:1]
        for q in range(k + 1, u.hi):
            x = u.st[q]
            if not x.simple or x.call or x.indent != u.st[k].indent:
                break
            n = VST.match(u.lines[q])
            if n and n.group(3) == m.group(3):
                todo.append(k)
                break
            if x.defs & set(VAR.findall(m.group(3))) or any(not w and (not mine or mine[0][1] is None or b is None or (
                    b != mine[0][1] and not b.startswith("&v_l")) or b == mine[0][1] and lo < mine[0][3] and
                    mine[0][2] < hi) for w, b, lo, hi in x.refs):
                break
    for k in reversed(todo):
        r = _by_pointer(u, k)
        if r:
            u = Unit(u.replace(k, k + 1, r), u.va)
    return u.text


METHOD = re.compile(r"\(\((C_([0-9a-f]{8}))\*\)(\((?:[^()]|\([^()]*\))*\))\)->FUN_\2\(")


def rw_conv(u, focus):
    """A call the lift took for a member function (a leftover ecx) as a free function: __cdecl (its cleanup is merged
    with later calls') or __stdcall."""
    near = {q for k in focus for q in range(k - 4, k + 5)}
    done = set()
    for k in sorted(near):
        for m in METHOD.finditer(u.lines[k] if u.lo <= k < u.hi else ""):
            f = m.group(2)
            if f in done:
                continue
            done.add(f)
            dec = next((q for q in range(u.sig) if re.match(
                r"^struct C_%s \{ (.*)\bFUN_%s\(.*\); \};$" % (f, f), u.lines[q])), None)
            if dec is None:
                continue
            md = re.match(r"^struct C_\w+ \{ (.*?)\bFUN_\w+\((.*)\); \};$", u.lines[dec])
            unset = re.search(r"\b(t\d+)\b", m.group(3))
            unset = unset and not u.defs[unset.group(1)]
            for conv in (("__stdcall",) if unset else ("__cdecl", "__stdcall")):
                L = u.text.split("\n")
                L[dec] = 'extern "C" %s %s FUN_%s(%s);' % (md.group(1).strip(), conv, f, md.group(2))
                yield "%s:%s" % (conv.strip("_"), f), "\n".join(re.sub(
                    r"\(\(C_%s\*\)\((?:[^()]|\([^()]*\))*\)\)->FUN_%s\(" % (f, f), "FUN_%s(" % f, l) for l in L)


SRET_SIG = re.compile(r'^(?:extern "C" )?(?:int|float) (__fastcall|__cdecl|__stdcall) (FUN_[0-9a-f]{8})\((.*)\)$')


def rw_sret(u):
    """A function that fills its first stack argument and returns it: one that returns a class by value (a map's
    iterator, a pair, a vector). c2 knows the hidden result pointer aliases nothing, so what is stored through it has
    no order with the function's other stores."""
    m = SRET_SIG.match(u.lines[u.sig])
    if not m or u.sig + 2 != u.lo:
        return
    conv, fn, params = m.group(1), m.group(2), [p.strip() for p in m.group(3).split(",") if p.strip()]
    if conv == "__fastcall":
        if len(params) < 3 or params[0] != "char* self" or params[1] != "int edx_unused":
            return
        head, rest = params[:2], params[2:]
    else:
        head, rest = [], params
    if not rest or not re.fullmatch(r"(?:unsigned )?int a4", rest[0]):
        return
    ptr = {"a4"}
    body = "\n".join(u.body())
    if fn + "(" in body or "D_" + fn[4:] in u.text or re.search(r"&\(?a4\b", body):
        return
    drop = set()
    for _ in range(3):
        for k in range(u.lo, u.hi):
            s = u.st[k]
            if s.simple and len(s.defs) == 1 and s.rhs and re.fullmatch(r"(?:\(int\)|\()*(\w+)\)*", s.rhs):
                x = re.fullmatch(r"(?:\(int\)|\()*(\w+)\)*", s.rhs).group(1)
                v = next(iter(s.defs))
                if x in ptr and v not in ptr and len(u.defs[v]) == 1 and v not in u.escaped:
                    ptr.add(v)
                    drop.add(k)
                elif x in ptr and v in ptr:
                    drop.add(k)
    alt = "|".join(re.escape(x) for x in ptr)
    ST = re.compile(r"^\s*\*\(((?:unsigned )?\w+)\*\)\(\(char\*\)\((?:\(int\)\()?(?:%s)\)+(?: \+ (\d+))?\) = (.*);$" % alt)
    RET = re.compile(r"^(\s*)return (?:\(int\)|\()*(?:%s)\)*;$" % alt)
    sites, layout = [], None
    for k in range(u.lo, u.hi):
        if not re.match(r"^\s*return\b", u.lines[k]):
            continue
        r = RET.match(u.lines[k])
        if not r:
            return
        got, j, later = {}, k - 1, set()
        while j >= u.lo and len(u.lines[j]) - len(u.lines[j].lstrip()) == len(r.group(1)) and (
                u.st[j].simple or j in drop):
            q = ST.match(u.lines[j])
            if q:
                o = int(q.group(2) or 0)
                val = re.sub(r"^\(%s\)(?=\()" % re.escape(q.group(1)), "", q.group(3))
                sv = Stmt("    t0 = %s;" % q.group(3), u.escaped)
                if o in got or sv.call or sv.uses & ptr or later and (sv.rmem or sv.uses & later):
                    break
                got[o] = (q.group(1), val, j)
            elif j not in drop:
                if u.st[j].uses & ptr:
                    break
                later |= u.st[j].defs
                if u.st[j].wmem or u.st[j].call:
                    later.add("*")
            j -= 1
        if not got:
            return
        lay = tuple((o, got[o][0]) for o in sorted(got))
        size = {"unsigned char": 1, "char": 1, "bool": 1, "short": 2, "unsigned short": 2, "double": 8}
        if lay[0][0] != 0 or any(b[0] < a[0] + size.get(a[1], 4) or b[0] > (a[0] + size.get(a[1], 4) + 3) // 4 * 4
                                 for a, b in zip(lay, lay[1:])) or layout not in (None, lay):
            return
        layout = lay
        sites.append((k, r.group(1), [got[o][1] for o in sorted(got)], {g[2] for g in got.values()}))
    if not sites:
        return
    gone = drop | {j for s in sites for j in s[3]}
    for k in range(u.lo, u.hi):
        l = u.lines[k]
        if k in gone or any(k == s[0] for s in sites) or re.fullmatch(r"    [\w ]+?\*? \w+;", l):
            continue
        if re.search(r"\b(?:%s)\b" % alt, l):
            return                                             # the result's address is used some other way
    out = []
    ret = {s[0]: s for s in sites}
    for k in range(u.lo, u.hi):
        l = u.lines[k]
        if k in ret:
            vals = ", ".join(ret[k][2])
            out.append("%sreturn il2c_R(%s);" % (ret[k][1], re.sub(r"\bself\b", "this", vals) if head else vals))
        elif k not in gone and not re.fullmatch(r"    [\w ]+?\*? (?:%s);" % alt, l):
            out.append(re.sub(r"\bself\b", "this", l))
    cls = "struct il2c_R { %s il2c_R(%s) : %s {} };" % (
        " ".join("%s m%d;" % (t, q) for q, (_o, t) in enumerate(layout)),
        ", ".join("%s a%d" % (t, q) for q, (_o, t) in enumerate(layout)),
        ", ".join("m%d(a%d)" % (q, q) for q in range(len(layout))))
    args = ", ".join(rest[1:])
    if head:
        new = [cls, "struct D_%s { il2c_R %s(%s); };" % (fn[4:], fn, args), "il2c_R D_%s::%s(%s)" % (fn[4:], fn, args)]
    else:
        new = [cls, "il2c_R %s %s(%s)" % (conv, fn, args)]
    yield "sret", "\n".join(u.lines[:u.sig] + new + ["{"] + out + u.lines[u.hi:])


def rw_retbyte(u):
    """A function that returns a byte it loads (`mov al, [m]`): its type is a byte."""
    sig = u.lines[u.sig]
    m = re.match(r'^((?:extern "C" )?)int (__\w+ FUN_.*)$', sig)
    if m:
        for ty in ("unsigned char", "bool"):
            body = [re.sub(r"^(\s*)return (.*);$", r"\1return (%s)(\2);" % ty, l) for l in u.body()]
            L = u.with_lines(body).split("\n")
            L[u.sig] = m.group(1) + ty + " " + m.group(2)
            yield "ret:" + ty.split()[-1], "\n".join(L)


def rw_addsub(u, focus):
    """`x - K` and `x + -K`: cl writes the constant as the source has it."""
    for k in focus:
        l = u.lines[k] if u.lo <= k < u.hi else ""
        for m in re.finditer(r" ([-+]) (\(int\)\(?)?(-?\d{1,10})\)?(?=\))", l):
            par = l[m.start():m.end()].count("(") - l[m.start():m.end()].count(")")
            v = int(m.group(3))
            if not v or par:
                continue
            yield "addsub@%d" % k, u.replace(k, k + 1, [l[:m.start()] + " %s (int)(%d)" % (
                "-" if m.group(1) == "+" else "+", -v) + l[m.end():]])


def rw_boolcall(u):
    """A callee whose result is only tested as a byte returns bool."""
    L = u.text.split("\n")
    for k in range(u.lo, u.hi):
        m = re.search(r"\(bool\)[^;]*?\bFUN_([0-9a-f]{8})\(", L[k])
        if not m:
            continue
        out = [re.sub(r"\b(?:int|unsigned int) ((?:__\w+ )?FUN_%s\()" % m.group(1), r"bool \1", l) if q < u.sig else l
               for q, l in enumerate(L)]
        if out != L:
            yield "bool:" + m.group(1), "\n".join(out)


def bool_callees(u):
    """rw_boolcall for each callee that the function calls only for a bool."""
    for _ in range(20):
        if not u.ok:
            return u.text
        for tag, t in rw_boolcall(u):
            f = tag.split(":")[1]
            calls = [l for l in u.body() if "FUN_%s(" % f in l]
            if all(re.search(r"\(bool\)[^;]*?\bFUN_%s\(" % f, l) for l in calls):
                u = Unit(t, u.va)
                break
        else:
            return u.text
    return u.text


def rw_nest(u):
    """A call's result read once, by the next statement: the call written there (`f(g())`)."""
    for k in range(u.lo, u.hi):
        s = u.st[k]
        if not s.simple or not s.call or len(s.defs) != 1 or s.rhs is None:
            continue
        v = next(iter(s.defs))
        if not v.startswith("t") or len(u.defs[v]) != 1 or len(u.use[v]) != 1 or v in u.escaped:
            continue
        j = u.use[v][0]
        if not k < j <= k + 3 or any(not u.st[q].simple or u.st[q].call or u.st[q].rmem or u.st[q].wmem or
                                     u.st[q].defs & s.uses for q in range(k + 1, j)):
            continue
        l = u.lines[j]
        sj = u.st[j]
        rest = re.sub(r"\b%s\b" % v, "0", l)
        if len(re.findall(r"\b%s\b" % v, l)) != 1 or re.search(r"&\(?%s\b" % v, l) or \
                len(l) - len(l.lstrip()) != s.indent or re.match(r"^\s*(?:do|for|while|\})", l):
            continue
        if sj.rmem or any(e in rest for e in u.escaped) or not sj.simple and re.search(r"\*\(", rest):
            continue
        if not sj.simple and not re.match(r"^\s*(?:if|return|switch)\b", l):
            continue
        if re.search(r"&&|\|\||\?", l):
            continue
        yield "nest@%d" % k, u.replace(k, j + 1, u.lines[k + 1:j] + [re.sub(
            r"\b%s\b" % v, lambda m: "(%s)" % s.rhs, l)])


def rw_tern(u):
    """`t = A; if (c) { t = B; }` and `if (c) { t = B; } else { t = A; }` as `t = c ? B : A;`."""
    ASG = re.compile(r"^(\s+)(t\d+) = (.*);$")
    for k in range(u.lo, u.hi - 3):
        m = re.match(r"^(\s+)if \((.*)\) \{$", u.lines[k])
        b = ASG.match(u.lines[k + 1])
        if not m or not b or is_call(b.group(3)) or len(b.group(1)) != len(m.group(1)) + 4:
            continue
        t, c = b.group(2), m.group(2)
        if u.lines[k + 2] == m.group(1) + "}":
            a = ASG.match(u.lines[k - 1])
            if a and a.group(2) == t and not is_call(a.group(3)) and not re.search(r"\b%s\b" % t, c + b.group(3)) and \
                    not u.st[k - 1].rmem:
                yield "tern@%d" % k, u.replace(k - 1, k + 3, ["%s%s = %s ? %s : %s;" % (
                    m.group(1), t, "(%s)" % c, b.group(3), a.group(3))])
        elif u.lines[k + 2] == m.group(1) + "} else {" and k + 4 < u.hi and u.lines[k + 4] == m.group(1) + "}":
            a = ASG.match(u.lines[k + 3])
            if a and a.group(2) == t and not is_call(a.group(3)):
                yield "tern@%d" % k, u.replace(k, k + 5, ["%s%s = %s ? %s : %s;" % (
                    m.group(1), t, "(%s)" % c, b.group(3), a.group(3))])


def rw_runs(u):
    """Frame locals of one type in adjacent slots, none of which leaves: one small structure's members."""
    dec = {}
    for l in u.body():
        m = re.fullmatch(r"    (float|int) v_l(\d+);", l)
        if m:
            dec[int(m.group(2))] = m.group(1)
    esc = {int(x[3:]) for x in u.escaped if re.fullmatch(r"v_l\d+", x) and not all(
        re.search(r"\*\([\w ]+\*\)$", "\n".join(u.body())[max(0, m.start() - 24):m.start()])
        for m in re.finditer(r"&\(?%s\b" % x, "\n".join(u.body())))}
    groups, seg = [], []
    for N in sorted(set(dec) - esc, reverse=True) + [None]:
        if N is not None and (not seg or N == seg[-1] - 4 and dec[N] == dec[seg[0]]) and len(seg) < 4:
            seg.append(N)
            continue
        if len(seg) >= 2:
            groups.append(("R", dec[seg[0]], ["v_l%d" % x for x in seg]))
        seg = [N] if N is not None else []
    if groups:
        yield "runs", vec_apply(u, groups)
        fl = [g for g in groups if g[1] == "float"]
        if fl and fl != groups:
            yield "runs:float", vec_apply(u, fl)


def rw_dup1(u, focus):
    """One repeatable temporary (a load, an expression) written out at its uses."""
    for k in _near_defs(u, focus):
        v = _repeatable(u, k)
        if v is None or len(u.use[v]) > 6:
            continue
        s = u.st[k]
        rep = "(%s)" % s.rhs
        yield "dup@%d" % k, u.with_lines([re.sub(r"\b%s\b" % v, lambda m: rep, u.lines[q]) if q > k else u.lines[q]
                                          for q in range(u.lo, u.hi) if q != k])


LOAD = re.compile(r"\*\((int|float)\*\)(?:\(\(char\*\)\(?(?:\(int\))?\(?\w+\)?\)?(?: \+ \d+)?\)|\(char\*\)\w+)")


def rw_split(u, focus):
    """A load inside a statement as a variable of its own before it (a variable is coloured, an expression's value
    takes the next scratch register: regalloc.md 0.4 and 0.6)."""
    n = 0
    for k in focus:
        if not u.lo <= k < u.hi:
            continue
        l, s = u.lines[k], u.st[k]
        if not (s.simple or re.match(r"^\s*(?:if|return)\b", l)) or re.search(r"&&|\|\||\?", l) or \
                len(re.findall(r"\bFUN_\w+\(|->\w+\(|\)\)\(", l)) > 1:
            continue
        ind = re.match(r"\s*", l).group(0)
        eq = split_assign(l.strip()[:-1]) if s.simple else None
        skip = l.index("= ") if eq and not VAR.fullmatch(eq[0]) and "= " in l else 0
        whole = VAR.fullmatch(eq[0]) if eq else None
        for m in LOAD.finditer(l):
            if m.start() < skip or not _balanced(m.group(0)):
                continue
            if whole and _strip_cast(eq[2]).strip("()") == m.group(0).strip("()"):
                continue                                        # already a variable's own load
            n += 1
            nm = "hs_v%d" % n
            while nm in u.text:
                n += 1
                nm = "hs_v%d" % n
            yield "split@%d" % k, u.replace(k, k + 1, ["%s%s %s = %s;" % (ind, m.group(1), nm, m.group(0)),
                                                       l[:m.start()] + nm + l[m.end():]])


def _terms(e, op):
    out, depth, cur, i = [], 0, 0, 0
    while i < len(e):
        c = e[i]
        if c in "([":
            depth += 1
        elif c in ")]":
            depth -= 1
        elif depth == 0 and e.startswith(" %s " % op, i):
            out.append(e[cur:i])
            cur = i + 3
        elif depth == 0 and c == " " and re.match(r" (?:[-<>=!&|^?:/%%]|<<|>>)", e[i:]) and op != "*":
            return None
        i += 1
    out.append(e[cur:])
    return out


def rw_terms(u, focus):
    """A sum's terms in another order: any order under /fp:fast (c2 orders them itself) and for integers; else only
    the first two exchanged, which is the same sum."""
    for k in focus:
        s = u.st.get(k)
        if not s or not s.simple or s.rhs is None or is_call(s.rhs):
            continue
        l = u.lines[k]
        for lead, e in ((None, s.rhs), (1, _strip_cast(s.rhs))):
            t = _terms(e, "+")
            if not t or not 2 <= len(t) <= 4 or any(x.startswith("(char*)") for x in t):
                continue
            perms = list(itertools.permutations(t))[1:] if u.fast or "float" not in u.text else \
                [(t[1], t[0]) + tuple(t[2:])]
            for q in perms[:11]:
                new = " + ".join(q)
                at = l.rindex(e)
                yield "terms@%d" % k, u.replace(k, k + 1, [l[:at] + new + l[at + len(e):]])
            break


def _linear(n, inner):
    """{variable: coefficient} of an integer expression made of +, -, << and * by constants, inner's temporaries
    expanded; None when it is anything else."""
    k = n[0]
    if k == "grp":
        return _linear(n[1], inner)
    if k == "cast":
        return _linear(n[2], inner) if n[1] == "int" else None
    if k == "atom":
        if re.fullmatch(r"\d+", n[1]):
            return None
        return dict(inner[n[1]]) if n[1] in inner else {n[1]: 1} if VAR.fullmatch(n[1]) else None
    if k != "bin":
        return None
    a = _linear(n[2], inner)
    if n[1] in ("<<", "*"):
        c = n[3]
        while c[0] in ("grp", "cast"):
            c = c[1] if c[0] == "grp" else c[2]
        if a is None or c[0] != "atom" or not re.fullmatch(r"\d+", c[1]):
            return None
        m = 1 << int(c[1]) if n[1] == "<<" else int(c[1])
        return {v: q * m for v, q in a.items()}
    b = _linear(n[3], inner)
    if a is None or b is None or n[1] not in "+-":
        return None
    out = collections.Counter(a)
    for v, q in b.items():
        out[v] += q if n[1] == "+" else -q
    return dict(out)


def products(u):
    """A multiplication by a constant, which cl writes as leas, shifts and additions, as `x * K`."""
    import il2c_od
    text = u.text
    for _round in range(20):
        u = Unit(text, u.va)
        if not u.ok:
            return text
        ty = _decl_types(u)
        lin, expr = {}, {}
        for k in range(u.lo, u.hi):
            s = u.st[k]
            if not s.simple or s.rhs is None or len(s.defs) != 1 or s.call or s.rmem:
                continue
            v = next(iter(s.defs))
            if not v.startswith("t") or ty.get(v) != "int" or len(u.defs[v]) != 1 or v in u.escaped or v in s.uses:
                continue
            try:
                p = il2c_od._P(il2c_od._tokens(s.rhs))
                n = p.expr(3)
                if p.peek() is not None:
                    continue
            except (il2c_od._NoParse, RecursionError, IndexError):
                continue
            inner = {w: lin[w][1] for w in s.uses if w in lin and set(u.use[w]) == {k} and all(
                len(u.defs[b]) <= 1 for b in lin[w][1])}
            r = _linear(n, inner)
            if r and len(r) == 1 and v not in r and list(r.values())[0] not in (0, 1) and all(
                    ty.get(b) == "int" and b not in u.escaped for b in r):
                lin[v] = (k, r)
                expr[v] = (k, r, inner)
        todo = None
        for v, (k, r, inner) in expr.items():
            b, c = next(iter(r.items()))
            fed = len(set(u.use[v])) == 1 and any(v in e[2] for e in expr.values())
            if fed or not inner and not (c & (c - 1)):
                continue                                   # a step of a longer chain; a plain shift
            if not inner and re.fullmatch(r"\(int\)\(\w+ \* \d+\)", u.st[k].rhs):
                continue
            todo = (v, k, b, c, inner, lin)
            break
        if todo is None:
            return text
        v, k, b, c, inner, lin = todo
        gone, st = set(), list(inner)
        while st:
            w = st.pop()
            gone.add(w)
            st += [x for x in expr.get(w, (0, 0, {}))[2]]
        ind = re.match(r"\s*", u.lines[k]).group(0)
        out = []
        for q in range(u.lo, u.hi):
            if q in {lin[w][0] for w in gone} or any(u.lines[q] == "    int %s;" % w for w in gone):
                continue
            out.append("%s%s = (int)(%s * %d);" % (ind, v, b, c) if q == k else u.lines[q])
        new = u.with_lines(out)
        if new == text:
            return text
        text = new
    return text


def rw_mul(u):
    t = products(u)
    if t != u.text:
        yield "mul", t
        yield "mul+plain", plain(Unit(dup(Unit(t, u.va), ("float", "fexpr", "load", "expr")), u.va))


def _ifs(u):
    """Every if statement: (first line, its else line or None, its closing line)."""
    for k in range(u.lo, u.hi):
        m = re.match(r"^(\s*)if \(.*\) \{$", u.lines[k])
        if not m:
            continue
        ind, e, f = m.group(1), None, None
        for x in range(k + 1, u.hi):
            if u.lines[x] == ind + "} else {" and e is None:
                e = x
            elif u.lines[x] == ind + "}":
                f = x
                break
            elif len(u.lines[x]) - len(u.lines[x].lstrip()) <= len(ind) and u.lines[x] != ind + "} else {":
                break
        if f is not None:
            yield k, e, f


ENDS = re.compile(r"^\s*(?:return\b.*|break|continue|goto \w+);$")


def rw_tails(u):
    """The statement after an if written into both arms (cl merges identical tails back), the arms' common last
    statement after the if, and an if around a body's rest as an early return: the same paths, other blocks."""
    for k, e, f in _ifs(u):
        ind = re.match(r"\s*", u.lines[k]).group(0)
        arm1 = u.lines[k + 1:e if e is not None else f]
        arm2 = u.lines[e + 1:f] if e is not None else []
        nxt = f + 1
        if nxt < u.hi and (u.st[nxt].simple and u.st[nxt].indent == len(ind) or re.match(
                r"^%sreturn\b.*;$" % ind, u.lines[nxt])) and arm1:
            t = "    " + u.lines[nxt]
            a1 = arm1 + ([] if ENDS.match(arm1[-1]) else [t])
            a2 = arm2 + ([] if arm2 and ENDS.match(arm2[-1]) else [t])
            yield "taildup@%d" % k, u.replace(k, nxt + 1, [u.lines[k]] + a1 + [ind + "} else {"] + a2 + [ind + "}"])
            if re.match(r"^%sreturn\b" % ind, u.lines[nxt]) and not ENDS.match(arm1[-1]):
                yield "tailret@%d" % k, u.replace(k, nxt + 1, [u.lines[k]] + arm1 + [t] + (
                    [ind + "}"] + [l[4:] for l in arm2] + [u.lines[nxt]]))
        if e is not None and arm1 and arm2 and arm1[-1] == arm2[-1] and u.st[f - 1].simple:
            new = [u.lines[k]] + arm1[:-1] + ([ind + "} else {"] + arm2[:-1] if arm2[:-1] else []) + [
                ind + "}", arm1[-1][4:]]
            yield "tailmerge@%d" % k, u.replace(k, f + 1, new)
        if e is None and ind == "    " and arm1 and f + 2 == u.hi and re.match(r"^    return\b.*;$", u.lines[f + 1]):
            c = re.match(r"^    if \((.*)\) \{$", u.lines[k]).group(1)
            yield "guard@%d" % k, u.replace(k, f + 2, ["    if (!(%s)) {" % c, "    " + u.lines[f + 1], "    }"] +
                                            [l[4:] for l in arm1] + ([] if ENDS.match(arm1[-1]) else [u.lines[f + 1]]))


def rw_unspill(u):
    """A local slot written only from one temporary and read only into it is cl's own spill: dropped."""
    body = u.body()
    for v in sorted(x for x in u.defs if x.startswith("v_l") and x not in u.escaped):
        d = [u.st[k] for k in u.defs[v] if k in u.st]
        if len(d) != 1 or d[0].rhs is None:
            continue
        m = re.fullmatch(r"(?:\(int\)|\()*\b(t\d+|self|a\d+)\)*", d[0].rhs)
        if not m:
            continue
        t, k0 = m.group(1), u.defs[v][0]
        if t in u.escaped or len(re.findall(r"\b%s\b" % v, "\n".join(body))) < 2:
            continue
        others = [k for k in u.defs[t] if k > k0 or k < k0 and u.lines[k].startswith("     ")]
        if any(not re.fullmatch(r"\s*%s = \(int\)\(%s\);" % (t, v), u.lines[k]) for k in others):
            continue
        out = []
        for k in range(u.lo, u.hi):
            l = u.lines[k]
            if k == k0 or k in others or re.fullmatch(r"    [\w ]+?\*? %s;" % v, l):
                continue
            out.append(re.sub(r"\b%s\b" % v, t if t.startswith("t") else "(int)(%s)" % t, l))
        yield "unspill:" + v, u.with_lines(out)


def rw_struct(u, focus=None):
    """A run of dword copies, each from base S + a to base D + b with b - a constant: one structure assignment
    (cl loads a struct's dwords in order into its scratch registers: two to four of them)."""
    LD = re.compile(r"^(\s+)(t\d+) = \((?:int|float)\)\(\*\((?:int|float)\*\)\(\(char\*\)\((\w+|\(int\)\(self\))\)"
                    r"(?: \+ (\d+))?\)\);$")
    ST = re.compile(r"^(\s+)\*\((?:int|float)\*\)\(\(char\*\)\((\w+|\(int\)\(self\))\)(?: \+ (\d+))?\) = "
                    r"\((?:int|float)\)\((.*)\);$")
    LF = re.compile(r"^(\s+)\(\*\((?:int|float)\*\)&(v_l\d+)(?:\[(\d+)\])?\) = \((?:int|float)\)\((.*)\);$")
    DIR = re.compile(r"^\*\((?:int|float)\*\)\(\(char\*\)\((\w+|\(int\)\(self\))\)(?: \+ (\d+))?\)$")
    k = u.lo
    while k < u.hi:
        j, loads, copies, used = k, {}, [], set()
        while j < u.hi:
            l = u.lines[j]
            m = LD.match(l)
            if m and len(u.defs[m.group(2)]) == 1:
                loads[m.group(2)] = (m.group(3), int(m.group(4) or 0), j)
                j += 1
                continue
            m = ST.match(l)
            src = None
            if m:
                dst = (m.group(2), int(m.group(3) or 0))
                val = m.group(4)
            else:
                mf = LF.match(l)
                if not mf:
                    break
                dst = ("&" + mf.group(2), 4 * int(mf.group(3) or 0))
                val = mf.group(4)
            val = re.sub(r"^\((?:int|float)\)", "", val)
            md = DIR.match(val)
            if val in loads:
                src = loads[val][:2]
                used.add(val)
            elif md:
                src = (md.group(1), int(md.group(2) or 0))
            if src is None:
                break
            copies.append((dst, src, j))
            j += 1
        end = j
        ok = len(copies) >= 2 and all(u.use[t] and max(u.use[t]) < end for t in used) and \
            all(t in used for t in loads)
        if ok:
            D, S = {c[0][0] for c in copies}, {c[1][0] for c in copies}
            delta = {c[0][1] - c[1][1] for c in copies}
            offs = sorted(c[0][1] for c in copies)
            if len(D) == 1 and len(S) == 1 and 2 <= len(offs) <= 4 and len(delta) == 1 and \
                    offs == list(range(offs[0], offs[0] + 4 * len(offs), 4)) and D != S:
                d, s0 = D.pop(), S.pop()
                n = len(offs)
                soff = offs[0] - delta.pop()
                ind = re.match(r"\s*", u.lines[k]).group(0)
                sx = "*(il2c_S%d*)((char*)(%s) + %d)" % (n, s0, soff)
                if d.startswith("&") and offs[0]:
                    pass
                else:
                    new = [ind + "*(il2c_S%d*)((char*)(%s) + %d) = %s;" % (n, d, offs[0], sx)]
                    yield "struct@%d" % k, struct_decl(u, u.replace(k, end, new), n)
        k = max(end, k + 1)
    # each split of a longer run is not tried: the whole run only


def struct_decl(u, text, n):
    L = text.split("\n")
    ins = u.sig
    while ins > 0 and L[ins - 1].strip() and not L[ins - 1].rstrip().endswith((";", "}")):
        ins -= 1
    return "\n".join(L[:ins] + ["struct il2c_S%d { int m[%d]; };" % (n, n)] + L[ins:])


def rw_invert(u, focus):
    """`if (c) { A } else { B }` -> `if (!c) { B } else { A }` (integer compares only)."""
    for k in focus:
        m = re.match(r"^(\s*)if \((.*)\) \{$", u.lines[k]) if u.lo <= k < u.hi else None
        if not m or re.search(r"&&|\|\||float|double", m.group(2)):
            continue
        sp = top_split(m.group(2), ["<=", ">=", "==", "!=", "<", ">"])
        if not sp:
            continue
        ind = m.group(1)
        e = next((x for x in range(k + 1, u.hi) if u.lines[x] in (ind + "} else {", ind + "}")), None)
        if e is None or u.lines[e] != ind + "} else {":
            continue
        f = next((x for x in range(e + 1, u.hi) if u.lines[x] == ind + "}"), None)
        if f is None or any(x in "\n".join(u.lines[k:f]) for x in ("unsigned char)(float", "fabs")):
            continue
        yield "invert@%d" % k, u.replace(k, f + 1, ["%sif (%s %s %s) {" % (ind, sp[0], NEG[sp[1]], sp[2])] +
                                         u.lines[e + 1:f] + [ind + "} else {"] + u.lines[k + 1:e] + [ind + "}"])


BIND = "template<class HsT> __forceinline HsT& hs_bind(HsT& x) { HsT& r = x; return r; }"


def rw_alias(u, focus):
    names = []
    for k in list(focus) + list(range(u.lo, u.hi)):
        for x in re.findall(r"\b(t\d{4,}|a\d+)\b", u.lines[k] if u.lo <= k < u.hi else ""):
            if x not in names:
                names.append(x)
    for x in names[:6]:
        if x in u.escaped:
            continue
        d = u.defs[x][0] if len(u.defs[x]) == 1 else None
        if d is not None and re.match(r"^    \S", u.lines[d]) and re.search(
                r"(?m)^    int %s;$" % x, "\n".join(u.body())):
            later = [re.sub(r"\b%s\b" % x, x + "_r", l) for l in u.lines[d + 1:u.hi]]
            yield "ref:" + x, u.replace(d + 1, u.hi, ["    int& %s_r = %s;" % (x, x)] + later)
        q = next((n for n in range(u.lo, u.hi) if re.search(r"\(%s\)" % x, u.lines[n]) and
                  not re.match(r"^\s+%s = " % x, u.lines[n])), None)
        if q is not None:
            L = u.replace(q, q + 1, [u.lines[q].replace("(%s)" % x, "(hs_bind(%s))" % x, 1)]).split("\n")
            ins = u.sig
            yield "bind:" + x, "\n".join(L[:ins] + [BIND] + L[ins:])


def rw_void(u):
    sig = u.lines[u.sig]
    m = re.match(r"^((?:extern \"C\" |static )*)(int|bool|unsigned char|float|double|short|char) (.*)$", sig)
    if not m or re.search(r"\bFUN_%s\(" % ("%08x" % (u.va if isinstance(u.va, int) else int(u.va, 16))),
                          "\n".join(u.body())):
        return
    if any(re.match(r"^\s*return [^;]*\w+\(", re.sub(r"\((?:%s)\)" % TYPES, "", l)) and is_call(l[l.index("return") + 6:])
           for l in u.body() if "return" in l):
        return
    body = [re.sub(r"^(\s*)return [^;]+;$", r"\1return;", l) for l in u.body()]
    L = u.with_lines(body).split("\n")
    L[u.sig] = m.group(1) + "void " + m.group(3)
    for k in range(len(L)):                                # a static function's extern caller (static_conv)
        if "int __cdecl il2c_caller_" in L[k]:
            L[k] = L[k].replace("int __cdecl il2c_caller_", "void __cdecl il2c_caller_")
            for q in range(k, min(k + 5, len(L))):
                L[q] = L[q].replace("    return FUN_", "    FUN_")
    t = "\n".join(L)
    import il2c_lift
    try:
        h, sep, b = t.partition(L[u.sig] + "\n")
        t = h + sep + il2c_lift.drop_dead(b)
    except Exception:
        pass
    yield "void", t


def rw_argstruct(u):
    """Stack parameters as one structure passed by value: while one of its members is read later, no member's home
    is free for a local (slots.md rule 4), where a separate parameter's home is as soon as it is dead. A parameter
    nothing reads between ones that are read says there is one."""
    m = re.match(r"^(.*\bFUN_[0-9a-f]{8}\()(.*)(\))$", u.lines[u.sig])
    if not m or u.sig + 2 != u.lo:
        return
    ps = [p.strip() for p in m.group(2).split(",")]
    k0 = next((k for k, p in enumerate(ps) if re.fullmatch(r"[\w ]+\*? a\d+", p)), None)
    if k0 is None or len(ps) - k0 < 2 or any(not re.fullmatch(r"(?:unsigned )?(?:int|float) a\d+", p)
                                              for p in ps[k0:]):
        return
    ps, pre = ps[k0:], ps[:k0]
    body = "\n".join(u.body())
    names = [p.split()[-1] for p in ps]
    used = [bool(re.search(r"\b%s\b" % n, body)) for n in names]
    if any(re.search(r"&\(?%s\b" % n, body) for n in names):
        return
    groups = []
    for k in range(1, len(names) - 1):
        if not used[k] and used[k - 1]:
            e = next((q for q in range(k, len(names)) if used[q]), None)
            if e is not None:
                groups.append((k - 1, e))
    groups.append((0, len(names) - 1))
    for a, b in dict.fromkeys(groups):
        new = pre + ps[:a] + ["il2c_P p_s"] + ps[b + 1:]
        B = body
        for n in names[a:b + 1]:
            B = re.sub(r"\b%s\b" % n, "p_s." + n, B)
        yield "argstruct:%d-%d" % (a, b), "\n".join(
            u.lines[:u.sig] + ["struct il2c_P { %s; };" % "; ".join(ps[a:b + 1])] +
            [m.group(1) + ", ".join(new) + m.group(3), "{"] + B.split("\n") + u.lines[u.hi:])


# ---- frame objects ----

def frame_top(A):
    """How many bytes below the entry's esp the topmost local is: 4 * (callee-saved pushes before `sub esp`)."""
    n = 0
    for i in A[:12]:
        if i.mnemonic == "push" and i.op_str in ("ebx", "esi", "edi", "ebp"):
            n += 4
        elif i.mnemonic == "sub" and i.op_str.startswith("esp,"):
            return n
    return 0


def rw_frame(u, A):
    """Frame objects: each local whose address leaves gets the room up to the next slot that is a variable of its own.
    Slots above it that are only read (or only written) belong to it: the callee fills (reads) them."""
    body = "\n".join(u.body())
    dec = {}
    for m in re.finditer(r"(?m)^    ((?:unsigned |signed )?\w+)(\*?) v_l(\d+)(?:\[(\d+)\])?;$", body):
        dec[int(m.group(3))] = (m.group(1) + m.group(2), int(m.group(4) or 1))
    if not dec or re.search(r"\bv_lm\d|__m128|__EH", body):
        return
    top = frame_top(A)
    fr = next((int(i.op_str.split(", ")[1], 0) for i in A if i.mnemonic == "sub" and re.match(r"esp, (0x)?[0-9a-f]+$",
                                                                                         i.op_str)), 0)
    if not fr:
        return
    occ = {N: len(re.findall(r"\bv_l%d\b" % N, body)) - 1 for N in dec}
    esc = {N for N in dec if re.search(r"&\(?v_l%d\b(?!\[[1-9])" % N, body) and re.search(
        r"(?<!\*\)|\w\))&\(?v_l%d\b" % N, body)}
    # an address taken only as `*(T*)&(v_lN)` is a typed access, not an escape
    esc = {N for N in dec if any(not re.search(r"\*\([\w ]+\*\)$", body[max(0, m.start() - 24):m.start()])
                                 for m in re.finditer(r"&\(?v_l%d\b(?!\[[1-9])" % N, body))}

    def kind(N):
        wr = len(re.findall(r"(?m)^\s+v_l%d = " % N, body)) + len(re.findall(
            r"(?m)^\s+\(?\*\([\w ]+\*\)&\(?v_l%d\b[^=;]* = " % N, body))
        rd = occ[N] - wr
        return "rw" if wr and rd > 0 else "w" if wr else "r"
    ends = {N for N in dec if N <= top and N in esc}          # the address just past the object below the frame's top
    names = sorted(set(dec) - ends, reverse=True)
    esc -= ends
    done = set()
    # a slot at an odd offset is a byte, at 2 mod 4 a short: never an int
    narrow = {N: "char" if N % 2 else "short" for N in dec if N % 4 and dec[N] == ("int", 1) and N in esc}
    for mode in ("next", "ro", "wo", "all", "pair"):
        size, member = {}, {}
        taken = set()
        for N in names:
            if N not in esc or N in taken or N in narrow:
                continue
            stop = top
            for M in (x for x in names if x < N):
                if M in esc and mode == "pair" and M == N - 4 and not member.get(M):
                    member[M] = N                         # a key and the object it was built next to (a pair)
                    taken.add(M)
                    continue
                if M in esc:
                    stop = M
                    break
                kd = kind(M)
                if mode in ("next", "pair") or kd == "rw" and mode != "all" or kd == "w" and mode == "ro":
                    stop = M
                    break
                member[M] = N
                taken.add(M)
            if (N - stop) % 4 == 0 and N - stop >= 4:
                size[N] = (N - stop) // 4
            else:
                for M in [x for x in member if member[x] == N]:
                    del member[M]
        for N in ends:
            if [x for x in names if x in esc]:
                member[N] = min(x for x in names if x in esc)
        sig = (tuple(sorted(size.items())), tuple(sorted(member.items())))
        if not size and not narrow or sig in done:
            continue
        done.add(sig)
        if all(dec[N][1] == n for N, n in size.items()) and not member and not narrow:
            continue
        out = _frame_apply(u.body(), dec, size, member)
        for N, ty in narrow.items():
            out = [re.sub(r"^    int v_l%d;$" % N, "    %s v_l%d;" % (ty, N), l) for l in out]
        yield "frame:" + mode, u.with_lines(out)


def _frame_apply(lines, dec, size, member):
    out = []
    for l in lines:
        m = re.match(r"^    (?:unsigned |signed )?\w+\*? v_l(\d+)(?:\[(\d+)\])?;$", l)
        if m:
            N = int(m.group(1))
            if N in member:
                continue
            if N in size and size[N] > 1:
                out.append("    int v_l%d[%d];" % (N, size[N]))
                continue
            out.append(l)
            continue
        for M, N in member.items():
            at, k = "v_l%d" % M, N - M
            if dec[M][1] > 1:
                l = re.sub(r"\b%s\[(\d+)\]" % at, lambda q: "v_l%d@[%d]" % (N, k // 4 + int(q.group(1))), l)
                l = re.sub(r"&%s\b(?!\[)" % at, "&v_l%d@[%d]" % (N, k // 4), l)
            el = "(*(%s*)((char*)&v_l%d@ + %d))" % (dec[M][0], N, k)
            l = re.sub(r"\*\(([\w ]+\*?)\*\)&\(%s\)" % at, lambda q: "*(%s*)((char*)&v_l%d@ + %d)" % (q.group(1), N, k), l)
            l = re.sub(r"&%s\b" % at, "((char*)&v_l%d@ + %d)" % (N, k), l)
            l = re.sub(r"\b%s\b" % at, lambda q: el, l)
        for N, n in size.items():
            if n > 1 and dec[N][1] == 1:
                at = "v_l%d" % N
                l = re.sub(r"\*\(([\w ]+\*?)\*\)&\(%s\)" % at, r"*(\1*)&%s@" % at, l)
                l = re.sub(r"(?<![&\w])%s\b(?![@\[])" % at, "(*(%s*)&%s@)" % (dec[N][0], at), l)
        out.append(l.replace("@", ""))
    return out


# ---- the search ----

def _flow(u):
    """The body's lines as a graph: k -> the lines that may run next (u.hi: the end); None for a form it does not know."""
    lo, hi = u.lo, u.hi
    st = [x.strip() for x in u.lines]
    close, els, opened, stack, lab = {}, {}, {}, [], {}
    for k in range(lo, hi):
        s = st[k]
        if s.startswith("}"):
            if not stack:
                return None
            o = stack.pop()
            opened[k] = o
            close[o] = k
            if s.startswith("} else"):
                els[o] = k
        if s.endswith("{"):
            stack.append(k)
        elif s.count("{") != s.count("}") and not s.startswith("}"):
            return None
        m = re.match(r"(L\w+):;?$", s)
        if m:
            lab[m.group(1)] = k
    if stack:
        return None

    def after(o):                                   # behind the statement opened at o, its else arm too
        k = close[o]
        return after(k) if o in els else k + 1
    succ, inner, chain = {}, [], {}                            # inner: the loops and switches around the line, (open, kind)
    for k in range(lo, hi):
        s = st[k]
        if s.startswith("}") and inner and inner[-1][0] == opened[k]:
            inner.pop()
        if s.startswith("}"):
            o = opened[k]
            so = st[o]
            if s.startswith("} while ("):
                succ[k] = [o + 1, k + 1]
            elif s == "} else {":
                succ[k] = [after(k)]                # the end of the first arm; the second is entered from the if
            elif s.startswith("} else if (") and s.endswith("{"):
                succ[k] = [k + 1, els[k] + (st[els[k]] == "} else {") if k in els else close[k]]
                chain[k] = o                        # the line is the first arm's end too: that is node -k - 1
            elif s != "}":
                return None
            else:
                succ[k] = [o] if so.startswith(("while (", "for (")) else [k + 1]
        elif s.endswith("{"):
            if s.startswith("if ("):
                succ[k] = [k + 1, els[k] + (st[els[k]] == "} else {") if k in els else close[k]]
            elif s.startswith(("while (", "for (")):       # (a variable a for's header sets is left out by var_webs)
                succ[k] = [k + 1, close[k] + 1]
                inner.append((k, "loop"))
            elif s == "do {":
                succ[k] = [k + 1]
                inner.append((k, "loop"))
            elif s.startswith("switch ("):
                d, cs, dflt = 0, [], False
                for q in range(k + 1, close[k]):
                    if d == 0 and re.match(r"(case\b.*|default):$", st[q]):
                        cs.append(q)
                        dflt |= st[q] == "default:"
                    d += st[q].endswith("{") - st[q].startswith("}")
                succ[k] = cs + ([] if dflt else [close[k] + 1])
                inner.append((k, "switch"))
            elif s == "{":
                succ[k] = [k + 1]
            else:
                return None
        elif s in ("break;", "continue;"):
            o = next((o for o, w in reversed(inner) if s == "break;" or w == "loop"), None)
            if o is None:
                return None
            succ[k] = [close[o] + 1] if s == "break;" else [o] if st[o].startswith(("while (", "for (")) else [close[o]]
        elif re.match(r"return\b", s):
            succ[k] = []
        elif s.startswith("goto "):
            t = lab.get(s[5:-1].strip())
            if t is None:
                return None
            succ[k] = [t]
        elif re.search(r"\bgoto\b|\breturn\b|\bbreak;|\bcontinue;|^for\b|^else\b", s) or \
                s and not s.endswith((";", ":")):
            return None
        else:
            succ[k] = [k + 1]
    for c, o in chain.items():
        for k in list(succ):
            if k != o:
                succ[k] = [-c - 1 if x == c else x for x in succ[k]]
            elif k + 1 == c:
                succ[k][0] = -c - 1                 # an empty first arm
        succ[-c - 1] = [after(c)]
    return succ


def var_webs(u):
    """{variable: [the lines of each of its values, as (line, defines, reads)]} for the temporaries assigned more than
    once: two assignments that reach one read are one value. A variable whose address is taken, or that is written in a
    way not known here, is left out."""
    succ = _flow(u)
    if succ is None:
        return {}
    out = {}
    names = collections.Counter(m.group(1) for k in range(u.lo, u.hi) for m in [re.match(r"\s+(t\d+) = ", u.lines[k])] if m)
    for v in [x for x, n in names.items() if n > 1]:
        w = re.compile(r"\b%s\b" % v)
        lines = [k for k in range(u.lo, u.hi) if w.search(u.lines[k]) and not re.match(r"\s+(?!return\b)(?:(?:un)?signed )?\w+\*? %s;$" % v, u.lines[k])]
        dfs, uses, bad = {}, {}, False
        for k in lines:
            l = u.lines[k]
            m = re.match(r"\s+%s = (.*);$" % v, l)
            rest = m.group(1) if m else l
            if re.search(r"&\s*\(?%s\b|(?:\+\+|--)\(?%s\b|\b%s\)?(?:\+\+|--| [-+*/&|^]= | (?:<<|>>)= | = )" % (v, v, v), rest):
                bad = True
                break
            if m:
                dfs[k] = 1
            if w.search(rest):
                uses[k] = 1
        if bad:
            continue
        reach = {k: set() for k in uses}                      # read -> the assignments that reach it
        for d in dfs:
            todo, seen = list(succ[d]), set()
            while todo:
                k = todo.pop()
                if k in seen or k >= u.hi:
                    continue
                seen.add(k)
                if k in uses:
                    reach[k].add(d)
                if k not in dfs:
                    todo += succ[k]
        todo, seen = [u.lo], set()                            # read before any assignment: leave the variable alone
        while todo:
            k = todo.pop()
            if k in seen or k >= u.hi:
                continue
            seen.add(k)
            if k in uses:
                bad = True
            if k not in dfs:
                todo += succ[k]
        if bad:
            continue
        up = {d: d for d in dfs}

        def find(x):
            while up[x] != x:
                x = up[x]
            return x
        for ds in reach.values():
            ds = sorted(ds)
            for d in ds[1:]:
                up[find(d)] = find(ds[0])
        webs = {}
        for d in sorted(dfs):
            webs.setdefault(find(d), {}).setdefault(d, [0, 0])[0] = 1
        for k, ds in reach.items():
            if ds:
                webs[find(min(ds))].setdefault(k, [0, 0])[1] = 1
        if len(webs) > 1:
            out[v] = [[(k, x[0], x[1]) for k, x in sorted(w_.items())] for _r, w_ in sorted(webs.items())]
    return out


def _rename_web(u, v, web, nm):
    """u's lines with one value of v under the name nm, declared behind v."""
    out = list(u.lines)
    for k, d, r in web:
        m = re.match(r"(\s+)%s = (.*);$" % v, out[k])
        if not m:
            out[k] = re.sub(r"\b%s\b" % v, nm, out[k])
        else:
            out[k] = "%s%s = %s;" % (m.group(1), nm if d else v, re.sub(r"\b%s\b" % v, nm, m.group(2)) if r else m.group(2))
    k = next((k for k in range(u.lo, u.hi) if re.match(r"\s+(?!return\b)(?:(?:un)?signed )?\w+\*? %s;$" % v, out[k])), None)
    if k is None:
        return None
    out.insert(k + 1, re.sub(r"\b%s;$" % v, nm + ";", out[k]))
    return "\n".join(out)


def rw_webs(u, focus):
    """One variable holding unrelated values, one after the other: a variable of its own for one of them (Spore 00a790a0). A
    variable's symbol key orders commutative operands and breaks register ties, and Color weighs a variable by all its
    uses (symkeys.md 8, regalloc.md 3), so sharing a name is part of the choice. The values read or set at the differing
    lines first."""
    webs = var_webs(u)
    f = set(focus)
    near = lambda w: min((min((abs(k - x) for x in f), default=0) for k, _d, _r in w), default=0)
    todo = sorted(((near(w), v, i) for v, ws in webs.items() for i, w in enumerate(ws)))
    for _n, v, i in todo:
        name = "%sw%d" % (v, i)
        if name in u.text:
            continue
        t = _rename_web(u, v, webs[v][i], name)
        if t:
            yield "web:%s#%d" % (v, i), t
        if i + 1 < len(webs[v]):                    # with the value after it, the two under one new name
            both = {}
            for k, d, r in webs[v][i] + webs[v][i + 1]:
                x = both.setdefault(k, [0, 0])
                both[k] = [x[0] | d, x[1] | r]
            t = _rename_web(u, v, [(k, d, r) for k, (d, r) in sorted(both.items())], name)
            if t:
                yield "web:%s#%d+" % (v, i), t


def rw_const(u, focus):
    """A constant that c2 kept in a register, `t = 2; .. a + t; .. b + t`: written at each use, all of them and one by one.
    c2 decides by itself which constants get a register (immcand.md); a variable is one more thing it has to colour."""
    found = []
    for k in range(u.lo, u.hi):
        m = re.match(r"\s+(t\d+) = \(int\)\(\(int\)\(?(-?\d+)\)?\);$", u.lines[k])
        if not m:
            continue
        w = re.compile(r"\b%s\b" % m.group(1))
        us = [q for q in range(u.lo, u.hi) if q != k and w.search(u.lines[q]) and not re.match(r"\s+(?!return\b)(?:(?:un)?signed )?\w+\*? %s;$" % m.group(1), u.lines[q])]
        if us and not any(re.search(r"&\s*\(?%s\b|(?:\+\+|--)\(?%s\b|\b%s\)?(?:\+\+|--| (?:[-+*/&|^]|<<|>>)?= )" % ((m.group(1),) * 3), u.lines[q]) for q in us):
            found.append((k, w, "(int)%s" % m.group(2) if m.group(2)[0] != "-" else "(int)(%s)" % m.group(2), us))

    def apply(which):
        out = list(u.lines)
        for k, w, c, us in which:
            for q in us:
                out[q] = w.sub(c, out[q])
        gone = {k for k, _w, _c, _u in which}
        return "\n".join(l for q, l in enumerate(out) if q not in gone)
    if len(found) > 1:
        yield "constall", apply(found)
    f = set(focus)
    for x in sorted(found, key=lambda x: (not f & set(x[3] + [x[0]]), x[0])):
        yield "const@%d" % x[0], apply([x])


def _near_defs(u, focus):
    """The focus lines, then the lines defining what they read."""
    out = [k for k in focus if k in u.st]
    for k in list(out):
        for v in sorted(set(VAR.findall(u.lines[k]))):
            for d in u.defs.get(v, ()):
                if d not in out:
                    out.append(d)
    return out


def candidates(u, d, families=None, wide=False):
    """(tag, text) in the order to try."""
    focus = [l - 1 for l in d.focus()]                     # 0-based line indices
    focus = [k for k in focus if u.lo <= k < u.hi]
    ext = _near_defs(u, focus)
    if d.stack_differs():
        yield from rw_frame(u, d.A)
        yield from rw_runs(u)
        yield from rw_argstruct(u)
        yield from rw_unspill(u)
    yield from rw_params(u)
    if d.extra_return():
        yield from rw_void(u)
    floats = d.float_differs()
    mine = [_norm(i) for _t, a0, a1, b0, b1 in d.ops for i in d.B[b0:b1]]
    orig = [_norm(i) for _t, a0, a1, b0, b1 in d.ops for i in d.A[a0:a1]]
    if any(m.startswith("set") for m in mine) and not any(m.startswith("set") for m in orig):
        yield from rw_boolcall(u)
    yield from rw_sret(u)
    if os.environ.get("L2C_BYVAL", "1") == "1":              # calls that return a class by value (structret.py)
        import structret
        yield from itertools.islice(structret.variants(u.text, u.va, 3), 3 if d.dist <= 40 else 2)
    if "il2c_fr0 fr0;" in u.text and os.environ.get("L2C_FRAMECUT", "1") == "1":     # one structure for the whole frame
        import framesplit                                                            # cut into objects (framesplit.py)
        yield from itertools.islice(framesplit.variants(u.text), 32 if d.dist <= 40 else 8)
    if d.dist <= 40 and os.environ.get("L2C_REREADS", "1") == "1":   # variables the original did not have (rereads.py)
        import rereads
        yield from itertools.islice(rereads.variants(u, focus), 40)
    if sorted(m.split()[0] for m in mine) == sorted(m.split()[0] for m in orig) and os.environ.get("L2C_NM_ORDER", "1") == "1":
        yield from itertools.islice(rw_order(u, focus), 16)
    if d.dist <= 12 and any(m in mine for m in orig):        # the same instruction in another place: order
        yield from itertools.islice(rw_ptr(u, focus), 8)
    if d.size[0] > d.size[1] and any(re.match(r"mov \w+ ptr \[", m) for m in orig):
        yield from rw_ptrstores(u)
        yield from rw_volstore(u)
    if any(m.startswith("mov al,") for m in orig) and any(m.startswith("movzx eax,") for m in mine):
        yield from rw_retbyte(u)
    if any(m.startswith(("sub ", "add ", "dec ", "inc ", "lea ")) for m in mine):
        yield from itertools.islice(rw_addsub(u, focus), 3)
    if any(m.startswith("add esp") for m in mine + orig) and d.frames()[0] == d.frames()[1] or any(
            not u.defs[m.group(1)] for l in u.body() for m in re.finditer(r"\(\(C_\w+\*\)\((t\d+)\)\)->", l)):
        yield from rw_conv(u, focus)
    if any(re.match(r"mov e\w\w, e\w\w$", m) for m in mine) and any("[esp" in m for m in mine):
        yield from rw_volatile(u)
    if sum(bool(re.match(r"mov e\w\w, e\w\w$", m)) for m in orig) > sum(
            bool(re.match(r"mov e\w\w, e\w\w$", m)) for m in mine):
        yield from itertools.islice(rw_reload(u, focus), 6)
    if floats:
        yield from rw_vec(u)
    yield from rw_mul(u)
    yield from rw_plain(u, floats)
    if d.dist <= 40:
        yield from rw_struct(u)
        yield from rw_tern(u)
        yield from itertools.islice(rw_nest(u), 3)
    if d.dist <= 40:                                         # the instructions are there: names decide ties
        yield from itertools.islice(rw_const(u, focus), 8)
        yield from itertools.islice(rw_webs(u, focus), 24)
    if families == "shape":
        return
    # one of each family in turn, so a small budget sees them all
    gens = [rw_moves(u, focus), rw_ptr(u, focus), rw_terms(u, focus), rw_comm(u, focus), rw_far(u, focus), rw_invert(u, focus),
            rw_inline(u, focus), rw_alias(u, focus), rw_cmp(u, focus), rw_moves(u, ext)]
    if wide:
        rest = list(range(u.lo, u.hi))
        gens += [rw_void(u), rw_reload(u, focus), rw_dup1(u, focus), rw_split(u, focus), rw_tails(u), rw_copy(u, focus), rw_tern(u), rw_nest(u), rw_volatile(u),
                 itertools.chain(rw_terms(u, ext), rw_comm(u, ext), rw_split(u, ext), rw_moves(u, rest),
                                 rw_inline(u, rest), rw_dup1(u, rest), rw_split(u, rest), rw_terms(u, rest),
                                 rw_invert(u, rest), rw_far(u, rest), rw_copy(u, rest), rw_conv(u, focus))]
    while gens:
        for g in list(gens):
            x = next(g, None)
            if x is None:
                gens.remove(g)
            else:
                yield x


# what is worth a compile on a row that is not near: a frame, a convention or a return type is one cause of many
# differing instructions
SHAPE_TAGS = ("plain", "sret", "byval", "cut", "volstore", "ptrstore", "params", "frame", "runs", "argstruct", "void", "bool", "cdecl", "stdcall", "volatile", "vec")
FAR_BUDGET = 4


def improve(text, va, size, theirs, mask, compile_, *args, **kw):
    """_improve, its objects deleted at the end (a search makes hundreds a row; ccache has them if they are wanted)."""
    made = set()
    build = getattr(compile_, "build", None)       # clbatch.Texts: the texts are compiled in groups, ahead

    def comp(t):
        obj = build(t)[0] if build else compile_(t)
        if obj:
            made.add(obj)
        return obj
    comp.ahead = getattr(compile_, "ahead", None)
    try:
        return _improve(text, va, size, theirs, mask, comp, *args, **kw)
    finally:
        for obj in made:
            try:
                os.remove(obj)
            except OSError:
                pass


def _improve(text, va, size, theirs, mask, compile_, score_, budget=12, max_dist=24, log=None, families=None,
             starts=(), fast=False):
    """The search: best first over texts whose code differs. compile_(text) -> object path or None; score_(obj) ->
    lbench's score dict; starts: other texts of the same function (a lift's variants). Every rewrite of the closest
    text not yet expanded is compiled; each that gives code not seen before joins the list, at most SLACK instructions
    further from the original than the closest. Returns (the closest text, its score, the rewrites that made it, the
    compiles spent)."""
    import heapq
    heap, codes, seen, n = [], set(), set(), 0
    best = None                                    # (key, text, score, steps)

    def visit(t, steps, start=False):
        nonlocal best, n
        seen.add(t)
        n += 0 if start else 1
        obj = compile_(t)
        if not obj:
            return False
        sc = score_(obj)
        if sc.get("status") == "NO-SYMBOL":
            return False
        try:
            d = Diff(obj, va, size, theirs, mask)
        except RuntimeError:
            return False
        if log:
            log("%s %s %s" % (" ".join(steps) or "start", d.key(), sc["status"]))
        match = sc["status"] == "MATCH"
        k = (0 if match else 1,) + d.key()
        if best is None or k < best[0] and (steps or not best[3]):
            best = (k, t, sc, steps)
        code = hash(tuple(_norm(i) for i in d.B))
        if not match and code not in codes:
            codes.add(code)
            heapq.heappush(heap, (d.key(), len(steps), n, t, steps, d, None))
        return match
    if visit(text, [], True):
        return text, best[2], [], 0
    if best is None:
        return text, None, [], 0
    ahead = getattr(compile_, "ahead", None)
    if budget >= 40:                               # (a small budget goes to rewrites of the one text)
        first = ahead(((t,) for t in dict.fromkeys(starts)), None, seen) if ahead else ((t,) for t in starts)
        for t, in first:
            if t not in seen and visit(t, ["start"]):
                return best[1], best[2], best[3], n
    while heap and n < budget:
        key, depth, order, t, steps, d, gen = heapq.heappop(heap)
        if key[0] > best[0][1] + SLACK:
            break
        far = d.dist > max_dist
        if far and n >= FAR_BUDGET and not (budget >= 40 and n < 40):
            break
        if gen is None:
            u = Unit(t, va)
            if not u.ok:
                continue
            u.fast = fast
            gen = candidates(u, d, families, budget >= 40)
            if far:
                gen = (x for x in gen if x[0].startswith(SHAPE_TAGS))
            if ahead:
                gen = ahead((x for x in gen if x[1] not in seen), None, (), lambda f=far: (
                    min(budget, 40 if budget >= 40 else FAR_BUDGET) if f else budget) - n)
        for tag, t2 in gen:
            if t2 in seen:
                continue
            had = best[0]
            if visit(t2, steps + [tag]):
                return best[1], best[2], best[3], n
            if n >= budget:
                break
            if best[0] < had:                      # closer: on from there, this text's other rewrites later
                heapq.heappush(heap, (key, depth, order, t, steps, d, gen))
                break
    return best[1], best[2], best[3], n


SLACK = 2


_W = {}


def _init(a):
    import corpus as cm, w8_emit
    c = cm.Corpus(a.corpus)
    _W.update(a=a, c=c, img=c.image(), rows={r["va"]: r for r in c.rows},
              dir=os.path.join(os.path.dirname(HERE), "work", "scratch", "nearmiss"))
    os.makedirs(_W["dir"], exist_ok=True)
    w8_emit.MASKS = {}


def _one(va):
    """One row (a worker process): lift or read its unit, search, -> a result dict."""
    import clbatch, corpus as cm, flagfix, hashlib, lbench
    a, c, img, r = _W["a"], _W["c"], _W["img"], _W["rows"][va]
    v0 = int(va, 16)
    theirs = bytes(img.bytes_at(v0, r["size"]))
    flags = flagfix.fix(r["flags"], theirs, v0, r["c2"]) if r["status"] != "matching" else r["flags"]
    mask = cm.unpack(r["mask"])
    starts = []
    try:
        if a.src:
            p = os.path.join(a.src, va + ".cpp")
            if not os.path.exists(p):
                return dict(va=va, status="NO-SOURCE", n=0, steps=[], log=[])
            text = open(p).read().rstrip("\n")
        else:
            import il2c_lift, w8_emit
            w8_emit.MASKS[v0] = mask
            text, lf = il2c_lift.unit(w8_emit.Image(c.head["image"]), v0, r["size"], mask, flags=flags)
            starts = [t for _n, t in getattr(lf, "goto_variants", None) or getattr(lf, "alt_variants", None) or []]
    except Exception as ex:
        return dict(va=va, status="UNSUPPORTED", n=0, steps=[], log=[], err=str(ex)[:120])

    comp = clbatch.Texts(os.path.join(_W["dir"], va), flags + " /Z7",
                         lambda t: "nm%d_%s" % (os.getpid(), hashlib.md5((va + flags + t).encode()).hexdigest()[:12]))
    log = []
    try:
        t, sc, steps, n = improve(text, v0, r["size"], theirs, mask, comp, lambda o: lbench.score(o, r, img), a.budget,
                                  a.max_dist, log.append, a.families, starts, "/fp:fast" in flags)
    except Exception:
        import traceback
        return dict(va=va, status="ERROR", n=0, steps=[], log=log, err=traceback.format_exc()[-400:])
    finally:
        comp.close()
    if a.save and steps:
        os.makedirs(a.save, exist_ok=True)
        with open(os.path.join(a.save, va + ".cpp"), "w") as f:
            f.write(t + "\n")
    return dict(va=va, size=r["size"], status=(sc or {}).get("status"), cls=(sc or {}).get("cls"), n=n, steps=steps,
                log=log)


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("corpus")
    ap.add_argument("vas", nargs="*")
    ap.add_argument("--src", help="a directory of VA.cpp units (a lbench run's src); default: lift each row")
    ap.add_argument("--budget", type=int, default=12)
    ap.add_argument("--max-dist", type=int, default=24)
    ap.add_argument("--jobs", type=int, default=2)
    ap.add_argument("--json")
    ap.add_argument("--save")
    ap.add_argument("--vas-file")
    ap.add_argument("--families", help="shape: only frame / void / struct / spelling rewrites")
    ap.add_argument("-v", action="store_true")
    a = ap.parse_args(argv)
    vas = a.vas + (open(a.vas_file).read().split() if a.vas_file else [])
    import corpus as cm
    import lbench
    import multiprocessing as mp
    rows = {r["va"]: r for r in cm.Corpus(a.corpus).rows}
    builds = {rows[v]["c2"] for v in vas}
    if len(builds) != 1:
        sys.exit("nearmiss: rows of one compiler build at a time (%s)" % sorted(builds))
    os.environ["C2_BUILD"] = lbench.c2_name(builds.pop())
    done = {json.loads(l)["va"] for l in open(a.json)} if a.json and os.path.exists(a.json) else set()
    out = open(a.json, "a") if a.json else None
    tot = collections.Counter()
    with mp.get_context("spawn").Pool(a.jobs, _init, (a,)) as pool:
        for x in pool.imap_unordered(_one, [v for v in vas if v not in done], chunksize=1):
            tot[x["status"]] += 1
            tot["compiles"] += x["n"]
            print(x["va"], x["status"], x["n"], x["steps"], x.get("err", ""), flush=True)
            if a.v:
                print("   " + "\n   ".join(x["log"]))
            if out:
                out.write(json.dumps(x) + "\n")
                out.flush()
    print(dict(tot))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
