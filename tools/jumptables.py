"""Jump tables in a listing: which instructions read them, where they lie, and which rows of a disassembly are table
bytes read as code. Used by tsweep's listing readers (bdiff, rdiff, regmap, icount, c2force, judge ..), c2judge's
orig_listing and neartriage --by-case.

A row is (address or None, mnemonic, operands), capstone style. The forms MSVC emits:

  x86   cmp r, N; ja DEFAULT; [movzx r2, byte ptr [r + BT] | mov r2l, byte ptr [r + BT];] jmp dword ptr [r2*4 + JT]
  x64   cmp r, N; ja DEFAULT; lea B, [rip - ..] (the image base); [movzx r2, byte ptr [B + r + BT];]
        mov r3, dword ptr [B + r2*4 + JT]; add r3, B; jmp r3                    (BT, JT and the entries are RVAs)

`uses` finds them; `strip` says which rows are the tables' own bytes and which code behind a table is still the
function's (a profile-split function's cold part), not the next function of a listing that is too long.
"""
import re

FAM = {}
for _f, _n in (("a", "rax eax ax al ah"), ("c", "rcx ecx cx cl ch"), ("d", "rdx edx dx dl dh"), ("b", "rbx ebx bx bl bh"),
               ("si", "rsi esi si sil"), ("di", "rdi edi di dil"), ("bp", "rbp ebp bp bpl")):
    FAM.update((_x, _f) for _x in _n.split())
FAM.update(("r%d%s" % (_k, _s), "r%d" % _k) for _k in range(8, 16) for _s in ("", "d", "w", "b"))
_N = r"(?:0x[0-9a-f]+|\d+)"
JT86 = re.compile(r"(?:dword ptr )?(?:[cd]s:)?\[(\w+)\*4(?: \+ (%s))?\]$" % _N)
BT86 = re.compile(r"(\w+), byte ptr (?:[cd]s:)?\[(\w+)(?: \+ (%s))?\]$" % _N)
JT64 = re.compile(r"(\w+), dword ptr \[(\w+) \+ (\w+)\*4(?: \+ (%s))?\]$" % _N)
BT64 = re.compile(r"(\w+), byte ptr \[(\w+) \+ (\w+)(?: \+ (%s))?\]$" % _N)
MAX_CASES = 0x10000


def fam(r):
    return FAM.get(r, r)


class Use:
    """One switch: `row` the indirect jump, `jt` / `bt` the addresses its operands name (bt None: no byte table), `n`
    the number of indices the bounds check lets through (None: no check found), `first` the first of them, `bias` the
    switch value of index 0, `default` the address the check jumps to, `rows` every row the lookup reads a table in, `base` what an entry is relative to (x64: the image base, None unknown)."""
    __slots__ = ("row", "jt", "bt", "n", "first", "bias", "default", "rows", "base")

    def __init__(self, row, jt, bt, rows):
        self.row, self.jt, self.bt, self.rows = row, jt, bt, rows
        self.n = self.default = None
        self.first = self.bias = self.base = 0


def number(t):
    """The value of an immediate operand (`0x1234`, `7`), or None."""
    t = t.strip()
    return int(t, 0) if re.fullmatch(r"-?(?:0x[0-9a-f]+|0|[1-9]\d*)", t) else None


def is_jump(mn):
    return mn.startswith(("j", "loop"))


def ends(mn):
    """Nothing falls through this instruction."""
    return mn in ("jmp", "ret", "retn", "int3")


def is_fill(mn, ops):
    return mn in ("int3", "nop", "npad") or (mn, ops) == ("mov", "edi, edi") or \
        mn == "lea" and re.fullmatch(r"(\w+), (?:dword ptr )?\[\1(?: \+ 0)?\]", ops) is not None


def _reg_def(ops):
    return fam(ops.split(",")[0].strip())


def _guard(rows, u, k, idx):
    """Fill u's bounds check: read back from row k (the first of the lookup); idx: the register family it indexes with."""
    lo = k
    jcc = None
    for q in range(k - 1, max(-1, k - 17), -1):
        mn = rows[q][1]
        if mn in ("ja", "jae"):
            jcc = q
            break
        if ends(mn) or mn in ("jbe", "jb"):
            break
        lo = q
    if jcc is None:                 # the lookup is the branch's target: `cmp r, N; jbe LOOKUP`
        here = {rows[q][0] for q in range(lo, u.row + 1)} - {None}
        jcc = next((q for q, r in enumerate(rows) if r[1] in ("jbe", "jb") and number(r[2]) in here), None)
        if jcc is None:                                     # no check: every value has a case (__assume(0))
            return _bias(rows, u, k, idx, idx)
        u.default = rows[jcc + 1][0] if jcc + 1 < len(rows) else None
    else:
        u.default = number(rows[jcc][2])
    c = next((q for q in range(jcc - 1, max(-1, jcc - 6), -1) if rows[q][1] == "cmp"), None)
    m = re.fullmatch(r"(\w+), (\w+)", rows[c][2]) if c is not None else None
    n = number(m.group(2)) if m else None
    if m and n is None:                                     # `mov eax, 3; ..; cmp edx, eax`
        d = next((rows[q] for q in range(c - 1, max(-1, c - 9), -1) if _reg_def(rows[q][2]) == fam(m.group(2)) and
                  rows[q][1] not in ("cmp", "test", "push")), None)
        n = number(d[2].split(",")[1]) if d and d[1] == "mov" else None
    if n is None:
        return _bias(rows, u, c if c is not None else k, idx, idx)
    n += rows[jcc][1] in ("ja", "jbe")
    if not 0 < n <= MAX_CASES:
        return
    u.n = n
    _bias(rows, u, c, fam(m.group(1)), idx)


def _bias(rows, u, c, r, idx):
    """Fill u's bias / first from what was subtracted from the switch value before row c (r: the family it is in)."""
    low = 0
    for q in range(c - 1, max(-1, c - 9), -1):              # r = the switch value - low
        mn, ops = rows[q][1], rows[q][2]
        if ends(mn) or mn == "call":
            break
        if not ops or _reg_def(ops) != r or mn in ("cmp", "test", "push") or is_jump(mn):
            continue
        m = re.fullmatch(r"\w+(?:, (-?%s))?" % _N, ops)
        if mn == "dec":
            low += 1
        elif mn == "inc":
            low -= 1
        elif mn in ("add", "sub") and m and m.group(1):
            v = int(m.group(1), 0)
            v -= (v >> 31) << 32 if v > 0 else 0            # `add eax, 0xfffffffc`
            low += v if mn == "sub" else -v
        else:
            m = re.fullmatch(r"\w+, \[(\w+) ([+-]) (%s)\]" % _N, ops) if mn == "lea" else None
            if m:
                low += int(m.group(3), 0) * (1 if m.group(2) == "-" else -1)
                if fam(m.group(1)) == idx != r:             # indexed by the value itself: the table starts at `low`
                    u.first, u.bias = low, 0
                    return
            break
    u.bias = low


def uses(rows, x64=False, refs=None):
    """[Use] of the rows, in their order. refs: {row index: the table address its operand names}, where the text does
    not hold it (an object's or a listing's relocated field)."""
    refs, out = refs or {}, []
    for k, (va, mn, ops) in enumerate(rows):
        if mn != "jmp":
            continue
        if not x64:
            m = JT86.match(ops)
            jt = refs.get(k, m and m.group(2) and int(m.group(2), 0)) if m else None
            if jt is None:
                continue
            u, first, idx = Use(k, jt, None, [k]), k, fam(m.group(1))
            for q in range(k - 1, max(-1, k - 7), -1):
                b = BT86.match(rows[q][2]) if rows[q][1] in ("movzx", "mov") else None
                if b and fam(b.group(1)) == idx and (q in refs or b.group(3) and abs(int(b.group(3), 0) - jt) < 0x10000):
                    u.bt, first, idx = refs.get(q, b.group(3) and int(b.group(3), 0)), q, fam(b.group(2))
                    u.rows.append(q)
                    break
                if ends(rows[q][1]):
                    break
        else:
            if ops not in FAM:
                continue
            j = next((q for q in range(k - 1, max(-1, k - 9), -1) if rows[q][1] in ("mov", "movsxd") and
                      _reg_def(rows[q][2]) == fam(ops)), None)
            m = JT64.match(rows[j][2]) if j is not None else None
            if not m:
                continue

            def rva(q, disp, breg):
                if q in refs:
                    return refs[q]
                b = u_base[0] = _image_base(rows, q, breg)
                return b + int(disp, 0) if b is not None and disp else None
            u_base = [None]
            jt = rva(j, m.group(4), m.group(2))
            if jt is None:
                continue
            u, first, idx = Use(k, jt, None, [j]), j, fam(m.group(3))
            u.base = u_base[0]
            for q in range(j - 1, max(-1, j - 7), -1):
                b = BT64.match(rows[q][2]) if rows[q][1] == "movzx" else None
                if b and fam(b.group(1)) == idx:
                    breg, ireg = b.group(2), b.group(3)
                    if breg != m.group(2) and ireg == m.group(2):
                        breg, ireg = ireg, breg
                    u.bt = rva(q, b.group(4), breg)
                    if u.bt is not None:
                        first, idx = q, fam(ireg)
                        u.rows.append(q)
                    break
        _guard(rows, u, first, idx)
        out.append(u)
    return out


def _image_base(rows, k, reg):
    """The image base a `lea REG, [rip +- N]` before row k put into reg: an image is loaded at a multiple of 64 KB."""
    for q in list(range(k - 1, -1, -1)) + list(range(k + 1, len(rows) - 1)):
        if rows[q][1] != "lea":
            continue
        m = re.fullmatch(r"(\w+), \[rip ([+-]) (%s)\]" % _N, rows[q][2])
        if m and m.group(1) == reg and rows[q][0] is not None and q + 1 < len(rows) and rows[q + 1][0] is not None:
            v = rows[q + 1][0] + int(m.group(3), 0) * (1 if m.group(2) == "+" else -1)
            if v % 0x10000 == 0:
                return v
    va = rows[k][0]                                         # the lea is outside the listing: the linker's default bases
    return next((b for b in (0x140000000, 0x180000000) if va is not None and b <= va < b + 0x40000000), None)


def ranges(us, count=None):
    """[(start, end or None)] of the tables of `uses`, sorted. count: {jt: its number of entries} where known."""
    out = []
    for u in us:
        if u.bt is None:
            s = u.jt + 4 * u.first
            out.append((s, s + 4 * u.n if u.n else None))
            continue
        s = u.bt + u.first
        n = (count or {}).get(u.jt)
        biased = s <= u.jt                                  # a byte table's base below its own dword table: not its
        out.append((u.jt, u.jt + 4 * n if n else None if biased else s))        # first byte, which is unknown
        if not biased:
            out.append((s, s + u.n if u.n else None))
    return sorted(set(out), key=lambda r: (r[0], r[1] or 0))


class Strip:
    """strip's answer: `keep` (row indices), `table` (rows that are table bytes), `over` (rows left out as code of
    another function, fill not counted), `at` (the address the first of them has), `known` (every table's end is)."""
    keep, table, over, at, known = None, 0, 0, None, True

    def note(self):
        if not self.over:
            return None
        return "%d row(s) from %#x on, behind the function's jump table, are not read: %s" % (
            self.over, self.at, "no jump links them with the function (the next function? else give the tables as "
            "`#table ADDR` lines)" if self.known else "the table's end is not known (give the tables as `#table ADDR "
            "T1 T2 ..` lines and leave their bytes out)")


def strip(rows, rng, entries=(), first=None):
    """Which rows of a linear disassembly are the function's code. rng: ranges(); entries: the tables' targets where
    known. Rows inside a table are its bytes. Code behind one is kept when a jump links it with the function (a cold
    part is jumped to; where the tables' entries are not known, jumping back twice does as well), with everything up to the last such run; a table without a known end ends at the
    first jump target behind it. Rows of another section (an address gap of 4 KB or more) are always kept.
    first: the first row behind the code before the tables, for rows that leave the tables out already."""
    s = Strip()
    vas, n = [r[0] for r in rows], len(rows)
    s.keep = list(range(n))
    if not rng and first is None or None in vas:
        return s
    where = {}
    for k, v in enumerate(vas):
        where.setdefault(v, k)

    def far(k):
        return vas[k] < vas[k - 1] or vas[k] - vas[k - 1] >= 0x1000

    def target(k):
        return number(rows[k][2]) if is_jump(rows[k][1]) else None
    if first is None:
        first = next((k for k, v in enumerate(vas) if any(a <= v < (b or a + 16) for a, b in rng)), None)
    if first is None:                                       # the tables are not in this listing
        return s
    tg = {target(k) for k in range(first)} - {None} | {t for t in entries if t in where}
    table = set()
    for a, b in rng:
        k = next((k for k, v in enumerate(vas) if a <= v < (b or a + 16)), None)
        if k is None:
            continue
        inside = [t for t in tg if t in where and t >= a and (b is None or t < b)]
        if b is not None and inside:                        # code lies there: a base below the table itself
            continue
        end = b if b is not None else min(inside + [x for x, _y in rng if x > a] or [None], key=lambda x: (x is None, x))
        s.known &= b is not None or end in inside
        q = k
        while q < n and vas[q] >= a and (end is None or vas[q] < end) and (q == k or not far(q)):
            table.add(q)
            q += 1
    s.table = len(table)
    # runs of code behind the first table: a run ends with a jmp / ret, a table or an address gap
    run_of, runs = {}, []
    for k in range(first, n):
        if k in table:
            continue
        if not runs or runs[-1][-1] != k - 1 or ends(rows[k - 1][1]) or far(k):
            runs.append([])
        runs[-1].append(k)
        run_of[k] = len(runs) - 1

    def foreign(k):
        """Row k starts another function: a prologue, or fill (int3) in front of it."""
        return k and rows[k - 1][1] == "int3" or k + 1 < n and rows[k][1:] == ("push", "ebp") and \
            rows[k + 1][1:] == ("mov", "ebp, esp")
    linked = set()                                          # runs a jump links with the function
    edges, back = {}, []
    for k in range(n):
        t = where.get(target(k)) if k not in table else None
        if t is None or t in table or rows[k][1] == "jmp" and (t == 0 or foreign(t)):
            continue
        a, b = run_of.get(k, -1), run_of.get(t, -1)
        edges.setdefault(a, set()).add(b)
        if a >= 0 and b != a:
            back.append((a, b, t))
    todo = [-1] + [run_of[where[t]] for t in entries if where.get(t) in run_of]
    # a cold part only the unread table's entries reach still jumps back; one such jump may be data read as code
    if not entries and len({t for _a, b, t in back if b < 0}) > 1:
        for a, b, _t in back:
            edges.setdefault(b, set()).add(a)
    part, cur = {}, 0                                       # the listing's part (between address gaps) each row lies in
    for k in range(first, n):
        cur += k > first and far(k)
        part[k] = cur
    todo += [i for i, r in enumerate(runs) if part[r[0]] > 0]
    while todo:
        i = todo.pop()
        if i in linked:
            continue
        linked.add(i)
        todo += edges.get(i, ())
        if i >= 0 and i + 1 < len(runs) and runs[i + 1][0] == runs[i][-1] + 1 and not ends(rows[runs[i][-1]][1]):
            todo.append(i + 1)
    last = max(linked) if runs else -1
    s.keep = [k for k in range(n) if k < first or k not in table and run_of[k] <= last]
    lost = [k for i, r in enumerate(runs) if i > last for k in r if not is_fill(rows[k][1], rows[k][2])]
    if not s.known and last < 0:                            # no end and nothing behind it reached
        lost = lost or [k for k in sorted(table) if not is_fill(rows[k][1], rows[k][2])]
    s.over = len(lost)
    s.at = vas[lost[0]] if lost else None
    return s


def cases(u, jt, bt):
    """{switch value: target address} of one Use from the tables' contents, jt / bt: {address: entry}; None when an entry
    is missing. Without a bounds check: as many entries as the contents have in a row."""
    out, i = {}, u.first
    while u.n is None or i < u.first + u.n:
        q = i
        if u.bt is not None:
            q = bt.get(u.bt + i)
        t = jt.get(u.jt + 4 * q) if q is not None else None
        if t is None:
            return None if u.n is not None else out or None
        out[i + u.bias] = t
        i += 1
        if i - u.first > MAX_CASES:
            return None
    return out
