#!/usr/bin/env python3
"""Prove that a function of MSVC-2012-Decomp differs from the original only by the block order a profile chose.

  tools/prove_layout.py                    every function marked `layout` or `forced` there
  tools/prove_layout.py 0x1004cd00 ...     these
  tools/prove_layout.py --record ...       write the order into the marker: `// @ 0x1004cd00 forced 0,3,1,4,2`
  tools/prove_layout.py 0xVA --force layout:ORDER --force reg:*=ecx --record
                                           byte-exact with these lines: write them all into the marker,
                                           `forced 0,3,1,5,7,2/4,6; reg * ecx` (not fpreg or conv: docs/acceptance.md)
  tools/prove_layout.py 0x1009cbb0 --force KIND:ARGS [--force ...]      force anything in one function, open ones too,
                                           and say how the result compares with the original (kinds: c2force.py's, see
                                           docs/c2/c2force.md "cl 17.00"; blocks:, flowlog: and inlinelog: only list)
  tools/prove_layout.py 0xVA --with KIND:ARGS [--with ...]    search the order with these lines in every compile (`frame:align=pad`,
                                           a register); --with lines:PATH takes a directives file of the project, as a
                                           marker's `lines PATH` does; byte-exact with them alone: proven without an order
  tools/prove_layout.py 0xVA [...] --names   every name a c2force line of the function can use, in the build its marker
                                           proves (a `forced` marker's order and lines, plus --with / --force lines;
                                           else the plain build): `frame NAME OFFSET SIZE @INDEX` per stack element,
                                           `cand NAME WEB FIRST LAST REG|spilled #K` per register candidate. Always
                                           both lists, also when a line is refused: a `# note:` then names each
                                           line that did not apply (docs/c2/c2force.md "names")
  tools/prove_layout.py 0xVA [...] --numbers   the same for what lines name by number: `block N LINE INSTRS END TARGET`
                                           (layout), `counter OWNER COPY KIND KEY IDS TAKEN FALLS` (counts), `region R
                                           NODES FIRST LAST ISSUE-ORDER` (order, hold), `site KIND SITE VISITS` (cse,
                                           tailmerge and the other flow kinds); with --names: both listings
  options: --repo DIR (default ../MSVC-2012-Decomp), --jobs N (3), --json FILE, --keep DIR

The order is read off the original: the project's own comparison walks both versions from the entry and pairs their
instructions, so each of our blocks has a place there. It is forced in c2 (`layout FUNC ORDER`, docs/c2/c2force.md
"cl 17.00"), nothing else is changed, and the result has to be byte-exact by the project's own check. A block that is only
a jump has no place of its own: every place for it is tried (at most --tries compiles, 200).
A block that is one jump may also have come out as a copy of the block it goes to. Jump tables are read as data, and past
their holes (the 0 of a case that cannot happen, `default: __assume(0)`).
A block whose conditional jump the original has the other way round (`je 8; jmp 4` where ours would be `jne 4; jmp 8`:
neither successor follows it, and c2 decides which one gets the jcc) is written `B~` in the order (c2force.md "cl 17.00",
"Layout"): the pairing says which of our jcc the original inverts.
Our blocks are lined up with the code of our own order pinned, as FgCodeMotion leaves it: a block it pulls up behind a
jmp is lined up where the layout's events put it, and a block that ends in a call that does not return is pinned last
(the pairing ends a path at such a call only where an `int 3` or the function's end follows). A return block is also
tried at each place where the original has a copy of it (FgCodeMotion copies small returns over the jumps to them).
A function whose unforced build lacks one or two of the original's instructions (none a jump, call, return or address;
c2 drops a second `xor eax, eax` in a block the `test eax, eax / je` before it falls into, which the original's order
does not do) is searched too: our blocks may be one instruction short, a vanished one-instruction block takes the place
of the original's instruction, and the forced build must still be byte-exact.
A function marked `forced` is checked with the order and lines its marker gives, and only those. A `// build: ltcg` file is
built as the project builds it, its /LTCG link run by the traced toolchain's link.exe (c2 works in the link). Exit status 1: a `forced` marker
is not true. Needs the 17.00-x86 compiler set up (docs/c2/c2force.md "cl 17.00", "Setup").
"""
import argparse
import atexit
import concurrent.futures as cf
import itertools
import json
import os
import re
import shutil
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
UNREADABLE = "a block order with a `~` needs markers.ORDER to allow one after each number"


def load(repo):
    """The project's modules first: both projects have a `coff`."""
    global coff, build, target, markers, compare, check, c2force17
    sys.path[:0] = [os.path.join(repo, "tools", "lib"), os.path.join(repo, "tools")]
    import build, check, coff, compare, markers, target  # noqa: E401
    sys.path.insert(0, HERE)
    os.environ["C2_BUILD"] = "17.00.61030-x86"
    import c2force17


def cl_flags(repo, path):
    _ltcg, opts = build.settings(open(os.path.join(repo, path)).read())
    return [x for x in build.BASE if x != "/c" and not x.startswith("/I")] + opts + [
        "/I" + ("" if os.name == "nt" else "Z:") + os.path.join(repo, *d) for d in (("src", "include"), ("work", "vc11", "include"))]


def compile_(repo, path, lines, keep):
    if build.settings(open(os.path.join(repo, path)).read())[0]:
        return compile_ltcg(repo, path, lines, keep)
    log, obj = c2force17.compile17(os.path.join(repo, path), cl_flags(repo, path), keep, lines)
    return log, coff.Object(obj)


def compile_many(repo, jobs, procs=1, batch=64, timeout=None):
    """compile_ for many: jobs [(path, lines, keep), ...] -> [(log, object), ...] in the same order, with up to `batch`
    files in one cl process and `procs` processes at a time (c2force17.compile_many: the same results as one by one;
    docs/c2/c2force.md "Several files in one process"). path may repeat (one source, many sets of lines); one keep
    directory per job. A job that does not compile gives (message, None) and leaves the others alone. `// build: ltcg`
    files are linked one by one, as compile_ does. Loads the project's modules (load) when a script has not."""
    if "build" not in globals():
        load(os.path.abspath(repo))
    out, groups = [None] * len(jobs), {}
    for k, (path, lines, keep) in enumerate(jobs):
        if build.settings(open(os.path.join(repo, path)).read())[0]:
            try:
                out[k] = compile_ltcg(repo, path, lines, keep)
            except (Exception, SystemExit) as e:
                out[k] = ("%s: %s" % (type(e).__name__, e), None)
        else:
            groups.setdefault(tuple(cl_flags(repo, path)), []).append(k)
    for fl, ks in groups.items():
        res = c2force17.compile_many([(os.path.join(repo, jobs[k][0]),) + tuple(jobs[k][1:]) for k in ks], list(fl), procs,
                                     batch, timeout)
        for k, (log, obj) in zip(ks, res):
            out[k] = (log, coff.Object(obj) if obj else None)
    return out


def compile_ltcg(repo, path, lines, keep):
    """A `// build: ltcg` file: the project's own build (cl /GL, then link /LTCG with its stand-ins), the link run by
    the traced toolchain's link.exe, in which c2 does its work; the lines go to the tracing DLL as in a compile."""
    import hashlib
    import c2trace, msvc
    os.makedirs(keep, exist_ok=True)
    c2force17.check_speed(lines)
    ff = None
    if lines:
        ff = os.path.join(keep, "c2force.txt")
        with open(ff, "w") as f:
            f.write("# c2force directives (docs/c2/c2force.md \"cl 17.00\")\n" + "".join(x + "\n" for x in lines))
    cfg, log = os.path.join(keep, "c2trace.cfg"), os.path.join(keep, "c2trace.log")
    img = c2trace.Image("c2")
    c2trace.write_cfg(cfg, img, c2trace.force_hooks(img, [], [], ff) if ff else [], forced=bool(ff))
    if os.path.exists(log):
        os.remove(log)
    env = {"C2TRACE_CFG": msvc.winpath(cfg), "C2TRACE_LOG": msvc.winpath(log)}
    if ff:
        env["C2FORCE"] = msvc.winpath(ff)
    saved = build.LINK, {k: os.environ.get(k) for k in list(env) + ["C2FORCE"]}
    os.environ.pop("C2FORCE", None)
    os.environ.update(env)
    build.LINK = os.path.join(c2trace.TBIN, "link.exe")
    try:                     # an unused macro unique to this run: the project's build cache must not skip the link (no log)
        tag = hashlib.sha256(("\n".join(lines) + keep + repr(time.time())).encode()).hexdigest()[:12]
        image = build.build(path, ltcg=True, extra=("/DC2FORCE_LINES_%s" % tag,))
    finally:
        build.LINK = saved[0]
        for k, v in saved[1].items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    text = open(log, errors="replace").read() if os.path.exists(log) else ""
    c2force17.check_supported(text, lines)
    return text, image


def code_rows(code):
    """Our code's instructions as the block counts see them: [(offset, mnemonic, the offset a plain jump goes to or None)].
    Left out, because no block of c2's list holds them: padding, the jump tables of its switches and their case
    numbers, and a `jmp` over nothing but padding (how a loop's head is aligned when the pad is long)."""
    import capstone
    m, rows = compare.Mine(code, compare.Names(None)), []
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    rel = {a: sym.name for a, (_t, sym) in code.rel.items()}
    relto = {a: m.local(t, sym, int.from_bytes(code.bytes[a:a + 4], "little", signed=True))
             for a, (t, sym) in code.rel.items() if t == compare.DIR32}
    for _sec, _val, base, n in getattr(code, "pieces", None) or [(0, 0, 0, len(code.bytes))]:
        for off, text in c2force17.sweep(md, code.bytes[base:base + n], base, rel, relto):
            i = m.insn(base + off)
            if i is None or text.startswith(("dd ", "db ")) or i[2] in compare.NOPS or i[2] == b"\xcc":
                continue
            to = int(i[4], 0) if i[3].startswith("j") and re.fullmatch(r"\d|0x[0-9a-f]+", i[4]) and \
                not m.rels(i[0], i[1]) else None           # (capstone writes an address below 10 without 0x)
            if i[3] == "jmp" and to is not None and to > i[0] + i[1] and padding(m, i[0] + i[1], to):
                continue
            rows.append((i[0], i[3], to))
    return rows


def padding(m, a, hi):
    """Whether our code from a up to hi is only padding."""
    while a < hi:
        i = m.insn(a)
        if i is None or i[2] not in compare.NOPS:
            return False
        a += i[1]
    return a == hi


def lineups(code, rows, short=0):
    """Every way our blocks can line up with our code: [start offset or None per block]. rows: (instructions, how it
    ends) in our order. A jump c2 no longer needs is gone, and so may be a block of one instruction. short: at most this
    many other blocks may also be one instruction short (an instruction c2 dropped late: missing)."""
    ins = code_rows(code)

    def walk(k, at, left):
        if k == len(rows):
            if at == len(ins):
                yield []
            return
        n, end = rows[k]
        ways = [(n, False, 0)] + ([(n - 1, True, 0)] if end == "jmp" or n == 1 else [])
        if left and n > 1:
            ways.append((n - 1, False, 1))
        for take, gone, used in ways:
            if at + take > len(ins):
                continue
            last = ins[at + take - 1][1] if take else ""
            is_jcc = last.startswith("j") and last != "jmp"
            if not gone and ((end == "jcc") != is_jcc or (end == "jmp") != (last in ("jmp", "ret")) and end != "ends"):
                continue
            for rest in walk(k + 1, at + take, left - used):
                yield [ins[at][0] if take else None] + rest
    return list(itertools.islice(walk(0, 0, short), 50))


def lineups_by_jumps(code, rows, tg):
    """lineups() when the counts do not add up: c2 counts a tuple where the code may have two instructions (`mov eax, 1`
    is `xor eax, eax; inc eax` at /O1), and a jump may come out as a copy of the small block it goes to: a return block
    (`pop esi; ret`), or one that jumps on (`mov [ecx], 0; jmp 46`). Here a block ends at its own kind of jump (jcc; jmp, or a ret: the copied return; ends: ret) and a block that
    falls through ends near its count; every jump must reach the start of the block c2 says it does (a jcc: or have it next). tg: {block: the
    block its jump goes to}."""
    ins = code_rows(code)
    kind = ["jcc" if x[1].startswith("j") and x[1] != "jmp" else x[1] if x[1] in ("jmp", "ret") else "" for x in ins]
    at = {x[0]: k for k, x in enumerate(ins)}
    start, out = [None] * len(rows), []

    def aims(k, e):                    # the blocks block k's jump at index e may go to: c2's, or that block's own
        t = tg.get(k)                  # target, when what stands here is long enough to be a copy of it
        if t is None or t < 0 or ins[e][2] is None or kind[e] == "ret":
            return []
        if rows[k][1] == kind[e] == "jmp" and t < len(rows) and rows[t][1] == "jmp" and tg.get(t, -1) >= 0 and \
                abs(e + 1 - start[k] - (rows[k][0] - 1 + rows[t][0])) <= 2:
            return [t, tg[t]]
        return [t]

    def hits(e, i):                    # the jump at index e goes to the block that starts at index i
        # (a jcc c2 inverted later: its target follows it, and it goes where the block after it went)
        return i < len(ins) and ins[i][0] == ins[e][2] or kind[e] == "jcc" and i == e + 1

    def reach(k, e, now=None, i=None):
        """Block k's jump at index e goes where c2 says, as far as that is known yet (now: a block about to start at i)."""
        ts = aims(k, e)
        last = k if now is None else now
        return not ts or any(hits(e, i) if t == now else t >= len(rows) or (
            t > last if start[t] is None else hits(e, start[t])) for t in ts)

    def walk(k, i):
        if len(out) >= 50:
            return
        if k == len(rows):
            if i == len(ins) and all(reach(b, e) for b, e in ends.items()):
                out.append([ins[x][0] if x is not None else None for x in start])
            return
        if not all(reach(b, e, k, i) for b, e in ends.items() if k in aims(b, e)):
            return
        n, end = rows[k]
        br = next((j for j in range(i, len(ins)) if kind[j]), None)
        cands = []
        if end in ("jcc", "jmp", "ends") and br is not None:
            if end == "jcc" and kind[br] == "jcc" or end == "jmp" and kind[br] in ("jmp", "ret") or \
                    end == "ends" and kind[br] == "ret":
                cands.append(br)
        if end == "falls" or end == "jmp":           # (a jmp c2 dropped: its block ends without one)
            hi = br if br is not None else len(ins)
            want = i + n - (1 if end == "falls" else 2)
            cands += sorted((e for e in range(i - 1 if end == "jmp" else i, hi) if abs(e - want) <= 2),
                            key=lambda e: (abs(e - want), e))
        for e in cands:
            start[k] = i if e >= i else None
            if e >= i and kind[e] in ("jcc", "jmp"):
                ends[k] = e
                if reach(k, e):
                    walk(k + 1, e + 1)
                del ends[k]
            else:
                walk(k + 1, e + 1)
            start[k] = None
    ends = {}
    walk(0, 0)
    return out


def end_of(starts, lo, code):
    """Where the block that starts at lo ends in our code: the next block's start (blocks need not be in number order:
    FgCodeMotion pulls some up after the layout)."""
    return min((x for x in starts if x is not None and lo is not None and x > lo), default=len(code.bytes))


def pulled(log, seq, rows):
    """Our blocks in the order of our code, and their rows there: seq, the order forced, with each block FgCodeMotion
    pulled up behind a jmp after the layout (the layout's events, `block 3 pulled up behind block 6's jmp`) moved there
    (the jmp is gone, which lineups allow); a block the layout gave a jmp (`block 3 jumps to 4`, a `~`) ends with it."""
    seq, rows = list(seq), list(rows)
    for b in re.findall(r"^# c2force \d+ layout .*: block (\d+) (?:jumps to \d+|'s jcc inverted to \d+, its jmp)", log, re.M):
        rows[int(b)] = (rows[int(b)][0] + 1, "jmp")
    for t, j in re.findall(r"^# c2force \d+ layout .*: block (\d+) pulled up behind block (\d+)'s jmp", log, re.M):
        t, j = int(t), int(j)
        if t in seq and j in seq and t != j:
            seq.remove(t)
            seq.insert(seq.index(j) + 1, t)
    return seq, rows


def copies(image, f, code, lo, hi):
    """The original's other places for our block at lo..hi when it ends in a return: every instruction start, in the
    main piece or a cold one, where the original has the same bytes. FgCodeMotion copies a small return over a jmp to
    it, so the original's own return block may be any of its copies (the one the jmp before it falls into)."""
    m, a, want, last = compare.Mine(code, compare.Names(None)), lo, b"", None
    while lo is not None and a < hi:
        i = m.insn(a)
        if i is None or m.rels(a, i[1]):
            return []
        want, last = want + bytes(i[2]), i[2][0]
        a += i[1]
        if last in (0xC2, 0xC3):
            break
    if last not in (0xC2, 0xC3):
        return []
    out = []
    for va, n in [(f.va, f.size)] + list(f.cold):
        raw = bytes(image.bytes(va, n))
        out += [i.address for i in compare.MD.disasm(raw, va) if raw[i.address - va:i.address - va + len(want)] == want]
    return out


def pairing(image, f, code, over=(), extra=()):
    """The project's layout comparison (compare.layout) with our instructions at `over` and the original's at `extra`
    passed over: (its problems, the pairs it walked: (ours?, address) after each skip, two per step). A jump table with
    holes is read to its end (whole_table) unless the two then do not pair."""
    def walk(table):
        pairs, real, plain = [], compare._skip, compare._table

        def spy(side, x):
            r = real(side, x)
            mine = isinstance(side, compare.Mine)
            while r in (over if mine else extra) and side.insn(r):
                r = real(side, r + side.insn(r)[1])
            pairs.append((mine, r))
            return r
        compare._skip = spy
        if table:
            compare._table = table
        try:
            return compare.layout(image, f, code), pairs
        finally:
            compare._skip, compare._table = real, plain
    got = walk(whole_table)
    return walk(None) if got[0] else got


def whole_table(side, a, _own=None):
    """A jump table's targets, past its holes: a case that cannot happen (`default: __assume(0)`) has a 0 without a
    relocation, where the project's reader stops, so that the blocks after it would never be paired. A hole is given as
    the function's entry: two holes at one index are a pair already walked, a hole against a target is a difference."""
    out, holes = [], 0
    while side.inside(a) and side.inside(a + 3):
        if isinstance(side, compare.Mine):
            r = side.c.rel.get(a)
            t = side.local(r[0], r[1], int.from_bytes(side.b[a:a + 4], "little", signed=True)) \
                if r and r[0] == compare.DIR32 else None
            hole = not r and side.b[a:a + 4] == b"\0" * 4
        else:
            t = side.im.dword(a) if a in side.im.rel else None
            hole = a not in side.im.rel and side.im.dword(a) == 0
        if hole and out:
            holes += 1
        elif t is None or not side.inside(t):
            break
        else:
            out += [side.start] * holes + [t]
            holes = 0
        a += 4
    return out


def missing(image, f, code, over=(), most=2):
    """The original's instructions our code lacks, when only that keeps the two from pairing: each the original's side of
    the first problem the comparison meets, an instruction that neither jumps, calls nor returns and holds no address
    (c2 drops a second `xor eax, eax` in a block the test that proved eax zero falls through to; with the original's
    order the block is not a fall-through and keeps it). At most `most`; None when the two still do not pair."""
    extra = []
    while True:
        bad, _ = pairing(image, f, code, over, extra)
        if not bad:
            return extra
        h = re.match(r"\+[0-9a-f]+ / ([0-9a-f]+): ", bad[0])
        if not h or len(extra) >= most:
            return None
        b = int(h.group(1), 16)
        i = compare.Theirs(image, f).insn(b)
        if b in extra or i is None or i[3].startswith(("j", "call", "ret", "loop", "int")) or image.relocs(b, i[1]):
            return None
        extra.append(b)


def places(image, f, code, starts, gone=(), rows=(), lack=0):
    """Where the original has each of our blocks: ([address or None], the blocks whose conditional jump the original
    has inverted); starts: their offsets in our code (lineups). gone: blocks of one instruction the original may lack
    (c2 drops an `xor eax, eax` where eax is already 0, which depends on the block before it): they are passed over and
    have no place. rows: (instructions, how it ends) per block, to find each block's last instruction. lack: the reverse,
    at most this many one-instruction blocks our code lost (no start in `starts`) whose instruction the original has
    (missing): each such block gets the place of one of those instructions; a list of results, one per assignment."""
    m, t = compare.Mine(code, compare.Names(image)), compare.Theirs(image, f)
    over = {starts[k] for k in gone}
    extra = missing(image, f, code, over, lack) if lack else []
    if extra is None:
        return None
    bad, pairs = pairing(image, f, code, over, extra)
    if bad:
        return None
    lost = [k for k, lo in enumerate(starts) if lo is None and k < len(rows) and rows[k][0] == 1 and k not in gone]
    if lack:            # (an instruction lost from a longer block leaves the block a start of its own)
        out = []
        for ks in itertools.permutations(lost, min(len(lost), len(extra))):
            at, inv = places_of(m, t, code, starts, rows, pairs)
            for k, y in zip(ks, extra):
                at[k] = y
            if (at, inv) not in out:
                out.append((at, inv))
        return out
    return places_of(m, t, code, starts, rows, pairs)


def places_of(m, t, code, starts, rows, pairs):
    """places() from the pairs the comparison walked."""
    at = {}
    for (s, x), (_o, y) in zip(pairs[::2], pairs[1::2]):
        at.setdefault(x, []).append(y)
    out = []
    for k, lo in enumerate(starts):
        hi = end_of(starts, lo, code)
        hit = [min(at[x]) for x in sorted(at) if lo is not None and lo <= x < hi]
        out.append(hit[0] if hit else None)
    inv = set()
    for k, lo in enumerate(starts):              # a block's jcc paired with the original's inverse: `k~` may be needed
        if lo is None or k >= len(rows) or rows[k][1] != "jcc":
            continue
        a = lo                                   # its jcc: the first jump from its start (counts can be off)
        while m.inside(a):
            i = m.insn(a)
            if i is None or compare._jcc(i[2]) is not None or i[3] in ("jmp", "ret"):
                break
            a += i[1]
        y = min(at.get(a, [None]), key=lambda v: v or 0)
        if not m.inside(a) or i is None or y is None:
            continue
        cx, cy = compare._jcc(m.insn(a)[2]), compare._jcc(t.insn(y)[2])
        if cx is not None and cy is not None and cx != cy and compare.INVERSE.get(cx) == cy:
            inv.add(k)
    return out, inv


def orders(f, at, inv=(), jcc=None):
    """Candidate ORDER texts: the blocks by their place in the original, blocks without one tried everywhere. inv: the
    blocks whose conditional jump the original has inverted, jcc: {block: its jump target}; such a block gets a `~`
    where neither successor follows it (the original's jcc goes to the block it fell into, its jmp to the target).
    A block without a place whose neighbours in our order are both cold is tried in the cold part first (the lone `ret` of
    a __try's filter, MSVC-2012-Decomp 0x100f7350)."""
    cold = [(a, a + n) for a, n in f.cold]
    main = [(a, k) for k, a in enumerate(at) if a is not None and f.va <= a < f.va + f.size]
    away = sorted((a, k) for k, a in enumerate(at) if a is not None and any(lo <= a < hi for lo, hi in cold))
    base = [k for _a, k in sorted(main)]
    if base[:1] != [0]:
        base = [0] + [k for k in base if k]
    free = [k for k, a in enumerate(at) if a is None and k]

    def put(seq, rest):
        if not rest:
            yield seq
            return
        k = rest[0]
        # nearest to its place in our own order first
        near = max((i for i, x in enumerate(seq) if x < k), key=lambda i: seq[i]) + 1
        spots = sorted(range(1, len(seq) + 1), key=lambda i: (abs(i - near), i))
        for i in spots:
            yield from put(seq[:i] + [k] + seq[i:], rest[1:])
    def mark(seq):
        out = []
        for i, k in enumerate(seq):
            nx = seq[i + 1] if i + 1 < len(seq) else None
            out.append("%d~" % k if k in inv and nx not in (k + 1, (jcc or {}).get(k)) else str(k))
        return ",".join(out)
    tail = [k for _a, k in away]
    placed = sorted(base + tail)
    mid = [k for k in free if max((x for x in placed if x < k), default=0) in tail and
           min((x for x in placed if x > k), default=0) in tail]
    if mid:
        there = list(tail)
        for k in mid:
            there.insert(there.index(max(x for x in there if x < k)) + 1, k)
        for s in put(base, [k for k in free if k not in mid]):
            yield mark(s) + "/" + mark(there)
    for s in put(base, free):
        yield mark(s) + ("/" + mark(tail) if away else "")


def round_robin(its):
    while its:
        for x in list(its):
            try:
                yield next(x)
            except StopIteration:
                its.remove(x)


def given_lines(repo, func, extra):
    """A given marker's extra parts as c2force lines. `KIND ARGS` -> `KIND FUNC ARGS`, except:
      conv CALLEE ARGS   the line names its callee, not the function: passed through as `conv CALLEE ARGS`
      lines PATH         a directives file in the project (repo-relative), its lines taken as they are (the function
                         is already named in them; `#` comments and blank lines skipped): a marker too long to write
                         inline (MSVC-2012-Decomp 0x1006d150 LgoEvaluateZero, 137 lines)"""
    out = []
    for x in extra:
        kind, _, args = x.partition(" ")
        if kind == "conv":
            out.append(x)
        elif kind == "lines":
            p = args.strip()
            p = p if os.path.isabs(p) else os.path.join(repo, p)
            out += [l.strip() for l in open(p) if l.strip() and not l.lstrip().startswith("#")]
        else:
            out.append("%s %s %s" % (kind, func, args) if args else "%s %s" % (kind, func))
    return out


def prove(image, repo, va, path, keep, tries, given, withs=()):
    """withs: --with lines (KIND:ARGS), in every compile of the search (a derived register set, derive17.py) and in
    the marker with the order found."""
    f = image.by_va[va]
    r = dict(va="%08x" % va, file=path, name=f.name)
    try:
        _, o = compile_(repo, path, [], os.path.join(keep, "base"))
        code = check.pick(image, o, f)
        if not code:
            return dict(r, result="no such function without /LTCG")
        pre, marks = [], []
        for x in withs:                       # lines:PATH: a directives file in the project, as a marker names one
            file = x.startswith("lines:")
            got = given_lines(repo, code.name, ["lines " + x[6:]]) if file else [c2force17.line_of(x, code.name)]
            pre += got
            marks += ["lines " + x[6:]] if file else [marker_text(got[0])]
        if pre:
            _, o = compile_(repo, path, pre, os.path.join(keep, "with"))
            code = check.pick(image, o, f) or code
        state, why = check.judge(image, f, code)
        r.update(symbol=code.name, unforced=state)
        parts = markers.forced_parts(given) if given else ("", [])
        if parts is None:
            return dict(r, result="NOT TRUE: the project's markers.py cannot read this marker (%s)" % given)
        order, extra = parts
        lack = 0
        if state == "exact" and not given:        # no order to look for
            if not pre:
                return dict(r, result="byte-exact already, no order needed")
            return dict(r, result="proven", line="; ".join(pre), order="; ".join(marks), compiles=0)
        if state != "layout" and not extra and not given:  # a given marker: only its forced build is judged (an
            # order can also restore an instruction c2 drops in ours, e.g. a second `xor eax, eax` after the
            # test that proved eax zero falls through to it; the forced build must still be byte-exact)
            lost = missing(image, f, code) if state == "differs" else None
            if not lost:
                return dict(r, result="not a layout function in this build: %s" % "; ".join(why[:2]))
            # the search places our blocks of one instruction that lack it where the original has it (missing)
            lack = len(lost)
            r.update(lacks=["%x" % a for a in lost])
        if given:
            lines = (["layout %s %s" % (code.name, order)] if order else []) + given_lines(repo, code.name, extra) + pre
            _, o = compile_(repo, path, lines, os.path.join(keep, "forced"))
            c = check.pick(image, o, f)
            e = compare.exact(image, f, c) if c else ["the function is gone"]
            return dict(r, result="proven" if not e else "NOT TRUE", line="; ".join(lines), order=given, first=e[:2])
        log, _ = compile_(repo, path, pre + ["blocks " + code.name], os.path.join(keep, "blocks"))
        rows = [x.split() for x in c2force17.events(log)[1] if x.startswith("block ")]
        tg = {k: int(x[x.index("->") + 1]) for k, x in enumerate(rows) if "->" in x}
        ends = [k for k, x in enumerate(rows) if x[-1] == "end"]       # a jump to the end, after a no-return call
        jcc = {k: t for k, t in tg.items() if rows[k][rows[k].index("instrs") + 2] == "jcc"}
        rows = [(int(x[x.index("instrs") + 1]), x[x.index("instrs") + 2]) for x in rows]
        r.update(blocks=len(rows))
        # our own order pinned: without a line c2 may still move or merge a block after it counted them; what
        # FgCodeMotion still pulls up behind a jmp, the layout's events say (pulled). A block that ends in a call that
        # does not return (its jump to the end is c2's `int 3` at a section's end, else nothing) goes last: the
        # project's pairing ends a path at such a call only where the code ends or an `int 3` follows
        out = [k for k in ends if k] if rows[-1][1] != "falls" else []
        pin = [k for k in range(len(rows)) if k not in out] + out
        plog, o = compile_(repo, path, pre + ["layout %s %s" % (code.name, ",".join(map(str, pin)))],
                           os.path.join(keep, "pinned"))
        mine = check.pick(image, o, f)
        seq, prow = pulled(plog, pin, rows)
        pos = {b: i for i, b in enumerate(seq)}
        ups = lineups(mine, [prow[b] for b in seq], lack) or lineups_by_jumps(
            mine, [prow[b] for b in seq], {pos[b]: pos.get(t, t) for b, t in tg.items()})
        ups = [[s[pos[b]] for b in range(len(rows))] for s in ups]
        cands, more = [], []
        ones = [k for k, (n, end) in enumerate(rows) if k and n == 1 and end == "falls"]
        for many in range(3):
            for st in ups:
                for gone in itertools.combinations([k for k in ones if st[k] is not None], many):
                    got = places(image, f, mine, st, gone, rows, lack)
                    for at in (got or []) if lack else [got] if got else []:
                        if at in cands:
                            continue
                        cands.append(at)
                        # a return block at the place of one of its copies in the original (copies)
                        for k, (n, end) in enumerate(rows):
                            if end == "ends" and at[0][k] is not None:
                                for y in copies(image, f, mine, st[k], end_of(st, st[k], mine)):
                                    alt = (at[0][:k] + [y] + at[0][k + 1:], at[1])
                                    if y != at[0][k] and alt not in more:
                                        more.append(alt)
            if cands:
                break
        cands += [x for x in more if x not in cands]
        if not cands:
            return dict(r, result="our blocks do not line up with our code")
        r.update(places=[["%x" % a if a else None for a in at] for at, _inv in cands])
        seen = []
        for order in itertools.islice(round_robin([orders(f, at, inv, jcc) for at, inv in cands]), tries):
            if order in seen:
                continue
            seen.append(order)
            line = "layout %s %s" % (code.name, order)
            _, o = compile_(repo, path, pre + [line], os.path.join(keep, "forced"))
            c = check.pick(image, o, f)
            e = compare.exact(image, f, c) if c else ["the function is gone"]
            if len(seen) == 1:
                r.update(first_order=order, first=e[:2])
            if not e:
                return dict(r, result="proven", line="; ".join(pre + [line]), order="; ".join([order] + marks),
                            compiles=len(seen))
        return dict(r, result="not proven in %d orders" % len(seen))
    except (Exception, SystemExit) as e:
        return dict(r, result="error: %s %s" % (type(e).__name__, str(e)[-200:]))


def marker_text(line):
    """A c2force line as a marker writes it: without our function's name (`given_lines` puts it back). `conv CALLEE ...`
    names the callee, not our function, so it stays whole."""
    k, _name, args = (line.split(None, 2) + ["", ""])[:3]
    return line.strip() if k == "conv" else (k + " " + args).strip()


def force(image, repo, va, path, keep, texts, record=False):
    """Any c2force lines in one function: what c2 said to each, and the project's verdict before and after."""
    f = image.by_va[va]
    _, o = compile_(repo, path, [], os.path.join(keep, "base"))
    code = check.pick(image, o, f)
    if not code:
        sys.exit("%s compiles no function that stands for 0x%08x" % (path, va))
    lines = [c2force17.line_of(x, code.name) for x in texts]
    if any(x.startswith("sswap ") for x in lines):
        lines = c2force17.expand_sswaps(lines, os.path.join(repo, path), cl_flags(repo, path), os.path.join(keep, "frame"),
                                        code.name, compile_fn=lambda ls, k: compile_(repo, path, ls, k))
    log, o = compile_(repo, path, lines, os.path.join(keep, "forced"))
    ev, rows = c2force17.events(log)
    for k, x in enumerate(lines):
        kind = x.split()[0]
        print("  %-12s %s" % ("list" if kind in c2force17.LISTS else c2force17.status(kind, ev.get(k, [])), x))
        for w, t in ev.get(k, []):
            print("      %s %s" % (w, t))
    for x in rows:
        print("  " + x)
    forced = check.pick(image, o, f)
    for tag, c in (("unforced", code), ("forced", forced)):
        state, why = check.judge(image, f, c)
        print("%-9s %s%s" % (tag, state.upper(), "" if state == "exact" else ": " + "; ".join(why[:3])))
    if check.judge(image, f, forced)[0] == "differs":
        check.show(image, f, forced)
    if record:
        if check.judge(image, f, forced)[0] != "exact":
            sys.exit("--record: not byte-exact with these lines; the marker is unchanged")
        order, rest = "", []
        for x in lines:
            k, text = x.split()[0], marker_text(x)
            if k == "layout":
                order = text.split(None, 1)[1]
            elif k in c2force17.LISTS:
                continue
            elif markers.forced_parts(text) is None:
                # the project's markers.py says which lines a forced marker may hold (MSVC-2012-Decomp: the kinds
                # in KINDS, and `frame align pad` as a whole line but not `frame align on`)
                sys.exit("--record: `%s` changes what the code does or how it is called (docs/acceptance.md); not "
                         "recorded" % text)
            else:
                rest.append(text)
        note = "; ".join(([order] if order else []) + rest)
        if markers.forced_parts(note) is None:
            sys.exit("--record: the project's markers.py cannot read `forced %s` (%s); the marker is unchanged" % (
                note, UNREADABLE))
        src = os.path.join(repo, path)
        with open(src, "rb") as fh:
            before = fh.read()
        markers.set_state(src, va, "forced", note)
        r = prove(image, repo, va, path, os.path.join(keep, "again"), 1, note, [])     # as a later run reads the marker
        if r["result"] != "proven":
            with open(src, "wb") as fh:
                fh.write(before)
            sys.exit("--record: the marker `forced %s` does not prove again (%s); the file is unchanged" % (note, r["result"]))
        print("recorded and proven again: // @ 0x%08x forced %s" % (va, note))
    return 0


def names_of(image, repo, va, path, keep, given, texts=(), withs=(), what=("names",)):
    """--names / --numbers: the text of c2force17.names (and / or numbers: `what`) for one function, built as `prove`
    builds a `forced` marker (its order, its lines, the --with lines) or with the --force lines `texts` instead of the
    marker's."""
    f = image.by_va[va]
    _, o = compile_(repo, path, [], os.path.join(keep, "base"))
    code = check.pick(image, o, f)
    if not code:
        return ["# 0x%08x %s: compiles no function that stands for it" % (va, path)]
    lines = []
    for x in withs:
        lines += given_lines(repo, code.name, ["lines " + x[6:]]) if x.startswith("lines:") else [c2force17.line_of(x, code.name)]
    if texts:
        lines = [c2force17.line_of(x, code.name) for x in texts if x.split(":")[0] not in ("names", "numbers")] + lines
    elif given:
        parts = markers.forced_parts(given)
        if parts is None:
            return ["# 0x%08x %s: the project's markers.py cannot read this marker (%s)" % (va, path, given)]
        lines = (["layout %s %s" % (code.name, parts[0])] if parts[0] else []) + given_lines(repo, code.name, parts[1]) + lines
    run = lambda ls, tag: compile_(repo, path, ls, os.path.join(keep, tag))[0]     # noqa: E731
    if any(x.startswith("sswap ") for x in lines):
        lines = c2force17.expand_sswaps(lines, os.path.join(repo, path), cl_flags(repo, path), os.path.join(keep, "frame"),
                                        code.name, compile_fn=lambda ls, k: compile_(repo, path, ls, k))
    return ["# 0x%08x %s  %d line(s) of the build: %s" % (va, path, len(lines), "; ".join(marker_text(x) for x in lines)[:300])] + \
        (c2force17.names_text(code.name, *c2force17.names(code.name, lines, run)) if "names" in what else []) + \
        (c2force17.numbers_text(code.name, *c2force17.numbers(code.name, lines, run)) if "numbers" in what else [])


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("va", nargs="*")
    ap.add_argument("--repo", default=os.path.join(os.path.dirname(HERE), "..", "MSVC-2012-Decomp"))
    ap.add_argument("--jobs", type=int, default=3)
    ap.add_argument("--tries", type=int, default=200)
    ap.add_argument("--force", action="append", default=[], metavar="KIND:ARGS")
    ap.add_argument("--with", dest="withs", action="append", default=[], metavar="KIND:ARGS",
                    help="a line in every compile of the order search (e.g. derive17.py's reg lines); recorded with the "
                    "order. A `forced` marker is checked with its lines and these (c2count.py counts: the counters' "
                    "places in a byte-exact build, --with countsmap: --with speed:off)")
    ap.add_argument("--record", action="store_true")
    ap.add_argument("--names", action="store_true", help="list the frame elements and register candidates of each "
                    "function's proof build, in a fixed form; nothing is proven or recorded")
    ap.add_argument("--numbers", action="store_true", help="list the blocks, profile counters, scheduling regions and "
                    "flow sites of each function's proof build, in a fixed form; nothing is proven or recorded")
    ap.add_argument("--json")
    ap.add_argument("--keep")
    a = ap.parse_args()
    repo = os.path.abspath(a.repo)
    load(repo)
    image, (marks, _p) = target.Image(), markers.read()
    want = [int(x, 16) for x in a.va] or sorted(v for v, m in marks.items() if m[0] in ("layout", "forced"))
    keep = a.keep or tempfile.mkdtemp(prefix="prove_layout_")
    if not a.keep:
        atexit.register(shutil.rmtree, keep, ignore_errors=True)
    if a.names or a.numbers:
        if not a.va or (a.force and len(want) != 1) or any(v not in marks for v in want):
            sys.exit("prove_layout: --names / --numbers take addresses that have a marker in src/ (one with --force)")
        for v in want:
            print("\n".join(names_of(image, repo, v, marks[v][2], os.path.join(keep, "%x" % v),
                                     marks[v][1] if marks[v][0] == "forced" else "", a.force, a.withs,
                                     [k for k in ("names", "numbers") if getattr(a, k)])), flush=True)
        return 0
    if a.force:
        if len(want) != 1 or want[0] not in marks:
            sys.exit("prove_layout: --force takes one address that has a marker in src/")
        return force(image, repo, want[0], marks[want[0]][2], keep, a.force, a.record)
    out = []
    # places() swaps a function of the compare module: one process per function
    with cf.ProcessPoolExecutor(a.jobs, initializer=load, initargs=(repo,)) as ex:
        for r in ex.map(prove, *zip(*[(image, repo, v, marks[v][2], os.path.join(keep, "%x" % v), a.tries,
                                             marks[v][1] if marks[v][0] == "forced" else "", a.withs) for v in want])):
            out.append(r)
            print("%-10s %s %s%s" % (r["result"][:60], r["va"], r["name"][:60], "\n           " + (
                r.get("line") or "%s blocks at %s; %s; %s" % (r.get("blocks"), r.get("places"), r.get("first_order"), r.get("first")))), flush=True)
    print("%d of %d proven" % (sum(r["result"] == "proven" for r in out), len(out)))
    if a.record:
        for r in out:
            if r["result"] == "proven" and markers.forced_parts(r["order"]) is None:
                print("not recorded: %s forced %s: the project's markers.py cannot read it (%s)" % (r["va"], r["order"],
                                                                                                 UNREADABLE))
            elif r["result"] == "proven":
                markers.set_state(os.path.join(repo, r["file"]), int(r["va"], 16), "forced", r["order"])
    if a.json:
        json.dump(out, open(a.json, "w"), indent=1)
    return int(any(r["result"] != "proven" and marks[int(r["va"], 16)][0] == "forced" for r in out))


if __name__ == "__main__":
    sys.exit(main())
