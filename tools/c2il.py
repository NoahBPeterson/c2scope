#!/usr/bin/env python3
"""Dump one function's IL at the entry of chosen c2 passes.  Doc: docs/c2/tracer.md (`il`), docs/c2/il_tuple.md

usage: c2trace.py il <src> --func SUBSTR [--at PASS,PASS..] [--grep REGEX] [--count REGEX] [--plain] [--symtab | --symraw]
                    [--funcraw] [-- <cl args>]
       c2trace.py il <src> --func SUBSTR --diff PASS_A,PASS_B[,PASS_C..] [--addr] [-- <cl args>]

Each pass is a c2 function name from work/index/c2.dll.csv (e.g. @Color@4, @FgCodeMotion@4); the default is
the per-function phases of il_pipeline.md §5.3 plus the passes around register allocation. At each pass entry
the tuple stream of the function being compiled (_CurFunc -> FUNC.fg -> first block -> +0x1c) is printed:

  B <bb>                       block start (BB pointer)
  L <tuple> [name]             label (name: user labels `$out`, `__catch$f$0`, `__unwindfunclet$f$2` ...)
  P <tuple> <opcode> <word>    a tuple that is not an instruction: OPENTRY/OPEXIT, pragmas (OPBLKSTART/OPBLKEND
                               scope markers, OPPROLOGEND, OPINLINE, OPUSERLABEL <word> <name> ...); word = tuple
                               +0x20 (a matching OPBLKSTART/OPBLKEND pair carries the same word)
  I <tuple> <opcode> <line> <len> | dsts <- srcs [; notes]   (len = tuple +0x1c byte: the encoded length once
                               EncSetOffsets has run, a sequence number before)
                               operands: names from the SSR, t<key> temps, k<key> immediate candidates,
                               phys=pseudo for allocated registers, [sym+base+index*s+disp] memory, :<type word>
     notes, after " ; ":       cc=<e ne l g le ge b a be ae s ns p np o>   condition of a branch / OPQUESTION
                               sN=.. / dN=..  about the Nth (0-based) src / dst operand as printed:
                                 &            the operand is the ADDRESS of the printed symbol / memory expression
                                 L<tuple>     code address of that label (branch target, jump-table entry)
                                 <name>       code address of that function (call / tail-jump target, &f)
                                 <number>     value of an `fconst`; `0.10000000149011612(0.1f)` = exactly the float 0.1f
                               intrin=<n>     OPINTRINSIC number
                               default=L<tuple> cases=<n>   OPSWITCH; its case list follows as C lines
                               eh{..}         EH record of OPPUSHSTATE / OPPOPSTATE / OPDTORACTION / OPNEWSTATE /
                                              OPCATCH / OPEHTRY (fields: docs/c2/tracer.md)
  C <switch tuple> <low> <high> L<tuple>   one OPSWITCH case: selector values low..high go to that label
  K <tuple> <kinds> | <kinds>  (--leafkind only) after an I line: the kind byte of each dst and src leaf (1 OPREG:
                               a temp in a register, 2 OPLOCAL: a symbol or a temp variable, 5/6 memory, 7 int ...)
  A <line>                     a line (B/L/I/P as above) of the unwind action of the OPPUSHSTATE just above: the
                               destructor call the state stands for (after EH canonicalisation: its funclet)
  S <name> <sym> k=.. ..       (--symtab only) after a pass's lines: one line per back-end SYM the dump names
                               (OPREG / OPLOCAL / DATAADDR operands and the symbol of a memory operand), then the
                               bases they are views of; the fields are under SYMTAB below

Only the I lines exist with --plain (the dump as it was before the notes; other c2 builds until their tables say
`%+` in il_spec). --grep keeps only instruction (I, A, C, P) lines whose text matches (plus a per-pass header);
--count prints one line per pass with the number of matching I lines, which is the quickest way to see which pass
changes something. --diff prints, per function, a unified diff of the IL between each consecutive pair of the
listed passes (tuple addresses, line and length fields dropped unless --addr), i.e. what the passes from A up to
(not including) B did.

SYMTAB (--symtab; 14.00 / 15.00 SYM layout, il_sym.md 2; read from a second compile with the plain dump, raw words
of every leaf and its SYM (C2TRACE_ILRAW, C2TRACE_ILSYMW) and the alias dump's symbol homes (C2TRACE_PASDUMP),
paired with the first by position; no DLL change). Numbers are decimal unless named raw (hex):
  S <name> <sym addr> k=<kind +4> f=<+5>.<+6>.<+7> base=<name>@<addr> | base=- (its own base, +8) boff=<+0x24 minus
    the base's +0x24: byte offset in the base, ? if the base's words were never dumped> size=<+0x20> key=<+0x1c>
    home=<frame location the alias dump prints: the base's home (kind 3: base +0x28, else [base SSR +0x18]) + boff;
    - when not printed> homed=<base +5 & 0x20: has a frame home; set by StkStackAlloc / SymSetOffsets, so 1 means a
    frame slot only in dumps after dop2_CodegenUpdate; ? if the base's words are unknown> ssr=<+0 raw> w10=<+0x10
    raw: type word> w14=<+0x14 raw: the single defining tuple> w24=<+0x24 raw> w28=<+0x28 raw> b36=<byte +0x36 raw
    (GoptSingleUseCpropAliasRefIndex tests & 8)> src=<d: words from this dump | e / l: from an earlier / later dump
    of the same compile (a base no operand of this dump names)> [raw=<--symraw: the whole 0x60-byte SYM as 24
    little-endian words, hex, comma-separated; word i is +4*i>]
  S <name> <sym addr> k=<kind> f=<+5> home=<..|-> homed=<+5 & 0x20> src=p   a SYM no operand names in any dump (a
    base such as a struct local whose fields are the sN views): kind and flags from the alias dump's member lists
    (T P set / ovl), ? and src=- when it is not there either. A base known only so gives its views boff = the
    difference of the two homes and homed from its flags.
  kinds: 1 register (not listed), 3 temporary, 4 auto / compiler local (sN: no SSR), 5 parameter, 7 / 8 global.

FUNC (--funcraw; read at each pass entry by extra specs on the same hooks, in the same compile; no DLL change):
  F <FUNC addr> fl=<flags word: 14.00 FUNC+0xac, 15.00 +0xb0, hex> fpo=<fl & 0x40> al=<fl & 0x20000000 != 0>
    fl2=<the next word (14.00 +0xb0, 15.00 +0xb4), hex> da=<fl2 & 0x100 != 0: double-aligned (CmdSetDoubleAlignFlags
    sets 0x180, clears the FPO bit and the ebp flag)> a48=<FUNC+0x48: the frame alignment, hex> attr=<the dword at A+0xb3, A = [[FUNC]+0x88] (the function attributes; - when A is 0), hex> a8=<attr & 0x80000
    != 0: StkSetStackAlignment's second path> a2=<attr & 0x200000 != 0: keep FUNC+0x48> ebp=<the ebp-allocatable
    global> ebx=<the ebx one> w=<FUNC words 0..0x2f, hex, comma-separated> aw=<A's words 0..0x2f, or ->
  The globals are c2's own state when the pass is entered: CmdAdjustIntRegAvail sets them inside Color, so the
  values at Color's entry are the previous function's; the first dump after Color (dop2_CodegenUpdate) holds this
  function's. FUNC+0x40 (the FPO bit) is likewise decided inside Color (MdmDetermineDoubleAlignAndFpo).
"""
import argparse, difflib, re, struct, sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import c2trace

DEFAULT = ("@dop2_PreLowerGlobalOpts@4 @dop2_Codegen@4 @dop2_PostLowerPreRegAllocGlobalOpts@4 @FgEarlyTailDup@4 "
           "@Globregs@4 @Color@4 @dop2_CodegenUpdate@4 @dop2_PostCodegenFlowOpts@4 @dop2_CodegenFinish@4 "
           "@LateGlobalOptimize@16 @dop2_FinalFlowOpts@4 @FgCodeMotion@4 @FgCoalesceLabels@4 @dop2_PreEncode@4 "
           "@MscClean@4 @MdmSuperHack@4 @dop2_EncodeAndRelated@4 @EncEmitFunc@4").split()
SPEC = "=g10d123ac>0>0>4$,g10d123ac>0>8>0>0x1c%+"       # %+ = the extended dump (c2trace.dll's dumpilx)
DEFAULT = c2trace.c2build.hooks("il_default", DEFAULT)    # another c2 build: its pass names and _CurFunc
SPEC = c2trace.c2build.hooks("il_spec", SPEC)             # (extended only if its table's il_spec ends in %+)
# --funcraw: the 14.00 FUNC / global addresses; another build: its table's hooks "il_func"
FUNC14 = {"curfunc": "10d123ac", "flags": "ac", "ebp": "10d0fa08", "ebx": "10d0fa00"}
FNW = 0x30           # --funcraw: FUNC / attribute words dumped (0..0xbc: holds the flags word and A+0xb3)


def fspecs():
    """--funcraw's specs, logged on each pass's event line (c2trace SPEC syntax): FUNC, its flags word, its words,
    A = [[FUNC]+0x88], the dword at A+0xb3, A's words, the ebp and ebx flags."""
    t = c2trace.c2build.hooks("il_func", FUNC14)
    f = "g%s>0" % t["curfunc"]
    a = f + ">0>0x88"
    return [f, "%s>0x%s" % (f, t["flags"]), "%s#0x%x" % (f, FNW), a, a + ">0xb3", "%s#0x%x" % (a, FNW),
            "g%s>0" % t["ebp"], "g%s>0" % t["ebx"]]


def fline(vals):
    """--funcraw: the F line for one event's spec values (the name first, then fspecs()'s)."""
    v = vals[1:9]
    if len(v) < 8:
        return "F ?"
    h = lambda x: int(x, 16) if re.fullmatch(r"[0-9a-f]+", x) else None
    flags = int(c2trace.c2build.hooks("il_func", FUNC14)["flags"], 16)
    w = v[2].strip("[]").split()
    fl, attr, noa = h(v[1]), h(v[4]), not h(v[3])
    fl2 = h(w[flags // 4 + 1]) if len(w) > flags // 4 + 1 else None
    bit = lambda x, m: "?" if x is None else int(bool(x & m))
    return ("F %s fl=%s fpo=%s al=%s fl2=%s da=%s a48=%s attr=%s a8=%s a2=%s ebp=%s ebx=%s w=%s aw=%s" % (
        v[0], v[1], bit(fl, 0x40), bit(fl, 0x20000000), "?" if fl2 is None else "%x" % fl2, bit(fl2, 0x100),
        w[0x12] if len(w) > 0x12 else "?", "-" if noa else v[4], "-" if noa else bit(attr, 0x80000),
        "-" if noa else bit(attr, 0x200000), v[6], v[7], ",".join(w), "-" if noa else ",".join(v[5].strip("[]").split())))


def fvals(log, hooks, funcpat):
    """--funcraw: the spec values of each event parse() keeps, in the same order."""
    out = []
    for ln in log.splitlines():
        if not ln.startswith("E "):
            continue
        head, _, rest = ln.partition("|")
        name = rest.split('"')[1] if '"' in rest else "?"
        if c2trace.func_match(funcpat, name):
            out.append(c2trace._split(rest))
    return out


FNOTE = re.compile(r"(?<= )([sd]\d+)=(-?(?:\d[\d.]*(?:e[-+]?\d+)?|1\.#\w+|inf|nan))(?= |$)")


def parse(log, hooks, funcpat):
    """-> [(pass name, [IL lines])] for the matching function, in event order."""
    out, cur = [], None
    for ln in log.splitlines():
        if ln.startswith("T "):
            if cur is not None:
                cur[1].append(ln[2:])
            continue
        if not ln.startswith("E "):
            continue
        head, _, rest = ln.partition("|")
        hk = int(head.split()[3])
        name = rest.split('"')[1] if '"' in rest else "?"
        cur = (hooks[hk]["name"], [], name) if c2trace.func_match(funcpat, name) else None
        if cur is not None:
            out.append(cur)
    return out


def leafkinds(lines, plain):
    """--leafkind: after each I line of the extended dump `lines`, a "K <tuple> <dst leaf kinds> | <src leaf kinds>"
    line: the leaf tuples' kind bytes (+8; il_tuple.md 2: 1 OPREG, a temp in a register; 2 OPLOCAL, a symbol or a
    temp variable; 5/6 memory; 7 int constant ...), read from `plain`, the second compile's plain dump with raw
    words, whose I lines are matched to these by position (same opcode and line, else no K line)."""
    kinds = []
    i = 0
    while i < len(plain):
        m = re.match(r"I \S+ (\S+) (\S+) \S+ \|(.*?) <-(.*)$", plain[i])
        i += 1
        if not m:
            continue
        nd = len(m.group(3).split())
        rs = []
        while i < len(plain) and plain[i].startswith(("R ", "S ")):   # S: --symtab's SYM words (C2TRACE_ILSYMW)
            if plain[i].startswith("R "):
                rs.append(plain[i].split())
            i += 1
        lk = [int(w[4], 16) & 0xff if len(w) > 4 else -1 for w in rs[1:]]   # R <addr> w0 w1 w2: kind = w2 & 0xff
        kinds.append((m.group(1), m.group(2), lk[:nd], lk[nd:]))
    out, k = [], 0
    for l in lines:
        out.append(l)
        m = re.match(r"I (\S+) (\S+) (\S+) ", l)
        if not m:
            continue
        if k < len(kinds) and kinds[k][:2] == (m.group(2), m.group(3)):
            out.append("K %s %s | %s" % (m.group(1), " ".join(map(str, kinds[k][2])), " ".join(map(str, kinds[k][3]))))
        k += 1
    return out


SYMW = 0x18          # --symtab: words of each leaf's SYM (0x60 bytes) the second compile dumps (C2TRACE_ILSYMW)
SYMRAW = 0x10        # raw words per tuple / leaf (C2TRACE_ILRAW): a memory leaf's SYM is word 9 (+0x24, `lmem`)
_HOME = re.compile(r"~([0-9a-f]+)\.([0-9a-f]+)\.([0-9a-f]+)\.([0-9a-f]+)\.([0-9a-f]+)\.([0-9a-f]+)(?=:|$)")
_PMEM = re.compile(r" ([0-9a-f]+)/([0-9a-f]+)/([0-9a-f]+):([^\s~{}]+)(~[0-9a-f.]+)?")


def _s32(v):
    return v - (1 << 32) if v & 0x80000000 else v


def symrecs(plain):
    """--symtab, one dump of the second compile: ({sym: [words]}, {sym: name}, {sym: home}, [syms in order of first
    mention], {sym: (kind, +5)} from the alias dump's members). Operands are matched to their R / S line pairs in
    list order (dsts, then srcs)."""
    words, names, homes, order, pinfo = {}, {}, {}, [], {}

    def note(a, nm, w=None, home=None):
        if not a:
            return
        if a not in names:
            order.append(a)
        if nm:
            names.setdefault(a, nm)
        if w is not None:
            words[a] = w
        if home is not None:
            homes.setdefault(a, home)
    i = 0
    while i < len(plain):
        ln = plain[i]
        i += 1
        if ln.startswith("P "):           # alias dump: "<sym>/<kind>/<+5>:<name>[~home]" members name more symbols
            for m in _PMEM.finditer(ln):
                a = int(m.group(1), 16)
                names.setdefault(a, m.group(4))
                pinfo[a] = (int(m.group(2), 16), int(m.group(3), 16))
                h = _HOME.match(m.group(5) or "")
                if h:
                    homes.setdefault(a, _s32(int(h.group(4), 16)))
            continue
        m = re.match(r"I \S+ \S+ \S+ \S+ \|(.*?) <-(.*)$", ln)
        if not m:
            continue
        toks = m.group(1).split() + [t for t in m.group(2).split() if t != "->"]
        rs = []
        while i < len(plain) and plain[i].startswith(("R ", "S ")):
            rs.append(plain[i].split())
            i += 1
        leaves = rs[1:]                    # rs[0]: the tuple's own R line; then R (+ S) per leaf
        k = 0
        for tok in toks:
            if k >= len(leaves) or leaves[k][0] != "R":
                break
            r = leaves[k]
            sw = leaves[k + 1] if k + 1 < len(leaves) and leaves[k + 1][0] == "S" else None
            k += 2 if sw else 1
            if len(r) < 5:
                continue
            kind = int(r[4], 16) & 0xff
            if kind in (1, 2, 3) and sw and len(sw) > 2:
                w = [int(x, 16) for x in sw[2:]]
                if len(w) < 12 or (w[1] & 0xff) in (1, 0x10):      # a physical register (_RegSym) or a freed SYM
                    continue
                nm = re.match(r"(?:[^=~:\[]+=)?([^=~:\[]+)", tok)
                h = _HOME.search(tok)
                note(int(sw[1], 16), nm.group(1) if nm else None, w, _s32(int(h.group(4), 16)) if h else None)
            elif kind in (5, 6) and len(r) > 11:
                nm = re.match(r"\[([^=~:+\[\]]+)\+", tok)
                note(int(r[11], 16), nm.group(1) if nm else None)
    return words, names, homes, order, pinfo


def symtab(dumps, rawrec=False):
    """--symtab: the S lines of each dump of `dumps` (one function's dumps of the second compile, in order);
    rawrec (--symraw): each full line ends with raw=<the 0x18 words of the SYM, hex, comma-separated>."""
    recs = [symrecs(d) for d in dumps]
    out = []
    for j, (words, names, homes, order, pinfo) in enumerate(recs):
        def look(a):     # (words, src) of SYM a: this dump, else the nearest earlier, else the nearest later one
            if a in words:
                return words[a], "d"
            for jj in list(range(j - 1, -1, -1)) + list(range(j + 1, len(recs))):
                if a in recs[jj][0]:
                    return recs[jj][0][a], "e" if jj < j else "l"
            return None, "-"

        def pin(a):      # (kind, +5) from the alias dump, nearest dump first
            for jj in [j] + list(range(j - 1, -1, -1)) + list(range(j + 1, len(recs))):
                if a in recs[jj][4]:
                    return recs[jj][4][a]
            return None

        def name(a):
            if a in names:
                return names[a]
            for r in recs:
                if a in r[1]:
                    return r[1][a]
            return "?"
        todo, seen, lines = list(order), set(), []
        while todo:
            a = todo.pop(0)
            if a in seen:
                continue
            seen.add(a)
            w, src = look(a)
            if w is None:      # never an operand: what the alias dump's member lists say (src=p), if anything
                pi = pin(a)
                lines.append("S %s %x k=%s f=%s home=%s homed=%s src=%s" % (
                    name(a), a, "%x" % pi[0] if pi else "?", "%x" % pi[1] if pi else "?",
                    homes.get(a, "-"), int(bool(pi[1] & 0x20)) if pi else "?", "p" if pi else "-"))
                continue
            b = w[2]
            bw = w if b == a else look(b)[0]
            if b and b != a and b not in seen:
                todo.append(b)
            home = homes.get(a)
            if bw:
                boff, homed = _s32(w[9]) - _s32(bw[9]), int(bool(bw[1] & 0x2000))
            else:              # the base only in the alias dump: its home and flags from there
                boff = home - homes[b] if home is not None and b in homes else "?"
                homed = int(bool(pin(b)[1] & 0x20)) if pin(b) else "?"
            lines.append("S %s %x k=%x f=%x.%x.%x base=%s boff=%s size=%d key=%d home=%s homed=%s ssr=%x w10=%x "
                         "w14=%x w24=%x w28=%x b36=%x src=%s%s" % (
                             name(a), a, w[1] & 0xff, (w[1] >> 8) & 0xff, (w[1] >> 16) & 0xff, w[1] >> 24,
                             "-" if b == a else "%s@%x" % (name(b), b),
                             boff, _s32(w[8]), w[7], "-" if home is None else home, homed,
                             w[0], w[4], w[5], w[9], w[10], (w[13] >> 16) & 0xff if len(w) > 13 else 0, src,
                             " raw=" + ",".join("%x" % x for x in w) if rawrec else ""))
        out.append(lines)
    return out


def _f32(v):
    return struct.unpack("<f", struct.pack("<f", v))[0]


def _fnote(m):
    """Shorten a float-constant note: the shortest text that reads back as the same double, and for a value
    that is exactly a float the shortest float spelling too (0.10000000149011612 is the literal 0.1f)."""
    try:
        v = float(m.group(2))
    except ValueError:
        return m.group(0)
    txt = repr(v)
    try:
        if v == v and abs(v) != float("inf") and _f32(v) == v:
            short = next(s for s in ("%.*g" % (n, v) for n in range(1, 10)) if _f32(float(s)) == v)
            if float(short) != v:
                txt += "(%sf)" % short
    except (OverflowError, StopIteration):
        pass
    return "%s=%s" % (m.group(1), txt)


def pretty(line):
    """Display form of a dump line (only the notes after ' ; ' change)."""
    if " ; " not in line or line[:1] not in "IA":
        return line
    head, _, notes = line.rpartition(" ; ")
    return head + " ; " + FNOTE.sub(_fnote, " " + notes)[1:]


def _diffkey(line, addr):
    """A dump line with what always differs between two passes removed."""
    if addr:
        return line
    m = re.match(r"((?:A )?I) \S+ (\S+) \d+ \d+ \|(.*)$", line)
    if m:
        return "%s %s |%s" % (m.group(1), m.group(2), m.group(3))
    return line


def diff(passes, order, addr):
    """Unified diffs between consecutive passes of `order`, per function (and per occurrence when a function is
    compiled several times: inline expansions, EH funclets)."""
    seen, rc = {}, 0
    for name, lines, fn in passes:
        seen.setdefault(fn, {}).setdefault(name, []).append([_diffkey(pretty(l), addr) for l in lines if not l.startswith(("B ", "A B "))])
    for fn, by in seen.items():
        for a, b in zip(order, order[1:]):
            if a not in by or b not in by:
                print("#### %s: %s -> %s: not seen at %s" % (fn, a, b, " and ".join(p for p in (a, b) if p not in by)))
                continue
            if len(by[a]) != len(by[b]):
                print("#### %s: compiled %d times at %s, %d times at %s; comparing the last of each" % (
                    fn, len(by[a]), a, len(by[b]), b))
                pairs = [(by[a][-1], by[b][-1], "")]
            else:
                pairs = [(x, y, " (#%d)" % (k + 1) if len(by[a]) > 1 else "") for k, (x, y) in enumerate(zip(by[a], by[b]))]
            for x, y, tag in pairs:
                d = [l for l in difflib.unified_diff(x, y, lineterm="", n=1) if not l.startswith(("---", "+++"))]
                print("#### %s%s: %s -> %s: %s" % (fn, tag, a, b, "%d -> %d lines" % (len(x), len(y)) if d else "identical"))
                if d:
                    print("\n".join(d))
                    rc = 1
    return rc


def main(argv):
    ap = argparse.ArgumentParser(prog="c2trace.py il", usage=__doc__.replace("%", "%%"))
    ap.add_argument("--func", required=True)
    ap.add_argument("--at", default=",".join(DEFAULT))
    ap.add_argument("--grep")
    ap.add_argument("--count")
    ap.add_argument("--diff")
    ap.add_argument("--addr", action="store_true")
    ap.add_argument("--plain", action="store_true")
    ap.add_argument("--keep")
    ap.add_argument("--leafkind", action="store_true")
    ap.add_argument("--symtab", action="store_true")
    ap.add_argument("--symraw", action="store_true")
    ap.add_argument("--funcraw", action="store_true")
    ap.add_argument("src")
    cl = []
    if "--" in argv:
        k = argv.index("--")
        argv, cl = argv[:k], argv[k + 1:]
    a = ap.parse_args(argv)
    a.symtab = a.symtab or a.symraw          # --symraw: --symtab with the whole SYM record
    at = [p for p in (a.diff or a.at).split(",") if p]
    if a.diff and len(at) < 2:
        sys.exit("--diff needs at least two passes: --diff PASS_A,PASS_B")
    spec = SPEC[:-1] if a.plain and SPEC.endswith("%+") else SPEC
    fspec = spec
    if a.funcraw:      # the F specs between the name and the IL dump (no second compile)
        head, _, tail = spec.rpartition(",")
        fspec = ",".join([head] + fspecs() + [tail])
    img, hk, rc, out, log = c2trace.run_trace(a.src, [p + fspec for p in at], cl, keep=a.keep, func=a.func)
    raw = None
    if (a.leafkind and spec.endswith("%+")) or a.symtab:
        # a second compile with the plain dump and raw words ("T R"; one IL dump per event), read only for each
        # operand's leaf kind (--leafkind) / the SYMs it names (--symtab: "T S" SYM words, the alias dump's homes)
        # and matched to the first compile's instructions by position
        env = {"C2TRACE_ILRAW": "%d" % SYMRAW, "C2TRACE_ILSYMW": "%d" % SYMW, "C2TRACE_PASDUMP": "1"} if a.symtab \
            else {"C2TRACE_ILRAW": "3"}
        old = {k: os.environ.get(k) for k in env}
        os.environ.update(env)
        try:
            pspec = spec[:-1] if spec.endswith("%+") else spec
            _, hk2, _, _, log2 = c2trace.run_trace(a.src, [p + pspec for p in at], cl, keep=a.keep, func=a.func)
        finally:
            for k, v in old.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
        raw = parse(log2, hk2, a.func)
    if rc:
        sys.stdout.write(out)
    passes = parse(log, hk, a.func)
    if a.funcraw:
        passes = [(n, lines + [fline(v)], fn) for (n, lines, fn), v in zip(passes, fvals(log, hk, a.func))]
    syms = None
    if raw is not None:
        if len(raw) != len(passes):
            sys.exit("--%s: the two compiles saw %d and %d dumps" % ("symtab" if a.symtab else "leafkind",
                                                                     len(passes), len(raw)))
        if a.symtab:
            syms = {}
            for fn in set(r[2] for r in raw):
                idx = [k for k, r in enumerate(raw) if r[2] == fn]
                for k, lines in zip(idx, symtab([raw[k][1] for k in idx], a.symraw)):
                    syms[k] = lines
        if a.leafkind and spec.endswith("%+"):
            passes = [(n, leafkinds(lines, r[1]), fn) for (n, lines, fn), r in zip(passes, raw)]
        if syms is not None:
            passes = [(n, lines + syms[k], fn) for k, (n, lines, fn) in enumerate(passes)]
    if not passes:
        sys.exit("function %r not seen at any of the passes" % a.func)
    if a.diff:
        diff(passes, [h["name"] for h in hk], a.addr)
        return rc
    for name, lines, fn in passes:
        if a.count:
            n = sum(1 for l in lines if l.startswith("I ") and re.search(a.count, l))
            print("%-44s %4d  (of %d instrs)  %s" % (name, n, sum(1 for l in lines if l.startswith("I ")), fn))
            continue
        print("== %s  %s" % (name, fn))
        for l in lines:
            l = pretty(l)
            if a.grep and not (l[:2] in ("I ", "A ", "C ", "P ") and re.search(a.grep, l)):
                continue
            print("  " + l)
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
