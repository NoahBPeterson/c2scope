#!/usr/bin/env python3
"""dalign.py: c2's double-alignment decision (15.00 /O2), predicted from the colorsim exports.

A function is double aligned when c2 sets FUNC flags2 |= 0x180 (CmdSetDoubleAlignFlags, 15.00 511fbba0, 14.00
10c26430). That takes ebp out of the integer registers (MaxPhysRegs[0]--, the ebp-allocatable flag cleared), clears
the FPO bit, and gives the frame `push ebp; mov ebp,esp; and esp,-8` (frame alignment 8). Doc: regalloc.md 3.6.12.

The decision is made in two places, both inside Color:

MdmDetermineDoubleAlignAndFpo (15.00 5122f170, 14.00 10c57f80) counts references, each weighted 10^depth (block
+0x17e, the loop depth; negative counts as 0), over every leaf of every instruction (dsts, then srcs):
    c     an 8-byte non-x87-extended local or temp (SYM kind 3 / 4, type & 0xfff == 8): `s<key>` leaves through
          their SYM's type, `s0` sym leaves through the leaf's own type (FPColor's spill temps), and with
          local_addr (a kind-4 SYM with +5 & 2) every 8-byte FP memory leaf not based on esp
    d10   the same with type nibble 0xe
    dti   8-byte FP stores through esp (`[esp+0]:5008`: a double pushed as an argument)
    FormalsUsed: a stack parameter (kind 5, positive home) is referenced
Then, unless the function must be aligned (FUNC flags 0x20000000: no threshold) or is excluded
(attr 0x200000 without 0x80000, flags & flags2 & 0x40000, Module+0xd28 & 2):
    attr 0x80000                  -> double aligned
    thr = c + d10 + 3 * dti
    thr >= 250, or thr > 15 and no FormalsUsed -> double aligned
    thr < 15                      -> nothing
    else                          -> _DoubleAlignThreshold = thr

InitialSplitPoints (15.00 51060860, 14.00 10b0ded0) walks the int class's IL backward (blocks last to first) and
counts, per instruction, the live int globregs of a set S plus a pseudo-register pressure (both described at
pressure_walk). It runs only with the ebp-allocatable flag set and, at /O2, a nonzero threshold. Each instruction
whose count exceeds 7 adds 5^depth to `sum` and empties S. At the end (/O2):
    _DoubleAlignThreshold >= 2 * sum and CmdCanDoubleAlign -> CmdSetDoubleAlignFlags

Inputs (what the exports have):
    the int class's first Spillcosts globreg dump (`sdumps`, c2regs --spilldumps): the IL after FPColor, with loop
    depths, globregs, live-out sets and the R lines (immediate webs);
    the IL at Color's entry (`il`, names) to tell a global constant (`__real@...`) from a spill temp in an `s0` leaf;
    the --symtab S lines at @Color@4 (kind, type, size, key, home of each SYM);
    optionally the --funcraw F line at @Color@4 (flags, flags2, attribute record): the must-align bit and the
    exclusions above. Without it they are taken as clear.
/O1 (Speed clear) is not modelled: there InitialSplitPoints drops ebp on its cost / benefit instead.

    python3 tools/dalign.py [--sets sp40b,sp40lay,...] [-v]
        prints c, d10, dti, thr, sum and the predicted da per function and, where a --funcraw dump exists
        (work/c2model/fr40b, fr40, frh40), the traced da from its @dop2_CodegenUpdate@4 F line
"""
import glob
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
M = os.path.join(ROOT, "work", "c2model")
# export set -> (--symtab dumps, --funcraw dumps)
SETS = {"sp40b": ("sym40b", "fr40b"), "sp40lay": ("sym40", "fr40"), "sph40lay": ("symh40", "frh40"),
        "sp40b_o1": ("sym40b_o1", "sym40b_o1"), "sph40lay_o1": ("symh40_o1", "symh40_o1")}

COPY = {0x1, 0x11f, 0x248, 0x17f, 0x181, 0x125, 0x189}   # mov movaps movq movapd movdqa movss movsd
MOVLIKE = {0x1, 0x12, 0xc2, 0x2e3}                        # mov lea movzx OPHARDINTRIN: the dst pseudo is a new one
AVAIL = {1, 2, 3, 4, 6, 7, 8, 9, 10, 11, 12, 14, 15, 16} | set(range(17, 25))   # with the 16- and 8-bit names
OPENTERLOAD, OPEXITSAVE = 0x2e0, 0x2e1


# ---- the globreg dump

def leaves(side):
    """the leaf tokens of one side (memory leaves keep their parenthesised parts)"""
    out, cur, lvl = [], "", 0
    for ch in side.strip() + " ":
        if ch == "(":
            lvl += 1
        elif ch == ")":
            lvl -= 1
        if ch == " " and lvl == 0:
            if cur:
                out.append(cur)
            cur = ""
        else:
            cur += ch
    return out


def leaf(tok):
    """-> (kind, info): g (globreg num, type, sym), r (phys num, type, operand SYM kind), p (pseudo: type), k (kill
    set), s (+10, type), m (kind, base token, type), o"""
    m = re.match(r"g([0-9a-f]+)(?:=[0-9a-f]+)?/([0-9a-f]+)/([0-9a-f]+)/([0-9a-f]+)/([0-9a-f]+)/(\d)/([0-9a-f]+)$", tok)
    if m:
        return "g", (int(m.group(1), 16), int(m.group(2), 16), m.group(7))
    m = re.match(r"r(\d+)/([0-9a-f]+)/([0-9a-f]+)/([0-9a-f]+)/([0-9a-f]+)$", tok)
    if m:
        return "r", (int(m.group(1)), int(m.group(2), 16), int(m.group(5), 16))
    m = re.match(r"r\?/([0-9a-f]+)$", tok)
    if m:
        return "p", (int(m.group(1), 16),)
    if tok.startswith("K:"):
        return "k", tuple(int(x, 16) for x in tok[2:].split(",") if x)
    m = re.match(r"s([0-9a-f]+)/([0-9a-f]+)$", tok)
    if m:
        return "s", (int(m.group(1), 16), int(m.group(2), 16))
    m = re.match(r"m([56])\(([^,]*),[^)]*\)/([0-9a-f]+)/", tok)
    if m:
        return "m", (int(m.group(1)), m.group(2), int(m.group(3), 16))
    return "o", (tok,)


def isint(ty):
    return (ty >> 12) in (1, 2)


def parse(lines):
    """-> [block]: dict(depth, out = live-out globregs, ins = [(tuple, op, dsts, srcs, line)])"""
    blocks = []
    for ln in lines:
        if ln.startswith("B "):
            f = ln.split()
            o = re.search(r" o=([0-9a-f,]*)", ln)
            blocks.append(dict(depth=int(f[3]), ins=[],
                               out={int(x, 16) for x in (o.group(1) if o else "").split(",") if x}))
        elif ln.startswith("I ") and blocks:
            m = re.match(r"I (\S+) (\S+) [^|]*\|(.*?) \|(.*)$", ln)
            if m:
                blocks[-1]["ins"].append((m.group(1), int(m.group(2), 16), [leaf(x) for x in leaves(m.group(3))],
                                          [leaf(x) for x in leaves(m.group(4))], ln))
    return blocks


def imm_webs(lines):
    """globregs whose R line says they hold an immediate (their operand SYM is kind 0xd: no use counted)"""
    return {int(ln.split()[1], 16) for ln in lines if ln.startswith("R ") and len(ln.split()) > 13
            and ln.split()[13] == "13"}


# ---- InitialSplitPoints

def pressure_walk(blocks, imm=(), K=7, enabled=True, on_hi=None):
    """InitialSplitPoints' count, instruction by instruction: [(tuple, |S|, pressure, depth)] in its order (blocks
    last to first, instructions backward). Checked against probes on every instruction of 00bb1200, 00c70e20,
    007a3260 and 00b783b0 (981 instructions, both numbers exact).

    S (the int globregs live here): at a block's end S &= the block's live-out; a dst globreg leaves S, a src one
    joins. The pressure: two counters that persist across blocks, live pseudos (live24) and live physical
    registers (c34), plus max(defs, uses) of the instruction, capped at K = MaxPhysRegs:
      dst pseudo: live24 -= 1, defs += 1 (not for a two-address op's dst, which is its first src: `r?` has no
          identity in the dump); dst globreg: defs += 1 unless OPENTERLOAD; dst register in avail: defs += 1, and
          c34 -= 1 unless its operand SYM is kind 1 or it is also a src; kill set: defs += its avail registers
      src pseudo: live24 += 1, uses += 1 (not a two-address op's first src); a copy (mov, movaps, ...) from a
          pseudo into a register: live24 -= 1, c34 += 1 (CanColorPseudoreg); src globreg (its last occurrence
          only): uses += 1 unless OPEXITSAVE or an immediate web; src register in avail (operand SYM kind not 1,
          not also a dst of SYM kind 3): c34 += 1, uses += 1
    The pressure is live24 + c34 taken after the dsts, plus max(defs, uses)."""
    S = set()
    live24 = c34 = 0
    out = []
    for b in reversed(blocks):
        S &= b["out"]
        for tup, op, dsts, srcs, _ in reversed(b["ins"]):
            defs = uses = 0
            two = op not in MOVLIKE and dsts and srcs and dsts[0][0] == "p" and srcs[0][0] == "p" and \
                isint(srcs[0][1][0])
            for j, (k, x) in enumerate(dsts):
                if k == "p" and isint(x[0]):
                    if not (two and j == 0):
                        live24 -= 1
                        defs += 1
                elif k == "g" and isint(x[1]):
                    S.discard(x[0])
                    if op != OPENTERLOAD:
                        defs += 1
                elif k == "r" and isint(x[1]) and x[0] in AVAIL:
                    if x[2] == 1:
                        defs += 1
                    elif not any(kk == "r" and xx[0] == x[0] for kk, xx in srcs):
                        defs += 1
                        c34 -= 1
                elif k == "k":
                    defs += sum(1 for r in x if r in AVAIL)
            base = c34 + live24
            for i, (k, x) in enumerate(srcs):
                if k == "p" and isint(x[0]):
                    if not (two and i == 0):
                        live24 += 1
                        uses += 1
                    if op in COPY and i == 0 and dsts and dsts[0][0] == "r":
                        live24 -= 1
                        c34 += 1
                elif k == "g" and isint(x[1]):
                    if any(kk == "g" and xx[0] == x[0] for kk, xx in srcs[i + 1:]):
                        continue
                    if op != OPEXITSAVE and x[0] not in imm:
                        uses += 1
                    S.add(x[0])
                elif k == "r" and isint(x[1]) and x[0] in AVAIL and x[2] != 1:
                    if any(kk == "r" and xx[0] == x[0] and xx[2] == 3 for kk, xx in dsts):
                        continue
                    c34 += 1
                    uses += 1
            p = min(base + max(defs, uses), K)
            out.append((tup, len(S), p, b["depth"]))
            if enabled and len(S) + p > 7:          # CmdGetEBPCostBenefit(S), then S is emptied
                if on_hi is not None:
                    on_hi(S)
                S = set()
    return out


def pressure_sum(walk):
    return sum(5 ** max(d, 0) for _, s, p, d in walk if s + p > 7)


def web_records(lines):
    """globreg -> (home SYM kind, immediate value or None) from the dump's R lines (field 13, k=)"""
    out = {}
    for ln in lines:
        w = ln.split()
        if w and w[0] == "R" and len(w) > 13:
            k = next((x[2:] for x in w if x.startswith("k=")), None)
            v = k.split(",")[1] if k and "," in k else None
            out[int(w[1], 16)] = (int(w[13]), int(v) if v not in (None, "") and re.fullmatch(r"-?\d+", v) else None)
    return out


def load_cost(kind, val, speed=False, ebp=1):
    """CmdLoadCost (15.00 511f8f10). /O2: 1 for an immediate, else 2. /O1: an immediate 2 (0), 3 (-1 or a signed
    byte), 5 (other, or not an int constant); a local, temp or parameter (kind 3..6) 3 + the ebp flag; else 6"""
    if speed:
        return 1 if kind == 0xd else 2
    if kind == 0xd:
        if val is None:
            return 5
        if val == 0:
            return 2
        return 3 if -128 <= val <= 127 else 5
    if kind in (3, 4, 5, 6):
        return 3 + ebp
    return 6


def _local_name(n, syms):
    """an operand name that is a local, temp or parameter (SYM kind 3..6): from the S lines, else by its form"""
    n = n.split("=")[-1]
    v = syms.get(n)
    if v is not None and v.get("k", "?") != "?":
        return v.get("k") in ("3", "4", "5", "6")
    return bool(re.fullmatch(r"_v_\w+|_t\d+|_a\d+|t\d+|_fr\d*|_self", n))


def frame_refs(sdump, il, syms, others=()):
    """InitialSplitPoints' other cost term (15.00 51060ffd, 510616f4): every dst or src leaf, not a register,
    whose node is OPLOCAL (0x2c5) or, for a leaf of kind other than 2, OPLOCALSCALED (0x2c9). In the dump: the
    `s0` sym leaves of locals, temps and parameters (not of globals, OPGLOBAL) and the `s1xxxx` (kind 3) leaves of
    such SYMs. An `s0` leaf's SYM is read from the IL line of the same tuple (when it is still that instruction):
    its plain operands on that side; else it counts unless an OPENTERLOAD / OPEXITSAVE names a global's globreg"""
    ops = opnames()
    bykey = {}
    for n, v in syms.items():
        if "key" in v:
            bykey.setdefault(int(v["key"]), v)
    gsym = {}
    for ln in [x for dump in [sdump] + list(others) for x in dump]:
        f = ln.split()
        if ln.startswith("I ") and int(f[2], 16) in (OPENTERLOAD, OPEXITSAVE):
            x = il.get(f[1])
            if x and ops.get(x.split()[2]) == int(f[2], 16):
                for gs in re.findall(r"g[0-9a-f]+/[0-9a-f]+/[^ ]*/([0-9a-f]+)", ln):
                    gsym[gs] = _nglobal(x) > 0 or not any(
                        _local_name(o, syms) for o in re.findall(r"([\w$@?=]+):[0-9a-f]+", x.split(" | ", 1)[-1]))
    n = 0
    for b in parse(sdump):
        for tup, op, dsts, srcs, ln in b["ins"]:
            x = il.get(tup)
            x = x if x and ops.get(x.split()[2]) == op else None
            if x is not None:
                body = x.split(" | ", 1)[-1].split(" ; ")[0]
                dside, _, sside = body.partition(" <- ")
            for side, lv in ((0, dsts), (1, srcs)):
                s0 = sum(1 for k, v in lv if k == "s" and v[0] == 0)
                for k, v in lv:
                    if k == "s" and v[0] >= 0x10000:
                        sv = bykey.get(v[0] & 0xffff)
                        n += bool(sv and sv.get("k") in ("3", "4", "5", "6"))
                if not s0:
                    continue
                if x is not None:
                    plain = [o for o in re.findall(r"(?:^|\s)([\w$@?]+):[0-9a-f]+", (sside if side else dside))
                             if not re.fullmatch(r"-?\d+|k\d+|cc\w*|fcc|esp|pas\d+|regset", o)]
                    n += min(s0, sum(1 for o in plain if _local_name(o, syms)))
                elif op in (OPENTERLOAD, OPEXITSAVE):
                    gs = re.findall(r"g[0-9a-f]+/[0-9a-f]+/[^ ]*/([0-9a-f]+)", ln)
                    n += 0 if gs and gsym.get(gs[0]) else s0
                else:
                    n += s0
    return n


def ebp_cost_benefit(sdump, K=7):
    """InitialSplitPoints' /O1 test: at each instruction whose count passes 7, CmdGetEBPCostBenefit (15.00
    511f9bf0) on S: cost += the webs of S whose home is kind 3..6, benefit += the mean (integer division) of
    their CmdLoadCost. -> (cost, benefit); with frame_refs added to the cost, ebp goes when cost > benefit + 1"""
    recs = web_records(sdump)
    tot = [0, 0]

    def hi(S):
        if not S:
            return
        ks = [recs.get(g, (0, None)) for g in S]
        tot[0] += sum(1 for k, _ in ks if k in (3, 4, 5, 6))
        tot[1] += sum(load_cost(k, v) for k, v in ks) // len(ks)
    pressure_walk(parse(sdump), imm_webs(sdump), K=K, on_hi=hi)
    return tot[0], tot[1]


O1_EBP = os.environ.get("DALIGN_O1_EBP", "1") == "1"   # 0: /O1 keeps ebp (no cost / benefit test)


# ---- MdmDetermineDoubleAlignAndFpo

_OPS = None


def opnames():
    """{name: number} of 15.00's opcode table (to tell a stale `il` line from a reused tuple's)"""
    global _OPS
    if _OPS is None:
        sys.path.insert(0, os.path.join(ROOT, "tools"))
        import il2fil
        _OPS = il2fil.opnames("15.00.30729.1")
    return _OPS


def _nglobal(ilx):
    return sum(1 for o in re.findall(r"(\S+):[0-9a-f]+", ilx.split(" | ", 1)[-1])
               if o.split("=")[-1].startswith(("__real", "__xmm", "?")))


def ref_counts(sdump, il, syms, local_addr, others=()):
    """MdmDetermineDoubleAlignAndFpo's c, d10, dti over the globreg dump (see the module doc); others: the
    function's other globreg dumps (more OPENTERLOAD / OPEXITSAVE lines whose il line is still theirs)"""
    ops = opnames()
    bykey = {}
    for n, v in syms.items():
        if "key" in v:
            bykey.setdefault(int(v["key"]), v)

    def valid(tup, op):
        x = il.get(tup)
        return x if x and ops.get(x.split()[2]) == op else None
    gsym = {}            # globreg SYM -> a global constant (from OPENTERLOAD / OPEXITSAVE lines the il still has)
    for ln in [x for dump in [sdump] + list(others) for x in dump]:
        f = ln.split()
        if ln.startswith("I ") and int(f[2], 16) in (OPENTERLOAD, OPEXITSAVE):
            x = valid(f[1], int(f[2], 16))
            if x:
                for gs in re.findall(r"g[0-9a-f]+/[0-9a-f]+/[^ ]*/([0-9a-f]+)", ln):
                    gsym[gs] = _nglobal(x) > 0
    c = d10 = dti = 0
    for b in parse(sdump):
        w = 10 ** max(b["depth"], 0)
        for tup, op, dsts, srcs, ln in b["ins"]:
            for k, x in dsts + srcs:
                ty = None
                if k == "s" and x[0] >= 0x10000:         # a kind-3 leaf: the SYM (key) decides
                    v = bykey.get(x[0] & 0xffff)
                    if v is None:
                        continue
                    bn = v.get("base", "-").split("@")[0]
                    if bn != "-" and bn in syms:
                        v = syms[bn]
                    sty = int(v.get("w10", "0"), 16)
                    if v.get("k") in ("3", "4") and (sty >> 12) in (5, 6, 7, 0xe):
                        ty = sty
                elif k == "s":                           # `s0`: the leaf's type; a global constant is not counted
                    ilx = valid(tup, op)
                    if ilx is not None:
                        if _nglobal(ilx):
                            continue
                    elif op in (OPENTERLOAD, OPEXITSAVE):
                        gs = re.findall(r"g[0-9a-f]+/[0-9a-f]+/[^ ]*/([0-9a-f]+)", ln)
                        if gs and gsym.get(gs[0]):
                            continue
                    ty = x[1]
                elif k == "m" and x[2] in (0x5008, 0xe008):
                    if x[1].startswith("r5/"):
                        dti += w
                    elif local_addr:
                        c += w
                    continue
                if ty is not None and ty & 0xfff == 8:
                    if ty >> 12 == 0xe:
                        d10 += w
                    else:
                        c += w
    return c, d10, dti


def formals_used(il, syms):
    """a stack parameter (SYM kind 5 with a positive home) is named in the IL; without S lines, an `_aN`"""
    names = {n.split("=")[-1] for x in il.values() for n in re.findall(r"([\w$@?]+):[0-9a-f]+", x)}
    if not syms:
        return any(re.fullmatch(r"_a\d+", n) for n in names)
    for n in names:
        v = syms.get(n, {})
        h = v.get("home", "-")
        if v.get("k") == "5" and re.fullmatch(r"\d+", h) and int(h) > 0:
            return True
    return False


def local_addr_flag(syms):
    """MdmDetermineDoubleAlignAndFpo's first walk: a kind-4 SYM whose byte +5 has 2"""
    return any(v.get("k") == "4" and int(v.get("f", "0").split(".")[0], 16) & 2 for v in syms.values())


# ---- the decision

def decide(sdump, il, syms, F=None, speed=True, K=7, others=()):
    """-> dict(c, d10, dti, thr, formals, threshold, sum, forced, must, da, ebp, fpo). F: the --funcraw F line's
    fields at @Color@4 (fl, fl2, attr as hex strings), or None."""
    fl = int(F["fl"], 16) if F else 0
    fl2 = int(F["fl2"], 16) if F else 0
    attr = int(F["attr"], 16) if F and F.get("attr", "-") != "-" else 0
    la = local_addr_flag(syms)
    c, d10, dti = ref_counts(sdump, il, syms, la, others)
    fo = formals_used(il, syms)
    thr = c + d10 + 3 * dti
    r = dict(c=c, d10=d10, dti=dti, thr=thr, formals=int(fo), threshold=0, sum=0, forced=0,
             must=int(bool(fl & 0x20000000)), da=0)
    fpo = bool(fl & 0x40) if F else True
    if r["must"]:
        pass
    elif attr & 0x200000 and not attr & 0x80000:
        pass
    elif fl & 0x40000 and fl2 & 0x40000:
        pass
    elif attr & 0x80000 or thr >= 250 or (not fo and thr > 15):
        r["forced"] = r["da"] = 1
    elif thr >= 15:
        r["threshold"] = thr
    ebp = fpo and not r["must"] and not r["da"]
    if speed and ebp and r["threshold"]:
        blocks = parse(sdump)
        r["sum"] = pressure_sum(pressure_walk(blocks, imm_webs(sdump), K=K))
        # CmdCanDoubleAlign is 1 unless flags2 & 0x40000 (then it needs ebx / globals not modelled)
        if r["threshold"] >= 2 * r["sum"] and not fl2 & 0x40000:
            r["da"] = 1
    r["o1cost"] = r["o1benefit"] = 0
    if not speed and ebp and not r["da"] and O1_EBP:
        r["o1cost"], r["o1benefit"] = ebp_cost_benefit(sdump, K=K)
        r["o1cost"] += frame_refs(sdump, il, syms, others)
        if r["o1cost"] > r["o1benefit"] + 1:
            ebp = False
    r["ebp"] = int(ebp and not r["da"])
    r["speed"] = int(bool(speed))
    r["fpo"] = int(fpo and not r["da"])
    return r


# ---- inputs

def sym_lines(path, at="@Color@4"):
    """{name: {field: value}} of the --symtab S lines of the dump at pass `at`"""
    out, on = {}, False
    if not path or not os.path.exists(path):
        return out
    for ln in open(path):
        if ln.startswith("== "):
            on = at in ln
            continue
        if on and ln.lstrip().startswith("S "):
            f = ln.split()
            out[f[1]] = dict(x.split("=", 1) for x in f[3:] if "=" in x)
    return out


def f_lines(path):
    """{pass: F fields} of a --funcraw dump (the last F line of each pass)"""
    out, cur = {}, None
    if not path or not os.path.exists(path):
        return out
    for ln in open(path):
        if ln.startswith("== "):
            cur = ln.split()[1]
        elif ln.lstrip().startswith("F ") and cur:
            out[cur] = dict(x.split("=", 1) for x in ln.split()[2:] if "=" in x)
    return out


def export_inputs(d):
    """(int class's first Spillcosts dump, {tuple: il line}, the other dumps) of a colorsim export"""
    il = {ln.split()[1]: ln for ls in d.get("il", {}).get("blocks", {}).values() for ln in ls}
    first = min((q["npass"] for q in d.get("pops", []) if q.get("cls", 0) == 0), default=None)
    sd = next((x["lines"] for x in d.get("sdumps", []) if x["npass"] == first), None)
    return sd, il, [x["lines"] for x in d.get("sdumps", []) if x["npass"] != first]


def export_speed(d):
    """Speed (/O2 1, /O1 0) as the export's pops record it"""
    return next((q["x"].get("speed", 1) for q in d.get("pops", []) if q.get("x")), 1)


def for_export(path, set_name=None):
    """decide() for one export file (work/c2model/<set>/FUN_x.json), with the set's S and F lines"""
    set_name = set_name or os.path.basename(os.path.dirname(path))
    fn = os.path.basename(path)[:-5]
    symd, frd = SETS.get(set_name, (None, None))
    d = json.load(open(path))
    sd, il, others = export_inputs(d)
    if sd is None:
        return None
    syms = sym_lines(os.path.join(M, symd, fn + ".txt")) if symd else {}
    F = f_lines(os.path.join(M, frd, fn + ".txt")) if frd else {}
    return decide(sd, il, syms, F.get("@Color@4"), speed=export_speed(d), others=others)


def for_snapshot(d, path=None):
    """decide() for an export already loaded (colorsim, peepsim): its set from `path`, else the first set in SETS
    that has an export of the same function; without one, no S or F lines (formals from `_aN` names only)"""
    m = re.search(r"FUN_[0-9a-f]+", d.get("func", ""))
    if not m:
        return None
    fn = m.group(0)
    set_name = os.path.basename(os.path.dirname(path)) if path else \
        next((s for s in SETS if os.path.exists(os.path.join(M, s, fn + ".json"))), None)
    symd, frd = SETS.get(set_name, (None, None))
    sd, il, others = export_inputs(d)
    if sd is None:
        return None
    syms = sym_lines(os.path.join(M, symd, fn + ".txt")) if symd else {}
    F = f_lines(os.path.join(M, frd, fn + ".txt")) if frd else {}
    return decide(sd, il, syms, F.get("@Color@4"), speed=export_speed(d), others=others)


def traced(set_name, fn):
    """the traced F line after Color (@dop2_CodegenUpdate@4), or None"""
    frd = SETS.get(set_name, (None, None))[1]
    return f_lines(os.path.join(M, frd, fn + ".txt")).get("@dop2_CodegenUpdate@4") if frd else None


def main(argv):
    sets = ["sp40b", "sp40lay"]
    if "--sets" in argv:
        sets = argv[argv.index("--sets") + 1].split(",")
    verbose = "-v" in argv
    for s in sets:
        n = ok = cmp = 0
        for p in sorted(glob.glob(os.path.join(M, s, "FUN_*.json"))):
            fn = os.path.basename(p)[:-5]
            r = for_export(p, s)
            if r is None:
                continue
            t = traced(s, fn)
            n += 1
            tda = None if t is None else int(t.get("da", "0"))
            tebp = None if t is None else int(t.get("ebp", "1"))
            if t is not None:
                cmp += 1
                ok += tda == r["da"] and tebp == r["ebp"]
            if verbose or r["da"] or tda or r["thr"] or (t is not None and (tda != r["da"] or tebp != r["ebp"])):
                print("%-8s %s c=%d d10=%d dti=%d thr=%d formals=%d sum=%d must=%d -> da=%d ebp=%d   traced da=%s "
                      "ebp=%s" % (s, fn, r["c"], r["d10"], r["dti"], r["thr"], r["formals"], r["sum"], r["must"],
                                  r["da"], r["ebp"], "-" if tda is None else tda, "-" if tebp is None else tebp))
        print("%-8s functions %d, traced %d, da and ebp as traced %d" % (s, n, cmp, ok))


if __name__ == "__main__":
    main(sys.argv[1:])
