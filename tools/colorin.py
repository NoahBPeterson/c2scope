"""colorin.py SNAP.json... [-v] [-p]: Color's inputs computed from the IL, scored against the trace.

Step 1 of docs/c2/model_status.md. SNAP is a `c2trace.py regs SRC --func F --pieces --spilldumps --export SNAP`
snapshot: `sdumps` holds the IL as GLOBREG numbers at the entry of every Spillcosts pass. From that IL alone:
- liveness per block (checked against c2's own live-in / live-out, i= / o=);
- neighbour sets (regalloc.md 3.3 item 4, InsertSplitPoints): at each def of web X, the webs live there; at each def
  of another web while X is live, that web, unless the def is a register copy from X;
- avail sets at queue time (3.3 items 1-3): calls' kill sets (K:<regs>) and physical-register defs while live, the
  physical registers live at its defs, byte webs to eax/ecx/edx/ebx (CmdProcessBytePressure), minus the colours of
  coloured neighbours;
- PREFs at queue time (4.1), int passes only;
- Spillcosts' block pressure P_B and per-block reference costs (regalloc_cost.md 4.2-4.3; CmdSubCost for immediates).
-v lists neighbour misses, -p preference misses.
"""
import json, re, sys
from collections import Counter

import os
DEFORD_BLOCK = int(os.environ.get("DEFORD_BLOCK", "0"))
DEFORD_ORDER = os.environ.get("DEFORD_ORDER", "stream")
DEFORD_SP = os.environ.get("DEFORD_SP", "1") == "1"
DEFORD_NOENTER = os.environ.get("DEFORD_NOENTER", "1") == "1"
TIED0 = os.environ.get("TIED0", "1") == "1"
# [C] CmdCanDirectSubstitute's src-leaf cases as 14.00 10c23980 reads them (round 12): a call (0xe) accepts its
# first src (10c239cb), 0xc1 refuses its first src as well as its first dst (10c239f8), and 0x33 / 0xca..0xcf refuse
# their second src (10c239d6 / 10c23a0a).  0: the round-11 rules (0xe never; no src tests)
CDS_CODE = os.environ.get("COLOR_CDS_CODE", "1") == "1"
# [C] CmdCanDirectSubstitute for a src x (round 15; only /O1's costs read it for srcs): with _Opcode_dope & 0x800
# the second src is refused (10c23b9x); in the default case the second src is refused when the first is memory
# (10c23a8x).  0: the dst rules for srcs too
CDS_SRC = os.environ.get("COLOR_CDS_SRC", "1") == "1"
# [C] Spillcosts' lea site (10b10850..10b108ba) loops over the src leaves: every coloured REG leaf of `lea G, [..]`
# gives G a PREF (007ab0d0 t238: base eax and index edx, both in c2's pref events).  0: the first leaf only
LEA_ALL = os.environ.get("COLOR_PREF_LEA_ALL", "1") == "1"
MODE = os.environ.get("PREFMODE", "always")
COPY = {0x1, 0x125, 0x189, 0x11f, 0x17f, 0x181, 0x1fd}


def hx(s):
    try:
        return int(s, 16)
    except ValueError:
        return 0


def leaf(t):
    if t.startswith("g"):
        f = t[1:].split("/")
        n = hx(f[0].split("=")[0])
        g = lambda i: hx(f[i]) if i < len(f) else 0
        return ("g", n, g(1), g(3), g(4), f[6] if len(f) > 6 else None)   # num, type, f14 (tied src), f15 (0x10 last use), symbol
    if t.startswith("r"):
        f = t[1:].split("/")
        r = None if f[0] == "?" else int(f[0])
        if r is not None and 17 <= r <= 20:           # al cl dl bl -> eax ecx edx ebx
            r -= 16
        elif r is not None and 9 <= r <= 16:          # ax .. di
            r -= 8
        return ("r", r, hx(f[1]) if len(f) > 1 else 0)
    if t.startswith("m") and "(" in t:
        inner = t[t.index("(") + 1:t.rindex(")")]
        depth, cut = 0, None                        # split "base,index" at the top-level comma
        for i, ch in enumerate(inner):
            depth += ch == "("
            depth -= ch == ")"
            if ch == "," and depth == 0:
                cut = i
                break
        tail = t[t.rindex(")") + 1:].split("/")       # )/<type>/<1 if a symbol or displacement>
        return ("m", int(t[1:t.index("(")] or 6), len(tail) > 2 and tail[2] == "1")
    if t.startswith("s"):
        return ("s",)
    if t.startswith("K"):
        return ("k", {hx(x) for x in t.partition(":")[2].split(",") if x})
    return ("o", int(t[1:]) if t[1:].isdigit() else 0)              # .<kind>


def parse(lines):
    blocks, cur = [], None
    for ln in lines:
        w = ln.split(" ")
        if w[0] == "B":
            cur = dict(bb=hx(w[2]), tup=hx(w[1]), lv=int(w[3]) if w[3].lstrip("-").isdigit() else 0, s=[], p=[], li=set(), lo=set(), it=[])
            for x in w[5:]:
                k, _, v = x.partition("=")
                vals = [hx(y) for y in v.split(",") if y]
                if k == "s":
                    cur["s"] = vals
                elif k == "p":
                    cur["p"] = vals
                elif k == "i":
                    cur["li"] = set(vals)
                elif k == "o":
                    cur["lo"] = set(vals)
            blocks.append(cur)
        elif w[0] == "I" and cur is not None:
            bars = [i for i, x in enumerate(w) if x == "|"]
            if len(bars) < 2:
                continue
            d = [leaf(x) for x in w[bars[0] + 1:bars[1]] if x]
            s = [leaf(x) for x in w[bars[1] + 1:] if x]
            cur["it"].append(dict(op=hx(w[2]), d=d, s=s))
        elif w[0] == "S" and cur is not None:
            cur["it"].append(dict(op=-1, d=[], s=[], sp=[hx(y) for y in (w[3] if len(w) > 3 else "").split(",") if y]))
    return blocks


def gdefs(t):
    return [x[1] for x in t["d"] if x[0] == "g"]


def guses(t):
    return [x[1] for x in t["s"] if x[0] == "g"]


def liveness(blocks):
    by = {b["bb"]: b for b in blocks}
    gen, kill = {}, {}
    for b in blocks:
        g, k = set(), set()
        for t in reversed(b["it"]):
            # a tied def (f14 != 0) is a read-modify-write: it does not end the web
            for x in t["d"]:
                if x[0] == "g" and not x[3] & 0xf:
                    g.discard(x[1])
                    k.add(x[1])
            g |= set(guses(t))
        gen[b["bb"]], kill[b["bb"]] = g, k
    li = {b["bb"]: set() for b in blocks}
    lo = {b["bb"]: set() for b in blocks}
    ch = True
    while ch:
        ch = False
        for b in reversed(blocks):
            o = set()
            for s in b["s"]:
                o |= li.get(s, set())
            i = gen[b["bb"]] | (o - kill[b["bb"]])
            if o != lo[b["bb"]] or i != li[b["bb"]]:
                lo[b["bb"]], li[b["bb"]] = o, i
                ch = True
    return li, lo


def neighbours(blocks, lo):
    """nb[X] = the webs X interferes with, by the InsertSplitPoints rule."""
    nb = {}
    for b in blocks:
        live = set(lo[b["bb"]])
        for t in reversed(b["it"]):
            ds = [x for x in t["d"] if x[0] == "g"]
            plain = len(t["s"]) == 1 and t["s"][0][0] == "g"        # mov reg, reg (not a load through it)
            copy_src = {t["s"][0][1]} if t["op"] in COPY and len(ds) == 1 and plain else set()
            for x in ds:
                for y in live:
                    if y == x[1] or y in copy_src:
                        continue
                    nb.setdefault(x[1], set()).add(y)
                    nb.setdefault(y, set()).add(x[1])
            for x in ds:
                if not x[3] & 0xf:
                    live.discard(x[1])
            live |= set(guses(t))
    return nb


INT = {1, 2, 3, 4, 6, 7, 8}
NIB = {0x1000, 0x2000}          # leaf type high nibbles of the class being coloured


def set_class(k):
    """0 = int (eax..edi), 6 = XMM (xmm0..7 = 84..91, values typed 0xe...)"""
    global INT, NIB
    if k == 6:
        INT, NIB = set(range(84, 92)), {0xe000}
    else:
        INT, NIB = {1, 2, 3, 4, 6, 7, 8}, {0x1000, 0x2000}


def avail(blocks, lo):
    """av[X] = the int registers left to web X before colouring (regalloc.md 3.3 items 1-3): calls' kill sets and
    defs of physical registers while X is live (not X's own copy into that register), and the physical registers
    live at X's defs."""
    av = {}
    for b in blocks:                                   # CmdProcessBytePressure: a byte web needs a byte register
        for t in b["it"]:
            for x in t["d"] + t["s"]:
                if x[0] == "g" and x[2] & 0xfff == 1 and 1 in INT:
                    av.setdefault(x[1], set(INT))
                    av[x[1]] &= {1, 2, 3, 4}
    for b in blocks:
        live = set(lo[b["bb"]])
        plive = set()                                  # physical registers live (within the block)
        for t in reversed(b["it"]):
            ds = [x for x in t["d"] if x[0] == "g"]
            kills = set()
            for x in t["d"]:
                if x[0] == "k":
                    kills |= x[1] & INT
                elif x[0] == "r" and x[1] in INT:
                    kills.add(x[1])
            copy_from = {t["s"][0][1]} if len(t["s"]) == 1 and t["s"][0][0] == "g" and t["op"] in COPY else set()
            after = live - {x[1] for x in ds}
            for y in after:
                k = kills - ({r for r in kills} if y in copy_from and not any(x[0] == "k" for x in t["d"]) else set())
                if k:
                    av.setdefault(y, set(INT))
                    av[y] -= k
            for x in ds:
                av.setdefault(x[1], set(INT))
                av[x[1]] -= plive
            for x in t["d"]:
                if x[0] == "r" and x[1] in INT:
                    plive.discard(x[1])
                if x[0] == "g" and not x[3] & 0xf:
                    live.discard(x[1])
            for x in t["s"]:
                if x[0] == "r" and x[1] in INT:
                    plive.add(x[1])
            live |= set(guses(t))
    return av


def prefs(blocks, col, new, mode="lastuse"):
    """One Spillcosts pass's PREF events (regalloc.md 4.1): web -> Counter(reg). col: num -> colour of the webs
    coloured before the pass; new: the webs first costed in this pass (the def-side sites fire only for them)."""
    pr = {}

    def add(g, r):
        if g not in col and r in INT:
            pr.setdefault(g, Counter())[r] += 1

    for b in blocks:
        for t in b["it"]:
            d, sr = t["d"], t["s"]
            if len(d) != 1:
                continue
            if t["op"] in COPY and len(sr) == 1:
                a, c = d[0], sr[0]
                if a[0] == "g" and c[0] == "r":                      # mov G, reg
                    add(a[1], c[1])
                elif a[0] == "g" and c[0] == "g" and c[1] in col:    # mov G, S (S coloured)
                    add(a[1], col[c[1]])
                elif a[0] == "r" and c[0] == "g" and c[1] in new:    # mov reg, G
                    if mode == "always" or c[4] & 0x10:
                        add(c[1], a[1])
                elif a[0] == "g" and c[0] == "g" and a[1] in col and c[1] in new:   # mov S, G (S coloured)
                    add(c[1], col[a[1]])
            elif t["op"] == 0x12:                                    # lea
                gs = [x for x in sr if x[0] == "g"]
                if d[0][0] == "g" and gs and LEA_ALL and d[0][1] not in col:
                    for x in gs:                                      # lea G, [S1 + S2]: each coloured leaf
                        if x[1] in col:
                            add(d[0][1], col[x[1]])
                elif d[0][0] == "g" and gs and gs[0][1] in col:       # lea G, [S]
                    add(d[0][1], col[gs[0][1]])
                elif d[0][0] == "g" and d[0][1] in col and gs:        # lea S, [G + ..]
                    add(gs[0][1], col[d[0][1]])
    return pr


def records(lines):
    """num -> (sym kind, imm value or None) from the dump's R lines"""
    r = {}
    for ln in lines:
        w = ln.split(" ")
        if w[0] == "R" and len(w) >= 15:
            k = next((x[2:] for x in w if x.startswith("k=")), None)
            r[hx(w[1])] = (int(w[13]), int(k.split(",")[1]) if k else None, int(k.split(",")[0]) if k else None)
    return r


# [C] /O1 (_Speed 0, 15.00 0x51255xxx; 14.00 10d0d71c) Spillcosts costs (round 15). 0: the /O2 costs at /O1 too.
# The ebp flag (14.00 10d0fa08) is 1 while ebp is allocatable; InitialSplitPoints clears it for an ebp frame
# (tools/dalign.py, round 14)
O1_COST = os.environ.get("COLOR_O1_COST", "1") == "1"
SPEED, EBPF = 1, 1


def set_speed(speed, ebpf=1):
    global SPEED, EBPF
    SPEED, EBPF = (1 if speed or not O1_COST else 0), (1 if ebpf else 0)


def set_speed_for(d, path=None):
    """set_speed from an export: its _Speed, and the ebp flag from tools/dalign.py (/O1 only)"""
    speed = next((q["x"].get("speed", 1) for q in d.get("pops", []) if q.get("x")), 1)
    ebpf = 1
    if not speed and O1_COST:
        import dalign
        da = dalign.for_snapshot(d, path)
        ebpf = 1 if da is None or da["ebp"] else 0
    set_speed(speed, ebpf)
    return speed, ebpf


def kind_cost(kind):
    """Spillcosts' /O1 cost of a def CmdCanDirectSubstitute rejects, and of an OPEXITSAVE (14.00 10b10ee0,
    10b108d4): a local, temp or parameter (sym kind 3..6) 3 + the ebp flag, anything else 6"""
    return EBPF + 3 if 3 <= kind <= 6 else 6


def load_cost(rec):
    """CmdLoadCost (14.00 10c23740). /O2: 1 for an immediate, else 2. /O1: an int constant 0 costs 2, -1 or a
    signed byte 3, others 5 (5 too when not an int constant); a variable kind_cost"""
    kind, val = rec[0], rec[1]
    if SPEED:
        return 1 if kind == 13 else 2
    if kind != 13:
        return kind_cost(kind)
    if (rec[2] if len(rec) > 2 else 7) != 7 or val is None:
        return 5
    return 2 if val == 0 else 3 if -128 <= val <= 127 else 5


def isize(t, x=None):
    """the instruction's type size (+0xa & 0xfff). The dump has no instruction type: the immediate's own leaf type
    (an immediate takes its instruction's type; a cmp's first dst is the flags register, size 0)"""
    if x is not None and x[0] == "g":
        return x[2] & 0xfff
    for y in t["d"][:1] + t["s"][:1]:
        if y[0] in ("g", "r"):
            return y[2] & 0xfff
    return 4


def sub_cost(t, rec, x=None):
    """CmdSubCost (14.00 10c237c0): the cost of a reference that could use the value directly from memory.
    /O2: 2, an immediate imm_cost. /O1 (10c23863..): a variable 1 + the ebp flag (kinds 3..6) or 4; an immediate
    that is not an int constant 4; 0: `mov reg, 0` 0, `mov mem, 0` 1, `cmp reg, 0` 0, `cmp mem, 0` 1, else 1;
    -1: 1; a `mov` of size 4 and a signed byte: 1 to a register, 3 to memory; another `mov` its size - 1; any
    other instruction: 1 for a signed byte, else its size"""
    kind, val = rec[0], rec[1]
    if SPEED:
        return imm_cost(t, val) if kind == 13 else 2
    if kind != 13:
        return EBPF + 1 if 3 <= kind <= 6 else 4
    if (rec[2] if len(rec) > 2 else 7) != 7 or val is None:
        return 4
    op = t["op"]
    if val == 0:
        if op == 0x1:
            return 0 if t["d"] and lkind(t["d"][0]) == 1 else 1
        if op == 0x2f:
            return 0 if t["s"] and lkind(t["s"][0]) == 1 else 1
        return 1
    if val == -1:
        return 1
    sb, sz = -128 <= val <= 127, isize(t, x)
    if op == 0x1:
        if sz != 4 or not sb:
            return sz - 1
        return 1 if t["d"] and lkind(t["d"][0]) == 1 else 3
    return 1 if sb else sz


def ref_cost(t, x, side, rec):
    """Spillcosts' cost of one reference (14.00 10b10920.., 10b10f20..): a use costs CmdLoadCost when
    CmdCanDirectSubstitute rejects it, else CmdSubCost; a def costs 2 (/O2) or kind_cost (/O1) when rejected,
    else 0 when tied, else CmdSubCost"""
    if SPEED:
        if rec[0] == 13:
            return imm_cost(t, rec[1])
        return tied_cost(t, x) if side == "d" and x[3] & 0xf and TIED0 else 2
    cds = rec[0] == 13 or can_direct_substitute(t, x)      # an immediate's SYM (kind 0xd): true at once (10c23980)
    if side == "s":
        return sub_cost(t, rec, x) if cds else load_cost(rec)
    if not cds:
        return kind_cost(rec[0])
    return 0 if x[3] & 0xf else sub_cost(t, rec, x)


def imm_cost(t, val):
    """CmdSubCost at /O2 for an immediate candidate (c2 14.00 10c237c0): 1 when the instruction's operand (its first
    dst, or for cmp / test its first src) is a memory variable or an addressed memory operand; cmp with 0 costs 0"""
    if t["op"] == 0x2f and val == 0:
        return 0
    leaf = (t["s"] if t["op"] in (0x2f, 0x33) else t["d"])[:1]
    if not leaf:
        return 0
    x = leaf[0]
    return 1 if x[0] == "s" or (x[0] == "m" and x[1] == 6 and x[2]) else 0


# CmdCanDirectSubstitute (15.00 colormd.obj, 0x511f9150), its opcode switch read from the disassembly
DOPE800 = {0x1, 0x2, 0xa, 0xc, 0x11, 0x12, 0x13, 0x14, 0x15, 0x1c, 0x1d, 0x40, 0x41, 0x42, 0x56, 0x5a, 0x5b, 0x60,
           0x62, 0x63, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x7e, 0x93, 0xa3, 0xb9, 0xbd, 0xbe,
           0xbf, 0xc0, 0xc2, 0xc3, 0xc4, 0xc5, 0xc8, 0xc9, 0xd0, 0xe2, 0xe6, 0x104, 0x105, 0x106, 0x13b, 0x11f,
           0x120, 0x121, 0x125, 0x126, 0x17f, 0x181, 0x182, 0x183, 0x184, 0x189, 0x18b, 0x19d, 0x19e, 0x1a5,
           0x1b9, 0x1ba, 0x1bb, 0x1c2, 0x1cb, 0x1cc, 0x1cd, 0x202, 0x203, 0x28f, 0x291, 0x292, 0x2bd, 0x2e6}
DOPE800 |= set(range(0x1d8, 0x1e4)) | {0x1e7, 0x1e8} | set(range(0x21e, 0x23f)) | {0x247, 0x248, 0x39d, 0x3ad, 0x3af, 0x3b0,
            0x3b1, 0x3b2, 0x3b4, 0x3f2} | set(range(0x3a4, 0x3ac))     # _Opcode_dope (0x510389f8) & 0x800, the ops that reach the default case
_NO = {0x12, 0xd0, 0xfe, 0xff, 0x100, 0x101, 0x216, 0x217, 0x218, 0x219, 0x324, 0x33c, 0x11c, 0x122, 0x123, 0x124,
       0x128, 0x12e, 0x144, 0x145, 0x17b, 0x180, 0x185, 0x186, 0x187, 0x188, 0x18a, 0x1f0, 0x1f1, 0x1f2, 0x1f3,
       0x1f4, 0x1f6, 0x1f8, 0x1f9, 0x1fa, 0x1fb, 0x1fc, 0x1fd, 0x22e, 0x2b3, 0x2b4, 0x2e3, 0x314}
_NOT_FIRST_DST = {0xa3, 0xc2, 0xc3, 0xc4, 0xc5, 0x112, 0x113, 0x114, 0x115, 0x116, 0x117, 0x134, 0x14a, 0x153, 0x157,
                  0x15a, 0x15c, 0x15d, 0x15e, 0x18f, 0x190, 0x191, 0x1a6, 0x1a8, 0x1a9, 0x1aa, 0x1c4, 0x1f5, 0x1f7,
                  0x21a, 0x21b, 0x21c, 0x277, 0x278, 0x279, 0x27a, 0x27b, 0x27c, 0x2af, 0x2b0} | set(range(0x169, 0x179))
_SECOND_SRC = {0x33, 0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf}
_NOT_FIRST_SRC = {0x111, 0x13d, 0x168, 0x199}
_X87_SCALAR = {0xe8, 0xec, 0xed, 0xf0, 0xf1, 0xf2, 0xf3, 0xfc, 0x12a, 0x12b, 0x12c, 0x12d, 0x12f, 0x141, 0x142, 0x143,
               0x149, 0x18e, 0x194, 0x195, 0x2ad, 0x2ae} | set(range(0x249, 0x26d))
_XMM_SCALAR = {0x10e, 0x135, 0x164, 0x18d}


def lkind(y):
    """the IL operand kind byte (+8): 1 register (g/r), 5/6 memory, 2/3 symbol (s; taken as 2), .k as printed"""
    return {"g": 1, "r": 1, "m": y[1] if y[0] == "m" else 0, "s": 2, "o": y[1] if len(y) > 1 else 0, "k": 11}[y[0]]


def can_direct_substitute(t, x):
    """CmdCanDirectSubstitute(instr t, operand x) for x one of t's dsts. The instruction's type is taken from its
    first dst (the dump has no instruction type)."""
    if x[0] == "g" and x[3] & 0x20:
        return False
    op, ds, ss = t["op"], t["d"], t["s"]
    first_dst = ds[0] if ds else None
    first_src = ss[0] if ss else None
    second = ss[1] if len(ss) > 1 else None
    ty = first_dst[2] if first_dst and first_dst[0] in ("g", "r") else 0
    if op == 0x6:
        return True
    if op == 0xe and CDS_CODE:
        return x is first_src
    if op == 0xe or op in _NO:
        return False
    if op in _NOT_FIRST_DST:
        return x is not first_dst
    if op == 0xc1:
        return x is not first_dst and not (CDS_CODE and x is first_src)
    if op in _SECOND_SRC:
        if CDS_CODE and x is second:
            return False
        return second is None or lkind(second) not in (2, 5, 6)
    if op in (0x247, 0x248) and x[0] == "g" and x[2] & 0xf000 == 0xf000:
        return False
    if op in _XMM_SCALAR | {0x247, 0x248} and ty & 0xf000 == 0xe000 and ty & 0xfff < 0x10:
        return False
    if op in _X87_SCALAR | _XMM_SCALAR | {0x247, 0x248} and ty & 0xf000 == 0xf000 and ty & 0xfff < 0x10:
        return False
    if op in DOPE800:
        if x is first_dst:
            return first_src is None or lkind(first_src) not in (2, 5, 6)
        return lkind(first_dst) not in (2, 5, 6) and not (CDS_SRC and x is second)
    if CDS_SRC and second is not None and x is second:
        # the default case with x the second src (10c23a8x): refused when the first src is memory, or when x is
        # tied and names another symbol than its opeq dst
        if first_src is None or lkind(first_src) in (2, 5, 6):
            return False
        if x[0] == "g" and x[3] & 0xf and x[5] is not None and (x[3] & 0xf) <= len(ds):
            tied_to = ds[(x[3] & 0xf) - 1]
            return not (tied_to[0] == "g" and tied_to[5] != x[5])
        return True
    if second is not None and lkind(second) in (2, 5, 6):
        return False
    if second is None and (first_src is None or lkind(first_src) != 1):
        return True
    if first_src is not None and first_src[0] == "g" and first_src[3] & 0xf and first_src[5] is not None:
        tied_to = ds[(first_src[3] & 0xf) - 1] if (first_src[3] & 0xf) <= len(ds) else x
        if tied_to[0] == "g" and tied_to[5] != first_src[5]:
            return False
    return True


def tied_cost(t, x):
    """Spillcosts' cost of a tied (read-modify-write) def x at /O2: 0 when CmdCanDirectSubstitute holds, else 2
    (Spillcosts @ 0x10b10420's def loop; a substitutable untied def costs CmdSubCost = 2). For ALU ops it fails when
    the second source is memory or the tied first source names another symbol than the dst (a web that merged two
    symbols); shifts/rotates 0xc1 never substitute their dst."""
    return 0 if can_direct_substitute(t, x) else 2


def terms(blocks, recs, enterload, cls_ty=lambda ty: ty & 0xf000 in NIB):
    """Spillcosts' per-block numbers (regalloc_cost.md 4.2, 4.3): P[bb], and cost[(num, bb)] = blk_b(v)"""
    P, cost = {}, {}
    for b in blocks:
        refd = set()
        for t in b["it"]:
            if t["op"] in (enterload, enterload + 1):
                for x in t["d"] + t["s"]:
                    if x[0] == "g" and cls_ty(x[2]):
                        refd.add(x[1])
                continue
            for side, xs in (("d", t["d"]), ("s", t["s"])):
                for x in xs:
                    if x[0] != "g" or not cls_ty(x[2]):           # P_B counts the class being coloured
                        continue
                    refd.add(x[1])
                    c = ref_cost(t, x, side, recs.get(x[1], (0, None)))
                    cost[(x[1], b["bb"])] = cost.get((x[1], b["bb"]), 0) + c
        P[b["bb"]] = len(refd)
    return P, cost


def webstats(blocks, recs, enterload, li, lo):
    """per web: nrefs, prio, ben (spill cost), defOrd, nenter, blocks (regalloc_cost.md 4.2-4.3, RewriteAsGlobregs)"""
    P, cost = terms(blocks, recs, enterload)
    st = {}
    get = lambda n: st.setdefault(n, dict(nrefs=0, prio=0, ben=0, defOrd=None, nenter=0, blks=set(), airlock=False))
    ctr = 0
    order = blocks
    if DEFORD_ORDER == "bb":
        order = sorted(blocks, key=lambda b: b["bb"])
    elif DEFORD_ORDER == "tup":
        order = sorted(blocks, key=lambda b: b.get("tup", 0))
    for b in order:
        for t in reversed(b["it"]):
            if t["op"] == -1 and not DEFORD_SP:
                continue
            ctr += 1
            if t["op"] == enterload and DEFORD_NOENTER and any(
                    x[0] == "g" and recs.get(x[1], (0,))[0] == 13 for x in t["d"]):
                continue
            for x in t["d"]:
                if x[0] == "g":
                    get(x[1])["defOrd"] = ctr
        ctr += DEFORD_BLOCK
    for b in blocks:
        w = 1 << b.get("lv", 0) if SPEED else 1
        refd = set()
        for t in b["it"]:
            for side in ("d", "s"):
                for x in t[side]:
                    if x[0] != "g":
                        continue
                    g = get(x[1])
                    g["blks"].add(b["bb"])
                    rec = recs.get(x[1], (0, None))
                    if t["op"] == enterload:
                        g["ben"] -= load_cost(rec) * w
                        if side == "d" and x[4] & 0x80:       # an airlock enterload (fl6 & 1)
                            g["airlock"] = True
                        continue
                    if t["op"] == enterload + 1:              # OPEXITSAVE: nEnter counts these (regalloc 3.6.11)
                        g["nenter"] += 1
                        g["ben"] -= (2 if SPEED else kind_cost(rec[0])) * w
                        continue
                    refd.add(x[1])
                    g["nrefs"] += 1
                    c = ref_cost(t, x, side, rec)
                    g["ben"] += c * w
        for n in refd:
            st[n]["prio"] += cost.get((n, b["bb"]), 0) * P[b["bb"]] * w
        for n in (li[b["bb"]] & lo[b["bb"]]) - refd:
            get(n)["prio"] -= P[b["bb"]] * w
    return st


DEFORD_SYM = os.environ.get("DEFORD_SYM", "1") == "1"


def deford_il(il, lines, recs, enterload):
    """defOrd numbered on the IL at Color's entry (the snapshot's `il`, closer to RewriteAsGlobregs' IL): blocks in
    stream order, each from its last instruction up, one per instruction; a web takes the number of the def
    visited last. Tuples are matched to the globreg view by address. 261 of 287 exact on the 60."""
    num, ctr = {}, 0
    for bb in il.get("order", []):
        for l in reversed(il["blocks"].get(bb, [])):
            if l.startswith("I "):
                ctr += 1
                num[l.split()[1]] = ctr
    addrs = [l.split(" ")[1] for l in lines if l.startswith("I ")]
    its = [t for b in parse(lines) for t in b["it"] if t["op"] != -1]
    best, seen = {}, {}
    for a, t in zip(addrs, its):
        if a not in num or t["op"] == enterload and any(x[0] == "g" and recs.get(x[1], (0,))[0] == 13 for x in t["d"]):
            continue
        for x in t["d"]:
            if x[0] == "g":
                seen.setdefault(x[1], []).append((num[a], x[5] if len(x) > 5 else None))
    for n, ds in seen.items():
        # a web whose defs name two symbols (variables merged after RewriteAsGlobregs numbered them) keeps the
        # defOrd of the symbol of its lowest-numbered def (DEFORD_SYM=0: the last def of any symbol, the old model):
        # 110 of 130 such webs on sp45 / sp40lay / sp40b against 89 (007b0a70 t1004: mov at 4, t1034's sub/sbb at
        # 79, 80 -> 4)
        sym = min(ds)[1]
        best[n] = max(o for o, sy in ds if sy == sym or not DEFORD_SYM)
    return best


def main(paths):
    tot = Counter()
    for p in paths:
        d = json.load(open(p))
        dumps = d.get("sdumps")
        if not dumps:
            print(p, "no sdumps (export with --spilldumps)")
            continue
        set_speed_for(d, p)
        coloured = set()
        cache, avs = {}, {}
        for k, g0 in enumerate(dumps):
            blocks = parse(g0["lines"])
            li, lo = liveness(blocks)
            bad = sum(1 for b in blocks if li[b["bb"]] != b["li"] or lo[b["bb"]] != b["lo"])
            tot["blocks"] += len(blocks)
            tot["live_ok"] += len(blocks) - bad
            cache[k] = neighbours(blocks, lo)
            avs[k] = avail(blocks, lo)
        RN = {v: int(k) for k, v in d.get("regnames", {}).items()}

        def colours(after):
            """num -> register of the webs coloured before pop `after` + 1 (a record re-used for a new piece drops)"""
            col = {}
            ev = sorted([(x.get("after_pop", 0), 0, x) for x in d.get("decisions", []) if x["t"] in ("new", "remove")]
                        + [(pp["pop"] - 1, 1, pp) for pp in d["pops"]], key=lambda e: e[:2])
            for a, kind, x in ev:
                if a >= after:
                    break
                if kind == 1:
                    if x.get("reg") in RN and x.get("cls", 0) == 0:
                        col[x["num"]] = RN[x["reg"]]
                else:
                    col.pop(x.get("num"), None)
            return col

        for q in d.get("inserts", []):
            k = next((i for i, g0 in enumerate(dumps) if g0["npass"] == q.get("npass")), None)
            if k is None or q.get("avail") is None or not isinstance(q.get("num"), int):
                continue
            want = set(q["avail"]) & INT
            if not want and not q["avail"] or q["avail"] and not want:     # empty, or another class (xmm, x87)
                continue
            col = colours(dumps[k]["after_pop"])
            got = avs[k].get(q["num"], set(INT)) - {col[y] for y in cache[k].get(q["num"], ()) if y in col}
            tot["av"] += 1
            if got == want:
                tot["av_ok"] += 1
            else:
                tot["av_" + ",".join(sorted("%s%d" % (("-" if r in got else "+"), r) for r in got ^ want))] += 1
        # preferences at queue time: the sum of the passes so far (partner increments, 4.3, not modelled yet)
        acc, seen, ptrs = {}, set(), {}
        pcls = {pa["n"]: pa.get("cls", 0) for pa in d.get("passes", [])}
        for k, g0 in enumerate(dumps):
            if pcls.get(g0["npass"], 0) != 0:          # an x87 / xmm pass: its copies are not int PREFs
                continue
            col = colours(g0["after_pop"])
            blocks = parse(g0["lines"])
            here = {x[1] for b in blocks for t in b["it"] for x in t["d"] + t["s"] if x[0] == "g"}
            ptr = {hx(l.split(" ")[1]): l.split(" ")[2] for l in g0["lines"] if l.startswith("R ")}
            for n in list(acc):                        # a record number now naming another record: a new web
                if ptrs.get(n) is not None and ptr.get(n) != ptrs.get(n):
                    acc.pop(n, None)
                    seen.discard(n)
            ptrs.update(ptr)
            prev = dumps[k - 1]["after_pop"] if k else -1
            for x in d.get("decisions", []):          # a record re-used for a new piece starts with no PREFs
                if x["t"] == "new" and k and prev <= x.get("after_pop", 0) <= g0["after_pop"]:
                    acc.pop(x.get("num"), None)
                    seen.discard(x.get("num"))
            new = here - seen
            seen |= here
            for g, c in prefs(blocks, col, new, MODE).items():
                acc.setdefault(g, Counter()).update(c)
            for q in d.get("inserts", []):
                if q.get("npass") != g0["npass"] or not isinstance(q.get("num"), int) or q.get("prefs") is None:
                    continue
                want = Counter({r: n for r, n in q["prefs"] if r in INT})
                got = Counter({r: n for r, n in acc.get(q["num"], Counter()).items() if n})
                tot["pr"] += 1
                if want == got:
                    tot["pr_ok"] += 1
                elif "-p" in sys.argv:
                    print("  %s pass %d web %d prefs want %s got %s" % (d["func"], g0["npass"], q["num"], dict(want), dict(got)))
        # Spillcosts' terms, pass by pass
        enterload = d.get("c2", {}).get("ops", {}).get("enterload", 0x295)
        for pa in d.get("passes", []):
            if pa.get("cls", 0) != 0:
                continue
            k = next((i for i, g0 in enumerate(dumps) if g0["npass"] == pa["n"]), None)
            if k is None:
                continue
            blocks = parse(dumps[k]["lines"])
            P, cost = terms(blocks, records(dumps[k]["lines"]), enterload)
            bbs = {bk["b"]: int(bk["bb"], 16) for bk in pa["blocks"]}
            for bk in pa["blocks"]:
                tot["P"] += 1
                tot["P_ok"] += P.get(int(bk["bb"], 16)) == bk["P"]
            for gr, g in pa.get("grs", {}).items():
                num = next((q["num"] for q in d.get("inserts", []) if q.get("gr") == gr and q.get("npass") == pa["n"]), None)
                if num is None:
                    continue
                for tm in g["terms"]:
                    if tm.get("cost") is None:
                        continue
                    tot["cost"] += 1
                    got = cost.get((num, bbs.get(tm["b"])), 0)
                    if got == tm["cost"]:
                        tot["cost_ok"] += 1
                    else:
                        tot["cost_%s:%d->%d" % (g.get("name", "?")[:3], got, tm["cost"])] += 1
        # each web's numbers at queue time
        for pa in d.get("passes", []):
            if pa.get("cls", 0) != 0:
                continue
            k = next((i for i, g0 in enumerate(dumps) if g0["npass"] == pa["n"]), None)
            if k is None:
                continue
            blocks = parse(dumps[k]["lines"])
            li, lo = liveness(blocks)
            st = webstats(blocks, records(dumps[k]["lines"]), enterload, li, lo)
            for q in d.get("inserts", []):
                if q.get("npass") != pa["n"] or not isinstance(q.get("num"), int) or not q.get("x"):
                    continue
                g = st.get(q["num"])
                if not g:
                    continue
                for q2 in d.get("inserts", []):           # defOrd only breaks ties: score the pairwise order
                    if q2.get("npass") != pa["n"] or not isinstance(q2.get("num"), int) or not q2.get("x") or \
                            q2["num"] <= q["num"] or q2["num"] not in st:
                        continue
                    a, b2 = q["x"]["defOrd"], q2["x"]["defOrd"]
                    m1, m2 = g["defOrd"], st[q2["num"]]["defOrd"]
                    if a == b2 or m1 is None or m2 is None:
                        continue
                    tot["pair"] += 1
                    tot["pair_ok"] += (a > b2) == (m1 > m2)
                    if q["x"]["prio"] == q2["x"]["prio"]:
                        tot["tie"] += 1
                        tot["tie_ok"] += (a > b2) == (m1 > m2)
                for f, want in (("nrefs", q["x"]["nrefs"]), ("prio", q["x"]["prio"]), ("ben", q["ben"]),
                                ("defOrd", q["x"]["defOrd"]), ("nenter", q["x"]["nenter"])):
                    tot["w_" + f] += 1
                    if g[f] == want:
                        tot["w_%s_ok" % f] += 1
                    elif "-w" in sys.argv:
                        print("  %s pass %d web %d %s: %s want %s" % (d["func"], pa["n"], q["num"], f, g[f], want))
        # the timeline: decisions at (npass, after_pop) happen before pop after_pop + 1
        evs = sorted(((x.get("after_pop", 0), i, x) for i, x in enumerate(d.get("decisions", []))), key=lambda e: e[:2])
        gone, coloured, ei = set(), set(), 0
        for pop in d["pops"]:
            while ei < len(evs) and evs[ei][0] < pop["pop"]:
                x = evs[ei][2]
                if x["t"] in ("remove", "spill"):
                    gone.add(x.get("num"))
                elif x["t"] == "new":
                    gone.discard(x.get("num"))
                    coloured.discard(x.get("num"))
                ei += 1
            k = next((i for i, g0 in enumerate(dumps) if g0["npass"] == pop.get("npass")), None)
            num, c = pop.get("num"), pop.get("choice")
            if k is None:
                tot["no_il"] += 1
                continue
            if c is not None and num is not None and pop.get("cls", 0) == 0:
                want = {n["num"] for n in c.get("nbrs", [])}
                got = {y for y in cache[k].get(num, set()) if y not in coloured and y not in gone}
                tot["pops"] += 1
                if want == got:
                    tot["nbrs_ok"] += 1
                elif "-v" in sys.argv:
                    print("  %s pop %d %s (dump %d): missing %s extra %s" % (d["func"], pop["pop"], pop["name"], k,
                                                                           sorted(want - got), sorted(got - want)))
            if pop.get("reg") and pop["reg"] != "spill/defer":
                coloured.add(num)
    print("avail at queue time: %d of %d" % (tot["av_ok"], tot["av"]),
          sorted(((v, k) for k, v in tot.items() if k.startswith("av_") and k != "av_ok"), reverse=True)[:12])
    print("prefs at queue time: %d of %d" % (tot["pr_ok"], tot["pr"]))
    print("block pressure P: %d of %d; reference costs: %d of %d" % (tot["P_ok"], tot["P"], tot["cost_ok"], tot["cost"]),
          sorted(((v, k) for k, v in tot.items() if k.startswith("cost_") and k != "cost_ok"), reverse=True)[:10])
    print("web numbers at queue time: " + ", ".join("%s %d of %d" % (f, tot["w_%s_ok" % f], tot["w_" + f])
                                                     for f in ("nrefs", "prio", "ben", "defOrd", "nenter")) +
          "; defOrd pairwise order %d of %d, among equal priorities %d of %d" % (tot["pair_ok"], tot["pair"],
                                                                                  tot["tie_ok"], tot["tie"]))
    print("liveness: %d of %d blocks; neighbour sets: %d of %d pops; %d pops after the last IL dump" % (
        tot["live_ok"], tot["blocks"], tot["nbrs_ok"], tot["pops"], tot["no_il"]))


if __name__ == "__main__":
    main([a for a in sys.argv[1:] if not a.startswith("-")])
