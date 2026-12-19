#!/usr/bin/env python3
"""optsim.py: c2's machine-independent optimizer (15.00), predicted from the IL alone.

Two intervals of the per-pass IL dumps (work/c2model/layall40, layallh40), each section being the IL at a pass's
ENTRY:

  A  @FgCoalesceLabels@4 (the first one: c1xx's IL after the reader) -> @dop2_PreLowerGlobalOpts@4
     = FgBuildFlowGraph's goto clean-up, ItfBuildInterference, FgDFOReorderLoopRecog, the first OptFuncExpr
  B  @dop2_PreLowerGlobalOpts@4 -> @dop2_Codegen@4
     = GlobalOptimize (copy / constant propagation, CSE, dead code), OptFuncExpr again, Opeq, Mul2Shift, AddrModes

For every instruction of the earlier section the simulator predicts: deleted, or kept with which opcode and which
operands. The rules are in docs/c2/opt.md "Measured at scale"; each prediction names the rule that made it.

Scoring (tuple-free: OptFuncExpr and Lower free tuples and reuse their addresses, and a substituted expression is
rebuilt on its use's line, so tuple addresses do not identify instructions).
  fate: per (source line, opcode), deleted = max(0, count before - count after); predicted the same way; right
        deletions and right keeps are the minimums.
  instructions after the pass: the multiset of (line, opcode, operands, trailer attributes) with every temporary
        renamed by its definition's expression to depth 2 (canon_func; T? for a temp with several definitions);
        right = the multiset intersection. A function is exact when the two multisets are equal.
Switches (environment, default first): OPT_FPAREN=1, OPT_LOADCSE=0, OPT_STMT_LINES=0, OPT_RELABEL=root,
OPT_A_PARENS=1, OPT_A_NARROW=1, OPT_CONV_LINES=1, OPT_CALLRES=arg (none|all), OPT_ARGPAREN=1, OPT_OPCOPY=1,
OPT_MUL2SHIFT=1, OPT_INDEX=1, OPT_CSE_EXPR=1, OPT_CSE_SHARE=0, OPT_B_COMMUTE=1, OPT_B_NARROW=1,
OPT_BRANCH_FACTS=1, OPT_QUESTION=1, OPT_SDSU_PAREN=1 (TYPES=5004,5008, STORE=tmp1 (0|var|single|user|tmp),
SKIP=OPARG), OPT_DROPRES=off, OPT_FOLD_LOADS=1 (sub-stage scoring), OPT_FOLD_NEXT=1, OPT_CONV0=tua (t|tu|''),
OPT_DEFER_RELABEL=1, OPT_SDSU_PAREN_ALL=1, OPT_LEAF_PARENS=1, OPT_CP_ADDR=1, OPT_CALLRES_G2=all (arg|none),
OPT_HASH_B2=1 (G2 in c2's value-numbering form; 0 = the round-4 G2), OPT_HASH_ROUNDS=4, OPT_HASH_DCE=noload (0|1),
OPT_HASH_DEADCOPY=0 (var|all), OPT_HASH_BRANCH=1, OPT_HASH_LICM=0, OPT_LCP_DEFS=0,
OPT_CONV0=tuas, OPT_SDSU_ADDR=1, OPT_G1_CANON=1, OPT_G1_MOVE_ARG=all (arg|0), OPT_CALLRES=argbase (arg|all|none),
OPT_SDSU_CONST=OPRET (any|0), OPT_SDSU_MULFOLD=1, OPT_VIEW_KEEP=1, OPT_SDSU_WEB=1, OPT_SDSU_EH=1, OPT_HASH_THREAD=1;
with a symbol table in the dump (c2trace --symtab `S` lines, work/c2model/sym40 and symh40, opt.md 14.10):
OPT_VIEW_SYM=1 (a view read is a read of its base, replaces OPT_VIEW_KEEP's guess), OPT_VIEW_FACTS=1,
OPT_VIEW_CONST=1 (GoptFindCopyValue's shifted constant), OPT_SDSU_VIEW=narrow (view|0), OPT_SYM_LOCALS=0 (reg|all),
OPT_SDSU_FIELD=1 (an unnamed local's value moves unless an overlapping field is written, ItfPartialInterf),
OPT_SDSU_FIELD_PAS=1 (a field without the 0x8 flag is also killed by alias-set tuples), OPT_SDSU_FIELD_VAR=0
(fields as SDSU variables), OPT_INTRIN_PAS=1 (an intrinsic kills loads only with alias-set operands);
round 9 (opt.md 14.11): OPT_SDSU_OPTEXPR=1 (SDSU hands the rebuilt tree to OptExpr: operand order),
OPT_SDSU_OPTEXPR_NARROW=1, OPT_SDSU_PAREN_INTCONV=1 (no paren under a float-to-int convert), OPT_NEG_SUB=1
(OptFuncExpr's `x + -c` -> `x - c`), OPT_TREE_LOADS=1 (TREE_LOAD_OPS=OPASSIGN,OPADD,OPSUB,OPCMP), OPT_CANON_ADDR=1,
OPT_ROOT0_LINE=1, AddrModes: OPT_AM_ANYBASE=1, OPT_AM_VARDST=1, OPT_AM_TWOVAR=1, OPT_AM_COPIES=1, OPT_AM_SCALE=1,
OPT_AM_TYPES=1004,2004, OPT_AM_MULTI_LEA=1, OPT_AM_NEGSUB=1, OPT_G5_FLOW=0 (FgDoEarlyLateFlowOptsOnce's threading; off, decided on fitted sets in round 15);
round 10 (opt.md 14.12): OPT_B36=1 (SYM +0x36 & 8 from `b36=` for the alias-set blocking), OPT_CP_FIELD=1 (G2 forwards
copies of unnamed locals), OPT_CP_FIELD_OVERLAP=1 / OPT_CP_SYM_OVERLAP=1 (a symbol write kills only overlapping copies),
OPT_SUB_ADD=1 (TYPES=1004; G2's `x - c` -> `x + -c`), OPT_SDSU_FCONST=1, OPT_LOAD_SYMW=1 (a pointer read survives
writes to private symbols), OPT_SDSU_NOPARAM=0;
round 11 (opt.md 14.13): OPT_SDSU_RETYPE=1 (a tree read with the other signedness is retyped: SDSU's OPCONVERT,
folded by OptExpr), OPT_SDSU_VIEW_WEB=1 (SDSU through a view, per definition), OPT_SDSU_VIEW_CONST=1,
OPT_SDSU_FCONST_ASSIGN=1 (a float constant into an assignment), OPT_SDSU_REASSOC0=1 (`(a + b) + c` rebuilt: outer add
line 0), OPT_SDSU_DISTRIB=1 (`(x + c1) * c2` -> `x*c2 + c1*c2`, `(x + c) + b` -> `(x + b) + c`), OPT_G1_MOVE_ANY=0;
round 12 (opt.md 14.14, fit on sym40 + sym40b): OPT_RCP_TMP=1 (ReverseCopyProp into an expression temp keeps the
definition's type and line), OPT_RCP_ADDR=1 (into an address-taken local when nothing between reaches memory),
OPT_SDSU_VIEW_INT=1 (no SDSU through a float view of an integer);
round 13 (opt.md 14.15): OPT_SDSU_VIEW_FSTORE=1 (a store of a float's integer view stores the float),
OPT_SDSU_LOAD_APART=1 (SduMoveTreeBefore's operand-order layout of the rebuilt tree), OPT_CP_ADDR_STORE=1 (a store
through a pointer leaves a copy of a named address-taken local), OPT_THREAD_PREFIX=1 (threading through a block
that also stores constants);
round 14 (opt.md 14.16): OPT_G1_AS_ALONE=1 (G1's output does not depend on which groups follow it),
OPT_SDSU_TREE_KILL=1 (reads: a moved tree's memory reads do not cross a call or store; 1: nor a call in the tree
cross a memory tuple), OPT_RCP_FLAGS=1 (ReverseCopyProp over tuples only into a plain 8.2.0 target),
OPT_CP_VIEW_REG=1 (a copy of a view of an unaliased variable survives calls and stores), OPT_OPEQ_REG=1
(`t = v op y; v = t` -> `v op= y`), OPT_CONST_FOLD2=1 (two integer constants fold), OPT_COMMUTE_KEY=1 (OptFuncExpr's
variable rank is the symbol number when the dump has one);
round 15 (opt.md 14.17): OPT_RCP_CALLMEM=1 (ReverseCopyProp leaves a call result's copy alone when tuples
lie between), OPT_QUESTION_FOLD=1 (`(c1 cc c2) ? a : b` with constant operands is a or b), OPT_G5_FLOW stays 0;
round 16 (opt.md 14.18): OPT_RCP_CALLPAS=1 (only tuples touching the call's alias set keep a call result's copy
apart), OPT_LCP_PAREN=1 (GoptLocalCopyPropagation: a paren of a shared hash temp is a copy, forwarded into the
next tuple), OPT_RCP_ADJ (adjacent-only merging; on since round 17);
round 17 (opt.md 14.19, GlobalOptimize's G1 order: RCP, GdfRemoveDeadStores, SUCP#1, GdfRemoveDeadStores, SUCP#2):
OPT_RCP_ADJ=1 (`_t` copies merge only into the OPASSIGN right before them, again after each SDSU sweep; makes
OPT_RCP_FLAGS / OPT_RCP_CALLMEM / OPT_RCP_CALLPAS inert), OPT_SDSU_FRESH=1 (an SDSU pair whose use an earlier pair of
the same sweep forwarded is skipped), OPT_RDS_LIVE=1 (GdfInstrLiveDead: X may have other definitions and uses if dead
after the copy), OPT_RDS_EXT=1 (rds_merge: the copy may be a store, X or Y an unnamed local), OPT_RDS_ASSIGN=1 (the
previous tuple must be an OPASSIGN), OPT_SDSU_TREE_OVL=1 (a moved tree's field read is killed by an overlapping field
write), OPT_LOAD_SYMF=1 (in G1 a pointer read survives a write to a symbol without SYM +5 0x4),
OPT_SDSU_INTRIN_ARG=1 (a load moves into an intrinsic's argument), OPT_LCP_PAREN_MODE=web (a hash temp is a web that
is not one definition and one use; multi = read more than once), OPT_G1_ROUNDS=8;
round 18 (opt.md 14.20, G2 in GlobalOptimize's order): OPT_CP_VIEW_KILL=1 (a write to a variable kills copies of its
views), OPT_CP_VIEW_KILL2=1 (a write to a view kills copies of its base, not address copies), OPT_LCP_CHAIN=1
(GoptLocalCopyPropagation sees the hash temp it just forwarded into the next paren), OPT_LCP_TAIL=1 (a load forwarded
into a store lists the store's address operands first), OPT_CP_DST_ADDR=1 (G2 forwards `v = w` with v an
address-taken named local until a call), OPT_CP_DST_SYM=1 (and with v an unnamed local whose base is not
address-taken), OPT_G2_RDS=12 (GdfRemoveDeadStores' merges after sweep 1 and sweep 2);
round 19 (opt.md 14.21, G2's loop phase; stage B2L = LoptInitFunc -> LoptTermFunc alone): OPT_LOOP_ICM=1 (invariant
code motion to the landing pad on line 0; all = also inner loops' blocks), OPT_LOOP_ICM_VIEW=1 (a write to a view's
base or an overlapping field makes an expression variant), OPT_LOOP_ICM_ALIAS=1 (memory-like symbols vary in a loop
with a call or store), OPT_LOOP_IV=1 (induction-variable address computations take the latch test's line),
OPT_LOOP_SWEEP=1 (the loop's block sweep writes `x - c` as `x + -c`, `c + x` as `x + c`), OPT_CSE_ALIAS_KILL=all
(call | 0: calls and indirect stores kill expressions of memory-like symbols, OPT_MEMLIKE=addr | f2 | noreg),
OPT_G2_REHASH=1 (GoptRebuildHashTable after sweep 1);
round 20 (opt.md 14.22, LoptOptimizeLoop's strength reduction): OPT_LOOP_SR=1 (a pointer induction variable's
`v + d` candidates: the kept pointer P = v + d_P, Combine's survivor, set in the pad and stepped after the increment),
OPT_LOOP_SR_COUNTED=1 (only loops LoptCalcLoopCount accepts), OPT_LOOP_SR_ELIM=1 (kept when v is eliminated),
OPT_LOOP_SR_VALUE=1 (kept when a candidate feeds a compare or a variable; all = any non-address use),
OPT_LOOP_SR_PAIR=1 (two variables of one step combine), OPT_LOOP_SR_ORDER=fold (min | first: the survivor),
OPT_LOOP_SR_ADDRINIT=1 (`v = &X` starts P at `&X + d`), OPT_LOOP_SR_VALLINE=1 (the others on the test's line when P
is kept for the test), OPT_LOOP_SR_COPY=1 (a pointer given up again leaves `t' = v + d` copies but the survivor's),
OPT_LOOP_SR_FWD=1 (full G2 forwards those copies);
they keep the alternatives that measured worse runnable (opt.md 14.4, 14.6 to 14.10).
Chained scoring (opt.md 14.8): C3, C4, C5 run the model from PreLower to the end of B3, B4, B5; D2, D3, D4, D23,
D34 run it from the real entry dump of a later stage.

    python3 tools/optsim.py B1..B5 work/c2model/optsub40   interval B's sub-stages (opt.md 14.5, SUBSTAGES)
    python3 tools/optsim.py B2a..B2d --null work/c2model/optsub40   B2's dump windows (opt.md 14.6; the model
        has no groups for B2a, B2b, B2d, so model = null there). B2c (sweep 2) and B2x (HshBuildTable to
        GoptLocalCopyPropagation) run the hash-form G2; B12 is G1+G2 from PreLower (opt.md 14.7)
    python3 tools/optsim.py [A|B] [-v] [--miss CAT] [--null] [dir ...]
        default: both intervals on work/c2model/layall40 (fitted) and layallh40 (unseen; never tuned on)
"""
import glob
import os
import re
import sys
from collections import Counter, defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STAGES = {"A": ("@FgCoalesceLabels@4", "@dop2_PreLowerGlobalOpts@4"),
          "B": ("@dop2_PreLowerGlobalOpts@4", "@dop2_Codegen@4")}


# ---------------------------------------------------------------- parsing

class Ins:
    __slots__ = ("tup", "op", "line", "x", "dsts", "srcs", "trail", "rule", "dead", "new", "raw", "blk")

    def __init__(self, tup, op, line, x, dsts, srcs, trail, raw=False):
        self.tup, self.op, self.line, self.x = tup, op, line, x
        self.dsts, self.srcs, self.trail = dsts, srcs, trail
        self.rule = None
        self.dead = False
        self.new = False
        self.raw = raw
        self.blk = None

    @classmethod
    def parse(cls, s):
        p = s.split(None, 5)
        rest = p[5] if len(p) > 5 else ""
        body, _, trail = rest.partition(" ; ")
        body = body.lstrip("| ")
        d, _, sr = body.partition("<-")
        x = cls(p[1], p[2], p[3], p[4], d.split(), sr.split(), trail)
        x.strip_tail()
        return x

    def copy(self):
        c = Ins(self.tup, self.op, self.line, self.x, list(self.dsts), list(self.srcs), self.trail, self.raw)
        c.rule, c.dead, c.new = self.rule, self.dead, self.new
        return c

    # The IL lists every memory operand's base and index again as plain source operands: after the sources for
    # an ordinary tuple (sources' memory operands first, then destinations'), right after the target for a call.
    # `srcs` holds the sources without them; full_srcs() puts them back.
    def addr_parts(self, mems):
        out = []
        for o in mems:
            mp = mem_parts(o)
            if mp and mp[0]:
                out.append(mp[0])
                if mp[1]:
                    out.append(mp[1])
        return out

    def strip_tail(self):
        if self.op == "OPCALL" and self.srcs and is_mem(self.srcs[0]):
            k = self.addr_parts(self.srcs[:1])
            if [leaf(o) for o in self.srcs[1:1 + len(k)]] == [leaf(o) for o in k]:
                self.srcs = self.srcs[:1] + self.srcs[1 + len(k):]
                self.raw = "after"
                return
            if [leaf(o) for o in self.srcs[len(self.srcs) - len(k):]] == [leaf(o) for o in k]:
                self.srcs = self.srcs[:len(self.srcs) - len(k)]
                return
            self.raw = True
            return
        n = 0
        mems = [o for o in self.srcs if is_mem(o)] + [o for o in self.dsts if is_mem(o)]
        k = self.addr_parts(mems)
        if not k:
            return
        tail = self.srcs[len(self.srcs) - len(k):]
        if len(tail) == len(k) and [leaf(o) for o in tail] == [leaf(o) for o in k] and \
                not any(is_mem(o) for o in tail):
            self.srcs = self.srcs[:len(self.srcs) - len(k)]
        else:
            self.raw = True

    def full_srcs(self):
        if self.raw is True:
            return self.srcs
        if self.raw == "after":
            return self.srcs[:1] + self.addr_parts(self.srcs[:1]) + self.srcs[1:]
        mems = [o for o in self.srcs if is_mem(o)] + [o for o in self.dsts if is_mem(o)]
        return self.srcs + self.addr_parts(mems)

    def sattr(self, i):
        m = re.search(r"(?:^| )s%d=(\S+)" % i, self.trail)
        return m.group(1) if m else None

    def set_sattr(self, i, v):
        t = re.sub(r"(?:^| )s%d=\S+" % i, "", self.trail).strip()
        if v is not None:
            t = (t + " s%d=%s" % (i, v)).strip()
        self.trail = t

    def text(self):
        t = "%s %s %s | %s <- %s" % (self.tup, self.op, self.line, " ".join(self.dsts), " ".join(self.full_srcs()))
        return t + (" ; " + self.trail if self.trail else "")


def sections(path):
    """first occurrence of each section name -> its lines"""
    out, cur = {}, None
    with open(path) as f:
        for l in f:
            if l.startswith("== "):
                name = l.split()[1]
                cur = out.setdefault(name, []) if name not in out else None
                continue
            if cur is not None:
                cur.append(l.strip())
    return out


def window_sections(path, start="@dop2_PreLowerGlobalOpts@4", end="@dop2_Codegen@4"):
    """the dumps from the first `start` to the next `end`, in order, labelled `name` or `name#k` for the k-th
    (from 2) entry of the same pass inside the window -> {label: lines}, [labels in order]"""
    out, order, cur, on, seen = {}, [], None, False, Counter()
    with open(path) as f:
        for l in f:
            if l.startswith("== "):
                name = l.split()[1]
                if name == start and not on and not order:
                    on = True
                if not on:
                    cur = None
                    continue
                seen[name] += 1
                lab = name if seen[name] == 1 else "%s#%d" % (name, seen[name])
                cur = out.setdefault(lab, [])
                order.append(lab)
                if name == end:
                    on = False
                continue
            if cur is not None and on or (cur is not None and order and order[-1] == end):
                cur.append(l.strip())
    return out, order


def parse_syms(lines):
    """the `S` lines c2trace --symtab appends to a dump (tracer.md): name -> {k, base, boff, size, w10, w14, ..}.
    Empty for dumps without them"""
    out = {}
    for l in lines:
        if l.startswith("S "):
            p = l.split()
            d = {"addr": p[2]}
            for kv in p[3:]:
                if "=" in kv:
                    k, v = kv.split("=", 1)
                    d[k] = v
            b = d.get("base", "-")
            d["base"] = None if b == "-" else b.split("@")[0]
            out[p[1]] = d
    return out


SYMTAB = [{}]


def view_base(n):
    """(base, byte offset, size) when n is a narrower view of another symbol (symbol table), else None"""
    d = SYMTAB[0].get(n)
    if not d or not d.get("base") or d["base"] == n or d["base"] == "?":
        return None
    try:
        return d["base"], int(d.get("boff", "0")), int(d.get("size", "0"))
    except ValueError:
        return None


class Func:
    """items: the section's lines, an Ins for every 'I' line, the raw string otherwise"""

    def __init__(self, lines):
        self.items = [Ins.parse(l) if l.startswith("I ") else l for l in lines if l and not l.startswith("S ")]
        self.syms = parse_syms(lines)

    def ins(self):
        return [x for x in self.items if isinstance(x, Ins)]


# ---------------------------------------------------------------- operands

TMP_RE = re.compile(r"^t\d+$")
CONST_RE = re.compile(r"^-?\d+$")


def ty(o):
    return o.rsplit(":", 1)[1] if ":" in o else ""


def leaf(o):
    """name of a plain operand: 't64:1004' -> 't64'; memory operands are returned whole"""
    if o.startswith("["):
        return o
    return o.rsplit(":", 1)[0]


def is_tmp(o):
    return bool(TMP_RE.match(leaf(o)))


def is_const(o):
    return bool(CONST_RE.match(leaf(o)))


def is_var(o):
    n = leaf(o)
    return n.startswith("_") and not o.startswith("[")


def is_mem(o):
    return o.startswith("[")


MEM_RE = re.compile(r"^\[(.*)\]:(\w+)$")


def mem_parts(o):
    """'[b:1004+i:1004*4+8]:2004' -> (base, index, scale, disp, type); base/index are operand strings or None"""
    m = MEM_RE.match(o)
    if not m:
        return None
    inner, t = m.group(1), m.group(2)
    parts, cur, depth = [], "", 0
    for ch in inner:            # split on '+' at depth 0 (a negative displacement is "+-8")
        if ch == "+" and depth == 0:
            parts.append(cur)
            cur = ""
            continue
        depth += ch == "["
        depth -= ch == "]"
        cur += ch
    parts.append(cur)
    disp = int(parts[-1]) if CONST_RE.match(parts[-1]) else 0
    base = parts[0] if len(parts) >= 2 else None
    index, scale = None, 1
    if len(parts) == 3:
        index, star, sc = parts[1].rpartition("*")
        if star and CONST_RE.match(sc):
            scale = int(sc)
        else:                   # `[_g_x+_t1014:1004+0]`: an index without a scale (sym40b) [M]
            index, scale = parts[1], 1
    return base, index, scale, disp, t


def mem_tok(base, index, scale, disp, t):
    s = base
    if index:
        s += "+%s*%d" % (index, scale)
    return "[%s+%d]:%s" % (s, disp, t)


def names_in(o):
    """symbol names an operand reads (a memory operand: its base and index)"""
    if is_mem(o):
        mp = mem_parts(o)
        if not mp:
            return []
        return [leaf(x) for x in (mp[0], mp[1]) if x]
    return [leaf(o)]


# ---------------------------------------------------------------- canonical form (for scoring)

CANON_DEPTH = 2


def canon_func(ins):
    """per instruction: (op, canonical dsts, canonical srcs, value attributes). A temp is named by its single
    definition's expression to CANON_DEPTH levels (so a wrong operand changes its readers' names, but not
    beyond); a temp with several definitions or none is 'T?'."""
    defs = defaultdict(list)
    for x in ins:
        for o in x.dsts:
            if is_tmp(o):
                defs[leaf(o)].append(x)
    memo = {}

    def tname(t, depth):
        if (t, depth) in memo:
            return memo[(t, depth)]
        d = defs.get(t, [])
        if len(d) != 1:
            r = "T?"
        elif depth <= 0:
            r = "T(%s)" % d[0].op
        else:
            x = d[0]
            memo[(t, depth)] = "T(...)"
            r = "T(%s %s %s)" % (x.op, " ".join(cop(o, depth - 1) for o in x.full_srcs()
                                                 if not o.startswith("pas")), " ".join(sattrs(x)))
        memo[(t, depth)] = r
        return r

    def cop(o, depth):
        if is_mem(o):
            mp = mem_parts(o)
            if not mp:
                return o
            b, i, s, dsp, t = mp
            return mem_tok(cop(b, depth) if b else b, cop(i, depth) if i else None, s, dsp, t)
        if is_tmp(o):
            return tname(leaf(o), depth) + ":" + ty(o)
        return o

    return [(x.op, tuple(cop(o, CANON_DEPTH - 1) for o in x.dsts),
             tuple(cop(o, CANON_DEPTH - 1) for o in x.full_srcs()), sattrs(x)) for x in ins]


def sattrs(x):
    """the trailer's per-operand attributes that change values: address-of and float constants"""
    return tuple(sorted(a for a in x.trail.split() if re.match(r"s\d+=", a) and not a.startswith("s0=L")))


# ---------------------------------------------------------------- scoring

def keyed(ins):
    """(line, opcode, operands) of every instruction, temps named by their definitions' expressions"""
    return [(y.line,) + k for y, k in zip(ins, canon_func(ins))]


def score_func(before, pred, after):
    """Tuple-free: OptFuncExpr and Lower free tuples and reuse their addresses, and a substituted expression is
    rebuilt with its use's line, so instructions are matched by content, not by tuple.
    Fate: per (source line, opcode), the instructions that disappear (before minus after) against the predicted
    count; deleted right = min(real, predicted deletions), kept right likewise.
    Instructions: the later IL as a multiset of (line, opcode, operands); right = the intersection with the
    prediction. A function is exact when the two multisets are equal."""
    c = Counter()
    pl = [y for y in pred if not y.dead]
    bc = Counter((x.line, x.op) for x in before)
    ac = Counter((y.line, y.op) for y in after)
    pc = Counter((y.line, y.op) for y in pl)
    for k, n in bc.items():
        da, dp = max(0, n - ac[k]), max(0, n - pc[k])
        c["n"] += n
        c["deleted"] += da
        c["deleted_pred"] += dp
        c["deleted_right"] += min(da, dp)
        c["kept"] += n - da
        c["kept_right"] += min(n - da, n - dp)
    am, pm = Counter(keyed(after)), Counter(keyed(pl))
    c["out"] += sum(am.values())
    c["out_pred"] += sum(pm.values())
    c["out_right"] += sum((am & pm).values())
    c["exact"] += am == pm
    c["out_noline_right"] += sum((Counter(k[1:] for k in am.elements()) & Counter(k[1:] for k in pm.elements())).values())
    return c, am - pm, pm - am


# ---------------------------------------------------------------- the model: flow graph and facts

class Block:
    __slots__ = ("idx", "ins", "labels", "succ", "pred", "targets")

    def __init__(self, idx):
        self.idx, self.ins, self.labels, self.succ, self.pred, self.targets = idx, [], [], [], [], []


def build_cfg(items, ins):
    """blocks of the instruction list (the same Ins objects as `ins`, in order): a block starts at every 'B'
    line; 'L' lines name it; branches, gotos and switch cases ('C' lines) give the successors"""
    blocks = [Block(0)]
    it = iter(ins)
    for l in items:
        if isinstance(l, Ins):
            x = next(it)
            x.blk = blocks[-1].idx
            blocks[-1].ins.append(x)
        elif l.startswith("B "):
            if blocks[-1].ins or blocks[-1].labels:
                blocks.append(Block(len(blocks)))
        elif l.startswith("L "):
            blocks[-1].labels.append("L" + l.split()[1])
        elif l.startswith("C "):
            blocks[-1].targets.append(l.split()[4])
    lab = {n: b.idx for b in blocks for n in b.labels}
    for b in blocks:
        last = b.ins[-1] if b.ins else None
        tg = list(b.targets)
        fall = True
        if last is not None:
            m = re.search(r"s0=(L\w+)", last.trail)
            if last.op in ("OPGOTO", "jmp"):
                fall = False
                if m:
                    tg.append(m.group(1))
            elif last.op == "OPBRANCH" and m:
                tg.append(m.group(1))
            elif last.op == "OPSWITCH":
                fall = False
                m = re.search(r"default=(L\w+)", last.trail)
                if m:
                    tg.append(m.group(1))
        succ = [lab[t] for t in tg if t in lab]
        if fall and b.idx + 1 < len(blocks):
            succ.append(b.idx + 1)
        b.succ = list(dict.fromkeys(succ))
    for b in blocks:
        for s_ in b.succ:
            blocks[s_].pred.append(b.idx)
    return blocks


A_PARENS = os.environ.get("OPT_A_PARENS", "1") == "1"
A_NARROW = os.environ.get("OPT_A_NARROW", "1") == "1"
ARGPAREN = os.environ.get("OPT_ARGPAREN", "1") == "1"
BRANCH_FACTS = os.environ.get("OPT_BRANCH_FACTS", "1") == "1"
CSE_SHARE = os.environ.get("OPT_CSE_SHARE", "0") == "1"
CALLRES = os.environ.get("OPT_CALLRES", "argbase")
CSE_EXPR = os.environ.get("OPT_CSE_EXPR", "1") == "1"
MUL2SHIFT = os.environ.get("OPT_MUL2SHIFT", "1") == "1"
INDEX = os.environ.get("OPT_INDEX", "1") == "1"
OPCOPY = os.environ.get("OPT_OPCOPY", "1") == "1"
B_NARROW = os.environ.get("OPT_B_NARROW", "1") == "1"
QUESTION = os.environ.get("OPT_QUESTION", "1") == "1"
B_COMMUTE = os.environ.get("OPT_B_COMMUTE", "1") == "1"
FPAREN_LINE = os.environ.get("OPT_FPAREN_LINE", "user")
CONV_LINES = os.environ.get("OPT_CONV_LINES", "1") == "1"
STMT_LINES = os.environ.get("OPT_STMT_LINES", "0") == "1"
SDSU_PAREN = os.environ.get("OPT_SDSU_PAREN", "1") == "1"
SDSU_PAREN_TYPES = tuple(os.environ.get("OPT_SDSU_PAREN_TYPES", "5004,5008").split(","))
SDSU_PAREN_INTCONV = os.environ.get("OPT_SDSU_PAREN_INTCONV", "1") == "1"
SDSU_PAREN_SKIP = tuple(os.environ.get("OPT_SDSU_PAREN_SKIP", "OPARG").split(","))
SDSU_PAREN_STORE = os.environ.get("OPT_SDSU_PAREN_STORE", "tmp1")
DROPRES = os.environ.get("OPT_DROPRES", "off")
FOLD_LOADS = os.environ.get("OPT_FOLD_LOADS", "1") == "1"
SDSU_ADDR = os.environ.get("OPT_SDSU_ADDR", "1") == "1"
G1_CANON = os.environ.get("OPT_G1_CANON", "1") == "1"
G1_MOVE_ARG = os.environ.get("OPT_G1_MOVE_ARG", "all")
G1_MOVE_ARG = "" if G1_MOVE_ARG == "0" else G1_MOVE_ARG
G1_MOVE_ANY = os.environ.get("OPT_G1_MOVE_ANY", "0")
G1_MOVE_ANY = "" if G1_MOVE_ANY == "0" else G1_MOVE_ANY
SDSU_CONST = os.environ.get("OPT_SDSU_CONST", "OPRET")
SDSU_CONST = "" if SDSU_CONST == "0" else SDSU_CONST
SDSU_MULFOLD = os.environ.get("OPT_SDSU_MULFOLD", "1") == "1"
VIEW_KEEP = os.environ.get("OPT_VIEW_KEEP", "1") == "1"
SDSU_WEB = os.environ.get("OPT_SDSU_WEB", "1") == "1"
SDSU_EH = os.environ.get("OPT_SDSU_EH", "1") == "1"
VIEW_SYM = os.environ.get("OPT_VIEW_SYM", "1") == "1"
VIEW_CONST = os.environ.get("OPT_VIEW_CONST", "1") == "1"
VIEW_FACTS = os.environ.get("OPT_VIEW_FACTS", "1") == "1"
SDSU_VIEW = os.environ.get("OPT_SDSU_VIEW", "narrow")
SDSU_VIEW = "" if SDSU_VIEW == "0" else SDSU_VIEW
SDSU_VIEW_WEB = os.environ.get("OPT_SDSU_VIEW_WEB", "1") == "1"
SDSU_VIEW_INT = os.environ.get("OPT_SDSU_VIEW_INT", "1") == "1"
SDSU_VIEW_FSTORE = os.environ.get("OPT_SDSU_VIEW_FSTORE", "1") == "1"
SDSU_VIEW_CONST = os.environ.get("OPT_SDSU_VIEW_CONST", "1") == "1"
SYM_LOCALS = os.environ.get("OPT_SYM_LOCALS", "0")
SYM_LOCALS = "" if SYM_LOCALS == "0" else SYM_LOCALS
SDSU_FIELD = os.environ.get("OPT_SDSU_FIELD", "1") == "1"
TREE_LOADS = os.environ.get("OPT_TREE_LOADS", "1") == "1"
TREE_LOAD_OPS = tuple(os.environ.get("OPT_TREE_LOAD_OPS", "OPASSIGN,OPADD,OPSUB,OPCMP").split(","))
AM_NEGSUB = os.environ.get("OPT_AM_NEGSUB", "1") == "1"
AM_TYPES = tuple(os.environ.get("OPT_AM_TYPES", "1004,2004").split(","))
AM_MULTI_LEA = os.environ.get("OPT_AM_MULTI_LEA", "1") == "1"
G5_FLOW = os.environ.get("OPT_G5_FLOW", "0") == "1"
AM_COPIES = os.environ.get("OPT_AM_COPIES", "1") == "1"
AM_SCALE = os.environ.get("OPT_AM_SCALE", "1") == "1"
AM_TWOVAR = os.environ.get("OPT_AM_TWOVAR", "1") == "1"
AM_ANYBASE = os.environ.get("OPT_AM_ANYBASE", "1") == "1"
AM_VARDST = os.environ.get("OPT_AM_VARDST", "1") == "1"
ROOT0_LINE = os.environ.get("OPT_ROOT0_LINE", "1") == "1"
CANON_ADDR = os.environ.get("OPT_CANON_ADDR", "1") == "1"
NEG_SUB = os.environ.get("OPT_NEG_SUB", "1") == "1"
INTRIN_PAS = os.environ.get("OPT_INTRIN_PAS", "1") == "1"
SUB_ADD = os.environ.get("OPT_SUB_ADD", "1") == "1"
SUB_ADD_TYPES = tuple(os.environ.get("OPT_SUB_ADD_TYPES", "1004").split(","))
LOAD_SYMW = os.environ.get("OPT_LOAD_SYMW", "1") == "1"
SDSU_FCONST = os.environ.get("OPT_SDSU_FCONST", "1") == "1"
SDSU_REASSOC0 = os.environ.get("OPT_SDSU_REASSOC0", "1")
SDSU_REASSOC0 = "" if SDSU_REASSOC0 == "0" else SDSU_REASSOC0
SDSU_DISTRIB = os.environ.get("OPT_SDSU_DISTRIB", "1") == "1"
CP_ADDR_STORE = os.environ.get("OPT_CP_ADDR_STORE", "1") == "1"
THREAD_PREFIX = os.environ.get("OPT_THREAD_PREFIX", "1") == "1"
COMMUTE_KEY = os.environ.get("OPT_COMMUTE_KEY", "1") == "1"
QUESTION_FOLD = os.environ.get("OPT_QUESTION_FOLD", "1") == "1"
OPEQ_REG = os.environ.get("OPT_OPEQ_REG", "1") == "1"
CONST_FOLD2 = os.environ.get("OPT_CONST_FOLD2", "1") == "1"
CP_VIEW_REG = os.environ.get("OPT_CP_VIEW_REG", "1") == "1"
LCP_PAREN = os.environ.get("OPT_LCP_PAREN", "1") == "1"
LCP_PAREN_MODE = os.environ.get("OPT_LCP_PAREN_MODE", "web")
RCP_ADJ = os.environ.get("OPT_RCP_ADJ", "1") == "1"
LOAD_SYMF = os.environ.get("OPT_LOAD_SYMF", "1") == "1"
SDSU_TREE_OVL = os.environ.get("OPT_SDSU_TREE_OVL", "1") == "1"
G1_ROUNDS = int(os.environ.get("OPT_G1_ROUNDS", "8"))
RDS_LIVE = os.environ.get("OPT_RDS_LIVE", "1") == "1"
RDS_EXT = os.environ.get("OPT_RDS_EXT", "1") == "1"
SDSU_INTRIN_ARG = os.environ.get("OPT_SDSU_INTRIN_ARG", "1") == "1"
RDS_ASSIGN = os.environ.get("OPT_RDS_ASSIGN", "1") == "1"
CP_VIEW_KILL = os.environ.get("OPT_CP_VIEW_KILL", "1") == "1"
CP_VIEW_KILL2 = os.environ.get("OPT_CP_VIEW_KILL2", "1") == "1"
LCP_TAIL = os.environ.get("OPT_LCP_TAIL", "1") == "1"
LCP_CHAIN = os.environ.get("OPT_LCP_CHAIN", "1") == "1"
CP_DST_ADDR = os.environ.get("OPT_CP_DST_ADDR", "1") == "1"
CP_DST_SYM = os.environ.get("OPT_CP_DST_SYM", "1") == "1"
CP_VB = [set()]
G2_RDS = os.environ.get("OPT_G2_RDS", "12")
SDSU_FRESH = os.environ.get("OPT_SDSU_FRESH", "1") == "1"
RCP_CALLPAS = os.environ.get("OPT_RCP_CALLPAS", "1") == "1"
RCP_CALLMEM = os.environ.get("OPT_RCP_CALLMEM", "1") == "1"
RCP_FLAGS = os.environ.get("OPT_RCP_FLAGS", "1") == "1"
SDSU_TREE_KILL = os.environ.get("OPT_SDSU_TREE_KILL", "1")
SDSU_TREE_KILL = "" if SDSU_TREE_KILL == "0" else SDSU_TREE_KILL
G1_AS_ALONE = os.environ.get("OPT_G1_AS_ALONE", "1") == "1"
SDSU_LOAD_APART = os.environ.get("OPT_SDSU_LOAD_APART", "1") == "1"
RCP_ADDR = os.environ.get("OPT_RCP_ADDR", "1") == "1"
RCP_TMP = os.environ.get("OPT_RCP_TMP", "1") == "1"
SDSU_RETYPE = os.environ.get("OPT_SDSU_RETYPE", "1") == "1"
SDSU_FCONST_ASSIGN = os.environ.get("OPT_SDSU_FCONST_ASSIGN", "1") == "1"
CP_SYM_OVERLAP = os.environ.get("OPT_CP_SYM_OVERLAP", "1") == "1"
CP_FIELD_OVERLAP = os.environ.get("OPT_CP_FIELD_OVERLAP", "1") == "1"
CP_FIELD = os.environ.get("OPT_CP_FIELD", "1") == "1"
SDSU_NOPARAM = os.environ.get("OPT_SDSU_NOPARAM", "0") == "1"
B36 = os.environ.get("OPT_B36", "1") == "1"
SDSU_FIELD_PAS = os.environ.get("OPT_SDSU_FIELD_PAS", "1") == "1"
SDSU_FIELD_VAR = os.environ.get("OPT_SDSU_FIELD_VAR", "0") == "1"
SDSU_OPTEXPR = os.environ.get("OPT_SDSU_OPTEXPR", "1") == "1"
SDSU_OPTEXPR_NARROW = os.environ.get("OPT_SDSU_OPTEXPR_NARROW", "1") == "1"
G1_ONLY = os.environ.get("OPT_G1_ONLY", "1") == "1"
CONV0 = os.environ.get("OPT_CONV0", "tuas")
G2_SEEN = [False]
SIM_GROUPS = [set()]
SDSU_PAREN_ALL = os.environ.get("OPT_SDSU_PAREN_ALL", "1") == "1"
LEAF_PARENS = os.environ.get("OPT_LEAF_PARENS", "1") == "1"
CP_ADDR = os.environ.get("OPT_CP_ADDR", "1") == "1"
CALLRES_G2 = os.environ.get("OPT_CALLRES_G2", "all")
FOLD_NEXT = os.environ.get("OPT_FOLD_NEXT", "1") == "1"
LCP_DEFS = os.environ.get("OPT_LCP_DEFS", "0") == "1"
HASH_ROUNDS = int(os.environ.get("OPT_HASH_ROUNDS", "4"))
HASH_PRE_SDSU = os.environ.get("OPT_HASH_PRE_SDSU", "0") == "1"
HASH_DEADCOPY = os.environ.get("OPT_HASH_DEADCOPY", "0")
HASH_DEADCOPY = "" if HASH_DEADCOPY == "0" else HASH_DEADCOPY
HASH_BRANCH = os.environ.get("OPT_HASH_BRANCH", "1") == "1"
HASH_LICM = os.environ.get("OPT_HASH_LICM", "0") == "1"
MEMLIKE = os.environ.get("OPT_MEMLIKE", "addr")
CSE_ALIAS_KILL = os.environ.get("OPT_CSE_ALIAS_KILL", "all")
CSE_ALIAS_KILL = "" if CSE_ALIAS_KILL == "0" else CSE_ALIAS_KILL
G2_REHASH = os.environ.get("OPT_G2_REHASH", "1") == "1"
LOOP_SWEEP = os.environ.get("OPT_LOOP_SWEEP", "1") == "1"
LOOP_IV = os.environ.get("OPT_LOOP_IV", "1") == "1"
LOOP_ICM_VIEW = os.environ.get("OPT_LOOP_ICM_VIEW", "1") == "1"
LOOP_ICM_ALIAS = os.environ.get("OPT_LOOP_ICM_ALIAS", "1") == "1"
LOOP_ICM = os.environ.get("OPT_LOOP_ICM", "1")
LOOP_ICM = "" if LOOP_ICM == "0" else LOOP_ICM
LOOP_SR = os.environ.get("OPT_LOOP_SR", "1") == "1"
LOOP_SR_COUNTED = os.environ.get("OPT_LOOP_SR_COUNTED", "1") == "1"
LOOP_SR_PAIR = os.environ.get("OPT_LOOP_SR_PAIR", "1") == "1"
LOOP_SR_VALUE = os.environ.get("OPT_LOOP_SR_VALUE", "1")
LOOP_SR_VALUE = "" if LOOP_SR_VALUE == "0" else LOOP_SR_VALUE
LOOP_SR_ADDRINIT = os.environ.get("OPT_LOOP_SR_ADDRINIT", "1") == "1"
LOOP_SR_ELIM = os.environ.get("OPT_LOOP_SR_ELIM", "1") == "1"
LOOP_SR_ORDER = os.environ.get("OPT_LOOP_SR_ORDER", "fold")
LOOP_SR_COPY = os.environ.get("OPT_LOOP_SR_COPY", "1") == "1"
LOOP_SR_FWD = os.environ.get("OPT_LOOP_SR_FWD", "1") == "1"
LOOP_SR_VALLINE = os.environ.get("OPT_LOOP_SR_VALLINE", "1") == "1"
HASH_THREAD = os.environ.get("OPT_HASH_THREAD", "1") == "1"
HASH_DCE = os.environ.get("OPT_HASH_DCE", "noload")
HASH_B2 = os.environ.get("OPT_HASH_B2", "1") == "1"
DEFER_RELABEL = os.environ.get("OPT_DEFER_RELABEL", "1") == "1"
LOADCSE = os.environ.get("OPT_LOADCSE", "0") == "1"
FPAREN = os.environ.get("OPT_FPAREN", "1") == "1"
RELABEL = os.environ.get("OPT_RELABEL", "root")
NOPRED_TOP = os.environ.get("OPT_NOPRED_TOP", "1") == "1"
GLOBAL_RE = re.compile(r"^(_g_|_FUN_|\?|__|_\$)")
PURE_OPS = {"OPASSIGN", "OPADD", "OPSUB", "OPMUL", "OPCONVERT", "OPPAREN", "OPCMP", "OPAND", "OPOR", "OPXOR",
            "OPSHL", "OPSHR", "OPSAR", "OPNEG", "OPNOT", "OPDIV", "OPREM", "OPMULHI", "OPQUESTION", "OPLOAD",
            "OPEQ", "OPNE", "OPGT", "OPGE", "OPLT", "OPLE", "lea", "mov", "add", "sub", "shl"}


def is_local(name):
    """a variable of this function (parameter, local, inline temporary), not a global or function; with the
    symbol table also an unnamed local `s<n>` (kind 4 or 5)"""
    if SYM_LOCALS and SYMTAB[0] and re.match(r"^s\d+$", name) and not (SYM_LOCALS != "all" and G2_SEEN[0]):
        d = SYMTAB[0].get(name)
        if not d or d.get("k") not in ("4", "5"):
            return False
        if SYM_LOCALS == "reg":
            try:
                return bool(int(d.get("f", "0").split(".")[0], 16) & 8)
            except ValueError:
                return False
        return True
    return name.startswith("_") and not GLOBAL_RE.match(name)


class Facts:
    """whole-function facts the passes share; recomputed after each pass"""

    def __init__(self, ins):
        live = [x for x in ins if not x.dead]
        self.addr = set()                 # locals whose address is taken (s<i>=& on a source)
        self.defs = defaultdict(list)     # name -> defining instructions (plain destinations)
        self.uses = defaultdict(list)     # name -> instructions reading it (also as a memory base / index)
        for x in live:
            for i, o in enumerate(x.srcs):
                if x.sattr(i) == "&":
                    self.addr.add(leaf(o))
            for o in x.dsts:
                if is_mem(o):
                    for n in names_in(o):
                        self.uses[n].append(x)
                elif not o.startswith("pas"):
                    self.defs[leaf(o)].append(x)
            for i, o in enumerate(x.srcs):
                if x.sattr(i) == "&" or o.startswith("pas"):
                    continue
                for n in names_in(o):
                    self.uses[n].append(x)
                    if VIEW_FACTS and SYMTAB[0]:
                        vb = view_base(n)
                        if vb:
                            self.uses[vb[0]].append(x)   # a view read reads its base [symtab]

    def register_var(self, n):
        """a local the optimizer may treat as a value (not address-taken)"""
        return is_local(n) and n not in self.addr


def side_effect(x, F):
    if x.op not in PURE_OPS:
        return True
    for o in x.dsts:
        if is_mem(o):
            return True
        n = leaf(o)
        if not (is_tmp(o) or F.register_var(n)):
            return True
    return False


def subst_name(x, name, val, val_attr=None):
    """replace every read of `name` in x by the plain operand `val` (a name, keeping each use's type); val_attr
    is the trailer attribute the value carries ('&' for an address, a float constant's text). Returns True if
    anything changed. A memory base is replaced only by a name."""
    ch = False
    for i, o in enumerate(x.srcs):
        if x.sattr(i) == "&":
            continue
        if is_mem(o):
            mp = mem_parts(o)
            if mp and val_attr is None and not CONST_RE.match(val):
                b, ix, sc, d, t = mp
                nb = val + ":" + ty(b) if b and leaf(b) == name else b
                nix = val + ":" + ty(ix) if ix and leaf(ix) == name else ix
                if (nb, nix) != (b, ix):
                    x.srcs[i] = mem_tok(nb, nix, sc, d, t)
                    ch = True
        elif leaf(o) == name:
            x.srcs[i] = val + ":" + ty(o)
            if val_attr is not None:
                x.set_sattr(i, val_attr)
            ch = True
    for i, o in enumerate(x.dsts):
        if is_mem(o) and val_attr is None and not CONST_RE.match(val):
            b, ix, sc, d, t = mem_parts(o)
            nb = val + ":" + ty(b) if b and leaf(b) == name else b
            nix = val + ":" + ty(ix) if ix and leaf(ix) == name else ix
            if (nb, nix) != (b, ix):
                x.dsts[i] = mem_tok(nb, nix, sc, d, t)
                ch = True
    return ch


def reads(x, name):
    for o in x.dsts:
        if is_mem(o) and name in names_in(o):
            return True
    for i, o in enumerate(x.srcs):
        if x.sattr(i) != "&" and name in names_in(o):
            return True
    return False


def writes(x, name):
    return any(not is_mem(o) and leaf(o) == name for o in x.dsts)


# ---------------------------------------------------------------- the model: passes of interval B

def copy_source(x, F):
    """(value, attr) if x is `v = w` that copy propagation may forward: w a register variable, a constant, an
    address (&sym) or a float constant"""
    if x.op != "OPASSIGN" or len(x.dsts) != 1 or len(x.srcs) != 1 or is_mem(x.dsts[0]):
        return None
    v = leaf(x.dsts[0])
    if CP_DST_ADDR and G2_SEEN[0] and is_local(v) and v in F.addr and not re.match(r"^s\d+$", v) and \
            not is_mem(x.srcs[0]) and not x.sattr(0) and F.register_var(leaf(x.srcs[0])) and leaf(x.srcs[0]) != v:
        # a copy into an address-taken local is forwarded too, until a call [M: sym40 00b119f0 `_v_l44 = _t21`
        # read as _t21 at 395 and 401, past stores through _self]
        return leaf(x.srcs[0]), "M"
    if CP_DST_SYM and G2_SEEN[0] and SYMTAB[0] and re.match(r"^s\d+$", v) and not is_mem(x.srcs[0]) and \
            not x.sattr(0) and F.register_var(leaf(x.srcs[0])) and cp_field_dst(v, F):
        # a copy into an unnamed local that is not address-taken (SYM +5 without 0x4) is forwarded like a
        # register variable's [M: sym40b 00785500 `s219 = _t1040` read as _t1040 at 420]
        return leaf(x.srcs[0]), None
    if not (F.register_var(v) or is_tmp(x.dsts[0])):
        return None
    o = x.srcs[0]
    a = x.sattr(0)
    if is_mem(o):
        return None
    w = leaf(o)
    if a == "&":
        return w, "&"
    if w == "fconst":
        return w, a
    if CONST_RE.match(w):
        return w, None
    if F.register_var(w) and w != v:
        return w, None
    if CP_ADDR and is_local(w) and w != v and not F.register_var(w):
        return w, "m"                     # an address-taken local: forwarded until memory may change [M]
    if TMP_RE.match(w) and is_tmp(x.dsts[0]):
        return w, None                    # t1 = t2 (left by folding)
    if CP_FIELD and SYMTAB[0] and w != v and re.match(r"^s\d+$", w) and \
            (SYMTAB[0].get(w) or {}).get("k") in ("4", "5"):
        return w, "m"                     # an unnamed local (frame field, view): forwarded as memory [M]
    return None


def cp_field_dst(v, F):
    """an unnamed local (kind 4/5) that copy propagation may treat as a value: neither it nor its base is
    address-taken (F.addr, SYM +5 0x4) and no symbol is a view of it"""
    d = SYMTAB[0].get(v)
    if not d or d.get("k") not in ("4", "5") or v in F.addr or sym_flag4(v) or v in CP_VB[0]:
        return False
    b = d.get("base")
    return not b or (b not in F.addr and not sym_flag4(b) and b != "?")


def copy_prop(blocks, ins):
    """GoptCopyPropagation: a use of v reads w when every path to it passes `v = w` with neither redefined
    since (available copies, intersection over predecessors)"""
    F = Facts(ins)
    CP_VB[0] = {d.get("base") for d in SYMTAB[0].values() if d.get("base")} if SYMTAB[0] else set()
    copies = {}
    for x in ins:
        if not x.dead:
            c = copy_source(x, F)
            if c:
                copies[id(x)] = (leaf(x.dsts[0]),) + c
    if not copies:
        return False
    allc = set(copies.values())

    def kill(av, x):
        callw = x.op in ("OPCALL", "OPASM") or \
            (x.op == "OPINTRINSIC" and (not INTRIN_PAS or any(o.startswith("pas") for o in x.srcs + x.dsts)))
        memw = callw or any(is_mem(o) for o in x.dsts)
        if callw or (memw and not CP_ADDR_STORE):
            av = {c for c in av if c[2] != "M"}
        if CP_VIEW_REG and memw and SYMTAB[0]:
            # a copy of a view of a parameter or local whose address is not taken survives calls and stores
            # [M: sym40 0074b760 `_t1000 = s8` (s8 a view of _a8) forwarded to lines 179 and 191]
            keep = {c for c in av if c[2] == "m" and re.match(r"^s\d+$", c[1]) and view_base(c[1]) and
                    is_local(view_base(c[1])[0]) and view_base(c[1])[0] not in F.addr}
        else:
            keep = set()
        if CP_ADDR_STORE and memw and not callw:
            # a store through a pointer leaves a copy of a named address-taken local [M: sym40 00b119f0
            # `_t1064 = _a4` forwarded past the stores at 943/947 to 958/975]
            av = {c for c in av if c[2] != "m" or (not re.match(r"^s\d+$", c[1]) and c[1] in F.addr)} | keep
            memw = False
        fieldw = []
        for o in x.dsts:
            if is_mem(o) or o.startswith("pas"):
                continue
            n = leaf(o)
            if not (is_tmp(o) or F.register_var(n)):
                if CP_FIELD_OVERLAP and SYMTAB[0].get(n) and (CP_SYM_OVERLAP or re.match(r"^s\d+$", n)):
                    fieldw.append(n)      # a field write kills only the fields it overlaps (ItfPartialInterf)
                else:
                    memw = True
            av = {c for c in av if c[0] != n and c[1] != n}
            if CP_DST_SYM and SYMTAB[0].get(n):
                av = {c for c in av if not (re.match(r"^s\d+$", c[0]) and SYMTAB[0].get(c[0]) and sym_overlap(c[0], n))}
            if CP_VIEW_KILL and SYMTAB[0]:
                # a write to a variable kills copies of its views (`_t1003 = s6`, s6 a view of _a4, dies at
                # `_a4 = ...`) [C: ItfPartialInterf, same base] [sym40 00b783b0 line 231]
                av = {c for c in av if not (re.match(r"^s\d+$", c[1]) and view_base(c[1]) and
                                            view_base(c[1])[0] == n)}
                if CP_VIEW_KILL2 and view_base(n):
                    av = {c for c in av if c[1] != view_base(n)[0] or c[2] == "&"}
        if memw:
            av = {c for c in av if c[2] != "m"} | (keep & av)
        elif fieldw:
            av = {c for c in av if c[2] != "m" or not any(sym_overlap(c[1], n) for n in fieldw)}
        if id(x) in copies:
            av = av | {copies[id(x)]}
        return av

    IN = {b.idx: set(allc) for b in blocks}
    IN[0] = set()
    OUT = {}
    changed = True
    while changed:
        changed = False
        for b in blocks:
            if b.idx and b.pred:
                new = set(allc)
                for p in b.pred:
                    new &= OUT.get(p, allc)
            elif b.idx:
                new = set(allc) if NOPRED_TOP else set()     # no predecessor: unreachable (or an EH entry)
            else:
                new = set()
            av = new
            for x in b.ins:
                if not x.dead:
                    av = kill(av, x)
            if IN[b.idx] != new or OUT.get(b.idx) != av:
                IN[b.idx], OUT[b.idx] = new, av
                changed = True
    ch = False
    for b in blocks:
        av = IN[b.idx]
        for x in b.ins:
            if x.dead:
                continue
            for v, w, a in sorted(av, key=str):
                if reads(x, v) and subst_name(x, v, w, None if a in ("m", "M") else a):
                    x.rule = x.rule or "copyprop"
                    ch = True
            av = kill(av, x)
    return ch


def liveness(blocks, F):
    """live-in sets of register variables and temps"""
    use_b, def_b = {}, {}
    for b in blocks:
        u, d = set(), set()
        for x in b.ins:
            if x.dead:
                continue
            for n in uses_of(x):
                if n not in d:
                    u.add(n)
            for o in x.dsts:
                if not is_mem(o):
                    d.add(leaf(o))
        use_b[b.idx], def_b[b.idx] = u, d
    LIN = {b.idx: set() for b in blocks}
    changed = True
    while changed:
        changed = False
        for b in reversed(blocks):
            out = set()
            for s_ in b.succ:
                out |= LIN[s_]
            new = use_b[b.idx] | (out - def_b[b.idx])
            if new != LIN[b.idx]:
                LIN[b.idx] = new
                changed = True
    return LIN


def uses_of(x):
    r = []
    for o in x.dsts:
        if is_mem(o):
            r += names_in(o)
    for i, o in enumerate(x.srcs):
        if x.sattr(i) != "&" and not o.startswith("pas"):
            r += names_in(o)
    if VIEW_SYM and SYMTAB[0]:
        r += [vb[0] for vb in (view_base(n) for n in r) if vb]   # reading a view reads its base [symtab]
    return r


def view_parents(ins, F):
    """variables probably read through a narrower overlapping symbol (`(unsigned char)v`, opt.md 14.8): never read
    by their own name, given a narrow integer converted up, in a function that reads never-written narrow
    symbols. Without the symbol table this is a guess [M]"""
    defd = {leaf(o) for x in ins if not x.dead for o in x.dsts if not is_mem(o)}
    if not any(not is_mem(o) and re.match(r"^s\d+$", leaf(o)) and leaf(o) not in defd and ty(o) in NARROW_INT
               for x in ins if not x.dead for o in x.srcs):
        return set()
    out = set()
    for v, ds in F.defs.items():
        if TMP_RE.match(v) or not F.register_var(v) or [u for u in F.uses.get(v, []) if not u.dead]:
            continue
        for x in ds:
            if x.dead or x.op != "OPASSIGN" or is_mem(x.srcs[0]) or not TMP_RE.match(leaf(x.srcs[0])):
                continue
            cs = [z for z in F.defs.get(leaf(x.srcs[0]), []) if not z.dead]
            if cs and cs[0].op == "OPCONVERT" and cs[0].srcs and ty(cs[0].srcs[0]) in NARROW_INT:
                out.add(v)
    return out


NARROW_INT = ("1001", "1002", "2001", "2002")


def dce(blocks, ins):
    """GdfRemoveDeadStores: a definition of a register variable or temp that nothing reads is deleted"""
    F = Facts(ins)
    LIN = liveness(blocks, F)
    ch = False
    keep = view_parents(ins, F) if VIEW_KEEP and not G2_SEEN[0] and not (VIEW_SYM and SYMTAB[0]) else set()
    for b in blocks:
        live = set()
        for s_ in b.succ:
            live |= LIN[s_]
        for x in reversed(b.ins):
            if x.dead:
                continue
            ds = [leaf(o) for o in x.dsts if not is_mem(o) and not o.startswith("pas")]
            if not side_effect(x, F) and ds and not any(d in live or d in keep for d in ds):
                x.dead = True
                x.rule = "dead"
                ch = True
                continue
            for d in ds:
                live.discard(d)
            live |= set(uses_of(x))
    return ch


def is_load_src(o, F):
    """a source that reads memory: a memory operand, a global, a static ('s<n>'), an address-taken local"""
    if is_mem(o):
        return True
    n = leaf(o)
    if SYM_LOCALS and SYMTAB[0] and re.match(r"^s\d+$", n) and is_local(n) and not (SYM_LOCALS != "all" and G2_SEEN[0]):
        return n in F.addr or sym_addr_taken(n, F)
    return bool(GLOBAL_RE.match(n)) or bool(re.match(r"^s\d+$", n)) or (is_local(n) and n in F.addr)


def sym_addr_taken(n, F):
    """an unnamed local is memory when it or the symbol it is a view of has its address taken [symtab]"""
    vb = view_base(n)
    return bool(vb) and vb[0] in F.addr


def frame_field(n, F):
    """an unnamed local `s<n>` (kind 4/5 in the symbol table) whose symbol and equivalence base are not
    address-taken: ItfMovableInRange sees it interfere only with a leaf of the same base whose [offset, size)
    overlaps (ItfPartialInterf 10b71fc1), or with an alias set holding its base (calls, indirect stores), which
    a base whose address is never taken is not in [C]"""
    if not (SDSU_FIELD and SYMTAB[0] and re.match(r"^s\d+$", n)):
        return False
    d = SYMTAB[0].get(n)
    if not d or d.get("k") not in ("4", "5"):
        return False
    b = d.get("base") or n
    return n not in F.addr and b not in F.addr and b != "?"


def sym_range(n):
    d = SYMTAB[0].get(n)
    if not d:
        return None
    try:
        return d.get("base") or n, int(d.get("home", "x")), int(d.get("size", "x"))
    except ValueError:
        return None


def field_aliased(n):
    """a field whose pending definitions an alias-set reference blocks. With SYM +0x36 in the dump (`b36=`):
    its 0x8 bit, the test GoptSingleUseCpropAliasRefIndex makes (10b4dd19) [C]. Without it: the +5 flag byte
    lacks 0x8 (the `_t` variables and register-like `s` symbols have it; frame-aggregate fields have 0x2) [I]"""
    d = SYMTAB[0].get(n) or {}
    if B36 and "b36" in d:
        try:
            return bool(int(d["b36"], 16) & 8)
        except ValueError:
            return True
    try:
        return not (int(d.get("f", "0").split(".")[0], 16) & 8)
    except ValueError:
        return True


def sym_flag4(n):
    """SYM +5's 0x4 flag (the `f=` field's first byte) on the symbol itself, not its equivalence base"""
    for m in (n,):
        d = SYMTAB[0].get(m) if m else None
        if not d:
            continue
        try:
            if int(d.get("f", "0").split(".")[0], 16) & 4:
                return True
        except ValueError:
            return True
    return False


def sym_memlike(n):
    """a symbol a call or an indirect store may change: a view of a global; the symbol or its equivalence base
    with SYM +5 0x4 (address taken, the `f=` field's first byte); or the second byte with 0x4 and without 0x8
    [M: loop-invariant code motion and CSE in the fitted dumps]"""
    d = SYMTAB[0].get(n) if SYMTAB[0] else None
    if not d:
        return False

    def flags(m):
        try:
            fs = (SYMTAB[0].get(m) or {}).get("f", "0.0").split(".")
            return int(fs[0], 16), int(fs[1], 16)
        except (ValueError, IndexError):
            return 0, 0
    b = d.get("base")
    b = b if b and b not in ("?", n) else None
    if b and GLOBAL_RE.match(b):
        return True
    f1, f2 = flags(n)
    if MEMLIKE == "noreg" and not f1 & 8:
        return True
    if f1 & 4 or (b and flags(b)[0] & 4):
        return True
    return MEMLIKE == "f2" and bool(f2 & 4) and not f2 & 8


def pas_ref(z):
    """a tuple that names an alias set (a call, an indirect store or load): GoptSingleUseCpropAliasRefIndex
    blocks the pending definitions of the set's members (10b4dcd0) [C]"""
    return z.op in ("OPCALL", "OPASM") or any(o.startswith("pas") for o in z.dsts + z.srcs) or \
        any(is_mem(o) for o in z.dsts)


def sym_overlap(a, b):
    """two symbols may share storage: the same, one the other's base, or the same base with overlapping homes
    (ItfPartialInterf 10b71fc1) [C]; unknown symbols overlap"""
    if a == b:
        return True
    ra, rb = sym_range(a), sym_range(b)
    if ra is None or rb is None:
        da, db = SYMTAB[0].get(a) or {}, SYMTAB[0].get(b) or {}
        ba, bb = da.get("base") or a, db.get("base") or b
        return not (da and db) or ba == bb or ba == b or bb == a
    if ra[0] == b or rb[0] == a:
        return True
    return ra[0] == rb[0] and ra[1] < rb[1] + rb[2] and rb[1] < ra[1] + ra[2]


def field_kills_between(blk, i, j, n):
    """a write between positions i and j to a symbol overlapping the frame field n (same base, overlapping
    home range; the base itself), or, for a field the alias sets may hold, a call or indirect store"""
    r = sym_range(n)
    al = SDSU_FIELD_PAS and field_aliased(n)
    for z in blk.ins[i + 1:j]:
        if z.dead:
            continue
        if al and pas_ref(z):
            return True
        for o in z.dsts:
            if is_mem(o) or o.startswith("pas"):
                continue
            w = leaf(o)
            if w == n or (r and w == r[0]):
                return True
            q = sym_range(w)
            if q is None:
                continue
            if q[0] == n or (r and q[0] == r[0] and q[1] < r[1] + r[2] and r[1] < q[1] + q[2]):
                return True
    return False


def kills_between(blk, i, j, F, src=None):
    """a call or a store between positions i and j of one block (what may change a loaded value). For a read
    through a pointer (src a memory operand) with a symbol table, a write to a named symbol counts only when
    the symbol can be in an alias set: address-taken, a view of one, or a global (ItfPartialInterf: a leaf
    and an indirect reference interfere through the alias set) [C]"""
    ptr = LOAD_SYMW and src is not None and is_mem(src) and SYMTAB[0]
    for z in blk.ins[i + 1:j]:
        if z.dead:
            continue
        if z.op in ("OPCALL", "OPASM") or (z.op == "OPINTRINSIC" and (not INTRIN_PAS or
                                                                    any(o.startswith("pas") for o in z.srcs + z.dsts))):
            return True               # an intrinsic touches memory only through its alias-set operands [C]
        for o in z.dsts:
            if is_mem(o):
                return True
            if not is_tmp(o) and not o.startswith("pas") and not F.register_var(leaf(o)):
                n = leaf(o)
                if ptr and SYMTAB[0].get(n) and not GLOBAL_RE.match(n) and n not in F.addr and \
                        not sym_addr_taken(n, F):
                    continue
                if ptr and LOAD_SYMF and not G2_SEEN[0] and SYMTAB[0].get(n) and not GLOBAL_RE.match(n) and \
                        not sym_flag4(n):
                    continue
                return True
    return False


def consumer_call(blk, arg):
    """the OPCALL of the block that reads an OPARG's temp"""
    t = leaf(arg.dsts[0]) if arg.dsts else None
    j = blk.ins.index(arg)
    for z in blk.ins[j + 1:]:
        if z.op == "OPCALL" and any(leaf(o) == t for o in z.srcs):
            return z
    return None


def intrin_arg(blk, arg):
    """an OPARG read by an OPINTRINSIC of the block (an intrinsic is no call: its operand reads its load) [M:
    sym40b 00785500 line 318]"""
    t = leaf(arg.dsts[0]) if arg.dsts else None
    j = blk.ins.index(arg)
    for z in blk.ins[j + 1:]:
        if any(leaf(o) == t for o in z.srcs):
            return z.op == "OPINTRINSIC"
    return False


def tree_of(t, F, seen=None):
    """the pure single-use tuples that compute temp t (its definition and, recursively, those of its temp
    operands): what a substitution moves to the use"""
    seen = seen if seen is not None else []
    ds = [z for z in F.defs.get(t, []) if not z.dead]
    if len(ds) != 1:
        return seen
    z = ds[0]
    if z.op not in PURE_OPS or z in seen or any(is_mem(o) for o in z.dsts):
        return seen
    if len([u for u in F.uses.get(t, []) if not u.dead]) != 1:
        return seen
    seen.append(z)
    for o in z.srcs:
        for n in names_in(o):
            if TMP_RE.match(n):
                tree_of(n, F, seen)
    return seen


def sdsu_pairs(blocks, F):
    """(v, definition, its uses): a variable defined once; and (OPT_SDSU_WEB) each definition of a variable
    defined more than once whose value has exactly one use, in its own block, before the next definition, with v
    dead after it: GoptSingleUseCopyProp works on definitions, not names [M: `_t1036 = s134; cmp _t1036, 0`
    twice in 00670370]"""
    out = []
    LIN = None
    for v, ds in list(F.defs.items()):
        if not (F.register_var(v) or TMP_RE.match(v) or
                (SDSU_FIELD_VAR and not G2_SEEN[0] and frame_field(v, F))):
            continue
        if SDSU_NOPARAM and not TMP_RE.match(v) and (SYMTAB[0].get(v) or {}).get("k") == "5":
            continue
        ds = [d for d in ds if not d.dead]
        fv = not TMP_RE.match(v) and not F.register_var(v)
        if len(ds) == 1:
            us = [u for u in F.uses.get(v, []) if not u.dead]
            if fv and not field_def_ok(blocks, ds[0], us, v):
                continue
            out.append((v, ds[0], us))
            continue
        if not SDSU_WEB or len(ds) < 2 or TMP_RE.match(v) or G2_SEEN[0]:
            continue
        if LIN is None:
            LIN = liveness(blocks, F)
        for x in ds:
            if x.op != "OPASSIGN" or x.blk is None:
                continue
            b = blocks[x.blk]
            i = b.ins.index(x)
            us, ended = [], False
            for z in b.ins[i + 1:]:
                if z.dead:
                    continue
                if reads(z, v):
                    us.append(z)
                if writes(z, v):
                    ended = True
                    break
            if not ended and any(v in LIN[s_] for s_ in b.succ):
                continue
            if len(us) == 1:
                if fv and not field_def_ok(blocks, x, us, v):
                    continue
                out.append((v, x, us))
    return out


def field_def_ok(blocks, x, us, v):
    """a frame field's definition stays pending to its use only in one block with no alias-set reference or
    overlapping write between (GoptSingleUseCpropAliasRefIndex / GoptSingleUseCpropDef blocking, 10b4dc05)"""
    if len(us) != 1 or us[0].blk != x.blk or x.blk is None:
        return False
    b = blocks[x.blk]
    i, j = b.ins.index(x), b.ins.index(us[0])
    return i < j and not field_kills_between(b, i, j, v)


def eh_blocked(blocks):
    """opt.md 3 rule 4a [C]: in a function with a C++ EH frame, GoptSingleUseCopyProp leaves a definition alone
    when an EH region can be entered after it or it is inside one. Regions are read from OPNEWSTATE / OPPUSHSTATE
    (state >= 0 opens, `s <- -1` closes). Returns the set of ids of blocked tuples"""
    def opens(z):
        if z.op == "OPPUSHSTATE":
            return True
        return z.op == "OPNEWSTATE" and z.srcs and CONST_RE.match(leaf(z.srcs[0])) and int(leaf(z.srcs[0])) >= 0

    def closes(z):
        return z.op == "OPNEWSTATE" and z.srcs and CONST_RE.match(leaf(z.srcs[0])) and int(leaf(z.srcs[0])) < 0
    if not any(opens(z) for b in blocks for z in b.ins):
        return set()
    byidx = {b.idx: b for b in blocks}
    # blocks from which a region entry is reachable (including the block's own entries)
    has = {b.idx for b in blocks if any(opens(z) for z in b.ins if not z.dead)}
    reach = set(has)
    ch = True
    while ch:
        ch = False
        for b in blocks:
            if b.idx not in reach and any(s_ in reach for s_ in b.succ):
                reach.add(b.idx)
                ch = True
    # may be inside a region at block entry
    inside_in = {b.idx: False for b in blocks}
    ch = True
    out = {}
    while ch:
        ch = False
        for b in blocks:
            st = inside_in[b.idx]
            for z in b.ins:
                if z.dead:
                    continue
                if opens(z):
                    st = True
                elif closes(z):
                    st = False
            out[b.idx] = st
            for s_ in b.succ:
                if st and not inside_in[s_]:
                    inside_in[s_] = True
                    ch = True
    blocked = set()
    for b in blocks:
        st = inside_in[b.idx]
        later = any(s_ in reach for s_ in b.succ)
        for k, z in enumerate(b.ins):
            if z.dead:
                continue
            if opens(z):
                st = True
            elif closes(z):
                st = False
            if st or later or any(opens(w) for w in b.ins[k + 1:] if not w.dead):
                blocked.add(id(z))
    return blocked


NARROW_OPS = ("OPADD", "OPSUB", "OPAND", "OPOR", "OPXOR")


def sdsu_views(blocks, ins, touched):
    """GoptSingleUseCopyProp through an overlapping symbol [M, symtab]: `v = t` where v is read only once, through
    a narrower view s of it at offset 0 (`(unsigned char)v`). The use reads the same view of t instead (a temp
    view, no defining tuple of its own) and v goes. When t is an add/sub/and/or/xor of the full width, the
    operation itself is narrowed to the view's type: 008c44d0 `OPSUB t774:2002 <- s620:2002 t891:2002`"""
    F = Facts(ins)
    ch = False
    reads_view = defaultdict(list)
    for x in ins:
        if x.dead:
            continue
        for k, o in enumerate(x.srcs):
            if not is_mem(o) and x.sattr(k) is None:
                vb = view_base(leaf(o))
                if vb:
                    reads_view[vb[0]].append((x, k, leaf(o), vb))
    LIN = None
    for v, rs in reads_view.items():
        if TMP_RE.match(v) or not F.register_var(v):
            continue
        ds = [z for z in F.defs.get(v, []) if not z.dead]
        cands = []
        if len(rs) == 1 and len(ds) == 1:
            u = rs[0][0]
            if not any(z is not u for z in F.uses.get(v, []) if not z.dead):
                cands.append((ds[0], rs[0]))
        elif SDSU_VIEW_WEB and len(ds) > 1:
            # per definition, as GoptSingleUseCopyProp works on definitions (sdsu_pairs): the value's one read,
            # through the view, in its own block before the next definition, v dead after [M: 00670370 s24]
            if LIN is None:
                LIN = liveness(blocks, F)
            for x in ds:
                if x.blk is None:
                    continue
                b = blocks[x.blk]
                hits, ended = [], False
                for z in b.ins[b.ins.index(x) + 1:]:
                    if z.dead:
                        continue
                    vr = [r for r in rs if r[0] is z]
                    if reads(z, v) or len(vr) > 1:
                        hits.append(None)
                    elif vr:
                        hits.append(vr[0])
                    if writes(z, v):
                        ended = True
                        break
                if len(hits) == 1 and hits[0] is not None and (ended or not any(v in LIN[s_] for s_ in b.succ)):
                    cands.append((x, hits[0]))
        for x, (u, k, sname, (_, boff, size)) in cands:
            if x.dead or u.dead or boff != 0 or F.defs.get(sname):
                continue
            fstore = SDSU_VIEW_FSTORE and x.dsts and ty(x.dsts[0])[:1] == "5" and ty(u.srcs[k])[:1] in "12" and \
                u.op == "OPASSIGN" and len(u.srcs) == 1 and is_mem(u.dsts[0])
            if SDSU_VIEW_INT and not fstore and \
                    not (ty(u.srcs[k])[:1] in "12" and x.dsts and ty(x.dsts[0])[:1] in "12"):
                continue                  # a float view of an integer is not substituted [M: sym40b 00785500]
            if x.op != "OPASSIGN" or len(x.srcs) != 1 or is_mem(x.srcs[0]) or x.sattr(0) is not None or \
                    x.blk != u.blk:
                continue
            blk = blocks[x.blk]
            i, j = blk.ins.index(x), blk.ins.index(u)
            if j < i or any(writes(z, v) or writes(z, sname) for z in blk.ins[i + 1:j] if not z.dead):
                continue
            t = leaf(x.srcs[0])
            if SDSU_VIEW_FSTORE and ty(x.dsts[0])[:1] == "5" and ty(u.srcs[k])[:1] in "12" and \
                    ty(x.dsts[0])[1:] == ty(u.srcs[k])[1:] and u.op == "OPASSIGN" and len(u.srcs) == 1 and \
                    is_mem(u.dsts[0]) and not CONST_RE.match(t):
                # a store of a float's same-size integer view stores the float: the store takes its type
                # [M: 00b78880 line 855, `[p]:1004 = s646` -> `[p]:5004 = _t1229`]
                u.srcs[k] = x.srcs[0]
                u.dsts[0] = u.dsts[0].rsplit(":", 1)[0] + ":" + ty(x.dsts[0])
                u.rule = u.rule or "sdsu-view"
                touched.append(u)
                x.dead = True
                x.rule = "sdsu-view"
                ch = True
                continue
            if SDSU_VIEW_CONST and CONST_RE.match(t):
                # a constant read through the view: the view's bytes of it [M: 0074b760 `_t1019 = 0`, s21]
                u.srcs[k] = str(int(t) & ((1 << (8 * size)) - 1) if size in (1, 2) else int(t)) + ":" + ty(u.srcs[k])
                u.rule = u.rule or "sdsu-view"
                touched.append(u)
                x.dead = True
                x.rule = "sdsu-view"
                ch = True
                continue
            if not TMP_RE.match(t):
                continue
            dd = [z for z in F.defs.get(t, []) if not z.dead]
            if len(dd) != 1 or len([z for z in F.uses.get(t, []) if not z.dead]) != 1:
                continue
            ch |= sdsu_view_subst(x, u, k, t, dd[0], size, touched)
    return ch


RETYPE_OPS = {"OPADD", "OPSUB", "OPMUL", "OPAND", "OPOR", "OPXOR", "OPNEG", "OPNOT"}


def sdsu_retype(t, nt, F, depth=0):
    """a 4-byte integer tree substituted where its value is read with the other signedness (`v:1004 = t`, read
    as `v:2004`): OptExpr retypes the tree to the reader's type, down through add/sub/mul/logic (operands, loads
    and constants too) and a question's two values; under any other operation only the reading operand changes
    [M: 32 OPADD, 11 OPSUB, 3 OPMUL 1004 -> 2004 in SDSU#1, sym40; 005ed750 588, 00670370 153]"""
    ds = [z for z in F.defs.get(t, []) if not z.dead]
    if len(ds) != 1 or len(ds[0].dsts) != 1 or depth > 30:
        return
    d = ds[0]
    ot = ty(d.dsts[0])
    if ot == nt or len(ot) != 4 or len(nt) != 4 or ot[0] not in "12" or nt[0] not in "12" or ot[1:] != nt[1:]:
        return
    if d.op in RETYPE_OPS:
        ks = range(len(d.srcs))
    elif d.op == "OPQUESTION":
        ks = range(1, len(d.srcs))
    else:
        return                            # the reader's operand alone takes the type [M: 00670370 152, OPSHR]
    d.dsts = [leaf(d.dsts[0]) + ":" + nt]
    for k in ks:
        o = d.srcs[k]
        if is_mem(o):
            if ty(o) == ot:
                d.srcs[k] = o.rsplit(":", 1)[0] + ":" + nt
        elif TMP_RE.match(leaf(o)):
            if ty(o) == ot:
                d.srcs[k] = leaf(o) + ":" + nt
                sdsu_retype(leaf(o), nt, F, depth + 1)
        elif ty(o) == ot:
            d.srcs[k] = leaf(o) + ":" + nt


def sdsu_view_subst(x, u, k, t, d, size, touched):
    """sdsu_views' substitution of the tree temp t (defined by d) for the view read u.srcs[k]"""
    tv = new_temp()
    vt = ty(u.srcs[k])
    if SDSU_VIEW == "narrow" and d.op in NARROW_OPS and len(d.dsts) == 1 and ty(d.dsts[0])[0] in "12":
        d.dsts = [tv + ":" + vt]
        nsrcs = []
        for o in d.srcs:
            if not is_mem(o) and CONST_RE.match(leaf(o)):
                nsrcs.append(leaf(o) + ":" + vt)
            else:
                nv = new_temp()
                SYMTAB[0][nv] = {"base": leaf(o), "boff": "0", "size": str(size), "k": "3"}
                nsrcs.append(nv + ":" + vt)
        d.srcs = nsrcs
        d.rule = "sdsu-narrow"
    else:
        SYMTAB[0][tv] = {"base": t, "boff": "0", "size": str(size), "k": "3"}
    u.srcs[k] = tv + ":" + vt
    u.rule = u.rule or "sdsu-view"
    touched.append(u)
    x.dead = True
    x.rule = "sdsu-view"
    return True


def tree_killed(blocks, x, u, t, F):
    """a tree (t's expression) read by u that reads memory, with a tuple between x and u that may write it"""
    blk = blocks[x.blk]
    if x not in blk.ins or u not in blk.ins:
        return False
    i, j = blk.ins.index(x), blk.ins.index(u)
    if j <= i + 1:
        return False
    tree = expr_tree(t, F)
    top = [z for z in F.defs.get(t, []) if not z.dead]

    def writes_mem(z):
        return z.op in ("OPCALL", "OPASM") or (z.op == "OPINTRINSIC" and any(o.startswith("pas") for o in z.srcs + z.dsts))
    if SDSU_TREE_KILL == "1" and any(writes_mem(z) for z in tree + top):
        # a call in the tree may write memory: it does not cross a tuple that reads or writes memory or a
        # variable that is not a register candidate [M: sym40b 00665d30 line 133, sym40 00b29820 line 759]
        for y in blk.ins[i + 1:j]:
            if y.dead:
                continue
            if writes_mem(y) or any(is_mem(o) for o in y.srcs + y.dsts):
                return True
            if any(not is_mem(o) and not CONST_RE.match(leaf(o)) and not is_tmp(o) and
                   not F.register_var(leaf(o)) and not o.startswith("s0") for o in y.srcs + y.dsts):
                return True
    for z in tree:
        for o in z.srcs:
            if is_mem(o) and kills_between(blk, i, j, F, o):
                return True
            n = leaf(o)
            if not is_mem(o) and not CONST_RE.match(n) and not TMP_RE.match(n) and \
                    any(writes(y, n) for y in blk.ins[i + 1:j] if not y.dead):
                return True
            if SDSU_TREE_OVL and not is_mem(o) and SYMTAB[0].get(n) and \
                    any(SYMTAB[0].get(leaf(w)) and sym_overlap(leaf(w), n) for y in blk.ins[i + 1:j]
                        if not y.dead for w in y.dsts if not is_mem(w) and not w.startswith("pas")):
                return True               # ItfPartialInterf: a write to an overlapping field [C 10b71fc1]
    return False


def g1_alone():
    """G1 simulated without G3 after it: SDSU keeps its own lines and line-0 converts. With G3 after it the old
    shortcut gave the moved tree its use's line in G1 (what OptFuncExpr would do); G1_AS_ALONE=1 keeps G1's
    output the same whatever follows and lets the G3 model do its part [M: opt.md 14.16]"""
    return G1_AS_ALONE or "G3" not in SIM_GROUPS[0]


def sdsu(blocks, ins):
    """GoptSingleUseCopyProp: `v = e` with v defined once and read once: the use reads e and the definition goes.
    e a temp: always; the expression's tuples are rebuilt at the use (they take its source line). e a load: when
    nothing between may write memory (same block), and not into the argument of a call that returns a value. A
    load substituted into a memory operand's base stays a separate tuple (`mov t <- [m]`)."""
    F = Facts(ins)
    ch = False
    touched = []
    ehb = eh_blocked(blocks) if SDSU_EH and not G2_SEEN[0] else set()
    for v, x, us in sdsu_pairs(blocks, F):
        if id(x) in ehb and not TMP_RE.match(v) and not (
                x.op == "OPASSIGN" and len(x.srcs) == 1 and not is_mem(x.srcs[0]) and
                not TMP_RE.match(leaf(x.srcs[0]))):
            continue                      # copies of a variable, an address or a constant still go (rule 4a)
        if SDSU_ADDR and len(us) == 1 and not x.dead and x.op == "OPASSIGN" and len(x.srcs) == 1 and \
                x.sattr(0) == "&" and not is_mem(x.srcs[0]):
            u = us[0]
            ks = [k for k, o in enumerate(u.srcs) if not is_mem(o) and leaf(o) == v]
            if len(ks) == 1 and u is not x and not any(is_mem(o) and v in names_in(o) for o in u.srcs + u.dsts):
                k = ks[0]
                u.srcs[k] = leaf(x.srcs[0]) + ":" + ty(u.srcs[k])
                u.set_sattr(k, "&")
                u.rule = u.rule or "sdsu-addr"
                x.dead = True
                x.rule = "sdsu-addr"
                ch = True
            continue
        if SDSU_FCONST and len(us) == 1 and not x.dead and x.op == "OPASSIGN" and len(x.srcs) == 1 and \
                leaf(x.srcs[0]) == "fconst" and not TMP_RE.match(v) and not G2_SEEN[0] and \
                fconst_into_convert(x, us[0], F):
            ch = True
            continue
        if SDSU_FCONST_ASSIGN and len(us) == 1 and not x.dead and x.op == "OPASSIGN" and len(x.srcs) == 1 and \
                leaf(x.srcs[0]) == "fconst" and not TMP_RE.match(v) and not G2_SEEN[0] and \
                us[0].op == "OPASSIGN" and us[0].blk == x.blk:
            # a float constant read once by an assignment (a store or a variable): the assignment takes the
            # constant [M: 00587270 line 189, 00a445a0 line 124; 8 of 9 in sym40]
            u = us[0]
            ks = [k for k, o in enumerate(u.srcs) if not is_mem(o) and leaf(o) == v]
            if len(ks) == 1 and not any(is_mem(o) and v in names_in(o) for o in u.srcs + u.dsts):
                a = x.sattr(0)
                u.srcs[ks[0]] = "fconst:" + ty(u.srcs[ks[0]])
                u.set_sattr(ks[0], a)
                u.rule = u.rule or "sdsu-fconst"
                x.dead = True
                x.rule = "sdsu-fconst"
                ch = True
            continue
        if len(us) != 1 or x.dead or x.op != "OPASSIGN" or len(x.srcs) != 1 or x.sattr(0) is not None:
            continue
        u = us[0]
        if SDSU_FRESH and (u.dead or not reads(u, v)):
            continue                      # the pairs are found once per sweep: a use that an earlier pair of
            #                               this sweep forwarded (`v2 = v1; u(v2)` -> `u(v1)`) is stale
        if u is x or sum(names_in(o).count(v) for o in u.srcs) + \
                sum(names_in(o).count(v) for o in u.dsts if is_mem(o)) != 1:
            continue
        e = x.srcs[0]
        lds = [z for z in F.defs.get(leaf(e), []) if not z.dead] if not is_mem(e) and TMP_RE.match(leaf(e)) else []
        if G1_CANON and len(lds) == 1 and lds[0].op == "OPLOAD" and not G2_SEEN[0]:
            # canonical form: `v = t` with t an OPLOAD: the same conditions as for the load itself [M]
            m = lds[0].srcs[0]
            if u.blk != x.blk:
                continue
            blk = blocks[x.blk]
            i, j = blk.ins.index(x), blk.ins.index(u)
            if j < i or kills_between(blk, i, j, F, m) or \
                    any(writes(z, n) for z in blk.ins[i + 1:j] if not z.dead for n in names_in(m)):
                continue
            if u.op == "OPARG" and not (SDSU_INTRIN_ARG and intrin_arg(blk, u)):
                call = consumer_call(blk, u)
                if call is None or any(not o.startswith("pas") for o in call.dsts):
                    continue
            others = [o for o in u.srcs if not is_mem(o) and leaf(o) != v and
                      any(z.op == "OPLOAD" and not z.dead for z in F.defs.get(leaf(o), []))]
            if G1_MOVE_ARG and len([z for z in F.uses.get(leaf(e), []) if not z.dead]) == 1 and \
                    lds[0].blk == u.blk and (u.op == "OPARG" or G1_MOVE_ARG == "all") and \
                    not any(is_mem(o) for o in u.srcs + u.dsts) and (G1_MOVE_ANY or not others):
                # the load is rebuilt at its use [M]; a use that reads another load too: the tree is moved
                # before the use (SduMoveTreeBefore [C]) and keeps its line [M: 006ed440 line 35]
                relabel = not (G1_MOVE_ANY == "keep" and others)
                blk.ins.remove(lds[0])
                blk.ins.insert(blk.ins.index(u), lds[0])
                if relabel:
                    lds[0].line = u.line
        if TMP_RE.match(v) and not (is_load_src(e, F) or F.register_var(leaf(e))):
            continue
        if SDSU_CONST and not is_mem(e) and CONST_RE.match(leaf(e)) and not TMP_RE.match(v) and \
                (SDSU_CONST == "any" or u.op in SDSU_CONST.split(",")):
            ks = [k for k, o in enumerate(u.srcs) if not is_mem(o) and leaf(o) == v]
            if len(ks) == 1 and not any(is_mem(o) and v in names_in(o) for o in u.srcs + u.dsts):
                u.srcs[ks[0]] = leaf(e) + ":" + ty(u.srcs[ks[0]])
                u.rule = u.rule or "sdsu-const"
                x.dead = True
                x.rule = "sdsu-const"
                ch = True
            continue
        if not (is_tmp(e) or is_load_src(e, F) or F.register_var(leaf(e))):
            continue
        if is_load_src(e, F) or F.register_var(leaf(e)):
            if u.blk != x.blk:
                continue
            blk = blocks[x.blk]
            i, j = blk.ins.index(x), blk.ins.index(u)
            if j < i:
                continue
            if is_load_src(e, F) and not is_mem(e) and frame_field(leaf(e), F):
                if field_kills_between(blk, i, j, leaf(e)):
                    continue
            elif is_load_src(e, F) and kills_between(blk, i, j, F, e):
                continue
            if any(writes(z, n) for z in blk.ins[i + 1:j] if not z.dead for n in names_in(e)):
                continue
            if u.op == "OPARG" and is_load_src(e, F) and not (not is_mem(e) and frame_field(leaf(e), F)) and \
                    not (SDSU_INTRIN_ARG and intrin_arg(blk, u)):
                call = consumer_call(blk, u)
                if call is None or any(not o.startswith("pas") for o in call.dsts):
                    continue              # the call returns a value: the load stays a variable [M]
            if any(is_mem(o) and v in names_in(o) for o in u.srcs + u.dsts):
                if not is_mem(e):
                    subst_name(u, v, leaf(e))
                else:                     # a pointer load feeding a memory base: its own tuple
                    nt = new_temp()
                    x.dsts = [nt + ":1004"]
                    x.op = "mov" if mem_parts(e)[3] == 0 else "OPASSIGN"
                    x.line = u.line
                    x.rule = "sdsu-mov"
                    subst_name(u, v, nt)
                    u.rule = u.rule or "sdsu"
                    touched.append(u)
                    ch = True
                    continue
            else:
                if is_mem(e) and not (DEFER_RELABEL and g1_alone()):
                    for n in names_in(e):
                        if TMP_RE.match(n):
                            for z in tree_of(n, F):
                                z.line = u.line
                if SDSU_PAREN_ALL and paren_use(x, v, u, F) and leaf(e) != "fconst" and not CONST_RE.match(leaf(e)):
                    # the same paren when the value is a load or a variable [M: sub-pass dumps]
                    t_ = ty(x.dsts[0])
                    pt = new_temp() + ":" + t_
                    pz = new_ins("OPPAREN", u.line, [pt], [e], rule="sdsu-paren")
                    pz.blk = u.blk
                    blk.ins.insert(blk.ins.index(u), pz)
                    ins.append(pz)
                    subst_name(u, v, leaf(pt))
                    if "u" in CONV0 and u.op == "OPCONVERT" and g1_alone():
                        u.line = "0"
                    u.rule = u.rule or "sdsu"
                    touched.append(u)
                    x.dead = True
                    x.rule = "sdsu"
                    ch = True
                    continue
                if "u" in CONV0 and u.op == "OPCONVERT" and g1_alone():
                    u.line = "0"
                for k, o in enumerate(u.srcs):
                    if not is_mem(o) and leaf(o) == v:
                        if is_mem(e):
                            b, ix, sc, d, _t = mem_parts(e)
                            u.srcs[k] = mem_tok(b, ix, sc, d, ty(o))
                        else:
                            u.srcs[k] = leaf(e) + ":" + ty(o)
        else:
            eds = [z for z in F.defs.get(leaf(e), []) if not z.dead]
            if len(eds) != 1:
                continue
            if SDSU_TREE_KILL and not G2_SEEN[0] and u.blk == x.blk and tree_killed(blocks, x, u, leaf(e), F):
                continue                  # ItfMovableInRange: the tree's memory reads may not cross a call or
                #                           a store [M: sym40 00c31d50 line 84, `_t1028 = _v_l4` past a call]
            cr = CALLRES_G2 if G2_SEEN[0] else CALLRES
            if eds[0].op == "OPCALL" and not TMP_RE.match(v) and (cr == "all" or (cr in ("arg", "argbase") and u.op == "OPARG")):
                continue                  # a call's result is not moved into another call's argument [M]
            if eds[0].op == "OPCALL" and not TMP_RE.match(v) and cr == "argbase" and addr_use(u, v, F):
                continue                  # nor into an address: `p = f(); p->x` keeps p [M]
            e = strip_float_parens(leaf(e), F) if FPAREN and not SDSU_PAREN else leaf(e)
            if paren_use(x, v, u, F):
                # GoptSingleUseCopyProp: a float variable's value substituted into its use keeps the rounding
                # of the assignment: the use reads OPPAREN(e) (on the use's line) [M: sub-pass dumps]
                pt = new_temp() + ":" + ty(x.dsts[0])
                pz = new_ins("OPPAREN", u.line, [pt], [e + ":" + ty(x.dsts[0])], rule="sdsu-paren")
                lz = [z for z in F.defs.get(e, []) if not z.dead]
                if G1_CANON and len(lz) == 1 and lz[0].op == "OPLOAD" and \
                        len([z for z in F.uses.get(e, []) if not z.dead]) == 1:
                    pz.srcs = [lz[0].srcs[0]] + [o for o in lz[0].srcs[1:]]   # the paren reads the memory [M]
                    lz[0].dead = True
                    lz[0].rule = "sdsu-paren"
                    pz.raw = lz[0].raw
                pz.blk = u.blk
                b_ = blocks[u.blk]
                b_.ins.insert(b_.ins.index(u), pz)
                ins.append(pz)
                F.defs[leaf(pt)].append(pz)
                F.uses[e].append(pz)
                e = leaf(pt)
            if CONV0 and not G2_SEEN[0]:
                # GoptSingleUseCopyProp rebuilds the substituted tree; a rebuilt OPCONVERT has line 0 until
                # OptFuncExpr gives it the statement's line again [M: sub-pass dumps]
                for z in (expr_tree(e, F) if "a" in CONV0 else tree_of(e, F)):
                    if z.op == "OPCONVERT":
                        z.line = "0"
                if "u" in CONV0 and u.op == "OPCONVERT":
                    u.line = "0"
            if DEFER_RELABEL and g1_alone():
                pass                      # inside GlobalOptimize the moved tree keeps its lines [M]
            elif RELABEL == "tree":
                for z in tree_of(e, F):
                    z.line = u.line
            elif RELABEL == "root":
                root = [z for z in F.defs.get(e, []) if not z.dead][0]
                if root.op in PURE_OPS and len([z for z in F.uses.get(e, []) if not z.dead]) == 1:
                    root.line = u.line    # the substituted expression is rebuilt at the use
            if SDSU_RETYPE and not G2_SEEN[0]:
                uts = {ty(o) for o in u.srcs if not is_mem(o) and leaf(o) == v}
                if len(uts) == 1:
                    sdsu_retype(e, uts.pop(), F)
            subst_name(u, v, e)
        u.rule = u.rule or "sdsu"
        touched.append(u)
        x.dead = True
        x.rule = "sdsu"
        ch = True
    if SDSU_VIEW and SYMTAB[0] and not G2_SEEN[0]:
        ch |= sdsu_views(blocks, ins, touched)
    if "s" in CONV0 and not G2_SEEN[0] and g1_alone():
        F = Facts(ins)
        for u in touched:
            if not u.dead:
                stmt_converts0(u, F)
    if SDSU_OPTEXPR and not G2_SEEN[0]:
        sdsu_optexpr(ins, touched, blocks)
    if SDSU_MULFOLD and not G2_SEEN[0]:
        for u in touched:
            for _ in range(4):
                if u.dead:
                    break
                F = Facts(ins)
                before = [(z.op, tuple(z.srcs), z.dead) for z in ins]
                mul_fold(tree_top(u, F) if SDSU_DISTRIB else u, F)
                if before == [(z.op, tuple(z.srcs), z.dead) for z in ins]:
                    break
    if SDSU_REASSOC0 and not G2_SEEN[0]:
        sdsu_reassoc0(ins, touched)
    return ch


def fconst_into_convert(x, u, F):
    """`v = c` (a float constant) read once by `t = conv(v)`, t read once: SDSU substitutes the constant and
    OptExpr folds the convert, so t's reader reads the widened constant [M: 005b4340 line 498]"""
    if u.op != "OPCONVERT" or len(u.dsts) != 1 or not is_tmp(u.dsts[0]) or u.blk != x.blk:
        return False
    t = leaf(u.dsts[0])
    zs = [z for z in F.uses.get(t, []) if not z.dead]
    if len(zs) != 1:
        return False
    z = zs[0]
    ks = [k for k, o in enumerate(z.srcs) if not is_mem(o) and leaf(o) == t]
    if len(ks) != 1 or any(is_mem(o) and t in names_in(o) for o in z.srcs + z.dsts):
        return False
    a = x.sattr(0)
    z.srcs[ks[0]] = "fconst:" + ty(u.dsts[0])
    z.set_sattr(ks[0], a)
    z.rule = z.rule or "sdsu-fconst"
    for y in (x, u):
        y.dead = True
        y.rule = "sdsu-fconst"
    return True


def mul_fold(u, F):
    """the tree GoptSingleUseCopyProp rebuilds is simplified: `x << K` becomes `x * 2^K` when x is itself a
    rebuilt sum or product, `x*a + x` becomes `x*(a+1)` and `(x*a)*b` becomes `x*(a*b)`; the rebuilt tuples get
    line 0 [M: the GoptSingleUseCopyProp#2 dump, ((x<<2)+x)<<2 -> x*20]"""
    def single(t):
        ds = [z for z in F.defs.get(t, []) if not z.dead]
        us = [z for z in F.uses.get(t, []) if not z.dead]
        return ds[0] if len(ds) == 1 and len(us) == 1 else None

    def intk(o):
        return not is_mem(o) and CONST_RE.match(leaf(o)) and ty(o)[0] in "12"
    seen = set()
    work = [u]
    while work:
        z = work.pop()
        if id(z) in seen:
            continue
        seen.add(id(z))
        for o in z.srcs:
            if not is_mem(o) and TMP_RE.match(leaf(o)):
                d = single(leaf(o))
                if d is not None:
                    work.append(d)
        if SDSU_DISTRIB:
            for o in z.srcs + z.dsts:
                if is_mem(o):
                    for n in names_in(o):
                        d = single(n) if TMP_RE.match(n) else None
                        if d is not None:
                            work.append(d)
        if len(z.srcs) != 2 or len(z.dsts) != 1:
            continue
        a, k = z.srcs
        if is_mem(a) or not TMP_RE.match(leaf(a)):
            continue
        d = single(leaf(a))
        if d is None or len(d.srcs) != 2:
            continue
        if z.op == "OPSHL" and intk(k) and d.op in ("OPADD", "OPMUL", "OPSHL") and 0 <= int(leaf(k)) < 31:
            z.op = "OPMUL"
            z.srcs = [a, str(1 << int(leaf(k))) + ":" + ty(k)]
            z.line = "0"
            z.rule = "mulfold"
            k = z.srcs[1]
        x_, m = d.srcs
        if SDSU_DISTRIB and z.op == "OPMUL" and intk(k) and d.op == "OPADD" and intk(m) and not is_mem(x_) and \
                not CONST_RE.match(leaf(x_)):
            # (x + c1) * c2 -> x*c2 + c1*c2 [M: 00587270 line 529, ((x*5) + 322) * 4 -> x*20 + 1288]
            d.op, d.srcs, d.line, d.rule = "OPMUL", [x_, k], "0", "mulfold"
            z.op, z.srcs, z.rule = "OPADD", [a, str(int(leaf(m)) * int(leaf(k))) + ":" + ty(k)], "mulfold"
            seen.discard(id(d))
            work.append(d)
            work.append(z)
            continue
        if SDSU_DISTRIB and z.op == "OPADD" and d.op == "OPADD" and intk(m) and not is_mem(x_) and \
                not CONST_RE.match(leaf(x_)) and not is_mem(k) and not CONST_RE.match(leaf(k)):
            # (x + c) + b -> (x + b) + c, the outer add a new node of line 0 [M: 00587270 line 529]
            d.srcs, d.line, d.rule = [x_, k], z.line, "mulfold"
            z.srcs, z.line, z.rule = [a, m], "0", "mulfold"
            continue
        if d.op == "OPSHL" and intk(m) and 0 <= int(leaf(m)) < 31:
            mk = 1 << int(leaf(m))
        elif d.op == "OPMUL" and intk(m):
            mk = int(leaf(m))
        else:
            continue
        if z.op == "OPADD" and not is_mem(k) and not is_mem(x_) and leaf(k) == leaf(x_):
            z.op, z.srcs, z.line, z.rule = "OPMUL", [x_, str(mk + 1) + ":" + ty(m)], "0", "mulfold"
            d.dead, d.rule = True, "mulfold"
        elif z.op == "OPMUL" and intk(k) and not is_mem(x_):
            z.op, z.srcs, z.line, z.rule = "OPMUL", [x_, str(mk * int(leaf(k))) + ":" + ty(m)], "0", "mulfold"
            d.dead, d.rule = True, "mulfold"


def addr_use(u, v, F):
    """v is read as (part of) a memory address by u, or u computes an address that a memory operand uses"""
    if any(is_mem(o) and v in names_in(o) for o in u.srcs + u.dsts):
        return True
    if u.dsts and not is_mem(u.dsts[0]) and TMP_RE.match(leaf(u.dsts[0])):
        t = leaf(u.dsts[0])
        return any(is_mem(o) and t in names_in(o) for z in F.uses.get(t, []) if not z.dead for o in z.srcs + z.dsts)
    return False


def stmt_converts0(u, F):
    """GoptSingleUseCopyProp rebuilds the whole statement that received a substitution: every OPCONVERT in it
    (from its root down through single-def temps) gets line 0 [M: sub-pass dumps]"""
    r, seen = u, set()
    while r.dsts and TMP_RE.match(leaf(r.dsts[0])) and not is_mem(r.dsts[0]) and id(r) not in seen:
        seen.add(id(r))
        us = [z for z in F.uses.get(leaf(r.dsts[0]), []) if not z.dead]
        if len(us) != 1:
            break
        r = us[0]
    tree = [r]
    for o in r.srcs + [d for d in r.dsts if is_mem(d)]:
        for n in names_in(o):
            if TMP_RE.match(n):
                expr_tree(n, F, tree)
    for z in tree:
        if z.op == "OPCONVERT":
            z.line = "0"


def expr_tree(t, F, seen=None, depth=0):
    """every tuple that computes temp t through single-definition temps, whatever the opcode"""
    seen = seen if seen is not None else []
    ds = [z for z in F.defs.get(t, []) if not z.dead]
    if len(ds) != 1 or ds[0] in seen or depth > 60:
        return seen
    z = ds[0]
    seen.append(z)
    for o in z.srcs:
        for n in names_in(o):
            if TMP_RE.match(n):
                expr_tree(n, F, seen, depth + 1)
    return seen


def paren_use(x, v, u, F=None):
    """GoptSingleUseCopyProp puts OPPAREN round a float value it substitutes (opt.md 14.5)"""
    return SDSU_PAREN and ty(x.dsts[0]) in SDSU_PAREN_TYPES and not TMP_RE.match(v) and \
        u.op not in SDSU_PAREN_SKIP and not (u.op == "OPASSIGN" and paren_assign_skip(u, F)) and \
        not (SDSU_PAREN_INTCONV and u.op == "OPCONVERT" and u.dsts and not ty(u.dsts[0]).startswith("5"))


def paren_assign_skip(u, F=None):
    """10b4f0e2: a use that is an OPASSIGN gets the paren only when its destination is a register or local leaf
    (kind 1 or 2) whose symbol's +0x14 is set; a store to memory never does [C]"""
    d = u.dsts[0]
    if SDSU_PAREN_STORE == "0":
        return True
    if is_mem(d):
        return True
    if SDSU_PAREN_STORE == "var":
        return False
    if SDSU_PAREN_STORE == "single":     # sym+0x14: the symbol's single defining tuple (il_sym.md)
        return F is None or len([z for z in F.defs.get(leaf(d), []) if not z.dead]) != 1
    if SDSU_PAREN_STORE == "user":
        return bool(TMP_RE.match(leaf(d)))
    if SDSU_PAREN_STORE == "tmp":
        return not TMP_RE.match(leaf(d))
    if SDSU_PAREN_STORE == "tmp1":       # SyDef is set for compiler temps with one definition
        return not TMP_RE.match(leaf(d)) or F is None or \
            len([z for z in F.defs.get(leaf(d), []) if not z.dead]) != 1
    return True


def strip_float_parens(t, F):
    """a float value assigned to a variable that is substituted loses its rounding paren: `paren4(e)` -> e [M].
    Returns the temp the use reads."""
    def single_def(n):
        ds = [z for z in F.defs.get(n, []) if not z.dead]
        us = [z for z in F.uses.get(n, []) if not z.dead]
        return ds[0] if len(ds) == 1 and len(us) == 1 else None
    z = single_def(t)
    if z is not None and z.op == "OPPAREN" and ty(z.dsts[0]) == "5004" and is_tmp(z.srcs[0]):
        z.dead = True
        z.rule = "fparen"
        t = leaf(z.srcs[0])
        z = single_def(t)
    return t


NEWTUP = [0]


def new_temp():
    NEWTUP[0] += 1
    return "t%d" % (900000 + NEWTUP[0])


def new_ins(op, line, dsts, srcs, trail="", rule=None):
    NEWTUP[0] += 1
    x = Ins("n%05d" % NEWTUP[0], op, line, "0", dsts, srcs, trail)
    x.new = True
    x.rule = rule
    return x


def float_parens(blocks, ins):
    """OptFuncExpr keeps a narrowed float from being widened back without rounding: a 5004 value made by a
    narrowing OPCONVERT or returned by a call, read by a widening OPCONVERT, goes through `OPPAREN` [M]"""
    F = Facts(ins)
    out = []
    for b in blocks:
        new = []
        for x in b.ins:
            if not x.dead and x.op == "OPCONVERT" and x.dsts and ty(x.dsts[0]) == "5008" and x.srcs and \
                    is_tmp(x.srcs[0]) and ty(x.srcs[0]) == "5004":
                ds = [z for z in F.defs.get(leaf(x.srcs[0]), []) if not z.dead]
                if len(ds) == 1 and (ds[0].op == "OPCALL" or (ds[0].op == "OPCONVERT" and ty(ds[0].dsts[0]) == "5004")):
                    t = new_temp()
                    us = [u for u in F.uses.get(leaf(x.dsts[0]), []) if not u.dead] if is_tmp(x.dsts[0]) else []
                    ln = us[0].line if len(us) == 1 and FPAREN_LINE == "user" else x.line
                    p = new_ins("OPPAREN", ln, [t + ":5004"], [x.srcs[0]], rule="fparen")
                    p.blk = b.idx
                    new.append(p)
                    out.append(p)
                    x.srcs = [t + ":5004"]
            new.append(x)
        b.ins = new
    return out


def statement_lines(blocks, ins, ops=None):
    """OptFuncExpr rebuilds every statement's expression tree: a pure tuple whose temp is read once, in its
    block, belongs to its reader's tree and takes the line of the tree's root [M]"""
    F = Facts(ins)
    memo = {}

    def root_line(x, depth=0):
        if id(x) in memo:
            return memo[id(x)]
        r = x.line
        if depth < 50 and x.op in PURE_OPS and len(x.dsts) == 1 and is_tmp(x.dsts[0]):
            us = [u for u in F.uses.get(leaf(x.dsts[0]), []) if not u.dead]
            ds = [d for d in F.defs.get(leaf(x.dsts[0]), []) if not d.dead]
            if len(us) == 1 and len(ds) == 1 and us[0].blk == x.blk and us[0] is not x:
                r = root_line(us[0], depth + 1)
        memo[id(x)] = r
        return r

    def tree_line(x, depth=0):
        """a line-0 root (a converted value read more than once) takes the first line in its operand tree"""
        for o in x.srcs:
            for n in names_in(o):
                if TMP_RE.match(n) and depth < 50:
                    ds = [d for d in F.defs.get(n, []) if not d.dead]
                    if len(ds) == 1 and ds[0].blk == x.blk:
                        if ds[0].line != "0":
                            return ds[0].line
                        r = tree_line(ds[0], depth + 1)
                        if r != "0":
                            return r
        return "0"

    def root_of(x, depth=0):
        if depth < 50 and x.op in PURE_OPS and len(x.dsts) == 1 and is_tmp(x.dsts[0]):
            us = [u for u in F.uses.get(leaf(x.dsts[0]), []) if not u.dead]
            ds = [d for d in F.defs.get(leaf(x.dsts[0]), []) if not d.dead]
            if len(us) == 1 and len(ds) == 1 and us[0].blk == x.blk and us[0] is not x:
                return root_of(us[0], depth + 1)
        return x

    new = {}
    for x in ins:
        if not x.dead and (ops is None or x.op in ops):
            r = root_line(x)
            if r == "0" and ROOT0_LINE:
                r = tree_line(root_of(x))
            new[id(x)] = r
    for x in ins:
        if id(x) in new:
            x.line = new[id(x)]


def call_pas_touch(z):
    """GoptSingleUseCopyPropLegal (10b4f6e0) expands a source defined by a call (tuple kind 0xf) to the call
    itself, so forwarding a call's result checks the tuples it crosses against the call's alias set [C]: memory,
    calls, and named variables other than the reader's `_t` temps (user locals, parameters, views, globals) [M]"""
    if z.op in ("OPCALL", "OPINTRINSIC", "OPASM"):
        return True
    for o in z.srcs + z.dsts:
        if is_mem(o):
            return True
        for n in names_in(o):
            if not (re.match(r"^_t\d+$", n) or re.match(r"^t\d+$", n) or re.match(r"^-?\d", n)):
                return True
    return False


def reverse_copy_prop(blocks, ins):
    """GoptReverseCopyProp: `v1 = e; ..; v2 = v1` with v1 defined and read only there, in one block, and v2
    neither read nor written in between: the first tuple computes v2 (on the copy's line), the copy goes"""
    F = Facts(ins)
    ch = False
    LIVE = None
    for b in blocks:
        for j, x2 in enumerate(b.ins):
            if x2.dead or x2.op != "OPASSIGN" or len(x2.srcs) != 1 or len(x2.dsts) != 1 or x2.sattr(0):
                continue
            if is_mem(x2.dsts[0]) or is_mem(x2.srcs[0]):
                continue
            v2, v1 = leaf(x2.dsts[0]), leaf(x2.srcs[0])
            tmp2 = RCP_TMP and TMP_RE.match(v2) and F.register_var(v1)
            addr2 = RCP_ADDR and F.register_var(v1) and is_local(v2) and v2 in F.addr
            if not (tmp2 or addr2 or (F.register_var(v1) and F.register_var(v2))) or v1 == v2:
                continue
            ds = [z for z in F.defs.get(v1, []) if not z.dead]
            us = [z for z in F.uses.get(v1, []) if not z.dead]
            if RCP_ADJ and RDS_LIVE and not tmp2 and (len(ds) != 1 or len(us) != 1):
                # GdfInstrLiveDead (10b36da0): the copy's previous tuple defines X and X is dead after the
                # copy; X may have other definitions and uses elsewhere [C]
                prev = [z for z in b.ins[:j] if not z.dead]
                if not prev or len(prev[-1].dsts) != 1 or is_mem(prev[-1].dsts[0]) or \
                        leaf(prev[-1].dsts[0]) != v1 or prev[-1].op == "OPCALL":
                    continue
                if LIVE is None:
                    LIVE = liveness(blocks, F)
                dead_after = None
                for z in b.ins[j + 1:]:
                    if z.dead:
                        continue
                    if reads(z, v1):
                        dead_after = False
                        break
                    if writes(z, v1):
                        dead_after = True
                        break
                if dead_after is None:
                    dead_after = not any(v1 in LIVE[s_] for s_ in b.succ)
                if not dead_after:
                    continue
                ds = [prev[-1]]
            elif len(ds) != 1 or len(us) != 1 or us[0] is not x2 or ds[0].blk != b.idx:
                continue
            x1 = ds[0]
            i = b.ins.index(x1)
            if i > j or len(x1.dsts) != 1:
                continue
            t1, t2 = ty(x1.dsts[0]), ty(x2.dsts[0])
            if t1 != t2 and not (tmp2 and len(t1) == 4 and t1[1:] == t2[1:] and t1[0] in "12" and t2[0] in "12"):
                continue
            if any(reads(z, v2) or writes(z, v2) for z in b.ins[i + 1:j] if not z.dead):
                continue
            if addr2 and any(z.op in ("OPCALL", "OPINTRINSIC") or any(is_mem(o) for o in z.srcs + z.dsts)
                             for z in b.ins[i + 1:j] if not z.dead):
                continue                  # an address-taken target: nothing between may reach memory [M]
            if RCP_ADJ and not tmp2 and (any(not z.dead for z in b.ins[i + 1:j]) or
                                         (RDS_ASSIGN and x1.op != "OPASSIGN")):
                continue                  # GdfInstrLiveDead (10b36da0, in GdfRemoveDeadStores after RCP) merges a
                #                           copy only into the tuple right before it [C]; GoptReverseCopyProp
                #                           queues only kind-3 symbols (GoptCanonicalize 10b4b507), not `_t` vars
            if RCP_CALLMEM and len(x1.srcs) == 1 and not is_mem(x1.srcs[0]) and \
                    any(z.op == "OPCALL" for z in F.defs.get(leaf(x1.srcs[0]), [])) and \
                    any(not z.dead and (not RCP_CALLPAS or call_pas_touch(z)) for z in b.ins[i + 1:j]):
                continue                  # a call's result copied over a tuple that touches the call's alias
                #                           set stays a copy (opt.md 14.18)
            if RCP_FLAGS and SYMTAB[0] and any(not z.dead for z in b.ins[i + 1:j]):
                fl = (SYMTAB[0].get(v2) or {}).get("f", "")
                if fl and fl.split(".")[:2] != ["8", "2"]:
                    continue              # GoptReferencedInFlow on the copy's target over def..copy [C 10b4d177];
                    #                       a target that is not a plain register candidate (SYM +4 flags other
                    #                       than 0x208) interferes with the tuples between [M]
            if any(n == v2 for o in x1.srcs for n in names_in(o)):
                continue
            if any(writes(z, n) for z in b.ins[i + 1:j] if not z.dead for o in x1.srcs for n in names_in(o)):
                continue
            if tmp2:
                # the copy into an expression temp (GoptCanonicalize's switch selector `t70:2004 = v`): the
                # definition computes the temp with its own type and keeps its line [M: 0090e6a0 line 47]
                x1.dsts = [v2 + ":" + t1]
            else:
                x1.dsts = [x2.dsts[0]]
                x1.line = x2.line
            x1.rule = "revcopy"
            x2.dead = True
            x2.rule = "revcopy"
            ch = True
    return ch


def rds_value_sym(n, F, VB):
    """a variable GdfInstrLiveDead may rename a definition away from: a register variable, or with the symbol
    table an unnamed local (kind 4/5) whose address is not taken (SYM +5 0x4) that is no view and has none"""
    if TMP_RE.match(n) or CONST_RE.match(n) or GLOBAL_RE.match(n):
        return False
    if F.register_var(n):
        return n not in VB
    if not (RDS_EXT and SYMTAB[0] and re.match(r"^s\d+$", n)):
        return False
    d = SYMTAB[0].get(n)
    if not d or d.get("k") not in ("4", "5") or d.get("base") or n in VB or n in F.addr:
        return False
    return not sym_flag4(n)


def rds_merge(blocks, ins):
    """GdfRemoveDeadStores' GdfInstrLiveDead (10b36da0), the cases reverse_copy_prop leaves: walking a block
    backwards, a copy `Y = X` whose previous tuple defines X, with X dead after the copy, renames that tuple's
    destination to Y and goes. Y may be a store (`[m] = X`) or an unnamed local; X an unnamed local [C: sym40b
    00785500 lines 314 to 319, `s14 = t64; _t1009 = s14; s15 = _t1009; [m] = s15` -> `[m] = t64`]"""
    F = Facts(ins)
    VB = {d.get("base") for d in SYMTAB[0].values() if d.get("base")} if SYMTAB[0] else set()
    LIVE = None
    ch = False
    for b in blocks:
        j = len(b.ins) - 1
        while j > 0:
            x2 = b.ins[j]
            j -= 1
            if x2.dead or x2.op != "OPASSIGN" or len(x2.srcs) != 1 or len(x2.dsts) != 1 or x2.sattr(0) or \
                    is_mem(x2.srcs[0]):
                continue
            v1, y = leaf(x2.srcs[0]), x2.dsts[0]
            ymem = is_mem(y)
            if not rds_value_sym(v1, F, VB):
                continue
            if ymem:
                if v1 in names_in(y):
                    continue
            elif not (rds_value_sym(leaf(y), F, VB) or F.register_var(leaf(y))) or leaf(y) == v1:
                continue
            if not ymem and not (re.match(r"^s\d+$", v1) or re.match(r"^s\d+$", leaf(y))):
                continue                  # register variables on both sides: reverse_copy_prop's case
            k = b.ins.index(x2)
            prev = [z for z in b.ins[:k] if not z.dead]
            if not prev:
                continue
            x1 = prev[-1]
            if len(x1.dsts) != 1 or is_mem(x1.dsts[0]) or leaf(x1.dsts[0]) != v1 or x1.op in ("OPCALL", "OPASM") or \
                    ty(x1.dsts[0]) != ty(y) or (RDS_ASSIGN and x1.op != "OPASSIGN"):
                continue
            if ymem and any(n in names_in(y) for o in x1.dsts for n in [leaf(o)]):
                continue
            if LIVE is None:
                LIVE = liveness(blocks, F)
            dead_after = None
            for z in b.ins[k + 1:]:
                if z.dead:
                    continue
                if reads(z, v1):
                    dead_after = False
                    break
                if writes(z, v1):
                    dead_after = True
                    break
            if dead_after is None:
                dead_after = not any(v1 in LIVE[s_] for s_ in b.succ)
            if not dead_after:
                continue
            x1.dsts = [y]
            x1.line = x2.line
            x1.rule = "rds"
            x2.dead = True
            x2.rule = "rds"
            F = Facts(ins)
            LIVE = None
            ch = True
            j = b.ins.index(x1)
    return ch


def fold(ins):
    """OptFuncExpr / GoptSimpleConstantFold on one tuple: x+0, x-0, x*1, x|0 -> x (a copy); a float constant
    converted to another float type is that constant"""
    ch = False
    qfold = {}
    if QUESTION_FOLD:
        for x in ins:
            if not x.dead and x.op == "OPCMP" and len(x.srcs) == 2 and x.dsts and is_const(x.srcs[0]) and \
                    is_const(x.srcs[1]) and not x.sattr(0) and not x.sattr(1):
                qfold[leaf(x.dsts[0])] = (int(leaf(x.srcs[0])), int(leaf(x.srcs[1])))
    for x in ins:
        if not x.dead and x.op == "OPCONVERT" and len(x.srcs) == 1 and leaf(x.srcs[0]) == "fconst" and \
                ty(x.dsts[0])[:1] == "5":
            x.op = "OPASSIGN"
            x.srcs = ["fconst:" + ty(x.dsts[0])]
            x.rule = "fold"
            ch = True
            continue
        if QUESTION_FOLD and not x.dead and x.op == "OPQUESTION" and len(x.srcs) == 3 and \
                is_const(x.srcs[1]) and is_const(x.srcs[2]) and qfold.get(leaf(x.srcs[0])) is not None:
            # `(c1 cc c2) ? a : b` with constant operands is a or b [M: sym40 00b783b0 lines 133/175, `ret 0`]
            m = re.search(r"cc=(\w+)", x.trail)
            c = qfold[leaf(x.srcs[0])]
            if m and m.group(1) in CC_EVAL:
                x.srcs = [x.srcs[1] if CC_EVAL[m.group(1)](*c) else x.srcs[2]]
                x.op = "OPASSIGN"
                x.trail = ""
                x.rule = "fold"
                ch = True
                continue
        if x.dead or len(x.srcs) != 2 or len(x.dsts) != 1:
            continue
        a, b = x.srcs
        if CONST_FOLD2 and is_const(a) and is_const(b) and not x.sattr(0) and not x.sattr(1) and \
                ty(x.dsts[0])[:1] in "12" and x.op in ("OPADD", "OPSUB", "OPMUL", "OPAND", "OPOR", "OPXOR"):
            va, vb = int(leaf(a)), int(leaf(b))
            r = {"OPADD": va + vb, "OPSUB": va - vb, "OPMUL": va * vb, "OPAND": va & vb, "OPOR": va | vb,
                 "OPXOR": va ^ vb}[x.op]
            r &= 0xffffffff
            if r >= 0x80000000:
                r -= 0x100000000
            x.op = "OPASSIGN"
            x.srcs = [str(r) + ":" + ty(x.dsts[0])]
            x.rule = "fold"
            ch = True
            continue
        if x.op in ("OPADD", "OPSUB", "OPOR", "OPXOR", "OPSHL", "OPSHR") and is_const(b) and leaf(b) == "0" \
                and not x.sattr(1):
            keep = a
        elif x.op == "OPMUL" and is_const(b) and leaf(b) == "1":
            keep = a
        else:
            continue
        x.op = "OPASSIGN"
        x.srcs = [keep]
        x.rule = "fold"
        ch = True
    return ch


def is_reg(o, F):
    """a register value: a temp or a register variable"""
    return not is_mem(o) and (is_tmp(o) or F.register_var(leaf(o)))


def addr_key(x, F, am=False):
    """the address expression `b + K` / `b - K` of a tuple (b a register value, K a constant), as (b, K). For
    AddrModes (am) the destination may be a variable and b any non-memory operand: by then every symbol that is
    not an expression temp is a variable leaf (isel.md A0) [C]"""
    if x.dead or x.op not in ("OPADD", "OPSUB") or len(x.srcs) != 2 or len(x.dsts) != 1 or \
            is_mem(x.dsts[0]) or not (is_tmp(x.dsts[0]) or (am and AM_VARDST and not is_const(x.dsts[0]))):
        return None
    a, b = x.srcs
    if x.sattr(0) or x.sattr(1):
        return None
    if am and AM_ANYBASE and not is_mem(a) and not is_const(a) and leaf(a) != "fconst" and is_const(b) and \
            ty(x.dsts[0]) in AM_TYPES:
        k = int(leaf(b))
        return leaf(a), (k if x.op == "OPADD" else -k)
    if is_reg(a, F) and is_const(b) and ty(x.dsts[0]) == "1004":
        k = int(leaf(b))
        return leaf(a), (k if x.op == "OPADD" else -k)
    return None


def expr_key(x, F):
    """an index computation: `i * s` (s 2, 4 or 8) or `b + t` of two register values, as a key"""
    if x.dead or len(x.srcs) != 2 or len(x.dsts) != 1 or not is_tmp(x.dsts[0]) or x.sattr(0) or x.sattr(1) or \
            ty(x.dsts[0]) != "1004":
        return None
    a, b = x.srcs
    if x.op == "OPMUL" and is_reg(a, F) and is_const(b) and int(leaf(b)) in (2, 4, 8):
        return ("*", leaf(a), int(leaf(b)))
    if x.op == "OPADD" and is_reg(a, F) and is_reg(b, F):
        return ("+",) + tuple(sorted((leaf(a), leaf(b))))
    return None


def key_names(k):
    if k[0] == "*":
        return (k[1],)
    if k[0] == "+":
        return k[1:]
    return (k[0],)


def rename_uses(ins, old, new):
    for z in ins:
        if not z.dead and reads(z, old):
            subst_name(z, old, new)


def cse_addr(blocks, ins):
    """HshBuildTable + GoptCommonSubExpression for address arithmetic: `t2 = b + K` where `b + K` is available
    (computed on every path, b not redefined since) is deleted and t2's readers read the earlier temp. Computed
    on several paths, the computations share one temp (it has several definitions). Addresses are never
    killed by memory writes."""
    F = Facts(ins)
    keys = {id(x): addr_key(x, F) or (expr_key(x, F) if CSE_EXPR else None) for x in ins}

    def step(av, x):
        for o in x.dsts:
            if not is_mem(o) and not o.startswith("pas"):
                n = leaf(o)
                av = {k: t for k, t in av.items() if n not in key_names(k) and n not in t}
        k = keys[id(x)]
        if k and k not in av:
            av = dict(av)
            av[k] = frozenset([leaf(x.dsts[0])])
        return av

    TOP = None
    IN = {b.idx: TOP for b in blocks}
    OUT = {b.idx: TOP for b in blocks}
    changed = True
    while changed:
        changed = False
        for b in blocks:
            if b.idx and b.pred:
                ps = [OUT[p] for p in b.pred if OUT[p] is not TOP]
                if not ps:
                    continue
                new = dict(ps[0])
                for q in ps[1:]:
                    new = {k: t | q[k] for k, t in new.items() if k in q}
            else:
                new = {}
            av = new
            for x in b.ins:
                if not x.dead:
                    av = step(av, x)
            if IN[b.idx] != new or OUT[b.idx] != av:
                IN[b.idx], OUT[b.idx] = new, av
                changed = True
    ch = False
    hit = {}
    for b in blocks:
        av = IN[b.idx] or {}
        for x in b.ins:
            if x.dead:
                continue
            k = keys[id(x)]
            if k and k in av and leaf(x.dsts[0]) not in av[k]:
                ts = sorted(av[k])
                r = ts[0]
                for t in ts[1:]:
                    for z in ins:
                        if not z.dead:
                            if reads(z, t):
                                subst_name(z, t, r)
                            z.dsts = [r + ":" + ty(o) if not is_mem(o) and leaf(o) == t else o for o in z.dsts]
                x.dead = True
                x.rule = "cse"
                rename_uses(ins, leaf(x.dsts[0]), r)
                hit[k] = r
                ch = True
                av = {kk: (frozenset([r]) if tt & set(ts) else tt) for kk, tt in av.items()}
                continue
            av = step(av, x)
    if CSE_SHARE:                         # one hash temp per expression that was found redundant somewhere:
        for x in ins:                     # every other computation of it writes that temp too [I]
            k = keys[id(x)]
            if not x.dead and k in hit and leaf(x.dsts[0]) != hit[k]:
                old = leaf(x.dsts[0])
                if len([z for z in F.defs.get(old, []) if not z.dead]) != 1:
                    continue
                rename_uses(ins, old, hit[k])
                x.dsts = [hit[k] + ":" + ty(x.dsts[0])]
    return ch


def two_address(blocks, ins):
    """`t = v + K; v = t` (t read only by the copy back): one tuple `add v <- v K` (`sub` for OPSUB) on the
    add's line [M]"""
    F = Facts(ins)
    for b in blocks:
        live = [z for z in b.ins if not z.dead]
        for i, x in enumerate(live[:-1]):
            y = live[i + 1]
            if x.op not in ("OPADD", "OPSUB") or len(x.srcs) != 2 or not x.dsts or not is_tmp(x.dsts[0]):
                continue
            if y.op != "OPASSIGN" or len(y.srcs) != 1 or leaf(y.srcs[0]) != leaf(x.dsts[0]) or is_mem(y.dsts[0]):
                continue
            v = leaf(y.dsts[0])
            if leaf(x.srcs[0]) != v or not F.register_var(v) or x.sattr(0) or x.sattr(1):
                continue
            if len([u for u in F.uses.get(leaf(x.dsts[0]), []) if not u.dead]) != 1:
                continue
            x.op = "add" if x.op == "OPADD" else "sub"
            x.dsts = [y.dsts[0]]
            x.rule = "add"
            y.dead = True
            y.rule = "add"


OPEQ_OPS = {"OPADD", "OPSUB", "OPAND", "OPOR", "OPXOR", "OPSHL", "OPSHR", "OPSAR"}


def same_mem(a, b):
    pa, pb = mem_parts(a), mem_parts(b)
    if not pa or not pb:
        return False
    return (leaf(pa[0]) if pa[0] else None, leaf(pa[1]) if pa[1] else None, pa[2], pa[3]) == \
        (leaf(pb[0]) if pb[0] else None, leaf(pb[1]) if pb[1] else None, pb[2], pb[3]) and pa[4] == pb[4]


def opeq(blocks, ins):
    """Opeq (loadcse.md 3): `t = [m] op y; [m] = t` with the op the tuple just before the store, op one of
    add/sub (memory on the left for sub)/and/or/xor/shifts (left), t read only by the store: one tuple
    `op [m] <- [m] y` on the store's line"""
    F = Facts(ins)
    for b in blocks:
        live = [z for z in b.ins if not z.dead]
        for i, st in enumerate(live[1:], 1):
            if OPEQ_REG and st.op == "OPASSIGN" and len(st.dsts) == 1 and len(st.srcs) == 1 and \
                    not is_mem(st.dsts[0]) and not is_tmp(st.dsts[0]) and F.register_var(leaf(st.dsts[0])) and \
                    st.sattr(0) is None:
                # `t = v op y; v = t` -> `v = v op y` [M: sym40b 01156800 line 44, `_t1008 |= 4`, at SizeOpt]
                x = live[i - 1]
                v = leaf(st.dsts[0])
                if x.op in OPEQ_OPS and len(x.srcs) == 2 and x.dsts and is_tmp(x.dsts[0]) and \
                        leaf(st.srcs[0]) == leaf(x.dsts[0]) and not is_mem(x.srcs[0]) and leaf(x.srcs[0]) == v and \
                        ty(x.dsts[0]) == ty(st.dsts[0]) and \
                        len([u for u in F.uses.get(leaf(x.dsts[0]), []) if not u.dead]) == 1:
                    x.dsts = [st.dsts[0]]
                    x.line = st.line
                    x.rule = "opeq"
                    st.dead = True
                    st.rule = "opeq"
                continue
            if st.op != "OPASSIGN" or len(st.dsts) != 1 or not is_mem(st.dsts[0]) or len(st.srcs) != 1:
                continue
            x = live[i - 1]
            if x.op not in OPEQ_OPS or not x.dsts or not is_tmp(x.dsts[0]) or leaf(st.srcs[0]) != leaf(x.dsts[0]):
                continue
            if len([u for u in F.uses.get(leaf(x.dsts[0]), []) if not u.dead]) != 1 or len(x.srcs) != 2:
                continue
            m = st.dsts[0]
            pos = [k for k, o in enumerate(x.srcs) if is_mem(o) and same_mem(o, m)]
            if not pos or (x.op in ("OPSUB", "OPSHL", "OPSHR", "OPSAR") and pos[0] != 0):
                continue
            other = x.srcs[1 - pos[0]]
            x.dsts = [m]
            x.srcs = [m, other]
            if x.sattr(1 - pos[0]) is not None and pos[0] == 0:
                pass
            x.line = st.line
            x.rule = "opeq"
            st.dead = True
            st.rule = "opeq"


def size_class(t):
    """TyCompatible: signed and unsigned of one size are one value; floats are their own"""
    return ("f" if t[:1] == "5" else "i") + t[1:]


def type_size(t):
    try:
        return int(t[1:]) if t[1:].isdigit() else 4
    except ValueError:
        return 4


def load_key(o, addr):
    """the location a memory operand reads: (base, index, scale, displacement, size class), an address temp
    `t = b + K` resolved to b with K added"""
    mp = mem_parts(o)
    if not mp or not mp[0]:
        return None
    b, ix, sc, d, t = mp
    bn = leaf(b)
    if bn in addr:
        bn, k = addr[bn]
        d += k
    return bn, leaf(ix) if ix else None, sc, d, size_class(t)


def kills(key, x, F, addr):
    """may tuple x change the value at `key` (opt.md 5: calls; stores through another base, or at an
    overlapping offset of the same one, or with an index; a redefinition of the base or index)"""
    if x.op in ("OPCALL", "OPINTRINSIC", "OPASM", "OPMBASSIGN"):
        return True
    bn, ix, sc, d, t = key
    for o in x.dsts:
        if o.startswith("pas"):
            continue
        if is_mem(o):
            k2 = load_key(o, addr)
            if k2 is None:
                return True
            if k2[0] != bn or k2[1] or ix:
                return True
            if k2[3] < d + type_size(t) and d < k2[3] + type_size(k2[4]):
                return True
            continue
        n = leaf(o)
        if n == bn or n == ix:
            return True
        if not (is_tmp(o) or F.register_var(n)):
            return True                   # a global, static or address-taken local
    return False


def cse_loads(blocks, ins):
    """GoptCommonSubExpression for memory reads (loadcse.md 2): a read of a location whose value is available
    (read on every path, nothing in between may have written it) reads the first read's hash temp. The first
    read becomes `tH = [m]` (a variable it defined is then `v = tH`); a later read is replaced by tH."""
    F = Facts(ins)
    addr = {}
    for x in ins:
        k = addr_key(x, F)
        if k and len([z for z in F.defs.get(leaf(x.dsts[0]), []) if not z.dead]) == 1:
            addr[leaf(x.dsts[0])] = k
    occ = []                              # (ins, operand index) of every memory read

    def reads_of(x):
        if x.dead or x.op in ("lea", "OPMBASSIGN", "OPCALL", "OPARG") or x.raw is True:
            return []
        r = []
        for i, o in enumerate(x.srcs):
            if is_mem(o) and x.sattr(i) != "&" and "volatile" not in x.trail:
                k = load_key(o, addr)
                if k:
                    r.append((i, k))
        return r

    TOP = None
    IN = {b.idx: TOP for b in blocks}
    OUT = {b.idx: TOP for b in blocks}

    def step(av, x):
        av = {k: v for k, v in av.items() if not kills(k, x, F, addr)}
        for i, k in reads_of(x):
            if k not in av:
                av[k] = (id(x), i)
        return av

    changed = True
    while changed:
        changed = False
        for b in blocks:
            if b.idx and b.pred:
                ps = [OUT[p] for p in b.pred if OUT[p] is not TOP]
                if not ps:
                    continue
                new = dict(ps[0])
                for q in ps[1:]:
                    new = {k: v for k, v in new.items() if q.get(k) == v}
            else:
                new = {}
            av = new
            for x in b.ins:
                if not x.dead:
                    av = step(av, x)
            if IN[b.idx] != new or OUT[b.idx] != av:
                IN[b.idx], OUT[b.idx] = new, av
                changed = True
    byid = {id(x): x for x in ins}
    users = defaultdict(list)            # provider (id, i) -> [(ins, i)]
    for b in blocks:
        av = dict(IN[b.idx] or {})
        for x in b.ins:
            if x.dead:
                continue
            av = {k: v for k, v in av.items() if not kills(k, x, F, addr)}
            for i, k in reads_of(x):
                if k in av and av[k] != (id(x), i):
                    users[av[k]].append((x, i))
                elif k not in av:
                    av[k] = (id(x), i)
    extra = []
    for (pid, pi), us in users.items():
        p = byid[pid]
        o = p.srcs[pi]
        if p.op == "OPASSIGN" and is_tmp(p.dsts[0]):
            th = leaf(p.dsts[0])
        else:
            th = new_temp()
            if p.op == "OPASSIGN" and len(p.srcs) == 1 and not is_mem(p.dsts[0]):
                cp = new_ins("OPASSIGN", p.line, list(p.dsts), [th + ":" + ty(o)], rule="cse-load")
                p.dsts = [th + ":" + ty(o)]
                p.rule = "cse-load"
                extra.append((p, cp, "after"))
            else:
                ld = new_ins("OPASSIGN", p.line, [th + ":" + ty(o)], [o], rule="cse-load")
                p.srcs[pi] = th + ":" + ty(o)
                extra.append((p, ld, "before"))
        for u, i in us:
            u.srcs[i] = th + ":" + ty(u.srcs[i])
            u.rule = "cse-load"
    for p, z, where in extra:
        b = blocks[p.blk]
        j = b.ins.index(p)
        b.ins.insert(j + (where == "after"), z)
        z.blk = p.blk
        ins.append(z)


def membase_split(x, F):
    """`t = [m] + K` (a load folded into the add) read once as a memory base: the load becomes its own tuple
    `mov t <- [m]` and the reader gets [t+K+d]"""
    if x.dead or x.op != "OPADD" or len(x.srcs) != 2 or not x.dsts or not is_tmp(x.dsts[0]):
        return False
    a, b = x.srcs
    if not (is_mem(a) and is_const(b)) or x.sattr(1):
        return False
    t = leaf(x.dsts[0])
    us = [u for u in F.uses.get(t, []) if not u.dead]
    if len(us) != 1:
        return False
    u = us[0]
    ok = False
    for lst in (u.srcs, u.dsts):
        for i, o in enumerate(lst):
            if is_mem(o):
                mb, mi, sc, d, tt = mem_parts(o)
                if mb and leaf(mb) == t and not mi:
                    lst[i] = mem_tok(mb, None, 1, d + int(leaf(b)), tt)
                    ok = True
    if ok:
        x.op = "mov"
        x.srcs = [a]
        x.rule = "mov"
    return ok


def addrmodes(blocks, ins):
    """AddrModes: an address `t = b + K` read once, as a memory operand's base, is folded into it ([b+K+d]);
    otherwise it becomes `lea t <- [b+K]`"""
    F = Facts(ins)
    for x in ins:
        k = addr_key(x, F, am=True)
        if not k:
            membase_split(x, F)
            continue
        t = leaf(x.dsts[0])
        us = [u for u in F.uses.get(t, []) if not u.dead]
        nuse = sum(sum(names_in(o).count(t) for o in u.srcs) + sum(names_in(o).count(t) for o in u.dsts if is_mem(o))
                   for u in us)
        b, K = k
        bt = [o for o in x.srcs][0]
        if AM_VARDST and not is_tmp(x.dsts[0]):
            # a variable destination (isel.md A1 [C]): `v = v + d` is a real add (sub for a subtract), `v = w + d`
            # an lea
            if leaf(bt) == t:
                x.op = "add" if x.op == "OPADD" else "sub"
                c = leaf(x.srcs[1])
                if int(c) < 0:            # `v + -c` comes out `sub v, c` [M: 23 of 23 fitted]
                    x.op = "sub" if x.op == "add" else "add"
                    x.srcs[1] = str(-int(c)) + ":" + ty(x.srcs[1])
                x.rule = "add"
                continue
        elif nuse == 1 and len(us) == 1:
            u = us[0]
            ok = False
            for lst in (u.srcs, u.dsts):
                for i, o in enumerate(lst):
                    if is_mem(o):
                        mb, mi, sc, d, tt = mem_parts(o)
                        if mb and leaf(mb) == t and not mi:
                            lst[i] = mem_tok(bt, None, 1, d + K, tt)
                            ok = True
            if ok:
                x.dead = True
                x.rule = "addrfold"
                u.rule = u.rule or "addrfold"
                continue
        if is_tmp(bt) and len([u for u in F.uses.get(b, []) if not u.dead]) == 1 and \
                not (AM_MULTI_LEA and nuse > 1):
            x.op = "add" if x.op == "OPADD" else "sub"
            c = leaf(x.srcs[1])
            if AM_NEGSUB and int(c) < 0:
                x.op = "sub" if x.op == "add" else "add"
                x.srcs[1] = str(-int(c)) + ":" + ty(x.srcs[1])
            x.rule = "add"
            continue
        x.op = "lea"
        x.srcs = [mem_tok(bt, None, 1, K, ty(x.dsts[0]))]
        x.set_sattr(0, "&")
        x.set_sattr(1, None)
        x.rule = "lea"


# ---------------------------------------------------------------- the model: interval A

SMALL_INT = {"2001", "1001", "2002", "1002"}


def a_scope_set(ins):
    """ItfBuildInterference: every call gets its scope's points-at set as a `pasN` destination and source.
    ComputeAddressTaken counts the scopes holding an address-taken symbol, three sets each from 6, and a call
    carries the first set of its innermost such scope (sched.md, "Points-at sets") [C]. In the IL: parameters
    (`_self`, `_aN`) belong to the function's scope, set 6; a local whose address is taken (`_v_l*`, `_fr*`, an
    unnamed `s<n>`; s<i>=& on a source) lives in the body's scope, set 9 [M: 38 of 38 fitted, 36 of 37 unseen functions with calls (the survey that found the rule listed both sets); the
    one miss carries 12, a third scope]"""
    for x in ins:
        for i, o in enumerate(x.srcs):
            if x.sattr(i) == "&":
                n = leaf(o)
                if n == "_self" or re.match(r"^_a\d+$", n) or GLOBAL_RE.match(n):
                    continue
                if is_local(n) or re.match(r"^s\d+$", n):
                    return "pas9:8000"
    return "pas6:8000"


def a_add_pas(ins):
    pas = a_scope_set(ins)
    for x in ins:
        if x.op == "OPCALL" and not any(o.startswith("pas") for o in x.dsts):
            x.dsts.append(pas)
            x.srcs.append(pas)
            if x.raw == "after":
                x.raw = False             # rebuilt: the target's base and index now follow the pas operand


def g5_flow(blocks, ins):
    """FgDoEarlyLateFlowOptsOnce, run to a fixed point after AddrModes: the jump clean-up of a_flow, with a
    switch's default threaded through a `goto` too [M: sub-pass dumps]"""
    items = []
    for b in blocks:
        items.append("B %d" % b.idx)
        for n in b.labels:
            items.append("L " + n[1:])
        items.extend(b.ins)
        for t in b.targets:
            items.append("C - - - " + t)
    g = Func([])
    g.items = items
    a_flow(g, [x for x in items if isinstance(x, Ins)], sw_default=True)


def a_flow(f, ins, sw_default=False):
    """FgBuildFlowGraph's clean-up of the reader's jumps, to a fixed point [M]:
    - a jump to a label whose next instruction is `goto M` jumps to M (threading; switch cases too);
    - `branch L1; goto L2; L1:` becomes `branch(inverted) L2` and the goto goes;
    - code after a goto or a switch, up to the next label something jumps to, is unreachable and goes;
    - a goto to the label that follows it (across labels and deleted code) goes."""
    items = [l for l in f.items if isinstance(l, Ins) or l.startswith("L ") or l.startswith("C ")]
    lab = lambda l: "L" + l.split()[1]
    case = {}                             # index of a 'C' line -> its current target
    for k, l in enumerate(items):
        if not isinstance(l, Ins) and l.startswith("C "):
            case[k] = l.split()[4]

    def target(x):
        m = re.search(r"s0=(L\w+)", x.trail)
        if not m and sw_default and x.op == "OPSWITCH":
            m = re.search(r"default=(L\w+)", x.trail)
        return m.group(1) if m else None

    def set_target(x, t):
        if sw_default and x.op == "OPSWITCH":
            x.trail = re.sub(r"default=L\w+", "default=" + t, x.trail)
        else:
            x.trail = re.sub(r"s0=L\w+", "s0=" + t, x.trail)

    def first_after(k):
        """index of the first live instruction after position k, and the labels passed"""
        j = k + 1
        labs = set()
        while j < len(items):
            l = items[j]
            if isinstance(l, Ins):
                if not l.dead:
                    return j, labs
            elif l.startswith("L "):
                labs.add(lab(l))
            j += 1
        return None, labs

    labpos = {lab(l): k for k, l in enumerate(items) if not isinstance(l, Ins) and l.startswith("L ")}
    for _ in range(20):
        ch = False
        # threading
        for k, l in enumerate(items):
            jumps = isinstance(l, Ins) and not l.dead and l.op in (("OPGOTO", "OPBRANCH", "OPSWITCH") if sw_default
                                                                    else ("OPGOTO", "OPBRANCH")) and target(l)
            if not jumps and k not in case:
                continue
            t = target(l) if jumps else case[k]
            seen = set()
            while t in labpos and t not in seen:
                seen.add(t)
                j, _ = first_after(labpos[t])
                if j is None or items[j].op != "OPGOTO" or not target(items[j]) or items[j] is l:
                    break
                t = target(items[j])
            if jumps and t != target(l):
                set_target(l, t)
                ch = True
            elif not jumps and t != case[k]:
                case[k] = t
                ch = True
        # branch over a goto
        for k, l in enumerate(items):
            if not (isinstance(l, Ins) and not l.dead and l.op == "OPBRANCH" and target(l)):
                continue
            j, labs = first_after(k)
            if j is None or labs or items[j].op != "OPGOTO" or not target(items[j]):
                continue
            j2, labs2 = first_after(j)
            if target(l) in labs2:
                set_target(l, target(items[j]))
                items[j].dead = True
                items[j].rule = "branch-over-goto"
                ch = True
        refs = set(case.values())
        for l in items:
            if isinstance(l, Ins) and not l.dead and target(l):
                refs.add(target(l))
        # unreachable code
        dead_flow = False
        for l in items:
            if isinstance(l, Ins):
                if l.dead:
                    continue
                if dead_flow:
                    l.dead = True
                    l.rule = "unreachable"
                    ch = True
                elif l.op in ("OPGOTO", "OPSWITCH", "jmp"):
                    dead_flow = True
            elif l.startswith("L ") and lab(l) in refs:
                dead_flow = False
        # goto to the next instruction
        for k, l in enumerate(items):
            if isinstance(l, Ins) and not l.dead and l.op == "OPGOTO" and target(l):
                j, labs = first_after(k)
                if target(l) in labs:
                    l.dead = True
                    l.rule = "goto-next"
                    ch = True
        if not ch:
            break


def a_parens(ins):
    """the reader's OPPAREN around a float memory read or around another paren goes; its reader reads the
    operand itself"""
    F = Facts(ins)
    for x in ins:
        if x.dead or x.op != "OPPAREN" or len(x.dsts) != 1 or not is_tmp(x.dsts[0]):
            continue
        src = x.srcs[0]
        d = [z for z in F.defs.get(leaf(src), []) if not z.dead] if not is_mem(src) else []
        if not (is_mem(src) or (len(d) == 1 and d[0].op == "OPPAREN")):
            continue
        us = [u for u in F.uses.get(leaf(x.dsts[0]), []) if not u.dead]
        if len(us) != 1 or us[0].raw is True:
            continue
        u = us[0]
        t = leaf(x.dsts[0])
        for i, o in enumerate(u.srcs):
            if not is_mem(o) and leaf(o) == t:
                u.srcs[i] = src
        x.dead = True
        x.rule = "paren"
        F = Facts(ins)


def a_narrow(ins, only=None):
    """OptFuncExpr narrowing: an OPCMP of two widened small integers (OPCONVERT of a 1- or 2-byte value, or a
    constant) compares the small values; the converts go"""
    F = Facts(ins)
    for x in ins:
        if x.dead or x.op != "OPCMP" or len(x.srcs) != 2:
            continue
        if only is not None and id(x) not in only:
            continue
        narrow = []
        for o in x.srcs:
            if is_const(o):
                narrow.append(("c", o))
                continue
            d = [z for z in F.defs.get(leaf(o), []) if not z.dead] if is_tmp(o) else []
            if len(d) == 1 and d[0].op == "OPCONVERT" and ty(d[0].srcs[0]) in SMALL_INT and \
                    len([u for u in F.uses.get(leaf(o), []) if not u.dead]) == 1:
                narrow.append(("v", d[0]))
            else:
                narrow = None
                break
        if not narrow or all(k == "c" for k, _ in narrow):
            continue
        t = [ty(v.srcs[0]) for k, v in narrow if k == "v"]
        if len(set(t)) != 1:
            continue
        nt = t[0]
        for i, (k, v) in enumerate(narrow):
            if k == "c":
                x.srcs[i] = leaf(v) + ":" + nt
            else:
                x.srcs[i] = v.srcs[0]
                v.dead = True
                v.rule = "narrow"
        x.rule = "narrow"
        F = Facts(ins)


COMMUTATIVE = {"OPADD", "OPMUL", "OPAND", "OPOR", "OPXOR"}


def neg_sub(ins):
    """OptFuncExpr writes `x + -c` as `x - c` (the global optimizer's value form is the add) [M: all 109 fitted
    `OPADD x, -c` at GoptTermFunc are `OPSUB x, c` at ItfFuncInterf2, and none is left]"""
    for x in ins:
        if x.dead or x.op != "OPADD" or len(x.srcs) != 2 or is_mem(x.srcs[1]) or x.sattr(1) is not None:
            continue
        c = leaf(x.srcs[1])
        if CONST_RE.match(c) and int(c) < 0 and not ty(x.srcs[1]).startswith("5"):
            x.op = "OPSUB"
            x.srcs[1] = str(-int(c)) + ":" + ty(x.srcs[1])
            x.rule = x.rule or "neg-sub"


def tree_top(u, F):
    """the root of the statement tree u is in: up through the single uses of each tuple's temp result"""
    z = u
    for _ in range(60):
        ds = [o for o in z.dsts if is_tmp(o)]
        if len(ds) != 1 or len(z.dsts) != 1:
            return z
        us = [y for y in F.uses.get(leaf(ds[0]), []) if not y.dead]
        if len(us) != 1 or us[0].op not in PURE_OPS and us[0].op not in ("OPARG", "OPBRANCH", "OPRET"):
            return z
        z = us[0]
    return z


def sdsu_optexpr(ins, touched, blocks=None):
    """GoptSingleUseCopyProp hands the use's statement tree to OptExpr after a substitution (10b4f3a9 /
    10b4f52f, gated by GoptSingleUseCopyPropOptimizeExprOk) [C]: the operand order OptFuncExpr gives
    (a_commute) is redone in the rebuilt tree"""
    F = Facts(ins)
    only = set()
    for u in touched:
        if u.dead:
            continue
        top = tree_top(u, F)
        only.add(id(top))
        for o in top.srcs + ([o for o in top.dsts if is_mem(o)] if SDSU_REASSOC0 else []):
            for n in names_in(o):
                if TMP_RE.match(n):
                    only.update(id(z) for z in expr_tree(n, F))
    if only:
        if SDSU_OPTEXPR_NARROW:
            a_narrow(ins, only)
        a_commute(ins, only)
        if SDSU_LOAD_APART and blocks is not None:
            sdsu_load_apart(ins, only, blocks)


def sdsu_load_apart(ins, only, blocks):
    """the rebuilt tree is laid out operand by operand: each operand's tree, in operand order, right before its
    reader. A load read as an earlier operand is then not next to its reader when a later operand has a tree, and
    stays its own tuple [M: sym40b 0088be70 line 28, `t71 = t147 + t70` with the load t147 before the mul t70]"""
    F = Facts(ins)
    for z in [z for z in ins if not z.dead and id(z) in only]:
        if z.blk is None or len(z.dsts) != 1 or z.op not in COMMUTATIVE | {"OPSUB", "OPCMP"}:
            continue
        trees = []
        for q in z.srcs:
            if not is_mem(q) and TMP_RE.match(leaf(q)):
                tr = [y for y in expr_tree(leaf(q), F) if y.blk == z.blk]
                if tr:
                    trees.append(tr)
        if len(trees) < 2 or not any(t[0].op == "OPLOAD" for t in trees[:-1]):
            continue
        b = blocks[z.blk]
        if any(y not in b.ins for t in trees for y in t):
            continue
        order = []
        for t in trees:
            order += sorted(t, key=b.ins.index)
        if order == sorted(order, key=b.ins.index):
            continue
        for y in order:
            b.ins.remove(y)
        j = b.ins.index(z)
        b.ins[j:j] = order


def sdsu_reassoc0(ins, touched):
    """OptExpr's rebuild of `(a + b) + c` (a, b not constants, c a constant) in the statement tree
    GoptSingleUseCopyProp hands it: the outer add is a new node of line 0, the inner sum takes the statement's line
    [M: 26 of 26 such adds changed by SDSU#1 in sym40 have line 0, the 13 unchanged keep theirs; 00587270 441]"""
    F = Facts(ins)
    only, tops, line = set(), [], {}
    for u in touched:
        if not u.dead:
            tops.append(tree_top(u, F))
    for top in tops:
        only.add(id(top))
        for o in top.srcs + [o for o in top.dsts if is_mem(o)]:
            for n in names_in(o):
                if TMP_RE.match(n):
                    for z in expr_tree(n, F):
                        line.setdefault(id(z), top.line)
                        only.add(id(z))
    for z in ins:
        if z.dead or id(z) not in only or z.op != "OPADD" or len(z.srcs) != 2 or len(z.dsts) != 1:
            continue
        a, c = z.srcs
        if is_mem(a) or not TMP_RE.match(leaf(a)) or is_mem(c) or not CONST_RE.match(leaf(c)):
            continue
        ds = [d for d in F.defs.get(leaf(a), []) if not d.dead]
        if len(ds) != 1 or ds[0].op != "OPADD" or len(ds[0].srcs) != 2 or \
                any(not is_mem(o) and CONST_RE.match(leaf(o)) for o in ds[0].srcs):
            continue
        if SDSU_REASSOC0 == "all" or z.line != "0":
            ds[0].line = line.get(id(z), z.line) if z.line != "0" else ds[0].line
            z.line = "0"


def a_commute(ins, only=None):
    """OptFuncExpr orders a commutative tuple's two operands by rank, higher first; equal ranks keep their order
    [M: 2,881 of 2,885 fitted tuples whose operands are reordered or kept, ties 76 of 76 kept]. Rank: a constant is
    lowest; a variable ranks by where the function first names it (later is higher, likely its symbol number);
    an expression or memory read ranks above every variable, and two expressions by their highest operand."""
    F = Facts(ins)
    first = {}
    for i, x in enumerate(ins):
        for o in x.dsts + x.srcs:
            for n in names_in(o):
                first.setdefault(n, i)

    def rank(o, depth=0):
        if is_const(o) or leaf(o) == "fconst":
            return (-1,)
        if is_tmp(o):
            d = F.defs.get(leaf(o), [])
            if d and depth < 20:
                rs = [rank(z, depth + 1) for z in d[0].srcs if not z.startswith("pas")]
                return (1,) + tuple(sorted(rs, reverse=True)[:1])
            return (1,)
        if is_mem(o):
            return (1,)
        if COMMUTE_KEY and SYMTAB[0]:
            k = (SYMTAB[0].get(leaf(o)) or {}).get("key")
            if k is not None and k.isdigit():
                return (0, int(k))       # the symbol number itself [M: sym40 00d3a5a0 line 103, s171 & s170]
        return (0, first.get(leaf(o), 0))

    for x in ins:
        if x.dead or x.op not in COMMUTATIVE or len(x.srcs) != 2 or x.raw is True:
            continue
        if only is not None and id(x) not in only:
            continue
        if rank(x.srcs[1]) > rank(x.srcs[0]):
            a0, a1 = x.sattr(0), x.sattr(1)
            x.srcs = x.srcs[::-1]
            x.set_sattr(0, a1)
            x.set_sattr(1, a0)
            x.rule = x.rule or "commute"


def sim_A(f):
    ins = [x.copy() for x in f.ins()]
    items = []
    it = iter(ins)
    for l in f.items:
        items.append(next(it) if isinstance(l, Ins) else l)
    g = Func([])
    g.items = items
    a_add_pas(ins)
    a_flow(g, ins)
    if A_PARENS:
        a_parens(ins)
    if A_NARROW:
        a_narrow(ins)
    a_commute(ins)
    return ins


CC_INV = {"e": "ne", "ne": "e", "l": "ge", "ge": "l", "g": "le", "le": "g", "b": "ae", "ae": "b", "a": "be",
          "be": "a"}


def int4(t):
    return t[:1] in ("1", "2") and t[1:] in ("001", "002", "004")


def build_question(blocks, ins):
    """MscBuildQuestion (isel.md 5.1-5.3, from code): `cmp; branch cc L1; v = A; goto L2; L1: v = B; L2:` with
    integer operands and result of at most 4 bytes, both arms constants or one arm 0 and the other a variable,
    becomes `q = OPQUESTION(flags, A, B) ; cc=!cc` and `v = q`, both on the branch's line [C]"""
    out = []
    live = lambda b: [z for z in b.ins if not z.dead]
    for b in blocks:
        L = live(b)
        if len(L) < 2 or L[-1].op != "OPBRANCH" or L[-2].op != "OPCMP" or b.idx + 3 > len(blocks):
            continue
        br, cmp_ = L[-1], L[-2]
        m = re.search(r"cc=(\w+)", br.trail)
        tg = re.search(r"s0=(L\w+)", br.trail)
        if not m or not tg or m.group(1) not in CC_INV:
            continue
        if b.idx + 2 >= len(blocks):
            continue
        fa, tb = blocks[b.idx + 1], blocks[b.idx + 2]
        if tg.group(1) not in tb.labels:
            continue
        A, B = live(fa), live(tb)
        if len(A) != 2 or A[1].op != "OPGOTO" or len(B) != 1 or b.idx + 3 >= len(blocks):
            continue
        g = re.search(r"s0=(L\w+)", A[1].trail)
        if not g or g.group(1) not in blocks[b.idx + 3].labels or fa.labels or len(tb.pred) != 1:
            continue
        a, bb = A[0], B[0]
        if a.op != "OPASSIGN" or bb.op != "OPASSIGN" or len(a.srcs) != 1 or len(bb.srcs) != 1:
            continue
        if a.dsts[0] != bb.dsts[0] or is_mem(a.dsts[0]) or not int4(ty(a.dsts[0])):
            continue
        if any(not int4(ty(o)) for o in cmp_.srcs if not is_const(o)):
            continue
        va, vb = a.srcs[0], bb.srcs[0]
        if is_mem(va) or is_mem(vb) or a.sattr(0) or bb.sattr(0):
            continue
        ok = (is_const(va) and is_const(vb)) or \
            (is_const(va) and leaf(va) == "0" and is_var(vb)) or (is_const(vb) and leaf(vb) == "0" and is_var(va))
        if not ok:
            continue
        t = new_temp() + ":" + ty(a.dsts[0])
        q = new_ins("OPQUESTION", cmp_.line, [t], [cmp_.dsts[0], va, vb], trail="cc=" + CC_INV[m.group(1)],
                    rule="question")
        asg = new_ins("OPASSIGN", cmp_.line, [a.dsts[0]], [t], rule="question")
        q.blk = asg.blk = b.idx
        for z in (br, a, A[1], bb):
            z.dead = True
            z.rule = "question"
        b.ins += [q, asg]
        out += [q, asg]
    ins += out


COPY_OPS = {"OPAND", "OPSHR", "OPSHL", "OPSAR"}


def copy_first_operand(blocks, ins):
    """`and`/shift whose first operand is a variable or a memory read (not Opeq'd: no memory destination) reads
    it through a temporary of its own, `t = x` on the same line [M: fitted Codegen IL, and 25 of 25, shr 20 of 23,
    shl 2 of 3]"""
    out = []
    for b in blocks:
        new = []
        for x in b.ins:
            if not x.dead and x.op in COPY_OPS and x.srcs and not any(is_mem(o) for o in x.dsts) and \
                    x.raw is not True and not x.sattr(0):
                o = x.srcs[0]
                if is_mem(o) or (not is_tmp(o) and not is_const(o) and leaf(o) != "fconst"):
                    t = new_temp() + ":" + ty(o)
                    z = new_ins("OPASSIGN", x.line, [t], [o], rule="opcopy")
                    z.blk = b.idx
                    x.srcs[0] = t
                    new.append(z)
                    out.append(z)
            new.append(x)
        b.ins = new
    ins += out


def single_def(n, F):
    ds = [z for z in F.defs.get(n, []) if not z.dead]
    return ds[0] if len(ds) == 1 else None


def n_uses(n, F):
    return sum(sum(names_in(o).count(n) for o in u.srcs) + sum(names_in(o).count(n) for o in u.dsts if is_mem(o))
               for u in [z for z in F.uses.get(n, []) if not z.dead])


def through_copies(o, F, blk):
    """BuildAddr follows an expression temp's definition through plain assignments (isel.md A0 [C]): the
    operand a chain of single-use `t = u` copies (in the block) stands for, and the copies it passes"""
    kill = []
    for _ in range(8):
        if not AM_COPIES or not is_tmp(o) or n_uses(leaf(o), F) != 1:
            break
        d = single_def(leaf(o), F)
        if d is None or d.op != "OPASSIGN" or len(d.srcs) != 1 or is_mem(d.srcs[0]) or d.sattr(0) or \
                d.blk != blk or is_mem(d.dsts[0]):
            break
        kill.append(d)
        o = d.srcs[0].split(":")[0] + ":" + ty(o)
    return o, kill


def index_addr(x, F):
    """AddrModes, index form (isel.md 2): `m = i * s` (s 1, 2, 4, 8; read only here) added to a base b is the
    address [b + i*s]; an index `i = j + K` read only by the multiply moves its constant into the displacement
    ([b + j*s + K*s]). Returns (base, index, scale, disp, killed tuples) or None"""
    if x.dead or x.op != "OPADD" or len(x.srcs) != 2 or len(x.dsts) != 1 or not is_tmp(x.dsts[0]) or \
            x.sattr(0) or x.sattr(1) or ty(x.dsts[0]) != "1004":
        return None
    for k in (0, 1):
        mo, bo = x.srcs[k], x.srcs[1 - k]
        mo, k1 = through_copies(mo, F, x.blk)
        bo, k2 = through_copies(bo, F, x.blk)
        if not is_tmp(mo) or is_const(bo) or is_mem(bo) or leaf(bo) == "fconst":
            continue
        m = single_def(leaf(mo), F)
        if m is None or m.op != "OPMUL" or len(m.srcs) != 2 or not is_const(m.srcs[1]) or \
                int(leaf(m.srcs[1])) not in (1, 2, 4, 8) or n_uses(leaf(mo), F) != 1 or m.blk != x.blk:
            continue
        sc = int(leaf(m.srcs[1]))
        io, k3 = through_copies(m.srcs[0], F, x.blk)
        if is_mem(io) or is_const(io) or m.sattr(0):
            continue
        kill = [m] + k1 + k2 + k3
        disp = 0
        if is_tmp(io):
            a = single_def(leaf(io), F)
            if a is not None and a.op in ("OPADD", "OPSUB") and len(a.srcs) == 2 and is_const(a.srcs[1]) and \
                    not is_mem(a.srcs[0]) and not is_const(a.srcs[0]) and n_uses(leaf(io), F) == 1 and \
                    not a.sattr(0) and a.blk == x.blk:
                K = int(leaf(a.srcs[1]))
                disp = (K if a.op == "OPADD" else -K) * sc
                io = a.srcs[0]
                kill.append(a)
        return bo, io, sc, disp, kill
    if AM_TWOVAR:
        # `B + I` of two variables (not expression temps, memory or constants) is the address [B + I*1]
        # (isel.md A1 [C]: lea only if both are variables)
        a, b = x.srcs
        a, ka = through_copies(a, F, x.blk)
        b, kb = through_copies(b, F, x.blk)
        if not any(is_tmp(o) or is_mem(o) or is_const(o) or leaf(o) == "fconst" for o in (a, b)):
            return a, b, 1, 0, ka + kb
    return None


def index_modes(blocks, ins):
    F = Facts(ins)
    for x in ins:
        r = index_addr(x, F)
        if not r:
            continue
        bo, io, sc, disp, kill = r
        t = leaf(x.dsts[0])
        us = [u for u in F.uses.get(t, []) if not u.dead]
        done = False
        if n_uses(t, F) == 1 and len(us) == 1:
            u = us[0]
            for lst in (u.srcs, u.dsts):
                for i, o in enumerate(lst):
                    if is_mem(o):
                        mb, mi, msc, d, tt = mem_parts(o)
                        if mb and leaf(mb) == t and not mi:
                            lst[i] = mem_tok(bo, io, sc, d + disp, tt)
                            done = True
            if done:
                x.dead = True
                x.rule = "indexfold"
                u.rule = u.rule or "indexfold"
        if not done:
            x.op = "lea"
            x.srcs = [mem_tok(bo, io, sc, disp, "1004")]
            x.set_sattr(0, "&")
            x.set_sattr(1, None)
            x.rule = "lea"
        for z in kill:
            z.dead = True
            z.rule = "indexfold"
        F = Facts(ins)
    if AM_SCALE:
        # `I * s` alone (s 2, 4, 8) of a variable: `lea [I*s]` (isel.md A1 [C])
        for x in ins:
            if x.dead or x.op != "OPMUL" or len(x.srcs) != 2 or len(x.dsts) != 1 or not is_tmp(x.dsts[0]) or \
                    not is_const(x.srcs[1]) or int(leaf(x.srcs[1])) not in (2, 4, 8) or x.sattr(0) or \
                    ty(x.dsts[0]) not in AM_TYPES:
                continue
            io, kill = through_copies(x.srcs[0], F, x.blk)
            if is_tmp(io) or is_mem(io) or is_const(io):
                continue
            x.op = "lea"
            x.srcs = [mem_tok("%s*%d" % (io, int(leaf(x.srcs[1]))), None, 1, 0, ty(x.dsts[0]))]
            x.set_sattr(0, "&")
            x.set_sattr(1, None)
            x.rule = "lea"
            for z in kill:
                z.dead = True
                z.rule = "indexfold"
            F = Facts(ins)


def magic_signed(d):
    """Hacker's Delight `magic` (MsGetSignedMagic 10baa000): (M, s) for a 32-bit signed divisor, |d| >= 2"""
    two31 = 1 << 31
    ad = abs(d)
    t = two31 + (1 if d < 0 else 0)
    anc = t - 1 - t % ad
    p = 31
    q1, r1 = divmod(two31, anc)
    q2, r2 = divmod(two31, ad)
    while True:
        p += 1
        q1, r1 = 2 * q1, 2 * r1
        if r1 >= anc:
            q1, r1 = q1 + 1, r1 - anc
        q2, r2 = 2 * q2, 2 * r2
        if r2 >= ad:
            q2, r2 = q2 + 1, r2 - ad
        delta = ad - r2
        if not (q1 < delta or (q1 == delta and r1 == 0)):
            break
    M = (q2 + 1) & 0xffffffff
    if d < 0:
        M = (-M) & 0xffffffff
    return (M - (1 << 32) if M >= two31 else M), p - 32


def magic_unsigned(d):
    """Hacker's Delight `magicu` (MsGetUnsignedMagic 10baa4a0): (M, s, add indicator)"""
    a = False
    nc = (1 << 32) - 1 - ((1 << 32) - d) % d
    p = 31
    q1, r1 = divmod(1 << 31, nc)
    q2, r2 = divmod((1 << 31) - 1, d)
    while True:
        p += 1
        if r1 >= nc - r1:
            q1, r1 = 2 * q1 + 1, 2 * r1 - nc
        else:
            q1, r1 = 2 * q1, 2 * r1
        if r2 + 1 >= d - r2:
            if q2 >= (1 << 31) - 1:
                a = True
            q2, r2 = 2 * q2 + 1, 2 * r2 + 1 - d
        else:
            if q2 >= 1 << 31:
                a = True
            q2, r2 = 2 * q2, 2 * r2 + 1
        delta = d - 1 - r2
        if not (p < 64 and (q1 < delta or (q1 == delta and r1 == 0))):
            break
    M = (q2 + 1) & 0xffffffff
    return (M - (1 << 32) if M >= 1 << 31 else M), p - 32, a


def mul2shift(blocks, ins):
    """Mul2Shift's division (isel.md 3.2 D1-D4, from code): x / c for a 4-byte integer x (not a constant) and a
    constant c that is not 0 and |c| not a power of two becomes, on the division's line,
      signed:   t1 = x; t2 = mulhi t1 M; t3 = shr t2 s; t4 = t3; t5:unsigned = shr t4 31; q = add t4 t5
      unsigned: t2 = mulhi x M; t3 = shr t2 s; q = t3
    (signed with an add/sub correction and unsigned with the add indicator are left as division)"""
    out = []
    for b in blocks:
        new = []
        for x in b.ins:
            if x.dead or x.op != "OPDIV" or len(x.srcs) != 2 or not is_const(x.srcs[1]) or is_const(x.srcs[0]) \
                    or ty(x.dsts[0]) not in ("1004", "2004") or x.raw is True or x.sattr(0):
                new.append(x)
                continue
            c = int(leaf(x.srcs[1]))
            tyd = ty(x.dsts[0])
            if c in (0, 1, -1) or (abs(c) & (abs(c) - 1)) == 0:
                new.append(x)
                continue
            seq = []
            L = x.line

            def mk(op, srcs, t=tyd):
                n = new_temp() + ":" + t
                z = new_ins(op, L, [n], srcs, rule="mul2shift")
                z.blk = b.idx
                seq.append(z)
                return n
            if tyd == "1004":
                M, sh = magic_signed(c)
                if (c > 0 and M < 0) or (c < 0 and M > 0):
                    new.append(x)
                    continue
                t1 = mk("OPASSIGN", [x.srcs[0]])
                t2 = mk("OPMULHI", [t1, "%d:1004" % M])
                t3 = mk("OPSHR", [t2, "%d:1004" % sh]) if sh else t2
                t4 = mk("OPASSIGN", [t3])
                t5 = mk("OPSHR", [t4, "31:1004"], "2004")
                x.op = "add"
                x.srcs = [t4, t5]
            else:
                if c < 0:
                    new.append(x)
                    continue
                M, sh, add = magic_unsigned(c)
                if add:
                    new.append(x)
                    continue
                t2 = mk("OPMULHI", [x.srcs[0], "%d:2004" % M])
                t3 = mk("OPSHR", [t2, "%d:2004" % sh]) if sh else t2
                x.op = "OPASSIGN"
                x.srcs = [t3]
            x.rule = "mul2shift"
            new += seq
            out += seq
            new.append(x)
        b.ins = new
    ins += out


def branch_facts(blocks, ins):
    """constants learned from a branch: in a block whose only predecessor ends `cmp v K; branch`, entered on the
    edge where v == K (the target for cc=e, the fall-through for cc=ne), reads of the register variable v up to
    its next write read K [M]"""
    F = Facts(ins)
    ch = False
    for b in blocks:
        if len(b.pred) != 1:
            continue
        p = blocks[b.pred[0]]
        L = [z for z in p.ins if not z.dead]
        if len(L) < 2 or L[-1].op != "OPBRANCH" or L[-2].op != "OPCMP" or len(L[-2].srcs) != 2:
            continue
        br, c = L[-1], L[-2]
        m = re.search(r"cc=(\w+)", br.trail)
        tg = re.search(r"s0=(L\w+)", br.trail)
        if not m or not tg or not any(leaf(o) == leaf(c.dsts[0]) for o in br.srcs):
            continue
        taken = tg.group(1) in b.labels
        fall = b.idx == p.idx + 1 and not taken
        if not ((m.group(1) == "e" and taken) or (m.group(1) == "ne" and fall)):
            continue
        v, k = c.srcs
        if not is_const(k) or is_mem(v) or not F.register_var(leaf(v)):
            continue
        n, K = leaf(v), leaf(k)
        for z in b.ins:
            if z.dead:
                continue
            for i, o in enumerate(z.srcs):
                if not is_mem(o) and leaf(o) == n and not z.sattr(i) and z.raw is not True:
                    z.srcs[i] = K + ":" + ty(o)
                    z.rule = z.rule or "branchfact"
                    ch = True
            if writes(z, n):
                break
    return ch


def leaf_parens(ins):
    """the second OptFuncExpr drops a paren whose operand is a variable or a memory read: the reader takes the
    operand itself (150 of 154 variable parens and 119 of 123 load parens go there, fitted) [M: sub-pass dumps]"""
    F = Facts(ins)
    for x in ins:
        if x.dead or x.op != "OPPAREN" or not is_tmp(x.dsts[0]) or is_tmp(x.srcs[0]) or \
                CONST_RE.match(leaf(x.srcs[0])) or leaf(x.srcs[0]) == "fconst":
            continue
        us = [u for u in F.uses.get(leaf(x.dsts[0]), []) if not u.dead]
        if len(us) != 1:
            continue
        u, t, e = us[0], leaf(x.dsts[0]), x.srcs[0]
        if is_mem(e):
            k = [i for i, o in enumerate(u.srcs) if not is_mem(o) and leaf(o) == t]
            if len(k) != 1 or any(t in names_in(o) for o in u.srcs + u.dsts if is_mem(o)):
                continue
            b, ix, sc, d, _t = mem_parts(e)
            u.srcs[k[0]] = mem_tok(b, ix, sc, d, ty(u.srcs[k[0]]))
        else:
            subst_name(u, t, leaf(e))
        x.dead = True
        x.rule = "leafparen"


def tree_loads(blocks, ins):
    """OptFuncExpr rebuilds each statement's tree: a tree temp loaded from memory (`t = [m]`) and read once,
    later in its block with no call, alias-set tuple or store between, becomes the memory operand of its reader
    [M: 41 of 55 fitted single-use loads read by a store or an add/sub/cmp go]"""
    F = Facts(ins)
    for b in blocks:
        for i, x in enumerate(b.ins):
            if x.dead or x.op != "OPASSIGN" or len(x.dsts) != 1 or len(x.srcs) < 1 or not is_tmp(x.dsts[0]) or \
                    not is_mem(x.srcs[0]) or x.sattr(0) is not None:
                continue
            t = leaf(x.dsts[0])
            us = [u for u in F.uses.get(t, []) if not u.dead]
            ds = [z for z in F.defs.get(t, []) if not z.dead]
            if len(us) != 1 or len(ds) != 1 or us[0].blk != x.blk or us[0].op not in TREE_LOAD_OPS:
                continue
            u = us[0]
            if u not in b.ins:
                continue
            j = b.ins.index(u)
            if j < i or any(pas_ref(z) or (z.op == "OPINTRINSIC") for z in b.ins[i + 1:j] if not z.dead):
                continue
            k = [n for n, o in enumerate(u.srcs) if not is_mem(o) and leaf(o) == t]
            if len(k) != 1 or any(t in names_in(o) for o in u.srcs + u.dsts if is_mem(o)) or \
                    any(is_mem(o) for o in u.srcs):
                continue
            bb, ix, sc, d, _t = mem_parts(x.srcs[0])
            u.srcs[k[0]] = mem_tok(bb, ix, sc, d, ty(u.srcs[k[0]]))
            u.rule = u.rule or "tree-load"
            x.dead = True
            x.rule = "tree-load"


def canon_addr_order(ins):
    """OptFuncExpr rebuilds a statement's operand list in the canonical order: the sources' memory bases first,
    then the destinations' (a G2 store `[d] <- [s] d s` comes out `[d] <- [s] s d`) [M]"""
    for x in ins:
        if x.dead or x.raw is not True or x.op == "OPCALL":
            continue
        mems = [o for o in x.srcs if is_mem(o)] + [o for o in x.dsts if is_mem(o)]
        k = x.addr_parts(mems)
        if not k or len(x.srcs) < len(k):
            continue
        tail = x.srcs[len(x.srcs) - len(k):]
        if any(is_mem(o) for o in tail) or sorted(leaf(o) for o in tail) != sorted(leaf(o) for o in k):
            continue
        x.srcs = x.srcs[:len(x.srcs) - len(k)]
        x.raw = False


def arg_parens(ins):
    """a double's rounding paren read only by a call or intrinsic argument goes: the argument rounds it [M: 17 of
    17 fitted]"""
    F = Facts(ins)
    for x in ins:
        if x.dead or x.op != "OPPAREN" or not is_tmp(x.dsts[0]) or ty(x.dsts[0]) != "5008" or is_mem(x.srcs[0]):
            continue
        us = [u for u in F.uses.get(leaf(x.dsts[0]), []) if not u.dead]
        if len(us) == 1 and us[0].op == "OPARG":
            subst_name(us[0], leaf(x.dsts[0]), leaf(x.srcs[0]))
            x.dead = True
            x.rule = "argparen"


SUBSTAGES = {      # interval B split at sub-pass entries (opt.md 14.5): (from dump, to dump, model groups)
    "B1": ("@dop2_PreLowerGlobalOpts@4", "@HshBuildTable@4", {"G1"}),
    "B2": ("@HshBuildTable@4", "@GoptTermFunc@4", {"G2"}),
    "B12": ("@dop2_PreLowerGlobalOpts@4", "@GoptTermFunc@4", {"G1", "G2"}),
    "B2a": ("@HshBuildTable@4", "@GoptRemoveAssumes@4", {"G2a"}),
    "B2b": ("@GoptRemoveAssumes@4", "@LoptTermFunc@4", {"G2b"}),
    "B2L": ("@LoptInitFunc@4", "@LoptTermFunc@4", {"G2L"}),       # the loop phase alone (round 19)
    "B2c": ("@LoptTermFunc@4", "@GoptLocalCopyPropagation@4", {"G2"}),
    "B2x": ("@HshBuildTable@4", "@GoptLocalCopyPropagation@4", {"G2"}),
    "B2d": ("@GoptLocalCopyPropagation@4", "@GoptTermFunc@4", {"G2d"}),
    "B3": ("@GoptTermFunc@4", "@ItfFuncInterf2@4", {"G3"}),
    "B4": ("@ItfFuncInterf2@4", "@AddrModes@4", {"G4"}),
    "B5": ("@AddrModes@4", "@dop2_Codegen@4", {"G5"}),
    # chained (opt.md 14.8): C<k> runs the model from PreLower through stage k; D<k> from the real entry of
    # stage k through Codegen
    "C3": ("@dop2_PreLowerGlobalOpts@4", "@ItfFuncInterf2@4", {"G1", "G2", "G3"}),
    "C4": ("@dop2_PreLowerGlobalOpts@4", "@AddrModes@4", {"G1", "G2", "G3", "G4"}),
    "C5": ("@dop2_PreLowerGlobalOpts@4", "@dop2_Codegen@4", {"G1", "G2", "G3", "G4", "G5"}),
    "D2": ("@HshBuildTable@4", "@dop2_Codegen@4", {"G2", "G3", "G4", "G5"}),
    "D3": ("@GoptTermFunc@4", "@dop2_Codegen@4", {"G3", "G4", "G5"}),
    "D4": ("@ItfFuncInterf2@4", "@dop2_Codegen@4", {"G4", "G5"}),
    "D34": ("@GoptTermFunc@4", "@AddrModes@4", {"G3", "G4"}),
    "D23": ("@HshBuildTable@4", "@ItfFuncInterf2@4", {"G2", "G3"}),
}
ALL_GROUPS = {"G1", "G2", "G3", "G4", "G5"}


def fold_loads(items):
    """GoptInitFunc splits every memory read into `OPLOAD t <- [m]` and GoptLocalCopyPropagation folds them back
    (opt.md 14.5). For scoring a sub-stage that starts or ends inside GlobalOptimize, an OPLOAD read once, as a
    plain operand of a tuple that has no other memory operand, is folded into it; the rest become OPASSIGN"""
    ins = [x for x in items if isinstance(x, Ins)]
    uses = defaultdict(list)
    for x in ins:
        for o in x.srcs:
            for n in names_in(o):
                uses[n].append(x)
        for o in x.dsts:
            if is_mem(o):
                for n in names_in(o):
                    uses[n].append(x)
    drop = set()
    nxt = {}
    for a, b in zip(items, items[1:]):
        if isinstance(a, Ins):
            nxt[id(a)] = b if isinstance(b, Ins) else None
    for x in ins:
        if x.op != "OPLOAD":
            continue
        t = leaf(x.dsts[0])
        us = uses.get(t, [])
        if len(us) == 1 and us[0].raw is not True:
            u = us[0]
            k = [i for i, o in enumerate(u.srcs) if not is_mem(o) and leaf(o) == t]
            mems = 0 if FOLD_NEXT else sum(is_mem(o) for o in u.srcs + u.dsts)
            if FOLD_NEXT and nxt.get(id(x)) is not u:
                k = []                    # GoptLocalForwardCopyPropagation: only into the next tuple [C]
            if len(k) == 1 and not mems and not any(t in names_in(o) for o in u.srcs + u.dsts if is_mem(o)):
                u.srcs[k[0]] = mem_tok(*mem_parts(x.srcs[0])[:4], ty(u.srcs[k[0]]))
                drop.add(id(x))
                continue
        x.op = "OPASSIGN"
    return [l for l in items if not (isinstance(l, Ins) and id(l) in drop)]


def drop_call_results(ins, had_use=None):
    """a call whose result temp nothing reads any more (its copy into a variable was a dead store) loses the
    result operand [M]"""
    F = Facts(ins)
    for x in ins:
        if not x.dead and x.op == "OPCALL" and x.dsts and is_tmp(x.dsts[0]) and \
                not [u for u in F.uses.get(leaf(x.dsts[0]), []) if not u.dead]:
            if DROPRES == "off" or (DROPRES == "orphan" and had_use is not None and id(x) not in had_use):
                continue
            if DROPRES == "indirect" and not (x.srcs and is_mem(x.srcs[0])):
                continue
            x.dsts = x.dsts[1:]
            x.rule = x.rule or "dropres"


# ---------------------------------------------------------------- interval B2 in c2's value-numbering form (opt.md 14.7)

# what GoptCommonSubExpression (10b515e0) treats by availability; OPCMP goes to GoptRemoveRedundantCmp instead [C]
HASHOPS = {"OPLOAD", "OPADD", "OPSUB", "OPMUL", "OPAND", "OPOR", "OPXOR", "OPSHL", "OPSHR", "OPCONVERT",
           "OPNEG", "OPNOT", "OPDIV", "OPREM", "OPPAREN"}
NOLOAD_OPS = ("lea", "OPMBASSIGN", "OPMBARG", "mov", "OPLOAD")


def unfold_loads(blocks, ins):
    """GoptCanonicalize (10b4a920): every memory read becomes `OPLOAD t <- [m]` before its reader [C]; the
    base and index names the reader repeated after its operands go with it"""
    for b in blocks:
        new = []
        for x in b.ins:
            if not x.dead and x.op == "OPASSIGN" and len(x.srcs) >= 1 and is_mem(x.srcs[0]) and \
                    x.sattr(0) != "&" and TMP_RE.match(leaf(x.dsts[0])) and not is_mem(x.dsts[0]):
                x.op = "OPLOAD"           # already its own tuple
                new.append(x)
                continue
            if not x.dead and x.op not in NOLOAD_OPS and x.raw is not True and "volatile" not in x.trail:
                moved = []
                for i, o in enumerate(x.srcs):
                    if is_mem(o) and x.sattr(i) != "&":
                        t = new_temp() + ":" + ty(o)
                        ld = new_ins("OPLOAD", x.line, [t], [o], rule="canon-load")
                        ld.blk = b.idx
                        new.append(ld)
                        ins.append(ld)
                        x.srcs[i] = t
                        moved += names_in(o)
                for n in moved:           # drop the repeated base/index operands from the end
                    for j in range(len(x.srcs) - 1, -1, -1):
                        if not is_mem(x.srcs[j]) and leaf(x.srcs[j]) == n and x.sattr(j) is None and \
                                j >= len(x.srcs) - len(moved) and not any(n in names_in(o) for o in x.dsts if is_mem(o)):
                            del x.srcs[j]
                            break
            new.append(x)
        b.ins = new


def hash_key(x):
    """the lexical expression: opcode, operands (a load: its memory operand only), attributes"""
    return (x.op, (x.srcs[0],) if x.op == "OPLOAD" else tuple(x.srcs), x.trail)


def hash_form(ins, blocks=None):
    """HshBuildTable (10b5eb30): every computation of one lexical expression (opcode, operands after renaming,
    type) writes one hash temp [C: opt.md 4; M: the GdfInsertArtificialAssigns dump]"""
    defs = Counter(leaf(o) for x in ins if not x.dead for o in x.dsts if not is_mem(o))
    ren, table = {}, {}
    order = [x for b in blocks for x in b.ins] if blocks else ins
    for x in order:
        if x.dead:
            continue
        for n in {n for o in x.srcs + [o for o in x.dsts if is_mem(o)] for n in names_in(o) if n in ren}:
            subst_name(x, n, ren[n])
        if x.op in HASHOPS and len(x.dsts) == 1 and not is_mem(x.dsts[0]) and TMP_RE.match(leaf(x.dsts[0])) and \
                defs[leaf(x.dsts[0])] == 1:
            k = hash_key(x) + (ty(x.dsts[0]),)
            t = leaf(x.dsts[0])
            if k in table:
                ren[t] = table[k]
                x.dsts = [table[k] + ":" + ty(x.dsts[0])]
            else:
                table[k] = t


def hash_avail(blocks, ins):
    """the hash temps H and their availability (GdfCalcAvail): -> H, kill, gen, IN, OUT"""
    defs, H = defaultdict(list), {}
    for x in ins:
        if not x.dead:
            for o in x.dsts:
                if not is_mem(o):
                    defs[leaf(o)].append(x)
    lex = hash_key
    for t, ds in defs.items():
        if TMP_RE.match(t) and all(d.op in HASHOPS and len(d.dsts) == 1 for d in ds) and len({lex(d) for d in ds}) == 1:
            H[t] = ds[0]
    memo = {}

    def clos(t, depth=0):
        if t in memo:
            return memo[t]
        x = H[t]
        vs, ld = set(), x.op == "OPLOAD"
        memo[t] = (vs, ld)
        for o in x.srcs:
            for n in names_in(o):
                if n in H and depth < 40:
                    v2, l2 = clos(n, depth + 1)
                    vs |= v2
                    ld = ld or l2
                elif not CONST_RE.match(n) and n != "fconst":
                    vs.add(n)
        memo[t] = (vs, ld)
        return memo[t]

    def root(o):
        if not is_mem(o) or not mem_parts(o):
            return leaf(o), None, 0, ty(o)
        b, ix, sc, d, t_ = mem_parts(o)
        r, off = (leaf(b), 0) if b else (None, 0)
        z = H.get(r)
        if z is not None and z.op == "OPADD" and len(z.srcs) == 2 and CONST_RE.match(leaf(z.srcs[1])):
            r, off = leaf(z.srcs[0]), int(leaf(z.srcs[1]))
        return r, leaf(ix) if ix else None, off + d, t_

    def kill(av, x):
        if not av:
            return av
        memw = x.op in ("OPCALL", "OPINTRINSIC", "OPASM", "OPMBASSIGN")
        stores, wr = [], set()
        for o in x.dsts:
            if o.startswith("pas"):
                continue
            if is_mem(o):
                stores.append(root(o))
            else:
                wr.add(leaf(o))
                if GLOBAL_RE.match(leaf(o)):
                    memw = True
        out = set()
        akill = CSE_ALIAS_KILL and (x.op in ("OPCALL", "OPASM") or (CSE_ALIAS_KILL == "all" and bool(stores)))
        for t in av:
            vs, ld = clos(t)
            if vs & wr:
                continue
            if akill and any(sym_memlike(n) for n in vs):
                continue
            if ld and (memw or stores):
                if memw:
                    continue
                k = root(H[t].srcs[0]) if H[t].op == "OPLOAD" else None
                if any(k is None or s_[0] != k[0] or s_[1] or k[1] or
                       (s_[2] < k[2] + type_size(k[3]) and k[2] < s_[2] + type_size(s_[3])) for s_ in stores):
                    continue
            out.add(t)
        return out

    def gen(av, x):
        av = kill(av, x)
        for o in x.dsts:
            if not is_mem(o) and leaf(o) in H:
                av = av | {leaf(o)}
        return av

    IN = {b.idx: None for b in blocks}
    OUT = {b.idx: None for b in blocks}
    changed = True
    while changed:
        changed = False
        for b in blocks:
            if b.idx and b.pred:
                ps = [OUT[p] for p in b.pred if OUT[p] is not None]
                if not ps:
                    continue
                new = set(ps[0])
                for q in ps[1:]:
                    new &= q
            else:
                new = set()
            av = new
            for x in b.ins:
                if not x.dead:
                    av = gen(av, x)
            if IN[b.idx] != new or OUT[b.idx] != av:
                IN[b.idx], OUT[b.idx] = new, av
                changed = True
    return H, kill, gen, IN, OUT, clos


def too_cheap(x):
    """GoptCheckTooCheapCse (10b4a6d0) marks the tuple (+0x1d = 3): OPPAREN, a float-to-wider OPCONVERT [C]"""
    return x.op == "OPPAREN" or (x.op == "OPCONVERT" and ty(x.dsts[0]) == "5008" and ty(x.srcs[0]) == "5004")


def hash_cse(blocks, ins):
    """sweep 2 (GoptOptimizeBlock with _GoptDoCSE = 1; GoptCommonSubExpression 10b515e0): a computation whose hash
    temp is available on every path to it is deleted. Available: written on every path, and since then no
    operand variable rewritten (through the operand hash temps) and, for an expression that reads memory, no
    call and no store that may overlap. Too cheap (GoptCheckTooCheapCse 10b4a6d0): OPPAREN and a float-to-wider
    OPCONVERT are kept [C: opt.md 4; M]"""
    H, kill, gen, IN, OUT, _ = hash_avail(blocks, ins)
    cheap = too_cheap
    for b in blocks:
        av = set(IN[b.idx] or ())
        for x in b.ins:
            if x.dead:
                continue
            t = leaf(x.dsts[0]) if x.dsts and not is_mem(x.dsts[0]) else None
            if t in H and t in av and not cheap(x):
                x.dead = True
                x.rule = "cse"
                continue
            av = gen(av, x)


def split_webs(blocks, ins):
    """GoptRebuildSdsu / GdfWvmRestoreSdsu: a temp with several definitions is split by webs (definitions that
    reach a common use); a web of one definition and one use becomes an expression temp again, the rest keep
    the shared temp [M: 14,234 of 14,440 on the sweep-2 window]"""
    dd = Counter(leaf(o) for x in ins if not x.dead for o in x.dsts if not is_mem(o) and TMP_RE.match(leaf(o)))
    W = {t for t, n in dd.items() if n > 1}
    if not W:
        return
    rd_in, rd_out = {}, {b.idx: {} for b in blocks}

    def step(rd, x):
        for o in x.dsts:
            if not is_mem(o) and leaf(o) in W:
                rd = dict(rd)
                rd[leaf(o)] = frozenset([id(x)])
        return rd
    changed = True
    while changed:
        changed = False
        for b in blocks:
            rd = {}
            for p in b.pred:
                for t, s_ in rd_out[p].items():
                    rd[t] = rd.get(t, frozenset()) | s_
            o = rd
            for x in b.ins:
                if not x.dead:
                    o = step(o, x)
            if rd_in.get(b.idx) != rd or rd_out[b.idx] != o:
                rd_in[b.idx], rd_out[b.idx] = rd, o
                changed = True
    par, nuse = {}, Counter()

    def find(a):
        while par.get(a, a) != a:
            a = par[a]
        return a

    def read_names(x):
        return {n for o in x.srcs + [o for o in x.dsts if is_mem(o)] for n in names_in(o) if n in W}
    for b in blocks:
        rd = rd_in.get(b.idx, {})
        for x in b.ins:
            if x.dead:
                continue
            for t in read_names(x):
                ds = list(rd.get(t, ()))
                for d in ds:
                    nuse[d] += 1
                for d in ds[1:]:
                    par[find(d)] = find(ds[0])
            rd = step(rd, x)
    groups = defaultdict(list)
    for x in ins:
        if not x.dead and x.dsts and not is_mem(x.dsts[0]) and leaf(x.dsts[0]) in W:
            groups[find(id(x))].append(x)
    RN = {}
    for xs in groups.values():
        if len(xs) == 1 and nuse[id(xs[0])] <= 1:
            x = xs[0]
            nt = new_temp()
            RN[id(x)] = (leaf(x.dsts[0]), nt)
            x.dsts = [nt + ":" + ty(x.dsts[0])] + x.dsts[1:]
    for b in blocks:
        rd = rd_in.get(b.idx, {})
        for x in b.ins:
            if x.dead:
                continue
            for t in read_names(x):
                ds = list(rd.get(t, ()))
                if len(ds) == 1 and ds[0] in RN:
                    subst_name(x, t, RN[ds[0]][1])
            if id(x) in RN:
                rd = dict(rd)
                rd[RN[id(x)][0]] = frozenset([id(x)])
            else:
                rd = step(rd, x)


def lcp_fold(blocks, ins):
    """GoptLocalCopyPropagation (10b4fd70): an OPLOAD becomes OPASSIGN and folds forward into its only use when
    that use is the next tuple of the block (GoptLocalForwardCopyPropagation 10b4fc30) [C]"""
    F = Facts(ins)
    for b in blocks:
        live = [x for x in b.ins if not x.dead]
        for i, x in enumerate(live):
            if LCP_PAREN and x.op == "OPPAREN" and len(x.srcs) == 1 and len(x.dsts) == 1 and \
                    is_tmp(x.dsts[0]) and is_tmp(x.srcs[0]) and \
                    any(d.op in HASHOPS and d.op != "OPPAREN" for d in F.defs.get(leaf(x.srcs[0]), [])) and \
                    (LCP_PAREN_MODE not in ("multi", "web") or
                     len([u for u in F.uses.get(leaf(x.srcs[0]), []) if not u.dead]) > 1 or
                     (LCP_PAREN_MODE == "web" and len([d for d in F.defs.get(leaf(x.srcs[0]), []) if not d.dead]) > 1)) and \
                    (LCP_PAREN_MODE != "web" or len([d for d in F.defs.get(leaf(x.dsts[0]), []) if not d.dead]) == 1):
                # a paren of a hash temp (SYM +0x18 set) into a single-definition temp is a copy [C: 10b4fd70]
                x.op = "OPLOAD"
            if x.op != "OPLOAD":
                continue
            x.op = "OPASSIGN"
            t = leaf(x.dsts[0])
            us = [u for u in F.uses.get(t, []) if not u.dead]
            ds = [d for d in F.defs.get(t, []) if not d.dead]
            if len(us) != 1 or (LCP_DEFS and len(ds) != 1) or i + 1 >= len(live) or live[i + 1] is not us[0]:
                continue
            u = us[0]
            k = [j for j, o in enumerate(u.srcs) if not is_mem(o) and leaf(o) == t]
            if len(k) != 1 or any(t in names_in(o) for o in u.srcs + u.dsts if is_mem(o)):
                continue
            if is_mem(x.srcs[0]) and mem_parts(x.srcs[0]):
                b_, ix, sc, d, _t = mem_parts(x.srcs[0])
                if LCP_TAIL and u.raw is False and any(is_mem(o) for o in u.dsts) and \
                        not any(is_mem(o) for o in u.srcs):
                    # the store keeps its own address operands; the forwarded load's come after them
                    # (GoptLocalForwardCopyPropagation appends) [M: sym40 00b783b0 line 120]
                    full = u.full_srcs()
                    u.srcs[k[0]] = mem_tok(b_, ix, sc, d, ty(u.srcs[k[0]]))
                    full[k[0]] = u.srcs[k[0]]
                    u.srcs = full + u.addr_parts([u.srcs[k[0]]])
                    u.raw = True
                else:
                    u.srcs[k[0]] = mem_tok(b_, ix, sc, d, ty(u.srcs[k[0]]))
            else:
                u.srcs[k[0]] = leaf(x.srcs[0]) + ":" + ty(u.srcs[k[0]])
                if LCP_CHAIN:
                    F.uses[leaf(x.srcs[0])].append(u)   # the next paren now reads the hash temp too
            x.dead = True
            x.rule = "lcp"


def dead_copies(blocks, ins):
    """GdfRemoveDeadStores after sweep 1, as far as measured: a copy `v = w` or `v = K` (v a register variable
    or temp, w a variable) that nothing reads any more goes [M]"""
    F = Facts(ins)
    LIN = liveness(blocks, F)
    for b in blocks:
        live = set()
        for s_ in b.succ:
            live |= LIN[s_]
        for x in reversed(b.ins):
            if x.dead:
                continue
            ds = [leaf(o) for o in x.dsts if not is_mem(o) and not o.startswith("pas")]
            if x.op == "OPASSIGN" and len(x.srcs) == 1 and len(ds) == 1 and not is_mem(x.srcs[0]) and \
                    (TMP_RE.match(ds[0]) or F.register_var(ds[0])) and ds[0] not in live and \
                    (HASH_DEADCOPY == "all" or not TMP_RE.match(leaf(x.srcs[0]))) and \
                    not (HASH_DEADCOPY == "var" and (CONST_RE.match(leaf(x.srcs[0])) or leaf(x.srcs[0]) == "fconst")):
                x.dead = True
                x.rule = "deadcopy"
                continue
            for d in ds:
                live.discard(d)
            live |= set(uses_of(x))


CC_EVAL = {"e": lambda a, b: a == b, "ne": lambda a, b: a != b, "l": lambda a, b: a < b, "le": lambda a, b: a <= b,
           "g": lambda a, b: a > b, "ge": lambda a, b: a >= b,
           "b": lambda a, b: a % 2**32 < b % 2**32, "be": lambda a, b: a % 2**32 <= b % 2**32,
           "a": lambda a, b: a % 2**32 > b % 2**32, "ae": lambda a, b: a % 2**32 >= b % 2**32}


def fold_const_branches(blocks, ins):
    """sweep 1 branch folding (GoptConstantFoldCompareBlk 10b55460): a compare of two integer constants decides
    its branch: taken, the branch becomes `jmp`; not taken, it goes; the compare goes [C: opt.md 1 3f; M]"""
    F = Facts(ins)
    for x in ins:
        if x.dead or x.op != "OPCMP" or len(x.srcs) != 2 or x.trail.strip():
            continue
        a, b = leaf(x.srcs[0]), leaf(x.srcs[1])
        if not (CONST_RE.match(a) and CONST_RE.match(b)):
            continue
        us = [u for u in F.uses.get(leaf(x.dsts[0]), []) if not u.dead]
        if len(us) != 1 or us[0].op != "OPBRANCH":
            continue
        u = us[0]
        m = re.search(r"cc=(\w+)", u.trail)
        if not m or m.group(1) not in CC_EVAL:
            continue
        if CC_EVAL[m.group(1)](int(a), int(b)):
            u.op = "jmp"
            u.srcs = [o for o in u.srcs if leaf(o) != leaf(x.dsts[0])]
            u.trail = re.sub(r"\s*cc=\w+", "", u.trail)
            u.rule = "constbranch"
        else:
            u.dead = True
            u.rule = "constbranch"
        x.dead = True
        x.rule = "constbranch"


def dominators(blocks):
    allb = {b.idx for b in blocks}
    dom = {b.idx: set(allb) for b in blocks}
    if blocks:
        dom[blocks[0].idx] = {blocks[0].idx}
    changed = True
    while changed:
        changed = False
        for b in blocks[1:]:
            ps = [dom[p] for p in b.pred]
            new = set.intersection(*ps) if ps else set()
            new = new | {b.idx}
            if new != dom[b.idx]:
                dom[b.idx] = new
                changed = True
    return dom


def hoist_invariants(blocks, ins):
    """the loop phase (GoptOptimizeLoop 10b501b0, invariant code motion): an address `v + K` computed in a loop
    whose v the loop never writes is computed once in the loop's landing pad, on line 0; sweep 2 then removes
    the copies in the loop [C: opt.md 1 3k; M: the LoptInitFunc / LoptTermFunc dumps]"""
    dom = dominators(blocks)
    byidx = {b.idx: b for b in blocks}
    loops = defaultdict(set)
    for b in blocks:
        for h in b.succ:
            if h in dom[b.idx]:           # back edge b -> h
                body, work = {h, b.idx}, [b.idx]
                while work:
                    n = work.pop()
                    if n == h:
                        continue
                    for p in byidx[n].pred:
                        if p not in body:
                            body.add(p)
                            work.append(p)
                loops[h] |= body
    F = Facts(ins)
    for h, body in sorted(loops.items(), key=lambda kv: len(kv[1])):
        outside = [p for p in byidx[h].pred if p not in body]
        if len(outside) != 1:
            continue
        pre = byidx[outside[0]]
        written = {leaf(o) for n in body for x in byidx[n].ins if not x.dead for o in x.dsts if not is_mem(o)}
        done = set()
        for n in sorted(body):
            for x in byidx[n].ins:
                if x.dead or x.op != "OPADD" or len(x.srcs) != 2 or len(x.dsts) != 1:
                    continue
                v, k = leaf(x.srcs[0]), leaf(x.srcs[1])
                if not CONST_RE.match(k) or CONST_RE.match(v) or v in written or TMP_RE.match(v) or \
                        not (F.register_var(v) or v == "_self"):
                    continue
                key = (v, k, ty(x.dsts[0]))
                if key in done:
                    continue
                done.add(key)
                z = new_ins("OPADD", "0", list(x.dsts), list(x.srcs), rule="licm")
                z.blk = pre.idx
                j = len(pre.ins)
                while j > 0 and (pre.ins[j - 1].op in ("OPBRANCH", "OPGOTO", "jmp", "OPSWITCH") or
                                 (pre.ins[j - 1].op == "OPCMP" and j == len(pre.ins) - 1)):
                    j -= 1
                pre.ins.insert(j, z)
                ins.append(z)


def natural_loops(blocks):
    """natural loops of the flow graph, inner (smaller) first: (header, latch blocks, body) per header"""
    dom = dominators(blocks)
    byidx = {b.idx: b for b in blocks}
    loops = {}
    for b in blocks:
        for h in b.succ:
            if h in dom[b.idx]:           # back edge b -> h
                body, work = {h, b.idx}, [b.idx]
                while work:
                    n = work.pop()
                    if n == h:
                        continue
                    for p in byidx[n].pred:
                        if p not in body:
                            body.add(p)
                            work.append(p)
                lt, bd = loops.get(h, ([], set()))
                loops[h] = (lt + [b.idx], bd | body)
    return sorted(((h, lt, bd) for h, (lt, bd) in loops.items()), key=lambda z: (len(z[2]), z[0])), dom


def loop_iv_lines(blocks, ins, loops, done):
    """LoptStrengthReduce / LoptBuildAddressModes (opt.md 8.4): an address computed from a basic induction
    variable v (its one definition in the loop is `v = v + c`) is strength-reduced and, when the reduced pointer
    is given up again, rebuilt while the line is the loop's bottom test. So `v * c`, `(v * c) + w` (w invariant)
    and `v + c` (other than the increment's own value) take the line of the latch's branch. `v + w` keeps its
    line. Inner loops first; a tuple relabelled by an inner loop keeps that line [M: the LoptInitFunc /
    LoptTermFunc dumps, 56 of 72 such tuples on sym40 + sym40b; the rest are reduced pointers kept]"""
    byidx = {b.idx: b for b in blocks}
    for h, latches, body in loops:
        if len(latches) != 1:
            continue
        lb = byidx[latches[0]]
        br = [x for x in lb.ins if not x.dead and x.op in ("OPBRANCH", "OPGOTO")]
        if not br:
            continue
        ll = br[-1].line
        L = [x for n in sorted(body) for x in byidx[n].ins if not x.dead]
        defs = defaultdict(list)
        for x in L:
            for o in x.dsts:
                if not is_mem(o) and not o.startswith("pas"):
                    defs[leaf(o)].append(x)
        tdef = {leaf(x.dsts[0]): x for x in L if x.dsts and is_tmp(x.dsts[0]) and len(defs[leaf(x.dsts[0])]) == 1}
        ivs, incs = {}, set()
        for v, ds in defs.items():
            if is_tmp(v) or len(ds) != 1 or not is_local(v):
                continue
            x = ds[0]
            y = None
            if x.op == "OPASSIGN" and len(x.srcs) == 1 and leaf(x.srcs[0]) in tdef:
                y = tdef[leaf(x.srcs[0])]
            elif x.op in ("OPADD", "OPSUB"):
                y = x
            if y is not None and y.op in ("OPADD", "OPSUB") and len(y.srcs) == 2 and leaf(y.srcs[0]) == v and \
                    is_const(y.srcs[1]):
                ivs[v] = (y.op, leaf(y.srcs[1]))
                incs.add(id(y))
        if not ivs:
            continue

        def inv(o):
            return is_const(o) or (not is_tmp(o) and not is_mem(o) and leaf(o) not in defs)
        scaled = set()
        for x in L:
            if id(x) in incs or id(x) in done or x.op not in ("OPMUL", "OPADD") or len(x.srcs) != 2 or \
                    len(x.dsts) != 1 or not is_tmp(x.dsts[0]):
                continue
            a, b = leaf(x.srcs[0]), leaf(x.srcs[1])
            hit = False
            if x.op == "OPMUL":
                hit = (a in ivs and is_const(x.srcs[1])) or (b in ivs and is_const(x.srcs[0]))
                if hit:
                    scaled.add(leaf(x.dsts[0]))
            else:
                if (a in scaled and inv(x.srcs[1])) or (b in scaled and inv(x.srcs[0])):
                    hit = True
                elif a in ivs and is_const(x.srcs[1]) and ivs[a] != ("OPADD", b) or \
                        b in ivs and is_const(x.srcs[0]) and ivs[b] != ("OPADD", a):
                    hit = True
            if hit and x.line != ll:
                x.line = ll
                x.rule = "loop-iv"
                done.add(id(x))


def _subst_name(o, old, new):
    return re.sub(r"(?<![\w@$])%s:" % re.escape(old), new + ":", o)


def _subst_uses(x, old, new):
    """read `new` where x reads `old` (plain sources and memory operands' base / index)"""
    x.srcs = [_subst_name(o, old, new) for o in x.srcs]
    x.dsts = [_subst_name(o, old, new) if is_mem(o) else o for o in x.dsts]


def loop_counted(byidx, h, latches, body):
    """LoptCalcLoopCount (10b3fe50): the tail block is the loop's only exit and the header has two predecessors;
    otherwise LoptOptimizeLoop skips strength reduction [C]"""
    if len(latches) != 1:
        return False
    exb = {n for n in body if any(s_ not in body for s_ in byidx[n].succ)}
    return exb == {latches[0]} and len(byidx[h].pred) == 2


def loop_sr(blocks, ins, lp, done):
    """LoptStrengthReduce (10b3e000) / LoptCombineInductionVariables (10b46c00) / LoptEliminateInductionVariables
    (10b40c00) / LoptBuildAddressModes (10b47a90), for a pointer induction variable v (one definition in the
    loop, `v = v + c`) and its candidates `t = v + d`:
    - each distinct `v + d` becomes an induction variable; Combine merges those with the same step: the list in
      tuple order, the one with fewer uses (the list at SYM +0x5c) is rewritten from the other, on a tie the
      later survives and takes the other's uses [C: the count test at 10b46e2a]; so with one use each the
      second candidate is the survivor P, started in the landing pad as `v + d_P` [M: the order of
      LoptFindCandidates' list is not read; tuple order fits 6 of 6 loops]
    - LoptBuildAddressModes gives P up again (back to `[v + d]`, OPT_LOOP_IV's lines) when v survives and
      every use is an address; the pointer stays [M, from the dumps; the code's use test is not read] when
      (OPT_LOOP_SR_ELIM) v has no use but the candidates and its increment and is dead after the loop: v is
      eliminated, P's step replaces v's; (OPT_LOOP_SR_VALUE) a candidate's value is used other than as an address
      (a compare, an argument, a copy into a variable whose uses are not all addresses); (OPT_LOOP_SR_PAIR)
      another basic induction variable w with the same step and an initial value at a constant distance has
      candidates too: the two are combined, the one with fewer uses is rewritten from P and its step deleted,
      its candidates come first in the survivor order.
    - a candidate `v + d` becomes `P + (d - d_P)` on its own line, or P itself; a copy `w = t` into a variable
      is deleted and w read as P; P is stepped right after the kept variable's increment, on its line; the pad
      tuples take the line of the preheader's first tuple (the line LoptStrengthReduce sets from the loop's
      first block) [C: 10b3e031]"""
    h, latches, body = lp
    byidx = {b.idx: b for b in blocks}
    if LOOP_SR_COUNTED and not loop_counted(byidx, h, latches, body):
        return
    outside = [p for p in byidx[h].pred if p not in body]
    if len(outside) != 1:
        return
    L = [x for n in sorted(body) for x in byidx[n].ins if not x.dead]
    defs = defaultdict(list)
    for x in L:
        for o in x.dsts:
            if not is_mem(o) and not o.startswith("pas"):
                defs[leaf(o)].append(x)
    tdef = {leaf(x.dsts[0]): x for x in L if x.dsts and is_tmp(x.dsts[0]) and len(defs[leaf(x.dsts[0])]) == 1}
    ivs = {}
    for v, ds in defs.items():
        if is_tmp(v) or len(ds) != 1 or not is_local(v):
            continue
        x = ds[0]
        y = tdef.get(leaf(x.srcs[0])) if x.op == "OPASSIGN" and len(x.srcs) == 1 else None
        if y is None or y.op != "OPADD" or len(y.srcs) != 2 or leaf(y.srcs[0]) != v or not is_const(y.srcs[1]) \
                or ty(y.srcs[0]) != "1004":
            continue
        ivs[v] = (x, y, int(leaf(y.srcs[1])))
    if not ivs:
        return
    pos = {id(x): i for i, x in enumerate(L)}
    LIN = liveness(blocks, None)
    exits_to = {s_ for n in body for s_ in byidx[n].succ if s_ not in body}
    info = {}
    for v, (x, y, step) in ivs.items():
        cands, other = [], []
        for z in L:
            if z is x or z is y or id(z) in done:
                continue
            if z.op == "OPADD" and len(z.srcs) == 2 and leaf(z.srcs[0]) == v and is_const(z.srcs[1]) and \
                    len(z.dsts) == 1 and is_tmp(z.dsts[0]):
                cands.append(z)
            elif v in uses_of(z):
                other.append(z)
        if cands:
            info[v] = (cands, other, any(v in LIN[e] for e in exits_to))

    def init_of(v):
        # v's value entering the loop: `v = t`, `t = X + c` (or `v = X`) at the end of the preheader
        pre = byidx[outside[0]]
        seq = []
        b = pre
        for _ in range(4):
            seq = [z for z in b.ins if not z.dead] + seq
            if len(b.pred) != 1:
                break
            b = byidx[b.pred[0]]
        for z in reversed(seq):
            if writes(z, v):
                if z.op != "OPASSIGN" or len(z.srcs) != 1:
                    return None
                o = z.srcs[0]
                if is_tmp(o):
                    d = [q for q in seq if q.dsts and leaf(q.dsts[0]) == leaf(o)]
                    if d and d[-1].op == "OPADD" and len(d[-1].srcs) == 2 and is_const(d[-1].srcs[1]):
                        return leaf(d[-1].srcs[0]), int(leaf(d[-1].srcs[1]))
                    return None
                if is_mem(o) or is_const(o):
                    return None
                return leaf(o), 0
        return None

    def addr_init(v):
        b = byidx[outside[0]]
        for _ in range(4):
            for z in reversed([q for q in b.ins if not q.dead]):
                if writes(z, v):
                    if z.op == "OPASSIGN" and len(z.srcs) == 1 and z.sattr(0) == "&" and not is_mem(z.srcs[0]):
                        return leaf(z.srcs[0])
                    return None
            if len(b.pred) != 1:
                return None
            b = byidx[b.pred[0]]
        return None

    def addr_only(t, seen=0):
        # every use of t in the loop is a memory operand's base, or a copy into a variable read only so
        for z in L:
            if id(z) in done:
                continue
            for o in z.srcs + [d for d in z.dsts if is_mem(d)]:
                if is_mem(o):
                    continue
                if leaf(o) != t:
                    continue
                if z.op == "OPASSIGN" and len(z.dsts) == 1 and not is_mem(z.dsts[0]) and \
                        not is_tmp(z.dsts[0]):
                    return False      # copied into a variable (a derived induction variable)
                if z.op == "OPCMP" or LOOP_SR_VALUE == "all":
                    return False
        return True

    br = [z for z in byidx[latches[0]].ins if not z.dead and z.op in ("OPBRANCH", "OPGOTO")]
    latch_line = br[-1].line if br else None
    handled = set()
    groups, fold_back = [], []
    if LOOP_SR_PAIR:
        bystep = defaultdict(list)
        for v in info:
            bystep[ivs[v][2]].append(v)
        for step, vs in bystep.items():
            if len(vs) < 2:
                continue
            inits = {v: init_of(v) for v in vs}
            vs = [v for v in vs if inits[v] is not None]
            base = defaultdict(list)
            for v in vs:
                base[inits[v][0]].append(v)
            for X, ws in base.items():
                if len(ws) < 2:
                    continue
                ws = sorted(ws, key=lambda v: pos[id(info[v][0][0])])
                nuse = {v: len(info[v][0]) + len(info[v][1]) for v in ws}
                keep = ws[0]
                for v in ws[1:]:          # Combine: fewer uses is rewritten, a tie keeps the later
                    if nuse[v] >= nuse[keep]:
                        keep = v
                rep = [v for v in ws if v != keep]
                groups.append((keep, rep, {v: inits[v][1] - inits[keep][1] for v in ws}))
                handled |= set(ws)
    for v in info:
        if v in handled:
            continue
        cands, other, liveout = info[v]
        elim = LOOP_SR_ELIM and not other and not liveout
        val = LOOP_SR_VALUE and any(not addr_only(leaf(c.dsts[0])) for c in cands)
        if elim or val:
            groups.append((v, [], {v: 0}, elim, val and not elim))
        elif LOOP_SR_COPY:
            fold_back.append(v)

    def survivor(order):
        cnt, first = {}, []
        for d, c in order:
            if d not in cnt:
                first.append(d)
                cnt[d] = 0
            cnt[d] += 1
        cur = first[0]
        for d in first[1:]:
            if LOOP_SR_ORDER == "fold":
                if cnt[d] < cnt[cur]:
                    cnt[cur] += cnt[d]
                else:
                    cnt[d] += cnt[cur]
                    cur = d
            elif LOOP_SR_ORDER == "min":
                cur = min(cur, d)
        return cur
    for v in fold_back:
        # LoptBuildAddressModes gives the pointer up: the survivor's candidate reads `v + d` again; every other
        # candidate's IV copy (`t' = IV`, inserted after it by LoptStrengthReduce) stays as `t' = v + d`
        order = [(int(leaf(c.srcs[1])), c) for c in sorted(info[v][0], key=lambda z: pos[id(z)])]
        K = survivor(order)
        for d, c in order:
            if d == K:
                continue
            t = leaf(c.dsts[0])
            tn = new_temp()
            z = new_ins("OPASSIGN", c.line, [tn + ":" + ty(c.dsts[0])], [c.dsts[0]], rule="loop-sr-copy")
            b = next(bb for bb in blocks if c in bb.ins)
            k = b.ins.index(c)
            z.blk = b.idx
            for q in b.ins[k + 1:]:
                if q.dead:
                    continue
                _subst_uses(q, t, tn)
                if any(not is_mem(o) and leaf(o) == t for o in q.dsts):
                    break
            b.ins.insert(k + 1, z)
            ins.append(z)
            done.add(id(z))
    for g in groups:
        valk = False
        if len(g) == 3:
            keep, rep, diff = g
            elim_keep = False
        else:
            keep, rep, diff, elim_keep, valk = g
        step = ivs[keep][2]
        # the survivor: the replaced variables' candidates first, then the kept one's, each in tuple order
        order = []
        for v in rep + [keep]:
            order += [(diff[v] + int(leaf(c.srcs[1])), c) for c in sorted(info[v][0], key=lambda z: pos[id(z)])]
        K = survivor(order)
        pad = loop_pad(blocks, ins, h, body)
        if pad is None:
            return
        byidx[pad.idx] = pad
        src_b = pad if any(not z.dead for z in pad.ins if z.line != "0") else byidx[pad.pred[0]]
        fl = [z for z in src_b.ins if not z.dead and z.line != "0"]
        pline = fl[0].line if fl else "0"
        P = new_temp()
        single = not rep and len([c for d, c in order if d == K]) >= 1
        hp = leaf([c for d, c in order if d == K][0].dsts[0]) if single else new_temp()
        a1 = new_ins("OPADD", pline, [hp + ":1004"], [keep + ":1004", "%d:1004" % K], rule="loop-sr")
        if LOOP_SR_ADDRINIT and elim_keep:    # v starts as an address (`v = &X`): LoptGenExpression builds
            ai = addr_init(keep)              # the start from it, `&X + d` [M: sym40b 010fd4c0]
            if ai:
                a1.srcs[0] = ai + ":1004"
                a1.set_sattr(0, "&")
        a2 = new_ins("OPASSIGN", pline, [P + ":1004"], [hp + ":1004"], rule="loop-sr")
        j = len(pad.ins)
        while j > 0 and pad.ins[j - 1].op in ("OPBRANCH", "OPGOTO", "jmp", "OPSWITCH", "OPCMP"):
            j -= 1
        for z in (a1, a2):
            z.blk = pad.idx
            pad.ins.insert(j, z)
            j += 1
            ins.append(z)

        def rename_after(c, t, new):
            b = next(bb for bb in blocks if c in bb.ins)
            k = b.ins.index(c)
            for z in b.ins[k + 1:]:
                if z.dead:
                    continue
                _subst_uses(z, t, new)
                if any(not is_mem(o) and leaf(o) == t for o in z.dsts):
                    break
            for z in L:                   # a copy of the candidate into a variable: the variable is P too
                if not z.dead and z.op == "OPASSIGN" and len(z.srcs) == 1 and leaf(z.srcs[0]) == new and \
                        len(z.dsts) == 1 and not is_mem(z.dsts[0]) and not is_tmp(z.dsts[0]) and \
                        len(defs[leaf(z.dsts[0])]) == 1:
                    w = leaf(z.dsts[0])
                    z.dead = True
                    z.rule = "loop-sr"
                    for q in L:
                        if not q.dead:
                            _subst_uses(q, w, new)
        for d, c in order:
            done.add(id(c))
            t = leaf(c.dsts[0])
            if d == K:
                c.dead = True
                c.rule = "loop-sr"
                rename_after(c, t, P)
            else:
                c.srcs = [P + ":1004", "%d:%s" % (d - K, ty(c.srcs[1]))]
                c.rule = "loop-sr"
                if valk and LOOP_SR_VALLINE and latch_line:   # the pointer kept for the exit test: the others
                    c.line = latch_line                       # are rebuilt on the test's line [M: 0098b940]
                rename_after(c, t, t)
        # the replaced variables: their other uses read P + (diff - K); their increment goes
        for v in rep:
            for z in info[v][1]:
                if z.dead:
                    continue
                k = diff[v] - K
                if k == 0:
                    _subst_uses(z, v, P)
                    continue
                tn = new_temp()
                a = new_ins("OPADD", z.line, [tn + ":1004"], [P + ":1004", "%d:1004" % k], rule="loop-sr")
                b = next(bb for bb in blocks if z in bb.ins)
                a.blk = b.idx
                b.ins.insert(b.ins.index(z), a)
                ins.append(a)
                done.add(id(a))
                _subst_uses(z, v, tn)
            x, y, _ = ivs[v]
            x.dead = y.dead = True
            x.rule = y.rule = "loop-sr"
        x, y, _ = ivs[keep]
        b = next(bb for bb in blocks if x in bb.ins)
        k = b.ins.index(x) + 1
        i1 = new_ins("OPADD", x.line, [new_temp() + ":1004"], [P + ":1004", "%d:1004" % step], rule="loop-sr")
        i2 = new_ins("OPASSIGN", x.line, [P + ":1004"], [i1.dsts[0]], rule="loop-sr")
        for z in (i1, i2):
            z.blk = b.idx
            b.ins.insert(k, z)
            k += 1
            ins.append(z)
            done.add(id(z))
        if elim_keep:
            x.dead = y.dead = True
            x.rule = y.rule = "loop-sr"


def loop_pad(blocks, ins, h, body):
    """the loop's landing pad: the one block outside the loop that enters the header, when the header is its only
    successor; otherwise a new block between them (appended to `blocks`, so blocks[idx] still holds)"""
    byidx = {b.idx: b for b in blocks}
    outside = [p for p in byidx[h].pred if p not in body]
    if len(outside) != 1:
        return None
    pre = byidx[outside[0]]
    if pre.succ == [h]:
        return pre
    pad = Block(len(blocks))
    blocks.append(pad)
    pre.succ = [pad.idx if s_ == h else s_ for s_ in pre.succ]
    hb = byidx[h]
    hb.pred = [pad.idx if p == pre.idx else p for p in hb.pred]
    pad.pred, pad.succ = [pre.idx], [h]
    return pad


def loop_icm(blocks, ins, lp, dom, inner):
    """GoptCodeMotionBlock (10b504c0) / GoptInvariantCodeMotion (10b51a60) over the loop's blocks in order: a
    tuple whose one destination is a hash temp (not an OPASSIGN), whose expression is loop-invariant
    (GdfCalcLoopAvail: no operand variable written in the loop, a load not killed in the loop), whose hash-temp
    operands are available at the end of the landing pad, and that has no side effect, moves to the end of the
    landing pad on line 0, if its block dominates every exit of the loop (LoptBlockDominatesAllExits) or its
    temp is already available at the end of the pad. A too-cheap tuple (+0x1d = 3) would be copied, but that mark
    is set by sweep 2 (GoptCheckTooCheapCse), which has not run yet; so every tuple moves. OPPAREN has no hash
    entry (+0x18) and stays. A moved temp is then available at the pad [C: 10b50000.c; OPT_LOOP_ICM=all also walks inner loops' blocks]"""
    h, latches, body = lp
    byidx = {b.idx: b for b in blocks}
    H, kill, gen, IN, OUT, clos = hash_avail(blocks, ins)
    outside = [p for p in byidx[h].pred if p not in body]
    if len(outside) != 1:
        return
    L = [x for n in sorted(body) for x in byidx[n].ins if not x.dead]
    # GdfCalcLoopAvail: the hash temps no tuple of the loop kills
    inv = set(H)
    for x in L:
        inv = kill(inv, x)
    if LOOP_ICM_VIEW and SYMTAB[0]:      # a write to a view's base or to an overlapping field [C: ItfPartialInterf]
        wr = {leaf(o) for x in L for o in x.dsts if not is_mem(o) and not o.startswith("pas") and not is_tmp(o)}
        wr = {w for w in wr if w in SYMTAB[0]}
        inv = {t for t in inv if not any(v in SYMTAB[0] and sym_overlap(v, w) for v in clos(t)[0] for w in wr)}
    if LOOP_ICM_ALIAS and any(x.op in ("OPCALL", "OPASM") or any(is_mem(o) for o in x.dsts) for x in L):
        inv = {t for t in inv if not any(sym_memlike(n) for n in clos(t)[0])}
    exits = [n for n in body if any(s_ not in body for s_ in byidx[n].succ)]
    padav = set(OUT[outside[0]] or ())
    F = Facts(ins)
    pad = None
    hoisted = {}
    for n in sorted(body):
        if LOOP_ICM != "all" and n in inner:
            continue
        b = byidx[n]
        domx = all(n in dom[e] for e in exits)
        for x in list(b.ins):
            if x.dead or x.op in ("OPASSIGN", "OPPAREN") or x.op not in HASHOPS or len(x.dsts) != 1 or \
                    is_mem(x.dsts[0]):
                continue
            t = leaf(x.dsts[0])
            if t not in H or t not in inv or side_effect(x, F):
                continue
            if x.op == "OPCONVERT" and (ty(x.dsts[0]).startswith("5") or ty(x.srcs[0]).startswith("5")):
                continue                  # float converts stay [M]
            ops = [m for o in x.srcs for m in names_in(o) if m in H]
            if any(m not in padav for m in ops):
                continue
            if not (domx or t in padav):
                continue
            if pad is None:
                pad = loop_pad(blocks, ins, h, body)
                if pad is None:
                    return
                byidx[pad.idx] = pad
            if t in hoisted:              # already in the pad: the later one replaces it
                x.dead = True
                x.rule = "licm"
                continue
            b.ins.remove(x)
            z = x
            z.line = "0"
            z.rule = "licm"
            z.blk = pad.idx
            j = len(pad.ins)
            while j > 0 and pad.ins[j - 1].op in ("OPBRANCH", "OPGOTO", "jmp", "OPSWITCH"):
                j -= 1
            while j > 0 and pad.ins[j - 1].op == "OPCMP" and j < len(pad.ins):
                j -= 1
            pad.ins.insert(j, z)
            hoisted[t] = z
            padav.add(t)


def value_form(xs):
    """GoptOptimizeBlock's folding writes a constant operand in the value form: `x - c` -> `x + -c`, `c + x` ->
    `x + c` (signed 4-byte) [M: the forms at LoptTermFunc]"""
    sub_to_add(xs)
    for x in xs:
        if not x.dead and x.op == "OPADD" and len(x.srcs) == 2 and is_const(x.srcs[0]) and \
                not is_const(x.srcs[1]) and not is_mem(x.srcs[1]) and ty(x.srcs[0]) in SUB_ADD_TYPES and \
                x.sattr(0) is None and x.sattr(1) is None:
            x.srcs = [x.srcs[1], x.srcs[0]]
            x.rule = x.rule or "value-form"


def loop_phase(blocks, ins, full=False):
    """GoptOptimizeLoop (10b501b0) per loop, inner first: GoptCodeMotionBlock / GoptInvariantCodeMotion over the
    loop's blocks, then LoptOptimizeLoop (opt.md 8)"""
    loops, dom = natural_loops(blocks)
    done = set()
    for i, lp in enumerate(loops):
        if LOOP_ICM:
            inner = set()
            for lq in loops[:i]:
                if lq[2] < lp[2]:
                    inner |= lq[2]
            loop_icm(blocks, ins, lp, dom, inner)
            dom = dominators(blocks)
        if LOOP_SR:
            loop_sr(blocks, ins, lp, done)
        if LOOP_IV:
            loop_iv_lines(blocks, ins, [lp], done)
        if LOOP_SWEEP:                    # LoptOptimizeBlocks: GoptOptimizeBlock over the loop's blocks [C]
            byidx = {b.idx: b for b in blocks}
            value_form([x for n in lp[2] for x in byidx[n].ins if not x.dead])
    if full and LOOP_SR_FWD:              # later in G2 the IV copies are forwarded into their one reader and go
        for b in blocks:                  # [M: B2's dumps at GoptTermFunc read `[v + d]` directly]
            for z in list(b.ins):
                if z.dead or z.rule != "loop-sr-copy":
                    continue
                tn, t = leaf(z.dsts[0]), leaf(z.srcs[0])
                k = b.ins.index(z)
                for q in b.ins[k + 1:]:
                    if q.dead:
                        continue
                    _subst_uses(q, tn, t)
                    if any(not is_mem(o) and leaf(o) in (t, tn) for o in q.dsts):
                        break
                z.dead = True


def dce_noload(blocks, ins):
    """dead definitions, leaving those whose value comes from memory (measured: c2 keeps them here) [M]"""
    F = Facts(ins)
    LIN = liveness(blocks, F)

    def reads_mem(x, depth=0):
        if any(is_mem(o) for o in x.srcs) or x.op in ("OPLOAD", "OPCALL", "OPINTRINSIC"):
            return True
        if depth > 20:
            return False
        for o in x.srcs:
            ds = [z for z in F.defs.get(leaf(o), []) if not z.dead] if TMP_RE.match(leaf(o)) else []
            if len(ds) == 1 and reads_mem(ds[0], depth + 1):
                return True
        return False
    for _ in range(4):
        ch = False
        for b in blocks:
            live = set()
            for s_ in b.succ:
                live |= LIN[s_]
            for x in reversed(b.ins):
                if x.dead:
                    continue
                ds = [leaf(o) for o in x.dsts if not is_mem(o) and not o.startswith("pas")]
                if not side_effect(x, F) and ds and not any(d in live for d in ds) and \
                        not (not TMP_RE.match(ds[0]) and reads_mem(x)):
                    x.dead = True
                    x.rule = "dead"
                    ch = True
                    continue
                for d in ds:
                    live.discard(d)
                live |= set(uses_of(x))
        if not ch:
            break
        F = Facts(ins)
        LIN = liveness(blocks, F)


def thread_const_branches(blocks, ins):
    """sweep 1 threads a branch on a variable through the predecessors that set it to a constant: `f = 1` then
    the join `if (f != 0)`: that predecessor jumps straight to the decided successor (a `jmp` on the compare's
    line when it fell through); when every predecessor is threaded the compare and branch go, and f is dead
    [M: 005ed750 `_il2c_f1`, HshBuildTable -> GoptRemoveAssumes]"""
    F = Facts(ins)
    byidx = {b.idx: b for b in blocks}
    lab = {n: b.idx for b in blocks for n in b.labels}
    for b in blocks:
        live = [x for x in b.ins if not x.dead]
        pre = live[:-2] if THREAD_PREFIX else []
        if any(z.op != "OPASSIGN" or len(z.srcs) != 1 or not CONST_RE.match(leaf(z.srcs[0])) or
               is_mem(z.srcs[0]) or is_mem(z.dsts[0]) or not F.register_var(leaf(z.dsts[0])) for z in pre):
            continue
        live = live[len(pre):]
        if len(live) != 2 or live[0].op != "OPCMP" or live[1].op != "OPBRANCH" or len(live[0].srcs) != 2:
            continue
        c, br = live
        if any(writes(z, leaf(c.srcs[0])) for z in pre):
            continue
        v, k = leaf(c.srcs[0]), leaf(c.srcs[1])
        if not CONST_RE.match(k) or TMP_RE.match(v) or CONST_RE.match(v) or not F.register_var(v):
            continue
        if not any(leaf(o) == leaf(c.dsts[0]) for o in br.srcs):
            continue
        m = re.search(r"cc=(\w+)", br.trail)
        t = re.search(r"s0=(L\w+)", br.trail)
        if not m or m.group(1) not in CC_EVAL or not t or t.group(1) not in lab:
            continue
        taken_b, fall_b = lab[t.group(1)], b.idx + 1
        if fall_b not in byidx:
            continue
        threaded = []
        memo = {}

        def val_out(bi, depth=0):
            # the constant v holds at the end of block bi on every path, or None
            if bi in memo:
                return memo[bi]
            memo[bi] = None
            for z in reversed(byidx[bi].ins):
                if z.dead or not writes(z, v):
                    continue
                if z.op == "OPASSIGN" and len(z.srcs) == 1 and CONST_RE.match(leaf(z.srcs[0])) and \
                        not is_mem(z.srcs[0]):
                    memo[bi] = int(leaf(z.srcs[0]))
                return memo[bi]
            ps = byidx[bi].pred
            if not ps or depth > 30:
                return None
            vals = {val_out(q, depth + 1) for q in ps}
            memo[bi] = vals.pop() if len(vals) == 1 else None
            return memo[bi]
        for pi in list(b.pred):
            p_ = byidx[pi]
            val = val_out(pi)
            if val is None:
                continue
            threaded.append((p_, taken_b if CC_EVAL[m.group(1)](val, int(k)) else fall_b))
        if not threaded:
            continue
        gone = len(threaded) == len(b.pred)
        if pre and not gone:
            continue
        for p_, tgt in threaded:
            for z in pre:                 # the block's constant stores go with each threaded predecessor
                z2 = new_ins("OPASSIGN", z.line, list(z.dsts), list(z.srcs), z.trail, rule="thread")
                z2.blk = p_.idx
                lastp = [q for q in p_.ins if not q.dead]
                if lastp and lastp[-1].op in ("OPBRANCH", "jmp", "OPGOTO"):
                    p_.ins.insert(p_.ins.index(lastp[-1]), z2)
                else:
                    p_.ins.append(z2)
                ins.append(z2)
            lastp = [z for z in p_.ins if not z.dead]
            falls = p_.idx + 1 == b.idx and not (lastp and lastp[-1].op in ("jmp", "OPGOTO", "OPSWITCH") or
                                                  (lastp and lastp[-1].op == "OPBRANCH" and
                                                   lab.get((re.search(r"s0=(L\w+)", lastp[-1].trail) or
                                                            [None, None])[1]) == b.idx and False))
            if falls and lastp and lastp[-1].op == "OPBRANCH":
                falls = True
            if falls and not (gone and tgt == fall_b):
                tl = byidx[tgt].labels[0] if byidx[tgt].labels else "L%d" % tgt
                j = new_ins("jmp", c.line, [], ["s0:0", "->"], "s0=" + tl, rule="thread")
                j.blk = p_.idx
                p_.ins.append(j)
                ins.append(j)
            p_.succ = [tgt if s_ == b.idx else s_ for s_ in p_.succ]
            p_.succ = list(dict.fromkeys(p_.succ))
            b.pred = [q for q in b.pred if q != p_.idx]
            if p_.idx not in byidx[tgt].pred:
                byidx[tgt].pred.append(p_.idx)
        if gone:
            c.dead = br.dead = True
            c.rule = br.rule = "thread"
            for z in pre:
                z.dead = True
                z.rule = "thread"
            for s_ in b.succ:
                byidx[s_].pred = [q for q in byidx[s_].pred if q != b.idx]
            b.succ = []


def view_constants(blocks, ins):
    """GoptFindCopyValue (10b526e0) through an overlapping symbol (opt.md 14.8) [C, symtab]: a read of a view s
    of variable v that nothing writes, where v holds a constant c on every path, reads c >> 8*boff cut to the
    view's size (signed for a signed view type)"""
    F = Facts(ins)
    byidx = {b.idx: b for b in blocks}
    ch = False
    for b in blocks:
        for xi, x in enumerate(b.ins):
            if x.dead:
                continue
            for k, o in enumerate(x.srcs):
                if is_mem(o) or x.sattr(k) is not None:
                    continue
                n = leaf(o)
                vb = view_base(n)
                if not vb or F.defs.get(n):
                    continue
                v, boff, size = vb
                memo = {}

                def val_out(bi, depth=0, upto=None):
                    key = (bi, upto)
                    if key in memo:
                        return memo[key]
                    memo[key] = "busy"
                    zs = byidx[bi].ins if upto is None else byidx[bi].ins[:upto]
                    for z in reversed(zs):
                        if z.dead or not (writes(z, v) or writes(z, n)):
                            continue
                        memo[key] = None
                        if writes(z, v) and z.op == "OPASSIGN" and len(z.srcs) == 1 and \
                                not is_mem(z.srcs[0]) and CONST_RE.match(leaf(z.srcs[0])):
                            memo[key] = int(leaf(z.srcs[0]))
                        return memo[key]
                    ps = byidx[bi].pred
                    if not ps or depth > 200:
                        memo[key] = None
                        return None
                    vals = {val_out(q, depth + 1) for q in ps} - {"busy"}   # a loop back edge adds nothing
                    memo[key] = vals.pop() if len(vals) == 1 else None
                    return memo[key]
                c = val_out(b.idx, 0, xi)
                if c is None or c == "busy" or size not in (1, 2, 4):
                    continue
                c = (c >> (8 * boff)) & ((1 << (8 * size)) - 1)
                t = ty(o)
                if t.startswith("1") and c >= 1 << (8 * size - 1):
                    c -= 1 << (8 * size)
                x.srcs[k] = "%d:%s" % (c, t)
                x.rule = x.rule or "viewconst"
                ch = True
    return ch


def sub_to_add(ins):
    """the global optimizer's value form writes `x - c` as `x + -c` (signed 4-byte) [M: the 104 fitted `OPSUB x, c`
    at HshBuildTable are all OPADD at GoptTermFunc; OptFuncExpr turns them back, neg_sub]"""
    for x in ins:
        if x.dead or x.op != "OPSUB" or len(x.srcs) != 2 or is_mem(x.srcs[1]) or x.sattr(1) is not None:
            continue
        c = leaf(x.srcs[1])
        if CONST_RE.match(c) and ty(x.srcs[1]) in SUB_ADD_TYPES:
            x.op = "OPADD"
            x.srcs[1] = str(-int(c)) + ":" + ty(x.srcs[1])
            x.rule = x.rule or "sub-add"


def b2_hash(blocks, ins):
    """interval B2 in c2's own form: loads explicit, hash temps, sweep 1 propagation, sweep 2 CSE, webs, the
    local copy propagation"""
    unfold_loads(blocks, ins)
    hash_form(ins, blocks)
    if SUB_ADD:
        sub_to_add(ins)
    if VIEW_CONST and SYMTAB[0]:
        view_constants(blocks, ins)
    if BRANCH_FACTS:
        branch_facts(blocks, ins)
    for _ in range(HASH_ROUNDS):          # sweep 1: copy and constant propagation, folding
        if not (copy_prop(blocks, ins) | bool(fold(ins))):
            break
    if HASH_BRANCH:
        fold_const_branches(blocks, ins)
    if HASH_THREAD:
        thread_const_branches(blocks, ins)
    if HASH_LICM:
        hoist_invariants(blocks, ins)
    if HASH_DEADCOPY:
        dead_copies(blocks, ins)
    if "1" in G2_RDS:                     # GdfRemoveDeadStores after sweep 1 (GoptRemoveAssumes, 10b40000.c) [C]
        reverse_copy_prop(blocks, ins)
        rds_merge(blocks, ins)
    if G2_REHASH:                         # GoptRebuildHashTable after sweep 1 [C: 10b40000.c]
        hash_form(ins, blocks)
    if LOOP_ICM or LOOP_IV or LOOP_SWEEP or LOOP_SR:  # the loop phase: LoptInitFunc, GoptOptimizeLoop, LoptTermFunc
        loop_phase(blocks, ins, full=True)
    hash_cse(blocks, ins)
    if "2" in G2_RDS:                     # GdfRemoveDeadStores after sweep 2, before GoptRebuildSdsu [C]
        reverse_copy_prop(blocks, ins)
        rds_merge(blocks, ins)
    split_webs(blocks, ins)
    lcp_fold(blocks, ins)
    if HASH_DCE == "1":
        dce(blocks, ins)
    elif HASH_DCE == "noload":
        dce_noload(blocks, ins)


def sim_B(f, groups=ALL_GROUPS):
    """interval B as five groups of passes, in c2's order (opt.md 14.5): G1 GlobalOptimize up to HshBuildTable
    (init, folding, reverse copy propagation, dead stores, single-use substitution); G2 the hashed sweeps, loop
    phase and clean-up (copy and constant propagation, CSE); G3 OptFuncExpr; G4 Opeq, SizeOpt, Mul2Shift; G5
    AddrModes, the flow clean-up and MscBuildQuestion"""
    ins = [x.copy() for x in f.ins()]
    blocks = build_cfg(f.items, ins)
    SYMTAB[0] = getattr(f, "syms", {}) or {}
    G2_SEEN[0] = False
    SIM_GROUPS[0] = set(groups)
    F0 = Facts(ins)
    had_use = set()                       # calls whose result is copied into a variable read somewhere else
    for x in ins:
        if x.op == "OPCALL" and x.dsts and is_tmp(x.dsts[0]):
            us = F0.uses.get(leaf(x.dsts[0]), [])
            if len(us) == 1 and us[0].op == "OPASSIGN" and not is_mem(us[0].dsts[0]) and \
                    F0.uses.get(leaf(us[0].dsts[0])):
                had_use.add(id(x))

    def rounds(steps, n=8):
        for _ in range(n):
            ch = False
            for st in steps:
                ch |= bool(st(blocks, ins))
            if not ch:
                break
    if "G1" in groups and G1_CANON:
        unfold_loads(blocks, ins)         # GoptCanonicalize: every memory read its own OPLOAD [C]
    if "G1" in groups:
        reverse_copy_prop(blocks, ins)
        rc = [reverse_copy_prop] if RCP_ADJ else []   # GdfRemoveDeadStores runs again before SUCP#2 [C]
        if RCP_ADJ and RDS_EXT:
            rds_merge(blocks, ins)
            rc.append(rds_merge)
        rounds([lambda b, i: fold(i), sdsu, dce] + rc if G1_ONLY else
               [copy_prop, lambda b, i: fold(i), sdsu, dce] + rc, G1_ROUNDS)
    if "G1" in groups:
        drop_call_results(ins, had_use)
    if "G1" in groups and G1_CANON and not ("G2" in groups and HASH_B2):
        # scored (and handed to the round-4 G2) in the folded form: the OPLOADs go back as fold_loads does it
        live = fold_loads([x for b in blocks for x in b.ins if not x.dead])
        keep = {id(x) for x in live}
        for x in ins:
            if not x.dead and id(x) not in keep:
                x.dead = True
                x.rule = "lcp-fold"
        for b in blocks:
            b.ins = [x for x in b.ins if x.dead or id(x) in keep]
        ins[:] = live + [x for x in ins if x.dead]
    if "G2L" in groups:                   # the loop phase alone, on c2's own hash form (stage B2L)
        G2_SEEN[0] = True
        loop_phase(blocks, ins)
        ins[:] = [x for x in ins if not x.dead] + [x for x in ins if x.dead]
    if "G2" in groups and HASH_B2:
        G2_SEEN[0] = True
        if HASH_PRE_SDSU:
            for _ in range(8):
                if not (copy_prop(blocks, ins) | bool(fold(ins)) | bool(sdsu(blocks, ins)) | bool(dce(blocks, ins))):
                    break
        b2_hash(blocks, ins)
        ins[:] = [x for x in ins if not x.dead] + [x for x in ins if x.dead]
    elif "G2" in groups:
        G2_SEEN[0] = True
        if BRANCH_FACTS:
            branch_facts(blocks, ins)
        if ARGPAREN and "G3" in groups:
            arg_parens(ins)
        rounds([copy_prop, lambda b, i: fold(i), sdsu, dce])
        cse_addr(blocks, ins)
        if CSE_EXPR:
            cse_addr(blocks, ins)
        if LOADCSE:
            cse_loads(blocks, ins)
        dce(blocks, ins)
        drop_call_results(ins, had_use)
    if "G3" in groups:
        if NEG_SUB:
            neg_sub(ins)
        if TREE_LOADS:
            tree_loads(blocks, ins)
        if CANON_ADDR:
            canon_addr_order(ins)
        if ARGPAREN and "G2" not in groups:
            arg_parens(ins)
        if LEAF_PARENS:
            leaf_parens(ins)
    if "G4" in groups:
        two_address(blocks, ins)
        opeq(blocks, ins)
        if MUL2SHIFT:
            mul2shift(blocks, ins)
    if "G5" in groups:
        if INDEX:
            index_modes(blocks, ins)
        addrmodes(blocks, ins)
        if G5_FLOW:
            g5_flow(blocks, ins)
    if "G3" in groups:
        if FPAREN and not SDSU_PAREN:
            ins += float_parens(blocks, ins)
        if B_NARROW:
            a_narrow(ins)
    if "G4" in groups and OPCOPY:
        copy_first_operand(blocks, ins)
    if "G5" in groups and QUESTION:
        build_question(blocks, ins)
    if "G3" in groups:
        if B_COMMUTE:
            a_commute(ins)
        if STMT_LINES:
            statement_lines(blocks, ins)
        elif CONV_LINES:
            statement_lines(blocks, ins, {"OPCONVERT"})
    return ins


def simulate(stage, f):
    """returns the predicted instruction list for the later section"""
    if stage == "B":
        return sim_B(f)
    if stage in SUBSTAGES:
        return sim_B(f, SUBSTAGES[stage][2])
    if stage == "A":
        return sim_A(f)
    return [x.copy() for x in f.ins()]


# ---------------------------------------------------------------- driver

def run(stage, d, verbose=False, miss_cat=None, null=False, only=None):
    A, B = STAGES[stage] if stage in STAGES else SUBSTAGES[stage][:2]
    tot = Counter()
    mc = Counter()
    for path in sorted(glob.glob(os.path.join(d, "*.txt"))):
        if only and only not in path:
            continue
        S = sections(path) if stage in STAGES else window_sections(path)[0]
        if A not in S or B not in S:
            continue
        f = Func(S[A])
        fb = Func(S[B])
        if stage in SUBSTAGES and FOLD_LOADS and "G2L" not in SUBSTAGES[stage][2]:
            gs = SUBSTAGES[stage][2]
            if null or not ((HASH_B2 and "G2" in gs) or (G1_CANON and "G1" in gs)):
                f.items = fold_loads(f.items)   # the hash-form B2 starts from c2's own loads
            fb.items = fold_loads(fb.items)
        before = f.ins()
        after = fb.ins()
        pred = [x.copy() for x in before] if null else simulate(stage, f)
        c, missing, extra = score_func(before, pred, after)
        tot += c
        tot["funcs"] += 1
        for k, n in missing.items():
            mc[("missing", k[1])] += n
        for k, n in extra.items():
            mc[("extra", k[1])] += n
        if verbose:
            rules = {}
            for y in pred:
                if not y.dead:
                    rules.setdefault(y.line, set()).add(y.rule or "-")
            lines = sorted(set(k[0] for k in missing) | set(k[0] for k in extra), key=lambda l: int(l) if
                           l.isdigit() else 0)
            for l in lines:
                ms = [k for k in missing.elements() if k[0] == l]
                es = [k for k in extra.elements() if k[0] == l]
                if miss_cat and not any(miss_cat in str(k) for k in ms + es):
                    continue
                print("%s line %s  (rules: %s)" % (os.path.basename(path)[4:12], l, ",".join(sorted(rules.get(l, [])))))
                for k in ms:
                    print("    real %s" % fmt_key(k))
                for k in es:
                    print("    pred %s" % fmt_key(k))
    return tot, mc


def fmt_key(k):
    return "%s %s <- %s %s" % (k[1], " ".join(k[2]), " ".join(k[3]), " ".join(k[4]))


def report(stage, d, tot, mc, top=20):
    A, B = STAGES[stage] if stage in STAGES else SUBSTAGES[stage][:2]
    print("%s %s -> %s, %s (%d functions)" % (stage, A, B, os.path.relpath(d, ROOT), tot["funcs"]))
    print("  fate (per line and opcode): %d instructions, deleted %d (predicted %d, right %d), kept %d (right %d): "
          "%d of %d right" % (tot["n"], tot["deleted"], tot["deleted_pred"], tot["deleted_right"], tot["kept"],
                              tot["kept_right"], tot["deleted_right"] + tot["kept_right"], tot["n"]))
    print("  instructions after the pass (line, opcode, operands): %d of %d predicted (%d predicted in all); "
          "functions exact %d of %d" % (tot["out_right"], tot["out"], tot["out_pred"], tot["exact"], tot["funcs"]))
    print("  the same without the line: %d of %d" % (tot["out_noline_right"], tot["out"]))
    for k, v in mc.most_common(top):
        print("    %5d  %s" % (v, " ".join(k)))


def main(argv):
    verbose = "-v" in argv
    null = "--null" in argv
    miss = argv[argv.index("--miss") + 1] if "--miss" in argv else None
    only = argv[argv.index("--func") + 1] if "--func" in argv else None
    stages = [a for a in argv if a in STAGES or a in SUBSTAGES] or ["A", "B"]
    dirs = [a for a in argv if os.path.isdir(a)] or [os.path.join(ROOT, "work/c2model/layall40"),
                                                      os.path.join(ROOT, "work/c2model/layallh40")]
    for st in stages:
        for d in dirs:
            tot, mc = run(st, d, verbose, miss, null, only)
            report(st, d, tot, mc)


if __name__ == "__main__":
    main(sys.argv[1:])
