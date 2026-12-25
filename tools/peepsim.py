#!/usr/bin/env python3
"""peepsim.py: what c2 (15.00) does to the IL after register allocation, up to FgCodeMotion, predicted pass by pass.

Input: the layall exports (`c2trace.py il --at ...`, one file per function, sections `== @Pass@4  @func`, each the
IL at that pass's entry). For each interval between two dumped pass entries the simulator takes the IL at the
earlier section and predicts the IL at the later one at the instruction level: which instructions are deleted,
which change opcode and to what, which new instructions are inserted and where. Rules are stated in
docs/c2/isel.md section 11.4; each one is a function below.

Intervals (the passes that run inside each, il_pipeline.md 5d-5e):

    color   @Color          -> @dop2_CodegenUpdate        Color (SubsumeGlobregs, splits, FoldTooCheapDefs),
                                                          RewriteAsReal; reloads / exit-saves / airlocks from
            the later IL's registers (color_reloads; PEEP_COLOR_RELOAD, _STORE, _AIRLOCK, _DEAD, _PIECE = 0 to turn off);
            PEEP_COLOR_TRACE=auto|DIR: the split IL and int colours from `c2trace.py regs --pieces --spilldumps
            --export` snapshots instead (color_trace; auto: layall40 -> sp40lay, layallh40 -> sph40lay, sym40b -> sp40b);
            with PEEP_COLOR_CHAIN=1 the split IL and colours are colorsim --chain's (color_chain: only Color's input
            from the snapshot; PEEP_COLOR_CHAIN_KEEP=lifo|1|0: how rasim's fresh tuples map onto freed ones;
            round 19: lifo uses TupAlloc's per-size lists; PEEP_COLOR_CHAIN_SIZE=0 PEEP_COLOR_CHAIN_LIFO_ORDER=rev
            PEEP_COLOR_CHAIN_JMPFIRST=0 for round 18); PEEP_SYMTAB=auto: layall40 / layallh40 take each pass's
            S lines from sym40 / symh40; PEEP_SYMTAB=model: the fields predicted from the IL (symtab_model;
            round 21: from the earlier passes too, symtab_history; PEEP_SYMTAB=modelonly ignores dumped S lines;
            off one by one: PEEP_SYMTAB_HIST=0 (all of round 21), _REPL=0, _VIEW=0, _UNPLACED=0,
            _UNPLACED_T=0|1 (default read), _FIRST=0, _ANYBASE=0, PEEP_FRAME_ANYBASE=0; tried, off:
            PEEP_SYMTAB_GLOBAL=1, PEEP_SYMTAB_VIEW_ALL=1); round 22: PEEP_SYMTAB=first: the first dumped pass's S lines
            (own, or sym40 / symh40's for layall40 / layallh40) as c2's input, only c2's changes predicted (symtab_first;
            H2-H6 default off there, H1 on; PEEP_SYMTAB_FIRST_FIELDS, _FIRST_VIEWS, _FIRST_SELF)
    update  @dop2_CodegenUpdate -> @dop2_PostCodegenFlowOpts   scratch registers, x87 mapping, prologue/epilogue
            (GF numbers by RegSimpleAssignBody, predict_gf, then sim_x87map; PEEP_UPDATE_X87=rules: round-2 rules;
            PEEP_GF_ORDER=next: CmdGetNextPos round robin instead of the first free GF register; round-5 rules
            off one by one: PEEP_GF_BIND2=0, PEEP_GF_TIE=0, PEEP_GF_STORE=0, PEEP_GF_MEM=round|exposed|none,
            PEEP_GF_RESET=label, PEEP_UPDATE_EH=0; shrink-wrap: PEEP_SW=old for the round-2 region rules, round-6
            rules off one by one: PEEP_SW_PRE=0, PEEP_SW_EQUALIZE=0, PEEP_SW_ENDJCC=0, PEEP_SW_MERGE=0; round 13:
            PEEP_SW_ESPCOPY=0, PEEP_UPDATE_POSTSPILL=0, PEEP_GF_CALL=0, PEEP_UPDATE_NOBLK=0 (PEEP_UPDATE_EMPTYBLK=0),
            PEEP_UPDATE_SAVEORDER=0, PEEP_FLEX_NEW=0; round 14: PEEP_FLEX_CODE=0, PEEP_FLEX_WAIT=0, PEEP_SW_ENDCMP=0,
            PEEP_SW_ENDJCC=1 (the round-6 rule, now off), PEEP_UPDATE_CHAINGROUP=0, PEEP_FRAME_K4=0,
            PEEP_FRAME_REGLOCAL=0, PEEP_GF_TIELOAD=0 (PEEP_GF_TIELOAD_MEM=0: its memory-temporary half); round 15:
            PEEP_FRAME_K4ORDER=0, PEEP_SW_EQREST=0, PEEP_UPDATE_EXITORDER=0, PEEP_UPDATE_EMPTYEXIT=0,
            PEEP_UPDATE_EXITKEEP=0; round 16: PEEP_GF_SPILL=0, PEEP_UPDATE_SCRATCH=0)
    x87     the 1st -> 2nd FgCoalesceLabels after @dop2_CodegenUpdate (functions with x87 code only): X87MapGFxToSTx
            alone, GF form to ST form (PEEP_X87_SUCC=fall|taken: successor-list order)
    flow    @dop2_PostCodegenFlowOpts -> @dop2_CodegenFinish   the flow optimisations after codegen
    finish  @dop2_CodegenFinish -> @LateGlobalOptimize    LoFinalLower (isel.md 11.1), x87 peepholes
    lgo     @LateGlobalOptimize -> @dop2_FinalFlowOpts    LateGlobalOptimize (11.2); round 16: CleanSsa / PpSsaDeadStores on a global value
            numbering (lgo_cleanssa; off: PEEP_LGO_CLEANSSA=0, PEEP_LGO_DSE=0, PEEP_LGO_AGGR=0), the tail-call
            exit goto (PEEP_LGO_TAILEXIT=0)
    final   @dop2_FinalFlowOpts -> @FgCodeMotion          dop2_FinalFlowOpts (dead code, tail merge, inverted
                                                          branches; PEEP_FINAL_JCC=0: no jcc in FgTryTailMerge;
            round 18: PEEP_FINAL_CHM=0: no FgTryCommonHeadMerge at a label nothing falls into)

Matching: an instruction of the earlier IL survives when the later IL has a tuple with the same address and the
same source line (c2 frees tuples and reuses their addresses; a reused address carries another line). An
instruction of the later IL that is not a survivor is an insertion, placed after the last survivor before it.
A function is exact when every earlier instruction's fate (deleted, or its opcode) and every insertion (opcode,
in order, after the same survivor) is predicted.

    python3 tools/peepsim.py [-v] [--interval NAME[,NAME]] [--identity] [dir ...]
        default dirs: work/c2model/layall40 (fitted), work/c2model/layallh40 (unseen)
        -v: print the misses, grouped by kind
        --identity: predict no change at all (the baseline each interval's rules are measured against)
    The color interval always reads Color's choices (which names share a register) from the later IL: it
    replays the allocator's outcome and predicts what follows from it, it does not allocate.
"""
import glob
import os
import json
import re
import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import seqmatch
from collections import Counter, defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

INTERVALS = [
    ("color", "@Color@4", "@dop2_CodegenUpdate@4"),
    ("update", "@dop2_CodegenUpdate@4", "@dop2_PostCodegenFlowOpts@4"),
    ("x87", "@dop2_CodegenUpdate@4+1", "@dop2_CodegenUpdate@4+2"),
    ("flow", "@dop2_PostCodegenFlowOpts@4", "@dop2_CodegenFinish@4"),
    ("finish", "@dop2_CodegenFinish@4", "@LateGlobalOptimize@16"),
    ("lgo", "@LateGlobalOptimize@16", "@dop2_FinalFlowOpts@4"),
    ("final", "@dop2_FinalFlowOpts@4", "@FgCodeMotion@4"),
]


# ---------------------------------------------------------------- parsing

class Opnd:
    """one operand token: `ecx=t5:1004`, `[esi=_self:1004+12]:1004`, `-1:1004`, `cc_zf=t65:9000`"""
    __slots__ = ("text", "reg", "name", "ty", "mem", "base", "index", "scale", "disp")

    def __init__(self, text):
        self.text = text
        self.reg = self.name = self.base = self.index = None
        self.mem = text.startswith("[")
        self.scale, self.disp = 1, 0
        if self.mem:
            inner, _, ty = text[1:].rpartition("]:")
            self.ty = ty
            parts = re.split(r"\+(?=[^+]*$)", inner)       # last '+' separates the displacement
            body, disp = (parts[0], parts[1]) if len(parts) == 2 and re.fullmatch(r"-?\d+", parts[1]) else (inner, "0")
            self.disp = int(disp)
            terms = body.split("+") if body else []
            for t in terms:
                m = re.fullmatch(r"(.*)\*(\d+)", t)
                if m:
                    self.index, self.scale = m.group(1), int(m.group(2))
                elif self.base is None:
                    self.base = t
                else:
                    self.index = t
            return
        body, _, ty = text.rpartition(":")
        self.ty = ty
        if "=" in body:
            self.reg, _, self.name = body.partition("=")
        else:
            self.name = body

    @property
    def size(self):
        return int(self.ty[-1]) if self.ty and self.ty[-1].isdigit() and len(self.ty) == 4 else 0

    @property
    def isimm(self):
        return not self.mem and self.reg is None and re.fullmatch(r"-?\d+", self.name or "") is not None

    @property
    def imm(self):
        return int(self.name)

    def __repr__(self):
        return self.text


class Ins:
    __slots__ = ("kind", "tup", "op", "line", "x", "dsts", "srcs", "trail", "text", "pos")

    def __init__(self, text, pos):
        self.text = text
        self.pos = pos
        w = text.split()
        self.kind = w[0]
        self.tup = w[1] if len(w) > 1 else ""
        self.op = w[2] if len(w) > 2 else ""
        self.line = self.x = ""
        self.dsts, self.srcs, self.trail = [], [], ""
        if self.kind == "I":
            p = text.split(None, 5)
            self.line, self.x = p[3], p[4]
            rest = p[5] if len(p) > 5 else ""
            body, _, self.trail = rest.partition(" ; ")
            body = body.lstrip("| ")
            d, _, s = body.partition("<-")
            self.dsts = [Opnd(t) for t in d.split() if t != "->"]
            self.srcs = [Opnd(t) for t in s.split() if t != "->"]
        elif self.kind == "P":
            self.line = "P"

    @property
    def target(self):
        m = re.search(r"\bs0=L([0-9a-f]+)", self.trail)
        return m.group(1) if m else None

    @property
    def cc(self):
        m = re.search(r"\bcc=(\w+)", self.trail)
        return m.group(1) if m else None

    def __repr__(self):
        return self.text


# PEEP_SYMTAB=auto: a directory exported without `--symtab` (layall40, layallh40) takes each pass's S lines from
# the same function's export with them (sym40, symh40: the same compiles' IL, the same names, other addresses)
SYMTAB_FROM = os.environ.get("PEEP_SYMTAB", "first")      # "" = no S lines beyond what the export has
SYMTAB_DIRS = {"layall40": "sym40", "layallh40": "symh40"}


def _read_sections(path):
    out, cur = [], None
    with open(path) as f:
        for l in f:
            if l.startswith("== "):
                cur = (l.split()[1], [])
                out.append(cur)
            elif cur is not None and l.strip():
                cur[1].append(l.strip())
    return out


def sections(path):
    out = _read_sections(path)
    if SYMTAB_FROM and SYMTAB_FROM not in ("model", "modelonly") and \
            not any(l.startswith("S ") for _, ls in out for l in ls):
        d = os.path.dirname(os.path.abspath(path))
        sib = SYMTAB_DIRS.get(os.path.basename(d)) if SYMTAB_FROM in ("auto", "first") else SYMTAB_FROM
        sp = os.path.join(os.path.dirname(d), sib, os.path.basename(path)) if sib and "/" not in sib else \
            os.path.join(sib or "", os.path.basename(path))
        if sib and os.path.exists(sp):
            other = _read_sections(sp)
            if [n for n, _ in other] == [n for n, _ in out]:
                for (_, ls), (_, ol) in zip(out, other):
                    ls.extend(l for l in ol if l.startswith("S "))
                    if SYMTAB_FROM == "first":
                        break      # c2's input: the first dumped pass's S lines only
    return out


def parse(lines):
    return [Ins(l, i) for i, l in enumerate(lines)]


def pair(path, a, b):
    """the IL at section a (first after Color's) and at the first section b after it"""
    secs = sections(path)
    names = [n for n, _ in secs]
    st = names.index("@Color@4") if "@Color@4" in names else 0
    try:
        if "+" in a:
            # "NAME+k": the k-th section after NAME (the x87 sub-interval: X87MapGFxToSTx runs between the two
            # FgCoalesceLabels dumps that follow dop2_CodegenUpdate in a function with x87 code)
            na, ka = a.split("+")
            nb, kb = b.split("+")
            i = names.index(na, st) + int(ka)
            j = names.index(nb, st) + int(kb)
            if j >= len(names) or names[i] != "@FgCoalesceLabels@4" or names[j] != "@FgCoalesceLabels@4":
                return None
        else:
            i = names.index(a, st)
            j = names.index(b, i + 1)
    except ValueError:
        return None
    return IL(parse(secs[i][1]), secs, i), IL(parse(secs[j][1]), secs, j)


class IL(list):
    """a pass's parsed IL that remembers its export's sections and its own index among them (PEEP_SYMTAB=model
    reads the earlier passes: symtab_history)"""

    def __init__(self, items, secs=None, idx=None):
        super().__init__(items)
        self.secs, self.idx = secs, idx


def instrs(il):
    return [x for x in il if x.kind in ("I", "P")]


# ---------------------------------------------------------------- outcome and score

SCORE_MOVED = os.environ.get("PEEP_SCORE_MOVED", "0") == "1"


def outcome(before, after_items):
    """fates {tup: 'del' | opcode} of the earlier IL's instructions, and insertions {anchor: (op, ...)}.
    after_items: either the later IL (list of Ins) or a prediction: a list of ('keep', tup, op) / ('new', op)."""
    bi = {x.tup: x for x in instrs(before)}
    order = {x.tup: k for k, x in enumerate(instrs(before))}
    fates = {t: "del" for t in bi}
    ins = defaultdict(list)
    anchor = "^"
    keep = set()
    cand = []                                   # (after index, before index) of address+line matches
    cand_t = []
    seen = set()
    for k, it in enumerate(after_items):
        if isinstance(it, Ins):
            t = it.tup if it.kind in ("I", "P") and it.tup in bi and bi[it.tup].line == it.line else None
        else:
            t = it[2] if len(it) > 2 else None      # ('keep', tup, op) or ('new', op, tup) for a moved one
            if it[0] == "keep":
                t = it[1]
        if t is not None and t not in seen:
            seen.add(t)
            cand.append((k, order[t]))
            cand_t.append((k, t))
    keep = longest_increasing(cand)             # a reused address that moved is an insertion
    moved = {k: t for k, t in cand_t} if SCORE_MOVED else {}
    for k, it in enumerate(after_items):
        if k in moved and k not in keep:
            # PEEP_SCORE_MOVED=1: an earlier instruction found out of order is 'moved:<op>', not a deletion plus an
            # insertion
            fates[moved[k]] = "moved:" + (it.op if isinstance(it, Ins) else (it[2] if it[0] == "keep" else it[1]))
            continue
        if isinstance(it, Ins):
            if it.kind not in ("I", "P"):
                continue
            if k in keep:
                fates[it.tup] = it.op
                anchor = it.tup
            else:
                ins[anchor].append(it.op)
        elif k in keep:
            t, o = (it[1], it[2]) if it[0] == "keep" else (it[2], it[1])
            fates[t] = o
            anchor = t
        else:
            ins[anchor].append(it[2] if it[0] == "keep" else it[1])
    return fates, {k: tuple(v) for k, v in ins.items()}


def longest_increasing(cand):
    """the after-indices of a longest subsequence of cand whose before-indices increase"""
    import bisect
    tails, tidx, prev = [], [], {}
    for k, (ai, bi_) in enumerate(cand):
        j = bisect.bisect_left(tails, bi_)
        if j == len(tails):
            tails.append(bi_)
            tidx.append(k)
        else:
            tails[j] = bi_
            tidx[j] = k
        prev[k] = tidx[j - 1] if j else None
    out, k = set(), tidx[-1] if tidx else None
    while k is not None:
        out.add(cand[k][0])
        k = prev[k]
    return out


class Pred:
    """a prediction under construction: per earlier instruction 'keep' (opcode, maybe changed) or 'del', plus
    instructions inserted after a tuple. `why` names the rule for each change."""

    def __init__(self, before):
        self.before = before
        self.op = {x.tup: x.op for x in instrs(before)}
        self.after = defaultdict(list)       # tup -> [op] inserted after it ('^' = at the top)
        self.why = {}
        self.moved = set()

    def delete(self, x, why):
        self.op[x.tup] = "del"
        self.why[x.tup] = why

    def change(self, x, op, why):
        self.op[x.tup] = op
        self.why[x.tup] = why

    def insert(self, tup, op, why, moved=None):
        """a new instruction after tup ('^': at the top); moved: the tuple of an instruction that moves there"""
        self.after[tup].append((op, moved))
        self.why[(tup, len(self.after[tup]))] = why

    def move(self, x, after_tup, why):
        if x.tup in self.moved:                 # moved again: the earlier insertion goes
            for k in self.after:
                self.after[k] = [e for e in self.after[k] if e[1] != x.tup]
        self.moved.add(x.tup)
        self.op[x.tup] = "del"
        self.why[x.tup] = why
        self.insert(after_tup, x.op, why, moved=x.tup)

    def items(self):
        out = [("new", o, m) for o, m in self.after.get("^", [])]
        for x in instrs(self.before):
            if self.op[x.tup] != "del":
                out.append(("keep", x.tup, self.op[x.tup]))
            out += [("new", o, m) for o, m in self.after.get(x.tup, [])]
        return [it if it[0] == "keep" or it[2] else it[:2] for it in out]


# ---------------------------------------------------------------- helpers

COPIES = {"mov", "_fmov"}
X87 = {"fld", "fild", "fldz", "fld1", "fst", "fstp", "fistp", "fist", "fxch", "fadd", "faddp", "fsub", "fsubp",
       "fsubr", "fsubrp", "fmul", "fmulp", "fdiv", "fdivp", "fdivr", "fdivrp", "fcom", "fcomp", "fcompp",
       "fucom", "fucomp", "fucompp", "fchs", "fabs", "fsqrt", "fiadd", "fisub", "fimul", "fidiv", "fnstsw"}
BRANCHES = {"_jcc", "jmp", "OPSWITCH", "OPGOTO"}


def blocks(il):
    """[[label set, [Ins]]]: straight-line runs, split at B and L lines and after a branch (after register
    allocation the dumps drop most B lines, so the labels and branches are what delimit the blocks)"""
    out = [[set(), []]]
    for x in il:
        if x.kind == "B":
            if out[-1][1] or out[-1][0]:
                out.append([set(), []])
        elif x.kind == "L":
            if out[-1][1]:
                out.append([set(), []])
            out[-1][0].add(x.tup)
        elif x.kind in ("I", "P"):
            out[-1][1].append(x)
            if x.op in BRANCHES:
                out.append([set(), []])
    return [b for b in out if b[1] or b[0]]


def reg_of(o):
    return o.reg


def same_reg(a, b):
    return a.reg is not None and a.reg == b.reg and not a.mem and not b.mem


REG32 = {"eax": "eax", "ax": "eax", "al": "eax", "ah": "eax", "ecx": "ecx", "cx": "ecx", "cl": "ecx", "ch": "ecx",
         "edx": "edx", "dx": "edx", "dl": "edx", "dh": "edx", "ebx": "ebx", "bx": "ebx", "bl": "ebx", "bh": "ebx",
         "esi": "esi", "si": "esi", "edi": "edi", "di": "edi", "ebp": "ebp", "bp": "ebp", "esp": "esp"}


def full(r):
    return REG32.get(r, r)


# ---------------------------------------------------------------- interval: finish (LoFinalLower, x87 peepholes)

def flags_read_later(ins, i):
    """ccPending: the flags this instruction sets are read before they are set again (in the block)"""
    for y in ins[i + 1:]:
        if any(s.name and s.name.startswith("cc") or (s.reg or "").startswith("cc") for s in y.srcs) \
                or y.op in ("_jcc", "setcc", "LDCARRY", "adc", "sbb") or y.op.startswith("set") \
                or y.op.startswith("cmov"):
            return True
        if any((d.reg or d.name or "").startswith("cc") for d in y.dsts):
            return False
    return False


X87_ARITH = {"faddp": "fadd", "fsubp": "fsub", "fsubrp": "fsubr", "fmulp": "fmul", "fdivp": "fdiv", "fdivrp": "fdivr"}
X87_INT = {"fadd": "fiadd", "fsub": "fisub", "fsubr": "fisubr", "fmul": "fimul", "fdiv": "fidiv", "fdivr": "fidivr"}


def is_esp(o):
    return not o.mem and (o.reg == "esp" or o.name == "esp")


def esp_adjust(x):
    """('add'|'sub', n) for `add/sub esp, n`"""
    if x.op in ("add", "sub") and x.dsts and is_esp(x.dsts[0]) and len(x.srcs) >= 2 and x.srcs[1].isimm:
        return x.op, x.srcs[1].imm
    return None


def stack_opt(p, ins):
    """LoFinalStackOpt (isel.md 11.1) on one straight-line run. Returns {tup: final amount} of the surviving
    `add/sub esp` tuples (positive: add). One pending adjustment P is kept:
    - a cleanup `add esp, n` after a call, when exactly n bytes were pushed since P (a cleanup) and P is below
      64: P is deleted and this one carries the sum;
    - an `add/sub esp` with nothing pushed since P (x87 stores into the argument slots do not count): merged
      into P, which keeps its place; when the sum is 0 both are deleted;
    - P is forgotten at a call that pops its own arguments, a branch, a prologue/epilogue marker and any other
      write of esp."""
    amount = {}
    P = None            # [Ins, signed amount]
    pushed = 0
    for i, x in enumerate(ins):
        adj = esp_adjust(x)
        if adj:
            kind, n = adj
            v = n if kind == "add" else -n
            amount[x.tup] = v
            if kind == "add" and P and P[1] > 0 and pushed == n and P[1] < 64:
                p.delete(P[0], "LoFinalStackOpt: cleanup merged into the next")
                amount.pop(P[0].tup, None)
                amount[x.tup] = P[1] + n
                P, pushed = [x, P[1] + n], 0
            elif P and pushed == 0:
                tot = P[1] + v
                amount.pop(x.tup)
                if tot == 0:
                    p.delete(P[0], "LoFinalStackOpt: adjustments cancel")
                    p.delete(x, "LoFinalStackOpt: adjustments cancel")
                    amount.pop(P[0].tup, None)
                    P = None
                else:
                    p.delete(x, "LoFinalStackOpt: merged into the earlier adjustment")
                    P[1] = amount[P[0].tup] = tot
            else:
                P, pushed = [x, v], 0
            continue
        if x.op == "push":
            if any(is_esp(s) for s in x.srcs[:1]):
                P = None
            pushed += 4
            continue
        if x.op == "call":
            nxt = ins[i + 1] if i + 1 < len(ins) else None
            if not (nxt and esp_adjust(nxt) and esp_adjust(nxt)[0] == "add"):
                P, pushed = None, 0
            elif P and P[1] < 0:            # an argument slot allocated by sub esp: popped by the cleanup
                pushed, P = pushed - P[1], None
            continue
        if x.op in BRANCHES or x.kind == "P" or (any(is_esp(d) for d in x.dsts)):
            P, pushed = None, 0
    return amount


X87_LOADS = {"fld", "fldz", "fld1", "fild"}


def x87_fold(p, ins):
    """fld X; fOPp ST(1), ST(0) -> fOP X (the fld's tuple takes the op; fild -> fiOP); fld ST(i); fOPp -> fOP;
    fld X; fcompp -> fcomp X; fld ST(0); fcomp X -> fcom X; fld A; fld B; fxch ST(1) -> fld B; fld A"""
    for i, x in enumerate(ins):
        y = ins[i - 1] if i else None
        if x.op == "fcompp" and y is not None and y.op == "fld" and not (y.srcs[0].reg or "").startswith("ST(") \
                and x.srcs[0].ty == y.srcs[0].ty:
            p.delete(y, "x87: fld X; fcompp -> fcomp X")
            p.change(x, "fcomp", "x87: fld X; fcompp -> fcomp X")
            continue
        if x.op == "fcomp" and y is not None and y.op == "fld" and y.srcs[0].reg == "ST(0)" \
                and any(not (s.reg or "").startswith("ST(") for s in x.srcs[1:]):
            p.delete(y, "x87: fld ST(0); fcomp X -> fcom X")
            p.change(x, "fcom", "x87: fld ST(0); fcomp X -> fcom X")
            continue
        if x.op == "fxch" and i >= 2 and x.srcs and x.srcs[0].text.startswith("ST(1)") \
                and y.op in X87_LOADS and ins[i - 2].op in X87_LOADS and y.tup not in p.why \
                and ins[i - 2].tup not in p.why:
            a = ins[i - 2]
            p.delete(x, "x87: fld A; fld B; fxch ST(1) -> fld B; fld A")
            p.move(a, y.tup, "x87: fld A; fld B; fxch ST(1) -> fld B; fld A (A moves after B)")
            continue
        if x.op == "fmul" and len(x.srcs) == 2 and x.srcs[1].reg is None and x.srcs[1].name in ("__real@4000000000000000", "__real@40000000"):
            p.change(x, "fadd", "x87: fmul 2.0 -> fadd ST(0), ST(0)")
            continue
        if x.op not in X87_ARITH or i == 0:
            continue
        y = ins[i - 1]
        if y.op not in ("fld", "fild") or not y.dsts or not x.srcs:
            continue
        if not (x.dsts and x.dsts[0].reg == "ST(1)" and y.dsts[0].reg == "ST(0)"):
            continue
        src = y.srcs[0]
        if src.reg and src.reg.startswith("ST("):
            p.delete(y, "x87: fld ST(i) folded into the next op")
            p.change(x, X87_ARITH[x.op], "x87: fOPp with a register copy -> fOP ST(0), ST(i)")
        else:
            op = X87_ARITH[x.op]
            p.change(y, X87_INT[op] if y.op == "fild" else op, "x87: fld m; fOPp -> fOP m")
            p.delete(x, "x87: fOPp folded into the load")


def const_regs(before):
    """value of each constant web (`k0`) whose every def in the function loads the same immediate"""
    vals = defaultdict(set)
    for x in instrs(before):
        for d in x.dsts:
            if d.name and re.fullmatch(r"k\d+", d.name):
                v = x.srcs[0].imm if x.op == "mov" and len(x.srcs) == 1 and x.srcs[0].isimm else \
                    0 if x.op in ("xor", "LDZERO") else None
                vals[d.name].add(v)
    return {k: v.pop() for k, v in vals.items() if len(v) == 1 and None not in v}


def sim_finish(before, ctx):
    p = Pred(before)
    kval = const_regs(before)              # then updated by each def in layout order
    prev = "^"
    for lab, ins in blocks(before):
        amount = stack_opt(p, ins)
        x87_fold(p, ins)
        n = len(ins)
        for i, x in enumerate(ins):
            op = x.op
            d = x.dsts[0] if x.dsts else None
            s = x.srcs
            if p.op[x.tup] != op or x.tup in p.why:
                pass
            elif op == "sub" and amount.get(x.tup) == -4:
                p.delete(x, "F22 sub esp, 4 -> push ecx")
                p.insert(prev, "push", "F22 sub esp, 4 -> push ecx")
            elif op in ("mov", "movaps", "movss", "movsd", "movapd") and d is not None and len(s) == 1 \
                    and same_reg(d, s[0]):
                p.delete(x, "F5 mov r, r")
            elif op == "LDZEROPS":
                p.change(x, "xorps", "LDZEROPS -> xorps")
            elif op == "mov" and d is not None and d.reg and not d.mem and len(s) == 1 and s[0].isimm \
                    and s[0].imm == 0:
                p.change(x, "xor", "F1 mov r, 0")
            elif op == "mov" and d is not None and d.reg and not d.mem and len(s) == 1 and s[0].reg \
                    and kval.get(s[0].name) == 0:
                p.change(x, "xor", "F1 mov r, k (a constant web holding 0)")
            elif op == "fxch" and i + 1 < n and ins[i + 1].op == "fstp" and ins[i + 1].dsts \
                    and ins[i + 1].dsts[0].text.startswith("ST(0):"):
                p.delete(x, "x87: fxch ST(i); fstp ST(0) -> fstp ST(i)")
            elif op == "add" and amount.get(x.tup) == 4 and \
                    any(y.op == "_eret" for y in ins[i + 1:i + 2]):
                p.delete(x, "F24 add esp, 4 before the return -> pop ecx")
                p.insert(prev, "pop", "F24 add esp, 4 before the return -> pop ecx")
            elif op == "mov" and d is not None and d.reg and not d.mem and len(s) == 1 and s[0].isimm \
                    and s[0].imm == -1:
                p.change(x, "or", "F2 mov r, -1")
            elif op == "cmp" and len(s) >= 2 and s[0].reg and not s[0].mem and s[1].isimm and s[1].imm == 0:
                p.change(x, "test", "F19 cmp r, 0")
            elif op == "sahf":
                p.change(x, "test", "sahf + jcc -> test ah")
            elif op == "LDCARRY":
                p.change(x, "sbb", "LDCARRY -> sbb")
            elif op == "LDZERO":
                p.change(x, "xor", "LDZERO -> xor")
            elif op == "lea" and d is not None and d.reg and s and s[0].mem:
                m = s[0]
                breg = m.base.partition("=")[0] if m.base and "=" in m.base else None
                ireg = m.index.partition("=")[0] if m.index and "=" in m.index else None
                if breg == d.reg and not m.index and not re.search(r"s0=[^&]", x.trail):
                    p.change(x, "add", "F9 lea r, [r+d]")
                    for y in ins[i + 1:]:              # the next instruction that sets flags or writes r
                        if y.op == "cmp" and len(y.srcs) == 2 and y.srcs[0].reg == d.reg \
                                and y.srcs[1].isimm and y.srcs[1].imm == 0:
                            p.delete(y, "F9 then cmp r, 0: the add's flags are used")
                        if y.op != "mov" or any(full(o.reg or "") == full(d.reg) for o in y.dsts):
                            break
                elif m.disp == 0 and breg and ireg and m.scale == 1 and d.reg in (breg, ireg):
                    p.change(x, "add", "F10 lea r, [r+r2]")
                elif m.disp == 0 and not m.base and ireg == d.reg and m.scale in (2, 4, 8):
                    p.change(x, "add", "F11/F12/F14 lea r, [r*2^n] -> n x add r, r")
                    for _ in range({2: 1, 4: 2, 8: 3}[m.scale] - 1):
                        p.insert(prev, "add", "F14 lea r, [r*2^n] -> n x add r, r")
            elif op == "shl" and d is not None and d.reg and len(s) == 2 and s[1].isimm and 1 <= s[1].imm <= 3:
                p.change(x, "add", "F13/F14 shl r, n (n <= 3) -> n x add r, r (the new adds go first)")
                for _ in range(s[1].imm - 1):
                    p.insert(prev, "add", "F14 shl r, n -> n x add r, r")
            if p.op[x.tup] != "del":
                prev = x.tup
            for dd in x.dsts:
                if dd.name and re.fullmatch(r"k\d+", dd.name):
                    kval[dd.name] = s[0].imm if op == "mov" and len(s) == 1 and s[0].isimm else None
    return p


# ---------------------------------------------------------------- interval: color (Color, RewriteAsReal)

class Coloring:
    """Color's result, read back from the later IL (feed R): the register an IL name holds at an earlier-IL
    instruction, taken from the nearest surviving instruction that mentions the name, operand by operand."""

    def __init__(self, before, after):
        self.ins = instrs(before)
        self.pos = {x.tup: k for k, x in enumerate(self.ins)}
        bi = {x.tup: x for x in self.ins}
        self.aft = {}
        for y in instrs(after):
            if y.tup in bi and bi[y.tup].line == y.line and y.tup not in self.aft:
                self.aft[y.tup] = y
        blk = {}
        for b, (lab, ins) in enumerate(blocks(before)):
            for x in ins:
                blk[x.tup] = b
        self.blk = blk

    def _mention(self, x, name):
        """the after-IL operand that stands where name stood in surviving instruction x: (found, Opnd)"""
        y = self.aft.get(x.tup)
        if y is None:
            return False, None
        for side in ("dsts", "srcs"):
            a, b = getattr(x, side), getattr(y, side)
            for k, o in enumerate(a):
                if not o.mem and o.name == name and k < len(b) and not b[k].mem:
                    return True, b[k]
        return False, None

    def mention(self, name, x, forward=True, same_block=False):
        k = self.pos[x.tup]
        rng = range(k + 1, len(self.ins)) if forward else range(k - 1, -1, -1)
        for j in rng:
            y = self.ins[j]
            if same_block and self.blk.get(y.tup) != self.blk.get(x.tup):
                break
            f, o = self._mention(y, name)
            if f:
                return o
        return None

    def reg(self, name, x, forward=True, same_block=False):
        o = self.mention(name, x, forward, same_block)
        return (o is not None), (o.reg if o is not None else None)

    def folded_lea(self, x):
        """the next surviving use of the lea's result as an address base: does the later IL show the lea's
        address there instead (the base and displacement folded in)?"""
        d = x.dsts[0].name
        k = self.pos[x.tup]
        for y in self.ins[k + 1:]:
            if self.blk.get(y.tup) != self.blk.get(x.tup) and y.tup not in self.aft:
                continue
            for side in ("dsts", "srcs"):
                for j, o in enumerate(getattr(y, side)):
                    if o.mem and o.base and o.base.partition(":")[0] == d and y.tup in self.aft:
                        b = getattr(self.aft[y.tup], side)
                        if j < len(b) and b[j].mem:
                            nb = (b[j].base or "").partition(":")[0].partition("=")
                            nm = nb[2] or nb[0]
                            return nm != d and (b[j].disp != o.disp or b[j].index != o.index)
        return False


def isfloat(o):
    return o.ty[:1] in ("5",)


def plain(o):
    return o is not None and not o.mem and not o.isimm and o.reg is None and o.name and \
        not o.name.startswith(("cc", "esp", "ST(", "__real", "pas", "regset"))


def names_in(il):
    out = set()
    for x in instrs(il):
        for o in x.dsts + x.srcs:
            if o.mem:
                for t in (o.base, o.index):
                    if t:
                        out.add(t.partition("=")[2] or t)
                        out.add(t.partition(":")[0].partition("=")[2] or t.partition(":")[0])
            elif o.name:
                out.add(o.name)
    return out


COLOR_DEAD = os.environ.get("PEEP_COLOR_DEAD", "1") == "1"


def _uses_defs(x, name):
    use = any((not o.mem and o.name == name) or (o.mem and name in ((o.base or "").partition(":")[0].split("=")[-1],
                                                                    (o.index or "").partition(":")[0].split("=")[-1]))
              for o in x.srcs) or any(o.mem and name in ((o.base or "").partition(":")[0].split("=")[-1],
                                                         (o.index or "").partition(":")[0].split("=")[-1])
                                      for o in x.dsts)
    dfn = any(not o.mem and o.name == name for o in x.dsts)
    return use, dfn


def live_after_name(before, x, name, cache):
    """is IL name `name` read after instruction x before being written again (over the flow graph)?"""
    if "fg" not in cache:
        B, succ, pred = flow_graph(before)
        where = {}
        for i, b in enumerate(B):
            for k, y in enumerate(b[1]):
                where[y.tup] = (i, k)
        cache["fg"] = (B, succ, where)
    B, succ, where = cache["fg"]
    if x.tup not in where:
        return True
    i, k = where[x.tup]
    seen = set()
    work = [(i, k + 1)]
    while work:
        b, k0 = work.pop()
        killed = False
        for y in B[b][1][k0:]:
            if y.kind != "I":
                continue
            u, dfn = _uses_defs(y, name)
            if u:
                return True
            if dfn:
                killed = True
                break
        if killed:
            continue
        for s_ in succ[b]:
            if s_ not in seen:
                seen.add(s_)
                work.append((s_, 0))
    return False


COLOR_RELOAD = os.environ.get("PEEP_COLOR_RELOAD", "1") == "1"
COLOR_SCRATCH = {"eax", "ecx", "edx"}
NOTWEB = ("cc", "esp", "pas", "regset", "ST(")


REGFAM = {}
for _f in ("eax", "ecx", "edx", "ebx"):
    for _r in (_f, _f[1:], _f[1] + "l", _f[1] + "h"):
        REGFAM[_r] = _f
for _f in ("esi", "edi", "ebp", "esp"):
    REGFAM[_f] = REGFAM[_f[1:]] = _f


def regfam(r):
    return REGFAM.get(r, r) if r else r


def _regname(t):
    """`eax=_t5:1004` (an address term of the later IL) -> (name, reg)"""
    body = t.partition(":")[0]
    r, _, n = body.partition("=")
    return (n, r) if n else (r, None)


def color_mentions(x, y):
    """[(name, 'u'|'d', reg in the later IL)] of earlier instruction x whose later form is y, in operand order:
    address terms and sources are uses, register destinations defs"""
    out = []
    for side in ("srcs", "dsts"):
        a, b = getattr(x, side), getattr(y, side)
        for k, o in enumerate(a):
            q = b[k] if k < len(b) else None
            if o.mem:
                if q is None or not q.mem:
                    continue
                for t0, t1 in ((o.base, q.base), (o.index, q.index)):
                    if t0 and t1:
                        n, r0 = _regname(t0)
                        n1, r = _regname(t1)
                        if r0 is None and not re.fullmatch(r"k\d+", n1):
                            out.append((n1, "u", regfam(r)))
            elif side == "dsts" and not o.mem and o.name in REGFAM:
                out.append((None, "d", REGFAM[o.name]))          # a fixed register written (rep.movs)
            elif o.name and not o.isimm and q is not None and not q.mem and not o.name.startswith(NOTWEB) \
                    and not re.fullmatch(r"k\d+", o.name) and o.ty[:1] in ("1", "2", "5") \
                    and not (q.reg or "").startswith("cc") and o.reg is None and q.name:
                # keyed by the later IL's name: SubsumeGlobregs' merges show there
                out.append((q.name, "u" if side == "srcs" else "d", regfam(q.reg)))
    return out


COLOR_STORE = os.environ.get("PEEP_COLOR_STORE", "1") == "1"
COLOR_AIRLOCK = os.environ.get("PEEP_COLOR_AIRLOCK", "1") == "1"
COLOR_PIECE = os.environ.get("PEEP_COLOR_PIECE", "1") == "1"


def color_reloads(before, col, p, col_after):
    """the reloads RewriteSplitGlobregs adds (regalloc.md 3.6.10 items 7, 8), from Color's result as the later
    IL shows it (feed R): walk the flow graph with, per IL name, the register holding it (None = its memory
    home; a def or a reload sets it, another name defined into the register or a call for eax/ecx/edx clears
    it). A use the later IL shows in register r while the name is not in r gets an enter-load (a move) just
    before the instruction; at a block entry where the predecessors disagree, a predecessor with one successor
    gets the reload before its branch, one with several successors an airlock block (not placed)."""
    B, succ, pred = flow_graph(before)
    n = len(B)
    ment = {}
    for b in B:
        for k, x in enumerate(b[1]):
            y = col.aft.get(x.tup)
            if x.kind == "I" and y is not None:
                ment[x.tup] = color_mentions(x, y)
            elif x.kind == "I" and x.op == "OPENTERLOAD" and x.dsts and not x.dsts[0].mem:
                # its address reused elsewhere in the later IL: the load is there; it puts the name in the
                # register of its next use in the block
                nm = x.dsts[0].name
                for z in b[1][k + 1:]:
                    w = col.aft.get(z.tup)
                    m = [(a, r) for a, kk, r in (color_mentions(z, w) if w is not None else ()) if kk == "u"
                         and r is not None]
                    hit = [(a, r) for a, r in m if a == nm or a == col.mention(nm, z, True) and False]
                    if hit:
                        ment[x.tup] = [(hit[0][0], "d", hit[0][1])]
                        break

    defd = {nm for ms in ment.values() for nm, k, r in ms if k == "d"}
    # a later-IL name the earlier IL does not have is a piece RewriteSplitGlobregs made for a use no piece
    # reached: it gets its reload even when it has no register
    newn = {nm for ms in ment.values() for nm, k, r in ms if k == "u"} - names_in(before) - defd
    flt = set()
    for y in instrs(col_after):
        for o in y.dsts + y.srcs:
            if not o.mem and o.name and isfloat(o):
                flt.add(o.name)
    memuse = None
    for t in ment:
        # an s-name never written is a narrower view of another web (the word or byte of a dword piece):
        # the IL does not say which, so its uses are left alone
        ment[t] = [(nm, k, r) for nm, k, r in ment[t] if nm is None or nm in defd or not re.fullmatch(r"s\d+", nm)]

    def step(st, x, emit=None):
        if x.kind != "I" or x.tup not in ment:
            return
        ms = ment[x.tup]
        for nm, k, r in ms:
            if k == "u" and ((r is not None and st.get(nm) != r) or (nm in newn and nm not in st)):
                if emit:
                    emit(nm, r, x, st.get(nm, None))
                if r is not None:
                    for o in [m for m, v in st.items() if v == r]:
                        st[o] = None
                st[nm] = r
            elif k == "u" and r is None and memuse is not None:
                memuse.add((x.tup, nm))
        if x.op in ("call", "OPCALL"):
            for o in [m for m, v in st.items() if v in COLOR_SCRATCH]:
                st[o] = None
        for nm, k, r in ms:
            if k == "d" and nm is None:
                for o in [m for m, v in st.items() if v == r]:
                    st[o] = None
            elif k == "d":
                # a copy into the register its source is in: both names are there
                keep = {m for m, kk, rr in ms if kk == "u" and rr == r} if x.op in COPIES else set()
                if r is not None:
                    for o in [m for m, v in st.items() if v == r and m != nm and m not in keep]:
                        st[o] = None
                st[nm] = r

    BOT = "?"

    def meet(b, outs):
        ps = [outs[q] for q in pred[b] if outs[q] is not None]
        if b == 0 or not ps:
            return {}
        keys = set().union(*ps)
        res = {}
        for k in keys:
            vs = {o.get(k) for o in ps}
            res[k] = vs.pop() if len(vs) == 1 else BOT
        return res

    outs = [None] * n
    for _ in range(20):
        ch = False
        for b in range(n):
            st = meet(b, outs)
            for x in B[b][1]:
                step(st, x)
            if st != outs[b]:
                outs[b], ch = st, True
        if not ch:
            break
    memuse = set()
    airlocks = defaultdict(dict)
    prev = {}
    last = None
    for x in instrs(before):
        prev[x.tup] = last
        last = x.tup
    for b in range(n):
        st = meet(b, outs)
        entry = dict(st)
        first = {}

        def emit(nm, r, x, cur):
            if cur == BOT and nm not in first and entry.get(nm) == BOT:
                # predecessors disagree: reload on each edge whose predecessor does not hold it in r
                for q in sorted(pred[b]):
                    if outs[q] is not None and outs[q].get(nm) != r and len(succ[q]) == 1:
                        ins = [y for y in B[q][1] if y.kind == "I"]
                        if not ins:
                            continue
                        at = ins[-1]
                        anc = prev[at.tup] if at.op in BRANCHES else at.tup
                        p.insert(anc if anc is not None else "^", "_fmov" if nm in flt else "mov",
                                 "reload on an edge, before the predecessor's branch (GrgAirlockEnterloads)")
                    elif outs[q] is not None and outs[q].get(nm) != r and COLOR_AIRLOCK:
                        airlocks[b].setdefault(q, []).append("_fmov" if nm in flt else "mov")
                return
            if cur is None or cur == BOT:
                memuse.add((x.tup, nm))
            p.insert(prev[x.tup] if prev[x.tup] is not None else "^", "_fmov" if nm in flt else "mov",
                     "reload before a use the later IL shows in a register the name is not in, or of a new piece "
                     "(RewriteSplitGlobregs)")

        for x in B[b][1]:
            step(st, x, emit)
            for nm, k, r in ment.get(x.tup, ()):
                first[nm] = True
    # airlock blocks (FgInsertAirlockBlock): linked just before the block, each ending in a jmp to it; the
    # block laid out before them, if it fell into the block, now jumps to it
    for b in sorted(airlocks):
        if b == 0:
            continue
        lay = [y for y in B[b - 1][1] if y.kind in ("I", "P")]
        if not lay:
            continue
        anc = lay[-1].tup
        if lay[-1].op not in NOFALL and lay[-1].op not in BRANCHES or lay[-1].op == "_jcc":
            p.insert(anc, "jmp", "the block before an airlock fell into the block: now a jmp")
        for q in sorted(airlocks[b]):
            for op in airlocks[b][q]:
                p.insert(anc, op, "reload in an airlock block (GrgAirlockEnterloads)")
            p.insert(anc, "jmp", "an airlock block ends in a jmp to its block")
    if not COLOR_STORE:
        return
    # exit-saves: a def into a register whose value is later read from memory (a use left in memory or a
    # reload) before the name is written again gets a store right after it
    where = {}
    for i, b in enumerate(B):
        for k, y in enumerate(b[1]):
            where[y.tup] = (i, k)
    for i, b in enumerate(B):
        for k, x in enumerate(b[1]):
            for nm, kk, r in ment.get(x.tup, ()):
                if kk != "d" or r is None or nm is None or nm in newn or x.op == "OPENTERLOAD":
                    continue
                seen, work, hit = set(), [(i, k + 1)], False
                while work and not hit:
                    bb, k0 = work.pop()
                    killed = False
                    for y in B[bb][1][k0:]:
                        if (y.tup, nm) in memuse:
                            hit = True
                            break
                        if any(a == nm and q == "d" for a, q, _ in ment.get(y.tup, ())):
                            killed = True
                            break
                    if hit or killed:
                        continue
                    for s_ in succ[bb]:
                        if s_ not in seen:
                            seen.add(s_)
                            work.append((s_, 0))
                if hit:
                    p.insert(x.tup, "_fmov" if nm in flt else "mov",
                             "exit-save after a def in a register whose value is later read from memory")


COLOR_TRACE = os.environ.get("PEEP_COLOR_TRACE", "")     # auto | DIR: chain the traced split IL (regs export)
COLOR_TRACE_PAIR = os.environ.get("PEEP_COLOR_TRACE_PAIR", "0") == "1"
COLOR_TRACE_PSKIP = os.environ.get("PEEP_COLOR_TRACE_PSKIP", "1") == "1"
COLOR_TRACE_DIRS = {"layall40": "sp40lay", "layallh40": "sph40lay", "sym40": "sp40lay", "symh40": "sph40lay",
                    "sym40b": "sp40b"}
COLOR_CHAIN = os.environ.get("PEEP_COLOR_CHAIN", "0") == "1"   # the split IL and colours from colorsim --chain
COLOR_CHAIN_KEEP = os.environ.get("PEEP_COLOR_CHAIN_KEEP", "lifo")   # 0: every tuple rasim writes is new
COLOR_CHAIN_LIFO_ORDER = os.environ.get("PEEP_COLOR_CHAIN_LIFO_ORDER", "blkrev")   # rev | fwd: IL order (round 17)
# rasim numbers an airlock block's jmp from the block (+0x08000000), so it ties with the instruction of the same
# number: 1 puts the jmp first, as c2 makes it (FgInsertAirlockBlock 10b28ed0 allocates the block, its label and the
# jmp before GrgAirlockEnterloads 10b59320 calls CmdInsertEnter for the loads); 0 after (round 18's fitted tie).
# With the per-size lists the two never compete (a jmp is 60 bytes, a load 48)
COLOR_CHAIN_JMPFIRST = int(os.environ.get("PEEP_COLOR_CHAIN_JMPFIRST", "1"))
COLOR_CHAIN_KEEP_BLK = os.environ.get("PEEP_COLOR_CHAIN_KEEP_BLK", "1") == "1"   # 0: in new blocks too
# TupAlloc keeps one free list per tuple byte size (il_tuple.md 1): a fresh tuple pops TupSizeFreeList[size], else
# [size + 4]; 0: one list for every size (round 17)
COLOR_CHAIN_SIZE = os.environ.get("PEEP_COLOR_CHAIN_SIZE", "1") == "1"
COLOR_CHAIN_PERSIST = os.environ.get("PEEP_COLOR_CHAIN_PERSIST", "1") == "1"   # the lists outlive a round
COLOR_CHAIN_FREE = os.environ.get("PEEP_COLOR_CHAIN_FREE", "before")   # after: a round frees after it allocates
TUP_KIND_SIZE = {13: 48, 14: 48, 15: 64, 16: 52, 17: 52, 18: 60, 19: 64, 20: 64, 21: 52, 22: 56, 23: 40}


def color_chain(snap):
    """the snapshot as colorsim --chain (regalloc.md 3.6.12) predicts it: Color's input (the IL at the first int
    Spillcosts pass, `sdumps`, and Color's entry IL `il`) is the trace's; every split round's IL and every int
    colour after that are the model's. Returns a copy of `snap` whose last Spillcosts dump is the chain's last
    round and whose pops are the model's int pops, for color_trace. colorsim is used read-only: Chain.step is
    wrapped here to keep each round it makes."""
    import colorsim as CS
    made = []
    orig = CS.Chain.step

    def step(self, *a, **k):
        r = orig(self, *a, **k)
        made.append(r)
        return r
    CS.Chain.step = step
    try:
        r = CS.simulate(snap, chain=True)
    except Exception:
        r = None
    finally:
        CS.Chain.step = orig
    if r is None:
        return None
    pops = r[0]
    first = min((q["npass"] for q in snap["pops"] if q.get("cls", 0) == 0), default=None)
    dumps = snap.get("sdumps") or []
    base = next((g for g in dumps if first is not None and g["npass"] >= first), dumps[-1] if dumps else None)
    last = next((m for m in reversed(made) if m is not None), base)
    if last is None:
        return None
    if COLOR_CHAIN_KEEP in ("lifo", "both"):
        # TupAlloc's free lists: every round, the tuples of the round before that are gone go on the list of
        # their byte size (in FlagSplitAppears' order) and rasim's fresh tuples (creation order) take them from the
        # top. RewriteSplitGlobregs (10b12d20) renames references in place, so an instruction that stays keeps its
        # tuple; only the reloads (CmdInsertEnter) and airlock blocks are allocated
        prev = base
        syn = {}
        lists = defaultdict(list)
        for m in made:
            if m is None:
                break
            seen = {l.split(" ")[1] for l in prev["lines"] if l.startswith("I ")}
            cur = [l.split(" ") for l in m["lines"]]
            now = {syn.get(w[1], w[1]) for w in cur if w[0] == "I"}
            free = [t for t in (l.split(" ")[1] for l in prev["lines"] if l.startswith("I ")) if t not in now]
            if COLOR_CHAIN_LIFO_ORDER == "rev":
                free.reverse()
            elif COLOR_CHAIN_LIFO_ORDER == "blkrev":
                # FlagSplitAppears (10b129a0), which frees the dead enter-loads: the blocks in list order, each
                # walked from its last tuple back
                fs, blk, k = set(free), {}, 0
                for l in prev["lines"]:
                    if l.startswith("B "):
                        k += 1
                    elif l.startswith("I "):
                        blk[l.split(" ")[1]] = k
                order = {t: i for i, t in enumerate(free)}
                free = sorted(fs, key=lambda t: (blk.get(t, 0), -order[t]))
            # colorsim's TryToRecalc copies (fd0000xx) are made during colouring, before RewriteSplitGlobregs:
            # they take freed tuples first, in stream order
            spos = {w[1]: k for k, w in enumerate(cur) if w[0] == "I"}
            fresh = sorted({w[1] for w in cur if w[0] == "I" and int(w[1], 16) >= 0xf0000000 and w[1] not in syn
                            and w[1] not in seen},
                           key=lambda t: (0, spos[t], 0) if int(t, 16) >= 0xfd000000 else
                           (1, int(t, 16) & 0x7ffffff, (int(t, 16) >> 27 & 1) ^ COLOR_CHAIN_JMPFIRST))
            if COLOR_CHAIN_SIZE:
                # one list per byte size, kept across rounds (TupSizeFreeList); a round's dead tuples go on it
                # before its fresh ones are made (FlagSplitAppears frees before RewriteSplitGlobregs allocates;
                # COLOR_CHAIN_FREE=after: the other order)
                size = {}
                for l in prev["lines"]:
                    if l.startswith("I "):
                        w = l.split(" ")
                        size[w[1]] = TUP_KIND_SIZE.get(int(w[3]), 48)
                if not COLOR_CHAIN_PERSIST:
                    lists.clear()
                if COLOR_CHAIN_FREE != "after":
                    for t in free:
                        lists[size[t]].append(t)
                ksz = {w[1]: TUP_KIND_SIZE.get(int(w[3]), 48) for w in cur if w[0] == "I"}
                for t in fresh:
                    z = ksz[t]
                    for zz in (z, z + 4) if z + 4 <= 0x40 else (z,):
                        if lists[zz]:
                            syn[t] = lists[zz].pop()
                            break
                if COLOR_CHAIN_FREE == "after":
                    for t in free:
                        lists[size[t]].append(t)
            else:
                for t in fresh:
                    if free:
                        syn[t] = free.pop()
            prev = dict(m, lines=[" ".join([w[0], syn.get(w[1], w[1])] + w[2:]) if w[0] == "I" else " ".join(w)
                                  for w in cur])
        last = prev
    out = dict(snap)
    out["sdumps"] = [dumps[0], last] if dumps else [last]
    out["pops"] = [{"num": n, "reg": w, "cls": 0} for n, w in pops]
    out["chain"] = True
    return out


def _ilkey(t):
    w = t.split()
    return " ".join(w[2:4]) + " " + re.sub(r";.*", "", t.partition("|")[2]).strip()


def color_snapshot(path):
    """the `c2trace.py regs --pieces --spilldumps --export` snapshot of the function of IL file `path`"""
    d = COLOR_TRACE
    if d == "auto":
        base = os.path.basename(os.path.dirname(os.path.abspath(path)))
        if base not in COLOR_TRACE_DIRS:
            return None
        d = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(path))), COLOR_TRACE_DIRS[base])
    f = os.path.join(d, os.path.basename(path)[:-4] + ".json")
    if not os.path.exists(f):
        return None
    snap = json.load(open(f))
    return snap if snap.get("il") and snap.get("sdumps") else None


def color_trace(before, snap):
    """Color's split code from the trace: the last Spillcosts dump (`sdumps[-1]`, the IL after every split round
    of ColProcessSplitGlobregs, RewriteSplitGlobregs and GrgAirlockEnterloads, before the last colouring) laid
    against Color's entry IL of the same compile (`il`), and that against our IL (another compile: same
    instructions, other addresses). Returns (deleted earlier-IL tuples, [(anchor tuple, op)] insertions,
    {earlier-IL tuple: coloured?} for the surviving enter-loads)."""
    ops = (snap.get("c2") or {}).get("ops") or {}
    ENTER = "%x" % ops.get("enterload", 0x2e0)
    EXIT = "%x" % (ops.get("enterload", 0x2e0) + 1)
    il = snap["il"]
    el = [l for k in il["order"] for l in il["blocks"][k] if l.startswith("I")]
    bi = [x for x in instrs(before) if x.kind == "I"]
    sm = seqmatch.SequenceMatcher(None, [_ilkey(l) for l in el], [_ilkey(x.text) for x in bi], autojunk=False)
    e2l = {}
    for a, b, n in sm.get_matching_blocks():
        for k in range(n):
            e2l[a + k] = bi[b + k]
    etup = {l.split()[1]: l.split()[2] for l in el}
    names = defaultdict(Counter)
    for l in snap["sdumps"][0]["lines"]:
        w = l.split()
        if len(w) > 2 and w[0] == "I" and w[1] in etup:
            names[w[2]][etup[w[1]]] += 1
    opname = {h: c.most_common(1)[0][0] for h, c in names.items()}
    for l in snap["sdumps"][-1]["lines"]:
        w = l.split()
        if len(w) > 2 and w[0] == "I" and w[1] in etup and w[2] not in opname:
            opname[w[2]] = etup[w[1]]
    opname.setdefault("10", "jmp")        # OPGOTO (an airlock's jump; none in the entry IL to learn it from)
    opname.setdefault(ENTER, "OPENTERLOAD")
    opname.setdefault(EXIT, "OPEXITSAVE")
    S, newblk, blk = [], [], None
    for l in snap["sdumps"][-1]["lines"]:
        if l.startswith("B "):
            blk = int(l.split()[1], 16) >= 0xf0000000
        elif l.startswith("I "):
            S.append(l.split())
            newblk.append(blk)
    if snap.get("chain") and COLOR_CHAIN_KEEP in ("1", "both"):
        # rasim gives every instruction a split round writes a fresh tuple; c2's TupAlloc hands a freed tuple
        # back, so an enter-load / exit-save / jump deleted and remade in the same place keeps its tuple. A fresh
        # tuple takes the first entry-IL tuple of the same opcode between its nearest kept neighbours that is
        # not in the IL.
        have = {w[1] for w in S}
        epos = {l.split()[1]: j for j, l in enumerate(el)}
        for i, w in enumerate(S):
            if int(w[1], 16) < 0xf0000000 or (newblk[i] and COLOR_CHAIN_KEEP_BLK):
                continue            # a block the round made (an airlock): its instructions are new
            lo = next((epos[v[1]] for v in reversed(S[:i]) if v[1] in epos), -1)
            hi = next((epos[v[1]] for v in S[i + 1:] if v[1] in epos), len(el))
            for j in range(lo + 1, hi):         # an entry tuple between the kept neighbours, same opcode
                t = el[j].split()
                if t[1] not in have and opname.get(w[2], w[2]) == t[2]:
                    w[1] = t[1]
                    have.add(t[1])
                    break
    sm = seqmatch.SequenceMatcher(None, [(w[1], opname.get(w[2], w[2])) for w in S],
                                 [(l.split()[1], l.split()[2]) for l in el], autojunk=False)
    colour = {}
    for pp in snap.get("pops", []):
        colour[pp["num"]] = pp["reg"] if pp["reg"] in ("eax", "ecx", "edx", "ebx", "ebp", "esi", "edi") else None

    def coloured(w):
        t = [o for o in " ".join(w).partition("|")[2].split() if re.match(r"g[0-9a-f]+/", o)]
        m = re.match(r"g([0-9a-f]+)/(\w+)", t[0]) if t else None      # the piece: dst of a load, src of a save
        if not m:
            return None, False
        fl = m.group(2).startswith("5")
        if fl:          # x87 webs: their own class, not in the int pops; RewriteAsReal keeps them (GF registers)
            return "?", True
        return colour.get(int(m.group(1), 16)), fl        # never popped: spilled before the loop

    remade = set()
    s2e = {}
    for tag, a0, a1, b0, b1 in sm.get_opcodes():
        if tag == "equal":
            for k in range(a1 - a0):
                s2e[a0 + k] = b0 + k
        elif tag == "replace" and COLOR_TRACE_PAIR:
            # an enter-load remade in place for a piece left in memory: our IL keeps the old tuple as a move
            for k in range(min(a1 - a0, b1 - b0)):
                if opname.get(S[a0 + k][2]) == el[b0 + k].split()[2] == "OPENTERLOAD" and \
                        coloured(S[a0 + k]) == (None, False):
                    s2e[a0 + k] = b0 + k
                    remade.add(b0 + k)
    dele = {e2l[k].tup for k in range(len(el)) if k in e2l} - {e2l[s2e[i]].tup for i in s2e if s2e[i] in e2l}
    ins, fate = [], {}
    anchor = "^"
    alli = instrs(before)
    allpos = {x.tup: k for k, x in enumerate(alli)}
    if COLOR_TRACE_PSKIP:
        # before the first instruction the trace shows: after the entry's OPPROLOGEND
        anchor = next((x.tup for x in alli[:8] if x.op == "OPPROLOGEND"), "^")
    for i, w in enumerate(S):
        if i in s2e:
            x = e2l.get(s2e[i])
            if x is not None:
                anchor = x.tup
                k = allpos[x.tup] + 1
                while COLOR_TRACE_PSKIP and k < len(alli) and alli[k].kind == "P":
                    anchor = alli[k].tup         # OPPROLOGEND etc. are not in the trace's IL
                    k += 1
                if s2e[i] in remade:
                    fate[x.tup] = ("mem", False)
                elif w[2] in (ENTER, EXIT):
                    fate[x.tup] = coloured(w)
            continue
        if w[2] in (ENTER, EXIT):
            r, fl = coloured(w)
            if r:           # "?" (x87, or a web with no pop) counts as coloured
                ins.append((anchor, "_fmov" if fl else "mov", r))
        else:
            ins.append((anchor, opname.get(w[2], w[2]), None))
    return dele, ins, fate


def sim_color(before, ctx):
    p = Pred(before)
    cache = {}
    col = Coloring(before, ctx["after"])
    for x in instrs(before):
        d = x.dsts[0] if x.dsts else None
        s0 = x.srcs[0] if x.srcs else None
        if x.op == "OPENTERLOAD" and d is not None and s0 is not None and s0.isimm:
            # a constant web (`k0` names every one of them): coloured unless its uses show the immediate
            # the web's uses are the k mentions up to the next enter-load of the same value; left as an
            # immediate there (the later IL shows the value) means the web got no register
            uncol = False
            for y in col.ins[col.pos[x.tup] + 1:]:
                if y.op == "OPENTERLOAD" and y.dsts and y.dsts[0].name == d.name and y.srcs \
                        and y.srcs[0].isimm and y.srcs[0].imm == s0.imm:
                    break
                f, o = col._mention(y, d.name)
                if f and o.isimm and o.imm == s0.imm:
                    uncol = True
                    break
            if uncol:
                p.delete(x, "enter-load of a constant web left as an immediate -> deleted")
            else:
                p.change(x, "mov", "enter-load of a coloured constant web -> mov r, imm")
        elif COLOR_DEAD and x.op == "OPENTERLOAD" and d is not None and plain(d) and \
                not live_after_name(before, x, d.name, cache):
            p.delete(x, "a dead enter-load is deleted (RewriteSplitGlobregs, regalloc.md 3.6.10 item 6)")
        elif x.op in ("OPENTERLOAD", "OPEXITSAVE") and d is not None:
            name = d.name if x.op == "OPENTERLOAD" else s0.name
            f, r = col.reg(name, x, x.op == "OPENTERLOAD", same_block=True)
            if not f:
                f, r = col.reg(name, x, x.op == "OPENTERLOAD")
            o = col.mention(name, x, x.op == "OPENTERLOAD", same_block=True) if COLOR_PIECE else None
            if r:
                p.change(x, "_fmov" if isfloat(d) else "mov",
                         "enter-load / exit-save of a coloured piece -> a move (RewriteAsReal)")
            elif o is not None and o.name and o.name != name and not o.isimm:
                p.change(x, "_fmov" if isfloat(d) else "mov",
                         "enter-load of a piece the later IL renames (a split piece left in memory): kept as a move")
            else:
                p.delete(x, "enter-load / exit-save of a piece left in memory -> deleted")
        elif x.op == "lea" and plain(d) and s0 is not None and s0.mem and col.folded_lea(x):
            p.delete(x, "lea of an uncoloured web: folded into its uses (FoldTooCheapDefs)")
        elif x.op in COPIES and plain(d) and len(x.srcs) == 1 and plain(s0) \
                and not re.fullmatch(r"k\d+", s0.name):
            od = col.mention(d.name, x, True)
            os_ = col.mention(s0.name, x, False)
            if (od is not None and os_ is not None and od.name == os_.name) or \
                    (os_ is not None and os_.name == d.name) or (od is not None and od.name == s0.name):
                p.delete(x, "copy whose two webs were merged (SubsumeGlobregs): one symbol on both sides")
    snap = color_snapshot(ctx["path"]) if COLOR_TRACE else None
    if snap is not None and COLOR_CHAIN:
        snap = color_chain(snap)
    if snap is not None:
        dele, ins, fate = color_trace(before, snap)
        bi = {x.tup: x for x in instrs(before)}
        for t in dele:
            p.delete(bi[t], "not in the IL after the split rounds (trace: last Spillcosts dump)")
        for t, (r, fl) in fate.items():
            if r is None:
                pass        # no register: the rules above (deleted, or kept for a renamed piece) decide
            elif r == "mem":
                p.change(bi[t], "_fmov" if isfloat(bi[t].dsts[0]) else "mov",
                         "enter-load remade for a piece left in memory: a memory move")
            elif r != "?":
                p.change(bi[t], "_fmov" if fl else "mov", "enter-load of a piece the trace colours")
        for t, op, r in ins:
            p.insert(t, op, "inserted by the split rounds (trace: last Spillcosts dump)")
    elif COLOR_RELOAD:
        color_reloads(before, col, p, ctx["after"])
    return p


# ---------------------------------------------------------------- interval: flow (flow optimisations)

NOFALL = {"jmp", "OPSWITCH", "_eret", "OPRET", "OPEXIT", "OPNORETCALL", "OPTHROW"}


class Flow:
    """blocks as the flow passes see them: labels, instructions, and branch targets (L names)"""

    def __init__(self, il):
        self.blocks = []                 # [labels, [Ins], [case targets of a switch]]
        cur = None
        for x in il:
            if x.kind == "C":                # a case of the switch that ended the last block
                w = x.text.split()
                if self.blocks and self.blocks[-1][1]:
                    self.blocks[-1][2].append(w[-1][1:])
                continue
            if x.kind == "B" or (x.kind == "L" and cur is not None and cur[1]):
                cur = [set(), [], []]
                self.blocks.append(cur)
                if x.kind == "B":
                    continue
            if cur is None:
                cur = [set(), [], []]
                self.blocks.append(cur)
            if x.kind == "L":
                cur[0].add(x.tup)
            elif x.kind in ("I", "P"):
                cur[1].append(x)
                if x.op in BRANCHES or x.op in NOFALL:
                    cur = None
        self.tgt = {}                     # tup -> current target label of a jmp / jcc
        for b in self.blocks:
            for x in b[1]:
                if x.op in ("jmp", "_jcc") and x.target:
                    self.tgt[x.tup] = x.target
        self.dead = set()
        self.orig_refs = set(self.tgt.values())

    def where(self):
        lab = {}
        for i, b in enumerate(self.blocks):
            for l in b[0]:
                lab[l] = i
        return lab

    def live_instrs(self, b):
        return [x for x in b[1] if x.tup not in self.dead]


def sim_flow(before, ctx):
    p = Pred(before)
    F = Flow(before)
    for _ in range(20):
        changed = False
        lab = F.where()

        def only_jmp(i):
            xs = [x for x in F.live_instrs(F.blocks[i]) if x.kind == "I"]
            return len(xs) == 1 and xs[0].op == "jmp" and xs[0].tup in F.tgt
        # 1. a jmp to the next block that has instructions (labels of empty blocks in between count)
        for i, b in enumerate(F.blocks):
            xs = F.live_instrs(b)
            if not xs or xs[-1].op != "jmp" or xs[-1].tup not in F.tgt:
                continue
            labs = set()
            for j in range(i + 1, len(F.blocks)):
                labs |= F.blocks[j][0]
                if F.live_instrs(F.blocks[j]):
                    break
            if F.tgt[xs[-1].tup] in labs:
                F.dead.add(xs[-1].tup)
                p.delete(xs[-1], "flow: jmp to the next block")
                changed = True
        # 2. a branch to a block that is only `jmp L2` goes to L2 (jump threading)
        for b in F.blocks:
            for x in F.live_instrs(b):
                if x.tup in F.tgt:
                    seen = set()
                    t = F.tgt[x.tup]
                    while t in lab and only_jmp(lab[t]) and t not in seen:
                        seen.add(t)
                        j = [y for y in F.live_instrs(F.blocks[lab[t]]) if y.kind == "I"][0]
                        if j is x:
                            break
                        t = F.tgt[j.tup]
                    if t != F.tgt[x.tup]:
                        F.tgt[x.tup] = t
                        changed = True
            for k, c in enumerate(b[2]):
                seen = set()
                t = c
                while t in lab and only_jmp(lab[t]) and t not in seen:
                    seen.add(t)
                    t = F.tgt[[y for y in F.live_instrs(F.blocks[lab[t]]) if y.kind == "I"][0].tup]
                if t != c:
                    b[2][k] = t
                    changed = True
        # 3. a block that is only a jmp, that is not fallen into, and whose labels no branch names any more
        #    goes (it was a target before threading)
        refs = set(F.tgt[t] for t in F.tgt if t not in F.dead)
        for b in F.blocks:
            refs.update(b[2])
            for x in F.live_instrs(b):
                m = re.search(r"default=L(\w+)", x.trail)
                if x.op == "OPSWITCH" and m:
                    refs.add(m.group(1))
        for i, b in enumerate(F.blocks):
            if not only_jmp(i) or not (b[0] & F.orig_refs) or (b[0] & refs):
                continue
            prev = next((F.live_instrs(F.blocks[j])[-1] for j in range(i - 1, -1, -1)
                         if F.live_instrs(F.blocks[j])), None)
            if prev is not None and prev.op not in NOFALL:
                continue
            for x in F.live_instrs(b):
                F.dead.add(x.tup)
                p.delete(x, "flow: jmp-only block no longer reached")
                changed = True
        if not changed:
            break
    return p


# ---------------------------------------------------------------- interval: update (dop2_CodegenUpdate)

CALLEE = ("ebx", "ebp", "esi", "edi")          # MdmSaveAndRestoreCallees' push order


def opregs(o):
    """the physical registers an operand names (its own register, or base and index of a memory operand)"""
    out = []
    for t in [o.reg] + ([o.base, o.index] if o.mem else []):
        if t:
            out.append(full(t.partition(":")[0].partition("=")[0]))
    return out


SYM_FRAME = os.environ.get("PEEP_SYM_FRAME", "1") == "1"
FRAME_K4 = os.environ.get("PEEP_FRAME_K4", "1") == "1"
FRAME_K4ORDER = os.environ.get("PEEP_FRAME_K4ORDER", "1") == "1"
FRAME_REGLOCAL = os.environ.get("PEEP_FRAME_REGLOCAL", "1") == "1"
FRAME_ANYBASE = os.environ.get("PEEP_FRAME_ANYBASE", "1") == "1"   # a `*` field (PEEP_SYMTAB=model) needs no slot


def symtab(il):
    """{name: {field: value}} from the `S` lines `c2trace.py il --symtab` appends to a pass (empty without them;
    with PEEP_SYMTAB=model, predicted from the IL: symtab_model)"""
    if SYMTAB_FROM == "first":
        return symtab_first(il)
    out = {}
    for x in il:
        if x.kind == "S":
            w = x.text.split()
            if len(w) > 2:
                out[w[1]] = dict(t.split("=", 1) for t in w[2:] if "=" in t)
    if SYMTAB_FROM == "modelonly" or (not out and SYMTAB_FROM == "model"):
        return symtab_model(il)      # (modelonly: the dumped S lines ignored, to score the model on sym40 / sym40b)
    return out


SYMTAB_SN_BASE = os.environ.get("PEEP_SYMTAB_SN_BASE", "-")   # the base predicted for an sN field: - | _fr | ?
SYMTAB_HOME = os.environ.get("PEEP_SYMTAB_HOME", "1") == "1"    # 0: no home but a parameter's
# raw word 3 (lgo's dead-store test wants it 0) is not predicted: "?" keeps that test off, as without S lines
SYMTAB_RAW = "0,0,0," + os.environ.get("PEEP_SYMTAB_RAW3", "?")


SYMTAB_HIST = os.environ.get("PEEP_SYMTAB_HIST", "1") == "1"      # 0: the round-20 model (this pass's IL only)
SYMTAB_REPL = os.environ.get("PEEP_SYMTAB_REPL", "1") == "1"      # H1: a field that replaces a name in place
# round 22: with PEEP_SYMTAB=first (c1's S lines as input) only H1 is needed; H2-H6 default off there
_H_DEF = "0" if SYMTAB_FROM == "first" else "1"
SYMTAB_VIEW = int(os.environ.get("PEEP_SYMTAB_VIEW", _H_DEF))         # H2: the view's window (instructions; 0: off)
SYMTAB_VIEW_ALL = os.environ.get("PEEP_SYMTAB_VIEW_ALL", "0") == "1"  # H2 at any read, not the first only
SYMTAB_GLOBAL = os.environ.get("PEEP_SYMTAB_GLOBAL", "0") == "1"  # H3: an unplaced field never written is k 7
SYMTAB_UNPLACED = os.environ.get("PEEP_SYMTAB_UNPLACED", _H_DEF) == "1"  # H4: an unplaced written field: raw3 unknown
SYMTAB_ANYBASE = os.environ.get("PEEP_SYMTAB_ANYBASE", _H_DEF) == "1"  # H6: base `*` for an unplaced field
SYMTAB_FIRST = os.environ.get("PEEP_SYMTAB_FIRST", _H_DEF) == "1"  # H5: renamed parameters from the first pass
SYMTAB_UNPLACED_T = os.environ.get("PEEP_SYMTAB_UNPLACED_T", "read")   # H4 for `_tN` locals: 1 | 0 | read
_HIST = {}
_PARENT_RE = re.compile(r"(_t\d+|_a\d+|_v_[lu]\d+|_self|_fr\d+)$")


def _optype(t):
    """(size, float?) of an operand type such as 1004 / 2001 / 5004"""
    return (t[-1:], t[:1] == "5") if t and len(t) == 4 else (t, False)


def symtab_history(secs, idx):
    """what the passes up to `idx` of one export say about the `sN` fields (PEEP_SYMTAB=model): ({sN: parent},
    the names ever written, the fields seen, {name: 'r' | 'w' at its first reference}). A field's parent is
    never named next to it in the IL; two traces of it are:
    H1 (PEEP_SYMTAB_REPL): a field that first appears where the pass before named another symbol, in the same
    operand of the same tuple and line, or of the instruction of that line the pass dropped (008c44d0's s568
    for `_t1196`);
    H2 (PEEP_SYMTAB_VIEW): a field first read (not written) in the pass it first appears in, after an
    instruction at most N back in its block, with no call between, that writes a local or parameter of another
    size or of the other class (float / integer): a narrower or retyped view of that value (0074b760's
    `_t1043 <- t187` then `t188 <- s139:2002`; 010fd4c0's `_v_l256:1004` read back as `s145:5004`).
    [F, on the dumped S lines of sym40 / sym40b]"""
    key = (id(secs), idx)
    if key in _HIST:
        return _HIST[key][1]
    if len(_HIST) > 64:
        _HIST.clear()
    parent, written, seen, first = {}, set(), set(), {}
    prev = None
    for k in range(idx + 1):
        items = parse(secs[k][1])
        ins = [x for x in items if x.kind == "I"]
        blk, start = {}, 0
        for x in items:
            if x.kind == "L":
                start = x.pos
            blk[x.pos] = start
        new = set()
        for x in ins:
            for o in x.srcs:
                for t in (o.name, o.base, o.index):
                    if t:
                        first.setdefault(t.partition(":")[0].split("=")[-1], "r")
            for o in x.dsts:
                if o.mem:
                    for t in (o.base, o.index):
                        if t:
                            first.setdefault(t.partition(":")[0].split("=")[-1], "r")
                elif o.name:
                    first.setdefault(o.name, "w")
            for o in x.dsts:
                if o.name and not o.mem and not any(q.name == o.name and not q.mem for q in x.srcs):
                    written.add(o.name)        # (Globregs' `s33 <- s33` enter loads write nothing)
            for o in x.dsts + x.srcs:
                if o.name and not o.mem and re.fullmatch(r"s\d+", o.name) and o.name != "s0" and o.name not in seen:
                    new.add(o.name)
        if SYMTAB_REPL and prev is not None:
            here = {x.tup for x in ins}
            for x in ins:
                y = prev.get(x.tup)
                if y is None or y.line != x.line:
                    # a reused tuple: the instruction of that line the pass dropped (00b78880's s1693)
                    y = next((z for z in prev.values() if z.line == x.line and z.tup not in here and
                              z.op == x.op), None)
                if y is None or y.op != x.op:
                    continue
                for a, b in ((x.dsts, y.dsts), (x.srcs, y.srcs)):
                    if len(a) != len(b):
                        continue
                    for o, q in zip(a, b):
                        if o.name in new and not o.mem and not q.mem and q.name and _PARENT_RE.match(q.name):
                            parent.setdefault(o.name, q.name)
        if SYMTAB_VIEW:
            done = set()
            for i, x in enumerate(ins):
                for o in x.srcs + x.dsts:
                    n = o.name
                    if n not in new or n in done or o.mem:
                        continue
                    if not SYMTAB_VIEW_ALL:
                        done.add(n)
                    if any(q.name == n for q in x.dsts) or n in parent or "s0=&" in x.trail:
                        continue          # first named as written, or its address taken: not a view of a value
                    for y in reversed(ins[max(0, i - SYMTAB_VIEW):i]):
                        if y.op in ("OPCALL", "call") or y.pos < blk[x.pos]:
                            break         # a call may fill a field in place; another block
                        if "s0=&" in y.trail:
                            continue      # an address taken, not a value
                        d = next((q for q in y.dsts if q.name and not q.mem and _PARENT_RE.match(q.name)), None)
                        if d is not None and _optype(d.ty) != _optype(o.ty):
                            parent[n] = d.name
                            break
        seen |= new
        prev = {x.tup: x for x in ins}
    res = (parent, written, seen, first)
    _HIST[key] = (secs, res)
    return res


FIRST_FIELDS = os.environ.get("PEEP_SYMTAB_FIRST_FIELDS", "k,base,raw").split(",")   # (home: c2 clears most)
FIRST_VIEWS = os.environ.get("PEEP_SYMTAB_FIRST_VIEWS", "1") == "1"
FIRST_SELF = os.environ.get("PEEP_SYMTAB_FIRST_SELF", "model")


def symtab_first(il):
    """PEEP_SYMTAB=first (round 22): the S lines of the first dumped pass are c2's input (c1 made the symbols, their
    kinds, the fields' parents and the based-on lists), so a symbol named there takes its fields from there; only
    what c2 makes or changes later is predicted (symtab_model): the `tN` temporaries (c2 makes them and reuses their
    numbers), symbols first named later, and (PEEP_SYMTAB_FIRST_VIEWS) raw word 3 set by a view c2 makes later.
    PEEP_SYMTAB_FIRST_SELF=model|first: `_self`'s k (5 in the first pass, 4 later in 50 of 80 functions)."""
    m = symtab_model(il)
    secs = getattr(il, "secs", None)
    if secs is None:
        return m
    s0 = {}
    for l in secs[0][1]:
        if l.startswith("S "):
            w = l.split()
            if len(w) > 2:
                s0[w[1]] = dict(t.split("=", 1) for t in w[2:] if "=" in t)
    for n, v in m.items():
        a = s0.get(n)
        if a is None or re.fullmatch(r"t\d+", n):
            continue
        late3 = (v.get("raw", "").split(",") + ["0"] * 4)[3]
        for fl in FIRST_FIELDS:
            if fl == "k" and n == "_self" and FIRST_SELF == "model":
                continue
            if fl in a:
                v[fl] = a[fl]
        if FIRST_VIEWS and late3 == "1" and "raw" in FIRST_FIELDS:
            r = (v.get("raw", "").split(",") + ["0"] * 4)
            if r[3] == "0":
                r[3] = "1"
                v["raw"] = ",".join(r)
    return m


def symtab_model(il):
    """the S-line fields the update / lgo rules read (k, home, base, raw[3]) predicted from the names and the IL
    alone. k: `_aN` 5, `tN` 3, `_g_` / `__real@` 7, `kN` d, everything else 4, except a `_tN` / `_self` whose first
    reference reads it before anything writes it (a parameter the front end renamed: 008b10a0's `_t1004`) 5.
    home: set for k 5, and for a name some instruction reads or writes with no register (in memory); '-' otherwise. base: '-' (an sN field: PEEP_SYMTAB_SN_BASE)."""
    first = {}
    inmem = set()
    for x in il:
        if x.kind != "I":
            continue
        rd, wr = set(), set()
        for o in x.srcs:
            for n in (o.name, o.base, o.index):
                if n:
                    rd.add(n.partition(":")[0].split("=")[-1])
        for o in x.dsts:
            if o.mem:
                for n in (o.base, o.index):
                    if n:
                        rd.add(n.partition(":")[0].split("=")[-1])
            elif o.name:
                wr.add(o.name)
        for n in rd:
            first.setdefault(n, "r")
        for n in wr:
            first.setdefault(n, "w")
        for o in x.srcs + x.dsts:
            if not o.mem and o.reg is None and o.name and not o.isimm and not re.fullmatch(r"t\d+", o.name):
                inmem.add(o.name)        # named with no register: it lives in its frame slot here
    out = {}
    for n, f in first.items():
        if not re.match(r"[_A-Za-z]", n) or n in ("esp", "ebp", "s0", "cc", "regset") or re.fullmatch(r"pas\d+", n):
            continue        # s0: a branch's target slot; pasN / regset / cc: a call's or compare's pseudo operands
        if n.startswith("_a") and n[2:].isdigit():
            k = "5"
        elif re.fullmatch(r"t\d+", n):
            k = "3"
        elif n.startswith(("_g_", "__real@", "_FUN_", "?")) or "@" in n:
            k = "7"
        elif re.fullmatch(r"k\d+", n):
            k = "d"
        elif (re.fullmatch(r"_t\d+", n) or n == "_self") and f == "r":
            k = "5"
        else:
            k = "4"
        base = SYMTAB_SN_BASE if re.fullmatch(r"s\d+", n) else "-"
        home = "8" if k == "5" else ("-4" if SYMTAB_HOME and n in inmem else "-")
        out[n] = {"k": k, "home": home, "base": base, "raw": SYMTAB_RAW}
    secs = getattr(il, "secs", None)
    if SYMTAB_HIST and secs is not None:
        parent, written, seen, hfirst = symtab_history(secs, il.idx)
        for n, v in out.items():
            if SYMTAB_FIRST and re.fullmatch(r"_t\d+", n) and n in hfirst:
                # H5 [F]: a renamed parameter is read before it is written in the first dumped pass (the order
                # of a later pass's IL can put a read first: 006433a0's `_t1006`)
                v["k"] = "5" if hfirst[n] == "r" else "4"
                v["home"] = "8" if v["k"] == "5" else ("-4" if SYMTAB_HOME and n in inmem else "-")
                if v["k"] == "4" and v["raw"] == SYMTAB_RAW:
                    v["raw"] = "0,0,0,0"
            if not re.fullmatch(r"s\d+", n):
                v["raw"] = "0,0,0,%d" % (n in parent.values()) if v["k"] in ("3", "4") else v["raw"]
                continue
            b = parent.get(n)
            if b is not None:
                v["base"] = b
                v["k"] = "5" if b.startswith("_a") else "4"
                if v["k"] == "5":
                    v["home"] = "8"
            elif SYMTAB_GLOBAL and n not in written:
                v["k"] = "7"           # H3 [F]: read only and in no local's place: a global's field
            elif SYMTAB_ANYBASE:
                v["base"] = "*"        # H6 [F]: written, parent not found: lgo's store to it may change any slot
        for b in set(parent.values()):
            if b in out and out[b]["k"] in ("3", "4"):
                out[b]["raw"] = "0,0,0,1"
        unplaced = [n for n in seen if re.fullmatch(r"s\d+", n) and n not in parent and n in written]
        if SYMTAB_UNPLACED and unplaced:
            # H4 [F]: a local field whose parent H1 / H2 do not find may be based on any local aggregate: no
            # `_v_l` / `_fr` / ... local is known to have nothing based on it (raw word 3 left unknown, as without
            # S lines). A `_tN` scalar only when such a field is read before it is written (a view of a value
            # set elsewhere: 00670370's s134 of `_t1011`); most unplaced fields belong to aggregates (177 of 369
            # `_v_l`, 74 `_fr`, 19 `_tN` on sym40 + sym40b). Temporaries keep 0.
            tview = SYMTAB_UNPLACED_T == "1" or (SYMTAB_UNPLACED_T == "read" and
                                                  any(hfirst.get(n) == "r" for n in unplaced))
            for n, v in out.items():
                if v["k"] == "4" and v["raw"] == "0,0,0,0" and (tview or not re.fullmatch(r"_t\d+", n)):
                    v["raw"] = SYMTAB_RAW
    return out


def frame_kind(before):
    """what the prologue needs, from names only: locals (`_v_l<offset>`, `_fr`), a /GS cookie (a `$GSCopy`
    parameter), an EH frame (OPPUSHSTATE). The frame size itself is StackPacking's (frame.md), not modelled."""
    big = has_locals = gs = eh = False
    syms = symtab(before)
    k4 = set()
    for x in before:
        if x.kind == "I" and x.op == "OPPUSHSTATE":
            eh = True
        if x.kind != "I":
            continue
        for o in x.dsts + x.srcs:
            for n in [o.name, o.base, o.index]:
                if not n:
                    continue
                n = n.partition(":")[0].split("=")[-1]
                if n.startswith(("_v_l", "_v_u", "_fr")) and \
                        not (FRAME_REGLOCAL and syms and n == o.name and o.reg is not None and not o.mem):
                    # (with --symtab: a local that lives in a register everywhere it is named needs no slot)
                    has_locals = True
                    m = re.match(r"_v_l(\d+)", n)
                    if m and int(m.group(1)) >= 4096:
                        big = True
                if "$GSCopy" in n:
                    gs = True
                if SYM_FRAME and n in syms and syms[n].get("base", "-").startswith("_fr") and \
                        (o.mem or o.reg is None):
                    has_locals = True       # a field of the frame aggregate `_frN` (--symtab), left in memory
                if FRAME_K4 and n in syms and syms[n].get("k") == "4" and o.reg is None and not o.mem and \
                        not (FRAME_ANYBASE and syms[n].get("base") == "*"):
                    # (PEEP_SYMTAB=model's `*`: a field whose parent is not known lives in its parent's slot, and
                    # the parent's own references decide; 007ff290's s13 is a parameter's byte)
                    k4.add(n)
    if k4:
        # a local left in memory needs a frame slot unless StackPacking can give it a parameter's slot: one whose
        # only reference is its load at the entry (fitted on 00da1fc0 against 008b10a0, 008c44d0, 00981220,
        # 00d1f650; frame.md 4.9)
        # (FRAME_K4ORDER: and that load comes before the first reference of every such local, so the two live
        # ranges do not overlap; fitted on 00f9bd00 / 00922570 of sym40b, whose parameter is read after the local is
        # stored)
        refs = defaultdict(int)
        first = {}
        for i, x in enumerate(before):
            if x.kind == "I":
                for o in x.dsts + x.srcs:
                    if o.name and o.reg is None and not o.mem:
                        refs[o.name] += 1
                        first.setdefault(o.name, i)
                        b_ = syms.get(o.name, {}).get("base", "-")
                        if b_ != "-":
                            refs[b_.split("@")[0]] += 1
                            first.setdefault(b_.split("@")[0], i)
        k4first = min((first[n] for n in k4 if n in first), default=len(before))
        if not any(v.get("k") == "5" and v.get("base", "-") == "-" and refs[n] == 1 and
                   (not FRAME_K4ORDER or first.get(n, 0) < k4first) for n, v in syms.items()):
            has_locals = True
    return dict(locals=has_locals or gs or eh, big=big, gs=gs, eh=eh)


def flow_graph(il):
    """Flow blocks of `il` with successor and predecessor sets (switch cases included)"""
    F = Flow(il)
    lab = F.where()
    succ = []
    for i, b in enumerate(F.blocks):
        s = set()
        last = b[1][-1] if b[1] else None
        if last is not None and last.kind == "I" and last.op in ("jmp", "_jcc") and last.target in lab:
            s.add(lab[last.target])
        s.update(lab[c] for c in b[2] if c in lab)
        if not (last is not None and last.op in NOFALL) and i + 1 < len(F.blocks):
            s.add(i + 1)
        succ.append(s)
    pred = [set() for _ in succ]
    for i, s in enumerate(succ):
        for j in s:
            pred[j].add(i)
    return F.blocks, succ, pred


def dominators(n, succ, pred, root=0):
    D = [set(range(n)) for _ in range(n)]
    D[root] = {root}
    changed = True
    while changed:
        changed = False
        for i in range(n):
            if i == root:
                continue
            ps = [D[q] for q in pred[i]]
            nd = (set.intersection(*ps) if ps else set()) | {i}
            if nd != D[i]:
                D[i], changed = nd, True
    return D


MAXEXITS = int(os.environ.get("PEEP_MAXEXITS", "1"))


def shrink_wrap(before):
    """MscShrinkWrap (14.00 10b9fdc0, read in the decompile; 15.00 by its effect): per callee-saved register R,
    the region is the set of blocks with a use of R both at-or-before and at-or-after them on some path
    (MscSWReachIn & MscSWReachOut over the blocks' gen sets, OPPROLOGEND's prologue excluded). Saves go where
    the region is entered; when there are several, the deepest common dominator outside the region joins the
    region and the walk repeats (MscExpandSaveLoc). Returns {R: save block}, the entry block, the blocks."""
    B, succ, pred = flow_graph(before)
    n = len(B)
    D = dominators(n, succ, pred)
    gen = [set() for _ in range(n)]
    seen = False
    for i, b in enumerate(B):
        for x in b[1]:
            if x.op == "OPPROLOGEND":
                seen = True
            elif x.kind == "I" and seen:
                for o in x.dsts + x.srcs:
                    gen[i].update(r for r in opregs(o) if r in CALLEE)
    entry = next((i for i, b in enumerate(B) if any(x.op == "OPPROLOGEND" for x in b[1])), 0)
    res = {}
    for r in CALLEE:
        g = {i for i in range(n) if r in gen[i]}
        if not g:
            continue
        loc = None
        for _ in range(n + 1):
            out, inn = set(g), set(g)
            for st, nb in ((out, pred), (inn, succ)):
                work = list(st)
                while work:
                    y = work.pop()
                    for z in nb[y]:
                        if z not in st:
                            st.add(z)
                            work.append(z)
            reg = inn & out
            locs = set()
            for i in reg:
                if not pred[i]:
                    locs.add(i)
                elif not pred[i] <= reg:
                    locs.update(pred[i] - reg if pred[i] & reg else {i})
            if len(locs) == 1:
                loc = locs.pop()
                break
            common = set.intersection(*[D[q] for q in locs])
            cand = [q for q in common if q not in reg]
            if not cand:
                break
            g = reg | {max(cand, key=lambda q: len(D[q]))}
        if loc is not None:
            # restores (MscExpandRestoreLoc pushes them forward): where the blocks the save dominates are left
            reg = {i for i in range(n) if loc in D[i]}
            grow = True
            while grow:                 # a block all of whose predecessors restore takes the restore
                grow = False
                for i in range(n):
                    if i not in reg and pred[i] and pred[i] <= reg:
                        reg.add(i)
                        grow = True
        res[r] = (loc, reg if loc is not None else None)
    return B, succ, entry, res


def shrink_wrap_code(before):
    """MscShrinkWrap (14.00 10b9fdc0) as its code reads: per callee-saved register R the region is the closure
    of the blocks using R (MscSWReachIn & MscSWReachOut); MscSWSaveRestoreLoc puts a save where the region is
    entered (at the start of a block with no predecessor in it; at the end of a predecessor outside it with one
    successor; else on the edge) and a restore where it is left (the end of a block with no successor in it, or
    of the exit block; in a successor outside it with one predecessor; else on the edge). Several saves, or an
    edge save that is not a fall-through, add their nearest common dominator outside the region to it
    (MscExpandSaveLoc); several restores add the blocks they would go in, else the nearest common
    post-dominator (MscExpandRestoreLoc); repeat until nothing changes. A register with saves and no
    restores, or whose saves all miss the exit (MscSaveLocationsDontReachExit), is saved in the prologue.
    Returns B, succ, the exit block, {R: None (prologue) | (saves, restores)} with saves / restores lists of
    ("start" | "end", block) or ("edge", source, target)."""
    B, succ, pred = flow_graph(before)
    n = len(B)
    if n == 0:
        return B, succ, None, {}
    D = dominators(n, succ, pred)
    exitb = next((i for i, b in enumerate(B) if any(x.op == "OPEPILOGSTART" for x in b[1])), n - 1)
    PD = dominators(n, pred, succ, root=exitb)
    reach_exit = {exitb}
    work = [exitb]
    while work:
        y = work.pop()
        for z in pred[y]:
            if z not in reach_exit:
                reach_exit.add(z)
                work.append(z)
    gen = {r: set() for r in CALLEE}
    if UPDATE_SCRATCH:
        for r, tups in scratch_callee(before).items():
            for i, b in enumerate(B):
                if any(x.tup in tups for x in b[1]):
                    gen[r].add(i)
    seen = False
    for i, b in enumerate(B):
        for x in b[1]:
            if x.op == "OPPROLOGEND":
                seen = True
            elif x.kind == "I" and (seen or SW_PRE):
                # SW_PRE: the entry block counts from its first tuple (the `this` copy before OPPROLOGEND
                # too); a register parameter's load at line 0 is MdmFlexParams' and is not a use
                if not seen and x.op == "mov" and x.line == "0" and (x.srcs[0].name or "").startswith("_t") \
                        and x.srcs[0].reg is None:
                    continue
                for o in x.dsts + x.srcs:
                    for r in opregs(o):
                        if r in gen:
                            gen[r].add(i)
    def end_ok(b):
        """MscSWRestoreAtEndOfBlock: before a conditional branch only when the compare feeding it reads a
        callee-saved register (fitted: 00b29820 against 0074b760 / 007ff290)"""
        ins_ = [x for x in B[b][1] if x.kind == "I"]
        if not ins_ or ins_[-1].op not in ("_jcc", "OPSWITCH") or not SW_ENDJCC:
            return True
        return len(ins_) > 1 and any(r in CALLEE for o in ins_[-2].srcs for r in opregs(o))
    # MscSWGatherLiveness (10ba0850) returns 0 and nothing is wrapped (every register saved in the prologue)
    # when a copy (opcodes 1, 0x11f, 0x1fd, 0x17f, 0x181, 0x125, 0x189) reads esp into anything but the
    # parameter frame register (FUNC+0x60): `mov ecx, esp` building an argument in place
    espcopy = SW_ESPCOPY and any(
        x.kind == "I" and x.op in COPY_OPS and x.srcs and not x.srcs[0].mem
        and (x.srcs[0].reg or x.srcs[0].name) == "esp"
        and not (x.dsts and not x.dsts[0].mem and (x.dsts[0].reg or x.dsts[0].name) == "ebp")
        for b in B for x in b[1])
    res = {}
    for r in CALLEE:
        g = set(gen[r])
        if not g:
            continue
        if espcopy:
            res[r] = None
            continue
        for _ in range(4 * n + 4):
            out, inn = set(g), set(g)
            for st, nb in ((out, pred), (inn, succ)):
                work = list(st)
                while work:
                    y = work.pop()
                    for z in nb[y]:
                        if z not in st:
                            st.add(z)
                            work.append(z)
            reg = inn & out
            g = set(reg)
            saves, rest = [], []
            for b in sorted(reg):
                ps = pred[b]
                if not ps or not (ps & reg):
                    saves.append(("start", b))
                elif not ps <= reg:
                    for q in sorted(ps - reg):
                        if len(succ[q]) == 1:
                            saves.append(("end", q))
                        else:
                            saves.append(("edge", q if q == b - 1 else None, b))
                ss = succ[b]
                if not ss:
                    if b == exitb or not B[b][1] or B[b][1][-1].op != "OPEXITGOTO":
                        rest.append(("end", b))
                elif not (ss & reg) and end_ok(b):
                    rest.append(("end", b))
                elif not ss <= reg:
                    for s_ in sorted(ss - reg):
                        if len(pred[s_]) == 1:
                            rest.append(("start", s_))
                        else:
                            rest.append(("edge", b if b == s_ - 1 else None, s_))
            sblocks = [s[1] if s[0] != "edge" else s[2] for s in saves]
            if saves and (not rest or not any(q in reach_exit for q in sblocks)):
                res[r] = None
                break
            changed = False
            if SW_MERGE and len(rest) > 1:
                # restores that all lead into one block T merge there (MscExpandRestoreLoc's count against T's
                # predecessors; MscSWPrepRestoreAirlocks makes the restore block the others jump to)
                tg = set()
                for s in rest:
                    if s[0] == "edge":
                        tg.add(s[2])
                    elif s[0] == "start":
                        tg.add(s[1])
                    else:
                        tg.add(next(iter(succ[s[1]])) if len(succ[s[1]]) == 1 else None)
                if len(tg) == 1 and None not in tg and len(rest) < len(pred[next(iter(tg))]):
                    # only when some other predecessor of T does not restore: an airlock; else T joins
                    rest = [("merge", tg.pop(), len(rest))]
            if len(saves) > 1 or (saves and saves[0][0] == "edge" and saves[0][1] is None):
                common = set.intersection(*[D[q] for q in sblocks])
                cand = [q for q in common if q not in g]
                if cand:
                    g.add(max(cand, key=lambda q: len(D[q])))
                    changed = True
            if not changed and (len(rest) > 1 or (rest and rest[0][0] == "edge" and rest[0][1] is None)):
                rblocks = [s[1] if s[0] != "edge" else s[2] for s in rest]
                common = set.intersection(*[PD[q] for q in rblocks])
                npd = max(common, key=lambda q: len(PD[q])) if common else None
                add = set()
                for s in rest:
                    if s[0] == "start" and s[1] != npd:
                        add.add(s[1])
                    elif s[0] == "edge":
                        src = s[1] if s[1] is not None else next(iter(pred[s[2]] & reg), None)
                        if src is not None:
                            add |= {t for t in succ[src] if t not in g and t != npd}
                    else:
                        # the block is in the region already: its other successors join
                        add |= {t for t in succ[s[1]] if t not in g and t != npd}
                add -= g
                if add:
                    g |= add
                    changed = True
                else:
                    cand = [q for q in common if q not in g]
                    if cand:
                        g.add(max(cand, key=lambda q: len(PD[q])))
                        changed = True
            if not changed:
                res[r] = (saves, rest, reg)
                break
    if SW_EQUALIZE:
        # MscSWEqualize: two wrapped registers whose ranges overlap without nesting (A's save outside B's
        # region and A's restore inside it, or the other way round) share A's save (restore) point
        def blk(loc):
            return loc[1] if loc[0] in ("start", "end", "merge") else loc[2]
        live = [r for r in CALLEE if res.get(r) and res[r][0] and res[r][1]]
        changed = True
        while changed:
            changed = False
            for a_ in live:
                for b_ in live:
                    if a_ == b_:
                        continue
                    sa, ra, ga = res[a_]
                    sb, rb, gb = res[b_]
                    s_in, r_in = blk(sa[0]) in gb, blk(ra[0]) in gb
                    if not s_in and r_in and sb[:1] != sa[:1]:
                        res[b_] = (sa[:1], rb, gb | ga)
                        changed = True
                    elif s_in and not r_in and rb[:1] != ra[:1]:
                        res[b_] = (sb, ra[:1], gb | ga)
                        changed = True
                    elif SW_EQREST and not s_in and rb == ra and sb != sa and len(sa) == 1 and gb <= ga and \
                            ra[0][0] != "merge":
                        # (SW_EQREST: nested, A's region holding B's, with the same restores, not a merge restore
                        # block: B takes A's save; fitted on 00d5c720 / 010fd4c0 of sym40b; the merge restores of
                        # 00d1f650 / 0090e6a0 keep their own saves)
                        res[b_] = (sa, rb, gb | ga)
                        changed = True
    return B, succ, exitb, {r: (v[:2] if v else v) for r, v in res.items()}


SW_PRE = os.environ.get("PEEP_SW_PRE", "1") == "1"
SW_ESPCOPY = os.environ.get("PEEP_SW_ESPCOPY", "1") == "1"
COPY_OPS = ("mov", "movss", "movsd", "movaps", "movapd", "movdqa", "movq")
SW_EQUALIZE = os.environ.get("PEEP_SW_EQUALIZE", "1") == "1"
SW_ENDJCC = os.environ.get("PEEP_SW_ENDJCC", "0") == "1"
SW_ENDCMP = os.environ.get("PEEP_SW_ENDCMP", "1") == "1"
SW_MERGE = os.environ.get("PEEP_SW_MERGE", "1") == "1"
SW_EQREST = os.environ.get("PEEP_SW_EQREST", "1") == "1"
SW_CODE = os.environ.get("PEEP_SW", "code") == "code"       # old: the round-2 region rules
UPDATE_EH = os.environ.get("PEEP_UPDATE_EH", "1") == "1"   # 0: the flow clean-up in every function (round 4)
UPDATE_X87 = os.environ.get("PEEP_UPDATE_X87", "map")     # map: RegSimpleAssignBody + X87MapGFxToSTx; rules: round 2


# ---------------------------------------------------------------- RegSimpleAssignBody's integer picks (regalloc.md 6)

UPDATE_SCRATCH = os.environ.get("PEEP_UPDATE_SCRATCH", "1") == "1"
_SCR_INT = ("eax", "ecx", "edx")
_SCR_REGS = ("eax", "ecx", "edx", "ebx", "esi", "edi", "ebp")


def _scr_regs(o):
    out = set(opregs(o))
    if not o.mem and o.reg is None and o.name in REGFAM:
        out.add(full(o.name))
    return {r for r in out if r in _SCR_REGS}


def _scr_is_tmp(o, syms):
    """an integer tmpreg: a k=3 temporary with no register and no stack home"""
    n = o.name or ""
    return (not o.mem and o.reg is None and n and syms.get(n, {}).get("k") == "3" and
            syms[n].get("home", "-") == "-" and (o.ty or "")[:1] in "126")


def _scr_basetmps(o, syms):
    out = []
    if o.mem:
        for t in (o.base, o.index):
            if t and "=" not in t:
                nm = t.partition(":")[0]
                if syms.get(nm, {}).get("k") == "3" and syms[nm].get("home", "-") == "-":
                    out.append(nm)
    return out


def scratch_picks(before, fk_ebp=False):
    """RegSimpleAssignBody's integer picks (regalloc.md 6) from the IL alone, an approximation: per block, each
    tmpreg's range from its def to its last use; busy = the registers the range's instructions name, the
    physical registers live inside it (a backward liveness over the flow graph, a call killing eax/ecx/edx) and
    the overlapping tmpregs already placed; a copy from a free register takes it (the preference), else the
    rotation eax, ecx, edx from the function-wide cursor, else first fit esi, edi, ebx, ebp (a byte temp not
    esi/edi/ebp). The conflict sets of RegBuildGlobalConflict are approximated by that busy set. Agrees with
    about 70% of the traced picks on sym40 / sym40b; used only for which callee-saved registers the update
    interval must save (008c44d0's and 0113d5d0's ebp). Returns {(def tuple, name): (reg, range tuples, block)}."""
    syms = symtab(before)
    B, succ, pred = flow_graph(before)
    n = len(B)

    def du(x):
        d, u = set(), set()
        for o in x.dsts:
            if o.mem:
                u |= _scr_regs(o)
            else:
                d |= _scr_regs(o)
        for o in x.srcs:
            u |= _scr_regs(o)
        if x.op in ("call", "OPCALL"):
            d |= set(_SCR_INT)
        return d, u
    LIN = [set() for _ in range(n)]
    changed = True
    while changed:
        changed = False
        for b in reversed(range(n)):
            live = set().union(*[LIN[q] for q in succ[b]]) if succ[b] else set()
            for x in reversed([x for x in B[b][1] if x.kind == "I"]):
                d, u = du(x)
                live = (live - d) | u
            if live != LIN[b]:
                LIN[b], changed = live, True
    picks = {}
    cursor = 0
    for b in range(n):
        ins = [x for x in B[b][1] if x.kind == "I"]
        live = set().union(*[LIN[q] for q in succ[b]]) if succ[b] else set()
        after = [None] * len(ins)
        for k in reversed(range(len(ins))):
            after[k] = set(live)
            d, u = du(ins[k])
            live = (live - d) | u
        rng = {}
        for k, x in enumerate(ins):
            for o in x.dsts:
                if _scr_is_tmp(o, syms) and o.name not in rng:
                    rng[o.name] = [k, k]
            for o in x.srcs + x.dsts:
                for nm in ([o.name] if o in x.srcs and _scr_is_tmp(o, syms) else []) + _scr_basetmps(o, syms):
                    if nm in rng:
                        rng[nm][1] = k
        assigned = []
        for nm, (kd, ku) in sorted(rng.items(), key=lambda t: t[1][0]):
            busy = set()
            for k in range(kd, ku + 1):
                x = ins[k]
                if k > kd:
                    for o in x.dsts + x.srcs:
                        busy |= _scr_regs(o)
                    if x.op in ("call", "OPCALL") and k < ku:
                        busy |= set(_SCR_INT)
                else:
                    for o in x.dsts:
                        busy |= _scr_regs(o)
                if k < ku:
                    busy |= after[k]
            busy |= {r for a0, a1, r in assigned if a0 < ku and kd < a1}
            byte = any((o.ty or "").endswith("1") for x in ins[kd:ku + 1] for o in x.dsts + x.srcs if o.name == nm)
            r = None
            x = ins[kd]
            if x.op == "mov" and x.srcs and x.srcs[0].reg and not x.srcs[0].mem:
                pr = full(x.srcs[0].reg)
                if pr not in busy and pr != "esp" and not (byte and pr in ("esi", "edi", "ebp")):
                    r = pr
            if r is None:
                for i in range(3):
                    c = _SCR_INT[(cursor + i) % 3]
                    if c not in busy:
                        r, cursor = c, (_SCR_INT.index(c) + 1) % 3
                        break
            if r is None:
                r = next((c for c in ("esi", "edi", "ebx", "ebp") if c not in busy and
                          not (byte and c in ("esi", "edi", "ebp")) and not (c == "ebp" and fk_ebp)), None)
            if r is None:
                continue
            assigned.append((kd, ku, r))
            picks[(ins[kd].tup, nm)] = (r, [y.tup for y in ins[kd:ku + 1]], b)
    return picks


_SCR_CACHE = {}


def scratch_callee(before):
    """{callee-saved register: tuples of the temporaries' ranges} from scratch_picks"""
    key = id(before)
    if key not in _SCR_CACHE:
        out = defaultdict(set)
        for (t, nm), (r, tups, b) in scratch_picks(before).items():
            if r in CALLEE:
                out[r] |= set(tups)
        _SCR_CACHE.clear()
        _SCR_CACHE[key] = dict(out)
    return _SCR_CACHE[key]


def sim_update(before, ctx):
    """dop2_CodegenUpdate after Color: flow clean-up (as sim_flow), MdmFlexParams / MdmSaveAndRestoreCallees /
    MdmInsertEntryExit (prologue and epilogue), then the x87 code: RegSimpleAssignBody's GF numbers for the x87
    temporaries (predict_gf) and X87MapGFxToSTx on that GF form (sim_x87map). PEEP_UPDATE_X87=rules uses the
    round-2 opcode rules (sim_x87) instead."""
    p = sim_update_core(before, ctx)
    if UPDATE_X87 != "map":
        return p
    gil = [x for x in gf_il(before) if not (x.kind in ("I", "P") and p.op.get(x.tup) == "del")]
    if UPDATE_NOBLK:
        # the mapper runs on the flow graph MscShrinkWrap rebuilt (FgBuildFlowGraphMinimal, FgFlowOpts), in which
        # Color's fall-through blocks and the empty blocks left by the clean-up are gone; the x87 interval's IL
        # (no block lines, blocks from labels and branches) is that view
        gil = [x for x in gil if x.kind != "B"]
    elif UPDATE_EMPTYBLK:
        # the clean-up's deletions leave blocks with only labels; FgCoalesceLabels folds them into the next
        # block, so the mapper sees one block (no airlock edge of its own)
        out, empty = [], False
        for x in gil:
            if x.kind == "B":
                if empty:
                    continue
                empty = True
            elif x.kind in ("I", "P"):
                empty = False
            out.append(x)
        gil = out
    p2 = sim_x87map(gil, ctx)
    for t, op in p2.op.items():
        if p2.why.get(t) is not None:
            p.op[t] = op
            p.why[t] = p2.why[t]
    for anchor, items in p2.after.items():
        new = []
        for k, (op, moved) in enumerate(items):
            why = p2.why.get((anchor, k + 1), "")
            if why.startswith("FgCanonicalizeBlock") and any(o == "jmp" for o, _ in p.after.get(anchor, [])):
                continue
            new.append((op, moved, why))
        old = [(op, moved, p.why.get((anchor, k + 1), "")) for k, (op, moved) in enumerate(p.after.get(anchor, []))]
        # a save at the start of the next block comes after the x87 code at the end of this one and after the
        # airlock blocks laid out between them
        # (UPDATE_EXITORDER: so do the restores after the exit label, the exit block's own code; the airlock
        # before the exit block goes in front of it; 00c893f0 of sym40b)
        cut = next((k for k, e in enumerate(old) if e[2] == BLOCK_START_SAVE or
                    (UPDATE_EXITORDER and e[2] == EXIT_RESTORE)), len(old)) if UPDATE_SAVEORDER \
            else len(old)
        merged = old[:cut] + new + old[cut:]
        p.after[anchor] = []
        for op, moved, why in merged:
            p.insert(anchor, op, why, moved=moved)
    return p


BLOCK_START_SAVE = "MscShrinkWrap: save at a block start (MscSWSaveRestoreLoc)"
UPDATE_SAVEORDER = os.environ.get("PEEP_UPDATE_SAVEORDER", "1") == "1"
UPDATE_EXITORDER = os.environ.get("PEEP_UPDATE_EXITORDER", "1") == "1"
UPDATE_EMPTYEXIT = os.environ.get("PEEP_UPDATE_EMPTYEXIT", "1") == "1"
UPDATE_EXITKEEP = os.environ.get("PEEP_UPDATE_EXITKEEP", "1") == "1"
EXIT_RESTORE = "MdmInsertEntryExit: callee-saved restores at the exit label"


UPDATE_NOBLK = os.environ.get("PEEP_UPDATE_NOBLK", "1") == "1"
UPDATE_EMPTYBLK = os.environ.get("PEEP_UPDATE_EMPTYBLK", "1") == "1"
UPDATE_EXITJMP_LABEL = os.environ.get("PEEP_UPDATE_EXITJMP_LABEL", "1") == "1"
UPDATE_EXITJMP = os.environ.get("PEEP_UPDATE_EXITJMP", "1") == "1"
UPDATE_CHAINGROUP = os.environ.get("PEEP_UPDATE_CHAINGROUP", "1") == "1"
UPDATE_AIRCHAIN = os.environ.get("PEEP_UPDATE_AIRCHAIN", "1") == "1"
UPDATE_MERGEBLK = os.environ.get("PEEP_UPDATE_MERGEBLK", "1") == "1"
UPDATE_DALIGN = os.environ.get("PEEP_UPDATE_DALIGN", "1") == "1"


UPDATE_EBPFRAME = os.environ.get("PEEP_UPDATE_EBPFRAME", "1") == "1"
EBPFRAME_NOJMP = os.environ.get("PEEP_EBPFRAME_NOJMP", "0") == "1"   # 1: an ebp frame makes no jmp to the exit label (/O1 fit, off)
EBPFRAME_NOSW = os.environ.get("PEEP_EBPFRAME_NOSW", "0") == "1"   # 1: an ebp frame not shrink-wrapped (worse)
DALIGN_DIRS = dict(COLOR_TRACE_DIRS, sym40b_o1="sp40b_o1")    # the export dalign reads for each IL set


def frame_info(path):
    """tools/dalign.py's decision for the function of IL file `path` (the colorsim export of the same function,
    DALIGN_DIRS), or None"""
    if not path:
        return None
    base = os.path.basename(os.path.dirname(os.path.abspath(path)))
    sd = DALIGN_DIRS.get(base)
    f = os.path.join(ROOT, "work", "c2model", sd or "-", os.path.basename(path)[:-4] + ".json")
    if not os.path.exists(f):
        return None
    import dalign
    return dalign.for_export(f, sd)


def frame_aligned(path):
    """an aligned frame (`push ebp; mov ebp,esp; and esp,-8`): the function is double aligned (FUNC flags2 0x100,
    CmdSetDoubleAlignFlags) or must be aligned (flags 0x20000000), as tools/dalign.py predicts it"""
    r = frame_info(path)
    return bool(r and (r["da"] or r["must"]))


def frame_ebp(path):
    """an ebp frame (`push ebp; mov ebp,esp; sub` .. `leave`): at /O1, InitialSplitPoints took ebp away
    (CmdGetEBPCostBenefit: cost > benefit + 1, regalloc.md 3.6.12 round 14), so the frame is ebp-based"""
    r = frame_info(path)
    return bool(r and r.get("speed") == 0 and not r["ebp"] and not (r["da"] or r["must"]))


def update_frame_code(before, p, ins, entry, estart, fk, saved):
    """prologue, epilogue and shrink-wrapped saves / restores from shrink_wrap_code"""
    B, succ, exitb, res = shrink_wrap_code(before)
    if fk.get("aligned") or (fk.get("ebpframe") and EBPFRAME_NOSW):
        # an aligned frame: nothing is wrapped (every save in the prologue, every restore in the epilogue)
        res = {r: None for r in saved}
    # nothing wrapped at all (MscSWGatherLiveness refused): MdmSaveAndRestoreCallees' restores go in the
    # epilogue, after OPEPILOGSTART, not at the end of the block before the exit label
    unwrapped = SW_ESPCOPY and res and all(v is None for v in res.values())
    eblock = next((i for i, b in enumerate(B) if any(x.op == "OPPROLOGEND" for x in b[1])), 0)

    def anchor_before(x):
        k = next(i for i, y in enumerate(before) if y is x)
        prev = next((y for y in reversed(before[:k]) if y.kind in ("I", "P")), None)
        return prev.tup if prev is not None else "^"

    def anchor_block(i):
        while i < len(B) and not B[i][1]:
            i += 1
        return anchor_before(B[i][1][0]) if i < len(B) else instrs(before)[-1].tup

    def anchor_end(i):
        last = B[i][1][-1] if B[i][1] else None
        if last is None:
            return anchor_block(i)
        if last.op in BRANCHES:
            return anchor_before(last)
        return last.tup
    def anchor_restore_end(i):
        """MscSWRestoreAtEndOfBlock 10ba1ef0: before a conditional branch the restore goes in front of the compare
        feeding it, unless the compare .. branch reads a shrink-wrapped register (then just before the branch)"""
        ins_ = [x for x in B[i][1] if x.kind == "I"]
        if not SW_ENDCMP or not ins_ or ins_[-1].op != "_jcc":
            return anchor_end(i)
        cc = {o.name for o in ins_[-1].srcs if o.name and (o.ty or "").startswith("9")}
        k = next((j for j in range(len(ins_) - 2, -1, -1) if any(o.name in cc for o in ins_[j].dsts)), None)
        if k is None:
            return anchor_end(i)
        wr = {r_ for r_, v in res.items() if v}
        if any(r_ in wr for y in ins_[k:] for o in y.srcs + y.dsts for r_ in opregs(o)):
            return anchor_end(i)
        return anchor_before(ins_[k])
    at_entry, at_exit = [], []
    pushes, pops = defaultdict(list), defaultdict(list)
    mblk = defaultdict(list)
    emptystart = defaultdict(int)
    startpush = set()
    for r in saved:
        v = res.get(r)
        if v is None:
            at_entry.append(r)
            at_exit.append(r)
            continue
        sv, rs = v
        for kind, *w in sv:
            if kind == "start" and w[0] <= eblock:
                at_entry.append(r)
            elif kind == "start":
                pushes[anchor_block(w[0])].append(r)
                startpush.add(anchor_block(w[0]))
            elif kind == "end":
                pushes[anchor_end(w[0])].append(r)
            else:
                pushes[anchor_block(w[1])].append(r)
                startpush.add(anchor_block(w[1]))
        for kind, *w in rs:
            if kind == "end" and w[0] == exitb:
                at_exit.append(r)
            elif kind == "end":
                pops[anchor_restore_end(w[0])].append(("_epop", r))
            elif kind == "start":
                pops[anchor_block(w[0])].append(("_epop", r))
                if not B[w[0]][1] and not (UPDATE_EMPTYEXIT and exitb in succ[w[0]] and r in at_entry):
                    # (UPDATE_EMPTYEXIT: not for a register saved in the prologue whose restore is in an empty
                    # block falling into the exit block, 010635d0 of sym40b; the wrapped ones of 00c31d50 /
                    # 00d2f630 keep the chain)
                    emptystart[anchor_block(w[0])] += 1
            elif kind == "merge" and UPDATE_MERGEBLK:
                # a restore block at a merge point: laid out just before the merge block, entered by jumps and
                # ending in a jmp to it; the block that fell into the merge block now jumps
                mblk[anchor_block(w[0])].append(r)
            elif kind == "merge":
                if w[0] == exitb:
                    at_exit.append(r)
                else:
                    pops[anchor_block(w[0])].append(("_epop", r))
                    pops[anchor_block(w[0])].append(("jmp", r))
            else:
                src, dst = w
                pops[anchor_block(dst)].append(("_epop", r))
                if src is None:
                    pops[anchor_block(dst)].append(("jmp", r))
    at_entry = [r for r in CALLEE if r in at_entry]
    seq = []
    if fk.get("aligned"):
        # MdmInsertEntryExit's aligned frame: push ebp; mov ebp, esp; and esp, -8 (-16), then the locals
        seq += ["push", "mov", "and"]
    elif fk.get("ebpframe"):
        seq += ["push", "mov"]                # push ebp; mov ebp, esp
    if fk["locals"] or fk.get("aligned"):
        seq += ["mov", "call"] if fk["big"] else ["sub"]
    if fk["gs"]:
        seq += ["mov", "xor", "mov"]
    seq += ["_epush"] * len(at_entry)
    for op in seq:
        p.insert(entry.tup, op, "MdmInsertEntryExit: prologue")
    for t, rs in pushes.items():
        for r in sorted(rs, key=CALLEE.index):
            p.insert(t, "_epush", BLOCK_START_SAVE if t in startpush else "MscShrinkWrap: save (MscSWSaveRestoreLoc)")
    for t, ops in pops.items():
        pl = [o for o in ops if o[0] == "_epop"]
        js = [o for o in ops if o[0] == "jmp"]
        if UPDATE_AIRCHAIN:
            # restores at the start of an empty block are restore airlocks too: one per register, chained
            for _ in range(emptystart.get(t, 0) - 1):
                p.insert(t, "jmp", "MscSWPrepRestoreAirlocks: an empty restore airlock")
        for o in sorted(pl, key=lambda o: CALLEE.index(o[1]), reverse=True) + js[:1]:
            p.insert(t, o[0], "MscShrinkWrap: restore (MscSWSaveRestoreLoc)")
    jumped = set()
    for t, rs in mblk.items():
        lastx = next((y for y in instrs(before) if y.tup == t), None)
        if t not in pops and not (lastx is not None and lastx.kind == "I" and lastx.op in NOFALL):
            p.insert(t, "jmp", "MscShrinkWrap: the block before a merge restore block jumps")
        elif t in pops and not pops[t][-1][0] == "jmp" and \
                not (lastx is not None and lastx.kind == "I" and lastx.op in NOFALL):
            p.insert(t, "jmp", "MscShrinkWrap: the block before a merge restore block jumps")
        if UPDATE_CHAINGROUP:
            # registers whose regions start at different blocks restore in separate airlocks of the chain, the
            # register saved earliest nearest the merge block (MscSWPrepRestoreAirlocks' sort; fitted on 00d1f650)
            grp = defaultdict(list)
            for r in rs:
                grp[tuple(sorted(str(v) for v in res[r][0]))].append(r)
            first = lambda g: max((v[1] if v[0] != "edge" else v[2]) for v in res[g[0]][0])
            groups = sorted(grp.values(), key=first, reverse=True)
        else:
            groups = [rs]
        if UPDATE_AIRCHAIN:
            # MscSWPrepRestoreAirlocks 10ba10b0: one airlock (MscCreateAirlock) per restored register, chained;
            # the pops land in the last one, the others keep only their jmp
            for g in groups:
                for _ in g[1:]:
                    p.insert(t, "jmp", "MscSWPrepRestoreAirlocks: an empty restore airlock")
        for g in groups:
            for r in sorted(g, key=CALLEE.index, reverse=True):
                p.insert(t, "_epop", "MscShrinkWrap: restore block at a merge point")
            p.insert(t, "jmp", "MscShrinkWrap: the merge restore block jumps to the merge block")
        jumped.add(t)
    k = estart
    while k > 0 and before[k - 1].kind in ("L", "B"):
        k -= 1
    last = next((y for y in reversed(before[:k]) if y.kind in ("I", "P")), None)
    if last is None:
        return p
    if UPDATE_EXITKEEP and last.kind == "I" and last.op == "jmp" and p.op.get(last.tup) == "del":
        # the deleted jmp to the exit: the block's code before it is the end (a new jmp goes there)
        last = next((y for y in reversed(before[:k]) if y.kind in ("I", "P") and p.op.get(y.tup) != "del"), last)
    labelled = any(y.kind == "L" for y in before[k:estart])
    if UPDATE_EXITJMP and not fk.get("aligned") and not (fk.get("ebpframe") and (EBPFRAME_NOSW or EBPFRAME_NOJMP)) and not (last.kind == "I" and last.op in NOFALL) and \
            last.tup not in jumped and (labelled or not UPDATE_EXITJMP_LABEL):
        # (not with an aligned frame: no shrink-wrap flow graph, the block falls into the exit label as before)
        # the exit block gets its pops after its label; a block that falls into it with no label between is the
        # exit block itself (no jmp)
        p.insert(last.tup, "jmp", "MdmInsertEntryExit: the block before the exit jumps to it")
    for _ in sorted(set(at_exit)):
        p.insert(before[estart].tup if unwrapped else last.tup, "_epop",
                 "MdmInsertEntryExit: callee-saved restores at the exit label")
    tail = []
    if fk["gs"]:
        tail += ["mov", "xor", "call"]
    if fk.get("aligned"):
        tail += ["mov", "pop"]                # mov esp, ebp; pop ebp
    elif fk.get("ebpframe"):
        tail.append("leave" if fk["locals"] else "pop")
    elif fk["locals"]:
        tail.append("add")
    tail.append("_eret")
    for op in tail:
        p.insert(before[estart].tup, op, "MdmInsertEntryExit: epilogue")
    return p


FLEX_NEW = os.environ.get("PEEP_FLEX_NEW", "1") == "1"
FLEX_ANYREG = os.environ.get("PEEP_FLEX_ANYREG", "0") == "1"
UPDATE_POSTSPILL = os.environ.get("PEEP_UPDATE_POSTSPILL", "1") == "1"


def _cost_operand(o):
    """CmdSubCost 10c237c0: the other operand makes an immediate use count when it is a global or stack variable,
    or memory with a symbol or a nonzero displacement"""
    if o.mem:
        if o.disp != 0:
            return True
        for t in (o.base, o.index):
            if t and "=" in t and not t.partition("=")[2].startswith("t"):
                return True
            if t and "=" not in t and not re.fullmatch(r"e?[a-d]x|e?[sd]i|e?[sb]p|[a-d][lh]", t):
                return True
        return False
    return bool(o.name) and not o.reg and not re.fullmatch(r"-?\d+", o.name) and not o.name.startswith("t")


def cmd_postspill(ins, p):
    """CmdPostspill (14.00 10c25a90, the end of RegSimpleAssignBody): a callee-saved register that holds only an
    immediate candidate (`ebx=k0`) is given back (SpillReg: the constant goes back into every instruction, its load
    goes) when the candidate's benefit is <= 2 (immcand.md 2, opt.md 7 item 5). Benefit: the uses whose other
    operand counts in CmdSubCost, minus 1 for the load. Returns the registers given back."""
    info = {}
    for x in ins:
        if x.kind != "I":
            continue
        for o in x.dsts + x.srcs:
            for r in opregs(o):
                if r not in CALLEE:
                    continue
                v = info.setdefault(r, [True, 0, []])
                if o.mem or not (o.reg and o.name and re.fullmatch(r"k\d+", o.name)):
                    v[0] = False
                elif o in x.dsts:
                    v[2].append(x)
                else:
                    others = [q for q in x.dsts + x.srcs if q is not o and q.name not in ("esp",)
                              and q.reg not in ("esp",) and not (q.ty or "").startswith("9")]
                    v[1] += any(_cost_operand(q) for q in others)
    out = set()
    for r, (only_k, uses, defs) in info.items():
        if only_k and defs and uses - 1 <= 2:
            out.add(r)
            for x in defs:
                p.delete(x, "CmdPostspill: a callee-saved register held only a constant of benefit <= 2")
    return out


FLEX_CODE = os.environ.get("PEEP_FLEX_CODE", "1") == "1"
REGNUM = {"eax": 1, "ecx": 2, "edx": 3, "ebx": 4, "ebp": 6, "esi": 7, "edi": 8}


def flex_params_code(ins, pend, p, syms, writes, fk, flex, flexins):
    """MdmFlexParams (14.00 10c59460) with the `--symtab` S lines. A parameter (k=5) referenced once (+0x35 clear:
    one memory reference, no address taken) and loaded by a copy at the entry gets a register to arrive in. The
    walk takes the loads in order (at most 4); a load into a register the frame needs or an earlier walked
    instruction wrote is left alone. Otherwise the parameter arrives in the load's own register when it is not
    a callee-saved register written more than once, and, for eax..ebx, while the budget lasts (3; 2 with an aligned frame); else the
    parameter waits. Afterwards each waiting one gets the first of eax, ecx, edx that no walked instruction wrote,
    that no parameter took, and that the frame does not need (ebp always, eax for __chkstk),
    while the budget lasts (variant 1: an OPSIDEEFFECT for that register and the copy reads it).
    The arriving register's OPSIDEEFFECT is a new tuple; a load from its own register is freed."""
    refs = defaultdict(int)
    addr = set()
    for x in ins:
        if x.kind != "I":
            continue
        for o in x.srcs + x.dsts:
            if o.name and o.reg is None and not o.mem:
                refs[o.name] += 1
        if "s0=&" in (x.trail or "") and x.srcs and x.srcs[0].name:
            addr.add(x.srcs[0].name)
    multi = {r for r in CALLEE if writes[r] > 1}
    # MdmWillUseEbxConservative (ebx as an aligned frame's base) would take ebx and one of the budget; not modelled
    budget = 3
    taken, written = set(), {"ebp"}
    if fk.get("big"):
        written.add("eax")
    waiting = []
    count = 0
    for x in ins[:pend]:
        if x.kind != "I" or count > 3:
            continue
        if x.op == "mov" and x.dsts and x.srcs and x.dsts[0].reg and not x.dsts[0].mem and x.srcs[0].reg is None \
                and not x.srcs[0].mem and syms.get(x.srcs[0].name, {}).get("k") == "5" \
                and refs[x.srcs[0].name] == 1 and x.srcs[0].name not in addr:
            r = full(x.dsts[0].reg)
            n = REGNUM.get(r)
            if n is None or r in written:
                pass                 # a register the frame needs or an earlier instruction wrote: no flex param
            elif r not in taken and r not in multi and (n > 4 or budget > 0):
                taken.add(r)
                count += 1
                if n <= 4:
                    budget -= 1
                if r in CALLEE:
                    flex.add(r)
                p.delete(x, "MdmFlexParams: the load of a register parameter goes")
                prev = next((y for y in reversed(ins[:ins.index(x)]) if p.op.get(y.tup) != "del"), None)
                flexins.append(prev.tup if prev is not None else "^")
            else:
                waiting.append((x, set(written)))
        for o in x.dsts:
            for r in opregs(o):
                if not o.mem:
                    written.add(r)
    for x, conf in waiting:
        if count > 3 or not FLEX_WAIT:
            break
        q = next((r for r in ("eax", "ecx", "edx") if r not in conf and r not in taken), None)
        if q is None or budget <= 0:
            continue
        taken.add(q)
        budget -= 1
        count += 1
        prev = next((y for y in reversed(ins[:ins.index(x)]) if p.op.get(y.tup) != "del"), None)
        flexins.append(prev.tup if prev is not None else "^")


FLEX_WAIT = os.environ.get("PEEP_FLEX_WAIT", "1") == "1"


def has_eh(before):
    """C++ EH in the function (an EH state, `; eh{...}`, as on OPPUSHSTATE): MdmCanShrinkWrap 10c54fe0 refuses
    (`+0xac & 0x100000`)"""
    return any("eh{" in x.text for x in before)


def sim_update_core(before, ctx):
    ins = instrs(before)
    # the flow clean-up happens when MscShrinkWrap builds its flow graph, which it does only when
    # MdmCanShrinkWrap allows (not under EH, not with an aligned frame): otherwise the jumps to the next block stay
    aligned = UPDATE_DALIGN and frame_aligned(ctx.get("path"))
    ebpframe = UPDATE_EBPFRAME and not aligned and frame_ebp(ctx.get("path"))
    p = Pred(before) if (UPDATE_EH and has_eh(before)) or aligned or (ebpframe and EBPFRAME_NOSW) \
        else sim_flow(before, ctx)
    if UPDATE_X87 != "map":
        for x in ins:
            if x.op == "OPSIDEEFFECT" and x.srcs + x.dsts and all(
                    (o.reg or "").startswith("GF") and o.reg not in ("GF0", "GF0f") for o in x.srcs + x.dsts):
                p.delete(x, "x87 mapping: the liveness marker of a value below the stack top goes")
        sim_x87(before, p)
    entry = next((x for x in ins if x.op == "OPENTRY"), None)
    pend = next((k for k, x in enumerate(ins) if x.op == "OPPROLOGEND"), None)
    estart = next((k for k, x in enumerate(before) if x.kind == "P" and x.op == "OPEPILOGSTART"), None)
    if entry is None or pend is None or estart is None:
        return p
    fk = frame_kind(before)
    fk["aligned"] = aligned
    fk["ebpframe"] = ebpframe
    exit_labels = set()
    k = estart
    while k > 0 and before[k - 1].kind in ("L", "B"):
        k -= 1
        if before[k].kind == "L":
            exit_labels.add(before[k].tup)
    for x in ins:
        if x.op == "jmp" and x.target in exit_labels and p.op[x.tup] == "del" and \
                (not UPDATE_EXITKEEP or x.line == "0"):
            # (UPDATE_EXITKEEP: the jmp is deleted and MdmInsertEntryExit makes a new one in the freed tuple,
            # line 0: a jmp already at line 0 looks kept; 00b22bc0 / 01156800 of sym40b)
            p.change(x, "jmp", "the exit label gets the restores: a jump to it stays")
    # flex parameters: `mov r, _tN` at line 0 before OPPROLOGEND (a parameter that arrives in a register)
    writes = defaultdict(int)
    for x in ins:
        if x.kind == "I":
            for o in x.dsts:
                if o.reg and not o.mem:
                    writes[full(o.reg)] += 1
    flex = set()
    flexins = []
    syms = symtab(before)
    if FLEX_CODE and syms:
        flex_params_code(ins, pend, p, syms, writes, fk, flex, flexins)
    else:
        for x in ins[:pend]:
            if x.kind == "I" and x.op == "mov" and x.line == "0" and x.dsts and x.srcs and x.dsts[0].reg \
                    and not x.dsts[0].mem and (x.srcs[0].name or "").startswith("_t") and x.srcs[0].reg is None:
                r = full(x.dsts[0].reg)
                if (r in CALLEE or FLEX_ANYREG) and writes[r] == 1:
                    flex.add(r)
                    if FLEX_NEW:
                        # MdmFlexParams makes a new OPSIDEEFFECT tuple for the arriving register, frees the load
                        p.delete(x, "MdmFlexParams: the load of a register parameter goes")
                        prev = next((y for y in reversed(ins[:ins.index(x)]) if p.op.get(y.tup) != "del"), None)
                        flexins.append(prev.tup if prev is not None else "^")
                    else:
                        p.change(x, "OPSIDEEFFECT", "MdmFlexParams: a register parameter needs no load and no save")
    spilled = cmd_postspill(ins, p) if UPDATE_POSTSPILL else set()
    used = set()
    for x in ins:
        if x.kind == "I" and p.op.get(x.tup) != "del":
            for o in x.dsts + x.srcs:
                used.update(r for r in opregs(o) if r in CALLEE and r not in spilled)
    if UPDATE_SCRATCH:
        used |= set(scratch_callee(before))
    saved = [r for r in CALLEE if r in used and r not in flex]
    # shrink-wrapping (MdmCanShrinkWrap: not with an EH frame)
    wrapped = {}
    B = succ = None
    if SW_CODE and not fk["eh"]:
        p = update_frame_code(before, p, ins, entry, estart, fk, saved)
        for t in flexins:
            p.insert(t, "OPSIDEEFFECT", "MdmFlexParams: the arriving register's marker")
        return p
    if not fk["eh"]:
        B, succ, eblock, sw = shrink_wrap(before)
        for r in saved:
            loc, reg = sw.get(r, (None, None))
            if loc is not None and loc != eblock and loc != 0:
                targets = {s_ for b in reg for s_ in succ[b] if s_ not in reg}
                if len(targets) <= MAXEXITS:
                    wrapped[r] = (loc, reg)
    at_entry = [r for r in saved if r not in wrapped]
    # prologue, after OPENTRY
    seq = []
    if fk["eh"]:
        seq += ["push", "push", "mov", "push"]
    if fk["locals"]:
        seq += ["mov", "call"] if fk["big"] else ["sub"]
    if fk["gs"] and not fk["eh"]:
        seq += ["mov", "xor", "mov"]
    seq += ["_epush"] * len(at_entry)
    if fk["eh"]:
        seq += ["mov", "xor", "push", "lea", "mov"]
    for op in seq:
        p.insert(entry.tup, op, "MdmInsertEntryExit: prologue")
    # shrink-wrapped saves at the start of their block, restores where the region is left
    def anchor_before(x):
        k = next(i for i, y in enumerate(before) if y is x)
        prev = next((y for y in reversed(before[:k]) if y.kind in ("I", "P")), None)
        return prev.tup if prev is not None else "^"
    exitb = next((i for i, b in enumerate(B or []) if any(x.op == "OPEPILOGSTART" for x in b[1])), None)

    def anchor_block(i):
        while i < len(B) and not B[i][1]:
            i += 1
        return anchor_before(B[i][1][0]) if i < len(B) else instrs(before)[-1].tup
    pushes, pops_at, airlocks = defaultdict(list), defaultdict(list), defaultdict(list)
    at_exit_too = []
    for r in CALLEE:
        if r not in wrapped:
            continue
        loc, reg = wrapped[r]
        pushes[anchor_block(loc)].append(r)
        edges = defaultdict(list)
        for b in sorted(reg):
            for s_ in succ[b]:
                if s_ not in reg and B[b][1]:
                    edges[s_].append(b)
        for s_, bs in edges.items():
            if s_ == exitb and len(bs) > 1:
                at_exit_too.append(r)
            elif len(bs) > 1:                # MscSWPrepRestoreAirlocks: one restore block, placed before s_
                airlocks[s_].append(r)
            else:
                b = bs[0]
                last_i = B[b][1][-1]
                if last_i.op in ("jmp", "_jcc", "OPSWITCH") and len(succ[b]) == 1:
                    pops_at[anchor_before(last_i)].append(r)
                elif last_i.op in BRANCHES and B[s_][1]:
                    airlocks[s_].append(r)
                else:
                    pops_at[last_i.tup].append(r)
    for t, rs in pushes.items():
        for r in rs:
            p.insert(t, "_epush", "MscShrinkWrap: save where the register's region starts")
    for r in list(wrapped):
        if exitb is not None and exitb in wrapped[r][1]:
            at_exit_too.append(r)
    for s_, rs in airlocks.items():
        if s_ == exitb:
            continue
        t = anchor_block(s_)
        for r in sorted(set(rs), key=CALLEE.index, reverse=True):
            pops_at[t].append(r)
        pops_at[t].append("jmp")
    for t, rs in pops_at.items():
        for r in rs:
            p.insert(t, "jmp" if r == "jmp" else "_epop", "MscShrinkWrap: restore where the region is left")
    # epilogue: a jmp ends the block falling into the exit label, the pops follow the label
    k = estart
    while k > 0 and before[k - 1].kind in ("L", "B"):
        k -= 1
    last = next((y for y in reversed(before[:k]) if y.kind in ("I", "P")), None)
    if last is None:
        return p
    if UPDATE_EXITJMP and not (last.kind == "I" and last.op in NOFALL):
        p.insert(last.tup, "jmp", "MdmInsertEntryExit: the block before the exit jumps to it")
    pops = ["_epop"] * (len(at_entry) + len(set(at_exit_too)))
    tail = []
    if fk["eh"]:
        tail += ["mov", "mov", "pop"] + pops
    else:
        for op in pops:
            p.insert(last.tup, op, "MdmInsertEntryExit: callee-saved restores at the exit label")
    if fk["gs"] and not fk["eh"]:
        tail += ["mov", "xor", "call"]
    if fk["locals"]:
        tail.append("add")
    tail.append("_eret")
    for op in tail:
        p.insert(before[estart].tup, op, "MdmInsertEntryExit: epilogue")
    return p


FCONST = {"__real@00000000": "fldz", "__real@0000000000000000": "fldz", "__real@3f800000": "fld1",
          "__real@3ff0000000000000": "fld1"}


def fkind(o):
    """x87 operand kinds before the mapping: GF (a coloured x87 globreg), T (an expression temporary, one
    name per value), M (memory or a constant)"""
    if o.reg and o.reg.startswith("GF"):
        return "GF"
    if not o.mem and o.reg is None and re.match(r"t\d+$", o.name or ""):
        return "T"
    return "M"


def isfl(o):
    return (o.ty or "")[:1] == "5"


def gf_liveness(before):
    """per instruction tuple: the GF registers live after it (backward over Flow blocks)"""
    B, succ, pred = flow_graph(before)
    n = len(B)
    use = [set() for _ in range(n)]
    dfn = [set() for _ in range(n)]
    for i, b in enumerate(B):
        for x in reversed(b[1]):
            if x.kind != "I":
                continue
            for o in x.dsts:
                if (o.reg or "").startswith("GF") and not o.mem:
                    dfn[i].add(o.reg)
                    use[i].discard(o.reg)
            for o in x.srcs:
                if (o.reg or "").startswith("GF") and not o.mem:
                    use[i].add(o.reg)
    lin = [set(u) for u in use]
    lout = [set() for _ in range(n)]
    changed = True
    while changed:
        changed = False
        for i in reversed(range(n)):
            lo = set().union(*[lin[j] for j in succ[i]]) if succ[i] else set()
            li = use[i] | (lo - dfn[i])
            if lo != lout[i] or li != lin[i]:
                lout[i], lin[i], changed = lo, li, True
    after = {}
    before_ = {}
    for i, b in enumerate(B):
        live = set(lout[i])
        for x in reversed(b[1]):
            after[x.tup] = set(live)
            before_[x.tup] = live
            if x.kind != "I":
                continue
            for o in x.dsts:
                if (o.reg or "").startswith("GF") and not o.mem:
                    live.discard(o.reg)
            for o in x.srcs:
                if (o.reg or "").startswith("GF") and not o.mem:
                    live.add(o.reg)
            before_[x.tup] = set(live)
    after["live before"] = before_
    return after


def sim_x87(before, p):
    """X87MapGFxToSTx (x87.md 3-4) as opcode rules: each instruction's form follows from where its operands
    are (memory, a temporary, a globreg) and whether each source dies here."""
    ins = [x for x in instrs(before) if x.kind == "I"]
    if not any(isfl(o) for x in ins for o in x.dsts + x.srcs):
        return
    live_after = gf_liveness(before)
    last_use = {}
    defpos = {}
    for k, x in enumerate(ins):
        for o in x.srcs:
            if fkind(o) == "T" and isfl(o):
                last_use[o.name] = k
        for o in x.dsts:
            if fkind(o) == "T" and isfl(o):
                defpos.setdefault(o.name, k)
    memtemp = set()
    alias = {}
    uses_of = defaultdict(list)
    for k, x in enumerate(ins):
        for o in x.srcs:
            if fkind(o) == "T" and isfl(o):
                uses_of[o.name].append(x)

    def stores_only(name, k):
        us = uses_of.get(name, [])
        return bool(us) and all((u.op == "_fmov" and u.dsts and fkind(u.dsts[0]) == "M")
                                or u.op in ("fcom", "fucom") for u in us)

    def dies(o, k, x):
        if fkind(o) == "T" and o.name in alias:
            return last_use.get(o.name, -1) <= k and alias[o.name] not in live_after.get(x.tup, set())
        if fkind(o) == "GF":
            return o.reg not in live_after.get(x.tup, set())
        if fkind(o) == "T":
            return o.name not in memtemp and last_use.get(o.name, -1) <= k
        return False

    def onstack(o):
        return fkind(o) == "GF" or (fkind(o) == "T" and o.name not in memtemp)

    lb = live_after["live before"]
    B, succ, _ = flow_graph(before)
    lab = {l: i for i, b in enumerate(B) for l in b[0]}

    def first_after(i):
        while i < len(B) and not any(y.kind == "I" for y in B[i][1]):
            i += 1
        return next((y for y in B[i][1] if y.kind == "I"), None) if i < len(B) else None

    for i, b in enumerate(B):
        last = next((y for y in reversed(b[1]) if y.kind == "I"), None)
        if last is None or last.op in ("OPSWITCH", "_eret") or not b[1] or b[1][-1] is not last:
            continue
        live = live_after.get(last.tup, set())
        if not live:
            continue
        # FinalizeBlock: an edge out of a block with x87 values live gets an airlock block
        # (InsertConstraintAirLockBlockBetween / PropagateBlocksLiveOnExit) holding the pops of the values
        # that die on the edge (InsertExitToEntryAdjustments) and a jump on; a fall-through edge is first
        # turned into a jump to it. The taken edge of a jcc gets one too, placed elsewhere (not simulated).
        if last.op == "jmp":
            f = first_after(lab[last.target]) if last.target in lab else None
            seq = []
        else:
            f = first_after(i + 1)
            seq = ["jmp"]
        dead = live - (lb.get(f.tup, set()) if f is not None else set())
        for op in seq + ["fstp"] * len(dead) + ["jmp"]:
            p.insert(last.tup, op, "X87MapGFxToSTx: airlock on the edge")
    for k, x in enumerate(ins):
        if x.op == "call" and any((o.reg or "").startswith("GF") for o in x.dsts) \
                and not any((o.reg or "").startswith("GF") and o.reg in live_after.get(x.tup, set())
                            for o in x.dsts):
            p.insert(x.tup, "fstp", "processCALL: an x87 result nobody reads is popped (fstp ST(0))")
    pos = {}                                   # value -> when it was pushed (its depth order on the stack)

    def key(o):
        return "GF:" + o.reg if fkind(o) == "GF" else o.name

    allin = instrs(before)
    prev_of = {y.tup: (allin[j - 1].tup if j else "^") for j, y in enumerate(allin)}
    block_start = set()
    for b in B:
        f = next((y for y in b[1] if y.kind == "I"), None)
        if f is not None:
            block_start.add(f.tup)
    st = []                                    # the x87 stack as far as it is known, top last

    def vk(o):
        if fkind(o) == "T" and o.name in alias:
            return "GF:" + alias[o.name]
        return key(o)

    def to_top(o, x, why):
        """PrependFxchSrc: bring a value to ST(0) with an fxch when it is on the stack below the top"""
        v = vk(o)
        if v in st and st[-1] != v:
            j = st.index(v)
            st[j], st[-1] = st[-1], st[j]
            p.insert(prev_of[x.tup], "fxch", why)

    def rename(o_from, o_to):
        v = vk(o_from)
        if v in st:
            st[st.index(v)] = vk(o_to)

    def pop_top():
        if st:
            st.pop()

    for k, x in enumerate(ins):
        if x.tup in block_start:
            st = []
        for o in x.dsts:
            if fkind(o) in ("T", "GF") and isfl(o):
                pos[key(o)] = k
        fd = [o for o in x.dsts if isfl(o) and not (o.name or "").startswith(("fcc", "ST"))]
        fs_ = [o for o in x.srcs if isfl(o)]
        # the stack model (x87.md 4): which values sit where, and the fxch's the mapper prepends
        if x.op == "_fmov" and fd and fs_:
            d0, s0 = fd[0], fs_[0]
            if fkind(d0) in ("T", "GF") and not onstack(s0):
                st.append(vk(d0))
            elif fkind(d0) == "T" and fkind(s0) == "GF" and stores_only(d0.name, k):
                pass
            elif fkind(d0) == "T" and fkind(s0) == "T" and d0.ty != s0.ty:
                to_top(s0, x, "processFMOV: the value to store goes to the top")
                pop_top()
            elif fkind(d0) == "M":
                to_top(s0, x, "processFMOV: the value to store goes to the top")
                if dies(s0, k, x):
                    pop_top()
            elif dies(s0, k, x):
                rename(s0, d0)
            else:
                st.append(vk(d0))
        elif x.op == "OPPAREN" and fd and fs_:
            rename(fs_[0], fd[0])
        elif x.op == "_fcvt" and fd:
            st.append(vk(fd[0]))
        elif x.op in ("fadd", "fmul", "fsub", "fdiv") and len(fs_) >= 2 and fd:
            a_, b_ = fs_[0], fs_[1]
            va, vb = vk(a_), vk(b_)
            if onstack(a_) and onstack(b_):
                if st and st[-1] not in (va, vb):
                    first = b_ if (not dies(a_, k, x) and dies(b_, k, x)) else a_
                    to_top(first, x, "X87StkRaiseAndMapSrcsToST0X: an operand goes to the top")
                if dies(a_, k, x) or dies(b_, k, x):
                    pop_top()
                    other = va if vb in st[-1:] or vb not in st else vb
                    for v in (va, vb):
                        if v in st:
                            st[st.index(v)] = vk(fd[0])
                            break
                    else:
                        st.append(vk(fd[0]))
                elif st:
                    st[-1] = vk(fd[0])
            elif onstack(a_):
                to_top(a_, x, "X87StkRaiseAndMapSrcsToST0X: the stack operand goes to the top")
                if va in st:
                    st[st.index(va)] = vk(fd[0])
                else:
                    st.append(vk(fd[0]))
        elif x.op in ("fcom", "fucom") and len(fs_) >= 2:
            on = [o for o in fs_[:2] if onstack(o)]
            if on and st and st[-1] not in [vk(o) for o in on]:
                to_top(on[0], x, "processEgFCOM: an operand goes to the top")
            for o in on:
                if dies(o, k, x) and vk(o) in st:
                    st.remove(vk(o))
        elif x.op in ("fchs", "fabs", "fsqrt") and fd and fs_:
            to_top(fs_[0], x, "a unary operation works on the top")
            rename(fs_[0], fd[0])
        elif x.op == "call":
            for o in fs_:
                if vk(o) in st:
                    st.remove(vk(o))
            for o in fd:
                if fkind(o) == "GF":
                    st.append(vk(o))
        fd = [o for o in x.dsts if isfl(o) and not (o.name or "").startswith(("fcc", "ST"))]
        fs = [o for o in x.srcs if isfl(o)]
        why = "X87MapGFxToSTx"
        if x.op == "_fmov" and fd and fs:
            d, s_ = fd[0], fs[0]
            kd, ks = fkind(d), fkind(s_)
            if kd in ("T", "GF") and not onstack(s_):
                op = "fld"
                if ks == "M" and s_.name in FCONST and not s_.mem:
                    op = FCONST[s_.name]
                p.change(x, op, why + ": a load pushes")
            elif kd == "T" and ks == "GF" and stores_only(d.name, k):
                alias[d.name] = s_.reg
                pos[d.name] = pos.get(key(s_), -1)
                p.delete(x, why + ": PerformPreMappingPeepholes: a copy of a globreg read only by stores is"
                                  " propagated into them")
            elif kd == "T" and ks == "T" and d.ty != s_.ty:
                memtemp.add(d.name)
                p.change(x, "fstp", why + ": a precision change goes through memory (x87round)")
            elif kd == "M":
                p.change(x, "fstp" if dies(s_, k, x) else "fst", why + ": a store pops when its source dies")
            elif dies(s_, k, x):
                p.delete(x, why + ": a copy whose source dies is a rename")
                pos[key(d)] = pos.get(key(s_), -1)
            else:
                p.change(x, "fld", why + ": a copy whose source lives is fld ST(i)")
        elif x.op == "OPPAREN" and fd:
            p.delete(x, why + ": OPPAREN is a rename")
        elif x.op == "_fcvt":
            p.change(x, "fild", why)
        elif x.op in ("fadd", "fmul", "fsub", "fdiv") and len(fs) >= 2:
            a, b = fs[0], fs[1]
            if not onstack(b) or not onstack(a):
                continue
            if dies(a, k, x) or dies(b, k, x):
                rev = False
                if x.op in ("fsub", "fdiv"):
                    # a temporary never defined by name is the value just computed: the top of the stack
                    pa, pb = (pos.get(key(o), k if fkind(o) == "T" else -1) for o in (a, b))
                    rev = pa > pb
                p.change(x, x.op + ("rp" if rev else "p"), why + ": both operands on the stack, one dies: pop form")
        elif x.op in ("fcom", "fucom") and len(fs) >= 2:
            n_st = sum(1 for o in fs[:2] if onstack(o))
            n_die = sum(1 for o in fs[:2] if onstack(o) and dies(o, k, x))
            base = x.op if n_st == 2 else "fcom"
            p.change(x, base + {0: "", 1: "p", 2: "pp"}[n_die], why + ": compare pops the operands that die")


# ---------------------------------------------------------------- interval: x87 (X87MapGFxToSTx on the GF form)

X87_SUCC_ORDER = os.environ.get("PEEP_X87_SUCC", "taken")   # FgBuildFlowGraph's successor list: branch target first (fitted 21 of 22, fall-through first 19)


def gfn(o):
    """the GF register number of a GF operand (GF3 and GF3f are one register), else None"""
    if o.mem or not o.reg:
        return None
    m = re.fullmatch(r"GF(\d)f?", o.reg)
    return int(m.group(1)) if m else None


def call_returns_float(x):
    """the call's target returns float / double / long double, by its decorated name (M, N, O)"""
    m = re.search(r"@@([A-Z0-9$]+)", x.srcs[0].name or "") if x.srcs else None
    if not m:
        return False
    t = m.group(1)
    k = 2 if t[0] in "YZCDKLST" else 3
    return len(t) > k and t[k] in "MNO"


def sim_x87map(before, ctx):
    """X87MapGFxToSTx 10c2eb00 (x87.md 3-5, 12; tools/c2rs/crates/rasim/src/x87stack.rs is the same model checked
    against traces), on the GF form (the first FgCoalesceLabels dump after dop2_CodegenUpdate) to the ST form (the
    second). Blocks are mapped in worklist order (InitializeFunctionBlockList, then depth first through
    PropagateBlocksLiveOnExit); the tuples the mapper frees (renames, OPPAREN, dead defs) go on one LIFO free list
    and the instructions it makes (fxch, fstp ST(0), fldz, airlock pops and swaps) take them (TupAlloc / TupFree,
    isel.md 15 item 14): a recycled tuple whose new instruction keeps the old line shows as a changed opcode."""
    p = Pred(before)
    B, succ, pred = flow_graph(before)
    n = len(B)
    allin = instrs(before)
    prev_of = {y.tup: (allin[j - 1].tup if j else "^") for j, y in enumerate(allin)}
    nxt_of = {y.tup: (allin[j + 1] if j + 1 < len(allin) else None) for j, y in enumerate(allin)}

    SRC = {x.tup: [g for g in (gfn(o) for o in x.srcs) if g is not None] for x in allin}
    DST = {x.tup: [g for g in (gfn(o) for o in x.dsts) if g is not None] for x in allin}

    def gsrc(x):
        return SRC[x.tup]

    def gdst(x):
        return DST[x.tup]

    if not any(gsrc(x) or gdst(x) for x in allin):
        return p
    free = []                                   # the LIFO free list of instruction tuples
    removed = set()
    # PerformPreMappingPeepholes 10c2fb40, first rule: a copy GFd=tN <- GFs whose temporary's use is a store
    # (`_fmov` to memory) or an fcom (0x5c, not fucom), with GFs not written in between, is removed and the use
    # reads GFs
    for b in B:
        ins = b[1]
        for k, x in enumerate(ins):
            if not (x.op == "_fmov" and len(DST[x.tup]) == 1 and len(SRC[x.tup]) == 1):
                continue
            d = next(o for o in x.dsts if gfn(o) is not None)
            if not re.fullmatch(r"t\d+", d.name or ""):
                continue
            sreg = SRC[x.tup][0]
            for y in ins[k + 1:]:
                if any(o.name == d.name and gfn(o) is not None for o in y.srcs):
                    st_ = y.op == "_fmov" and not DST[y.tup]
                    if st_ or y.op == "fcom":
                        gs = [o for o in y.srcs if gfn(o) is not None]
                        SRC[y.tup] = [sreg if o.name == d.name else g for o, g in zip(gs, SRC[y.tup])]
                        p.delete(x, "PerformPreMappingPeepholes: a copy read by one store or fcom is propagated")
                        removed.add(x.tup)
                        free.append(x.tup)
                    break
                if sreg in DST[y.tup]:
                    break
    # BuildLiveOnEntryAndExitSets
    use = [0] * n
    dfn = [0] * n
    for i, b in enumerate(B):
        for x in b[1]:
            for g in gsrc(x):
                if not dfn[i] >> g & 1:
                    use[i] |= 1 << g
            for g in gdst(x):
                dfn[i] |= 1 << g
    lin, lout = [0] * n, [0] * n
    ch = True
    while ch:
        ch = False
        for i in reversed(range(n)):
            o = 0
            for j in succ[i]:
                o |= lin[j]
            li = use[i] | (o & ~dfn[i])
            if (o, li) != (lout[i], lin[i]):
                lout[i], lin[i], ch = o, li, True

    def order(i):
        """successor-list order: the fall-through block and the branch target"""
        last = B[i][1][-1] if B[i][1] else None
        tl = None
        if last is not None and last.op in ("jmp", "_jcc") and last.target:
            for j in succ[i]:
                if last.target in B[j][0]:
                    tl = j
        ft = i + 1 if (i + 1) in succ[i] and tl != i + 1 else None
        rest = sorted(j for j in succ[i] if j not in (tl, ft))
        seq = [ft, tl] if X87_SUCC_ORDER == "fall" else [tl, ft]
        return [j for j in seq if j is not None] + rest

    line_of = {x.tup: x.line for x in allin}

    def release(x, why):
        p.delete(x, why)
        free.append(x.tup)

    def new(anchor, op, line, why):
        """an instruction the mapper makes, inserted after `anchor`; it takes the last freed tuple"""
        t = free.pop() if free else None
        p.insert(anchor, op, why, moved=t if t is not None and line_of[t] == line else None)

    def last_body(i):
        """the anchor in block i for an appended instruction: before a closing branch (AppendFldZeroToBlock)"""
        ins = B[i][1]
        if not ins:
            return None
        if ins[-1].op in ("jmp", "_jcc", "OPSWITCH", "_eret"):
            return prev_of[ins[-1].tup]
        return ins[-1].tup

    def falls(i):
        ins = B[i][1]
        return not (ins and ins[-1].op in NOFALL)

    canon = set()                               # blocks given a jmp for their fall-through (FgCanonicalizeBlock)
    airlock_at = defaultdict(list)              # successor block -> airlock contents placed before it

    def canonicalize(i):
        if i in canon or not falls(i) or not B[i][1]:
            return
        canon.add(i)
        airlock_at[("jmp", i)] = True

    def fxch_top(stk, k, anchor, line, why, out):
        if k:
            stk[0], stk[k] = stk[k], stk[0]
            out.append(("fxch", anchor, line, why))

    def emit(out):
        for op, anchor, line, why in out:
            new(anchor, op, line, why)

    def block(i, stk):
        ins = B[i][1]
        live = lout[i]
        after = {}
        for x in reversed(ins):
            after[x.tup] = live
            for g in gdst(x):
                live &= ~(1 << g)
            for g in gsrc(x):
                live |= 1 << g
        why = "X87MapGFxToSTx"
        pend = []                               # (fnstsw-anchored) appends of processEgFCOM
        for x in ins:
            if pend and x.op == "fnstsw":
                for op, why2 in pend:
                    new(x.tup, op, x.line, why2)
                pend = []
            if x.tup in removed:
                continue
            sg, dg = gsrc(x), gdst(x)
            if not sg and not dg:
                if x.op == "call" and call_returns_float(x):
                    new(x.tup, "fstp", x.line, why + ": processCALL: the x87 result nobody reads is popped")
                continue
            la = after[x.tup]

            def dies(g):
                return not la >> g & 1

            pre = prev_of[x.tup]
            out = []
            for g in sg:
                if g not in stk and x.op not in ("call", "OPSIDEEFFECT"):
                    stk.insert(0, g)
            op = x.op
            if op == "OPSIDEEFFECT":
                if dg and not sg:
                    release(x, why + ": a side-effect def of an x87 value is removed")
                elif stk:
                    stk.pop(0)
                continue
            if op in ("_fmov", "OPPAREN"):
                d = dg[0] if dg else None
                s_ = sg[0] if sg else None
                if d is not None and s_ is not None:
                    si = stk.index(s_)
                    if dies(d) and d != s_:
                        release(x, why + ": processFMOV: a dead def is removed")
                    elif dies(s_) or d == s_:
                        stk[si] = d
                        release(x, why + ": processFMOV: a copy of a dying value is a rename")
                    elif d in stk and si == 0:
                        di = stk.index(d)
                        stk[di] = d
                        p.change(x, "fst", why + ": processFMOV: the stale copy is overwritten")
                    else:
                        p.change(x, "fld", why + ": processFMOV: a copy of a live value is fld ST(i)")
                        stk.insert(0, d)
                elif d is not None:
                    if dies(d):
                        release(x, why + ": processFMOV: a dead def is removed")
                    else:
                        if d in stk:
                            fxch_top(stk, stk.index(d), pre, x.line, why + ": PrependKillGFx", out)
                            out.append(("fstp", pre, x.line, why + ": PrependKillGFx"))
                            stk.pop(0)
                        m = next((o.name for o in x.srcs if o.name), "") or ""
                        if m.startswith("__real@") and set(m[7:]) <= {"0"}:
                            nop = "fldz"
                        elif m in ("__real@3f800000", "__real@3ff0000000000000"):
                            nop = "fld1"
                        else:
                            nop = "fld"
                        p.change(x, nop, why + ": processFMOV: a load pushes")
                        stk.insert(0, d)
                elif s_ is not None:
                    fxch_top(stk, stk.index(s_), pre, x.line, why + ": processFMOV: the value to store to the top", out)
                    if dies(s_):
                        p.change(x, "fstp", why + ": processFMOV: the store pops a dying value")
                        stk.pop(0)
                    else:
                        p.change(x, "fst", why + ": processFMOV: the store keeps a live value")
            elif op in ("fadd", "fmul", "fsub", "fdiv", "fsubr", "fdivr", "fiadd", "fimul", "fisub", "fidiv"):
                rev0 = op.endswith("r")
                base = op[:-1] if rev0 else op
                d = dg[0] if dg else 0
                s1 = sg[0] if sg else None
                s2 = sg[1] if len(sg) > 1 else None
                if s1 is None:
                    pass
                elif s2 is None:
                    fxch_top(stk, stk.index(s1), pre, x.line, why + ": X87StkRaiseAndMapSrcsToST0X", out)
                    stk[0] = d
                else:
                    s1d = dies(s1) or d == s1
                    s2d = dies(s2) or d == s2
                    i1, i2 = stk.index(s1), stk.index(s2)
                    if i1 == 0:
                        top2 = False
                    elif i2 == 0:
                        top2 = True
                    elif not s1d and s2d:
                        fxch_top(stk, i2, pre, x.line, why + ": X87StkRaiseAndMapSrcsToST0X", out)
                        top2 = True
                    else:
                        fxch_top(stk, i1, pre, x.line, why + ": X87StkRaiseAndMapSrcsToST0X", out)
                        top2 = False
                    t, o = (s2, s1) if top2 else (s1, s2)
                    td, od = (s2d, s1d) if top2 else (s1d, s2d)
                    k = stk.index(o)
                    commut = base in ("fadd", "fmul", "fiadd", "fimul")
                    if od:
                        r = not commut and ((o == s2) != rev0)
                        if td:
                            p.change(x, base + ("r" if r else "") + "p", why + ": processEgFADD/FSUB: pop form")
                            stk[k] = d
                            stk.pop(0)
                        else:
                            p.change(x, base + ("r" if r else ""), why + ": processEgFADD/FSUB: into the dying slot")
                            stk[k] = d
                    else:
                        r = not commut and ((t == s2) != rev0)
                        p.change(x, base + ("r" if r else ""), why + ": processEgFADD/FSUB: result on top")
                        stk[0] = d
            elif op in ("fchs", "fabs", "fsqrt", "fsin", "fcos", "frndint", "f2xm1"):
                if sg:
                    fxch_top(stk, stk.index(sg[0]), pre, x.line, why, out)
                    stk[0] = dg[0] if dg else sg[0]
            elif op == "_fcvt":
                if dg and not sg:
                    p.change(x, "fild", why + ": processFCVT")
                    stk.insert(0, dg[0])
                elif sg and not dg:
                    fxch_top(stk, stk.index(sg[0]), pre, x.line, why + ": processFCVT", out)
                    if dies(sg[0]):
                        p.change(x, "fistp", why + ": processFCVT")
                        stk.pop(0)
                    else:
                        p.change(x, "fist", why + ": processFCVT")
            elif op in ("fcom", "fucom", "ficom"):
                l_ = sg[0] if sg else None
                r_ = sg[1] if len(sg) > 1 else None
                if l_ is not None and r_ is None:
                    fxch_top(stk, stk.index(l_), pre, x.line, why + ": processEgFCOM", out)
                    o2 = "fcom" if op == "fucom" else op
                    if dies(l_):
                        p.change(x, o2 + "p", why + ": processEgFCOM")
                        stk.pop(0)
                    else:
                        p.change(x, o2, why + ": processEgFCOM")
                elif l_ is not None:
                    ld, rd = dies(l_), dies(r_)
                    il, ir = stk.index(l_), stk.index(r_)
                    if il == 0:
                        topr = False
                    elif ir == 0:
                        topr = True
                    elif not ld and rd:
                        fxch_top(stk, ir, pre, x.line, why + ": processEgFCOM", out)
                        topr = True
                    else:
                        fxch_top(stk, il, pre, x.line, why + ": processEgFCOM", out)
                        topr = False
                    t, o = (r_, l_) if topr else (l_, r_)
                    td, od = (rd, ld) if topr else (ld, rd)
                    k = stk.index(o)
                    if td and od and k == 1:
                        p.change(x, op + "pp", why + ": processEgFCOM")
                        del stk[0:2]
                    elif td:
                        p.change(x, op + "p", why + ": processEgFCOM")
                        stk.pop(0)
                        if od:
                            j = stk.index(o)
                            if j:
                                stk[0], stk[j] = stk[j], stk[0]
                                pend.append(("fxch", why + ": processEgFCOM: the other dying operand"))
                            pend.append(("fstp", why + ": processEgFCOM: the other dying operand"))
                            stk.pop(0)
                    else:
                        p.change(x, op, why + ": processEgFCOM")
                        if od:
                            if k:
                                stk[0], stk[k] = stk[k], stk[0]
                                pend.append(("fxch", why + ": processEgFCOM: the dying operand"))
                            pend.append(("fstp", why + ": processEgFCOM: the dying operand"))
                            stk.pop(0)
            elif op == "call" or (op == "call" and not dg):
                for g in sg:
                    if g in stk:
                        stk.remove(g)
                for g in dg[:1]:
                    stk.insert(0, g)
                    if dies(g):
                        out_after = [("fstp", x.tup, x.line, why + ": processCALL: an unused x87 result is popped")]
                        emit(out)
                        out = out_after
                        stk.pop(0)
            else:
                if not sg:
                    for g in dg:
                        stk.insert(0, g)
            emit(out)
        # FinalizeBlock: fldz for a value live out but not on the stack
        for g in range(8):
            if lout[i] >> g & 1 and g not in stk:
                a = last_body(i)
                if a is not None:
                    new(a, "fldz", B[i][1][-1].line, "FinalizeBlock: AppendFldZeroToBlock")
                stk.insert(0, g)
        return stk

    def airlock(i, j, stk, want):
        """InsertExitToEntryAdjustments (+ the fxch sort of BalanceBlockWithConstraint): an airlock block on the
        edge i -> j, placed before j; i gets a jmp for its fall-through (FgCanonicalizeBlock)"""
        s_ = list(stk)
        ops = []
        lo, li = lout[i], lin[j]
        for g in range(8):
            if lo & ~li >> 0 & (1 << g) and g in s_:
                k = s_.index(g)
                ops.append("fstp")
                s_.pop(k)
                if k > 0:
                    t = s_.pop(0)
                    s_.insert(k - 1, t)
        for g in range(8):
            if li & ~lo & (1 << g):
                ops.append("fldz")
                s_.insert(0, g)
        if want is not None and len(want) == len(s_):
            for k in reversed(range(1, len(s_))):
                if s_[k] != want[k]:
                    jj = s_.index(want[k])
                    if jj:
                        s_[0], s_[jj] = s_[jj], s_[0]
                        ops.append("fxch")
                    if k:
                        s_[0], s_[k] = s_[k], s_[0]
                        ops.append("fxch")
        canonicalize(i)
        line = B[i][1][-1].line if B[i][1] else "0"
        airlock_at[j].append((ops, line))
        return s_

    entry = [None] * n
    work = []
    for i in reversed(range(n)):
        if not pred[i] or lin[i] == 0:
            entry[i] = []
            work.append(i)
    done = [False] * n
    while work:
        i = work.pop()
        if done[i]:
            continue
        stk = block(i, list(entry[i] or []))
        done[i] = True
        ss = order(i)
        for j in ss:
            if entry[j] is not None and entry[j] != stk:
                airlock(i, j, stk, entry[j])
        for j in ss:
            if entry[j] is None:
                entry[j] = airlock(i, j, stk, None)
                if not done[j]:
                    work.append(j)
    # place the airlocks: each before its successor block, after the layout predecessor's code (which then needs
    # a jmp of its own when it fell through)
    for j in range(n):
        if not airlock_at.get(j):
            continue
        k = j - 1
        while k >= 0 and not B[k][1]:
            k -= 1
        if k >= 0:
            canonicalize(k)
    for k in range(n):
        if airlock_at.get(("jmp", k)) and B[k][1]:
            p.insert(B[k][1][-1].tup, "jmp", "FgCanonicalizeBlock: the fall-through becomes a jmp")
    for j in range(n):
        if not airlock_at.get(j):
            continue
        k = j - 1
        while k >= 0 and not B[k][1]:
            k -= 1
        anchor = B[k][1][-1].tup if k >= 0 else "^"
        for ops, line in airlock_at[j]:
            for op in ops:
                new(anchor, op, line, "InsertExitToEntryAdjustments: airlock")
            p.insert(anchor, "jmp", "FgInsertAirlockBlock: the airlock's jmp")
    return p


# ---------------------------------------------------------------- RegSimpleAssignBody: GF numbers of x87 temporaries

LINKED = {"OPPAREN"}
GF_RESET = os.environ.get("PEEP_GF_RESET", "block")       # label: RegResetRegMap at a label only; block
GF_MEM = os.environ.get("PEEP_GF_MEM", "both")
GF_STORE = os.environ.get("PEEP_GF_STORE", "1") == "1"
GF_CALL = os.environ.get("PEEP_GF_CALL", "1") == "1"
GF_TIELOAD = os.environ.get("PEEP_GF_TIELOAD", "1") == "1"
GF_TIELOAD_MEM = os.environ.get("PEEP_GF_TIELOAD_MEM", "1") == "1"
GF_SPILL = os.environ.get("PEEP_GF_SPILL", "1") == "1"
GF_BIND2 = os.environ.get("PEEP_GF_BIND2", "1") == "1"
GF_TIE = os.environ.get("PEEP_GF_TIE", "1")
GF_ORDER = os.environ.get("PEEP_GF_ORDER", "first")         # next: from CmdGetNextPos (round robin); first: GF0 up


def is_ftemp(o):
    return (not o.mem and o.reg is None and (o.ty or "")[:1] == "5" and re.fullmatch(r"t\d+", o.name or "")
            is not None)


def predict_gf(il):
    """the GF form of `il` (the IL at dop2_CodegenUpdate's entry) as RegSimpleAssignBody 10bda210 makes it: each
    x87 temporary in a register gets a GF register. RegAssignSrcs finds a source's register by the temporary's
    link (leaf +0x1c, not the printed name: a use printed tK after `OPPAREN tA <- t(K+1)` reads tA's register) and
    frees it at the source's last use; RegAssignDsts / RegAssign give a destination the first GF register that is
    free and not in conflict with a coloured variable live over the temporary's range (_BvConflicts); RegMap is
    reset at each block. Returns {tup: {operand index: GF number}} for the temporaries it puts in registers."""
    F = Flow(il)
    out = {}
    # colored variables: GF operands in the IL already; their live-after sets per tuple
    live_after = gf_liveness(il)
    nextpos = [0]                # _NextGFXPos: set to GF0 once per function (RegSimpleAssignBody)
    if GF_RESET == "label":
        segs, cur = [], []
        for x in il:
            if x.kind == "L" and cur:
                segs.append(cur)
                cur = []
            if x.kind == "I":
                cur.append(x)
        segs.append(cur)
    else:
        segs = [[x for x in b[1] if x.kind == "I"] for b in F.blocks]
    exposed = set()              # x87 temporaries read in a block before any def there: temporary variables
    gfnames = {o.name for x in il if x.kind == "I" for o in x.dsts + x.srcs if gfn(o) is not None and not o.mem}
    for ins in segs:
        seen = set()
        for x in ins:
            for o in x.srcs:
                if is_ftemp(o) and o.name not in seen:
                    exposed.add(o.name)
            seen |= {o.name for o in x.dsts if is_ftemp(o)}
    for ins in segs:
        defs = {}                    # name -> value id (latest def in the block)
        srcof = {}                   # name -> tuple reading it (latest)
        val_of_dst = {}              # tup -> value id of its float temp dst
        uses = defaultdict(list)     # value id -> [(k, tup, operand index)]
        defk = {}
        mem = set()
        unconsumed = []
        bind = {}                    # (tup, src index) -> value id
        for k, x in enumerate(ins):
            names_here = set()
            got = {}
            for j, o in enumerate(x.srcs):         # named and t(K+1) links first, then the rest
                if not is_ftemp(o):
                    continue
                k1 = "t%d" % (int(o.name[1:]) + 1)
                if o.name in defs:
                    got[j] = defs[o.name]
                elif k1 in srcof and srcof[k1] in val_of_dst:
                    got[j] = val_of_dst[srcof[k1]]
            names_here = set(got.values()) if GF_BIND2 else set()
            for j, o in enumerate(x.srcs):
                if not is_ftemp(o):
                    continue
                v = got.get(j)
                if v is None:
                    cand = [u for u in reversed(unconsumed) if u not in names_here]
                    v = cand[0] if cand else None
                if v is None:
                    continue
                names_here.add(v)
                bind[(x.tup, j)] = v
                uses[v].append((k, x.tup, j))
                if v in unconsumed:
                    unconsumed.remove(v)
            for o in x.srcs:
                if re.fullmatch(r"t\d+", o.name or "") and not o.mem:
                    srcof[o.name] = x.tup
            for j, o in enumerate(x.dsts):
                if is_ftemp(o):
                    v = (x.tup, j)
                    if x.op in LINKED and (x.tup, 0) in bind:
                        # OPPAREN's destination shares its source's link, and LoLinkRegs ties a two-address
                        # x87 operation's destination to its first source: one register for both
                        v = bind[(x.tup, 0)]
                        defs[o.name] = v
                        val_of_dst[x.tup] = v
                        unconsumed.append(v)
                        continue
                    defs[o.name] = v
                    val_of_dst[x.tup] = v
                    defk[v] = k
                    unconsumed.append(v)
                    # a precision change into a temporary goes through memory (x87round): a tmp var
                    s0 = next((s for s in x.srcs if (s.ty or "")[:1] == "5"), None)
                    if GF_MEM in ("round", "both") and x.op == "_fmov" and s0 is not None and o.ty == "5004" \
                            and s0.ty == "5008":
                        mem.add(v)
                    if GF_MEM in ("exposed", "both") and o.name in exposed:
                        mem.add(v)
        if GF_CALL:
            # a temporary live across a call: the call kills every GF register (RegBuildConflict puts the
            # temporary in conflict with all of them), RegAssign finds none and it lives in memory
            calls = [k for k, x in enumerate(ins) if x.op == "call"]
            for v, k0 in defk.items():
                if uses[v] and any(k0 < c < uses[v][-1][0] for c in calls):
                    mem.add(v)
        if GF_STORE:
            # a rounding whose value only goes to memory needs no temporary variable: `fst m32` rounds
            byt0 = {x.tup: x for x in ins}
            for v in list(mem):
                if uses[v] and all(byt0[t].op == "_fmov" and len(byt0[t].dsts) == 1 and not is_ftemp(byt0[t].dsts[0])
                                   and gfn(byt0[t].dsts[0]) is None for _, t, _ in uses[v]):
                    mem.discard(v)
            # a temporary whose name is also a register variable (Color spilled it): memory
            for v, k0 in defk.items():
                o = byt0[v[0]].dsts[v[1]]
                if o.name in gfnames:
                    mem.add(v)
        regmap = {}
        reg_of = {}
        byt = {x.tup: x for x in ins}
        for k, x in enumerate(ins):
            for j, o in enumerate(x.srcs):
                g = gfn(o)
                if g is not None and not any(re.fullmatch(r"GF%df?" % g, n) for n in live_after.get(x.tup, ())):
                    regmap.pop(g, None)
                v = bind.get((x.tup, j))
                if v is None or v in mem or v not in reg_of:
                    continue
                r = reg_of[v]
                out.setdefault(x.tup, {})[("s", j)] = r
                if uses[v][-1][1] == x.tup and regmap.get(r) == v:
                    del regmap[r]
            for j, o in enumerate(x.dsts):
                g = gfn(o)
                if g is not None:
                    regmap[g] = ("var", o.name)
                    continue
                if not is_ftemp(o):
                    continue
                v = (x.tup, j)
                if x.op in LINKED and (x.tup, 0) in bind:
                    v = bind[(x.tup, 0)]
                    if v in reg_of and v not in mem:
                        regmap[reg_of[v]] = v
                        out.setdefault(x.tup, {})[("d", j)] = reg_of[v]
                    continue
                if v in mem:
                    continue
                end = uses[v][-1][0] if uses[v] else k
                busy = set()
                for y in ins[k + 1:end]:
                    busy |= {gfn(o2) for o2 in y.dsts if gfn(o2) is not None}
                for y in ins[k:end]:
                    for gname in live_after.get(y.tup, ()):
                        m = re.fullmatch(r"GF(\d)f?", gname)
                        if m:
                            busy.add(int(m.group(1)))
                start = nextpos[0] if GF_ORDER == "next" else 0
                r = None
                if GF_TIE != "0" and x.op in ("fadd", "fsub", "fmul", "fdiv") and (x.tup, 0) in bind:
                    v1 = bind[(x.tup, 0)]
                    h = reg_of.get(v1)
                    d1 = byt.get(v1[0])
                    # the copy LoLinkRegs put in front of a two-address x87 operation: its result stays there
                    ok = d1 is not None and d1.op == "_fmov" and k > 0 and ins[k - 1] is d1
                    if ok and GF_TIELOAD and d1.srcs:
                        # a load (a float variable widened, `fcc` written; a temporary that lives in memory) is
                        # not LoLinkRegs' copy: the result takes the first free register (fitted)
                        s_ = d1.srcs[0]
                        if any(o.text.startswith("fcc") for o in d1.dsts) or \
                                (GF_TIELOAD_MEM and is_ftemp(s_) and bind.get((d1.tup, 0)) in mem):
                            ok = False
                    if ok and h is not None and h not in regmap and h not in busy:
                        r = h
                if r is None:
                    r = next((g % 8 for g in range(start, start + 8) if g % 8 not in regmap and g % 8 not in busy), None)
                if r is None and GF_SPILL:
                    # RegAssign 10bda7c0 with no free register: RegFindPhysRegUse counts the tuples to each
                    # occupant's next read in the block; an occupant not read again in the block is taken at once,
                    # else the farthest; RegSpill puts that temporary in memory and the new one takes the register
                    best, bestd = None, -1
                    for g in range(8):
                        w = regmap.get(g)
                        if not isinstance(w, tuple) or w[0] == "var" or g in busy:
                            continue
                        nxt = [kk for kk, _, _ in uses.get(w, []) if kk > k]
                        dist = (nxt[0] - k) if nxt else None
                        if dist is None:
                            best = g
                            break
                        if dist > bestd:
                            best, bestd = g, dist
                    if best is not None:
                        w = regmap.pop(best)
                        mem.add(w)
                        reg_of.pop(w, None)
                        for _, t_, j_ in uses.get(w, []):
                            out.get(t_, {}).pop(("s", j_), None)
                        out.get(w[0], {}).pop(("d", w[1]), None)
                        r = best
                if r is None:
                    continue
                nextpos[0] = r + 1
                regmap[r] = v
                reg_of[v] = r
                out.setdefault(x.tup, {})[("d", j)] = r
                if not uses[v]:
                    pass
    return out


def gf_il(il):
    """the IL with predicted GF registers written into its x87 temporaries' operands"""
    pr = predict_gf(il)
    res = []
    for x in il:
        m = pr.get(x.tup) if x.kind == "I" else None
        if not m:
            res.append(x)
            continue
        ds = [("GF%d=" % m[("d", j)] + o.text) if ("d", j) in m else o.text for j, o in enumerate(x.dsts)]
        ss = [("GF%d=" % m[("s", j)] + o.text) if ("s", j) in m else o.text for j, o in enumerate(x.srcs)]
        text = "I %s %s %s %s | %s <- %s" % (x.tup, x.op, x.line, x.x, " ".join(ds), " ".join(ss))
        if x.trail:
            text += " ; " + x.trail
        res.append(Ins(text, x.pos))
    return res


# ---------------------------------------------------------------- interval: lgo (LateGlobalOptimize)

def flags_dead(x):
    """the instruction's flags result is unnamed (`cc:9000`): nothing reads it"""
    return any(o.text.startswith("cc:") for o in x.dsts) and not any(o.text.startswith("cc=") for o in x.dsts)


LGO_CLEANSSA = os.environ.get("PEEP_LGO_CLEANSSA", "1") == "1"
LGO_DSE = os.environ.get("PEEP_LGO_DSE", "1") == "1"
LGO_AGGR = os.environ.get("PEEP_LGO_AGGR", "1") == "1"
LGO_TAILEXIT = os.environ.get("PEEP_LGO_TAILEXIT", "1") == "1"
_LGO_NOSLOT = ("cc", "fcc", "pas", "regset", "ST(", "fcw", "?", "_g_", "_FUN", "__")


def _lgo_slot(o):
    """a stack symbol named as a whole operand (no register, not memory, not a constant)"""
    n = o.name or ""
    if o.mem or o.reg is not None or o.isimm or not n or n == "esp" or n in REGFAM or n.startswith(_LGO_NOSLOT):
        return None
    return n


def _lgo_reg(o):
    if o.mem:
        return None
    if o.reg:
        return full(o.reg)
    return full(o.name) if o.name in REGFAM else None


def lgo_cleanssa(before):
    """LateGlobalOptimize's CleanSsa* and PpSsaDeadStores as their effects read (isel.md 11.2): a global value
    numbering over the flow graph (a copy gives its destination the source's value; any other definition, a call
    for eax/ecx/edx, a new one; a store to a symbol kills the symbols sharing its base, a memory store or call
    the address-taken ones; at a join a location keeps a value only when every predecessor agrees).
    - a `mov` whose destination already holds the value is deleted (a copy into another user variable, k=4, is
      not: 00d4e350);
    - a load from a stack symbol whose value some register holds stops reading the symbol (CleanSsaMdIsRedundantLoad
      rewrites it to that register; the opcode stays);
    - a store to a temporary or local (k=3/4, not address-taken, no symbol based on it: SYM word 3 zero) that no
      path reads before the next store is deleted (PpSsaDeadStores), repeated;
    - a store into a local aggregate nothing else names, and the loads that only feed it (00977830).
    Returns {tuple: why}."""
    syms = symtab(before)
    B, succ, pred = flow_graph(before)
    ins = instrs(before)
    n = len(B)
    addr = {o.name for x in ins if "s0=&" in x.text for o in x.srcs if _lgo_slot(o)}

    def base_of(nm):
        return syms.get(nm, {}).get("base", "-").split("@")[0]

    def aliased(nm):
        return nm in addr or nm.startswith("s") or base_of(nm) != "-"

    def key(o):
        r = _lgo_reg(o)
        if r:
            return ("R", r)
        nm = _lgo_slot(o)
        return ("S", nm) if nm and not nm.startswith("s") else None   # fields (s*) are not tracked

    def kill_slot(st, nm):
        fam = {nm, base_of(nm)} - {"-"}
        for k in [k for k in st if k[0] == "S" and k[1] != nm and (k[1] in fam or base_of(k[1]) in fam or
                                                                  ("*" in fam and not re.fullmatch(r"_?t\d+", k[1])))]:
            # (`*`: a field whose parent PEEP_SYMTAB=model does not know may overlay any parameter or aggregate)
            del st[k]

    def kill_mem(st):
        for k in [k for k in st if k[0] == "S" and aliased(k[1])]:
            del st[k]

    def step(st, x, rec):
        if x.kind != "I":
            return
        if x.op == "mov" and len(x.dsts) == 1 and x.srcs:
            d, s = x.dsts[0], x.srcs[0]
            kd, ks = key(d), key(s)
            if kd and (d.ty or "")[-1:] == "4" and (s.ty or "")[-1:] == "4" and not s.mem:
                v = ("imm", s.name) if s.isimm else st.setdefault(ks, ("u", x.tup)) if ks else None
                if v is not None:
                    if rec is not None:
                        if st.get(kd) == v and (syms.get(d.name, {}).get("k") != "4" or d.name == s.name):
                            rec["red"].add(x.tup)
                        if ks and ks[0] == "S" and any(k[0] == "R" and w == v for k, w in st.items()):
                            rec["rw"].add(x.tup)
                    if kd[0] == "S":
                        kill_slot(st, kd[1])
                    st[kd] = v
                    return
        for i, o in enumerate(x.dsts):
            k = key(o)
            nm = _lgo_slot(o)
            if nm:
                kill_slot(st, nm)
            if k:
                st[k] = ("d", x.tup, i)
            elif o.mem or nm:
                kill_mem(st)
        if x.op in ("call", "OPCALL"):
            for r in ("eax", "ecx", "edx"):
                if not any(_lgo_reg(o) == r for o in x.dsts):
                    st[("R", r)] = ("d", x.tup, r)
            kill_mem(st)

    def entry_state(b, OUT):
        ps = [OUT[q] for q in pred[b] if OUT[q] is not None]
        if b == 0 or not ps:
            return {} if b == 0 or not pred[b] else None
        st = {}
        for k in set().union(*ps):
            vs = {p_.get(k) for p_ in ps}
            st[k] = vs.pop() if len(vs) == 1 and None not in vs else ("phi", b, k)
        return st
    OUT = [None] * n
    for _ in range(50):
        changed = False
        for b in range(n):
            st = entry_state(b, OUT)
            if st is None:
                continue
            for x in B[b][1]:
                step(st, x, None)
            if st != OUT[b]:
                OUT[b], changed = st, True
        if not changed:
            break
    rec = {"red": set(), "rw": set()}
    for b in range(n):
        st = entry_state(b, OUT) or {}
        for x in B[b][1]:
            step(st, x, rec)
    dele = {t: "LGO: CleanSsa: the destination already holds the value" for t in rec["red"]}
    if LGO_DSE:
        def rw_(x):
            r, w = set(), set()
            if x.tup in dele or x.kind != "I":
                return r, w
            for o in x.srcs:
                nm = _lgo_slot(o)
                if nm and not (x.tup in rec["rw"] and o is x.srcs[0]):
                    r.add(nm)
                    if base_of(nm) != "-":
                        r.add(base_of(nm))
                for t in (o.base, o.index):
                    if t:
                        r.add(t.partition(":")[0].split("=")[-1])
            for o in x.dsts:
                nm = _lgo_slot(o)
                if nm:
                    (w if x.op == "mov" else r).add(nm)
            return r, w

        def dse_ok(nm):
            s = syms.get(nm, {})
            raw = (s.get("raw", "").split(",") + ["0"] * 4)[3]
            return nm not in addr and not nm.startswith(("_a", "s")) and s.get("k") in ("3", "4") and raw in ("0", "")
        while True:
            LIN = [set() for _ in range(n)]
            changed = True
            while changed:
                changed = False
                for b in reversed(range(n)):
                    live = set().union(*[LIN[q] for q in succ[b]]) if succ[b] else set()
                    for x in reversed(B[b][1]):
                        r, w = rw_(x)
                        live = (live - w) | r
                    if live != LIN[b]:
                        LIN[b], changed = live, True
            new = False
            for b in range(n):
                live = set().union(*[LIN[q] for q in succ[b]]) if succ[b] else set()
                for x in reversed(B[b][1]):
                    r, w = rw_(x)
                    if x.kind == "I" and x.op == "mov" and x.tup not in dele and len(x.dsts) == 1:
                        nm = _lgo_slot(x.dsts[0])
                        if nm and nm in w and nm not in live and dse_ok(nm):
                            dele[x.tup] = "LGO: PpSsaDeadStores: no read before the next store"
                            new = True
                            continue
                    live = (live - w) | r
            if not new:
                break
    if LGO_AGGR:
        refs = defaultdict(set)
        for x in ins:
            for o in x.dsts + x.srcs:
                for t in (o.name, o.base, o.index):
                    if t:
                        nm = t.partition(":")[0].split("=")[-1]
                        refs[nm].add(x.tup)
                        if base_of(nm) != "-":
                            refs[base_of(nm)].add(x.tup)
        for x in ins:
            if x.op == "mov" and x.dsts and x.dsts[0].mem and x.dsts[0].base and x.tup not in dele:
                bn = x.dsts[0].base.partition(":")[0].split("=")[-1]
                if bn.startswith("_v_l") and bn not in addr and refs.get(bn) == {x.tup} and \
                        syms.get(bn, {}).get("k") == "4":
                    dele[x.tup] = "LGO: a store into a local aggregate nothing reads"
                    fed = {t.partition(":")[0].split("=")[-1] for o in x.srcs + x.dsts
                           for t in (o.name if o.reg else None, o.base, o.index) if t}
                    for y in ins:
                        if y.op == "mov" and len(y.dsts) == 1 and y.dsts[0].reg and y.dsts[0].name in fed and \
                                y.tup not in dele and syms.get(y.dsts[0].name, {}).get("k") == "3" and \
                                all(z.tup == x.tup for z in ins if z is not y and
                                    any(y.dsts[0].name in q.text for q in z.srcs + z.dsts)):
                            dele[y.tup] = "LGO: the load fed only that store"
    return dele


def sim_lgo(before, ctx):
    p = Pred(before)
    if LGO_CLEANSSA:
        dl = lgo_cleanssa(before)
        for x in instrs(before):
            if x.tup in dl:
                p.delete(x, dl[x.tup])
    if LGO_TAILEXIT:
        for x in instrs(before):
            if x.op == "jmp" and any((o.name or "").startswith(("?", "_FUN")) for o in x.srcs):
                # a tail call (a jmp to a function) ends its block with an exit goto to the exit label, as every
                # return does, when FgBuildFlowGraph rebuilds the graph (00665d30, 011f5270 of sym40b)
                p.insert(x.tup, "OPEXITGOTO", "LGO: a tail call's block gets an exit goto")
    for x in instrs(before):
        if x.op == "OPSIDEEFFECT":
            p.delete(x, "LGO: OPSIDEEFFECT markers dropped")
        elif x.op in ("add", "sub") and len(x.srcs) >= 2 and x.srcs[1].isimm and abs(x.srcs[1].imm) == 1 \
                and not is_esp(x.dsts[0]) and flags_dead(x):
            up = (x.op == "add") == (x.srcs[1].imm == 1)
            p.change(x, "inc" if up else "dec", "LGO: add/sub +-1 with dead flags -> inc/dec (15.00)")
    return p


# ---------------------------------------------------------------- interval: final (FgDoLateFlowOpts mode 2)

def opkey(o):
    """FgMdInstrsMatch's view of an operand (il_fg.md 7.5): a register by its physical register, a symbol by
    name, a memory operand by base / index register, scale, displacement and symbol, a constant by value"""
    if o.mem:
        def r(t):
            if not t:
                return None
            t = t.partition(":")[0]
            return t.partition("=")[0] if "=" in t else t
        return ("M", r(o.base), r(o.index), o.scale, o.disp, o.ty)
    if o.reg:
        return ("R", o.reg, o.ty)
    return ("S", o.name, o.ty)


def same_instr(a, b):
    if a.kind != "I" or b.kind != "I" or a.op != b.op or a.op in ("OPSWITCH",):
        return False
    if a.op in ("_jcc", "jmp") and (a.cc != b.cc or a.target != b.target):
        return False
    ka = [opkey(o) for o in a.dsts + a.srcs if not (o.name or "").startswith(("cc", "fcc", "pas", "regset"))]
    kb = [opkey(o) for o in b.dsts + b.srcs if not (o.name or "").startswith(("cc", "fcc", "pas", "regset"))]
    return ka == kb and re.sub(r"\bcc=\w+ ?", "", a.trail) == re.sub(r"\bcc=\w+ ?", "", b.trail)


SIZE = {"push": 1, "pop": 1, "_epop": 1, "inc": 1, "dec": 1, "call": 5, "jmp": 5, "fstp": 2, "fld": 3,
        "fxch": 2, "xor": 2, "test": 2, "fldz": 2, "fld1": 2}


def isize(x):
    """a rough encoded length for the size rule of FgDoCommonTailMerge (il_fg.md 7.2)"""
    if x.op in SIZE and not any(o.mem for o in x.dsts + x.srcs):
        return SIZE[x.op]
    n = 2
    for o in x.dsts + x.srcs:
        if o.mem:
            n += 1 + (0 if o.disp == 0 else 1 if -128 <= o.disp < 128 else 4) + (1 if o.index else 0)
            break
        if o.isimm:
            n += 1 if -128 <= o.imm < 128 else 4
        elif o.reg is None and o.name and o.name.startswith(("_", "s", "t")) and not o.name.startswith("t"):
            n += 2                                   # a stack slot: [esp+d8]
    return n


FINAL_JCC_TAIL = os.environ.get("PEEP_FINAL_JCC", "1") == "1"
FINAL_DAG = os.environ.get("PEEP_FINAL_DAG", "1") == "1"
DAG_EBB = os.environ.get("PEEP_FINAL_DAG_EBB", "1") == "1"
DAG_USERLABELS = os.environ.get("PEEP_FINAL_DAG_USERLABELS", "1") == "1"
DAG_START_CODE = os.environ.get("PEEP_FINAL_DAG_START", "0") == "1"


def dag_res(x):
    """(reads, writes) of an instruction for FgTryTailMerge's dependence DAG: registers by family, `mem` for
    any memory or stack slot, esp, cc, fcc and the x87 stack; a call also writes eax/ecx/edx, cc and memory"""
    rd, wr = set(), set()

    def one(o, side):
        if o.mem:
            rd.update(opregs(o))
            (wr if side == "d" else rd).add("mem")
            return
        n = o.name or ""
        if o.reg:
            r = o.reg
            (wr if side == "d" else rd).add("x87" if r.startswith("ST(") else
                                            "cc" if r.startswith("cc") else "fcc" if r.startswith("fcc")
                                            else full(r))
        elif n.startswith(("cc", "fcc")):
            (wr if side == "d" else rd).add("fcc" if n.startswith("fcc") else "cc")
        elif n.startswith(("ST(", "fcw")):
            (wr if side == "d" else rd).add("x87")
        elif n == "esp":
            (wr if side == "d" else rd).add("esp")
        elif n.startswith(("pas", "regset")) or o.isimm or not n:
            return
        elif n in REGFAM:
            (wr if side == "d" else rd).add(REGFAM[n])
        else:
            (wr if side == "d" else rd).add("mem")         # a stack slot or a global
    for o in x.dsts:
        one(o, "d")
    for o in x.srcs:
        one(o, "s")
    if x.op in ("call", "OPCALL"):
        wr.update({"eax", "ecx", "edx", "cc", "mem", "x87", "fcc"})
        rd.update({"mem", "esp"})
    if x.op in X87:
        rd.add("x87")
        wr.add("x87")
    if x.op == "_jcc":
        wr.add("ctl")                        # a branch: nothing moves across it
    else:
        rd.add("ctl")
    return rd, wr


def dag_tail_merge(fall, jump):
    """FgTryTailMerge (il_fg.md 7.1): both ranges as dependence DAGs; the nodes with no unconsumed dependent are
    ready, in lexical order; each ready fall-side node is matched with a ready jump-side node by FgMdInstrsMatch,
    both consumed, until nothing matches. Returns [(fall instr, jump instr)] in match order."""
    def graph(rng):
        res = [dag_res(x) for x in rng]
        deps = [set() for _ in rng]          # deps[i] = later nodes that depend on i
        for j in range(len(rng)):
            for i in range(j):
                ri, wi = res[i]
                rj, wj = res[j]
                if wi & rj or ri & wj or wi & wj:
                    deps[i].add(j)
        return deps
    df, dj = graph(fall), graph(jump)
    cf, cj = set(), set()
    pairs = []
    changed = True
    while changed:
        changed = False
        rf = [i for i in range(len(fall)) if i not in cf and df[i] <= cf]
        rj = [i for i in range(len(jump)) if i not in cj and dj[i] <= cj]
        for i in rf:
            m = next((j for j in rj if same_instr(fall[i], jump[j])), None)
            if m is not None:
                pairs.append((fall[i], jump[m]))
                cf.add(i)
                cj.add(m)
                changed = True
                break
    return pairs


FINAL_CTM_CODE = os.environ.get("PEEP_FINAL_CTM", "1") == "1"
CTM_LOG = []
CTM_SWAP2 = os.environ.get("PEEP_FINAL_CTM_SWAP2", "1") == "1"
CTM_EXIT = os.environ.get("PEEP_FINAL_CTM_EXIT", "1") == "1"
CTM_REFORDER = os.environ.get("PEEP_FINAL_CTM_REFORDER", "rlex")      # rlex | lex | addr
retargeted = {}
CTM_RETARGET = os.environ.get("PEEP_FINAL_CTM_RETARGET", "1") == "1"
CTM_CHM = os.environ.get("PEEP_FINAL_CHM", "1") == "1"   # 0: no FgDoCommonHeadMerge (round 16)


def ctm_code(L, tgt, credit, kill, p, seq):
    """FgTryCommonTailMerge / FgDoCommonTailMerge (14.00 10b306c0 / 10b307e0, read): for each label, its jumps A
    in order and each later jump B: FgDoCommonTailMerge(J1 = B, J2 = A). One merge per call; True if merged."""
    lab_at = {x.tup: i for i, x in enumerate(L) if x.kind == "L"}

    def is_label(x):
        return x.kind == "L" or (x.kind == "P" and x.op == "OPUSERLABEL")

    def stop_kind(x):
        return x.kind == "I" and (x.op in NOFALL)       # jmp, return, switch: J1's side stops there

    def exit_chain(stop, j):
        """FgTailMergeWithoutCheck 10b30d90 on the tuple before a copy: an unconditional transfer or a return
        accepts; a conditional branch to the label right after jump j accepts when j's code reaches
        OPEPILOGSTART through at most 7 jumps and no other branch"""
        if stop is None:
            return False
        if stop.kind == "I" and stop.op in NOFALL and stop.op != "OPSWITCH":
            return True
        if not (stop.kind == "I" and stop.op == "_jcc" and stop.target in tgt.values() or
                stop.kind == "I" and stop.op == "_jcc"):
            return False
        k = L.index(j) + 1
        labs = set()
        while k < len(L) and L[k].kind == "L":
            labs.add(L[k].tup)
            k += 1
        if tgt.get(stop.tup) not in labs:
            return False
        k, n = L.index(j), 0
        while k < len(L):
            x = L[k]
            if x.kind == "I" and x.op == "jmp":
                n += 1
                if n > 7 or tgt.get(x.tup) not in lab_at:
                    return False
                k = lab_at[tgt[x.tup]]
                continue
            if x.kind == "I" and x.op in ("_jcc", "OPSWITCH"):
                return False
            if x.kind == "P" and x.op == "OPEPILOGSTART":
                return True
            k += 1
        return False

    def exit_label(lab):
        k = lab_at.get(lab)
        while k is not None and k < len(L) and L[k].kind == "L":
            k += 1
        return k is not None and k < len(L) and L[k].kind == "P" and L[k].op == "OPEPILOGSTART"

    def no_fall(lab):
        k = lab_at.get(lab)
        if k is None:
            return False
        while k > 0 and is_label(L[k - 1]):
            k -= 1
        return k > 0 and L[k - 1].kind == "I" and L[k - 1].op in NOFALL

    def common_head_merge(lab, js):
        """FgTryCommonHeadMerge 10b30f00 / FgDoCommonHeadMerge 10b31050 (14.00, read 2026-12-13), at the label right
        after FgTryCommonTailMerge did nothing. Only when nothing falls into the label (the first real tuple before
        it is an unconditional branch or a return). For each pair of its jumps in reference order, A before B: walk
        back from both together, past labels, while FgMdInstrsMatch holds (no size test, no stop at a branch); the
        first pair with a match merges. B's copy is moved to just in front of the label behind a new label, A's
        copy is removed, and both jumps go to the new label."""
        if not no_fall(lab):
            return False
        for u in range(len(js)):
            for v in range(u + 1, len(js)):
                A, Bj = js[u], js[v]
                a, b = L.index(A) - 1, L.index(Bj) - 1
                pairs = []
                while a >= 0 and b >= 0:
                    while a >= 0 and is_label(L[a]):
                        a -= 1
                    while b >= 0 and is_label(L[b]):
                        b -= 1
                    if a < 0 or b < 0 or L[a] is Bj or L[b] is A or not same_instr(L[a], L[b]):
                        break
                    pairs.append((L[a], L[b]))
                    a, b = a - 1, b - 1
                if not pairs:
                    continue
                CTM_LOG.append((A, Bj, "head", list(pairs), None, None, True))
                for xa, _ in pairs:
                    kill(xa, "final: FgDoCommonHeadMerge removes the first reference's copy")
                lab_x = next(z for z in seq if z.kind == "L" and z.tup == lab)
                for _, xb in reversed(pairs):          # pairs run last-first
                    place(p, seq, xb, lab_x, "final: FgDoCommonHeadMerge moves the second reference's copy in "
                          "front of the label")
                first = pairs[-1][1]
                nl = Ins("L chm" + first.tup, -1)
                seq.insert(seq.index(first), nl)
                for j in (A, Bj):
                    tgt[j.tup] = nl.tup
                    retargeted[j.tup] = len(retargeted) + 1
                return True
        return False

    by = defaultdict(list)
    for i, x in enumerate(L):
        if x.kind == "I" and x.op == "jmp" and x.tup in tgt:
            by[tgt[x.tup]].append(x)
    for lab_, js in by.items():
        if CTM_EXIT and exit_label(lab_):
            # a jump to the exit label is an exit goto (0x2c7): opcode above 0x272, FgDoCommonTailMerge returns
            continue
        if CTM_REFORDER == "rlex":
            # fitted: reverse lexical order (13,459 against 13,455 for lexical or tuple-address order)
            js = sorted(js, key=lambda j: (retargeted.get(j.tup, 0), -L.index(j)))
        elif CTM_REFORDER == "addr":
            # TupAddToBranchList 10bf2c80 appends: the label's references are in the order the branches were made
            # (retargeted ones last); the tuple address stands in for the order made
            js = sorted(js, key=lambda j: (retargeted.get(j.tup, 0), int(j.tup, 16)))
        for u in range(len(js)):
            for v in range(u + 1, len(js)):
                A, Bj = js[u], js[v]                       # J2 = A (keeps), J1 = B
                a, b = L.index(Bj) - 1, L.index(A) - 1
                m, swap, pairs = 0, 0, []
                labs1, labs2 = [], []
                stop1 = stop2 = None
                while True:
                    while a >= 0 and is_label(L[a]):
                        if L[a].tup == lab_:
                            swap = 1
                        labs1.append(L[a])
                        a -= 1
                    while b >= 0 and is_label(L[b]):
                        labs2.append(L[b])
                        b -= 1
                    if a < 0 or b < 0:
                        stop1 = L[a] if a >= 0 else None
                        stop2 = L[b] if b >= 0 else None
                        break
                    x1, x2 = L[a], L[b]
                    if x1 is A or x2 is Bj or (m and stop_kind(x1)) or not same_instr(x1, x2):
                        stop1, stop2 = x1, x2
                        break
                    pairs.append((x1, x2))
                    m += 1
                    a, b = a - 1, b - 1
                if not m:
                    continue
                if m == 1 and pairs[0][0].op == "_jcc":
                    continue
                ok = swap != 1 and exit_chain(stop1, Bj)
                if not ok and not exit_chain(stop2, A):
                    size = 5
                    for x1, _ in pairs:
                        size += isize(x1)
                        if size >= 20:
                            break
                    c = max(credit.get(A.tup, 0), credit.get(Bj.tup, 0))
                    if size + c <= 20 and not (stop1 is not None and stop_kind(stop1)):
                        continue
                    credit[A.tup] = min(size + c + credit.get(A.tup, 0), 20)
                    ok = True
                elif not ok:
                    # FgTailMergeWithoutCheck accepted J2's side (10b30ae5 -> 10b30ba2): the roles swap, J2's copy goes
                    ok = True
                    if CTM_SWAP2:
                        swap = 1
                if swap == 1:
                    rm, kept, jr = [x2 for _, x2 in pairs], [x1 for x1, _ in pairs], A
                else:
                    rm, kept, jr = [x1 for x1, _ in pairs], [x2 for _, x2 in pairs], Bj
                CTM_LOG.append((A, Bj, swap, list(pairs), stop1, stop2, ok))
                for x in rm:
                    kill(x, "final: common tail of two jumps (FgDoCommonTailMerge)")
                if CTM_RETARGET:
                    # the removed copy's labels move in front of the kept copy (FgRelocateLabelsForMerge); its
                    # jump goes to the label there (newlabel if none)
                    first = kept[-1]
                    for lb in (labs2 if swap == 1 else labs1):
                        if lb.kind == "L" and lb.tup != lab_ and lb in seq:
                            seq.remove(lb)
                            seq.insert(seq.index(first), lb)
                        elif lb.kind == "P" and lb in seq:
                            seq.remove(lb)
                            prev = seq[seq.index(first) - 1] if seq.index(first) > 0 else None
                            seq.insert(seq.index(first), lb)
                            pv = next((y for y in reversed(seq[:seq.index(lb)]) if y.kind in ("I", "P")), None)
                            p.move(lb, pv.tup if pv is not None else "^", "final: FgRelocateLabelsForMerge")
                    fi = seq.index(first)
                    if fi > 0 and seq[fi - 1].kind == "L":
                        tgt[jr.tup] = seq[fi - 1].tup
                        retargeted[jr.tup] = len(retargeted) + 1
                    else:
                        nl = Ins("L ctm" + jr.tup, -1)
                        seq.insert(fi, nl)
                        tgt[jr.tup] = nl.tup
                        retargeted[jr.tup] = len(retargeted) + 1
                return True
        if CTM_CHM and common_head_merge(lab_, js):
            return True
    return False

CMP_MERGE = os.environ.get("PEEP_FINAL_CMPMERGE", "1") == "1"
CMP_TARGET = os.environ.get("PEEP_FINAL_CMPTARGET", "1") == "1"
DEAD_AFTER = os.environ.get("PEEP_FINAL_DEADAFTER", "1") == "1"
COMPARES = {"cmp", "test"}


def same_compare(a, b):
    """FgAreSameCompare, approximated: the same opcode and operands, the operand types (size) ignored"""
    if a.op != b.op or a.op not in COMPARES:
        return False
    return [re.sub(r":[0-9a-f]+$", "", o.text) for o in a.srcs] == [re.sub(r":[0-9a-f]+$", "", o.text) for o in b.srcs]


def label_named(lab, tgt, case_refs):
    return lab.kind == "P" or lab.tup in case_refs or "$" in lab.text or lab.tup in set(tgt.values())


def cmp_merge(L, tgt, kill, case_refs):
    for i, j1 in enumerate(L):
        if not (j1.kind == "I" and j1.op == "_jcc" and i > 0):
            continue
        c = L[i - 1]
        if not (c.kind == "I" and c.op in COMPARES):
            continue
        regs = {regfam(o.reg) for o in c.srcs if o.reg}
        k = i + 1
        while k < len(L):
            y = L[k]
            if y.kind == "L" and not label_named(y, tgt, case_refs):
                k += 1
                continue
            if y.kind == "I" and y.op not in BRANCHES and y.op not in NOFALL and y.op not in COMPARES and \
                    not any(o.reg and regfam(o.reg) in regs for o in y.dsts) and \
                    not any(o.text.startswith("cc") for o in y.dsts):
                k += 1
                continue
            break
        if k + 1 >= len(L):
            continue
        c2, j2 = L[k], L[k + 1]
        if not (c2.kind == "I" and same_compare(c, c2) and j2.kind == "I" and j2.op == "_jcc"):
            continue
        kill(c2, "final: FgCompareMerge: the same compare again after the jcc")
        if j2.cc == j1.cc:
            kill(j2, "final: FgCompareMerge: the same condition again")
        return True
    return False


def cmp_target(L, tgt, seq, pos):
    for i, j1 in enumerate(L):
        if not (j1.kind == "I" and j1.op == "_jcc" and i > 0 and j1.tup in tgt and tgt[j1.tup] in pos):
            continue
        c = L[i - 1]
        if not (c.kind == "I" and c.op in COMPARES):
            continue
        k = pos[tgt[j1.tup]]
        while k < len(L) and L[k].kind == "L":
            k += 1
        if k + 1 >= len(L) or L[k] is c:
            continue
        c3, j3 = L[k], L[k + 1]
        if not (c3.kind == "I" and same_compare(c, c3) and j3.kind == "I" and j3.op == "_jcc"):
            continue
        nl = "cmp" + j1.tup
        if any(z.kind == "L" and z.tup == nl for z in seq):
            continue
        seq.insert(seq.index(j3), Ins("L " + nl, -1))
        tgt[j1.tup] = nl
        return True
    return False


def dead_after(L, tgt, kill, case_refs):
    hit = False
    for i, x in enumerate(L):
        if not (x.kind == "I" and x.op in NOFALL):
            continue
        k = i + 1
        while k < len(L):
            y = L[k]
            if y.kind == "L":
                if label_named(y, tgt, case_refs):
                    break
                k += 1
                continue
            if y.kind == "P":
                break
            kill(y, "final: FgRemoveDeadCodeAfterBranchOrReturn")
            hit = True
            k += 1
        if hit:
            return True
    return False



HEAD_MERGE = os.environ.get("PEEP_FINAL_HEADMERGE", "1") == "1"


def conflicts(a, b):
    ra, wa = dag_res(a)
    rb, wb = dag_res(b)
    return bool(wa & rb or ra & wb or wa & wb)


HM_MOVE_JCC = os.environ.get("PEEP_FINAL_HM_JCC", "1") == "1"   # 0: the fall copies are hoisted (round 12)
HM_TIE = os.environ.get("PEEP_FINAL_HM_TIE", "copies")


def head_merge(L, tgt, seq, pos, kill, p, case_refs):
    """FgTryHeadMerge 10b2eb00 (at a jcc): when the jcc is the only way into its target (FgOnePathToLabel: one
    reference, a jmp or return before the label), both successors up to the next label (FgDagFindEndTuple, at
    most 30) become dependence DAGs; head nodes are matched by FgMdInstrsMatch, each pair taken off the heads.
    Phase 1 (the tuple before the jcc sets its flags): the fall side's matched copies go above that compare,
    until a match interferes with it; phase 2: above the jcc, a match that interferes with the jcc is dropped
    unmoved. FgDoHeadMerge keeps the fall side's copy and deletes the target's."""
    nrefs = defaultdict(int)
    for v in tgt.values():
        nrefs[v] += 1
    for i, j in enumerate(L):
        if not (j.kind == "I" and j.op == "_jcc" and j.tup in tgt and tgt[j.tup] in pos and i > 0):
            continue
        lab = tgt[j.tup]
        k = pos[lab]
        if nrefs[lab] != 1 or lab in case_refs or "$" in L[k].text or k == 0:
            continue
        pv = L[k - 1]
        if not (pv.kind == "I" and pv.op in NOFALL and tgt.get(pv.tup) != lab):
            continue

        def rng(a):
            out = []
            while a < len(L) and len(out) < 30:
                y = L[a]
                if y.kind == "L" or (y.kind == "P" and y.op != "OPUSERLABEL"):
                    break
                if y.kind == "I":
                    out.append(y)
                a += 1
            return out
        fall, targ = rng(i + 1), rng(k + 1)
        if not fall or not targ or j in targ:
            continue

        def preds(r):
            return [{q for q in range(n) if conflicts(r[q], r[n])} for n in range(len(r))]
        pf, pt = preds(fall), preds(targ)
        uf, ut = set(), set()                 # used (consumed) nodes
        gone_f, gone_t = set(), set()         # taken off the heads without being used
        c = L[i - 1]
        phase1 = c.kind == "I" and any(o.text.startswith("cc") for o in c.dsts) and \
            not any(conflicts(c, y) for y in [])
        moves1, moves2 = [], []
        while True:
            hf = [q for q in range(len(fall)) if q not in uf and q not in gone_f and pf[q] <= uf]
            ht = [q for q in range(len(targ)) if q not in ut and q not in gone_t and pt[q] <= ut]
            hit, stop1 = False, False
            for a in hf:
                b = next((b for b in ht if same_instr(fall[a], targ[b])), None)
                if b is None:
                    continue
                if phase1:
                    if conflicts(fall[a], c):
                        stop1 = True
                        break
                    moves1.append((fall[a], targ[b]))
                else:
                    if any(o.text.startswith("cc") for o in fall[a].dsts) or fall[a].op in ("call", "OPCALL"):
                        # FgTupInterferesWithJcc: it sets the flags the jcc reads
                        gone_f.add(a)
                        gone_t.add(b)
                        hit = True
                        break
                    moves2.append((fall[a], targ[b]))
                uf.add(a)
                ut.add(b)
                hit = True
                break
            if hit:
                continue
            if phase1 and stop1:
                phase1 = False
                continue
            break
        if not moves1 and not moves2:
            continue
        n_cj = (1 if moves1 else 0) + 1                     # the compare (after phase 1) and the jcc
        if HM_MOVE_JCC and (len(moves1) + len(moves2) > n_cj or
                            (HM_TIE == "jcc" and len(moves1) + len(moves2) == n_cj)):
            # the same order either way; the dump is matched in order, so the side with fewer tuples is what shows
            # as moved
            # FgDoHeadMerge 10b2ef20 (read 2026-12-13): the fall side's matched nodes were moved to the head of
            # the fall path (after the jcc, in match order); the compare and the jcc are then moved down below
            # them: after phase 1 both go below its copies, after phase 2 the jcc goes below its copies. The fall
            # copies keep their place; the compare and the jcc are the tuples that move.
            def next_i(x):
                q = seq.index(x) + 1
                while q < len(seq) and seq[q].kind != "I":
                    q += 1
                return seq[q] if q < len(seq) else None
            cur = j
            for f, _ in moves1 + moves2:
                if next_i(cur) is not f:
                    place(p, seq, f, next_i(cur), "final: FgTryHeadMerge moves the fall side's node to the head")
                cur = f
            if moves1:
                place(p, seq, c, next_i(moves1[-1][0]), "final: FgDoHeadMerge moves the compare below the copies")
                place(p, seq, j, next_i(c), "final: FgDoHeadMerge moves the jcc below the compare")
            if moves2:
                place(p, seq, j, next_i(moves2[-1][0]), "final: FgDoHeadMerge moves the jcc below the copies")
            for f, t in moves1 + moves2:
                kill(t, "final: FgDoHeadMerge: the target's copy")
            return True
        for before_x, moves in ((c, moves1), (j, moves2)):
            for f, t in moves:
                seq.remove(f)
                seq.insert(seq.index(before_x), f)
                # the anchor: the nearest earlier tuple still in place; moved ones after it keep their order
                q = seq.index(f) - 1
                while q >= 0 and (seq[q].kind == "L" or p.op.get(seq[q].tup) == "del" or seq[q].tup in p.moved):
                    q -= 1
                anchor = seq[q].tup if q >= 0 else "^"
                p.move(f, anchor, "final: FgTryHeadMerge / FgDoHeadMerge hoists the fall side's copy")
                ent = p.after[anchor].pop()
                # placed after the moved tuples already between the anchor and f
                between = [z.tup for z in seq[q + 1:seq.index(f)] if z.tup in p.moved]
                at = max([n + 1 for n, e in enumerate(p.after[anchor]) if e[1] in between], default=0)
                p.after[anchor].insert(at, ent)
                kill(t, "final: FgDoHeadMerge: the target's copy")
        return True
    return False


CROSS_JUMP = os.environ.get("PEEP_FINAL_CROSSJUMP", "1") == "1"


def place(p, seq, x, before_x, why):
    """move x in seq to just before before_x and record it in the prediction after the nearest earlier tuple
    still in place (moved tuples already there keep their order)"""
    seq.remove(x)
    seq.insert(seq.index(before_x), x)
    q = seq.index(x) - 1
    while q >= 0 and (seq[q].kind == "L" or p.op.get(seq[q].tup) == "del" or seq[q].tup in p.moved):
        q -= 1
    anchor = seq[q].tup if q >= 0 else "^"
    p.move(x, anchor, why)
    ent = p.after[anchor].pop()
    between = [z.tup for z in seq[q + 1:seq.index(x)] if z.tup in p.moved]
    at = max([n + 1 for n, e in enumerate(p.after[anchor]) if e[1] in between], default=0)
    p.after[anchor].insert(at, ent)


def cross_jump(L, tgt, seq, pos, kill, p, case_refs):
    """FgCrossJumpRemove 10b2e700 (at a jmp, when FgTryTailMerge did nothing):
        jcc L1; I1: d = s1; jmp L2; L1: I2: d = s2; L2:
    I1 and I2 plain instructions (not calls, not x87) with the same destination, I1 not setting the jcc's flags,
    I2 not reading I1's destination, L1 named only by the jcc. Without an indirect memory operand: the jmp goes,
    I1 moves above the jcc, which is inverted to L2 (`d = s1; j!cc L2; d = s2`). With one: I2 above the jcc and
    I1 after it, the jcc kept and retargeted to L2."""
    nrefs = defaultdict(int)
    for v in tgt.values():
        nrefs[v] += 1

    def plain(y):
        return y.kind == "I" and y.op not in BRANCHES and y.op not in NOFALL and y.op not in X87 and \
            y.op not in ("call", "OPCALL", "push", "pop", "_epush", "_epop") and y.dsts and y.srcs and \
            not any(o.text.startswith(("cc", "fcc", "ST(")) for o in y.dsts)

    def dkey(y):
        o = y.dsts[0]                          # TupAreSameFinalLeaf: a register by its number
        return ("reg", o.reg) if o.reg and not o.mem else re.sub(r":[0-9a-f]+$", "", o.text)
    for i, jm in enumerate(L):
        if not (jm.kind == "I" and jm.op == "jmp" and jm.tup in tgt and tgt[jm.tup] in pos and 2 <= i < len(L) - 2):
            continue
        l2 = tgt[jm.tup]
        k2 = pos[l2]
        i1, jc, l1, i2 = L[i - 1], L[i - 2], L[i + 1], L[k2 - 1] if k2 > 0 else None
        if not (l1.kind == "L" and i2 is not None and k2 - 1 == i + 2 and plain(i1) and plain(i2)):
            continue
        if not (jc.kind == "I" and jc.op == "_jcc" and tgt.get(jc.tup) == l1.tup and nrefs[l1.tup] == 1 and
                l1.tup not in case_refs and "$" not in l1.text):
            continue
        if len(i1.dsts) != 1 or len(i2.dsts) != 1 or dkey(i1) != dkey(i2):
            continue
        r1 = {regfam(o.reg) for o in i1.dsts if o.reg}
        if any(o.reg and regfam(o.reg) in r1 for o in i2.srcs):
            continue
        indir = any(o.mem for o in i1.dsts + i1.srcs + i2.dsts + i2.srcs if o.mem and "lea" not in (i1.op, i2.op))
        kill(jm, "final: FgCrossJumpRemove: the jmp goes")
        if not indir:
            place(p, seq, i1, jc, "final: FgCrossJumpRemove: I1 above the inverted jcc")
        else:
            place(p, seq, i2, jc, "final: FgCrossJumpRemove: I2 above the jcc")
            nxt = seq[seq.index(jc) + 1]
            place(p, seq, i1, nxt, "final: FgCrossJumpRemove: I1 after the jcc")
        tgt[jc.tup] = l2
        return True
    return False


FINAL_ROUNDS = int(os.environ.get("PEEP_FINAL_ROUNDS", "80"))
THREAD = os.environ.get("PEEP_FINAL_THREAD", "1") == "1"


def thread_labels(L, tgt, case_refs):
    """FgDoLateFlowOptsOnce at a label (10b2ce64): when the next instruction is a jmp to another label, the
    label's references go to that label (FgTransferLabelRefs); the jmp is then dead if nothing falls into it"""
    for i, lab in enumerate(L):
        if lab.kind != "L":
            continue
        k = i + 1
        while k < len(L) and L[k].kind == "L":
            k += 1
        if k >= len(L):
            continue
        j = L[k]
        if not (j.kind == "I" and j.op == "jmp" and j.tup in tgt) or tgt[j.tup] == lab.tup:
            continue
        refs = [t for t, v in tgt.items() if v == lab.tup and t != j.tup]
        if not refs and lab.tup not in case_refs:
            continue
        for t in refs:
            tgt[t] = tgt[j.tup]
        if lab.tup in case_refs:
            case_refs.discard(lab.tup)
            case_refs.add(tgt[j.tup])
        return True
    return False


def sim_final(before, ctx):
    p = Pred(before)
    credit = {}
    retargeted.clear()
    CTM_LOG.clear()
    seq = [x for x in before if x.kind in ("I", "P", "L")]
    dead = set()
    tgt = {x.tup: x.target for x in seq if x.kind == "I" and x.op in ("jmp", "_jcc") and x.target}

    case_refs = {x.text.split()[-1][1:] for x in before if x.kind == "C" and x.text.split()[-1].startswith("L")}

    def live():
        return [x for x in seq if x.tup not in dead or x.kind == "L"]

    def kill(x, why):
        dead.add(x.tup)
        p.delete(x, why)

    for _ in range(FINAL_ROUNDS):
        changed = False
        L = live()
        pos = {x.tup: i for i, x in enumerate(L) if x.kind == "L"}
        # jump to the next instruction (FgRemoveJumpToNextInstr)
        for i, x in enumerate(L):
            if x.kind == "I" and x.op == "jmp" and x.tup in tgt:
                j = i + 1
                labs = set()
                while j < len(L) and L[j].kind in ("L",) or (j < len(L) and L[j].kind == "P" and L[j].op == "OPUSERLABEL"):
                    if L[j].kind == "L":
                        labs.add(L[j].tup)
                    j += 1
                if tgt[x.tup] in labs:
                    kill(x, "final: jmp to the next instruction")
                    changed = True
        if changed:
            continue
        # FgFixInvertedBranches: `jcc L; jmp M; L:` -> `j!cc M`; the jcc takes the jmp's line, so its tuple shows as
        # a new instruction
        for i, x in enumerate(L):
            if not (x.kind == "I" and x.op == "_jcc" and x.tup in tgt and i + 1 < len(L)):
                continue
            y = L[i + 1]
            if not (y.kind == "I" and y.op == "jmp" and y.tup in tgt):
                continue
            j = i + 2
            labs = set()
            while j < len(L) and L[j].kind == "L":
                labs.add(L[j].tup)
                j += 1
            if tgt[x.tup] not in labs:
                continue
            tgt[x.tup] = tgt[y.tup]
            kill(y, "final: FgFixInvertedBranches: the jmp is folded into the inverted jcc")
            if y.line != x.line:
                prev = next((z for z in reversed(L[:i]) if z.kind in ("I", "P") and z.tup not in dead), None)
                kill(x, "final: FgFixInvertedBranches")
                p.insert(prev.tup if prev is not None else "^", "_jcc", "final: FgFixInvertedBranches: j!cc with the jmp's line")
            changed = True
            break
        if changed:
            continue
        if HEAD_MERGE and head_merge(L, tgt, seq, pos, kill, p, case_refs):
            continue
        # FgCompareMerge 10b2f700 (at a jcc, after FgFixInvertedBranches): the compare before the jcc is found
        # again after it (FgFindCompare: past instructions that write none of its registers and past removable
        # labels) and is deleted; its jcc goes too when it tests the same condition
        if CMP_MERGE and cmp_merge(L, tgt, kill, case_refs):
            continue
        # FgCompareMerge's first half: the jcc's target starts with the same compare and a jcc; the jcc is
        # retargeted past that compare (TupFindOrMakeAnAdjacentLabel)
        if CMP_TARGET and cmp_target(L, tgt, seq, pos):
            continue
        # FgRemoveDeadCodeAfterBranchOrReturn: after a jmp / return up to a label something still names
        if DEAD_AFTER and dead_after(L, tgt, kill, case_refs):
            continue
        # tail merge, a jmp against the code that falls into its target (FgTryTailMerge: no size limit)
        for i, x in (enumerate(L) if FINAL_DAG else ()):
            if not (x.kind == "I" and x.op == "jmp" and x.tup in tgt and tgt[x.tup] in pos):
                continue
            k = pos[tgt[x.tup]]
            if k == 0 or L[k - 1].kind != "I" or L[k - 1].op in NOFALL or \
                    (L[k - 1].op in BRANCHES and not (DAG_EBB and L[k - 1].op == "_jcc")):
                continue

            def start(e):                    # FgDagFindStartTuple: back to a label or a branch
                if DAG_START_CODE:
                    # 14.00 10b31b30: back over labels and user labels; a conditional branch is the range's
                    # first tuple (under _Speed); a return or another stop kind ends it; at most 30 tuples
                    a, n = e, 0
                    while a > 0 and n < 30:
                        y = L[a - 1]
                        if y.kind == "L" or (y.kind == "P" and y.op == "OPUSERLABEL"):
                            a -= 1
                            continue
                        if y.kind != "I" or y.op in NOFALL or y.tup in stops:
                            break
                        a -= 1
                        n += 1
                        if y.op == "_jcc":
                            break
                    return a
                a = e
                while a > 0 and (L[a - 1].kind == "I" and L[a - 1].op not in NOFALL and
                                 (L[a - 1].op not in BRANCHES or DAG_EBB and L[a - 1].op == "_jcc") or
                                 DAG_EBB and L[a - 1].kind == "P" and L[a - 1].op == "OPUSERLABEL"):
                    a -= 1
                return a
            stops = {x.tup}
            fs, js_ = start(k - 1), start(i - 1) if i > 0 else i
            if i - 1 < js_ or k - 1 < fs or fs <= i < k:
                continue
            fall = [y for y in L[fs:k] if y.kind == "I"]
            jump = [y for y in L[js_:i] if y.kind == "I"]
            pairs = dag_tail_merge(fall, jump)
            if not pairs:
                continue
            # the fall side's matched nodes go just before the label, each before the previous one
            matched = [f for f, _ in pairs]
            neworder = [y for y in fall if y not in matched] + list(reversed(matched))
            keep = set()
            idx = [fall.index(y) for y in neworder]
            lis = longest_increasing([(q, v) for q, v in enumerate(idx)])
            prev = next((y for y in reversed(L[:fs]) if y.kind in ("I", "P") and y.tup not in dead), None)
            for q, y in enumerate(neworder):
                if q not in lis:
                    p.move(y, prev.tup if prev is not None else "^", "final: FgTryTailMerge moves the matched "
                           "fall-through copy to just before the label (DAG order)")
                prev = y
            seq_f = [z for z in seq if z not in fall]
            at = seq_f.index(L[k]) if L[k] in seq_f else None
            if at is not None:
                head = [z for z in seq if z in fall and z not in matched]
                seq[:] = [z for z in seq if z not in fall]
                at = seq.index(L[k])
                seq[at:at] = [z for z in neworder]
            for _, ja in pairs:
                kill(ja, "final: tail merge with the code falling into the target (FgTryTailMerge, DAG)")
            first = neworder[len(neworder) - len(matched)]
            if DAG_USERLABELS:
                # FgDagRemoveUserLabelNodes / FgDagMoveUserLabels: a user label in front of a matched jump-side
                # node goes in front of the kept copy
                mj = {ja.tup for _, ja in pairs}
                for q in range(js_, i):
                    u = L[q]
                    if not (u.kind == "P" and u.op == "OPUSERLABEL"):
                        continue
                    nx = next((z for z in L[q + 1:i] if z.kind == "I"), None)
                    if nx is not None and nx.tup in mj:
                        place(p, seq, u, first, "final: FgDagMoveUserLabels")
            fi = seq.index(first)
            newlab = "new" + x.tup
            seq.insert(fi, Ins("L " + newlab, -1))
            tgt[x.tup] = newlab
            retargeted[x.tup] = len(retargeted) + 1
            changed = True
            break
        if changed:
            continue
        for i, x in (enumerate(L) if not FINAL_DAG else ()):
            if not (x.kind == "I" and x.op == "jmp" and x.tup in tgt and tgt[x.tup] in pos):
                continue
            k = pos[tgt[x.tup]]
            if k == 0 or L[k - 1].kind != "I" or L[k - 1].op in NOFALL:
                continue
            if L[k - 1].op == "_jcc" and not FINAL_JCC_TAIL:
                continue
            a, b, m = i - 1, k - 1, 0
            users = []
            pairs = []
            while a >= 0 and b >= 0 and a != b and a != k - 1:
                if L[a].kind == "P" and L[a].op == "OPUSERLABEL" and pairs:
                    users.append(L[a])
                    a -= 1
                    continue
                if not (L[a].kind == "I" and L[b].kind == "I" and same_instr(L[a], L[b])):
                    break
                if L[a].op in BRANCHES and L[a].op != "_jcc":
                    break
                pairs.append((L[a], L[b]))
                a, b = a - 1, b - 1
            # a matched jcc must not be the first thing matched on the fall side only when nothing else matches
            if pairs and pairs[0][0].op == "_jcc" and len(pairs) == 1:
                pairs = []
            if pairs:
                for ja, _ in pairs:
                    kill(ja, "final: tail merge with the code falling into the target (FgTryTailMerge)")
                first = pairs[-1][1]
                fi = L.index(first)
                # the jmp goes to a label in front of the kept copy (TupFindOrMakeAnAdjacentLabel); user labels
                # of the removed copy move there (FgRelocateLabelsForMerge)
                if fi > 0 and L[fi - 1].kind == "L":
                    newlab = L[fi - 1].tup
                else:
                    newlab = "new" + x.tup
                    lab_ins = Ins("L " + newlab, -1)
                    seq.insert(seq.index(first), lab_ins)
                prev = next((y for y in reversed(L[:fi]) if y.kind in ("I", "P") and y.tup not in dead), None)
                for u in reversed(users):
                    seq.remove(u)
                    seq.insert(seq.index(first), u)
                    p.move(u, prev.tup if prev is not None else "^", "final: FgRelocateLabelsForMerge")
                    prev = u
                tgt[x.tup] = newlab
                retargeted[x.tup] = len(retargeted) + 1
                changed = True
                break
        if changed:
            continue
        if THREAD and thread_labels(L, tgt, case_refs):
            continue
        if CROSS_JUMP and cross_jump(L, tgt, seq, pos, kill, p, case_refs):
            continue
        # two jumps to one label share their tail (FgDoCommonTailMerge, as read in 14.00 10b307e0)
        if FINAL_CTM_CODE:
            if ctm_code(L, tgt, credit, kill, p, seq):
                continue
            break
        by = defaultdict(list)
        for i, x in enumerate(L):
            if x.kind == "I" and x.op == "jmp" and x.tup in tgt:
                by[tgt[x.tup]].append(i)
        for lab_, js in by.items():
            for u in range(len(js)):
                for v in range(u + 1, len(js)):
                    a, b, m, size = js[v] - 1, js[u] - 1, 0, 5
                    while a > js[u] and b >= 0 and L[a].kind == "I" and L[b].kind == "I" and \
                            L[a].op not in BRANCHES and same_instr(L[a], L[b]):
                        a, b, m, size = a - 1, b - 1, m + 1, size + isize(L[a])
                    if not m:
                        continue
                    before_copy = L[a]
                    whole = before_copy.kind == "L" and a > 0 and L[a - 1].kind == "I" and L[a - 1].op in NOFALL
                    free = before_copy.kind == "I" and before_copy.op in NOFALL
                    if size <= 20 and not whole and not free:
                        continue
                    for q in range(a + 1, js[v]):
                        kill(L[q], "final: common tail of two jumps (FgDoCommonTailMerge)")
                    changed = True
                    break
                if changed:
                    break
            if changed:
                break
        if not changed:
            break
    return p


# ---------------------------------------------------------------- driver

def sim_none(before, ctx):
    return Pred(before)


SIMS = {"color": sim_color, "update": sim_update, "x87": sim_x87map, "flow": sim_flow, "finish": sim_finish, "lgo": sim_lgo,
        "final": sim_final}


def run(files, name, a, b, verbose, ctx):
    tot_f = ok_f = 0
    tot_i = ok_i = 0
    tot_n = ok_n = 0
    miss = Counter()
    examples = defaultdict(list)
    for path in files:
        pr = pair(path, a, b)
        if pr is None:
            continue
        before, after = pr
        fa, ia = outcome(before, after)
        pred = (sim_none if ctx.get("identity") else SIMS[name])(before, dict(ctx, after=after, path=path))
        fp, ip = outcome(before, pred.items())
        bi = {x.tup: x for x in instrs(before)}
        good = True
        for t, f in fa.items():
            tot_i += 1
            if fp[t] == f:
                ok_i += 1
            else:
                good = False
                x = bi[t]
                k = "%s -> %s, predicted %s" % (x.op, f, fp[t])
                miss[k] += 1
                if len(examples[k]) < 4:
                    examples[k].append((os.path.basename(path), x.text, pred.why.get(t, "")))
        for k in set(ia) | set(ip):
            A, P = ia.get(k, ()), ip.get(k, ())
            tot_n += len(A)
            c = Counter(A) & Counter(P)
            ok_n += sum(c.values()) if A == P else 0
            if A != P:
                good = False
                kk = "insert %s, predicted %s" % (" ".join(A) or "-", " ".join(P) or "-")
                miss[kk] += 1
                if len(examples[kk]) < 4:
                    examples[kk].append((os.path.basename(path), bi[k].text if k in bi else k, ""))
        tot_f += 1
        ok_f += good
    return dict(funcs=(ok_f, tot_f), instrs=(ok_i, tot_i), inserts=(ok_n, tot_n), miss=miss, examples=examples)


def main(argv):
    verbose = "-v" in argv
    names = [n for n, _, _ in INTERVALS if n in SIMS]
    dirs = []
    ctx = {"identity": "--identity" in argv}
    i = 0
    while i < len(argv):
        if argv[i] == "--interval":
            names = argv[i + 1].split(",")
            i += 1
        elif not argv[i].startswith("-"):
            dirs.append(argv[i])
        i += 1
    if not dirs:
        dirs = [os.path.join(ROOT, "work/c2model/layall40"), os.path.join(ROOT, "work/c2model/layallh40")]
    for name, a, b in INTERVALS:
        if name not in names:
            continue
        for d in dirs:
            files = sorted(glob.glob(os.path.join(d, "*.txt")))
            r = run(files, name, a, b, verbose, ctx)
            print("%-7s %-12s functions exact %d of %d; earlier instructions %d of %d; insertions %d of %d"
                  % (name, os.path.basename(d.rstrip("/")), *r["funcs"], *r["instrs"], *r["inserts"]))
            if verbose:
                for k, c in r["miss"].most_common(40):
                    print("   %5d  %s" % (c, k))
                    for f, t, w in r["examples"][k][:2]:
                        print("          %s: %s %s" % (f, t[:150], ("[" + w + "]") if w else ""))


if __name__ == "__main__":
    if {"-h", "--help"} & set(sys.argv[1:]):
        sys.exit(print(__doc__.strip()))
    main(sys.argv[1:])
