#!/usr/bin/env python3
"""neartriage: which kind of difference keeps a near miss from matching, read from two listings (no compile).
Doc: docs/c2/neartriage.md. Design after LSC4's nearcause / ppc_diagnostics (PowerPC) and alliebyte's PR #2132 there
(a reversed compare with mirrored branches is operand order; an inverted branch is order); the code is c2scope's own.

usage: neartriage.py ORIG DRAFT [--func F] [--src SRC] [--json OUT] [-v] [-- FLAGS]
       neartriage.py --image EXE --va VA --size N [--cold VA:SIZE,..] DRAFT [--func F] [...]
       neartriage.py ORIG DRAFT --by-case [--image EXE] [...]          one row per switch case (big switch functions)
       neartriage.py batch DIR|MANIFEST.jsonl [--json OUT] [--rows] [-v]
       neartriage.py perturb ORIG.s KIND [--seed S] [-o OUT.s]       a synthetic near miss of a known class
       (any form: --c2 BUILD; x64 is --c2 17.00)

ORIG is the original function: an orig.s (`VA mnemonic operands` per line, capstone style, or `+0xOFF ...`) or
--image EXE --va VA --size N (read and disassembled here). DRAFT is our compile: the same orig.s form (my.s), a
/FAsc listing (.asm / .cod: code bytes needed), or a COFF object (.obj, x86 or x64; relocated fields are masked as in
a listing). --func picks the PROC / symbol, default the one named after ORIG's address, else the largest. ORIG may
be a listing's or object's function too (--func names it on both sides). The listing readers and bdiff's instruction keys are tsweep's (the ones bdiff, rdiff, regmap
and c2force score with), so what this calls a difference is what bdiff counts.

Every row gets one class: the first of these that applies, in the order a near miss is worked on (AGENTS.md
"Workflow for one function": instructions first, then registers, scratch, operand and issue order), and the
c2scope command to run next. The other classes found are listed after it with their counts.

  match          no difference bdiff counts
  structure      over 40% of the instructions on one side only: another statement, not a near miss
  calls          the call census differs (a call more, fewer, or through another dispatch form)   -> callform.py
  tail-merge     a tail copied on one side and jumped to on the other                            -> c2trace.py merges
  saved-set      only pushes / pops of callee-saved registers: one more or fewer saved register  -> icount, regs
  x87-fxch       only fxch on one side: the x87 operands come in the other order                 -> symkeys sites
  count          instructions on one side only (the mnemonics are listed)                       -> icount.py
  values         an immediate or a member displacement (not a frame slot) differs                -> lift.py
                   values/biased-pointer: every displacement off one pointer is off by the same N and the pointer
                   starts N bytes the other way: a loop pointer with another base     -> c2trace.py il (LoptStrengthReduce)
  frame-size     the frame's size (sub esp, N) differs                                           -> slotwant.py
  block-order    an inverted branch, blocks in another order, a jump to another place (by the aligned code around
                 the target, not by the instruction it lands on)                                 -> layout, merges
  motion         an instruction moved into another basic block (hoisted, sunk)                    -> c2trace.py il --diff
  issue-order    the same instructions inside one block in another order                         -> schedwant.py
  operand-order  a commutative pair, a compare reversed with its jcc mirrored, x87 fsub/fsubr, the two loads of a
                 commutative op, a SIB base and index                       -> symkeys sites / rwsweep cmp / addrwhy
  slots          frame displacements only (esp / ebp slots)                                      -> c2trace.py slots
  registers      the same instructions, other registers. Split by which registers trade places:
                   callee-saved (ebx esi edi ebp: Color)                     -> regmap, regs --why
                   scratch (eax ecx edx: RegAssign's picks)                  -> c2trace.py scratch --why
                   x87 (st(i) only)                                          -> rasim check --predict
                   mixed                                                     -> regmap, rasim want
  pad            only an alignment pad (npad) on one side                                        -> loopheads

Batch: DIR holds pairs NAME.orig.s + NAME.draft.{s,asm,cod,obj} or NAME/orig.s + NAME/draft.{s,asm,cod,obj}; a manifest
is JSONL rows {"name", "orig", "draft", "func"?, "src"?, "truth"?}. A row with "truth" (a class or a list of
classes it may be) is scored: the summary then prints the accuracy per true class and the confusions.
"""
import argparse, bisect, collections, json, os, random, re, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import seqmatch  # noqa: E402
import c2build  # noqa: E402
if __name__ == "__main__":
    c2build.no_trace()      # two listings are all this reads: no note about events the build has no hooks for
import tsweep   # noqa: E402  (imports c2build: --c2 BUILD is taken out of sys.argv here)

X64 = tsweep.X64

# ---- registers ----

_FAM32 = dict(a="eax ax al ah", c="ecx cx cl ch", d="edx dx dl dh", b="ebx bx bl bh", si="esi si sil",
              di="edi di dil", bp="ebp bp bpl", sp="esp sp spl")
FAMILY = {n: f for f, names in _FAM32.items() for n in names.split()}
for _f, _q in (("a", "rax"), ("c", "rcx"), ("d", "rdx"), ("b", "rbx"), ("si", "rsi"), ("di", "rdi"), ("bp", "rbp"),
               ("sp", "rsp")):
    FAMILY[_q] = _f
for _k in range(8, 16):
    for _s in ("", "d", "w", "b"):
        FAMILY["r%d%s" % (_k, _s)] = "r%d" % _k
_REG = r"r(?:[89]|1[0-5])[dwb]?|[re]?[abcd]x|[abcd][lh]|[re]?[sd]il?|[re]?[sb]pl?|st\(\d\)|[xy]mm\d+"
REGTOK = re.compile(r"\b(%s)(?![\w(])" % _REG)
REGFULL = re.compile(_REG)
SAVED = {"b", "si", "di", "bp"} | ({"r12", "r13", "r14", "r15"} if X64 else set())
SCRATCH = {"a", "c", "d"} | ({"r8", "r9", "r10", "r11"} if X64 else set())


def fam(r):
    if r.startswith(("st(", "xmm", "ymm")):
        return r
    return FAMILY.get(r, r)


def width(r):
    if r.startswith(("st(", "xmm", "ymm")):
        return r[:2]
    if re.fullmatch(r"[abcd][lh]|[sd]il|[sb]pl|r\d+b", r):
        return "8"
    if re.fullmatch(r"[abcd]x|[sd]i|[sb]p|r\d+w", r):
        return "16"
    if r.startswith("r") and not re.fullmatch(r"r\d+d", r):
        return "64"
    return "32"


# ---- instructions ----

JCC_INV = dict(je="jne", jne="je", jl="jge", jge="jl", jg="jle", jle="jg", jb="jae", jae="jb", ja="jbe", jbe="ja",
               js="jns", jns="js", jp="jnp", jnp="jp", jo="jno", jno="jo")
JCC_MIRROR = dict(jl="jg", jg="jl", jle="jge", jge="jle", jb="ja", ja="jb", jbe="jae", jae="jbe", je="je", jne="jne")
CC_INV = {a[1:]: b[1:] for a, b in JCC_INV.items()}
CC_MIRROR = {a[1:]: b[1:] for a, b in JCC_MIRROR.items()}
CC_WORDS = dict(l="<", le="<=", g=">", ge=">=", b="< unsigned", be="<= unsigned", a="> unsigned", ae=">= unsigned", e="==",
                ne="!=")
COMMUTATIVE = {"add", "and", "or", "xor", "imul", "test", "xchg", "addss", "addsd", "mulss", "mulsd", "addps", "mulps",
               "addpd", "mulpd", "fadd", "fmul", "faddp", "fmulp", "paddd", "pand", "por", "pxor", "andps", "orps",
               "xorps", "minss", "maxss", "minsd", "maxsd", "vaddss", "vaddsd", "vmulss", "vmulsd", "vminss", "vmaxss",
               "vminsd", "vmaxsd", "vaddps", "vmulps", "vaddpd", "vmulpd", "vpaddd", "vpand", "vpor", "vpxor",
               "vandps", "vorps", "vxorps"}
LOADS = {"mov", "movss", "movsd", "fld", "fild", "movzx", "movsx", "movaps", "movups", "movapd", "movupd", "movd",
         "movq", "vmovss", "vmovsd", "vmovaps", "vmovups", "vmovapd", "vmovupd", "vmovd", "vmovq", "vmovdqa", "vmovdqu"}
X87_REV = {"fsub": "fsubr", "fsubr": "fsub", "fsubp": "fsubrp", "fsubrp": "fsubp", "fdiv": "fdivr", "fdivr": "fdiv",
           "fdivp": "fdivrp", "fdivrp": "fdivp", "fisub": "fisubr", "fisubr": "fisub", "fidiv": "fidivr",
           "fidivr": "fidiv"}
CMPS = {"cmp", "test", "fcom", "fcomp", "fucom", "fucomp", "fcomi", "fcomip", "fucomi", "fucomip", "comiss", "comisd",
        "ucomiss", "ucomisd", "vcomiss", "vcomisd", "vucomiss", "vucomisd", "ficom", "ficomp", "fcompi", "fucompi"}
MEM = re.compile(r"^((?:\w+ ptr )?)((?:[cdefgs]s:)?)\[(.*)\]$")


class Op:
    """One operand of a bdiff key: kind r (register), m (memory), i (immediate), t (masked: A address, T call
    target, L jump target), o (other text)."""
    __slots__ = ("kind", "reg", "size", "regs", "disp", "text")

    def __init__(self, text):
        self.text, self.reg, self.size, self.regs, self.disp = text, None, "", (), ""
        m = MEM.match(text)
        if m:
            self.kind, self.size = "m", m.group(1) + m.group(2)
            regs, disp = [], ""
            for t in re.findall(r"[+-]?[^+-]+", m.group(3)):
                b = t.lstrip("+")
                if REGFULL.fullmatch(b.split("*")[0]):
                    regs.append(b)
                else:
                    disp += t
            self.regs, self.disp = tuple(regs), disp.lstrip("+")
        elif REGFULL.fullmatch(text):
            self.kind, self.reg = "r", text
        elif text in ("A", "T", "L"):
            self.kind = "t"
        elif re.fullmatch(r"-?(?:0x[0-9a-f]+|\d+)", text):
            self.kind = "i"
        else:
            self.kind = "o"


class Ins:
    __slots__ = ("key", "mn", "ops", "target", "va", "mid", "coarse", "omid", "block")

    def __init__(self, key, va):
        self.key, self.mn, self.va = key, key[0], va
        self.ops = [Op(o) for o in key[1:]]
        self.target = None          # index of the jump target on this side (None: none, or outside)


def is_jcc(mn):
    return mn in JCC_INV or mn in ("jecxz", "jcxz", "jrcxz", "loop")


def cond(mn):
    """(form, condition) of an instruction that reads the flags: ("j", "le"), ("cmov", "a"), ("set", "ne"); or None."""
    for form in ("cmov", "set", "j"):
        if mn.startswith(form) and mn[len(form):] in CC_INV:
            return form, mn[len(form):]
    return None


def same_form(a, b):
    """Two conditional instructions of one form (jcc, cmovcc, setcc), whatever their conditions."""
    return bool(cond(a) and cond(b) and cond(a)[0] == cond(b)[0])


def cond_diff(x, y):
    """How condition y differs from x when it is neither inverted nor mirrored, in the source's terms."""
    kind = "a type" if (x in ("l", "le", "g", "ge")) != (y in ("l", "le", "g", "ge")) else "another condition"
    if kind == "a type" and {x, y} & {"e", "ne", "s", "ns", "p", "np", "o", "no"}:
        kind = "another condition"
    words = "%s against %s" % (CC_WORDS.get(x, x), CC_WORDS.get(y, y))
    return "%s: %s" % (words, "signed / unsigned compare, a type" if kind == "a type" else kind)


def is_jump(mn):
    return mn == "jmp" or is_jcc(mn)


class Side(list):
    frame_reg = None                # ebp when the function sets up a frame pointer
    frame = None                    # its frame size (sub esp, N in the prologue), or None
    walked = False                  # a row of --by-case: its jmps are where the walk met code it had written
    listing = False                 # a /FAsc listing (may end in EH funclets the original's range lacks)


def is_table_jump(S):
    """Side S has a jump through a table (x64: through a register that an address was just added to)."""
    return any(x.mn == "jmp" and x.ops and (x.ops[0].kind == "m" and any("*4" in r for r in x.ops[0].regs) or
                                            X64 and x.ops[0].kind == "r" and k and S[k - 1].mn == "add")
               for k, x in enumerate(S))


def frame_info(ins):
    fr, size = None, None
    for k, x in enumerate(ins[:20]):
        if x.mn == "call" or is_jump(x.mn):
            break
        if x.mn == "mov" and len(x.ops) == 2 and x.ops[0].reg in ("ebp", "rbp") and x.ops[1].reg in ("esp", "rsp"):
            fr = x.ops[0].reg
        if x.mn == "lea" and len(x.ops) == 2 and x.ops[0].reg == "rbp" and x.ops[1].kind == "m" and \
                x.ops[1].regs[:1] == ("rsp",):
            fr = "rbp"                                  # x64: the frame pointer set inside the frame
        if x.mn == "sub" and len(x.ops) == 2 and x.ops[0].reg in ("esp", "rsp") and x.ops[1].kind == "i" and \
                size is None:
            size = x.ops[1].text
    return fr, size


def side(lst, va0=None, rng=None):
    """A Side (list of Ins) from a tsweep listing_instrs / orig_instrs result. lst.frame_reg: the frame register where
    the instructions are a part of a function without its prologue (--by-case)."""
    keys, at, tg = tsweep._bside(lst, va0, rng)
    byk = {k: va for va, k in sorted(at.items(), reverse=True)}
    out = Side(Ins(k, byk.get(i)) for i, k in enumerate(keys))
    for i, t in tg.items():
        if t in at:
            out[i].target = at[t]
    out.frame_reg, out.frame = frame_info(out)
    out.frame_reg = getattr(lst, "frame_reg", None) or out.frame_reg
    out.listing = bool(getattr(lst, "listing", False))
    out.walked = bool(getattr(lst, "walked", False))
    set_shapes(out, out.frame_reg)
    b = 0
    leaders = {x.target for x in out if x.target is not None}
    for i, x in enumerate(out):
        if i in leaders and i:
            b += 1
        x.block = b
        if is_jump(x.mn) or x.mn in ("ret", "retn"):
            b += 1
    return out


def set_shapes(S, fr):
    S.frame_reg = fr
    for x in S:
        x.mid, x.coarse = shapes(x, fr)


def is_frame(o, fr):
    return o.kind == "m" and bool(o.regs) and fam(o.regs[0].split("*")[0]) in ("sp",) + (("bp",) if fr else ())


def shapes(x, fr):
    """(mid, coarse): mid masks registers (by width), frame displacements, the jcc condition, x87 reversed forms and
    the order of a compare's / commutative op's operands; coarse also masks immediates and member displacements."""
    mn = x.mn
    if is_jcc(mn):
        mn = "jcc"
    elif cond(mn):
        mn = cond(mn)[0] + "cc"
    mn = {"fsubr": "fsub", "fsubrp": "fsubp", "fdivr": "fdiv", "fdivrp": "fdivp", "fisubr": "fisub",
          "fidivr": "fidiv"}.get(mn, mn)
    mid, coarse = [mn], [mn]
    for o in x.ops:
        if o.kind == "r":
            s = "esp" if fam(o.reg) == "sp" else "R" + width(o.reg)
            mid.append(s), coarse.append(s)
        elif o.kind == "m":
            regs = "+".join("R" + ("*" + r.split("*")[1] if "*" in r else "") if fam(r.split("*")[0]) != "sp"
                            else "esp" for r in o.regs)
            if is_frame(o, fr):
                mid.append(o.size + "[%s+S]" % regs)
                coarse.append(mid[-1])
            else:
                mid.append(o.size + "[%s%s]" % (regs, ("+" + o.disp) if o.disp else ""))
                coarse.append(o.size + "[%s+M]" % regs)
        elif o.kind == "i":
            mid.append(o.text), coarse.append("I")
        else:
            mid.append(o.text), coarse.append(o.text)
    x.omid = tuple(mid[1:])
    if x.mn in CMPS or x.mn in COMMUTATIVE:
        mid = mid[:1] + sorted(mid[1:])
        coarse = coarse[:1] + sorted(coarse[1:])
    if x.mn == "sub" and len(x.ops) == 2 and x.ops[0].kind == "r" and fam(x.ops[0].reg) == "sp":
        mid[2] = coarse[2] = "I"                    # the frame size: paired, then told apart
    return tuple(mid), tuple(coarse)


# ---- alignment ----

def loose(c):
    """A coarse shape with register widths and operand sizes masked (`and ecx, 7` / `and al, 7`: a type)."""
    return tuple(re.sub(r"\w+ ptr ", "", re.sub(r"R(?:8|16|32|64)\b", "R", x)) for x in c)


def align(A, B, coarse=False):
    """(pairs [(i, j)], missing [i: original only], extra [j: draft only]) over the mid shapes, replace runs paired by
    their coarse shapes (coarse: over the coarse shapes from the start). A trailing run of the draft past its last pair (EH funclets) is dropped, as bdiff does."""
    sa, sb = ([x.coarse if coarse else x.mid for x in S] for S in (A, B))
    na, nb = (collections.Counter(x.mid for x in S) for S in (A, B))

    def both_there(a, b):       # each shape as often on both sides: two instructions that moved, not one that changed
        return a.mid != b.mid and na[a.mid] == nb[a.mid] and na[b.mid] == nb[b.mid]
    pairs, miss, extra = [], [], []
    for op, i1, i2, j1, j2 in seqmatch.SequenceMatcher(None, sa, sb, autojunk=False).get_opcodes():
        if op == "equal":
            pairs += zip(range(i1, i2), range(j1, j2))
            continue
        ca, cb = [A[i].coarse for i in range(i1, i2)], [B[j].coarse for j in range(j1, j2)]
        for o2, a1, a2, b1, b2 in seqmatch.SequenceMatcher(None, ca, cb, autojunk=False).get_opcodes():
            if o2 == "equal":
                pairs += zip(range(i1 + a1, i1 + a2), range(j1 + b1, j1 + b2))
            elif o2 == "replace" and a2 - a1 == b2 - b1 and all(
                    loose(A[i1 + a1 + k].coarse[1:]) == loose(B[j1 + b1 + k].coarse[1:]) and
                    not both_there(A[i1 + a1 + k], B[j1 + b1 + k]) and (
                        A[i1 + a1 + k].mn == B[j1 + b1 + k].mn or
                        same_form(A[i1 + a1 + k].mn, B[j1 + b1 + k].mn) or
                        X87_REV.get(A[i1 + a1 + k].mn) == B[j1 + b1 + k].mn) for k in range(a2 - a1)):
                pairs += zip(range(i1 + a1, i1 + a2), range(j1 + b1, j1 + b2))
            else:
                miss += range(i1 + a1, i1 + a2)
                extra += range(j1 + b1, j1 + b2)
    if pairs and getattr(B, "listing", False):
        lastj = max(j for _, j in pairs)
        extra = [j for j in extra if j < lastj or len(B) - lastj > 0.5 * len(B)]
    return pairs, miss, extra


# ---- one aligned pair ----

def pair_diff(a, b, A, B, fr_a, fr_b):
    """[(tag, detail)] for one aligned pair: what differs between the two instructions."""
    if a.key == b.key:
        return []
    out = []
    if a.mn != b.mn:
        if same_form(a.mn, b.mn):
            (form, x), (_, y) = cond(a.mn), cond(b.mn)
            both = "%s/%s" % (a.mn, b.mn)
            out.append(("jcc-invert", both) if CC_INV[x] == y else ("jcc-mirror", both) if CC_MIRROR.get(x) == y else
                       ("value", "%s (%s)" % (both, cond_diff(x, y))))
            if form == "j":
                return out
        elif X87_REV.get(a.mn) == b.mn:
            return [("x87-reverse", "%s/%s" % (a.mn, b.mn))]
        else:
            return [("choice", "%s/%s" % (a.mn, b.mn))]
    oa, ob = a.ops, b.ops
    if len(oa) != len(ob):
        return [("choice", "%s operands" % a.mn)]
    if len(oa) == 2 and oa[0].text != oa[1].text and oa[0].text == ob[1].text and oa[1].text == ob[0].text:
        if oa[0].kind == "r" and oa[1].kind == "r":
            return [("reverse", (a.mn, oa[0].reg, oa[1].reg))]     # renamed or reversed: decided with the others
        return [("cmp-reverse" if a.mn in CMPS else "commute" if a.mn in COMMUTATIVE else "choice", a.mn)]
    if len(oa) == 2 and a.mn in CMPS and {oa[0].kind, oa[1].kind} == {"r", "m"} and \
            (oa[0].kind, oa[1].kind) == (ob[1].kind, ob[0].kind):
        out.append(("cmp-reverse", a.mn))           # reversed, with registers renamed as well
        oa, ob = oa, list(reversed(ob))
    for x, y in zip(oa, ob):
        if x.text == y.text:
            continue
        if x.kind == "r" and y.kind == "r":
            if width(x.reg) != width(y.reg) and not x.reg.startswith(("st", "xmm")):
                out.append(("value", "%s/%s (operand width: a type)" % (x.reg, y.reg)))
            elif fam(x.reg) != fam(y.reg) or x.reg != y.reg:
                out.append(("reg", (x.reg, y.reg)))
        elif x.kind == "m" and y.kind == "m":
            if x.regs != y.regs:
                xs, ys = [r.split("*") for r in x.regs], [r.split("*") for r in y.regs]
                if len(x.regs) == 2 and len(y.regs) == 2 and x.regs == tuple(reversed(y.regs)):
                    out.append(("sib", (a.mn,) + tuple(r.split("*")[0] for r in x.regs)))
                elif len(xs) == len(ys):
                    for p, q in zip(xs, ys):
                        if p[0] != q[0]:
                            out.append(("reg", (p[0], q[0])))
                        if p[1:] != q[1:]:
                            out.append(("value", "scale"))
                else:
                    out.append(("choice", "address form"))
            if x.disp != y.disp:
                if is_frame(x, fr_a) and is_frame(y, fr_b):
                    out.append(("slot", (x.disp, y.disp)))
                else:
                    out.append(("value", "%s/%s" % (x.disp or "0", y.disp or "0")))
            if x.size != y.size:
                out.append(("value", "operand size"))
        elif x.kind == "i" and y.kind == "i":
            if a.mn in ("sub", "add") and oa[0].kind == "r" and fam(oa[0].reg) == "sp":
                out.append(("frame", (x.text, y.text)))
            else:
                out.append(("value", "%s/%s" % (x.text, y.text)))
        else:
            out.append(("choice", "%s/%s" % (x.text, y.text)))
    return out


def load_swaps(pairs, A, B):
    """Indices into pairs of the load / op pairs whose two sources trade places: `mov r, X; add r, Y` against
    `mov r, Y; add r, X` (and fld / fadd, movss / addss, a compare's two loads): operand order, not two slots."""
    hit = {}
    for k in range(len(pairs) - 1):
        (i, j), (i2, j2) = pairs[k], pairs[k + 1]
        a, b, a2, b2 = A[i], B[j], A[i2], B[j2]
        if a.mn not in LOADS or a.mn != b.mn or a2.mn != b2.mn or i2 != i + 1 or j2 != j + 1:
            continue
        if a2.mn not in COMMUTATIVE and a2.mn not in CMPS:
            continue
        x, y = a.ops[-1:], a2.ops[-1:]
        xb, yb = b.ops[-1:], b2.ops[-1:]
        if not (x and y and xb and yb):
            continue
        if len(a.ops) == 2:     # `mov r, X; op r, Y`: the load's destination is the op's first operand
            if a.ops[0].kind != "r" or len(a2.ops) != 2 or a2.ops[0].text != a.ops[0].text or \
                    len(b.ops) != 2 or len(b2.ops) != 2 or b2.ops[0].text != b.ops[0].text:
                continue
        elif len(a.ops) != 1 or len(a2.ops) != 1:
            continue
        if x[0].text == yb[0].text and y[0].text == xb[0].text and x[0].text != y[0].text:
            hit[k] = hit[k + 1] = "cmp-loads" if a2.mn in CMPS else "commute-loads"
    return hit


# ---- addresses past tsweep's range ----

def far_addresses(A, B):
    """tsweep masks a number of an orig.s as an image address up to 0x4000000; an image with a larger .bss has
    addresses above that (M&B's globals reach 0x8f00000), which our side, relocated, has masked. A number in
    0x4000000 .. 0xfffffff that the other side never uses, where the other side has more masked fields under the same
    mnemonic, is masked here too."""
    def far(S):
        out = collections.defaultdict(list)         # number -> [(instruction, operand, memory operand?)]
        for k, x in enumerate(S):
            for q, o in enumerate(x.ops):
                v = signed(o.text if o.kind == "i" else o.disp if o.kind == "m" else "A")
                if v is not None and 0x4000000 <= v < 0x10000000:
                    out[v].append((k, q, o.kind == "m"))
        return out

    def masked(S):
        return collections.Counter(x.mn for x in S for o in x.ops if o.text == "A" or o.kind == "m" and
                                   o.disp.endswith("A"))
    fa, fb = far(A), far(B)
    for S, mine, other, T in ((A, fa, fb, B), (B, fb, fa, A)):
        for v, at in mine.items():
            if v in other:
                continue
            here, there = masked(S), masked(T)
            if any(there[S[k].mn] > here[S[k].mn] for k, _q, _m in at):
                for k, q, mem in at:
                    o = S[k].ops[q]
                    rekey(S, k, q, "A" if not mem else o.size + ("[%s+A]" % "+".join(o.regs) if o.regs else "[A]"))


# ---- a pointer that starts N bytes further along (biased) ----

_NO_WRITE = {"cmp", "test", "push", "call", "ret", "retn", "npad", "nop", "bt"}
CALL_KILLS = ("a", "c", "d") + (("r8", "r9", "r10", "r11") if X64 else ())


def signed(t):
    """An immediate or displacement of a bdiff key as a signed number; None when it is masked."""
    if t == "":
        return 0
    try:
        v = int(t, 0)
    except ValueError:
        return None
    return v - (1 << 32) if 0x80000000 <= v < 1 << 32 else v


def step_of(x):
    """(family, amount) of an instruction that moves a pointer by a constant (`add r, 32`, `inc r`, `lea r, [r+8]`)."""
    if not x.ops or x.ops[0].kind != "r":
        return None
    f = fam(x.ops[0].reg)
    if x.mn in ("inc", "dec") and len(x.ops) == 1:
        return f, 1 if x.mn == "inc" else -1
    if x.mn in ("add", "sub") and len(x.ops) == 2 and x.ops[1].kind == "i":
        return f, signed(x.ops[1].text) * (1 if x.mn == "add" else -1)
    if x.mn == "lea" and x.ops[1].regs == (x.ops[0].reg,) and signed(x.ops[1].disp) is not None:
        return f, signed(x.ops[1].disp)
    return None


def writes(x):
    """The register families an instruction gives a new value (a constant step is not one: step_of)."""
    if x.mn == "call":
        return CALL_KILLS
    if x.mn.startswith("rep") or re.fullmatch(r"(movs|stos|lods|scas|cmps)[bwd]", x.mn) and not x.ops:
        return ("si", "di", "c", "a")
    if x.mn in ("cdq", "cqo", "cwde") or x.mn in ("mul", "div", "idiv") or x.mn == "imul" and len(x.ops) == 1:
        return ("a", "d")
    if x.mn == "xchg":
        return tuple(fam(o.reg) for o in x.ops if o.kind == "r")
    if x.mn in _NO_WRITE or is_jump(x.mn) or not x.ops or x.ops[0].kind != "r":
        return ()
    return (fam(x.ops[0].reg),)


class Stretch:
    """A register from one definition to the next, in listing order: `at` the defining instruction (-1: the entry),
    `steps` [(index, amount)]."""
    __slots__ = ("fam", "at", "steps")

    def __init__(self, f, at):
        self.fam, self.at, self.steps = f, at, []

    def start(self, S, until):
        """(kind, offset) of the pointer at instruction `until`: kind says what it was made from (ptr: another
        register, sum: two of them, frame: a local's address, addr: a masked address, home: a reload from the frame,
        else the instruction), offset the constant added to that (None when masked)."""
        kind, off = "entry", 0
        if self.at >= 0:
            x = S[self.at]
            kind = x.mn
            if x.mn == "lea":
                o = x.ops[1]
                kind = "frame" if is_frame(o, S.frame_reg) else "ptr" if len(o.regs) == 1 and "*" not in o.regs[0] \
                    else "sum"
                off = signed(o.disp)
                if off is None:
                    kind = "addr"
            elif x.mn == "mov" and len(x.ops) == 2:
                o = x.ops[1]
                if o.kind == "r":
                    kind = "ptr"
                elif o.kind == "t" or o.kind == "i":
                    kind, off = "addr", None
                elif is_frame(o, S.frame_reg):
                    kind = "home"
            elif x.mn == "add":
                kind = "sum"
        if off is not None:
            off += sum(n for k, n in self.steps if k < until)
        return kind, off


def stretches(S):
    """(uses {(instruction, operand index): Stretch} of the memory operands with one unscaled base register that is
    not the frame's, regs {(instruction, operand index): Stretch} of the register operands read by cmp and mov,
    every Stretch)."""
    cur, uses, regs, every = {}, {}, {}, []

    def new(f, at):
        cur[f] = Stretch(f, at)
        every.append(cur[f])
        return cur[f]

    def get(f):
        return cur[f] if f in cur else new(f, -1)
    for k, x in enumerate(S):
        st = step_of(x)
        for q, o in enumerate(x.ops):
            if o.kind == "m" and not (x.mn == "lea" and st):
                base = [r for r in o.regs if "*" not in r]
                if len(base) == 1 and not is_frame(o, S.frame_reg) and signed(o.disp) is not None:
                    uses[(k, q)] = get(fam(base[0]))
            elif o.kind == "r" and (x.mn == "cmp" or x.mn == "mov" and q == 1):
                regs[(k, q)] = get(fam(o.reg))
        if st:
            get(st[0]).steps.append((k, st[1]))
        else:
            for f in writes(x):
                new(f, k)
    return uses, regs, every


def with_disp(o, n):
    """The text of memory operand o with displacement n."""
    return o.size + "[%s%s]" % ("+".join(o.regs), "%+d" % n if n else "")


def rekey(S, k, q, text, mn=None):
    x = S[k]
    key = list(x.key)
    key[q + 1] = text
    if mn:
        key[0] = mn
    y = Ins(tuple(key), x.va)
    y.target, y.block = x.target, x.block
    y.mid, y.coarse = shapes(y, S.frame_reg)
    S[k] = y


def unbias(A, B):
    """(B with every biased pointer's displacements and start rewritten to the original's, notes, absorbed A
    indices, absorbed B indices).

    A biased pointer: every displacement off one base register in one stretch (from its definition to the next)
    differs from the original's by the same N, and the pointer starts N bytes further along, so each access reaches the
    same address. The start must show it (`lea ebx, [esi+16]` for `lea ebp, [esi+8]`, an `add r, 8` more in front);
    where it cannot (a masked global's address, a local whose own frame offset may differ), a loop pointer (the same
    constant step on both sides) with two or more different displacements is enough. Displacements that differ while
    the pointer starts at the same place are a member offset, and stay one."""
    def disps(S):
        return collections.Counter(o.disp for x in S for o in x.ops if o.kind == "m" and not is_frame(o, S.frame_reg))
    if disps(A) == disps(B):
        return B, [], set(), set()
    (ua, ra, alla), (ub, rb, _allb) = stretches(A), stretches(B)
    pairs = []
    sm = seqmatch.SequenceMatcher(None, [x.coarse for x in A], [x.coarse for x in B], autojunk=False)
    for m in sm.get_matching_blocks():
        pairs += [(m.a + t, m.b + t) for t in range(m.size)]
    amap = dict(pairs)
    groups = {}
    for i, j in pairs:
        for q in range(len(A[i].ops)):
            sa, sb = ua.get((i, q)), ub.get((j, q))
            if sa and sb:
                groups.setdefault((id(sa), id(sb)), (sa, sb, []))[2].append((i, j, q))
    found, late = [], []

    def split(st, first):       # its steps in front of the first use (the start), and the loop's own after it
        return [k for k, _ in st.steps if k < first], sorted(n for k, n in st.steps if k >= first)
    for sa, sb, us in groups.values():
        ds = {signed(A[i].ops[q].disp) - signed(B[j].ops[q].disp) for i, j, q in us}
        if len(ds) != 1 or not any(ds):
            continue
        n = ds.pop()
        fa, fb = min(u[0] for u in us), min(u[1] for u in us)
        (prea, loopa), (preb, loopb) = split(sa, fa), split(sb, fb)
        if loopa != loopb:
            continue
        (ka, oa), (kb, ob) = sa.start(A, fa), sb.start(B, fb)
        seen = len({A[i].ops[q].disp for i, j, q in us})
        shown = ka == kb and oa is not None and ob is not None and ob - oa == n
        loop = bool(loopa) and seen > 1
        g = (sa, sb, us, n, prea, preb, loopa)
        if ka == kb and (shown and (ka != "frame" or loop or seen > 1) or ka in ("frame", "addr") and loop):
            found.append((g, shown))
        elif ka == kb and ka in ("home", "ptr"):
            late.append(g)
    # a biased pointer reloaded from its home, or copied: the same shift, no start of its own to see
    for g in late:
        sa, sb, n = g[0], g[1], g[3]
        x, y = A[sa.at], B[sb.at]
        for (h, _s) in list(found):
            same = (h[0].fam, h[1].fam) == ((sa.fam, sb.fam) if x.ops[1].kind == "m" else
                                            (fam(x.ops[1].regs[0]), fam(y.ops[1].regs[0])) if x.ops[1].regs and
                                            y.ops[1].regs else (fam(x.ops[1].reg or ""), fam(y.ops[1].reg or "")))
            if h[3] == n and same and sa.start(A, sa.at)[1] == sb.start(B, sb.at)[1]:
                found.append((g, None))
                break
    if not found:
        return B, [], set(), set()
    out = Side(B)
    out.frame_reg, out.frame, out.listing = B.frame_reg, B.frame, B.listing
    notes, gone_a, gone_b = [], set(), set()

    def same_start(sa, sb, prea, preb):
        """Rewrite the draft's start of the pointer to the original's."""
        x, y = (A[sa.at], out[sb.at]) if sa.at >= 0 and sb.at >= 0 else (None, None)
        if x and x.mn == y.mn == "lea" and signed(x.ops[1].disp) is not None and signed(y.ops[1].disp) is not None:
            rekey(out, sb.at, 1, with_disp(y.ops[1], signed(x.ops[1].disp)))
        elif x and x.mn == "mov" and y.mn == "lea" and x.ops[1].kind == "r":
            rekey(out, sb.at, 1, y.ops[1].regs[0], "mov")
        elif x and x.mn == "lea" and y.mn == "mov" and y.ops[1].kind == "r":
            rekey(out, sb.at, 1, "[%s%+d]" % (y.ops[1].reg, signed(x.ops[1].disp)), "lea")
        rest = set(preb)
        for k in prea:
            j = amap.get(k)
            if j in rest:
                rest.discard(j)
                if len(A[k].ops) == len(out[j].ops) == 2 and out[j].ops[1].kind == "i":
                    rekey(out, j, 1, A[k].ops[1].text)
            else:
                gone_a.add(k)
        gone_b.update(rest)
    for (sa, sb, us, n, prea, preb, loop), shown in found:
        for i, j, q in us:
            rekey(out, j, q, with_disp(out[j].ops[q], signed(A[i].ops[q].disp)))
        if shown is not None:
            same_start(sa, sb, prea, preb)
        reg = [next(o for o in S[k].ops[q].regs if "*" not in o) for S, k, q in ((A, us[0][0], us[0][2]),
                                                                                 (B, us[0][1], us[0][2]))]
        if not loop:                # a loop pointer reloaded from its home before the step
            loop = [m for st in alla if st.fam == sa.fam and st.at > sa.at and st.steps and
                    st.start(A, st.at)[0] == "home" for _k, m in st.steps][:1]
        ex = list(dict.fromkeys("%s/%s" % (A[i].ops[q].disp or "0", B[j].ops[q].disp or "0") for i, j, q in us))
        notes.append((len(us), "biased pointer: %s in the original, %s in the draft, starts %d byte(s) further %s in the "
                               "draft; every displacement off it shifts with it (%s)%s%s" % (
                                   reg[0], reg[1], abs(n), "along" if n > 0 else "back", ", ".join(ex[:4]),
                                   "; a loop pointer, step %d" % loop[0] if loop else "",
                                   "" if shown is not False else "; its start is masked or a frame slot: not compared")))
    # the loop's end pointer moves with it: `cmp ebx, edi` where edi was made the same N bytes further along
    byid = {(id(g[0]), id(g[1])): g[3] for g, _s in found}
    for i, j in pairs:
        if A[i].mn != "cmp" or not all((k, q) in r for k, r in ((i, ra), (j, rb)) for q in (0, 1)):
            continue
        for q in (0, 1):
            n = byid.get((id(ra[(i, q)]), id(rb[(j, q)])))
            sa, sb = ra[(i, 1 - q)], rb[(j, 1 - q)]
            (ka, oa), (kb, ob) = sa.start(A, i), sb.start(B, j)
            if n and ka == kb and oa is not None and ob is not None and ob - oa == n:
                same_start(sa, sb, [k for k, _ in sa.steps if k < i], [k for k, _ in sb.steps if k < j])
    return out, notes, gone_a, gone_b


# ---- the census and the extra / missing instructions ----

def call_form(x):
    if not x.ops:
        return "call"
    o = x.ops[0]
    if o.kind == "t":
        return "direct" if o.text == "T" else "[global]"
    if o.kind == "r":
        return "call reg"
    if o.kind == "m":
        if not o.regs:
            return "[global]"
        return "[reg+%s]" % (o.disp or "0")
    return "other"


def census(S, skip=()):
    return collections.Counter(call_form(x) for k, x in enumerate(S) if x.mn == "call" and k not in skip)


def dup_tail(S, idx):
    """The indices of idx that are a copy of a tail found elsewhere on side S: a run of 2+ instructions ending in
    ret / jmp whose mid shapes occur again at another place of S (one side copied the tail, the other jumps to it)."""
    out = set()
    idx = sorted(idx)
    runs, cur = [], []
    for k in idx:
        if cur and k != cur[-1] + 1:
            runs.append(cur)
            cur = []
        cur.append(k)
    if cur:
        runs.append(cur)
    mids = [x.mid for x in S]
    for r in runs:
        # the tail part of the run: from some start to its last ret / jmp
        ends = [k for k in r if S[k].mn in ("ret", "retn", "jmp")]
        if not ends:
            continue
        e = ends[-1]
        for s in r:
            if e - s + 1 < 2:
                break
            seq = mids[s:e + 1]
            n = len(seq)
            if any(mids[p:p + n] == seq for p in range(len(mids) - n + 1) if not s <= p <= e):
                out.update(range(s, e + 1))
                break
    return out


# ---- the verdict ----

ORDER = ["structure", "calls", "tail-merge", "saved-set", "x87-fxch", "count", "values", "frame-size",
         "block-order", "motion", "issue-order", "operand-order", "slots", "registers", "pad"]


def classify(A, B):
    """{'class', 'sub', 'components': {class: count}, 'detail': [...], 'regs': ..., 'n': (len A, len B)}."""
    res = dict(n=[len(A), len(B)], components={}, detail=[], sub=None)
    if [x.key for x in A] == [x.key for x in B] and [x.target for x in A] == [x.target for x in B]:
        res["class"] = "match"
        return res
    B, biased, gone_a, gone_b = unbias(A, B)
    pairs, miss, extra = align(A, B)
    if miss and collections.Counter(A[i].mid for i in miss) != collections.Counter(B[j].mid for j in extra) and \
            collections.Counter(A[i].coarse for i in miss) == collections.Counter(B[j].coarse for j in extra):
        # nothing is on one side only: `[r], [r+4]` against `[r+4], [r+8]` paired its `[r+4]`s and left the ends over.
        # Aligned without the displacements, when that leaves nothing but moved instructions
        p2, m2, e2 = align(A, B, coarse=True)
        if collections.Counter(A[i].mid for i in m2) == collections.Counter(B[j].mid for j in e2):
            pairs, miss, extra = p2, m2, e2
    comp, det = collections.Counter(), collections.defaultdict(list)
    # `mov r, X; add r, Y` here and `mov r, Y; add r, X` there with X and Y of different shapes (a register and a
    # memory operand): the two loads of a commutative op, unmatched by shape
    loadswap = 0
    ms, es = set(miss), set(extra)
    for i in sorted(miss):
        if i + 1 not in ms or A[i].mn not in LOADS or not (A[i + 1].mn in COMMUTATIVE or A[i + 1].mn in CMPS):
            continue
        a, a2 = A[i], A[i + 1]
        if len(a.omid) == 2 and (len(a2.omid) != 2 or a2.omid[0] != a.omid[0]):
            continue
        for j in sorted(es):
            if j + 1 in es and B[j].mn == a.mn and B[j + 1].mn == a2.mn and B[j].omid[-1:] == a2.omid[-1:] and \
                    B[j + 1].omid[-1:] == a.omid[-1:] and a.omid[-1:] != a2.omid[-1:]:
                ms -= {i, i + 1}
                es -= {j, j + 1}
                loadswap += 2
                break
    if loadswap:
        miss, extra = sorted(ms), sorted(es)
    # moved: the same mid shape extra on one side and missing on the other
    left = collections.defaultdict(list)
    for i in miss:
        left[A[i].mid].append(i)
    moved, rest_extra = [], []
    for j in extra:
        if left[B[j].mid]:
            moved.append((left[B[j].mid].pop(0), j))
        else:
            rest_extra.append(j)
    rest_miss = sorted(i for v in left.values() for i in v if i not in gone_a)
    rest_extra = [j for j in rest_extra if j not in gone_b]
    unmatched = len(rest_miss) + len(rest_extra)
    big = max(len(A), len(B), 1)
    small = min(len(A), len(B))
    if unmatched > 0.4 * big or len(pairs) < 0.5 * small:
        res.update({"class": "structure"})
        if unmatched > 0.4 * big:
            res["detail"].append("%d instructions on one side only, %.0f%% of the longer side's %d (over 40%%; original %d, "
                                 "draft %d)" % (unmatched, 100.0 * unmatched / big, big, len(A), len(B)))
        else:
            res["detail"].append(
                "only %d instructions paired in order, %.0f%% of the shorter side's %d (under half; original %d, draft %d): "
                "%d stand elsewhere on the other side, %d are on one side only. Blocks in another order do this too%s" % (
                    len(pairs), 100.0 * len(pairs) / small, small, len(A), len(B), len(moved), unmatched,
                    ": --by-case compares a switch case by case" if any(is_table_jump(S) for S in (A, B)) else ""))
        res["components"] = {"structure": unmatched}
        return res
    for n, text in biased:
        comp["values"] += n
        det["values"].append(text)
    bias_n = comp["values"]
    # where the code around a jump target lies: the number of aligned pairs in front of it. The same count on both
    # sides is the same place, whatever instruction comes first there (issued first in its block, or moved across)
    pi, pj = sorted(p[0] for p in pairs), sorted(p[1] for p in pairs)

    def same_place(ta, tb):
        return bisect.bisect_left(pi, ta) == bisect.bisect_left(pj, tb)
    # instruction count: what the extra / missing instructions are
    if rest_miss or rest_extra:
        tm_a, tm_b = dup_tail(A, rest_miss), dup_tail(B, rest_extra)
        lone_a = [i for i in rest_miss if i not in tm_a]
        lone_b = [j for j in rest_extra if j not in tm_b]
        if tm_a or tm_b:
            # the other side's jmp to the shared tail
            jm_a = [i for i in lone_a if A[i].mn == "jmp"]
            jm_b = [j for j in lone_b if B[j].mn == "jmp"]
            comp["tail-merge"] += len(tm_a) + len(tm_b)
            det["tail-merge"].append("a tail of %d instruction(s) copied in the %s" % (
                len(tm_a) or len(tm_b), "original" if tm_a else "draft"))
            lone_a = [i for i in lone_a if i not in jm_a[:1]]
            lone_b = [j for j in lone_b if j not in jm_b[:1]]
        ca, cb = census(A, set(tm_a)), census(B, set(tm_b))
        if ca != cb:
            d = {f: cb[f] - ca[f] for f in sorted(set(ca) | set(cb)) if ca[f] != cb[f]}
            comp["calls"] += sum(abs(v) for v in d.values())
            det["calls"].append("call forms (draft minus original): " +
                                ", ".join("%s %+d" % kv for kv in d.items()))
        if A.walked and B.walked:
            met = [[k for k in lone if S[k].mn == "jmp" and S[k].ops and S[k].ops[0].kind == "t"]
                   for S, lone in ((A, lone_a), (B, lone_b))]
            if met[0] or met[1]:
                comp["block-order"] += len(met[0]) + len(met[1])
                det["block-order"].append("code reached from two places in another order: %d / %d" % tuple(map(len, met)))
                lone_a, lone_b = [k for k in lone_a if k not in met[0]], [k for k in lone_b if k not in met[1]]
        mm = collections.Counter(A[i].mn for i in lone_a)
        me = collections.Counter(B[j].mn for j in lone_b)
        allm = set(mm) | set(me)
        if allm:
            def saved_pp(S, idx):
                return all(S[k].mn in ("push", "pop") and S[k].ops and S[k].ops[0].kind == "r" and
                           fam(S[k].ops[0].reg) in SAVED for k in idx)
            if allm == {"npad"}:
                comp["pad"] += sum(mm.values()) + sum(me.values())
                det["pad"].append("alignment pad: original %d, draft %d" % (mm["npad"], me["npad"]))
            elif allm == {"fxch"}:
                comp["x87-fxch"] += sum(mm.values()) + sum(me.values())
                det["x87-fxch"].append("fxch: original %d, draft %d" % (mm["fxch"], me["fxch"]))
            elif saved_pp(A, lone_a) and saved_pp(B, lone_b):
                comp["saved-set"] += len(lone_a) + len(lone_b)
                regs = sorted({A[k].ops[0].reg for k in lone_a} | {B[k].ops[0].reg for k in lone_b})
                det["saved-set"].append("push/pop of %s on one side only" % ", ".join(regs))
            else:
                npad = mm.pop("npad", 0) + me.pop("npad", 0)
                if npad:
                    comp["pad"] += npad
                comp["count"] += sum(mm.values()) + sum(me.values())
                det["count"].append("original only: %s; draft only: %s" % (
                    " ".join("%s%s" % (m, "" if n == 1 else "x%d" % n) for m, n in sorted(mm.items())) or "-",
                    " ".join("%s%s" % (m, "" if n == 1 else "x%d" % n) for m, n in sorted(me.items())) or "-"))
    # moved instructions: inside their block, or across a block boundary
    if moved:
        sp = sorted(pairs, key=lambda p: p[1])
        js = [j for _, j in sp]
        for i, j in moved:
            k = bisect.bisect_left(js, j)
            near = [sp[q][0] for q in (k - 1, k) if 0 <= q < len(sp)]
            # the alignment may keep the instruction and call the branch moved (`mov ecx, edi; jne` against `jne; mov
            # ecx, edi`): a jcc to the same place that only crossed one or two plain instructions stayed, they moved
            over = [p for p in pairs if (p[0] < i) != (p[1] < j)]
            if is_jcc(A[i].mn) and A[i].mn == B[j].mn and 0 < len(over) <= 2 and None not in (
                    A[i].target, B[j].target) and same_place(A[i].target, B[j].target) and not any(
                    is_jump(A[p[0]].mn) or A[p[0]].mn in ("ret", "retn", "call", "cmp", "test") for p in over):
                comp["motion"] += len(over)
                det["motion"] += ["%s %s" % (A[p[0]].mn, ", ".join(o.text for o in A[p[0]].ops)) for p in over]
            elif is_jump(A[i].mn) or A[i].mn in ("ret", "retn"):
                comp["block-order"] += 1
                det["block-order"].append("%s moved" % A[i].mn)
            elif any(A[n].block == A[i].block for n in near):
                comp["issue-order"] += 1
                if len(det["issue-order"]) < 4:
                    det["issue-order"].append("%s %s" % (A[i].mn, ", ".join(o.text for o in A[i].ops)))
            else:
                comp["motion"] += 1
                if len(det["motion"]) < 4:
                    det["motion"].append("%s %s" % (A[i].mn, ", ".join(o.text for o in A[i].ops)))
    if loadswap:
        comp["operand-order"] += loadswap
        det["operand-order"].append("commute-loads: a register and a memory operand loaded the other way round")
    # the aligned pairs
    swaps = load_swaps(pairs, A, B)
    subs = collections.Counter()
    tags = [pair_diff(A[i], B[j], A, B, A.frame_reg, B.frame_reg) for i, j in pairs]
    # aligned pairs that only look different: two instructions of one shape exchanged inside a block (`mov [esp+8],
    # eax; mov [esp+12], ecx` issued the other way round) pair up position by position; their exact keys are the
    # same multiset on both sides
    cross = collections.defaultdict(list)
    vpairs = []
    allsubs = collections.Counter(d for tg in tags for t, d in tg if t == "reg")
    k = 0
    while k < len(pairs):
        if not tags[k]:
            k += 1
            continue
        e = k
        while e + 1 < len(pairs) and tags[e + 1] and A[pairs[e + 1][0]].block == A[pairs[k][0]].block and \
                pairs[e + 1][0] == pairs[e][0] + 1 and pairs[e + 1][1] == pairs[e][1] + 1 and e + 1 - k < 8:
            e += 1
        for s0 in range(k, e):
            for s1 in range(e, s0, -1):
                ka = sorted(A[pairs[q][0]].key for q in range(s0, s1 + 1))
                kb = sorted(B[pairs[q][1]].key for q in range(s0, s1 + 1))
                own = collections.Counter(d for q in range(s0, s1 + 1) for t, d in tags[q] if t == "reg")
                plain = all(t == "reg" for q in range(s0, s1 + 1) for t, _ in tags[q])
                if plain and own and all(allsubs[d] > own[d] for d in own):
                    continue                # the registers of two values exchanged, as elsewhere: a rename
                if ka == kb and not any(is_jump(A[pairs[q][0]].mn) for q in range(s0, s1 + 1)):
                    for q in range(s0, s1 + 1):
                        tags[q] = [("moved", None)] if A[pairs[q][0]].key != B[pairs[q][1]].key else []
                    break
        k = e + 1
    for k in range(len(pairs)):
        for t, d in tags[k]:
            if t == "reg":
                subs[d] += 1
    # two loads that trade places only through registers other instructions rename the same way (`movss xmm0, [ebx];
    # comiss xmm0, [edi]` against [edi] / [ebx] when ebx and edi trade values) are a rename, not operand order
    for k in sorted(swaps):
        own = collections.Counter(d for t, d in tags[k] if t == "reg")
        if own and all(subs[d] > own[d] for d in own):
            swaps.pop(k)
    # two register operands the other way round: a reversed operand order, or the two values' registers exchanged
    # (`cmp esi, edi` against `cmp edi, esi` when esi and edi trade values). Reversed when the jcc after the compare is
    # mirrored, or when no other instruction renames the two registers into each other
    def renamed_before(k, x, y):
        return any(dd in ((x, y), (y, x)) for kk in range(max(0, k - 12), k) for tt, dd in tags[kk] if tt == "reg")
    for k in sorted(swaps):     # two register sources: reversed unless the two were renamed where they were made
        if k in swaps and swaps[k] and A[pairs[k][0]].ops[-1].kind == "r" and \
                A[pairs[k + 1 if k + 1 < len(pairs) else k][0]].ops[-1].kind == "r":
            x, y = A[pairs[k][0]].ops[-1].reg, A[pairs[k + 1][0]].ops[-1].reg
            if renamed_before(k, x, y):
                swaps.pop(k, None)
                swaps.pop(k + 1, None)
    def readers(k):
        """The pairs behind compare k that read its flags: conditional instructions up to the next compare."""
        for kk in range(k + 1, min(k + 9, len(pairs))):
            if A[pairs[kk][0]].mn in CMPS:
                return
            if cond(A[pairs[kk][0]].mn):
                yield kk

    def compare_of(k):
        """The pair of the compare whose flags pair k reads, or None."""
        return next((kk for kk in range(k - 1, max(-1, k - 9), -1) if A[pairs[kk][0]].mn in CMPS), None)
    for k in range(len(pairs)):
        for q, (t, d) in enumerate(tags[k]):
            if t == "sib":
                if renamed_before(k, d[1], d[2]) or renamed_before(len(pairs), d[1], d[2]) and \
                        subs[(d[1], d[2])] + subs[(d[2], d[1])] >= 4:
                    tags[k][q] = ("reg", (d[1], d[2]))
                    tags[k].append(("reg", (d[2], d[1])))
                    subs[(d[1], d[2])] += 1
                    subs[(d[2], d[1])] += 1
                else:
                    tags[k][q] = ("sib", d[0])
                continue
            if t != "reverse":
                continue
            mn, x, y = d
            nxt = [tt for kk in readers(k) for tt, _ in tags[kk]]
            if mn in CMPS and "jcc-mirror" in nxt:
                tags[k][q] = ("cmp-reverse", mn)
            elif (mn in CMPS or mn in COMMUTATIVE) and not renamed_before(k, x, y):
                # renamed values were renamed where they were made, before the compare / op: none of the
                # dozen instructions before it reads x as y or y as x
                tags[k][q] = ("cmp-reverse" if mn in CMPS else "commute", mn)
            else:
                tags[k][q] = ("reg", (x, y))
                tags[k].append(("reg", (y, x)))
                subs[(x, y)] += 1
                subs[(y, x)] += 1
    for k in range(len(pairs)):
        for q, (t, d) in enumerate(tags[k]):
            if t == "jcc-mirror":
                c = compare_of(k)
                prev = [tt for tt, _ in tags[c]] if c is not None else []
                if not ("cmp-reverse" in prev or c is not None and "cmp-loads" in (swaps.get(c), swaps.get(c - 1))):
                    tags[k][q] = ("jcc-other", d)
    inverted = []
    for k, (i, j) in enumerate(pairs):
        a, b = A[i], B[j]
        if k in swaps:
            comp["operand-order"] += 1
            det["operand-order"].append("%s: the two operands loaded the other way round" % swaps[k])
            continue
        for t, d in tags[k]:
            if t == "reg":
                pass
            elif t == "moved":
                comp["issue-order"] += 1
                if len(det["issue-order"]) < 4:
                    det["issue-order"].append("%s %s" % (a.mn, ", ".join(o.text for o in a.ops)))
            elif t == "slot":
                cross["slots"].append(tuple(d))
                comp["slots"] += 1
                if len(det["slots"]) < 4:
                    det["slots"].append("%s -> %s" % d)
            elif t == "frame":
                comp["frame-size"] += 1
                det["frame-size"].append("%s -> %s" % d)
            elif t == "value":
                cross["values"].append(tuple(d.split()[0].split("/")))
                if len(cross["values"][-1]) == 2:
                    vpairs.append((k,) + cross["values"][-1])
                comp["values"] += 1
                if len(det["values"]) < 4:
                    det["values"].append("%s %s" % (a.mn, d))
            elif t == "choice":
                comp["count"] += 1
                det["count"].append("instruction choice %s" % d)
            elif t in ("commute", "cmp-reverse", "sib", "x87-reverse"):
                comp["operand-order"] += 1
                det["operand-order"].append("%s %s" % (t, d))
            elif t == "jcc-invert":
                comp["block-order"] += 1
                det["block-order"].append("inverted %s %s" % ("branch" if a.mn[0] == "j" else "condition", d))
                inverted.append((a.mn, b.mn, i))
            elif t == "jcc-mirror":
                comp["operand-order"] += 1
                det["operand-order"].append("compare reversed, %s mirrored %s" % (
                    "jcc" if a.mn[0] == "j" else "condition", d))
            elif t == "jcc-other" and a.mn[0] != "j":
                comp["values"] += 1
                det["values"].append("%s (%s, no compare reversed)" % (d, cond_diff(cond(a.mn)[1], cond(b.mn)[1])))
            elif t == "jcc-other":
                comp["block-order"] += 1
                det["block-order"].append("mirrored branch %s with no compare reversed before it" % d)
        if a.target is not None and b.target is not None and a.mn == b.mn and not same_place(a.target, b.target):
            comp["block-order"] += 1
            det["block-order"].append("%s to another place" % a.mn)
    # two aligned pairs of one block whose values cross (here [ecx+0x10] then [ecx+0x14], there the other way): the
    # operands of a commutative op (fld a; fmul b against fld b; fmul a) or two instructions issued the other way round
    if vpairs and not any("inverted" in x for x in det.get("block-order", [])):
        byv = collections.defaultdict(list)
        for k, u, v in vpairs:
            byv[(u, v)].append(k)
        done = set()
        for k, u, v in vpairs:
            if k in done:
                continue
            mate = next((q for q in byv.get((v, u), []) if q not in done and q != k and
                         A[pairs[q][0]].block == A[pairs[k][0]].block), None)
            if mate is None:
                continue
            done.update((k, mate))
            arith = {A[pairs[q][0]].mn for q in (k, mate)} & COMMUTATIVE
            c = "operand-order" if arith or {A[pairs[q][0]].mn for q in (k, mate)} & {"fld", "fild"} else "issue-order"
            comp["values"] -= 2
            comp[c] += 2
            det[c].append("%s / %s exchanged (%s)" % (u, v, "commute-loads" if c == "operand-order" else "moved"))
        if comp.get("values", 0) <= 0:
            comp.pop("values", None)
            det.pop("values", None)
    # a frame size difference moves every slot above it: one cause
    if comp.get("frame-size") and comp.get("slots"):
        det["frame-size"].append("%d slot displacement(s) differ with it" % comp.pop("slots"))
        det.pop("slots", None)
    # an inverted branch reorders blocks: the moved instructions are its consequence, and so are aligned pairs
    # whose values cross (24/26 here, 26/24 there: two arms' instructions paired with each other)
    if comp.get("block-order") and any("inverted" in x for x in det["block-order"]):
        for c in ("values", "slots"):
            vs = collections.Counter(cross[c])
            if comp.get(c) and vs and all(vs[(q[1], q[0])] for q in vs if len(q) == 2):
                det["block-order"].append("%d %s pair(s) of the exchanged arms" % (comp.pop(c), c))
                det.pop(c, None)
        for c in ("issue-order", "motion"):
            if comp.get(c):
                det["block-order"].append("%d moved instruction(s) (%s) with it" % (comp.pop(c), c))
                det.pop(c, None)
    # an inverted branch (cmov, setcc) and nothing else: the arms were not exchanged, so the draft does the opposite
    # thing. That is a wrong condition in the source, not a block order. (Two registers traded around a cmov exchange
    # its arms; two arms of one shape, `push A; call T` both, may have been exchanged unseen: still a block order.)
    def arms_alike(S, k):
        def arm(q):
            return [S[x].mid for x in range(q, len(S)) if S[x].block == S[q].block and not is_jump(S[x].mn)] \
                if q is not None and q < len(S) else []
        return S[k].mn[0] == "j" and bool(arm(k + 1)) and arm(k + 1) == arm(S[k].target)
    if inverted and not any(arms_alike(A, i) for _x, _y, i in inverted) and not (moved or rest_miss or rest_extra or loadswap) and set(comp) == {"block-order"} and comp["block-order"] == len(inverted) and not (
            subs and any(x[0] != "j" for x, _y, _i in inverted)):
        comp["values"] = comp.pop("block-order")
        det["values"] = ["%s/%s (the opposite condition with the same blocks: %s against %s)" % (
            x, y, CC_WORDS.get(cond(x)[1], cond(x)[1]), CC_WORDS.get(cond(y)[1], cond(y)[1])) for x, y, _i in inverted[:4]]
        det.pop("block-order")
    # registers
    if subs:
        diff = [p for p in subs if fam(p[0]) != fam(p[1])]
        fd = {fam(r) for p in diff for r in p}
        if not diff:
            sub = "mixed"
        elif all(f.startswith("st(") for f in fd):
            sub = "x87"
        elif all(f.startswith("xmm") for f in fd):
            sub = "xmm"
        elif fd <= SAVED:
            sub = "callee-saved"
        elif fd <= SCRATCH:
            sub = "scratch"
        else:
            sub = "mixed"
        comp["registers"] += sum(subs.values())
        res["regs"] = sub
        res["reg_pairs"] = ["%s->%s x%d" % (p[0], p[1], n) for p, n in subs.most_common(6)]
        det["registers"].append("%s: %s" % (sub, ", ".join(res["reg_pairs"])))
    if not comp:
        comp["block-order"] += 1
        det["block-order"].append("only jump targets or encodings differ")
    res["components"] = {c: comp[c] for c in ORDER if comp.get(c)}
    cls = next(c for c in ORDER if comp.get(c))
    res["class"] = cls
    if cls == "registers":
        res["sub"] = res["regs"]
    elif cls == "operand-order":
        res["sub"] = operand_sub(det["operand-order"])
    elif cls == "values" and bias_n and comp["values"] == bias_n:
        res["sub"] = "biased-pointer"
    res["detail"] = ["%s: %s" % (c, "; ".join(det[c][:4])) for c in ORDER if comp.get(c) and det.get(c)]
    return res


def operand_sub(d):
    t = " ".join(d)
    if "sib" in t:
        return "sib"
    if "x87-reverse" in t or "fadd" in t or "fmul" in t:
        return "x87"
    if "cmp" in t or "jcc" in t:
        return "compare"
    return "commutative"


# ---- next step ----

def next_step(res, ctx):
    """The c2scope command line to run next for a verdict (AGENTS.md "Which tool for which symptom"), with `--c2 BUILD`
    after the tool's name on a build other than the default."""
    cmd = _next_step(res, ctx)
    import c2build
    if cmd and c2build.table() is not None:
        cmd = re.sub(r"(\.py(?: \w+)?)( )", r"\1 --c2 %s\2" % c2build.cli_name(), cmd, count=1)
    return cmd


def _next_step(res, ctx):
    S, F, O, FL = ctx.get("src") or "SRC", ctx.get("func") or "F", ctx.get("orig") or "orig.s", ctx.get("flags") or "FLAGS"
    D = ctx.get("draft") or "my.s"
    D = "my.s" if D.lower().endswith((".obj", ".o")) else D        # callform reads listings
    O = "orig.s" if O.lower().endswith((".obj", ".o")) else O
    u = "uv run tools/"
    cls, sub = res["class"], res.get("sub")
    import c2build
    ncolor_x86 = c2build.table() is not None and c2build.name().startswith("17.00") and not X64
    if X64:
        has_ncol = "ncol" in (c2build.get("hooks") or {})
        if has_ncol:
            x64 = {
                "registers": "%sc2ncol.py %s --func %s --why -- %s   (then ncolsim.py whatif)" % (u, S, F, FL),
                "operand-order": "%saddrwhy.py %s --func %s --asm-vs %s -- %s" % (u, S, F, O, FL),
                "issue-order": "%sc2sched17.py %s --func %s --ready -- %s" % (u, S, F, FL),
                "slots": "%sc2force.py %s --func %s --image EXE --va VA --size N -- %s   (slot lines: which element "
                         "goes where)" % (u, S, F, FL),
            }
            if cls in x64 and not (cls == "operand-order" and sub != "sib"):
                return x64[cls]
        else:
            partial_x64 = {
                "registers": "%sc2trace.py il %s --func %s --at @NColor@4,@Encode@4 -- %s   (c2ncol is not ported to "
                             "this build)" % (u, S, F, FL),
                "issue-order": "%sc2trace.py il %s --func %s --at @Schedule@8,@Encode@4 -- %s   (c2sched17 is not "
                               "ported to this build)" % (u, S, F, FL),
                "slots": "%sc2trace.py il %s --func %s --at @NColor@4,@Encode@4 -- %s   (c2slots is not ported to "
                         "this build)" % (u, S, F, FL),
                "frame-size": "%sc2trace.py il %s --func %s --at @NColor@4,@Encode@4 -- %s" % (u, S, F, FL),
                "tail-merge": "%sc2trace.py il %s --func %s --at @FgDoLateFlowOpts@8,@Encode@4 -- %s" % (u, S, F, FL),
                "block-order": "%sc2trace.py il %s --func %s --at @FgCodeMotion@4,@Encode@4 -- %s" % (u, S, F, FL),
                "operand-order": "%sc2trace.py il %s --func %s --at @Lower@4,@NColor@4 -- %s   (symkeys is not ported "
                                 "to this build)" % (u, S, F, FL),
                "motion": "%sc2trace.py il %s --func %s --diff @Lower@4,@Schedule@8 -- %s" % (u, S, F, FL),
                "saved-set": "%sicount.py %s --func %s --asm-vs %s -- %s" % (u, S, F, O, FL),
            }
            if cls in partial_x64:
                return partial_x64[cls]
    if ncolor_x86 and cls == "registers":      # cl 17.00 x86 runs NColor: regs / scratch / rasim do not apply
        return "%sc2ncol.py %s --func %s --why -- %s   (then ncolsim.py why / whatif)" % (u, S, F, FL)
    if cls == "values" and sub == "biased-pointer":
        # which access a loop pointer starts at follows the order the loop body reads the fields in (loopopt.md 4)
        fams = "swap,reread,subst,alias,unalias"
        if not any("a loop pointer" in d for d in res["detail"]):
            return "%srwsweep.py %s --func %s --asm-vs %s --families %s -- %s" % (u, S, F, O, fams, FL)
        return "%sc2trace.py il %s --func %s --at @LoptStrengthReduce@12,@LoptFindInductionVariables@4," \
               "@LoptEliminateInductionVariables@8 -- %s   (the loop's pointers before and after they are merged into " \
               "one: loopopt.md 4; then the order the body reads the fields in: rwsweep.py --families %s)" % (
                   u, S, F, FL, fams)
    hint = "   (a scratch register differs too: where a moved instruction needs it, the pick decided the order; start " \
           "with c2trace.py scratch --why)" if cls == "issue-order" and res.get("regs") == "scratch" else ""
    table = {
        "match": "",
        "structure": "%slift.py %s --func %s --asm-vs %s -- %s   (what the original computes; judge.py --listing "
                     "for equivalence)" % (u, S, F, O, FL),
        "calls": "%scallform.py %s %s --targets" % (u, O, D),
        "tail-merge": "%sc2trace.py merges %s --func %s --pairs -- %s   (then c2force --derive flow)" % (u, S, F, FL),
        "saved-set": "%sicount.py %s --func %s --asm-vs %s -- %s   (one saved register more or fewer: "
                     "c2trace.py regs)" % (u, S, F, O, FL),
        "x87-fxch": "%ssymkeys.py sites %s --func %s -- %s   (x87 operand order; icount's flags: line for "
                    "/fp:fast)" % (u, S, F, FL),
        "count": "%sicount.py %s --func %s --asm-vs %s -- %s" % (u, S, F, O, FL),
        "values": "%slift.py %s --func %s --asm-vs %s -- %s   (a constant, member offset or type: the "
                  "declaration)" % (u, S, F, O, FL),
        "frame-size": "%sslotwant.py %s --func %s --asm-vs %s -- %s" % (u, S, F, O, FL),
        "block-order": "%sc2trace.py merges %s --func %s -- %s   (layout.md; rwsweep --families cflow for an "
                       "inverted branch)" % (u, S, F, FL),
        "motion": "%sc2trace.py il %s --func %s --diff @Globregs@4,@Color@4 -- %s   (which pass moved it)"
                  % (u, S, F, FL),
        "issue-order": "%sschedwant.py %s --func %s --asm-vs %s -- %s" % (u, S, F, O, FL) + hint,
        "slots": "%sc2trace.py slots %s --func %s --orig %s -- %s" % (u, S, F, O, FL),
        "pad": "%sc2trace.py loopheads %s --func %s --orig %s -- %s" % (u, S, F, O, FL),
    }
    if cls == "operand-order":
        if sub == "sib":
            return "%saddrwhy.py %s --func %s --asm-vs %s -- %s" % (u, S, F, O, FL)
        if sub == "compare":
            return "%srwsweep.py %s --func %s --asm-vs %s --families cmp -- %s   (symkeys.py sites for the " \
                   "compare's key)" % (u, S, F, O, FL)
        return "%ssymkeys.py sites %s --func %s -- %s   (then symkeys.py levers)" % (u, S, F, FL)
    if cls == "registers":
        if sub == "scratch":
            return "%sc2trace.py scratch %s --func %s --why -- %s" % (u, S, F, FL)
        if sub == "x87":
            return "%sc2trace.py regs %s --func %s --export snap.json -- %s; then rasim check snap.json " \
                   "--predict" % (u, S, F, FL)
        return "%sc2trace.py regmap %s --func %s --asm-vs %s --all -- %s   (then rasim want; regs --why A,B for " \
               "two swapped callee-saved values)" % (u, S, F, O, FL)
    return table.get(cls, "")


# ---- reading ----

class Img:
    """A PE image: read(va, n) -> bytes."""

    def __init__(self, path):
        import pefile
        pe = pefile.PE(path, fast_load=True)
        import pemem
        self.mem, self.base = pemem.mapped(pe), pe.OPTIONAL_HEADER.ImageBase

    def read(self, v, n):
        return self.mem[max(0, v - self.base):max(0, v - self.base + n)]


def parse_cold(text):
    """[(va, size)] of `VA:SIZE[,VA:SIZE ..]`: where the original's cold parts lie."""
    out = []
    for x in (text or "").replace(",", " ").split():
        m = re.fullmatch(r"(?:0x)?([0-9a-fA-F]+):(0x[0-9a-fA-F]+|\d+)", x)
        if not m:
            raise SystemExit("neartriage: --cold wants VA:SIZE[,VA:SIZE ..], not %s" % x)
        out.append((int(m.group(1), 16), int(m.group(2), 0)))
    return out


def read_orig(path=None, image=None, va=None, size=None, func=None, cold=()):
    if image:
        import capstone, c2judge
        img = Img(image)
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64 if X64 else capstone.CS_MODE_32)
        text = c2judge.orig_listing(img, md, dict(va=va, size=size, cold=list(cold)), X64)
        fd, tmp = tempfile.mkstemp(suffix=".s")
        with os.fdopen(fd, "w") as f:
            f.write(text)
        try:
            return tsweep._orig_instrs(tmp)
        finally:
            os.unlink(tmp)
    return read_draft(path, func)[0]


PROC = re.compile(r"^(\S+)[ \t]+PROC\b", re.M)


def is_listing(path):
    with open(path, errors="replace") as f:
        head = f.read(1 << 16)
    return bool(PROC.search(head)) or path.endswith((".asm", ".cod"))


def named_after(names, va):
    """The function named after the original's address: FUN_<va> first (a class or a helper may carry it too)."""
    hit = [n for n in names if ("%08x" % va) in n.lower() or ("%x" % va) in n.lower()]
    return next((n for n in hit if re.search(r"FUN_0*%x(?![0-9a-f])" % va, n, re.I)), hit[0] if hit else None)


def pick_func(path, func, va=None):
    """The PROC to read: --func, else the one named after the original's address, else the largest."""
    if func:
        return func
    text = open(path, errors="replace").read()
    names = PROC.findall(text)
    names = [n for n in names if not re.search(r"\$\d*$|^__ehhandler|^__unwindfunclet", n)]
    if va:
        hit = named_after(names, va)
        if hit:
            return hit
    best, size = None, -1
    for n in names:
        i = text.index(n + " ") if (n + " ") in text else text.index(n)
        e = text.find("ENDP", i)
        if e - i > size:
            best, size = n, e - i
    return best


def read_obj(path, func=None, va=None):
    """(listing_instrs-like result, symbol) of one function of a COFF object: its bytes decoded with capstone, the
    fields under a relocation masked as they are in a /FAsc listing. Jump tables are left out (kept in
    `jt` / `bt`), and so is the fill after the last instruction. A split function's cold part (coff.Object.cold: another
    section) follows the hot part."""
    import capstone, coff
    from c2trace import anon_ns, func_pat
    ob = coff.Object(path)
    if ob.arch != ("x64" if X64 else "x86"):
        raise SystemExit("neartriage: %s is an %s object: pass --c2 of an %s build" % (path, ob.arch, ob.arch))
    names = [f[0] for f in ob.functions]
    if func:
        pat = anon_ns(func_pat(func))
        name = next((n for n in names if anon_ns(n) == pat), None) or next((n for n in names if pat in anon_ns(n)), None)
        if name is None:
            raise SystemExit("neartriage: no function %s in %s (it has: %s)" % (func, path, ", ".join(names[:8]) or "none"))
    elif not names:
        raise SystemExit("neartriage: %s defines no function" % path)
    else:
        name = va and named_after(names, va) or max(ob.functions, key=lambda f: f[3])[0]
    _n, si, start, size = next(f for f in ob.functions if f[0] == name)
    cold, warn = ob.cold(name)
    parts, base = [(si, start, start + size, 0)], (size + 15) & ~15     # (section, start, end, our address of its start)
    for cs, lo, hi in cold:
        parts.append((cs, lo, hi, base))
        base = (base + hi - lo + 15) & ~15

    def ours(ts, to):
        return next((b + to - lo for s, lo, hi, b in parts if s == ts and lo <= to < hi), None)
    rel, word = {}, set()                       # our address of each relocated field -> its target's, None outside
    for s, lo, hi, b in parts:
        for r in ob.sections[s]["relocs"]:
            if lo <= r[0] < hi:
                rel[b + r[0] - lo] = ours(*ob.target(s, r))
                if r[2] in ((3,) if X64 else (6,)):         # ADDR32NB / DIR32: what a table entry has
                    word.add(b + r[0] - lo)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64 if X64 else capstone.CS_MODE_32)
    md.detail = True
    out = tsweep.Instrs()
    out.decoded, out.addrs, out.relocs = [], [], True
    out.notes = ["%s: warning: %s" % (os.path.basename(path), w) for w in warn]
    heads, bytetabs = set(), set()              # code addresses jumped to; other tables' addresses
    for s, lo, hi, b in parts:
        code, at, end = ob.sections[s]["data"][lo:hi], b, b + hi - lo
        if b and out.cold is None:
            out.cold = len(out.decoded)
        while at < end:
            raw = code[at - b:at - b + 16]
            if at in word or at in bytetabs and at not in heads:
                # a table: entries, then a byte index table up to the next place the code jumps to (the cold part cl's
                # `counts` puts behind it), or to the end
                while at in word:
                    if rel[at] is not None:
                        out.jt[at] = rel[at]
                        heads.add(rel[at])
                    at += 4
                nxt = min([t for t in heads | word if at <= t < end] or [end])
                out.bt.update((q, code[q - b]) for q in range(at, nxt))
                at = nxt
                continue
            x = next(md.disasm(raw, at, 1), None)
            if raw[:1] == b"\xeb" and raw[2:6] == b"WL  " and at + 2 + raw[1] < end:
                n = 2 + raw[1]                  # an SDK region marker (`jmp` over "WL  " data): data, as in tsweep
                out.decoded.append(("db", code[at - b:at - b + n].hex(), False, False))
                out.addrs.append(at)
                at += n
                continue
            if x is None:                       # not an instruction (data the source put in the code)
                out.decoded.append(("db", raw[:1].hex(), False, False))
                out.addrs.append(at)
                at += 1
                continue
            ops, imm, mem = x.op_str, False, False
            if x.disp_size and at + x.disp_offset in rel:
                mem = True
                t = rel[at + x.disp_offset]
                if t is not None and t >= at:
                    out.tabref[len(out.decoded)] = t
                    if "*4" not in ops or not any(w >= t for w in word):    # (a dword table starts at its entries: one
                        bytetabs.add(t)                                     # indexed from 1 has its base before them)
            jump = x.mnemonic.startswith(("j", "loop"))
            if x.imm_size and at + x.imm_offset in rel:
                imm = True
                if jump:                        # into another part, or a tail jump: outside, not the next instruction
                    t = rel[at + x.imm_offset]
                    ops = "0xffffff0" if t is None else "0x%x" % t
            if jump and ops.startswith("0x"):
                heads.add(int(ops, 16))
            out.decoded.append((x.mnemonic, ops, imm, mem))
            out.addrs.append(at)
            at += x.size
    while out.decoded and out.decoded[-1][0] in ("int3", "nop"):
        out.decoded.pop(), out.addrs.pop()
    # a long pad is a `jmp` over the padding (cl's npad 5 and more): one pad, as tsweep reads it in an orig.s
    dec, pad = out.decoded, ("npad", ())
    for i in range(len(dec) - 1):
        x = tsweep._num(dec[i][1]) if dec[i][0] == "jmp" and dec[i][1].startswith("0x") else 0
        k = i + 1
        while k < len(dec) and out.addrs[k] < x and (tsweep._key(dec[k][:2]) == pad or dec[k][0] == "jmp"):
            k += 1
        if k > i + 1 and tsweep._key(dec[i + 1][:2]) == pad and k < len(dec) and out.addrs[k] == x:
            dec[i:k] = [("npad", "", False, False)] * (k - i)
    out.extend(d[:2] for d in dec)
    return out, name


def read_draft(path, func=None, va=None):
    import coff
    if coff.is_object(path):
        return read_obj(path, func, va)
    if is_listing(path):
        f = pick_func(path, func, va)
        lst = tsweep.listing_instrs(path, f)
        if getattr(lst, "decoded", None) is None:
            raise SystemExit("neartriage: %s has no code bytes (compile with /FAsc)" % path)
        for k, d in enumerate(lst.decoded):     # a tail jump: relocated, its bytes read as a jump to the next instruction
            if d[0] == "jmp" and re.fullmatch(r"(?:0x)?[0-9a-f]+", d[1]) and re.match(
                    r"(?!\$L|SHORT\b)[?@_A-Za-z$]", lst[k][1]):
                lst.decoded[k] = ("jmp", "0xffffff0") + tuple(d[2:])
        return lst, f
    return tsweep._orig_instrs(path), func


INT_FLAGS = {"cmp", "test", "sub", "add", "and", "or", "xor", "dec", "inc", "neg", "sbb", "adc", "shl", "shr", "sar"}
SIGNED_CC, UNSIGNED_CC = {"l", "le", "g", "ge"}, {"b", "be", "a", "ae"}


def op_width(o):
    """8, 16, 32 or 64 of a register or memory operand, else None."""
    if o.kind == "r":
        w = width(o.reg)
        return int(w) if w.isdigit() else None
    return {"byte ptr ": 8, "word ptr ": 16, "dword ptr ": 32, "qword ptr ": 64}.get(o.size.lower()) if o.kind == "m" else None


def type_facts(S):
    """{fact: [Ins]} of one side: what its instructions say about the types of the values, no pairing needed."""
    out = collections.defaultdict(list)
    flags, stored, narrow = None, collections.defaultdict(set), {}
    for x in S:
        c = cond(x.mn)
        if c and flags == "int" and c[1] in SIGNED_CC | UNSIGNED_CC:
            out["signed branch" if c[1] in SIGNED_CC else "unsigned branch"].append(x)
        if x.mn in INT_FLAGS:
            flags = "int"
        elif x.mn in CMPS or x.mn in ("sahf", "call"):
            flags = "float"
        ws = [w for w in map(op_width, x.ops) if w]
        # a test with a mask is encoded as short as the mask allows, whatever the type
        if ws and x.mn in ("cmp", "test") and not (x.mn == "test" and x.ops[-1].kind == "i"):
            out["%d-bit compare" % min(ws)].append(x)
        if x.mn in ("movsx", "movzx", "movsxd") and len(x.ops) == 2:
            out["%s of %s bits" % (x.mn, op_width(x.ops[1]) or "?")].append(x)
        if x.mn in ("sar", "shr", "idiv", "div"):
            out[x.mn].append(x)
        for q, o in enumerate(x.ops):
            if o.kind == "m" and is_frame(o, S.frame_reg) and o.disp and len(o.regs) == 1:
                if q == 0 and x.mn == "mov":
                    stored[o.text.split("[")[1]].add(op_width(o))
                elif op_width(o) == 8 and x.mn in ("cmp", "mov", "movsx", "movzx", "test"):
                    narrow.setdefault(o.text.split("[")[1], x)
    for at, x in narrow.items():
        if stored.get(at) == {32}:
            out["dword local read as a byte"].append(x)
    return out


# (fact, its opposite): evidence when one goes up where the other goes down; both up or both down is more or less code
TYPE_PAIRS = [("8-bit compare", "32-bit compare"), ("16-bit compare", "32-bit compare"), ("8-bit compare", "16-bit compare"),
              ("signed branch", "unsigned branch"), ("sar", "shr"), ("idiv", "div"),
              ("movsx of 8 bits", "movzx of 8 bits"), ("movsx of 16 bits", "movzx of 16 bits")]
TYPE_ALONE = ["dword local read as a byte"]     # evidence when only one side has it at all


def type_evidence(A, B):
    """Texts for `value types:`: facts about widths and signedness in which the two sides differ, whichever class won."""
    a, b = type_facts(A), type_facts(B)
    n = lambda f: (len(a.get(f, ())), len(b.get(f, ())))

    def where(f):
        s, xs = ("original", a[f]) if len(a.get(f, ())) > len(b.get(f, ())) else ("draft", b[f])
        return "" if len(xs) > 3 else " (%s: %s)" % (s, "; ".join(
            ("%x " % x.va if x.va is not None and s == "original" else "") + x.mn + " " + ", ".join(o.text for o in x.ops) for x in xs))
    out = []
    for f, g in TYPE_PAIRS:
        (fa, fb), (ga, gb) = n(f), n(g)
        if (fa - fb) * (ga - gb) < 0:
            out.append("%s %d/%d, %s %d/%d%s" % (f, fa, fb, g, ga, gb, where(f) or where(g)))
    for f in TYPE_ALONE:
        fa, fb = n(f)
        if bool(fa) != bool(fb):
            out.append("%s %d/%d%s" % (f, fa, fb, where(f)))
    return out


def triage(orig_lst, draft_lst, ctx=None):
    ctx = dict(ctx or {})
    va0 = getattr(orig_lst, "va0", None)
    rng = [tsweep.address_range(x, va0) for x in (draft_lst, orig_lst)]
    rng = rng[0][:2] + (rng[0][2] | rng[1][2],)         # (two objects: both know their constants)
    A, B = side(orig_lst, va0, rng), side(draft_lst, va0, rng)
    if A.frame_reg != B.frame_reg:     # one side sets up a frame pointer: read ebp as the frame on both
        fr = A.frame_reg or B.frame_reg
        set_shapes(A, fr), set_shapes(B, fr)
    if not X64:
        far_addresses(A, B)
    res = classify(A, B)
    res["notes"] = [n for x in (orig_lst, draft_lst) for n in [getattr(x, "dropped", None)] + getattr(x, "notes", []) if n]
    try:
        res["bdiff"] = tsweep.bdiff(draft_lst, orig_lst)
    except Exception:
        res["bdiff"] = None
    res["next"] = next_step(res, ctx)
    res["types"] = type_evidence(A, B) if res["class"] != "match" else []
    return res


def show(name, r, verbose=False):
    cls = r["class"] + ("/" + r["sub"] if r.get("sub") else "")
    other = ", ".join("%s %d" % kv for kv in r["components"].items() if kv[0] != r["class"])
    print("%-24s %-28s bdiff %-4s n %d/%d%s" % (name, cls, r.get("bdiff"), r["n"][0], r["n"][1],
                                                 ("  also: " + other) if other else ""))
    for d in r.get("notes") or []:
        print("    note: " + d)
    for d in r.get("types") or []:
        print("    value types (original/draft): " + d)
    if verbose:
        for d in r["detail"]:
            print("    " + d)
    if r.get("next"):
        print("    next: " + r["next"])


# ---- batch ----

def manifest_rows(path):
    exts = (".s", ".asm", ".cod", ".obj")
    if os.path.isdir(path):
        rows, seen = [], set()
        for f in sorted(os.listdir(path)):
            p = os.path.join(path, f)
            if os.path.isdir(p) and os.path.exists(os.path.join(p, "orig.s")):
                d = next((os.path.join(p, "draft" + e) for e in exts
                          if os.path.exists(os.path.join(p, "draft" + e))), None)
                if d:
                    rows.append(dict(name=f, orig=os.path.join(p, "orig.s"), draft=d))
            m = re.match(r"(.+)\.orig\.s$", f)
            if m and m.group(1) not in seen:
                d = next((os.path.join(path, m.group(1) + ".draft" + e) for e in exts
                          if os.path.exists(os.path.join(path, m.group(1) + ".draft" + e))), None)
                if d:
                    seen.add(m.group(1))
                    rows.append(dict(name=m.group(1), orig=p, draft=d))
        return rows
    rows = []
    for ln in open(path):
        if ln.strip() and not ln.startswith("#"):
            rows.append(json.loads(ln))
    return rows


def run_row(row, flags=None):
    try:
        orig = read_orig(row.get("orig"), row.get("image"), int(str(row["va"]), 16) if row.get("image") else None,
                         int(str(row["size"]), 0) if row.get("image") else None, row.get("func"),
                         parse_cold(row.get("cold")))
        va = getattr(orig, "va0", None)
        draft, f = read_draft(row["draft"], row.get("func"), va)
        r = triage(orig, draft, dict(src=row.get("src"), func=row.get("func") or f, orig=row.get("orig"),
                                     draft=row["draft"], flags=row.get("flags") or flags))
    except (Exception, SystemExit) as e:      # one unreadable row never stops a batch
        r = dict(**{"class": "error"}, sub=None, components={}, detail=["%s: %s" % (type(e).__name__, e)],
                 n=[0, 0], next="")
    r["name"] = row.get("name") or os.path.basename(row.get("draft", "?"))
    if "truth" in row:
        r["truth"] = row["truth"]
    return r


def truth_ok(r):
    t = r["truth"]
    t = t if isinstance(t, list) else [t]
    got = {r["class"], r["class"] + "/" + (r.get("sub") or "")}
    return any(x in got for x in t)


def summary(rows):
    n = collections.Counter(r["class"] for r in rows)
    print("\n%d near misses: %s" % (len(rows), ", ".join("%s %d" % kv for kv in n.most_common())))
    reg = collections.Counter(r.get("sub") for r in rows if r["class"] == "registers")
    if reg:
        print("  registers: " + ", ".join("%s %d" % kv for kv in reg.most_common()))
    scored = [r for r in rows if "truth" in r]
    if scored:
        ok = sum(truth_ok(r) for r in scored)
        print("\ntruth: %d of %d (%.1f%%) classified as their truth" % (ok, len(scored), 100.0 * ok / len(scored)))
        by = collections.defaultdict(list)
        for r in scored:
            t = r["truth"]
            by[t if isinstance(t, str) else "|".join(t)].append(r)
        print("  %-36s %5s %5s  %s" % ("truth", "rows", "ok", "classified as (misses)"))
        for t in sorted(by):
            rs = by[t]
            k = sum(truth_ok(r) for r in rs)
            miss = collections.Counter(r["class"] + ("/" + r["sub"] if r.get("sub") else "") for r in rs
                                       if not truth_ok(r))
            print("  %-36s %5d %5d  %s" % (t, len(rs), k, ", ".join("%s %d" % kv for kv in miss.most_common(5))))


# ---- synthetic near misses ----

def parse_s(path):
    out = []
    for ln in open(path):
        p = ln.split(None, 2)
        if len(p) >= 2 and re.fullmatch(r"(?:0x)?[0-9a-fA-F]+:?", p[0]):
            out.append([int(p[0].rstrip(":"), 16), p[1], p[2].strip() if len(p) > 2 else ""])
    return out


def emit_s(rows, targets):
    """Text of rows [va, mn, ops] with internal jump targets (row index -> target row index) re-pointed."""
    vas = [r[0] for r in rows]
    out = []
    for k, (va, mn, ops) in enumerate(rows):
        if k in targets and targets[k] is not None:
            ops = "0x%x" % vas[targets[k]] if targets[k] < len(vas) else ops
        out.append("%08x  %s  %s" % (va, mn, ops))
    return "\n".join(out) + "\n"


REGPART = {"eax": "(?:e?ax|a[lh])", "ebx": "(?:e?bx|b[lh])", "ecx": "(?:e?cx|c[lh])", "edx": "(?:e?dx|d[lh])",
           "esi": "e?si", "edi": "e?di"}
ESPD = r"\[esp \+ (0x[0-9a-f]+|\d+)\]"


def cs_num(v):
    """A displacement as capstone prints it: decimal below 10, hex from 10."""
    return str(v) if v < 10 else "0x%x" % v


PERTURB = ("saved", "scratch", "x87", "commute", "cmp", "sib", "fsub", "fxch", "order", "motion", "slot", "frame",
           "invert", "delete", "call", "value", "tail", "pushpop", "pad", "headorder", "sink", "bias", "layout")
EXPECT = {"saved": "registers/callee-saved", "scratch": "registers/scratch", "commute": "operand-order",
          "cmp": "operand-order", "sib": "operand-order", "fsub": "operand-order", "order": "issue-order",
          "motion": "motion", "slot": "slots", "frame": "frame-size", "invert": "block-order", "delete": "count",
          "call": "calls", "value": "values", "tail": "tail-merge", "x87": "registers/x87", "fxch": "x87-fxch",
          "pushpop": "saved-set", "pad": "pad", "headorder": "issue-order", "sink": "motion",
          "bias": "values/biased-pointer", "layout": "values/"}       # `values/`: values with no sub-class


def perturb(rows, kind, rng):
    """A near miss of a known class made from an original's rows ([va, mn, ops]); None when the function has no
    site for this kind. Jumps keep their targets (by row); row k keeps the original's k-th address."""
    rows = [list(r) for r in rows]
    vas = {r[0]: k for k, r in enumerate(rows)}
    tg = {}
    for k, (va, mn, ops) in enumerate(rows):
        if mn.startswith("j") or mn.startswith("loop"):
            m = re.fullmatch(r"(0x[0-9a-f]+)", ops)
            tg[k] = vas.get(int(m.group(1), 16)) if m else None
    targets_in = {t for t in tg.values() if t is not None}

    def block_ok(k):        # an instruction inside a block: not a jump target, not a jump, call or ret
        return k not in targets_in and not rows[k][1].startswith(("j", "ret", "call", "loop", "push", "pop"))

    old_vas = [r[0] for r in rows]

    def finish(rows2, tg2):
        for k, r in enumerate(rows2):     # the original's addresses by position: pads and tables stay where they were
            r[0] = old_vas[k] if k < len(old_vas) else old_vas[-1] + 4 * (k - len(old_vas) + 1)
        return emit_s(rows2, tg2)

    def swap_regs(r1, r2, lo=0, hi=None, keep_pushpop=True):
        fam1 = {n for n in _FAM32[FAMILY[r1]].split()}
        fam2 = {n for n in _FAM32[FAMILY[r2]].split()}
        m = dict(zip(sorted(fam1, key=width), sorted(fam2, key=width)))
        m.update({v: k for k, v in m.items()})
        n = 0
        for k in range(lo, hi if hi is not None else len(rows)):
            mn, ops = rows[k][1], rows[k][2]
            if keep_pushpop and mn in ("push", "pop") or is_pad(mn, ops):
                continue
            new = REGTOK.sub(lambda q: m.get(q.group(1), q.group(1)), ops)
            n += new != ops
            rows[k][2] = new
        return n

    def is_pad(mn, ops):
        return mn == "nop" or (mn, ops) == ("mov", "edi, edi") or \
            mn == "lea" and re.fullmatch(r"(\w+), (?:dword ptr )?\[\1(?: \+ 0)?\]", ops) is not None

    def used(r):
        return any(re.search(r"\b%s\b" % r, x[2]) for x in rows)

    if kind == "saved":
        cand = [(a, b) for a, b in (("esi", "edi"), ("ebx", "esi"), ("ebx", "edi"), ("ebp", "esi"))
                if used(a) and used(b) and not any(re.search(r"\b(bl|bh|bx)\b", x[2]) for x in rows)
                and not any(x[1] == "mov" and x[2] == "ebp, esp" for x in rows)]
        if not cand:
            return None
        a, b = rng.choice(cand)
        return finish(rows, tg) if swap_regs(a, b) else None
    if kind == "scratch":
        # a window between two calls where both registers are written: a local rotation of eax / ecx / edx
        calls = [k for k, r in enumerate(rows) if r[1] in ("call", "ret")]
        wins = list(zip([-1] + calls, calls))
        rng.shuffle(wins)
        for lo, hi in wins:
            for a, b in (("ecx", "edx"), ("eax", "edx"), ("eax", "ecx")):
                seg = " ".join(rows[k][2] for k in range(lo + 1, hi))
                if re.search(r"\b%s\b" % a, seg) and re.search(r"\b%s\b" % b, seg) and \
                        not any(rows[k][1] in ("rep", "div", "idiv", "mul", "cdq", "movsd", "stosd")
                                for k in range(lo + 1, hi)) and hi - lo > 3:
                    if swap_regs(a, b, lo + 1, hi, keep_pushpop=False):
                        return finish(rows, tg)
        return None
    if kind == "commute":
        cand = [k for k in range(len(rows) - 1) if rows[k][1] in ("mov", "fld") and rows[k + 1][1] in (
            {"mov": ("add", "imul", "and", "or", "xor"), "fld": ("fadd", "fmul")}[rows[k][1]]) and block_ok(k + 1)
            and "," in rows[k + 1][2] if rows[k][1] == "mov"] + \
               [k for k in range(len(rows) - 1) if rows[k][1] == "fld" and rows[k + 1][1] in ("fadd", "fmul")
                and "ptr" in rows[k][2] and "ptr" in rows[k + 1][2]]
        cand2 = []
        for k in cand:
            if rows[k][1] == "mov":
                d, s = [x.strip() for x in rows[k][2].split(",", 1)]
                p = [x.strip() for x in rows[k + 1][2].split(",", 1)]
                if p[0] == d and p[1] != s and REGTOK.fullmatch(d) and d not in s and d not in p[1] and \
                        "ptr" not in p[0] and not re.fullmatch(r"-?(?:0x)?[0-9a-f]+", p[1]):
                    cand2.append((k, d, s, p[1]))
            else:
                cand2.append((k, None, rows[k][2], rows[k + 1][2]))
        tests = [k for k, r in enumerate(rows) if r[1] == "test" and re.fullmatch(r"(\w+), (\w+)", r[2]) and
                 len(set(r[2].split(", "))) == 2]
        if not cand2 and not tests:
            return None
        if cand2 and (not tests or rng.random() < 0.7):
            k, d, s, y = rng.choice(cand2)
            if d is None:
                rows[k][2], rows[k + 1][2] = y, s
            else:
                rows[k][2], rows[k + 1][2] = "%s, %s" % (d, y), "%s, %s" % (d, s)
        else:
            k = rng.choice(tests)
            rows[k][2] = ", ".join(reversed(rows[k][2].split(", ")))
        return finish(rows, tg)
    if kind == "cmp":
        cand = [k for k in range(len(rows) - 1) if rows[k][1] == "cmp" and rows[k + 1][1] in JCC_MIRROR and
                re.fullmatch(r"\w+, (?:\w+|dword ptr \[[^\]]+\])", rows[k][2]) and
                REGTOK.fullmatch(rows[k][2].split(", ")[0]) and rows[k + 1][1] not in ("je", "jne")]
        if not cand:
            return None
        k = rng.choice(cand)
        rows[k][2] = ", ".join(reversed(rows[k][2].split(", ")))
        rows[k + 1][1] = JCC_MIRROR[rows[k + 1][1]]
        return finish(rows, tg)
    if kind == "sib":
        cand = [k for k, r in enumerate(rows) if re.search(r"\[(e\w\w) \+ (e\w\w)(?= [+-]|\])", r[2])
                and not re.search(r"\[(e\w\w) \+ \1\b", r[2])]
        if not cand:
            return None
        k = rng.choice(cand)
        rows[k][2] = re.sub(r"\[(e\w\w) \+ (e\w\w)(?= [+-]|\])", r"[\2 + \1", rows[k][2], 1)
        return finish(rows, tg)
    if kind == "fsub":
        cand = [k for k, r in enumerate(rows) if r[1] in X87_REV]
        if not cand:
            return None
        k = rng.choice(cand)
        rows[k][1] = X87_REV[rows[k][1]]
        return finish(rows, tg)
    if kind in ("order", "motion"):
        cand = []
        for k in range(len(rows) - 1):
            if kind == "order" and block_ok(k) and block_ok(k + 1) and rows[k][1:] != rows[k + 1][1:]:
                cand.append(k)
            if kind == "motion" and block_ok(k) and rows[k + 1][1] in JCC_INV and k + 2 in targets_in:
                pass
        if kind == "motion":
            # an instruction from the start of a fall-through block moved up before the compare of the branch above
            for k in range(2, len(rows) - 1):
                if rows[k - 1][1] in JCC_INV and rows[k - 2][1] in ("cmp", "test") and block_ok(k) and \
                        rows[k][1] in ("mov", "lea") and k not in targets_in:
                    cand.append(k)
        if not cand:
            return None
        k = rng.choice(cand)
        if kind == "order":
            rows[k], rows[k + 1] = rows[k + 1], rows[k]
            return finish(rows, tg)
        x = rows.pop(k)
        rows.insert(k - 2, x)
        tg2 = {}
        for s, t in tg.items():
            s2 = s + 1 if k - 2 <= s < k else s
            t2 = (t + 1 if t is not None and k - 2 <= t < k else t)
            tg2[s2] = t2
        return finish(rows, tg2)
    if kind == "slot":
        disps = collections.Counter(int(m.group(1), 0) for r in rows for m in [re.search(ESPD, r[2])] if m)
        if rows and any(r[1] == "mov" and r[2] == "ebp, esp" for r in rows[:6]):
            return None
        frame = next((int(r[2].split(", ")[1], 16) for r in rows[:4] if r[1] == "sub" and r[2].startswith("esp, 0x")),
                     None)
        if not frame:
            return None
        pick = [v for v in disps if v < frame and v % 4 == 0]
        if len(pick) < 2:
            return None
        a, b = rng.sample(sorted(pick), 2)
        sw = {a: b, b: a}
        for r in rows:
            r[2] = re.sub(ESPD, lambda m: "[esp + %s]" % cs_num(sw.get(int(m.group(1), 0), int(m.group(1), 0))), r[2])
        return finish(rows, tg)
    if kind == "frame":
        k = next((k for k, r in enumerate(rows[:4]) if r[1] == "sub" and re.fullmatch(r"esp, 0x[0-9a-f]+", r[2])),
                 None)
        if k is None or any(r[1] == "mov" and r[2] == "ebp, esp" for r in rows[:6]):
            return None
        n = int(rows[k][2].split(", ")[1], 16)
        rows[k][2] = "esp, 0x%x" % (n + 8)

        def bump(m):
            v = int(m.group(1), 0)
            return "[esp + %s]" % cs_num(v + 8 if v >= n else v)
        for r in rows[k + 1:]:
            r[2] = re.sub(ESPD, bump, r[2])
            if r[1] == "add" and r[2] == "esp, 0x%x" % n:
                r[2] = "esp, 0x%x" % (n + 8)
        return finish(rows, tg)
    if kind == "invert":
        # if / else: jcc T; A..; jmp J; T: B..; J:  ->  jncc A'; B..; jmp J; A': A..(without its jmp J); J:
        for k in rng.sample(range(len(rows)), len(rows)):
            if rows[k][1] not in JCC_INV or tg.get(k) is None:
                continue
            t = tg[k]
            if t <= k + 1 or rows[t - 1][1] != "jmp" or tg.get(t - 1) is None:
                continue
            j = tg[t - 1]
            if j <= t or any(s for s in range(k + 1, j) if tg.get(s) is not None and not k < tg[s] <= j) or \
                    any(k < u < j and u not in (t, j) for u in targets_in if any(
                        tg.get(s) == u for s in range(0, k + 1) or range(j, len(rows)))):
                continue
            a_rows, b_rows = list(range(k + 1, t - 1)), list(range(t, j))
            order = list(range(0, k + 1)) + b_rows + [t - 1] + a_rows + list(range(j, len(rows)))
            pos = {old: new for new, old in enumerate(order)}
            new_rows = [rows[o] for o in order]
            new_rows[pos[k]] = [rows[k][0], JCC_INV[rows[k][1]], rows[k][2]]
            tg2 = {}
            for s, tt in tg.items():
                tg2[pos[s]] = pos[tt] if tt is not None else None
            tg2[pos[k]] = pos[a_rows[0]] if a_rows else pos[j]
            return finish(new_rows, tg2)
        return None
    if kind == "delete":
        cand = [k for k in range(len(rows)) if block_ok(k) and rows[k][1] in ("mov", "lea", "add", "and", "or")
                and not is_pad(rows[k][1], rows[k][2]) and rows[k][2] not in ("ebp, esp", "esp, ebp")]
        if not cand:
            return None
        k = rng.choice(cand)
        del rows[k]
        tg2 = {(s - 1 if s > k else s): (t - 1 if t is not None and t > k else t) for s, t in tg.items()}
        return finish(rows, tg2)
    if kind == "call":
        cand = [k for k, r in enumerate(rows) if r[1] == "call" and k not in targets_in]
        if not cand:
            return None
        k = rng.choice(cand)
        del rows[k]
        tg2 = {(s - 1 if s > k else s): (t - 1 if t is not None and t > k else t) for s, t in tg.items()}
        return finish(rows, tg2)
    if kind == "value":
        cand = [k for k, r in enumerate(rows) if re.search(r"\[e(?:ax|bx|cx|dx|si|di) \+ 0x([0-9a-f]+)\]", r[2])
                and r[1] not in ("lea",) and not r[1].startswith("j")]
        if not cand:
            return None
        k = rng.choice(cand)
        rows[k][2] = re.sub(r"\[(e(?:ax|bx|cx|dx|si|di)) \+ 0x([0-9a-f]+)\]",
                            lambda m: "[%s + 0x%x]" % (m.group(1), int(m.group(2), 16) + 4), rows[k][2], 1)
        return finish(rows, tg)
    if kind == "tail":
        # a jmp to a short tail that ends in ret: the tail copied in place of the jmp
        for k in rng.sample(range(len(rows)), len(rows)):
            if rows[k][1] != "jmp" or tg.get(k) is None:
                continue
            t = tg[k]
            e = next((q for q in range(t, min(t + 6, len(rows))) if rows[q][1] in ("ret", "jmp")), None)
            if e is None or rows[e][1] != "ret" or e - t < 1 or any(tg.get(q) is not None for q in range(t, e)):
                continue
            copy = [list(rows[q]) for q in range(t, e + 1)]
            new_rows = rows[:k] + copy + rows[k + 1:]
            d = len(copy) - 1
            tg2 = {}
            for s, tt in tg.items():
                if s == k:
                    continue
                tg2[s + d if s > k else s] = (tt + d if tt is not None and tt > k else tt)
            return finish(new_rows, tg2)
        return None
    def insert(k, row):
        rows.insert(k, row)
        return {(q + 1 if q >= k else q): (t + 1 if t is not None and t >= k else t) for q, t in tg.items()}
    if kind == "x87":
        cand = [k for k, r in enumerate(rows) if re.search(r"\bst\([12]\)", r[2]) and r[1] != "fxch"]
        if not cand:
            return None
        k = rng.choice(cand)
        rows[k][2] = re.sub(r"\bst\(([12])\)", lambda m: "st(%d)" % (3 - int(m.group(1))), rows[k][2], 1)
        return finish(rows, tg)
    if kind == "fxch":
        cand = [k for k, r in enumerate(rows) if r[1] in ("fmul", "fadd", "fmulp", "faddp", "fstp", "fcomp")
                and block_ok(k)]
        if not cand:
            return None
        k = rng.choice(cand)
        return finish(rows, insert(k, [0, "fxch", "st(1)"]))
    if kind == "pushpop":
        free = [r for r in ("ebx", "esi", "edi", "ebp") if not used(r)]
        rets = [k for k, r in enumerate(rows) if r[1] == "ret"]
        if not free or len(rets) != 1 or rows[0][1] != "push" and rows[0][1] != "sub":
            return None
        r = free[0]
        tg2 = insert(rets[0], [0, "pop", r])
        rows.insert(0, [0, "push", r])
        tg2 = {(q + 1): (t + 1 if t is not None else t) for q, t in tg2.items()}
        return finish(rows, tg2)
    if kind == "pad":
        heads = sorted(t for s0, t in tg.items() if t is not None and t <= s0 and t > 0 and
                       rows[t - 1][1] != "jmp")
        if not heads:
            return None
        k = heads[0]
        return finish(rows, insert(k, [0, "lea", "ecx, [ecx]"]))
    if kind == "headorder":     # the first two instructions of a jump's target block issued the other way round
        cand = [t for t in sorted(targets_in) if t + 1 < len(rows) and t + 1 not in targets_in and not any(
            rows[q][1].startswith(("j", "ret", "call", "loop", "push", "pop")) or is_pad(rows[q][1], rows[q][2])
            for q in (t, t + 1)) and rows[t][1:] != rows[t + 1][1:]]
        if not cand:
            return None
        k = rng.choice(cand)
        rows[k], rows[k + 1] = rows[k + 1], rows[k]
        return finish(rows, tg)
    if kind == "sink":          # a mov / lea in front of a jcc moved to the head of the block the jcc jumps to
        cand = [k for k in range(1, len(rows) - 1) if rows[k][1] in JCC_INV and tg.get(k) and tg[k] > k + 1 and
                rows[tg[k] - 1][1] not in ("jmp", "ret") and block_ok(k - 1) and rows[k - 1][1] in ("mov", "lea") and
                not is_pad(rows[k - 1][1], rows[k - 1][2]) and not any(      # not written again on the way
                    rows[q][1:] == rows[k - 1][1:] or
                    rows[q][2].split(",")[0] == rows[k - 1][2].split(",")[0] for q in range(k + 1, tg[k] + 1))]
        if not cand:
            return None
        k = rng.choice(cand)
        t = tg[k]
        rows.insert(t - 1, rows.pop(k - 1))
        move = {q: q - 1 for q in range(k, t)}
        return finish(rows, {move.get(q, q): (t - 1 if u == t else move.get(u, u)) for q, u in tg.items()})
    if kind in ("bias", "layout"):
        # bias: `lea r, [b + X]` starts 8 bytes further along and every displacement off r is 8 less, up to r's next
        # definition; layout: the displacements alone (two or more) 4 more, the pointer made as before
        cand = []
        for k, (_va, mn, ops) in enumerate(rows):
            m = re.fullmatch(r"(e(?:ax|bx|cx|dx|si|di)), (?:\[(e\w\w) \+ (0x[0-9a-f]+|\d)\]|dword ptr \[.*\]|e\w\w)", ops)
            if not m or mn != ("lea" if kind == "bias" else "mov") or kind == "bias" and (
                    m.group(2) in (None, "esp", "ebp", m.group(1))):
                continue
            r, us = m.group(1), []
            for q in range(k + 1, len(rows)):
                o = rows[q][2]
                if is_pad(rows[q][1], o):
                    continue
                if "es:[" in o and r in ("esi", "edi"):     # a string instruction steps it
                    us = None
                    break
                if rows[q][1] == "call" and r in ("eax", "ecx", "edx"):
                    break
                if re.match(r"%s\b" % r, o) and rows[q][1] in ("mov", "lea", "pop", "movzx", "movsx") and "[%s" % r not in o:
                    break
                u = re.search(r"\[%s(?: ([+-]) (0x[0-9a-f]+|\d))?\]" % r, o)
                if u:
                    us.append((q, int((u.group(1) or "+") + (u.group(2) or "0"), 0)))
                    if re.match(r"%s\b" % r, o):
                        break
                elif re.search(r"\b%s\b" % REGPART.get(r, r), o):
                    us = None                   # its value goes elsewhere: not a pointer used through [r + N] only
                    break
            if us and (kind == "bias" or len({v for _q, v in us}) > 1):
                cand.append((k, r, us))
        if not cand:
            return None
        k, r, us = rng.choice(cand)
        n = -8 if kind == "bias" else 4
        if kind == "bias":
            rows[k][2] = re.sub(r"(0x[0-9a-f]+|\d)\]$", lambda m: cs_num(int(m.group(1), 0) + 8) + "]", rows[k][2])
        for q, v in us:
            v += n
            rows[q][2] = re.sub(r"\[%s(?: [+-] (?:0x[0-9a-f]+|\d))?\]" % r, "[%s%s]" % (
                r, " %s %s" % ("-" if v < 0 else "+", cs_num(abs(v))) if v else ""), rows[q][2], 1)
        return finish(rows, tg)
    raise SystemExit("perturb: unknown kind %s (%s)" % (kind, ", ".join(PERTURB)))


# ---- main ----

def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    flags = None
    if "--" in argv:
        k = argv.index("--")
        argv, flags = argv[:k], " ".join(argv[k + 1:])
    if argv[:1] == ["batch"]:
        ap = argparse.ArgumentParser(prog="neartriage.py batch")
        ap.add_argument("what")
        ap.add_argument("--json")
        ap.add_argument("--rows", action="store_true", help="print every row (default: the summary only)")
        ap.add_argument("-v", action="store_true")
        a = ap.parse_args(argv[1:])
        rows = [run_row(r, flags) for r in manifest_rows(a.what)]
        rows.sort(key=lambda r: r["name"])
        if a.rows or a.v:
            for r in rows:
                show(r["name"], r, a.v)
        summary(rows)
        if a.json:
            with open(a.json, "w") as f:
                json.dump(rows, f, indent=1, sort_keys=True)
        return 0
    if argv[:1] == ["perturb"]:
        ap = argparse.ArgumentParser(prog="neartriage.py perturb")
        ap.add_argument("orig")
        ap.add_argument("kind", choices=PERTURB)
        ap.add_argument("--seed", type=int, default=0)
        ap.add_argument("-o")
        a = ap.parse_args(argv[1:])
        text = perturb(parse_s(a.orig), a.kind, random.Random(a.seed))
        if text is None:
            sys.stderr.write("perturb: %s has no site for %s\n" % (a.orig, a.kind))
            return 2
        if a.o:
            open(a.o, "w").write(text)
        else:
            sys.stdout.write(text)
        return 0
    ap = argparse.ArgumentParser(usage=__doc__.split("\n\n")[1][len("usage: "):],
                                 description="docs/c2/neartriage.md; batch / perturb: `neartriage.py batch --help`")
    ap.add_argument("files", nargs="+", help="ORIG DRAFT, or DRAFT with --image")
    ap.add_argument("--image", help="the original's image: with --va and --size in place of ORIG; next to ORIG with "
                    "--by-case, to read the jump tables from")
    ap.add_argument("--cold", help="VA:SIZE[,VA:SIZE ..] of the function's cold parts, with --va and --size")
    ap.add_argument("--by-case", action="store_true", help="one row per switch case, paired by the case values")
    ap.add_argument("--va")
    ap.add_argument("--size")
    ap.add_argument("--func")
    ap.add_argument("--src")
    ap.add_argument("--json")
    ap.add_argument("-v", action="store_true", help="the detail lines")
    a = ap.parse_args(argv)
    if a.image and len(a.files) == 1:
        if not (a.va and a.size) or len(a.files) != 1:
            ap.error("--image needs --va, --size and one DRAFT")
        orig_path, draft = None, a.files[0]
        orig = read_orig(image=a.image, va=int(a.va, 16), size=int(a.size, 0), cold=parse_cold(a.cold))
    else:
        if len(a.files) != 2:
            ap.error("give ORIG DRAFT")
        if a.image and not a.by_case or a.cold:
            ap.error("--image and --cold go with one DRAFT, --va and --size (--image also with --by-case)")
        orig_path, draft = a.files
        orig = read_orig(orig_path, func=a.func)
    lst, f = read_draft(draft, a.func, getattr(orig, "va0", None))
    ctx = dict(src=a.src, func=a.func or f, orig=orig_path or "orig.s", draft=draft, flags=flags)
    if a.by_case:
        import neartriage_cases
        rows, notes, n = neartriage_cases.run(orig, lst, ctx, Img(a.image).read if a.image else None)
        notes = [x for y in (orig, lst) for x in [getattr(y, "dropped", None)] + getattr(y, "notes", []) if x] + notes
        if not n:
            notes.append("no switch found on both sides: the row is the function in walk order")
        neartriage_cases.show(rows, notes, a.v)
        if a.json:
            with open(a.json, "w") as fo:
                json.dump(dict(rows=rows, notes=notes), fo, indent=1, sort_keys=True)
        return 0
    r = triage(orig, lst, ctx)
    r["name"] = os.path.basename(draft)
    if a.image and not X64 and r["class"] != "match":
        import rettype                          # what the original's callers do with eax against the draft's declaration
        h = rettype.hint(a.image, int(a.va, 16), int(a.size, 0), f)
        r["notes"] += [h] if h else []
    show(r["name"], r, True)
    if a.json:
        with open(a.json, "w") as fo:
            json.dump(r, fo, indent=1, sort_keys=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
