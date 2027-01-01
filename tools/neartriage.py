#!/usr/bin/env python3
"""neartriage: which kind of difference keeps a near miss from matching, read from two listings (no compile).
Doc: docs/c2/neartriage.md. Design after LSC4's nearcause / ppc_diagnostics (PowerPC) and alliebyte's PR #2132 there
(a reversed compare with mirrored branches is operand order; an inverted branch is order); the code is c2scope's own.
The tool is the Rust crate tools/c2rs/crates/neartriage (`c2scope neartriage`); this file starts it, and gives the
Python tools that import from it (callset.py, inlinefind.py, tsweep.py, tests) the same functions through it.

usage: neartriage.py ORIG DRAFT [--func F] [--src SRC] [--json OUT] [-v] [-- FLAGS]
       neartriage.py --image EXE --va VA --size N [--cold VA:SIZE,..] DRAFT [--func F] [...]
       neartriage.py ORIG DRAFT --by-case [--image EXE] [...]          one row per switch case (big switch functions)
       neartriage.py ORIG DRAFT --regions [--min-lines N] [--top K] [--cut calls|branches|all] [--every K]
                                                                       region by region: counts, opcodes, differing blocks
       neartriage.py ORIG DRAFT --regions --region K                   one region in full, side by side, masked compare
       neartriage.py listing OBJ [--func F] [-o OUT.s]                 an object's function as `VA mnemonic operands`,
                                                                       relocation names in place
       neartriage.py listing SNIPPET.cpp --func F [--c2 BUILD] -- FLAGS   the same after compiling it: try a shape
       neartriage.py batch DIR|MANIFEST.jsonl [--json OUT] [--rows] [-v]
       neartriage.py perturb ORIG.s KIND [--seed S] [-o OUT.s]       a synthetic near miss of a known class
       (any form: --c2 BUILD; x64 is --c2 17.00)

ORIG is the original function: an orig.s (`VA mnemonic operands` per line, capstone style, or `+0xOFF ...`) or
--image EXE --va VA --size N (read and disassembled). DRAFT is our compile: the same orig.s form (my.s), a /FAsc
listing (.asm / .cod: code bytes needed), or a COFF object (.obj, x86 or x64; relocated fields are masked as in a
listing). --func picks the PROC / symbol, default the one named after ORIG's address, else the largest. ORIG may be a
listing's or object's function too (--func names it on both sides). The instruction keys are bdiff's (tsweep.py,
rdiff, regmap and c2force score with them), so what this calls a difference is what bdiff counts.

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
Before the class, `frame:` lines say what one side's frame has and the other's lacks: a /GS cookie, an EH frame, an
aligned stack (`and esp, -N`), x87 float code against SSE scalar (a missing /arch:SSE), one slot per address-taken
temporary (`slot sharing is off`); neartriage.md 2.1.

Batch: DIR holds pairs NAME.orig.s + NAME.draft.{s,asm,cod,obj} or NAME/orig.s + NAME/draft.{s,asm,cod,obj}; a manifest
is JSONL rows {"name", "orig", "draft", "func"?, "src"?, "truth"?}. A row with "truth" (a class or a list of
classes it may be) is scored: the summary then prints the accuracy per true class and the confusions.
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import c2build  # noqa: E402
if __name__ == "__main__":
    c2build.no_trace()      # two listings are all this reads: no note about events the build has no hooks for
import c2trace  # noqa: E402

X64 = c2build.get("arch") == "x64"
if __name__ != "__main__":
    import tsweep           # noqa: E402  (its Instrs are what the readers here return)

# the classes' opcode sets (tests/test_msvc_1916_1929.py asks for them)
COMMUTATIVE = frozenset("""add and or xor imul test xchg addss addsd mulss mulsd addps mulps addpd mulpd fadd fmul faddp
    fmulp paddd pand por pxor andps orps xorps minss maxss minsd maxsd vaddss vaddsd vmulss vmulsd vminss vmaxss vminsd
    vmaxsd vaddps vmulps vaddpd vmulpd vpaddd vpand vpor vpxor vandps vorps vxorps""".split())
LOADS = frozenset("""mov movss movsd fld fild movzx movsx movaps movups movapd movupd movd movq vmovss vmovsd vmovaps
    vmovups vmovapd vmovupd vmovd vmovq vmovdqa vmovdqu""".split())
CMPS = frozenset("""cmp test fcom fcomp fucom fucomp fcomi fcomip fucomi fucomip comiss comisd ucomiss ucomisd vcomiss
    vcomisd vucomiss vucomisd ficom ficomp fcompi fucompi""".split())
# the class each perturbation makes
EXPECT = {"saved": "registers/callee-saved", "scratch": "registers/scratch", "commute": "operand-order",
          "cmp": "operand-order", "sib": "operand-order", "fsub": "operand-order", "order": "issue-order",
          "motion": "motion", "slot": "slots", "frame": "frame-size", "invert": "block-order", "delete": "count",
          "call": "calls", "value": "values", "tail": "tail-merge", "x87": "registers/x87", "fxch": "x87-fxch",
          "pushpop": "saved-set", "pad": "pad", "headorder": "issue-order", "sink": "motion",
          "bias": "values/biased-pointer", "layout": "values/"}       # `values/`: values with no sub-class
PERTURB = ("saved", "scratch", "x87", "commute", "cmp", "sib", "fsub", "fxch", "order", "motion", "slot", "frame",
           "invert", "delete", "call", "value", "tail", "pushpop", "pad", "headorder", "sink", "bias", "layout")


def fam(r):
    """The register family of a name."""
    if r.startswith(("st(", "xmm", "ymm")):
        return r
    for f, names in (("a", "rax eax ax al ah"), ("c", "rcx ecx cx cl ch"), ("d", "rdx edx dx dl dh"),
                     ("b", "rbx ebx bx bl bh"), ("si", "rsi esi si sil"), ("di", "rdi edi di dil"),
                     ("bp", "rbp ebp bp bpl"), ("sp", "rsp esp sp spl")):
        if r in names.split():
            return f
    return r.rstrip("dwb") if r[:1] == "r" and r[1:2].isdigit() else r


def width(r):
    if r.startswith(("st(", "xmm", "ymm")):
        return r[:2]
    if len(r) == 2 and r[0] in "abcd" and r[1] in "lh" or r in ("sil", "dil", "spl", "bpl") or r[:1] == "r" and r[-1] == "b":
        return "8"
    if r in ("ax", "bx", "cx", "dx", "si", "di", "sp", "bp") or r[:1] == "r" and r[1:-1].isdigit() and r[-1] == "w":
        return "16"
    if r.startswith("r") and not (r[1:-1].isdigit() and r[-1] == "d"):
        return "64"
    return "32"


# ---- the calls into the crate (`c2scope neartriage api`) ----

def _env(env=None):
    return dict(env or os.environ, C2SCOPE_PYTHON=sys.executable)


def api(cmd, **args):
    """One request to the crate; the answer."""
    argv = [c2trace.engine_exe(), "neartriage"]
    r = subprocess.run(argv + ["api"], input=json.dumps({cmd: args}), capture_output=True, text=True,
                       env=dict(_env(), C2_BUILD=c2build.name()))
    if r.returncode:
        raise ValueError(r.stderr.strip() or "c2scope neartriage api failed (%d)" % r.returncode)
    return json.loads(r.stdout)


def to_listing(x):
    return tsweep.to_listing(x)


def from_listing(d):
    return tsweep.from_listing(d)


def read_orig(path=None, image=None, va=None, size=None, func=None, cold=()):
    return from_listing(api("read_orig", path=path, image=image, va=va, size=size, func=func,
                            cold=",".join("%x:%d" % c for c in cold)))


def read_draft(path, func=None, va=None, osize=None, strict=False):
    d, name = api("read_draft", path=path, func=func, va=va, osize=osize, strict=strict)
    return from_listing(d), name


def read_obj(path, func=None):
    """(listing, name) of an object's function."""
    return read_draft(path, func)


class Ins:
    """One instruction of a Side: mn, va, key (bdiff's), mid and coarse (the shapes the aligner compares)."""
    def __init__(self, d):
        self.mn, self.va = d["mn"], d["va"]
        self.key, self.mid, self.coarse = tuple(d["key"]), tuple(d["mid"]), tuple(d["coarse"])
        self.mem = d["mem"]


class Side(list):
    """[Ins], with what it was made from (spec)."""

    def __init__(self, d, spec=None):
        super().__init__(Ins(x) for x in d["x"])
        self.frame_reg, self.frame, self.spec = d["frame_reg"], d["frame"], spec


def side(lst, va0=None, rng=None):
    spec = dict(listing=to_listing(lst), va0=va0, range=rng and [rng[0], rng[1], list(rng[2]) if len(rng) > 2 else []])
    return Side(api("side", **spec), spec)


def set_shapes(S, fr):
    S.spec = dict(S.spec, reshape=fr)
    T = Side(api("side", **S.spec), S.spec)
    S[:], S.frame_reg = T, fr


def align(A, B):
    """(pairs [(i, j)], missing [i: original only], extra [j: draft only])."""
    pairs, miss, extra = api("align", a=A.spec, b=B.spec)
    return [tuple(p) for p in pairs], miss, extra


def sides(orig_lst, draft_lst):
    """The two listings as Sides with their shapes set the same way (one frame register, far addresses masked)."""
    a, b = api("sides", orig=to_listing(orig_lst), draft=to_listing(draft_lst))
    va0 = getattr(orig_lst, "va0", None)
    rng = [tsweep.address_range(x, va0) for x in (draft_lst, orig_lst)]
    rng = [rng[0][0], rng[0][1], list(rng[0][2] | rng[1][2])]
    spec = lambda lst, s: dict(listing=to_listing(lst), va0=va0, range=rng, reshape=s["frame_reg"])
    return Side(a, spec(orig_lst, a)), Side(b, spec(draft_lst, b))


def regions(A, B, min_lines=3, cut="all", every=1):
    return api("regions", a=A.spec, b=B.spec, min_lines=min_lines, cut=cut, every=every)


def frame_facts(lst):
    return api("facts", listing=to_listing(lst))


def triage(orig_lst, draft_lst, ctx=None):
    return api("triage", orig=to_listing(orig_lst), draft=to_listing(draft_lst), ctx=ctx or {})


def target():
    """This process's build, for next_step."""
    hooks = c2build.get("hooks") or {}
    return dict(x64=bool(X64), name=c2build.name(), table=c2build.table() is not None, has_ncol="ncol" in hooks,
                has_symkeys="symkeys" in hooks, has_slots="slots" in hooks, has_probes=bool(c2build.get("probes")))


def next_step(res, ctx):
    """The c2scope command line to run next for a verdict."""
    full = dict(n=[0, 0], detail=[], components={}, sub=None)
    full.update(res)
    return api("next", res=full, ctx=ctx, target=target())


# ---- single steps of the verdict (tests/probes/neartriage_*.py check them) ----

def with_build(cmd, build):
    """Every `uv run tools/NAME.py` command of a next-step text with `--c2 BUILD` after the tool's name."""
    return api("with_build", text=cmd, build=build)


def headline_share(res):
    """Give res (class, sub, regs, components) the headline by the shares of its counted differences."""
    full = dict(n=[0, 0], detail=[])
    full.update(res)
    res.update(api("headline", res=full))


def pair_regions(ka, kb):
    return [tuple(p) for p in api("pair_regions", a=ka, b=kb)]


def eh_states(S):
    got = api("eh_states", **S.spec)
    return None if got is None else [tuple(x) for x in got]


def _mem_op(x, fr):
    import types
    return None if x.mem is None else types.SimpleNamespace(disp=x.mem)


def _dnum(t):
    try:
        return int(t or "0", 0)
    except ValueError:
        return None


def member_real(m, A, B, pos, shifts, recur):
    """Whether a `member` site (m: its i and j) stands after the findings that would explain it."""
    return api("member_real", a=A.spec, b=B.spec, i=m["i"], j=m["j"], pos=list(pos.items()), shifts=list(shifts))


def float_consts(orig, read):
    """{instruction address: ` ; [ADDR] = value`} for the original's float instructions that read an absolute address."""
    import re
    memory = []
    for _mn, ops in (d[:2] for d in orig.decoded):
        for size, at in re.findall(r"\b(dword|qword) ptr \[(0x[0-9a-f]+)\]", ops):
            memory.append([int(at, 16), list(read(int(at, 16), 4 if size == "dword" else 8))])
    listing = dict(rows=[list(d[:2]) for d in orig.decoded], decoded=[[d[0], d[1], False, False] for d in orig.decoded],
                   addrs=list(orig.addrs))
    return dict(api("float_consts", orig=listing, memory=memory))


def annotate_consts(lines, consts):
    return api("annotate_consts", lines=lines, consts=list(consts.items()))


def parse_s(path):
    """The [va, mnemonic, operands] rows of a listing."""
    import re
    out = []
    for ln in open(path):
        p = ln.split(None, 2)
        if len(p) >= 2 and re.fullmatch(r"(?:0x)?[0-9a-fA-F]+:?", p[0]):
            out.append([int(p[0].rstrip(":"), 16), p[1], p[2].strip() if len(p) > 2 else ""])
    return out


def perturb(rows, kind, rng):
    """A near miss of a known class made from an original's rows; None when the function has no site for this kind."""
    return api("perturb", rows=rows, kind=kind, seed=rng.getrandbits(63))


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    cmd = [c2trace.engine_exe(), "neartriage"] + list(argv)
    if sys.stdout is sys.__stdout__:
        sys.stdout.flush()
        return subprocess.call(cmd, env=_env())
    r = subprocess.run(cmd, capture_output=True, text=True, env=_env())     # a caller that captures the output
    sys.stdout.write(r.stdout)
    sys.stderr.write(r.stderr)
    return r.returncode


if __name__ == "__main__":
    sys.exit(main())
