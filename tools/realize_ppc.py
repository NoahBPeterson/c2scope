#!/usr/bin/env python3
"""realize_ppc: realize.py for the Xbox 360 compilers: from an abstract allocation edit to the C++ that realises it,
compiled with the PowerPC cl and compared word by word with the game's code.  Doc: docs/c2/realize.md "Xbox 360".

usage: realize_ppc.py edit SRC --func F EDIT [EDIT..] [--image GAME.pe --va VA --size N] [--want-regs v=r27,..]
                           [--top N] [--constructs a,b] [--jobs N] [--limit N] [--list] [--keep DIR] [-- <cl args>]
       realize_ppc.py --from-rasim auto|ANSWERS.txt|- SRC --func F [--image GAME.pe --va VA --size N]
                           [--want-regs v=r27,..] [--max-answers N] [--max-compiles N] [--pairs 0|1|2] [-- <cl args>]
       --c2 6251 (XDK 6274's 14.00.6251) or --c2 xbox360 (15.00.8153; the default, as x360check's).

The catalogue, the edit syntax, the verdicts (exact / yes / no, `also:`), the code cost columns (code / bag / regs)
and the pipeline's three stages are realize.py's (its usage text and docs/c2/realize.md); this tool changes what is
compiled and what it is compared with:

  - each variant is compiled and traced with the Xbox 360 c2 build (`c2trace.py regs`'s hooks); blocks map to source
    lines through that compile's IL (lines relative to the function, as on x86: block B of `regs --why`);
  - the code columns are taken from the traced compile's object (the function's words disassembled), with the
    PowerPC registers (r, fp, cr, vr) masked;
  - with --image / --va / --size each variant's object is compared with the game's function the way x360check.py
    does (instruction words, relocations by kind): `bdiff` = the words that differ, 0 = MATCH (what --from-rasim
    stops at). rdiff is the same count here (no register-insensitive score for PowerPC yet);
  - `--from-rasim auto` needs no listing of the original: the wanted registers are read off the word compare (each
    differing word whose instruction is the game's up to registers votes ours -> the game's register; a variable that
    has that register gets it as its want; --want-regs overrides), then `rasim need SNAP reg:V=R ..` on the base
    compile's snapshot answers, and realize.py's pipeline realises the answers. Wanted float registers (fp..) and
    vector registers (vr..) are printed with the `rasim need --class 1` / `--class 5` command and not realised (the
    catalogue maps the integer pass's blocks).

Variants are kept in work/realize/<tu>-<dirhash>@<build>/ (or --keep DIR), each with its object, listing and trace.
"""
import os, re, struct, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
XBOX = {"15.00.8153-xbox360": ("15.00.8153", "xbox360", "8153", "xenon"),
        "14.00.6251-xbox360": ("14.00.6251", "6251", "xbox360-6251", "xenon-6251", "xdk6274")}
if "--c2" in sys.argv[:-1]:                    # before c2trace / c2build are imported: they read C2_BUILD then
    _i = sys.argv.index("--c2")
    os.environ["C2_BUILD"] = sys.argv[_i + 1]
    del sys.argv[_i:_i + 2]
if not any(os.environ.get("C2_BUILD", "") in n or os.environ.get("C2_BUILD", "") == b for b, n in XBOX.items()):
    if os.environ.get("C2_BUILD"):
        sys.exit("realize_ppc: C2_BUILD=%s is not an Xbox 360 build (6251 or xbox360); for x86 use realize.py"
                 % os.environ["C2_BUILD"])
    os.environ["C2_BUILD"] = "15.00.8153-xbox360"

import argparse
import c2trace, c2regs, realize, x360check
from image import ROOT

PPCREG = re.compile(r"\b(?:r\d+|f\d+|fp\d+|cr\d|vr\d+|v\d+)\b")


def obj_words(obj, func):
    """(code bytes, relocations) of func in a PowerPC object, trailing padding cut."""
    _nm, code, rel = x360check.Obj(obj).function(None, func)
    code = code[:len(code.rstrip(b"\0")) + (-len(code.rstrip(b"\0")) % 4)]
    return code, rel


def ppc_instrs(code):
    return [tuple((x360check.dis_word(code[o:o + 4], o) + " ").split(" ", 1)) for o in range(0, len(code), 4)]


class PFn(realize.Fn):
    """realize.Fn with the instructions read from the compile's object: x86's listing parser has nothing to read."""

    def __init__(self, fn, asm_text, asm_path, obj):
        super().__init__(fn, asm_text, asm_path)
        # the IL's line numbers count from 1 at the function's first line; the catalogue's statement offsets
        # (Ctx.lineoff) from 0 there (0x828E9068: IL line 6 is `int v = other->Vf1();`, lineoff 5)
        self.blocks = [(b, w, P, [x - 1 for x in ls]) for b, w, P, ls in self.blocks]
        self.obj = obj
        try:
            self.words, self.rel = obj_words(obj, self.name)
        except (Exception, SystemExit):
            self.words, self.rel = b"", {}
        ins = [(m, o.strip()) for m, o in ppc_instrs(self.words)]
        # branch targets are offsets in the function: one inserted word moves every later target
        norm = lambda o: re.sub(r"\b0x[0-9a-f]+\b", "#", o) if o and o.split(",")[-1].strip().startswith("0x") else o
        self.instrs = ins
        self.code = [(m, norm(o)) for m, o in ins]
        self.masked = [(m, PPCREG.sub("r", o)) for m, o in self.code]
        self.bag = sorted(self.masked)
        self.shape = list(self.masked)


class PTrace(realize.Trace):
    def funcs(self, pat=""):
        txt = open(self.asm, errors="replace").read() if os.path.exists(self.asm) else ""
        obj = os.path.splitext(self.asm)[0] + ".obj"
        return [PFn(f, txt, self.asm, obj) for f in c2regs.parse(self.log, pat)]


class PCtx(realize.Ctx):
    """realize.Ctx compiled with the Xbox 360 cl and scored against the game image."""

    def __init__(self, a, cl):
        self.img = None
        if a.image:
            if not (a.va and a.size):
                sys.exit("realize_ppc: --image needs --va and --size")
            base, mem = x360check.image(a.image)
            self.va, self.size = int(a.va, 16), int(a.size, 0)
            self.img = bytes(mem[self.va - base: self.va - base + self.size])
        a.asm_vs = None
        super().__init__(a, cl)
        self.no_auto = True                    # MSVC 14.00/15.00 Xbox 360 lack C++11 auto type deduction
        self.orig = self.img                   # realize prints and stops on scores when orig is set

    def build(self, tag, edits, tail):
        d = os.path.join(self.out, tag)
        os.makedirs(d, exist_ok=True)
        p = os.path.join(d, tag + ".cpp")
        open(p, "w").write(self.variant_text(edits, tail))
        mute = getattr(sys.stdout, "tl", None)
        if mute is not None and tag != "base":
            mute.on = True
        try:
            t = PTrace(p, self.cl, keep=d)
        finally:
            if mute is not None:
                mute.on = False
        return t.func(getattr(self, "func", None) or c2trace.func_decl(self.a.func)), p

    def diffs(self, f):
        if self.img is None or not f.words:
            return None
        code = f.words[:max(self.size, len(f.words))]
        return x360check.compare(code, f.rel, self.img, self.va)

    def bdiff(self, f):
        d = self.diffs(f)
        return None if d is None else len(d)

    regdiff = bdiff                            # the ranking score (realize: rdiff); the same word count here

    def oldreg(self, f):                       # printed beside: the differing words that differ in registers only
        d = self.diffs(f)
        if d is None:
            return None
        return sum(1 for o, k, x, y in d if k in ("word", "register") and PPCREG.sub("r", x) == PPCREG.sub("r", y))


_PPC_COMM_DEST_OPS = frozenset((
    "add", "add.", "addo", "addo.", "and", "and.", "or", "or.", "xor", "xor.",
    "mullw", "mullw.", "mulhw", "mulhwu", "eqv", "nand", "nor",
    "fadd", "fadds", "fmul", "fmuls",
    "lwzx", "lbzx", "lhzx", "lhax", "lfsx", "lfdx", "lvx",
))
_PPC_COMM_STORE_OPS = frozenset(("stwx", "stbx", "sthx", "stfsx", "stfdx", "stvx"))
_PPC_COMM_CMP_OPS = frozenset(("cmpw", "cmplw", "fcmpu", "fcmpo"))


def _fpname(r):
    return re.sub(r"^v(\d+)$", r"vr\1", r) if r.startswith("v") else re.sub(r"^f(\d+)$", r"fp\1", r)


def _is_temp_name(v):
    return bool(re.match(r"^(?:t|imm|k\d+_|local)\d+$", v)) or v == "?"


def _is_comm_operand_swap(ours_ins, theirs_ins):
    """True if ours_ins and theirs_ins differ only by swapping two commutative source/index operands in place."""
    mp = (ours_ins + " ").split(" ", 1)
    tp = (theirs_ins + " ").split(" ", 1)
    mnem = mp[0].lower()
    if mnem != tp[0].lower():
        return False
    ops_a = [x.strip() for x in mp[1].split(",") if x.strip()]
    ops_b = [x.strip() for x in tp[1].split(",") if x.strip()]
    if len(ops_a) != len(ops_b):
        return False
    diff_idx = [i for i, (a, b) in enumerate(zip(ops_a, ops_b)) if a != b]
    if len(diff_idx) != 2:
        return False
    i1, i2 = diff_idx
    if ops_a[i1] != ops_b[i2] or ops_a[i2] != ops_b[i1]:
        return False
    if mnem in _PPC_COMM_DEST_OPS or mnem in _PPC_COMM_STORE_OPS:
        return i1 >= 1 and i2 >= 1 and len(ops_a) >= 3
    if mnem in _PPC_COMM_CMP_OPS:
        # Either `cmpw rA, rB` (2 ops) or `cmpw crN, rA, rB` (3 ops)
        if len(ops_a) == 2:
            return (i1, i2) == (0, 1)
        if len(ops_a) == 3:
            return (i1, i2) == (1, 2)
    return False


def _asm_offset_lines(c):
    """{byte_offset: 1-based source line in the compiled file} from base.asm's PROC..ENDP block, if available."""
    asm_path = getattr(c.base, "asm_path", None)
    if not asm_path or not os.path.exists(asm_path):
        return {}
    try:
        with open(asm_path, errors="replace") as stream:
            txt = stream.read()
    except OSError:
        return {}
    func = getattr(c, "func", "") or getattr(c.base, "name", "")
    m = None
    if func:
        m = re.search(r"^%s\s+PROC\b(.*?)^%s\s+ENDP" % (re.escape(func), re.escape(func)), txt, re.M | re.S)
    if m is None and func:
        # Fallback: match PROC line whose symbol contains the undecorated name.
        short = func.split("@@")[0].lstrip("?")
        if short:
            m = re.search(r"^(\S*%s\S*)\s+PROC\b(.*?)^\1\s+ENDP" % re.escape(short), txt, re.M | re.S)
    if m is None:
        return {}
    body = m.group(m.lastindex)
    cur_line = None
    out = {}
    for ln in body.splitlines():
        lm = re.match(r";\s*(\d+)\s*:", ln)
        if lm:
            cur_line = int(lm.group(1))
        om = re.match(r"\s+([0-9a-fA-F]+)\t", ln)
        if om and cur_line is not None:
            out[int(om.group(1), 16)] = cur_line
    return out


def _snap_regs_by_class(snap, cls):
    """{var_name: [reg, ...]} from a rasim snapshot's pops for the given register class (0=int, 1=float)."""
    regs = {}
    for p in (snap or {}).get("pops", []):
        if p.get("cls", 0) != cls:
            continue
        r = p.get("reg")
        if not r or r in ("spill", "defer", "none"):
            continue
        nm = p.get("name", "?").split("@p")[0].split("#")[0]
        regs.setdefault(nm, []).append(r)
    return regs


def _unique_temp_for_reg(snap, ours):
    """Return temp name `tN` if it is the sole int-class pop holding register `ours`, else None."""
    hits = [
        p for p in (snap or {}).get("pops", [])
        if p.get("cls", 0) == 0 and p.get("reg") == ours
    ]
    if len(hits) != 1:
        return None
    nm = hits[0].get("name", "?").split("@p")[0].split("#")[0]
    if re.match(r"^t\d+$", nm) and hits[0].get("kind") == "temp":
        return nm
    return None


def analyze_image_diffs(c):
    """Analyze register-only word diffs against the game image.
    Returns dict with int_wants, fp_wants, int_notes, fp_notes, swaps.
    """
    snap = getattr(c.base, "snap", None) or {}
    off_line = _asm_offset_lines(c)
    src_lines = (getattr(c, "prelude", "") + getattr(c, "text", "")).splitlines()
    int_votes, fp_votes, swaps = {}, {}, []
    for o, k, x, y in c.diffs(c.base) or []:
        if k not in ("word", "register") or PPCREG.sub("r", x) != PPCREG.sub("r", y):
            continue
        if _is_comm_operand_swap(x, y):
            swaps.append((o, x, y))
            continue
        pairs = [(_fpname(p), _fpname(q)) for p, q in zip(PPCREG.findall(x), PPCREG.findall(y)) if p != q]
        for p, q in pairs:
            if p.startswith("fp") or q.startswith("fp"):
                fp_votes.setdefault(p, {}).setdefault(q, []).append(o)
            else:
                int_votes.setdefault(p, {}).setdefault(q, []).append(o)

    def pick_vars(regs, ours, offs):
        cands = sorted(v for v, rs in regs.items() if not _is_temp_name(v) and ours in rs and len(set(rs)) == 1)
        if len(cands) <= 1:
            return cands, "exact" if cands else "unmapped"
        lines = {off_line[o] for o in offs if o in off_line}
        if not lines or not src_lines:
            return [], "ambig_noline:%s" % ",".join(cands)
        direct = [v for v in cands if any(re.search(r"\b%s\b" % re.escape(v), src_lines[ln - 1])
                                          for ln in lines if 0 < ln <= len(src_lines))]
        if direct:
            return direct, "direct_line"
        near_lines = {ln + d for ln in lines for d in (-2, -1, 0, 1, 2)}
        near = [v for v in cands if any(re.search(r"\b%s\b" % re.escape(v), src_lines[ln - 1])
                                        for ln in near_lines if 0 < ln <= len(src_lines))]
        if near:
            return near, "near_line"
        return [], "ambig:%s" % ",".join(cands)

    int_wants, int_notes = {}, []
    for ours in sorted(int_votes):
        vs = int_votes[ours]
        theirs = max(sorted(vs), key=lambda q: len(vs[q]))
        chosen, why = pick_vars(c.base.regs, ours, vs[theirs])
        if chosen:
            for v in chosen:
                int_wants[v] = theirs
        else:
            tname = _unique_temp_for_reg(snap, ours) if why == "unmapped" else None
            if tname:
                int_wants[tname] = theirs
            else:
                int_notes.append("%s->%s (%s)" % (ours, theirs, why))

    fp_regs = _snap_regs_by_class(snap, 1)
    fp_wants, fp_notes = {}, []
    for ours in sorted(fp_votes):
        vs = fp_votes[ours]
        theirs = max(sorted(vs), key=lambda q: len(vs[q]))
        chosen, why = pick_vars(fp_regs, ours, vs[theirs])
        if chosen:
            for v in chosen:
                fp_wants[v] = theirs
        else:
            fp_notes.append("%s->%s (%s)" % (ours, theirs, why))

    return dict(int_wants=int_wants, fp_wants=fp_wants, int_notes=int_notes, fp_notes=fp_notes, swaps=swaps)


def wanted_from_image(c):
    """{variable: the game's register} from the base's word compare: register-only differences vote ours -> theirs,
    scoped to differing source lines when multiple variables share a register."""
    return analyze_image_diffs(c)["int_wants"]


def ppc_answers(c, a):
    """The answers file for the pipeline: `rasim need SNAP reg:V=R ..` for the wanted integer registers."""
    import json
    snap = os.path.join(c.out, "base.json")
    with open(snap, "w") as stream:
        json.dump(c.base.snap, stream)
    if c.wantregs:
        # --want-regs explicitly overrides register inference from --image.
        wants = {v: _fpname(r) for v, r in c.wantregs.items()}
        info = None
    elif c.img is not None:
        info = analyze_image_diffs(c)
        wants = dict(info["int_wants"])
        for v, r in info["fp_wants"].items():
            wants.setdefault(v, r)
    else:
        wants, info = {}, None
    if info:
        for n in info["fp_notes"]:
            print("# float register diff (unmapped/ambiguous): %s; inspect with `rasim need %s --class 1 ...`" % (n, snap))
        for n in info["int_notes"]:
            print("# integer register diff (unmapped/ambiguous): %s" % n)
        if info["swaps"]:
            print("# operand-order swap diff(s): %d instruction(s) only swap commutative operands in place" % len(info["swaps"]))
    if not wants:
        if info and info["fp_notes"]:
            sys.exit("realize_ppc: no integer register to realise (float register diff only; see --class 1 note above)")
        if info and info["swaps"] and not info["int_notes"]:
            sys.exit("realize_ppc: no integer register to realise (operand-order swap only)")
        if info and info["int_notes"]:
            sys.exit("realize_ppc: no unambiguous integer register to realise (pass --want-regs V=rN)")
        sys.exit("realize_ppc: --from-rasim auto needs --want-regs or --image (no register differs from the game's)")
    ints = {v: r for v, r in wants.items() if not r.startswith(("fp", "vr"))}
    for v, r in wants.items():
        if r.startswith(("fp", "vr")):
            print("# %s register wanted: %s=%s; ask `rasim need %s --class %d reg:%s=%s` (not realised here)"
                  % ("float" if r.startswith("fp") else "vector", v, r, snap, 1 if r.startswith("fp") else 5, v, r))
    c.wantregs = dict(ints)
    print("# wanted: %s%s" % (" ".join("%s=%s" % kv for kv in ints.items()) or "-",
                              " (read off the word compare)" if not a.want_regs else " (--want-regs override)"))
    if not ints:
        sys.exit("realize_ppc: no integer register to realise")
    r = subprocess.run([realize.RASIM, "need", snap] + ["reg:%s=%s" % kv for kv in ints.items()],
                       capture_output=True, text=True)
    text = r.stdout
    if "nothing found" in text and not a.no_partial:
        text += realize.partial_answers(c, snap, text)
    p = os.path.join(c.out, "answers.txt")
    with open(p, "w") as stream:
        stream.write(text)
    return p


def main():
    sys.stdout.reconfigure(line_buffering=True)
    sys.stdout = realize._Mute(sys.stdout)
    argv = sys.argv[1:]
    cl = []
    if "--" in argv:
        k = argv.index("--")
        argv, cl = argv[:k], argv[k + 1:]
    ap = argparse.ArgumentParser(usage=__doc__)
    ap.add_argument("cmd", nargs="?", choices=("edit",), default="edit")
    ap.add_argument("src")
    ap.add_argument("edits", nargs="*")
    ap.add_argument("--func", default="")
    ap.add_argument("--image", help="the game's PE image (x360img.py pe GAME.xex OUT.pe)")
    ap.add_argument("--va", help="the function's address in the image (hex)")
    ap.add_argument("--size", help="its size in bytes")
    ap.add_argument("--from-rasim", help="auto | ANSWERS.txt | - (the output of rasim need / want)")
    ap.add_argument("--want-regs", help="v=r27,i=r26: the registers wanted (default with --image: read off the compare)")
    ap.add_argument("--top", type=int, default=12)
    ap.add_argument("--jobs", type=int, default=3)
    ap.add_argument("--limit", type=int)
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--keep")
    ap.add_argument("--constructs", help="comma-separated construct names (default: all catalogued for the edit kind)")
    ap.add_argument("--max-answers", type=int, default=12)
    ap.add_argument("--max-compiles", type=int, default=60)
    ap.add_argument("--pairs", type=int, default=1)
    ap.add_argument("--pair-code", type=int, default=4)
    ap.add_argument("--pair-slack", type=int, default=0)
    ap.add_argument("--with-store", action="store_true")
    ap.add_argument("--no-partial", action="store_true")
    ap.add_argument("--no-callee", action="store_true")
    a = ap.parse_intermixed_args(argv)
    for k, v in dict(asm_vs=None, asm_func=None, regmap=None, from_model=None, keys=False, keys_from=None,
                     hoist_mem=False).items():
        setattr(a, k, getattr(a, k, v))
    if not cl:
        cl = ["/O2"]
    print("# c2 %s" % c2trace.c2build.name())
    c = PCtx(a, cl)
    if c.img is not None:
        d = c.diffs(c.base)
        print("# base: %d of %d words differ from the game's %08x" % (len(d), c.size // 4, c.va) if d is not None
              else "# base: no object code for %s" % c.func)
    if a.from_rasim:
        if a.from_rasim == "auto":
            a.from_rasim = ppc_answers(c, a)
        return realize.cmd_pipeline(c, a)
    if not a.edits:
        sys.exit("realize_ppc: give an EDIT (or --from-rasim)")
    return realize.cmd_edit(c, a)


if __name__ == "__main__":
    sys.exit(main())
