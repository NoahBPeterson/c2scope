#!/usr/bin/env python3
"""Dump one function's IL at the entry of chosen c2 passes.  Doc: docs/c2/tracer.md (`il`), docs/c2/il_tuple.md

usage: c2trace.py il <src> --func SUBSTR [--at PASS,PASS..] [--grep REGEX] [--count REGEX] [--plain] [--symtab | --symraw]
                    [--funcraw] [-- <cl args>]
       c2trace.py il <src> --func SUBSTR --diff PASS_A,PASS_B[,PASS_C..] [--addr] [-- <cl args>]
       c2trace.py il <src> --func SUBSTR --folded [--at PASS,PASS..] [-- <cl args>]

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

Only the I lines exist with --plain (the dump as it was before the notes). The default is the extended dump (`%+`):
14.00 and 13.10/15.00's il_spec already ends in `%+`; x64 builds keep `il_spec` plain for tools that parse plain
lines, and 19.38's table supplies the extended dump for this command as `il_xspec` (the other x64 builds print the
plain dump until their tables get one). `<line>` is the compiler's own tuple line offset (the word at lline: +0x14
on 14.00, +0x1c on 19.38), not an absolute file line; 19.38's front end counts an Allman `{` on its own line
differently from 17.00 (compiler convention, see port-1938.md).
--grep keeps only instruction (I, A, C, P) lines whose text matches (plus a per-pass header);
--count prints one line per pass with the number of matching I lines, which is the quickest way to see which pass
changes something. --folded lists the conditional branches that exist when c2 fixes the block order (the first
@LgBuildLoopGraph@8; --at FIRST,..,LAST names other passes) and are folded before code generation, each with the path that went with it: such a path
still decides the order (docs/c2/layout.md 3.3). Lines count from the function's first. --diff prints, per function, a unified diff of the IL between each consecutive pair of the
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

The IL's lines are read and the report is made by c2scope (tools/c2rs/crates/trace: il.rs, ilcmd.rs, symtab.rs); this
file runs the traced compiles. --grep and --count take Rust's regex syntax (no look-ahead, no back-references).
"""
import argparse, json, os, subprocess, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import c2trace

c2build = c2trace.c2build


def _hooks():
    """The selected build's passes and dump specs (crates/trace ilcmd.rs `IlHooks`)."""
    try:
        return json.loads(c2trace.engine().il_hooks(c2trace.ROOT, c2build.name()))
    except ValueError as e:
        sys.exit(str(e))


DEFAULT, SPEC = (lambda h: (h["default"], h["spec"]))(_hooks())      # the tools that read IL lines ask for SPEC


def cli_spec():
    """The dump `c2trace.py il` asks for: the extended one where the build has it."""
    return _hooks()["cli_spec"]


def parse(log, hooks, funcpat):
    """-> [(pass name, [IL lines], function)] for the functions funcpat selects, in event order."""
    return [(hooks[k]["name"], lines, fn) for k, lines, fn in c2trace.engine().il_dumps(log, funcpat or "")]


def report(args, log):
    """Prints what `c2scope trace ARGS..` says about the trace log (a text), or exits with its error."""
    r = subprocess.run([c2trace.engine_exe(), "trace"] + args + ["--c2", c2build.name()], input=log.encode("utf-8", "replace"),
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    sys.stdout.write(r.stdout.decode("utf-8", "replace"))
    if r.returncode:
        sys.exit(r.stderr.decode("utf-8", "replace").strip() or r.returncode)


def raw_trace(a, texts, cl):
    """The log of the second compile: the plain dump with raw words, for --leafkind (each operand's leaf kind) and
    --symtab (the SYMs, the alias dump's homes)."""
    env = {"C2TRACE_ILRAW": "16", "C2TRACE_ILSYMW": "24", "C2TRACE_PASDUMP": "1"} if a.symtab else {"C2TRACE_ILRAW": "3"}
    old = {k: os.environ.get(k) for k in env}
    os.environ.update(env)
    try:
        return c2trace.run_trace(a.src, texts, cl, keep=a.keep, func=a.func)[4]
    finally:
        for k, v in old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def main(argv):
    ap = argparse.ArgumentParser(prog="c2trace.py il", usage=__doc__.replace("%", "%%"))
    ap.add_argument("--func", required=True)
    ap.add_argument("--at")
    ap.add_argument("--grep")
    ap.add_argument("--count")
    ap.add_argument("--diff")
    ap.add_argument("--folded", action="store_true")
    ap.add_argument("--addr", action="store_true")
    ap.add_argument("--plain", action="store_true")
    ap.add_argument("--keep")
    ap.add_argument("--leafkind", action="store_true")
    ap.add_argument("--symtab", action="store_true")
    ap.add_argument("--symraw", action="store_true")
    ap.add_argument("--funcraw", action="store_true")
    ap.add_argument("src")
    argv, cl = c2trace.split_cl(argv)
    a = ap.parse_args(argv)
    a.symtab = a.symtab or a.symraw          # --symraw: --symtab with the whole SYM record
    if a.folded:
        if a.diff or a.grep or a.count:
            sys.exit("--folded is a report of its own: no --diff, --grep or --count with it")
        a.at = a.at or ("?LgBuildLoopGraph@@YIXPAUtagFUNC@@H@Z" if c2build.name().startswith(("15.00.3", "17.00"))
                        else "@LgBuildLoopGraph@8") + ",@dop2_Codegen@4"
    at = [p for p in (a.diff or a.at or ",".join(DEFAULT)).split(",") if p]
    if a.diff and len(at) < 2:
        sys.exit("--diff needs at least two passes: --diff PASS_A,PASS_B")
    hooks = _hooks()
    extended = hooks["cli_spec"].endswith("%+") and not a.plain
    plain = hooks["cli_spec"][:-1] if hooks["cli_spec"].endswith("%+") else hooks["cli_spec"]
    spec = plain + "+" if extended else plain
    if a.funcraw:                            # the F specs between the name and the IL dump
        if hooks["func_specs"] is None:
            sys.exit("c2 %s: no 'il_func' hooks in the build table: --funcraw is not ported" % c2build.name())
        head, _, tail = spec.rpartition(",")
        spec = ",".join([head] + hooks["func_specs"] + [tail])
    a.leafkind = a.leafkind and extended
    _img, hk, rc, out, log = c2trace.run_trace(a.src, [p + spec for p in at], cl, keep=a.keep, func=a.func)
    with tempfile.TemporaryDirectory(prefix="c2il_") as d:
        args = ["il", "-", "--func", a.func, "--passes", ",".join(h["name"] for h in hk)]
        if a.leafkind or a.symtab:
            args += ["--raw", os.path.join(d, "raw.log")]
            with open(args[-1], "w", errors="replace") as f:
                f.write(raw_trace(a, [p + plain for p in at], cl))
        if rc:
            sys.stdout.write(out)
        for o in ("grep", "count"):
            args += ["--" + o, getattr(a, o)] if getattr(a, o) else []
        args += ["--" + o for o in ("folded", "addr", "leafkind", "symtab", "symraw", "funcraw") if getattr(a, o)]
        report(args + (["--diff"] if a.diff else []), log)
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
