#!/usr/bin/env python3
"""Try N one-line source variants and tabulate how close each one's code is to the original (the variant search:
write the alternatives into the source, every combination is compiled and scored; no script of your own needed).

Sweep a source template's alternatives and rank the variants by a number read from a c2 trace.

usage: tsweep.py <template.cpp> --func SUBSTR [--metric EXPR] [--show EXPR]... [--jobs 8] [--max 256] [--top 10]
                 [--asm-vs ORIG.s [--asm-func DECORATED]] [-- <cl args>]
       tsweep.py ... --metric inplace           rank by the original's instructions paired in place (see below)
       tsweep.py ... --search hill [--start 0,1,..] [--budget SEC] [--trials N] [--seed K]
                                                a grid over --max: one alternative changed at a time from the best

The template uses sweep.py's syntax: alternatives written `{{first<|>second<|>third}}`. Every combination is
compiled with the traced c2 (tools/c2trace.py) and scored by EXPR, a Python expression; lower is better (default
`(rdiff, bdiff)`, which needs --asm-vs; --asm-func defaults to --func; a tuple compares element by element). Use it
when the byte diff is a poor guide, i.e. when the fix is "make X outrank Y" or "get the cursor to eax at pick 7"
and every intermediate step looks like no progress in bytes. Names available in EXPR (and --show):

  prio(var)          priority of var's first pop in Color (the `regs` table)
  prio(var, k)       var's priority in Spillcosts pass k (largest piece if it was split; None if absent)
  reg(var, n=1)      register var's n-th popped piece got ('spill/defer' if none)
  pops(var)          number of popped pieces of var
  cur(n), sreg(n)    scratch pick n: the cursor before it, the register it got (the `scratch` table)
  rot(n)             1 if pick n moved the cursor
  off(n)             listing offset of pick n (None if 'gone')
  gone()             number of picks whose instruction is gone from the final code
  sat(offset)        register of the scratch pick at a listing offset (None if no scratch pick there, e.g. once
                     the value became a Color variable: use dst(offset) to score the register in the code)
  ins(offset)        our instruction at a listing offset ('mov eax, DWORD PTR [esi+672]'), dst(offset) its first
                     register (both need --asm-func)
  bdiff              the byte-faithful score against --asm-vs: whole instructions (mnemonic, registers,
                     displacements, immediates, operand order and size) left unmatched by an alignment, both sides
                     counted (a substitution 2, an insertion 1; only a displacement/immediate or a jump's target
                     wrong: 1); relocated addresses, call targets and alignment padding are masked
                     (docs/c2/tracer.md, `bdiff`)
  rdiff              bdiff up to register choice, frame-slot choice and scheduling moves: a register or local
                     slot is bound per value and only a read that disagrees with the binding counts; a moved
                     instruction 1; incoming arguments, displacements, immediates, the order of a callee-saved
                     save and base/index order still count. 0 = the original's code up to allocation and order
                     (a renaming ripple after one changed instruction no longer makes every later line count)
  regdiff            the same alignment over mnemonic + registers only (blind to displacements and immediates);
                     posdiff: the positional count over the common length
  ninstr, frame      the variant's instruction count and frame size (`sub esp, N` in its prologue, 0 without);
                     ninstr_orig the original's count (all three need --asm-vs). With --asm-vs and no --show the
                     table shows `ninstr` and `frame` beside the metric
  inplace            the original's instructions paired in place with ours after masking registers, frame slots
                     and targets: the `in place: N of M` of `neartriage.py --regions` (higher is nearer);
                     notinplace = ninstr_orig - inplace. `--metric inplace` is `(notinplace, bdiff)` with the
                     columns inplace, rdiff, bdiff, ninstr, frame. Use it on a draft that is still far (hundreds
                     of differing instructions, blocks missing or in another place): rdiff and bdiff align the
                     two whole functions once, and an edit that makes one block right can shift that alignment
                     and score worse; inplace pairs region by region and counts what is right where it stands.
                     Near a match (tens of differences, the same blocks) keep `(rdiff, bdiff)`: inplace is blind
                     to registers, slots and displacements, which is all that is left there
  hinge(x, t)        max(0, x - t): 0 once x <= t (e.g. hinge(prio('this',2), 79))

A variant whose metric raises (e.g. a name not found) scores as +inf and its error is shown.
EXPR is Python's expression syntax, evaluated by the engine: numbers, strings, True / False / None, tuples, lists, the
arithmetic, bit, comparison (chains, `in`, `is`) and boolean operators, `a if c else b`, the names above, max / min /
abs, indexing, slicing and the string methods startswith, endswith, find, count, split, strip, lower, upper, replace.
Example (Fallout 3 0x008e7d40):
  tsweep.py t.cpp --func FUN_00c7e9a0@SceneOwner \\
      --metric "hinge(prio('this',2), 79) + 10*(sat(0xa8)!='eax')" --show "prio('scene',2)" -- /TP /MT /GS /EHsc /Gy

The tool is the Rust crates tools/c2rs/crates/tsweep (the variants and the searches) and crates/listing (the listing
readers and the scores). This file starts it, and gives the Python tools that import from it the readers and scores.
"""
import json, os, re, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from image import ROOT
import c2trace                  # (takes --c2 and --unit / --f3pack out of sys.argv before the engine reads it)

# x64 (a build table with "arch": "x64", cl 17.00 x86_amd64)
X64 = c2trace.c2build.get("arch") == "x64"
# the registers of a disassembly's operands, for the tools that search them
_X64REG = r"r[abcd]x|r[sd]i|r[sb]p|r(?:[89]|1[0-5])[dwb]?|[sd]il|[sb]pl|"
REG = re.compile(r"\b(" + (_X64REG if X64 else "") + r"e?[abcd]x|[abcd][lh]|e?si|e?di|e?bp|e?sp|st\(\d\)|[xy]mm\d+)\b"
                 if X64 else r"\b(e?[abcd]x|[abcd][lh]|e?si|e?di|e?bp|e?sp|st\(\d\))\b")


def _engine():
    return c2trace.engine()


def _ask(call, **args):
    """One question to crates/listing (api.rs)."""
    return json.loads(_engine().listing(X64, json.dumps({call: args})))


def out_name(path, func=None):
    """The per-source variant directory name of tsweep, rwsweep, helpersweep and realize: `<stem>-<hash6>`
    (crates/tsweep, names.rs)."""
    return _engine().out_name(os.path.abspath(path), c2trace.c2build.name() if c2trace.c2build.table() else None, func)


def cl_errors(text, n=300):
    """The compiler's error lines from a failed compile's output, warnings dropped; the plain tail when no line says
    error."""
    return _engine().cl_errors(text, n)


class Instrs(list):
    """A function's instructions [(mnemonic, operands)] as the listing prints them, and what the readers know of them
    (crates/listing, asm.rs `Listing`)."""
    decoded = None          # per instruction (capstone mnemonic, operands, immediate relocated, displacement relocated)
    addrs = None
    va0 = None
    relocs = False          # True: the relocation flags come from the object, so a field without one is a constant
    listing = False         # True: our /FAsc listing (MASM operand order), not capstone text of the original
    jt = bt = None          # the jump tables' and byte index tables' contents where known: {address: target / byte}
    tabref = None           # {index: address of the table the instruction reads}
    labels = None           # {local label: address} (our listing)
    cold = None             # index of the first row of a cold part, or None
    dropped = None          # what the reader left out behind a jump table, or None
    symat = None            # {address: (the immediate's symbol, the displacement's symbol)} of relocated data fields

    def __init__(self, *a):
        super().__init__(*a)
        self.jt, self.bt, self.tabref, self.labels = {}, {}, {}, {}


def to_listing(x):
    """An Instrs (or a plain list of (mnemonic, operands)) as the crates' Listing in JSON."""
    def get(k, default=None):
        return getattr(x, k, default)
    symat, decoded = get("symat"), get("decoded")
    return dict(rows=[[t[0], t[1]] for t in x], decoded=decoded and [list(t[:4]) for t in decoded],
                addrs=get("addrs") and list(x.addrs), va0=get("va0"), relocs=bool(get("relocs")), listing=bool(get("listing")),
                jt=get("jt") or {}, bt=get("bt") or {}, tabref=get("tabref") or {}, labels=get("labels") or {},
                cold=get("cold"), dropped=get("dropped"), notes=list(get("notes") or []),
                symat=None if symat is None else [[a, n[0], n[1]] for a, n in symat.items()], walked=bool(get("walked")),
                frame_reg=get("frame_reg"))


def from_listing(d):
    """The crates' Listing as an Instrs."""
    out = Instrs(tuple(r) for r in d["rows"])
    out.decoded = None if d["decoded"] is None else [tuple(t) for t in d["decoded"]]
    for k in ("addrs", "va0", "relocs", "listing", "cold", "dropped", "notes", "walked", "frame_reg"):
        setattr(out, k, d[k])
    for k in ("jt", "bt", "tabref"):
        setattr(out, k, {int(a): b for a, b in d[k].items()})
    out.labels = d["labels"]
    out.symat = None if d["symat"] is None else {a: (i, m) for a, i, m in d["symat"]}
    return out


def listing_offsets(path, func):
    """{offset: 'mnemonic operands'} for our listing of func, the listing's text."""
    return dict(_ask("listing_offsets", path=path, func=func or ""))


def listing_instrs(path, func):
    """Our /FAsc listing's instructions of func (Instrs). KeyError: the listing has no such function."""
    return from_listing(_ask("listing_instrs", path=path, func=func or ""))


def canon_listing(mn, ops):
    """(mnemonic, operands) of one listing instruction in capstone's operand order and mnemonic (text only)."""
    return tuple(_ask("canon", mn=mn, ops=ops))


def cs_text(lst):
    """[(mnemonic, operands)] of a listing_instrs result as capstone writes the listing's code bytes (the form of the
    original's orig.s). Any other list (capstone text already) is returned as it is."""
    if not getattr(lst, "listing", False):
        return list(lst)
    return [tuple(x) for x in _ask("cs_text", listing=to_listing(lst))]


def listing_cs_offsets(path, func):
    """{offset: 'mnemonic operands'} like listing_offsets, in capstone's text (cs_text): what every position-by-position
    register comparison with the original's orig.s reads."""
    lst = listing_instrs(path, func)
    if lst and lst.addrs:
        return {a: (mn + " " + ops).strip() for a, (mn, ops) in zip(lst.addrs, cs_text(lst))}
    out = {}
    for o, t in listing_offsets(path, func).items():
        p = t.split(None, 1)
        mn, ops = canon_listing(p[0], p[1] if len(p) > 1 else "")
        out[o] = (mn + " " + ops).strip()
    return out


def _obj_relocs(asm, name):
    """Function-relative byte offsets covered by a relocation in the object next to the listing, or None without one."""
    got = _ask("obj_relocs", path=asm, name=name)
    return None if got is None else set(got)


_OVERRUN_SAID = set()


def orig_instrs(path):
    """The original's listing (lines 'VA mnemonic operands'), with a warning when it holds more than the function."""
    d, warning = _ask("orig_text", path=path)
    if warning and path not in _OVERRUN_SAID:
        _OVERRUN_SAID.add(path)
        sys.stderr.write(warning + "\n")
    return from_listing(d)


def _orig_instrs(path):
    """orig_instrs without the warning."""
    return from_listing(_ask("orig_text", path=path)[0])


def listing_overrun(ins):
    """Index of a `ret` behind which the listing runs into the next function, or None."""
    return _ask("overrun", rows=[[x[0], x[1]] for x in ins])


def _key(ins):
    """(mnemonic, registers) of one instruction; ("npad", ()) for an alignment pad."""
    m, regs = _engine().listing_key(X64, ins[0], ins[1])
    return (m, regs[0] if m in ("rep", "repe", "repne") else tuple(regs))


def _bshape(k):
    """bdiff's alignment shape of a key: the mnemonic and the registers of each operand."""
    m, regs = _engine().listing_shape(X64, list(k))
    return (m,) + tuple(tuple(r) for r in regs)


def address_range(ours, va0):
    """What bdiff masks as an image address: (low, high, constants). constants: the numbers of that range which our
    side holds in a field without a relocation."""
    lo, hi, known = _ask("address_range", listing=to_listing(ours), va0=va0)
    return lo, hi, frozenset(known)


def _addr_range(va0):
    return address_range([], va0)[:2]


def _bkey(d, rng):
    """bdiff's key of one decoded instruction under an address range."""
    return tuple(_engine().listing_bkey(X64, (d[0], d[1], bool(d[2]), bool(d[3])), rng[0], rng[1],
                                        set(rng[2]) if len(rng) > 2 else set()))


def _bside(lst, va0=None, rng=None):
    """(keys, {address: key index}, {key index: jump target address}) of one side."""
    rng = rng and [rng[0], rng[1], list(rng[2]) if len(rng) > 2 else []]
    keys, at, tg = _ask("bside", listing=to_listing(lst), va0=va0, range=rng)
    return [tuple(k) for k in keys], {int(a): b for a, b in at.items()}, {int(a): b for a, b in tg.items()}


def bkeys(lst, va0=None):
    """bdiff's keys of one side: instructions as normalised capstone text with the masked fields replaced (`A` an
    address, `T` a call target, `L` a jump target), a run of alignment pads as one ("npad",)."""
    return _bside(lst, va0)[0]


def _rs_side(lst, cs=None):
    """One listing as score.rs reads it (crates/listing); cs: its capstone text, for regdiff."""
    dec = getattr(lst, "decoded", None)
    has = dec is not None
    if dec is None:
        dec = [tuple(x) + (False, False) for x in lst]
    addrs, sym = getattr(lst, "addrs", None), getattr(lst, "symat", None)
    return dict(dec=[[d[0], d[1], bool(d[2]), bool(d[3])] for d in dec], addrs=list(addrs) if addrs else None,
                relocs=bool(getattr(lst, "relocs", False)), has_dec=has,
                symat=[[a_, n[0], n[1]] for a_, n in sym.items()] if sym else None,
                cs=[[x[0], x[1]] for x in cs] if cs is not None else [])


def _rs_score(ours, orig, want, win=8):
    """The engine's answer (crates/listing, score.rs) for two listings: {b: _bparts and its why rows, r: _rparts,
    reg: regdiff}, those in `want`."""
    reg = "reg" in want
    return _score(dict(va0=getattr(orig, "va0", None), win=win, want=list(want),
                       ours=_rs_side(ours, cs_text(ours) if reg else None),
                       orig=_rs_side(orig, list(orig) if reg else None)))


def _score(q):
    return json.loads(_engine().c2force("score", json.dumps(dict(q, x64=X64))))


def _tup(x):
    return tuple(_tup(y) for y in x) if isinstance(x, list) else x


def regdiff(ours, orig):
    """Aligned difference over mnemonic + registers: instructions not matched, counted on both sides. Our trailing lines
    past the last match are ignored."""
    return _rs_score(ours, orig, ("reg",))["reg"]


def bdiff(ours, orig):
    """The default score: instructions as the bytes encode them, relocated addresses, call targets and padding masked
    (docs/c2/tracer.md, `bdiff`). Needs listing code bytes (/FAsc) on our side; without them it is regdiff."""
    if getattr(ours, "decoded", None) is None and isinstance(ours, Instrs):
        return regdiff(ours, orig)
    return _bparts(ours, orig)["n"]


def addend_diffs(ours, orig):
    """The relocated data fields of ours that read another offset of their symbol than the original's: [(symbol, our
    address, the original's address, our addend, the original's addend or None, exchanged)]."""
    why = []
    _bparts(ours, orig, why)
    return why


def _bparts(ours, orig, why=None):
    """bdiff and its parts: n, fields, jumps, shifts, moved, addends; `why`, a list, gets addend_diffs' rows."""
    r = _rs_score(ours, orig, ("b",))["b"]
    if why is not None:
        why[:] = [tuple(x) for x in r["why"]]
    return {k: r[k] for k in ("n", "fields", "jumps", "shifts", "moved", "addends")}


def rdiff(ours, orig):
    """bdiff up to register renaming and scheduling: 0 is the original's instruction stream up to register choice and
    the order of independent instructions."""
    if getattr(ours, "decoded", None) is None and isinstance(ours, Instrs):
        return regdiff(ours, orig)
    return _rparts(ours, orig)["n"]


def _rparts(ours, orig, win=8, why=None):
    """rdiff and its parts: unmatched, moved, fields, reads, order, renamed. `why`, a list, gets (ours index, original
    index, ours name, original name, ours bound to, original bound to) per counted read."""
    r = _rs_score(ours, orig, ("r",), win)["r"]
    if why is not None:
        why.extend(_tup(x) for x in r["why"])
    return {k: r[k] for k in ("n", "unmatched", "moved", "fields", "reads", "order", "renamed")}


def _rscore(ka, kb, win=8, why=None):
    """_rparts on two sides' bdiff keys (bkeys)."""
    r = _score(dict(win=win, ka=[list(k) for k in ka], kb=[list(k) for k in kb]))["r"]
    if why is not None:
        why.extend(_tup(x) for x in r["why"])
    return {k: r[k] for k in ("n", "unmatched", "moved", "fields", "reads", "order", "renamed")}


def main():
    """`c2scope tsweep` with this command line. A caller that compiles another way (c2ltcg.py puts its link in place of
    c2trace.run_tool; C2TRACE_LTCG) gets the same code in this process, with its way of compiling."""
    argv = sys.argv[1:]
    cut = argv.index("--") if "--" in argv else len(argv)
    if "-h" in argv[:cut] or "--help" in argv[:cut]:
        print(__doc__)
        return 0
    sys.stdout.flush()
    sys.stderr.flush()
    ltcg = c2trace._Ltcg if os.environ.get("C2TRACE_LTCG", "") not in ("", "0") else None
    runners = c2trace._runners()
    if ltcg or any(runners.values()):
        return _engine().tsweep(ROOT, sys.executable, argv, runners["local"], runners["remote"], ltcg)
    return subprocess.call([c2trace.engine_exe(), "tsweep"] + argv,
                           env=dict(os.environ, C2SCOPE_PYTHON=sys.executable, C2_ROOT=ROOT))


if __name__ == "__main__":
    sys.exit(main())
