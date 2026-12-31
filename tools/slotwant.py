#!/usr/bin/env python3
"""Frame-colouring inverse: which source edit gives the stack-slot layout the original has.  Doc: docs/c2/slotwant.md

usage: slotwant.py [--c2 BUILD] <src> --func F (--asm-vs ORIG.s | --image EXE --va VA | --want W ...) [--want W ...]
                   [--max-compiles N] [--jobs J] [--depth 1|2|3] [--no-verify] [--keep DIR] [-- <cl args>]
       slotwant.py <src> --func F --diag (--asm-vs ORIG.s | --image EXE --va VA)     the derived wants only

The compiler is cl 14.00 unless `--c2 BUILD` (13.10, 15.00, 17.00 ..) or C2_BUILD says otherwise: a source written
for a later cl fails in the default one (`error C3861`, then `no log: the compile failed before c2 ran`).

c2trace.py slots says why each element got its slot (the packer's tries) and replays the packer (docs/c2/slots.md).
This tool runs the other way, in four steps:

  1. the want. Explicit (--want, repeatable; NAME = a listing name such as _namebuf$118012, a name stem, L<line>
     (the element first referenced on that line) or #IDX; $T and tv temporaries are best named by L<line>):
       with:A,B     A shares B's slot (one colour)          apart:A,B    A and B in different slots
       at:A=OFF     A at packer offset OFF                  frame=N      the frame (sub esp) is N bytes
       ncol:SIZE=N  N colours of SIZE bytes
     or derived from the original (--asm-vs / --image): its frame size, and for elements whose slot the original's
     aligned code shows (2+ votes, a majority) every pair that shares a slot in one listing and not in the other
     (pairs are shift-invariant: an extra slot of the original at the bottom of the frame moves every offset below
     it, not which elements share). --diag prints them; name the ones that matter with --want;
  2. why: for each unmet with:A,B, the packer's decision for the one of A, B it visits later (X; Y the other): the
     colour Y was in at X's visit (not made yet / refused for size / for a conflict with member M / X took a newer
     colour first). The inputs that decide it are the packer's (slots.md section 1): element size (the visiting
     order is size ascending, and a colour admits at most twice its size), use count (visiting order within a size;
     the key 1000*uses/size orders colours when T > 128), and the conflict sets (LiveOnDef: overlapping lifetimes);
  3. the model inverse: single model edits, then pairs of the most promising ones, replayed with c2slots.Model and
     scored by the wants met, then the frame size, then the number of other elements moved. Edits:
       size:X=N  (halved, doubled, quartered)    uses:X=N (+-1..3, either end of its run)
       conf-:X,M (a refusal on X's way to the wanted colour; join:X>Y removes every conflict with Y's colour)
       conf+:X,M (a member of the colour X joined)
       add:bridgeN (the wanted colour is too small for X: an element of N bytes the original has and we lack)
     --depth 3 extends the 10 best pairs by a third edit. With an original, the second score component is the number
     of large well-voted elements whose slot-mates are the original's;
  4. levers: each model edit becomes the source edits that make it (catalogue LEVERS below), on the declarations and
     uses of the named elements, written so that no source line moves (the listing's line numbers stay valid and the
     variants' elements are matched to the base's by name stem, line and size). Every lever variant is compiled with
     the slots trace (--jobs at once, at most --max-compiles) and judged on what it really did: the wants met in the
     traced packing, the frame size, the elements whose slot moved, and bdiff against the original's code.

LEVERS (source edits; what they move in the packer; scope levers only for address-taken elements, a `lea` of them in
our listing: any other element lives from its definitions to its uses whatever its scope):
  narrow:X     wrap X's declaration .. the statement of its last use in its own `{ }` block: an address-taken X is
               then dead after the block (a function-scope one lives over its whole scope)         -> conf-:X,*
  narrow-late:X  the same, with X's declaration moved down to the statement of its first use (no initializer) -> conf-
  widen:X      X's declaration moved up to the start of the function body (builtin or array type, no initializer):
               an address-taken X then lives from the start                                          -> conf+:X,*
  share:X,Y    one variable for both: Y's declaration deleted and its uses renamed to X, X widened to the block that
               holds both (same declared type)                                                      -> one element
  init:V       for a want that names a compiler temporary of the statement `V = EXPR;`, V declared `T V;` before
               it: `T V = EXPR;` (the result built in V, no temporary copied to it: the expression's temporaries,
               the arguments of an inlined call, get other partners)                       -> one element fewer
  size:X=N     an array's dimension changed (X's type is the original's: check it against what the code needs)
uses:/pos: edits have no catalogue lever (a use count is the number of frame operands in the final code); they are
printed as the model's answer only.

Variants live in work/slotwant/<stem>-<hash>/v<k>/ (the variant's source, its listing, snapshot and trace log).

The tool is the Rust crate tools/c2rs/crates/slots (`c2scope slotwant`; `--help` prints its options). This file starts
it, and gives c2force.py the readings of the original's frame it shares with it.
"""
import os, subprocess, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import c2slots as CS
import engine


def frame_alloc(ins):
    """The prologue's frame allocation in bytes ([(mnemonic, operands)]): `sub esp, N`, or `mov eax, N` + __chkstk."""
    return CS._ask("frame_alloc", ins=[list(x) for x in ins])


def our_frame(asm, func):
    return CS._ask("our_frame", asm=asm, func=func)


def orig_keys_ourdepth(s, asm, ins):
    """{element: [(key, votes)]}: the original's slots with OUR push depth at each aligned instruction (x86 ESP)."""
    return dict(CS._ask_listing("orig_keys_ourdepth", snap=CS._sent(s), asm=asm, ins=[list(x) for x in ins]))


def merge_orig(om, votes):
    """Per element the reading whose top key has the larger share of its votes."""
    got = CS._ask("merge_orig", om=[[i, o, n, t] for i, (o, n, t) in om.items()], votes=list(votes.items()))
    return {i: (o, n, t) for i, o, n, t in got}


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    exe = engine.engine_exe()
    sys.stdout.flush()
    return subprocess.call([exe, "slotwant"] + argv, env=CS.engine_env())


if __name__ == "__main__":
    import c2trace  # noqa: F401  (takes --c2 and --unit / --f3pack out of argv)
    sys.exit(main())
