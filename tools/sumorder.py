#!/usr/bin/env python3
"""sumorder: the C++ edit that turns a commutative sort (an x87 sum, a product) round.  Doc: docs/c2/sumorder.md

usage: sumorder.py SRC --func F --asm-vs ORIG.s [--why | --list] [--classes A,B] [--depth 3] [--names 24] [--beam 400]
                   [--max-compiles 400] [--verify 24] [--jobs 2, the most] [--out DIR] [--json FILE] [--c2 BUILD] [-- <cl args>]

`symkeys.py sites --asm-vs` says which sorts are WRONG; this says why each one is and searches the source for an edit.
  1. per WRONG sort: both passes' weights, the part that decides (SU, count, hash, a tie), and the keys that would give
     the wanted order (--why stops here: one traced compile);
  2. each source construct that can move a key, at every place it fits (--list prints them, no compile), traced once:
     does the code stay, and what does it do to the symbol stream;
  3. all combinations of up to --depth of them, predicted from those effects without a compile (all pairs; from three
     on the --beam best); the --verify best that give every wanted order and keep the right ones are compiled.
A candidate's files (source, log, listing) are removed when it is scored, and none goes into the compile cache.
The best source is written to --out (work/sumorder/<unit>-<hash>) and printed as a patch.
Exit status: 0 an edit gives bdiff 0 (or nothing was WRONG), 3 an edit is nearer, 4 none found (the table says what was
tried), 2 usage. The search is Rust (`c2scope sumorder`); this program starts it, and it starts this one for the traces.
"""
import hashlib, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import c2trace


def worker(func, orig_s, cl):
    """{"src", "out", "keep"} lines on stdin; each unit's trace goes to `out` as opsites' engine reads it, the compile's files
    to `keep`; {} or {"error"} back. The engine removes them."""
    import io
    import opsites, tsweep
    say = sys.stdout
    orig = tsweep.orig_instrs(orig_s)
    for line in sys.stdin:
        q = json.loads(line)
        os.makedirs(q["keep"])
        sys.stdout = said = io.StringIO()               # the compiler's messages
        try:
            funcs, b = opsites.trace_bundle(q["src"], cl, keep=q["keep"], func=func)
            sel = [f for f in funcs if f.name and c2trace.func_match(func, f.name)]
            sel = [f for f in sel if f.name == func] or sel
            if len(sel) != 1:
                raise SystemExit("--func %s selects %d functions of the unit" % (func, len(sel)))
            if not b["funcs"][sel[0].name].get("listing"):
                raise SystemExit("no listing of %s" % sel[0].name)
            with open(q["out"], "w") as fp:
                json.dump(opsites.rust_payload(sel[0].export_rec, b["funcs"][sel[0].name], orig), fp)
            ans = {}
        except (SystemExit, OSError, ValueError, KeyError, RuntimeError) as e:
            cl_says = [x.split(" : ", 1)[-1] for x in said.getvalue().splitlines() if ": error " in x or ": fatal error " in x]
            ans = {"error": cl_says[0] if cl_says else str(e) or type(e).__name__}
        say.write(json.dumps(ans) + "\n")
        say.flush()


def main(argv):
    if not argv or "-h" in argv or "--help" in argv:
        print(__doc__)
        return 0 if argv else 2
    k = argv.index("--") if "--" in argv else len(argv)
    own, cl = argv[:k], argv[k + 1:]
    if own[:1] == ["--worker"]:
        worker(own[own.index("--func") + 1], own[own.index("--asm-vs") + 1], cl)
        return 0
    src = next((x for i, x in enumerate(own) if not x.startswith("--") and (i == 0 or not own[i - 1].startswith("--")
                                                                          or own[i - 1] in ("--why", "--list"))), None)
    if src is None:
        sys.exit("sumorder: give SRC (--help)")
    if "--out" not in own:
        h = hashlib.sha1(os.path.abspath(src).encode()).hexdigest()[:8]
        out = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "work", "sumorder",
                           "%s-%s" % (os.path.splitext(os.path.basename(src))[0], h))
        os.makedirs(out, exist_ok=True)
        own += ["--out", out]
    import subprocess
    cl = ["/I" + os.path.dirname(os.path.abspath(src))] + cl          # the variants lie elsewhere
    return subprocess.call([c2trace.engine_exe(), "sumorder"] + own +
                           ["--worker-cmd", json.dumps([sys.executable, os.path.abspath(__file__)]), "--"] + cl,
                           env=dict(os.environ, C2_BUILD=c2trace.c2build.name()))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
