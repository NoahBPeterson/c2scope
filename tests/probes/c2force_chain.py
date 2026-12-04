# c2force `swap` on an address chain (docs/c2/c2force.md "Operand swaps"): an integer OPADD of three operands
# (`base + index + d`) is swapped with the two operands' weights exchanged, so the list stays sorted by weight (M&B
# 0x5094a0: without it `[esi+eax+0xa4]` became `[eax+esi]`). tests/data/c2force/chain.c, chaindrv.c.
import re as _re, subprocess as _sp, sys as _sys, tempfile as _tf


def _c2ch(*args):
    r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2force.py")] + list(args), capture_output=True,
                text=True, cwd=HERE)
    if VERBOSE:
        print(r.stdout[-3000:], r.stderr[-2000:])
    return r.stdout + r.stderr


def _chain_k(src, func, nth):
    """The ordinal K of func's nth three-operand OPADD sort ending in a constant (symkeys sites)."""
    r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "symkeys.py"), "sites", src, "--func", func,
                 "--asm-vs", os.devnull], capture_output=True, text=True, cwd=HERE)
    ks = _re.findall(r"^K +(\d+) +line +\d+ +\S+ .*ours: (?!.*\bfixed\b)\S.*, \S.*, iconst$", r.stdout, _re.M)
    return ks[nth] if len(ks) > nth else None


def c2force_chain_tests():
    sw = ((_c2b.get("force") or {}).get("swap") if _c2b.table() is not None else
          __import__("c2trace").FORCE14.get("swap"))
    if lacking("regs") or X64 or ARCH or not sw:
        skip("c2force swap on an address chain (2 checks)", lacking("regs") or "x86 builds with the swap point only")
        return
    src = os.path.join(HERE, "tests", "data", "c2force", "chain.c")
    drv = os.path.join(HERE, "tests", "data", "c2force", "chaindrv.c")
    d = _tf.mkdtemp(prefix="c2force_chain_")
    k = _chain_k(src, "_load2", 0)
    f = os.path.join(d, "load2.c2force")
    open(f, "w").write("swap _load2 %s\n" % k)
    out = _c2ch(src, "--func", "load2", "--directives", f, "--run", drv, "--keep", os.path.join(d, "k2"))
    check("c2force swap load2 (the load sorted first): applied to 3 operands, the code changes (bdiff 2) and runs "
          "the same",
          (k is not None, bool(_re.search(r"swap sort \d+ +applied .*\(3 operands\)", out)),
           bool(_re.search(r"against the unforced one: bdiff 2 ", out)), bool(_re.search(r"outputs EQUAL", out))),
          (True, True, True, True))
    k3 = _chain_k(src, "_load3", 0)
    f3 = os.path.join(d, "load3.c2force")
    open(f3, "w").write("swap _load3 %s\n" % k3)
    out = _c2ch(src, "--func", "load3", "--directives", f3, "--run", drv, "--keep", os.path.join(d, "k3"))
    check("c2force swap load3 (the product sorted first): applied; the run check says whether the offset survived "
          "(a known limit: lost on 13.10.3052)",
          (k3 is not None, bool(_re.search(r"swap sort \d+ +applied", out)),
           bool(_re.search(r"outputs (EQUAL|DIFFER)", out))), (True, True, True))


c2force_chain_tests()
