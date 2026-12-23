# c2force `dest FUNC K N` (docs/c2/c2force.md "The two-address destination"; cl 13.10.3052 only): which source a
# commutative two-address instruction overwrites. tests/data/c2force/dest.c, destdrv.c: every forced program must print
# what the unforced one prints (the first version of this kind compiled ds_dies, ds_live and ds_temps to wrong code).
import os as _os, re as _re, subprocess as _sp, sys as _sys, tempfile as _tf

_DSRC, _DDRV = (os.path.join(HERE, "tests", "data", "c2force", x) for x in ("dest.c", "destdrv.c"))


def _dsrun(func, *args):
    r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2force.py")] +
                ([_DSRC, "--func", func] if func else []) + list(args), capture_output=True, text=True, cwd=HERE)
    if VERBOSE:
        print(r.stdout[-3000:], r.stderr[-2000:])
    return r.stdout + r.stderr


def _dsword(o):
    return _re.findall(r"^  dest \d+ source \d\s+(applied|same|REFUSED|not reached)", o, _re.M)


def _orig_listing(obj, sym, path):
    """A forced object's function as an --asm-vs listing (capstone, up to its ret): the 'original' of a derive probe."""
    import capstone as _cs
    _sys.path.insert(0, os.path.join(HERE, "tools"))
    import coff as _coff
    secs, syms, _ = _coff.parse_coff(obj)
    si, off = syms[sym]
    md = _cs.Cs(_cs.CS_ARCH_X86, _cs.CS_MODE_32)
    with open(path, "w") as f:
        for i in md.disasm(secs[si]["data"][off:], off):
            f.write("%08x %s %s\n" % (i.address, i.mnemonic, i.op_str))
            if i.mnemonic == "ret":
                break
    return path


def c2force_dest_tests():
    if not (_c2b.table() is not None and (_c2b.get("force") or {}).get("dest")):
        skip("c2force dest (5 checks)", "cl 13.10.3052 only")
        return

    def code(keep, func):
        """The function's instructions in the forced listing."""
        import tsweep
        return [" ".join(str(x) for x in i) if isinstance(i, (tuple, list)) else str(i)
                for i in tsweep.listing_instrs(os.path.join(keep, "forced", "dest.asm"), func)]

    eq = lambda o: "outputs EQUAL" in o
    word = _dsword
    insns = lambda o: _re.search(r"\((\d+ -> \d+) instructions\)", o).group(1)

    out = _dsrun("ds_live", "--force", "dest:list")
    check("c2force dest:list: ds_live's add and xor, the call's result overwritten in both",
          _re.findall(r"^    K (\d+)\s+(\w+) line \d+: t\d+, _base; source (\d) ", out, _re.M),
          [("0", "add", "1"), ("1", "xor", "1")])

    k1 = _tf.mkdtemp(prefix="c2force_ds1_")
    out = _dsrun("ds_dies", "--force", "dest:0:2", "--run", _DDRV, "--keep", k1)
    asm = "\n".join(code(k1, "_ds_dies"))
    check("c2force dest ds_dies: the variable, dead at the add, is overwritten (add esi, eax; no mov more); run equal",
          (word(out), insns(out), bool(_re.search(r"add\W+esi\W+eax", asm)), eq(out)),
          (["applied"], "20 -> 20", True, True))

    o0, o1 = (_dsrun("ds_live", "--force", "dest:%d:2" % k, "--run", _DDRV) for k in (0, 1))
    check("c2force dest ds_live: the variable is read later, so c2 copies it first (one mov more); run equal",
          (word(o0), word(o1), insns(o0), insns(o1), eq(o0), eq(o1)),
          (["applied"], ["applied"], "24 -> 25", "24 -> 25", True, True))

    o0 = _dsrun("ds_temps", "--force", "dest:0:2", "--run", _DDRV)
    o1 = _dsrun("ds_mask", "--force", "dest:0:2", "--force", "dest:1:2", "--run", _DDRV)
    check("c2force dest: two temps (either is overwritten without a copy), and both xors of a masked field insert; "
          "run equal", (word(o0), "through a copy" in o0, word(o1), eq(o0), eq(o1)),
          (["applied"], False, ["applied", "applied"], True, True))

    o0 = _dsrun("ds_none", "--force", "dest:0:1", "--run", _DDRV)
    o1 = _dsrun("ds_dies", "--force", "dest:0:1", "--run", _DDRV)
    o2 = _dsrun(None, "--hookchk")
    check("c2force dest: not reached (no such instruction), same (c2's own choice), and --hookchk knows the point",
          (word(o0), word(o1), eq(o0), eq(o1), dict(_re.findall(r"^(\S+)\s+(ok|.+)$", o2, _re.M)).get("13.10.3052")),
          (["not reached"], ["same"], True, True, "ok"))


def c2force_dest_derive_tests():
    if not (_c2b.table() is not None and (_c2b.get("force") or {}).get("dest")):
        skip("c2force dest derive (2 checks)", "cl 13.10.3052 only")
        return
    word = _dsword
    k1 = _tf.mkdtemp(prefix="c2force_ds1_")
    _dsrun("ds_dies", "--force", "dest:0:2", "--keep", k1)

    # the derive: the forced ds_dies / the second line of ds_live as "the original", from the unforced source
    def derive(func, keep, *args):
        orig, wd = _os.path.join(keep, func + ".s"), _os.path.join(keep, func + ".c2force")
        _orig_listing(_os.path.join(keep, "forced", "dest.obj"), "_" + func, orig)
        o = _dsrun(func, "--asm-vs", orig, "--write-directives", wd, *args)
        live = [x for x in (open(wd).read().splitlines() if _os.path.exists(wd) else []) if x and x[0] != "#"]
        return "# verdict: MATCH (exit 0)" in o, live, o

    k2 = _tf.mkdtemp(prefix="c2force_ds2_")
    _dsrun("ds_live", "--force", "dest:1:2", "--keep", k2)
    a, b = derive("ds_dies", k1), derive("ds_live", k2, "--minimize")
    check("c2force dest derive (default kinds): from the original's listing alone, ds_dies' add and ds_live's xor (not its "
          "add); MATCH, no other kind derived, --minimize keeps the line",
          (a[:2], b[:2], "no other kind is derived" in a[2]),
          ((True, ["dest _ds_dies 0 2"]), (True, ["dest _ds_live 1 2"]), True))

    k3 = _tf.mkdtemp(prefix="c2force_ds3_")
    _dsrun("ds_dies", "--force", "dest:0:1", "--keep", k3)             # c2's own choice: the original is the stock code
    c = derive("ds_dies", k3)
    wd = _os.path.join(k1, "ds_dies.c2force")
    o = _dsrun("ds_dies", "--directives", wd, "--derive", "reg,dest", "--asm-vs", _os.path.join(k1, "ds_dies.s"))
    check("c2force dest derive: nothing against our own code; a given dest line is replayed and not derived twice",
          (c[1], word(o), "# verdict: MATCH (exit 0)" in o), ([], ["applied"], True))


c2force_dest_tests()
c2force_dest_derive_tests()
