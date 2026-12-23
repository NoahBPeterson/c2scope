# c2force `dest FUNC K N` (docs/c2/c2force.md "The two-address destination"; cl 13.10.3052 only): which source a
# commutative two-address instruction overwrites. tests/data/c2force/dest.c, destdrv.c: every forced program must print
# what the unforced one prints (the first version of this kind compiled ds_dies, ds_live and ds_temps to wrong code).
import re as _re, subprocess as _sp, sys as _sys, tempfile as _tf


def c2force_dest_tests():
    if not (_c2b.table() is not None and (_c2b.get("force") or {}).get("dest")):
        skip("c2force dest (5 checks)", "cl 13.10.3052 only")
        return
    D = os.path.join(HERE, "tests", "data", "c2force")
    src, drv = os.path.join(D, "dest.c"), os.path.join(D, "destdrv.c")

    def run(func, *args):
        r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2force.py")] +
                    ([src, "--func", func] if func else []) + list(args), capture_output=True, text=True, cwd=HERE)
        if VERBOSE:
            print(r.stdout[-3000:], r.stderr[-2000:])
        return r.stdout + r.stderr

    def code(keep, func):
        """The function's instructions in the forced listing."""
        import tsweep
        return [" ".join(str(x) for x in i) if isinstance(i, (tuple, list)) else str(i)
                for i in tsweep.listing_instrs(os.path.join(keep, "forced", "dest.asm"), func)]

    eq = lambda o: "outputs EQUAL" in o
    word = lambda o: _re.findall(r"^  dest \d+ source \d\s+(applied|same|REFUSED|not reached)", o, _re.M)
    insns = lambda o: _re.search(r"\((\d+ -> \d+) instructions\)", o).group(1)

    out = run("ds_live", "--force", "dest:list")
    check("c2force dest:list: ds_live's add and xor, the call's result overwritten in both",
          _re.findall(r"^    K (\d+)\s+(\w+) line \d+: t\d+, _base; source (\d) ", out, _re.M),
          [("0", "add", "1"), ("1", "xor", "1")])

    k1 = _tf.mkdtemp(prefix="c2force_ds1_")
    out = run("ds_dies", "--force", "dest:0:2", "--run", drv, "--keep", k1)
    asm = "\n".join(code(k1, "_ds_dies"))
    check("c2force dest ds_dies: the variable, dead at the add, is overwritten (add esi, eax; no mov more); run equal",
          (word(out), insns(out), bool(_re.search(r"add\W+esi\W+eax", asm)), eq(out)),
          (["applied"], "20 -> 20", True, True))

    o0, o1 = (run("ds_live", "--force", "dest:%d:2" % k, "--run", drv) for k in (0, 1))
    check("c2force dest ds_live: the variable is read later, so c2 copies it first (one mov more); run equal",
          (word(o0), word(o1), insns(o0), insns(o1), eq(o0), eq(o1)),
          (["applied"], ["applied"], "24 -> 25", "24 -> 25", True, True))

    o0 = run("ds_temps", "--force", "dest:0:2", "--run", drv)
    o1 = run("ds_mask", "--force", "dest:0:2", "--force", "dest:1:2", "--run", drv)
    check("c2force dest: two temps (either is overwritten without a copy), and both xors of a masked field insert; "
          "run equal", (word(o0), "through a copy" in o0, word(o1), eq(o0), eq(o1)),
          (["applied"], False, ["applied", "applied"], True, True))

    o0 = run("ds_none", "--force", "dest:0:1", "--run", drv)
    o1 = run("ds_dies", "--force", "dest:0:1", "--run", drv)
    o2 = run(None, "--hookchk")
    check("c2force dest: not reached (no such instruction), same (c2's own choice), and --hookchk knows the point",
          (word(o0), word(o1), eq(o0), eq(o1), dict(_re.findall(r"^(\S+)\s+(ok|.+)$", o2, _re.M)).get("13.10.3052")),
          (["not reached"], ["same"], True, True, "ok"))


c2force_dest_tests()
