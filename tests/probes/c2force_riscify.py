# c2force `riscify FUNC K REG|none` (docs/c2/c2force.md "Riscify"; cl 13.10 only, regalloc.md 6.6): the register
# Riscify's K-th GetReg call gives the load it splits off a memory operand, or no split. tests/data/c2force/riscify.c,
# riscifydrv.c (the forced programs print what the unforced ones print).
import re as _re, subprocess as _sp, sys as _sys, tempfile as _tf


def _c2rg(*args):
    r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2force.py")] + list(args), capture_output=True,
                text=True, cwd=HERE)
    if VERBOSE:
        print(r.stdout[-3000:], r.stderr[-2000:])
    return r.stdout + r.stderr


def _rgx(out):
    """{K=REG: outcome word} from c2force's riscify lines."""
    return {"%s=%s" % (m.group(1), m.group(2)): m.group(3) for m in _re.finditer(
        r"^  riscify call (\d+)\s+(\S+)\s+(applied|REFUSED|not reached)", out, _re.M)}


def c2force_riscify_tests():
    rp = ((_c2b.get("force") or {}).get("riscify") if _c2b.table() is not None else None)
    if lacking("regs") or X64 or ARCH:
        skip("c2force riscify (4 checks)", lacking("regs") or "x86 only")
        return
    if not rp:
        skip("c2force riscify (4 checks)", "13.10 only (14.00 / 15.00 have no Riscify)")
        return
    _sys.path.insert(0, os.path.join(HERE, "tools"))
    D = os.path.join(HERE, "tests", "data", "c2force")
    src, drv = os.path.join(D, "riscify.c"), os.path.join(D, "riscifydrv.c")
    eq = lambda o: bool(_re.search(r"outputs EQUAL", o))
    k1 = _tf.mkdtemp(prefix="c2force_rg1_")
    out = _c2rg(src, "--func", "rsp", "--force", "riscify:5=ebx", "--force", "riscify:2=esi", "--run", drv, "--keep", k1)
    check("c2force riscify rsp: call 5 (p[i] |= b, edx) -> ebx and call 2 (q[2]'s load, edx) -> esi applied, the "
          "cursor moved with them; run equal",
          (_rgx(out), bool(_re.search(r"riscify call 5 .*edx -> ebx", out)), eq(out)),
          ({"5=ebx": "applied", "2=esi": "applied"}, True, True))
    out = _c2rg(src, "--func", "rsp", "--force", "riscify:5=none", "--force", "riscify:1=esi", "--force", "riscify:7=esi",
                "--force", "riscify:40=eax", "--run", drv)
    check("c2force riscify rsp: call 5 none (not split: 22 -> 20 instructions) applied; call 1 refused reset (its "
          "block's first call); call 7 esi refused busy; call 40 not reached; run equal",
          (_rgx(out), bool(_re.search(r"\(22 -> 20 instructions\)", out)),
           bool(_re.search(r"riscify call 1 .*REFUSED .*reset", out)),
           bool(_re.search(r"riscify call 7 .*REFUSED .*busy", out)), eq(out)),
          ({"5=none": "applied", "1=esi": "REFUSED", "7=esi": "REFUSED", "40=eax": "not reached"}, True, True, True,
           True))
    # the derive finds it from bytes: the forced rsp as the original
    import capstone as _cs
    import coff as _coff
    secs, syms, _ = _coff.parse_coff(os.path.join(k1, "forced", "riscify.obj"))
    si, off = syms["_rsp"]
    orig = os.path.join(k1, "orig_rsp.s")
    with open(orig, "w") as f:
        for i in _cs.Cs(_cs.CS_ARCH_X86, _cs.CS_MODE_32).disasm(secs[si]["data"][off:], off):
            f.write("%08x %s %s\n" % (i.address, i.mnemonic, i.op_str))
            if i.mnemonic == "ret":
                break
    out = _c2rg(src, "--func", "rsp", "--asm-vs", orig, "--derive", "riscify")
    check("c2force riscify --derive riscify: the forced rsp (calls 5 and 2 moved) as the original: the search finds "
          "both lines (the second as a pair or on top of the first), bdiff 0",
          (sorted(_re.findall(r"^#   riscify \S+ (\d+ \w+)   \(", out, _re.M) +
                  _re.findall(r"^#   pair: riscify \S+ (\d+ \w+)", out, _re.M)) or
           sorted(_re.findall(r"^  riscify call (\d+)\s+(\w+)\s+applied", out, _re.M)),
           bool(_re.search(r"forced bdiff 0 rdiff 0$", out, _re.M))),
          (["2 esi", "5 ebx"], True))
    out = _c2rg("--hookchk")
    check("c2force --hookchk: the riscify point (GetReg: entry, cursor, register list, ret 8) with the others",
          [dict(_re.findall(r"^(\S+)\s+(ok|.+)$", out, _re.M)).get(b) for b in ("13.10.3077", "13.10.3052")],
          ["ok", "ok"])


c2force_riscify_tests()
