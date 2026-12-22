# c2force's return-value review (docs/c2/c2force.md "Return values"; the c2force audit of 2026-11-30, R1): a forced
# pick can leave a value in eax at the ret of a function our source declares void, so the bytes match a retail that
# returns that value. Offline checks of the data flow (ret_writers), the IL's return kind (il_return) and the review
# rule (return_review); compiled ones on tests/data/c2force/retval.c (sum is void, sum_r the same body returning s).
import json as _json, re as _re, subprocess as _sp, sys as _sys, tempfile as _tf


def _c2f(*args):
    """(exit status, stdout + stderr) of tools/c2force.py."""
    r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2force.py")] + list(args), capture_output=True,
                text=True, cwd=HERE)
    if VERBOSE:
        print(r.stdout[-3000:], r.stderr[-2000:])
    return r.returncode, r.stdout + r.stderr


def _orig_of(obj, sym, path):
    """A compiled object's function as an --asm-vs listing (capstone, up to its ret)."""
    import capstone as _cs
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


def c2force_retval_offline_tests():
    import c2force as C
    fam = C.RET_REGS["x86"]["eax"]
    # eax set on one path, a call last on the other: that ret holds no value the function computed on every path
    rows = [(0, "test", "ecx, ecx"), (2, "je", "0xa"), (4, "mov", "eax, dword ptr [ecx]"), (6, "jmp", "0xf"),
            (0xa, "call", "0x100"), (0xf, "ret", "")]
    one = C.ret_writers(rows, fam)
    rows2 = rows[:4] + [(0xa, "xor", "eax, eax")] + rows[5:]
    two = C.ret_writers(rows2, fam)
    entry = C.ret_writers([(0, "mov", "dword ptr [ecx], edx"), (2, "ret", "")], fam)
    # a tail call ends its path (no ret); al written counts for eax; a switch jump reaches every block start
    tail = C.ret_writers([(0, "test", "ecx, ecx"), (2, "jne", "0x6"), (4, "jmp", "<target>"), (6, "setne", "al"),
                          (9, "ret", "")], fam)
    sw = C.ret_writers([(0, "jmp", "dword ptr [ecx*4 + 0x40]"), (7, "mov", "eax, 1"), (0xc, "ret", ""),
                        (0xd, "mov", "eax, 2"), (0x12, "ret", "")], fam)
    check("c2force return review: ret_writers (a call on one path, eax set on both, the entry value, a tail call, "
          "al, a switch) (offline)",
          ([C.is_set(w) for _a, w in one], sorted(two[0][1]), [C.is_set(w) for _a, w in entry],
           [(a, sorted(w)) for a, w in tail], [(a, sorted(w)) for a, w in sw]),
          ([False], ["set@4", "set@a"], [False], [(9, ["set@6"])], [(0xc, ["set@7"]), (0x12, ["set@d"])]))
    il = {"void": ["P d560f0 OPENTRY d52d54", "I d567bc OPASSIGN 1 0 | t162:1004 <- _g:1004", "P d569c0 OPEXIT d52d54"],
          "int": ["I d510d8 OPRET 1 0 | <- t65:1004", "P d51200 OPEXIT d59d94"],
          "int64": ["I d57130 OPRET 1 0 | <- t66:1008"], "x87": ["I d57034 OPRET 1 0 | <- t64:5008"],
          "struct8": ["I d52100 OPRET 1 0 | <- _s:6008"], "char": ["I d5a068 OPRET 1 0 | <- t64:1001"],
          "none": ["I d567bc OPASSIGN 1 0 | t162:1004 <- _g:1004"]}
    check("c2force return review: il_return reads our return kind off OPRET / OPEXIT (void, int, __int64, x87, an "
          "8-byte struct, char, no exit) (offline)",
          {k: C.il_return(v)[0] for k, v in il.items()},
          {"void": "void", "int": "int", "int64": "int64", "x87": "x87", "struct8": "other", "char": "int",
           "none": None})
    # the rule: void, the forced code and retail leave eax set; forcing put it there (REVIEW), or stock does (NOTE)
    forced = [(0, "xor", "eax, eax"), (2, "add", "eax, dword ptr [esi + ecx*4]"), (5, "mov", "dword ptr [0], eax"),
              (0xa, "ret", "")]
    unforced = [(0, "xor", "eax, eax"), (2, "add", "ecx, dword ptr [esi + eax*4]"), (5, "mov", "dword ptr [0], ecx"),
                (0xb, "ret", "")]
    rv = C.return_review("x86", "void", "", forced, forced, unforced, [])
    same = C.return_review("x86", "void", "", forced, forced, forced, [])
    line = C.return_review("x86", "void", "", forced, forced, forced, ["reg _sum s eax"])
    slot = C.return_review("x86", "void", "", forced, forced, forced, ["reg _sum s eax", "slot _sum x -8"])
    intk = C.return_review("x86", "int", "", forced, forced, unforced, ["reg _sum s eax"])
    noret = C.return_review("x86", "void", "", forced, [(0, "mov", "dword ptr [0], ecx"), (6, "ret", "")], unforced, [])
    check("c2force return review: void + eax left set by forcing is REVIEW; the stock code's own temporary a NOTE, "
          "also with a line giving eax elsewhere (the same writers), but REVIEW beside a slot line; an int function or "
          "a retail without eax set at the ret: nothing (offline)",
          ([(s_, r) for s_, r, _t in rv], [(s_, r) for s_, r, _t in same], [(s_, r) for s_, r, _t in line],
           [(s_, r) for s_, r, _t in slot], intk, noret,
           "retail returns a value in eax; our source returns void" in (rv[0][2] if rv else "")),
          ([("REVIEW", "eax")], [("NOTE", "eax")], [("NOTE", "eax")], [("REVIEW", "eax")], [], [], True))
    check("c2force return review: REVIEW has its own exit status (7), apart from the other verdicts (offline)",
          (C.EXIT["REVIEW"], list(C.EXIT.values()).count(7)), (7, 1))


c2force_retval_offline_tests()


def c2force_retval_tests():
    if lacking("regs") or X64 or ARCH:
        skip("c2force return review (2 compiled checks)", lacking("regs") or "x86 only")
        return
    if c2build.table() is not None and "force" not in c2build.table():
        skip("c2force return review (2 compiled checks)", "no c2force table for this build (13.00.9044)")
        return
    # cl 12.00 gives the void sum's s eax itself (sum's stock code is sum_r's: nothing is forced, nothing to review):
    # there the pair is last / last_r, whose stock codes differ in s's register
    stem, fn = ("review_vc6", "last") if c2build.name() == "12.00.8966" else ("retval", "sum")
    src = os.path.join(HERE, "tests", "data", "c2force", stem + ".c")
    d = _tf.mkdtemp(prefix="c2force_retval_")
    # "retail": sum_r as stock cl compiles it (the unforced compile of a run on it)
    _c2f(src, "--func", fn + "_r", "--force", "reg:s=eax", "--keep", os.path.join(d, "r"))
    orig = _orig_of(os.path.join(d, "r", "base", stem + ".obj"), "_%s_r" % fn, os.path.join(d, "sum_r.s"))
    rc, out = _c2f(src, "--func", fn, "--asm-vs", orig, "--derive", "reg", "--json", os.path.join(d, "v.json"))
    try:
        j = _json.load(open(os.path.join(d, "v.json")))
    except (OSError, ValueError):
        j = {}
    got = (rc, bool(_re.search(r"^# REVIEW: retail returns a value in eax; our source returns void \(ret at \+0x\w+ "
                               r"\(last written at [0-9a-f,]+\);", out, _re.M)), "the code is the original's (bdiff 0)" in out,
           j.get("verdict"), j.get("bdiff"), (j.get("return_review") or {}).get("kind"),
           len((j.get("return_review") or {}).get("review") or []))
    if c2build.name().startswith("15.00"):
        # cl 15.00 unrolls sum's loop by 2 and gives it one more callee-saved accumulator than sum_r (ebx), which no
        # register choice removes: the derive ends bdiff 7 (STUCK). The review still fires on the forced code (the
        # REVIEW line, kind void); the verdict stays STUCK, never MATCH
        check("c2force return review (15.00): void sum forced toward sum_r: the REVIEW line fires; STUCK (exit 5, the "
              "unrolled loop's extra accumulator is no register choice), never MATCH",
              (got[0], got[1], got[3], got[5], got[6]), (5, True, "STUCK", "void", 1))
    else:
        check("c2force return review: void sum derived to sum_r's bytes (s into eax) is REVIEW, exit 7, not MATCH; the "
              "REVIEW line names eax and the void return; --json carries it", got, (7, True, True, "REVIEW", 0, "void", 1))
    # sum_r itself (an int return) forced to its own registers: eax is its return value, nothing to review
    rc, out = _c2f(src, "--func", fn + "_r", "--asm-vs", orig, "--force", "reg:s=eax")
    check("c2force return review: an int function whose eax is its return value: no REVIEW, no NOTE, exit 0",
          (rc, "# REVIEW" in out, "# NOTE: " in out, "# verdict: MATCH (exit 0)" in out), (0, False, False, True))


c2force_retval_tests()
