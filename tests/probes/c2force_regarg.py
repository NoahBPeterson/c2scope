# c2force's register-argument review (docs/c2/c2force.md "Register arguments at a call"; the c2force audit of
# 2026-11-30, the second hole beside R1's return value): a forced pick can leave a value in ecx / edx (x64 rcx, rdx,
# r8, r9, xmm0..3) at a call whose callee takes nothing there in our source, so the bytes match a retail whose callee
# reads it. Offline checks of the callee names (callee_key), the IL's register arguments (il_calls), the data flow at
# calls (call_writers) and the rule (call_review); compiled ones on tests/data/c2force/regarg.c (x86; the x64 case is
# in tests/probes/c2force64.py).
import json as _json, re as _re, subprocess as _sp, sys as _sys, tempfile as _tf


def _c2f_ra(*args):
    """(exit status, stdout + stderr) of tools/c2force.py."""
    r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2force.py")] + list(args), capture_output=True,
                text=True, cwd=HERE)
    if VERBOSE:
        print(r.stdout[-3000:], r.stderr[-2000:])
    return r.returncode, r.stdout + r.stderr


def _orig_ra(obj, sym, path):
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


def c2force_regarg_offline_tests():
    import c2force as C
    keys = [C.callee_key(x) for x in ("_h", "@hf@4", "?m@C@@QAEXH@Z", "DWORD PTR __imp__f@4", "DWORD PTR [eax+8]",
                                      "eax", "DWORD PTR ?fp@@3P6IXHH@ZA", "<target>")]
    check("c2force call review: callee_key names a direct callee, a named pointer (mem:), and indirect calls (offline)",
          keys, ["_h", "@hf@4", "?m@C@@QAEXH@Z", "mem:__imp__f@4", "indirect", "indirect", "mem:?fp@@3P6IXHH@ZA",
                 "indirect"])
    # c2's IL after lowering (13.10.3052 and 17.00, tests' rb.cpp): a thiscall method, a virtual call, a fastcall
    # function pointer, a cdecl one, a fastcall static with an __int64 in the middle (it goes on the stack)
    il86 = ["I dce9c4 call 2 0 | pas5:6000 esp:1004 regset:0 cc:8000 <- ?m@C@@QAEXH@Z:1004 ecx=t64:1004 pas5:6000 "
            "esp:1004 ; s0=?m@C@@QAEXH@Z",
            "I dcecdc call 3 0 | pas5:6000 esp:1004 regset:0 cc:8000 <- [t67:1004+0]:1004 ecx=t68:1004 pas5:6000 "
            "t67:1004 esp:1004",
            "I dceeb8 call 4 0 | pas5:6000 esp:1004 regset:0 cc:8000 <- ?fp@@3P6IXHH@ZA:1004 ecx=t74:1004 "
            "edx=t72:1004 pas5:6000 esp:1004",
            "I dcf1f4 call 5 0 | pas5:6000 regset:0 cc:8000 <- ?cp@@3P6AXH@ZA:1004 pas5:6000 esp:1004",
            "I dcf3b0 call 6 0 | pas5:6000 esp:1004 regset:0 cc:8000 <- ?sf@C@@SIXH_JH@Z:1004 ecx=t81:1004 "
            "edx=t78:1004 pas5:6000 esp:1004 ; s0=?sf@C@@SIXH_JH@Z",
            "I dcf3c0 jmp 7 0 | <- L1234 ; s0=L1234x", "I dcf3d0 mov 7 0 | ecx=t1:1004 <- 7:1004"]
    il64 = ["I 8d3790 call 4 0 | pas7:8000 regset:0 cc:9000 <- ?fp@@3P6AXHH@ZEA:2008 ecx=t79:1004 edx=t76:1004 "
            "pas7:8000 rsp:1008",
            "I 8d5110 call 6 0 | pas7:8000 regset:0 cc:9000 <- s8192:1008 ecx=t89:1004 rdx=t86:1008 r8d=t85:1004 "
            "pas7:8000 rsp:1008 ; s0=?sf@C@@SAXH_JH@Z",
            "I 8d5200 call 7 0 | pas7:8000 regset:0 cc:9000 <- s8192:1008 xmm1=t90:e008 pas7:8000 rsp:1008 ; s0=fl"]
    got86 = [(k, sorted(s)) for k, s, _n in C.il_calls(il86, "x86")]
    got64 = [(k, sorted(s)) for k, s, _n in C.il_calls(il64, "x64")]
    check("c2force call review: il_calls reads each call's register arguments off the IL after lowering (thiscall, "
          "virtual, fastcall pointer, cdecl, fastcall with an __int64; x64 slots incl. an xmm one) (offline)",
          (got86, got64),
          ([("?m@C@@QAEXH@Z", [0]), ("indirect", [0]), ("mem:?fp@@3P6IXHH@ZA", [0, 1]), ("mem:?cp@@3P6AXH@ZA", []),
            ("?sf@C@@SIXH_JH@Z", [0, 1]), ("L1234x", [])],
           [("mem:?fp@@3P6AXHH@ZEA", [0, 1]), ("?sf@C@@SAXH_JH@Z", [0, 1, 2]), ("fl", [1])]))
    ecx = C.ARG_REGS["x86"][0][1]
    rows = [(0, "mov", "ecx, dword ptr [eax]"), (2, "push", "ecx"), (3, "call", "0x8"), (8, "pop", "ecx"),
            (9, "call", "0xe"), (0xe, "rep", "movsd dword ptr es:[edi], dword ptr [esi]"), (0x10, "call", "0x15"),
            (0x15, "test", "eax, eax"), (0x17, "je", "0x1e"), (0x19, "mov", "ecx, 1"), (0x1e, "jmp", "<target>")]
    w = C.call_writers(rows, ecx, ecx_fam=True)
    check("c2force call review: call_writers (a write before a call, a call kills ecx, a pop after one is no value, "
          "rep writes ecx, a tail jump with ecx set on one path only) (offline)",
          sorted((rows[k][0], sorted(v)) for k, v in w.items()),
          [(3, ["set@0"]), (9, ["pop"]), (0x10, ["set@e"]), (0x1e, ["call", "set@19"])])
    # the rule: our call passes nothing; the forced code and retail leave ecx set; forcing put it there (REVIEW) or
    # stock does (NOTE); our call passing ecx, retail without ecx set, a helper not in the IL: nothing
    forced = C.Rows([(0, "xor", "ecx, ecx"), (2, "inc", "ecx"), (3, "mov", "dword ptr [0], eax"), (8, "call", "0xd"),
                     (0xd, "ret", "")])
    forced.callee = {8: "_h"}
    unforced = C.Rows([(0, "xor", "eax, eax"), (2, "inc", "eax"), (3, "mov", "dword ptr [0], ecx"),
                       (8, "call", "0xd"), (0xd, "ret", "")])
    unforced.callee = {8: "_h"}
    calls = [("_h", frozenset(), [])]
    rv = C.call_review("x86", calls, "", forced, forced, unforced, ["reg _f i ecx"])
    same = C.call_review("x86", calls, "", forced, forced, forced, [])
    line = C.call_review("x86", calls, "", forced, forced, forced, ["reg _f i ecx"])
    slot = C.call_review("x86", calls, "", forced, forced, forced, ["reg _f i ecx", "slot _f x -8"])
    ours = C.call_review("x86", [("_h", frozenset([0]), ["ecx"])], "", forced, forced, unforced, [])
    noset = C.call_review("x86", calls, "", forced, unforced, unforced, [])
    helper = C.call_review("x86", [("_other", frozenset(), [])], "", forced, forced, unforced, [])
    noorig = C.call_review("x86", calls, "", forced, None, unforced, [])
    check("c2force call review: ecx left set by forcing at a call that passes nothing is REVIEW; stock's own a NOTE "
          "(also with a line giving ecx: the same writers), REVIEW beside a slot line; our call passing ecx, retail "
          "without ecx set, a helper not in the IL: nothing; no --asm-vs: REVIEW, says so (offline)",
          ([(s_, r) for s_, r, _t in rv], [(s_, r) for s_, r, _t in same], [(s_, r) for s_, r, _t in line],
           [(s_, r) for s_, r, _t in slot], ours, noset, helper, [(s_, r) for s_, r, _t in noorig],
           "retail's call may pass a value in ecx; our source's callee takes nothing there" in (rv[0][2] if rv else ""),
           "not checked" in (noorig[0][2] if noorig else "")),
          ([("REVIEW", "ecx")], [("NOTE", "ecx")], [("NOTE", "ecx")], [("REVIEW", "ecx")], [], [], [],
           [("REVIEW", "ecx")], True, True))
    # what no register argument is: the value pushed as this call's stack argument, the call's own address operand
    # (a vtable), a half of a 64-bit value (sub / sbb); edx at a call to a __thiscall member: a NOTE (retail's callee
    # reads edx only if it is a __fastcall method)
    def _pair_rows(rows, key):
        f_ = C.Rows(rows)
        f_.callee = {a: key for a, m, _o in rows if m == "call"}
        u_ = C.Rows([(a, m, o.replace("ecx", "eax").replace("edx", "eax")) for a, m, o in rows])
        u_.callee = f_.callee
        return f_, u_
    cases = [([(0, "lea", "ecx, dword ptr [esp + 8]"), (4, "push", "ecx"), (5, "call", "0xa"), (0xa, "ret", "")],
              "_h", ()),
             ([(0, "mov", "edx, dword ptr [esi]"), (2, "push", "eax"), (3, "call", "dword ptr [edx + 8]"),
               (6, "ret", "")], "indirect", (0,)),
             ([(0, "mov", "ecx, dword ptr [esi]"), (2, "sub", "ecx, dword ptr [esi + 8]"),
               (5, "mov", "edx, dword ptr [esi + 4]"), (8, "sbb", "edx, dword ptr [esi + 12]"),
               (0xb, "mov", "dword ptr [esp], ecx"), (0xe, "call", "0x13"), (0x13, "ret", "")], "_h", ()),
             ([(0, "mov", "edx, dword ptr [esi]"), (2, "mov", "dword ptr [0], edx"), (8, "mov", "ecx, esi"),
               (0xa, "call", "0xf"), (0xf, "ret", "")], "?clear_flags@Terrain@@QAEXI@Z", (0,))]
    got = []
    for rows_, key_, sl_ in cases:
        f_, u_ = _pair_rows(rows_, key_)
        got.append([(s_, r) for s_, r, _t in C.call_review("x86", [(key_, frozenset(sl_), [])], "", f_, f_, u_, [])])
    fs = frozenset
    check("c2force call review: unpaired_calls: IL calls whose callee names are missing (all `indirect`) do not pair with "
          "the listing's named call; a helper only the listing has is no loss (offline)",
          (C.unpaired_calls([("indirect", fs(), [])], {3: ("_h", 0)}),
           C.unpaired_calls([("_h", fs(), []), ("L1234", fs(), [])], {3: ("_h", 0), 5: ("__ftol", 0)}),
           C.unpaired_calls([("indirect", fs(), [])], {3: ("indirect", 0)})), (["indirect"], [], []))
    check("c2force call review: no review of a value pushed as the call's argument, read by the call (a vtable), or a "
          "64-bit half (sub / sbb); edx at a __thiscall member's call is a NOTE (offline)",
          got, [[], [], [], [("NOTE", "edx")]])
    # x64: a slot our call passes (rdx) is not reviewed in either register (rdx, xmm1); an unpassed one is (rcx)
    f64 = C.Rows([(0, "mov", "ecx, 1"), (5, "mov", "edx, 2"), (0xa, "movss", "xmm1, dword ptr [rip]"),
                  (0x12, "call", "<target>"), (0x17, "ret", "")])
    f64.callee = {0x12: "g"}
    u64 = C.Rows([(0, "mov", "eax, 1"), (5, "mov", "edx, 2"), (0xa, "movss", "xmm1, dword ptr [rip]"),
                  (0x12, "call", "<target>"), (0x17, "ret", "")])
    u64.callee = {0x12: "g"}
    r64 = C.call_review("x64", [("g", frozenset([1]), ["edx"])], "", f64, f64, u64, [])
    check("c2force call review (x64): an argument slot our call passes is not reviewed (rdx, nor xmm1); rcx left set "
          "by forcing is REVIEW (offline)", [(s_, r) for s_, r, _t in r64], [("REVIEW", "rcx")])


c2force_regarg_offline_tests()


def c2force_regarg_tests():
    if lacking("regs") or X64 or ARCH:
        skip("c2force call review (5 compiled checks)", lacking("regs") or "x86 only")
        return
    if c2build.table() is not None and "force" not in c2build.table():
        skip("c2force call review (5 compiled checks)", "no c2force table for this build (13.00.9044)")
        return
    src = os.path.join(HERE, "tests", "data", "c2force", "regarg.c")
    d = _tf.mkdtemp(prefix="c2force_regarg_")
    # "retail": the _r functions as stock cl compiles them (the unforced compile of a run on one of them)
    _c2f_ra(src, "--func", "acc_r", "--force", "reg:s=ecx", "--keep", os.path.join(d, "r"))
    obj = os.path.join(d, "r", "base", "regarg.obj")
    orig = {f: _orig_ra(obj, "_" + f, os.path.join(d, f + ".s")) for f in ("acc_r", "two_r", "walk_r")}
    res = {}
    for f, r in (("acc", "ecx"), ("two", "edx")):
        wf = os.path.join(d, f + ".c2force")
        rc, out = _c2f_ra(src, "--func", f, "--asm-vs", orig[f + "_r"], "--derive", "reg", "--json",
                          os.path.join(d, f + ".json"), "--write-directives", wf)
        try:
            j = _json.load(open(os.path.join(d, f + ".json")))
        except (OSError, ValueError):
            j = {}
        cr = j.get("call_review") or {}
        res[f] = (rc, bool(_re.search(r"^# REVIEW: retail's call may pass a value in %s; our source's callee takes "
                                      r"nothing there \(call `(?:_h|@hf@4)` at \+0x\w+" % r, out, _re.M)),
                  "the code is the original's (bdiff 0)" in out, j.get("verdict"), j.get("bdiff"),
                  len(cr.get("review") or []), "# REVIEW (not an equivalent" in (open(wf).read() if os.path.exists(wf)
                                                                                else ""))
    # (2 REVIEW lines: ecx, and edx, where forcing put the value s swapped with: retail's edx at the call too)
    check("c2force call review: acc (h()) derived to acc_r's bytes (hf(s): s into ecx) is REVIEW, exit 7, not MATCH; "
          "the REVIEW line names ecx (and edx, the swapped value); --json carries call_review; the written file a "
          "# REVIEW comment", res["acc"], (7, True, True, "REVIEW", 0, 2, True))
    if c2build.name().startswith("15.00"):
        # cl 15.00 unrolls two's loop by 2 and two_r keeps i's last increment (`inc ecx`) two drops: one instruction
        # no register choice adds, the derive ends above bdiff 0 (STUCK). The REVIEW line still fires; never MATCH
        check("c2force call review (15.00): two (hf(i)) forced toward two_r (hf2(i, s)): the REVIEW line names edx; "
              "STUCK (exit 5, an instruction two_r has more), never MATCH",
              (res["two"][0], res["two"][1], res["two"][3], res["two"][5]), (5, True, "STUCK", 1))
    else:
        check("c2force call review: two (hf(i)) derived to two_r's bytes (hf2(i, s): s into edx) is REVIEW on edx, "
              "exit 7", res["two"], (7, True, True, "REVIEW", 0, 1, True))
    # a replay of the written file (M&B c2force_chk's way: --directives, --asm-vs) still exits 7
    rc, out = _c2f_ra(src, "--func", "acc", "--asm-vs", orig["acc_r"], "--directives", os.path.join(d, "acc.c2force"))
    check("c2force call review: a replay (--directives) of acc's written file is REVIEW, exit 7",
          (rc, "# verdict: REVIEW (exit 7)" in out), (7, True))
    # acc_r itself (hf takes ecx) forced to its own registers: ecx is its argument, nothing to review
    rc, out = _c2f_ra(src, "--func", "acc_r", "--asm-vs", orig["acc_r"], "--force", "reg:s=ecx")
    check("c2force call review: a call whose callee takes ecx in our source: no REVIEW, exit 0, MATCH",
          (rc, "# REVIEW" in out, "# verdict: MATCH (exit 0)" in out), (0, False, True))
    # walk: stock cl leaves s in edx at the call to hf(i), as walk_r's code (hf2(i, s)) has it: a NOTE, still MATCH
    wsrc, wf, force = src, "walk", "reg:s=edx"
    if c2build.name() == "12.00.8966":
        # cl 12.00 gives walk's s esi and p edx; its case is keep / keep_r, whose stock codes are the same
        wsrc, wf, force = os.path.join(HERE, "tests", "data", "c2force", "review_vc6.c"), "keep", "reg:n=ecx"
        _c2f_ra(wsrc, "--func", "keep_r", "--force", force, "--keep", os.path.join(d, "w"))
        orig["walk_r"] = _orig_ra(os.path.join(d, "w", "base", "review_vc6.obj"), "_keep_r", os.path.join(d, "keep_r.s"))
    rc, out = _c2f_ra(wsrc, "--func", wf, "--asm-vs", orig["walk_r"], "--force", force)
    check("c2force call review: edx left by stock cl too (walk vs walk_r) is a NOTE; MATCH, exit 0",
          (rc, "# REVIEW" in out, bool(_re.search(r"^# NOTE: the forced code and the original leave a value written "
                                                  r"in edx at 1 call", out, _re.M)), "# verdict: MATCH (exit 0)" in out),
          (0, False, True, True))


c2force_regarg_tests()
