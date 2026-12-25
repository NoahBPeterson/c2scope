# c2force's derive against its own cascades (spore-decomp's c2force misses, 2026-12; docs/c2/c2force.md "Derive"):
# (1) a forced scratch pick moves RegAssign's rotation cursor, so later picks stock had right flip (scratch_cascade
# re-pins them); (3) a derived reg line moves another value stock had in the original's register (reg_cascade re-pins
# it, or keeps the code without the line when that is closer, e.g. when it drops a callee-saved register stock and
# retail save); (2) XMM temps that take their register from a Color web get their origin (c2scratch.origins), not
# "no web named"; (a) a `scratch` line may name the IL name; (b) every quoted command names the build; (c) a c2rs
# binary this host cannot run falls back to Python; (d) the STUCK-on-order verdict quotes schedwant's source levers.
# Compiled checks on tests/data/c2force/cascade.c (copy6, keep3) and sched.c (args).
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


def _json_of(path):
    try:
        return _json.load(open(path))
    except (OSError, ValueError):
        return {}


def c2force_cascade_offline_tests():
    import c2force as C, c2scratch as CS, c2build as B
    # (2) origins(): an XMM temp of the final code with no pick and no Color pop is listed (with its phase), as an
    # integer one is; a scalar view xmm1s counts as xmm1
    final = ["I dba10 mulss 3 4 | xmm1=t322:d010 <- xmm1=_vdz:d010 xmm1=_vdz:d010",
             "I dba30 addss 3 4 | xmm2=t330:d010 <- xmm2=t326:d010 xmm1=t322:d010",
             "I dba40 mov 3 2 | eax=t64:1004 <- ecx=t65:1004",
             "I dba50 movss 3 4 | t615:5004 <- xmm0s=t333:d004"]
    seg = {"color": {"vdz": "xmm1", "t326": "xmm2", "t65": "ecx"}, "origin": {}}
    got = sorted((t, r) for t, r, _o, _ph, _i in CS.origins(seg, final, {"t330"}, []))
    check("c2scratch origins: XMM temps of the final code (xmm1, the scalar view xmm0s) beside the integer ones "
          "(offline)", got, [("t322", "xmm1"), ("t333", "xmm0"), ("t64", "eax")])
    # ... and inherits() follows t322's register to vdz, the Color web a `reg` line moves
    check("c2force inherits: an XMM product's register comes from its source web (offline)",
          C.inherits(final, "t322", {"vdz"}), ["_vdz"])
    # (1) pick_names: the final code's temp, #k when a temp has several picks
    pk = [({"n": 1, "tmp": 9}, None, ""), ({"n": 2, "tmp": 7}, None, ""), ({"n": 3, "tmp": 9}, None, ""),
          ({"n": 4, "tmp": None}, None, "")]
    check("c2force pick_names: tN, tN#k for a temp with several picks (offline)", C.pick_names(pk),
          {1: "t9#1", 2: "t7", 3: "t9#2"})
    # (a) scratch_resolve: an IL name (the pick's instruction names t235; the final code's temp is t89) is mapped
    p = {"n": 19, "tmp": 89, "instr": 0, "reg": "edx"}
    old = CS._instr
    try:
        CS._instr = lambda q: ("mov", "33", "t235:1004 <- 0:1004" if q["n"] == 19 else "t7:1004 <- 0:1004")
        said = []
        res = C.scratch_resolve([("F", "t235", "ecx"), ("F", "t89", "edx"), ("F", "t500", "eax")],
                                [(p, None, ""), ({"n": 2, "tmp": 7}, None, "")], say=said.append)
    finally:
        CS._instr = old
    check("c2force scratch: a line naming a pick's IL name is renamed to the final code's temp; the others as given "
          "(offline)", (res, len(said), "t89" in (said or [""])[0]),
          ([("F", "t89", "ecx"), ("F", "t89", "edx"), ("F", "t500", "eax")], 1, True))
    # (3) saved_regs / moved_values: the callee-saved registers a listing restores; a value stock had right moved
    check("c2force saved_regs: the callee-saved registers popped (offline)",
          sorted(C.saved_regs([("push", "ebx"), ("mov", "ebx, ecx"), ("pop", "esi"), ("pop", "ebx"), ("pop", "eax"),
                               ("ret", "")])), ["ebx", "esi"])
    fn0 = {"rows": [{"name": "x", "out": "esi"}, {"name": "y", "out": "edi"}, {"name": "z", "out": "ebx"},
                    {"name": "q", "out": "ecx"}]}
    fn1 = {"rows": [{"name": "x", "out": "ebx"}, {"name": "y", "out": "esi"}, {"name": "z", "out": "edi"},
                    {"name": "q", "out": "edx"}]}
    C.AGREE.clear()
    C.AGREE.update(y="edi", q="eax")
    check("c2force moved_values: only a value whose votes all agreed with stock's register, named by no line "
          "(offline)", C.moved_values(fn0, fn1, [("F", "x", "ebx")]), [("y", "edi", "esi")])
    # (3) reg_cascade's choice, with the compiles stubbed: a line that drops a callee-saved register stock and the
    # original save is left out when the code is closer without it; kept when it is not
    orig_p = os.path.join(_tf.mkdtemp(prefix="c2force_casc_"), "o.s")
    with open(orig_p, "w") as f:
        f.write("00000000 push ebx\n00000001 mov ebx, ecx\n00000003 pop ebx\n00000004 ret \n")
    saved = (C.compile_one, C.rows_of, C.pick_func, C.tsweep.listing_instrs, C.tsweep.bdiff, C.tsweep.rdiff)

    def run_cascade(score_without):
        L_stock = [("push", "ebx"), ("mov", "ebx, ecx"), ("pop", "ebx"), ("ret", "")]
        L_forced = [("mov", "ebp, ecx"), ("ret", "")]
        state = {}
        C.compile_one = lambda src, cl, keep, func, dirs, more=(): (state.update(d=list(dirs)) or "", "x.asm", "x.obj")
        C.rows_of = lambda log, func: None
        C.pick_func = lambda funcs, func, *a: {"rows": [{"name": "c", "out": "ebp" if state["d"] else "ebx"}]}
        C.tsweep.listing_instrs = lambda path, fname: L_stock if path == "stock.asm" else (L_forced if state["d"]
                                                                                            else L_stock)
        C.tsweep.bdiff = lambda L, o: (5 if state["d"] else score_without) if L is not o else 0
        C.tsweep.rdiff = lambda L, o: 0
        C.AGREE.clear()
        fn0_ = {"rows": [{"name": "c", "out": "ebx"}]}
        d = [("F", "c", "ebp")]
        return C.reg_cascade("s.c", [], _tf.mkdtemp(), "F", "F", orig_p, fn0_, "stock.asm", d, d, [],
                             say=lambda x: None)
    try:
        worse = run_cascade(9)
        better = run_cascade(2)
    finally:
        C.compile_one, C.rows_of, C.pick_func, C.tsweep.listing_instrs, C.tsweep.bdiff, C.tsweep.rdiff = saved
    check("c2force reg_cascade: a line that drops ebx (saved by stock and the original) is kept when the code is "
          "closer with it, left out (with a dropped note) when closer without (offline)",
          (worse[0], len(worse[1]), better[0], len(better[1]), "callee-saved" in (better[1] or [("", [""])])[0][1][0]),
          ([("F", "c", "ebp")], 0, [], 1, True))
    # (b) HintBuild: every quoted command names the build; one that already does is left alone
    import io
    buf = io.StringIO()
    hb = C.HintBuild(buf, "15.00")
    hb.write("#   - issue order: `schedwant.py SRC --func F --asm-vs ORIG`; `c2trace.py regs --why x`; "
             "`schedwant.py --c2 13.10 SRC`; `rasim want`\n")
    check("c2force hints: `schedwant.py`, `c2trace.py regs` get --c2 B; a command with --c2 and rasim are left as they "
          "are (offline)", buf.getvalue(),
          "#   - issue order: `schedwant.py --c2 15.00 SRC --func F --asm-vs ORIG`; `c2trace.py --c2 15.00 regs --why x`; "
          "`schedwant.py --c2 13.10 SRC`; `rasim want`\n")
    check("c2build cli_name: the shortest --c2 spelling of this build (offline)",
          B.cli_name() == {"14.00": "14.00", "15.00.30729.1": "15.00", "13.10.3077": "13.10",
                           "13.00.9044": "13.00", "12.00.8966": "12.00",
                           "19.16.27054-x64": "19.16", "19.29.30159-x64": "19.29"}.get(B.name(), B.name()),
          True)
    # (c) rust_bin: a file that is not a program for this host falls back (None) with one note; C2SCOPE_PY=1 too
    d = _tf.mkdtemp(prefix="c2force_rs_")
    bad = os.path.join(d, "c2scope")
    with open(bad, "wb") as f:
        f.write(b"\xcf\xfa\xed\xfe" + b"\0" * 60)        # a Mach-O header with nothing behind it: Exec format error
    os.chmod(bad, 0o755)
    import contextlib
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        r1 = B.rust_bin(bad)
        r2 = B.rust_bin(bad)                             # cached: no second note
    old_py = os.environ.get("C2SCOPE_PY")
    os.environ["C2SCOPE_PY"] = "1"
    try:
        r3 = B.rust_bin(_sys.executable)
    finally:
        if old_py is None:
            os.environ.pop("C2SCOPE_PY", None)
        else:
            os.environ["C2SCOPE_PY"] = old_py
    r4 = B.rust_bin(_sys.executable)
    check("c2build rust_bin: a binary this host cannot run -> None and one note; C2SCOPE_PY=1 -> None; a runnable one "
          "-> its path (offline)", (r1, r2, err.getvalue().count("cannot run on this host"), r3, r4 == _sys.executable),
          (None, None, 1, None, True))
    # (d) lever_meaning / parse_levers
    txt = ("-- region 3 (3 instrs; ...)\n   WANTED ns:1-1                     \n   WANTED cut:2>3(anti)\n"
           "-- region 5 (2 instrs)\n   3/4  ns:1+1 -> 1 2\n-- region 8 (4 instrs)\n   WANTED unalias:14 + ns:2+1\n")
    lv = C.parse_levers(txt)
    check("c2force source levers: schedwant's WANTED lines per region, each with a one-line meaning (offline)",
          (lv, C.lever_meaning("ns:1-1"), "register reuse" in C.lever_meaning("cut:2>3(anti)"),
           "stops aliasing" in C.lever_meaning("unalias:14 + ns:2+1") and "; and one more use" in
           C.lever_meaning("unalias:14 + ns:2+1")),
          ({3: ["ns:1-1", "cut:2>3(anti)"], 8: ["unalias:14 + ns:2+1"]},
           "one fewer use of lex 1's result inside the region", True, True))


c2force_cascade_offline_tests()


def c2force_cascade_tests():
    if lacking("regs") or X64 or ARCH:
        skip("c2force cascades (compiled checks)", lacking("regs") or "x86 only")
        return
    fp = (_c2b.get("force") or {}) if _c2b.table() is not None else {"scratch": True, "sched": True}
    src = os.path.join(HERE, "tests", "data", "c2force", "cascade.c")
    d = _tf.mkdtemp(prefix="c2force_cascade_")
    if fp.get("scratch"):
        # (1) the original: copy6's first pick in edx, the later picks pinned where stock has them (ecx edx eax ecx edx)
        # -- the code a source with one more pick before them gives. The derive finds `t? edx` for pick 1; forced, it
        # moves the cursor and picks 2..6 flip; the cascade re-pins pick 2, and the rest follow: MATCH
        st = _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2trace.py"), "scratch", src, "--func", "copy6",
                      "--", "/O2", "/TC"], capture_output=True, text=True, cwd=HERE).stdout
        rows = _re.findall(r"^\s+(\d+)\s+\S+\s+\S+\s+\S+\s+(e[acd]x)\s+\S+\s+mov .*\| (t\d+):", st, _re.M)
        if len(rows) != 6 or [r for _n, r, _t in rows] != ["eax", "ecx", "edx", "eax", "ecx", "edx"]:
            skip("c2force scratch cascade (2 compiled checks)", "copy6's picks are not one rotation on this build: %s" %
                 " ".join(r for _n, r, _t in rows))
        else:
            first = rows[0][2]
            force = ["--force", "scratch:%s=edx" % first] + sum((["--force", "scratch:%s=%s" % (t, r)]
                                                                for _n, r, t in rows[1:]), [])
            _c2f(src, "--func", "copy6", *(force + ["--keep", os.path.join(d, "s1"), "--", "/O2", "/TC"]))
            orig = _orig_of(os.path.join(d, "s1", "forced", "cascade.obj"), "_copy6", os.path.join(d, "copy6.s"))
            rc, out = _c2f(src, "--func", "copy6", "--asm-vs", orig, "--derive", "scratch", "--json",
                           os.path.join(d, "c.json"), "--write-directives", os.path.join(d, "c.c2force"), "--",
                           "/O2", "/TC")
            j = _json_of(os.path.join(d, "c.json"))
            check("c2force scratch cascade: the forced first pick flips the later ones; the derive re-pins the first "
                  "that moved and reaches the original (MATCH, exit 0)",
                  (rc, j.get("verdict"), bool(_re.search(r"^#   scratch _copy6 %s ecx   \(re-pinned: pick 2" % rows[1][2],
                                                         out, _re.M)), "a fixed point after 2" in out),
                  (0, "MATCH", True, True))
            lines = [x for x in open(os.path.join(d, "c.c2force")) if x.startswith("scratch ")]
            check("c2force scratch cascade: the file holds the derived pick and the one re-pin",
                  sorted(x.split()[2:] for x in lines), sorted([[first, "edx"], [rows[1][2], "ecx"]]))
    else:
        skip("c2force scratch cascade (2 compiled checks)", "no scratch decision point in this build's table")
    # (3) keep3: the original has x in ebx and y, t129 where stock has them (edi). The derive's `reg x ebx` alone lets
    # Color give y the esi x left; the cascade re-pins y (and the temp) to edi
    rc, out = _c2f(src, "--func", "keep3", "--force", "reg:x=ebx", "--force", "reg:y=edi", "--keep",
                   os.path.join(d, "r0"), "--", "/O2", "/TC")
    moved = _re.search(r"^# registers that moved \(regs, unforced -> forced\): (.*)$", out, _re.M)
    ok = "reg y            edi    applied" in out and "esi -> edi" in out.split("reg y", 1)[-1][:120]
    if not ok:
        skip("c2force reg cascade (1 compiled check)", "keep3's y keeps edi with x forced to ebx on this build (%s)" %
             (moved.group(1) if moved else "?"))
    else:
        orig = _orig_of(os.path.join(d, "r0", "forced", "cascade.obj"), "_keep3", os.path.join(d, "keep3.s"))
        rc, out = _c2f(src, "--func", "keep3", "--asm-vs", orig, "--derive", "reg", "--json", os.path.join(d, "k.json"),
                       "--", "/O2", "/TC")
        j = _json_of(os.path.join(d, "k.json"))
        check("c2force reg cascade: `reg x ebx` moves y off edi (stock = the original's); the derive re-pins y and "
              "reaches the original (MATCH)",
              (j.get("verdict"), bool(_re.search(r"^# reg cascade: .*moved off the original's register: .*y edi->esi",
                                                 out, _re.M)), bool(_re.search(r"^#   reg _keep3 y edi   \(re-pinned",
                                                                                out, _re.M))),
              ("MATCH", True, True))
    # (d) the STUCK-on-order verdict quotes schedwant's levers on the stock compile (sched.c args: the original is
    # args with `hold 5<6`; only scratch is derived, so the order is left)
    if not fp.get("sched"):
        skip("c2force source levers (1 compiled check)", "no schedule decision point in this build's table")
        return
    ss = os.path.join(HERE, "tests", "data", "c2force", "sched.c")
    _c2f(ss, "--func", "args", "--force", "hold:0:5<6", "--keep", os.path.join(d, "h"))
    orig = _orig_of(os.path.join(d, "h", "forced", "sched.obj"), "_args", os.path.join(d, "args.s"))
    rc, out = _c2f(ss, "--func", "args", "--asm-vs", orig, "--derive", "scratch", "--json", os.path.join(d, "l.json"))
    j = _json_of(os.path.join(d, "l.json"))
    lv = j.get("source_levers")
    if j.get("verdict") != "STUCK" or "order" not in ((j.get("residual") or {}).get("classes") or []):
        skip("c2force source levers (1 compiled check)", "args' derive did not end STUCK on order (%s)" %
             j.get("verdict"))
        return
    check("c2force source levers: STUCK with order left quotes schedwant's levers of the stock compile (the caveat "
          "line, --json source_levers with a meaning each)",
          ("region and lex numbers are the stock compile's" in out or "finds no single perturbation" in out,
           isinstance(lv, list) and all(x.get("meaning") for x in lv), "`schedwant.py --c2 " in out),
          (True, True, True))


c2force_cascade_tests()
