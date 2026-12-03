# c2force inline decisions (docs/c2/c2force.md "Inline"): `inline FUNC PATH yes|no` per call site, before Globopt.
# Offline: the directive forms, the site log reader, the derive kinds, the hookchk shape test. Compiled, on the current
# C2_BUILD (x86 13.10.3052, 13.10.3077, 14.00, 15.00; tests/data/c2force/inline.c, inlinedrv.c): every kind of outcome
# (no / yes applied, yes refused later / depth / not a candidate, a __forceinline site kept a call, a nested site by its
# chain, #k picking one of two sites), the run-time check, the written file, and the derive finding `no` and `yes`.
import json as _json, re as _re, subprocess as _sp, sys as _sys, tempfile as _tf


def _c2fi(*args):
    """(exit status, stdout + stderr) of tools/c2force.py."""
    r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2force.py")] + list(args), capture_output=True,
                text=True, cwd=HERE)
    if VERBOSE:
        print(r.stdout[-4000:], r.stderr[-2000:])
    return r.returncode, r.stdout + r.stderr


def _inl(out):
    """{PATH yes|no: 'applied' / 'same' / 'REFUSED <first word>' / 'not reached'} from c2force's inline lines."""
    d = {}
    for m in _re.finditer(r"^  inline (\S+)\s+(yes|no)\s+(applied|same|REFUSED|not reached)\s*(.*)$", out, _re.M):
        w = m.group(4)
        if m.group(3) == "REFUSED":
            w2 = _re.search(r"(?:^|: )(later|depth|il-path|not a candidate)\b", w)
            d["%s %s" % (m.group(1), m.group(2))] = "REFUSED " + (w2.group(1) if w2 else "?")
        else:
            d["%s %s" % (m.group(1), m.group(2))] = m.group(3)
    return d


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


def _proc_calls(asm, fname):
    """The call targets inside FUNC's PROC of a listing."""
    _sys.path.insert(0, os.path.join(HERE, "tools"))
    import c2force as _C
    try:
        return _C.listing_calls(asm, fname)
    except KeyError:
        return None


def c2force_inline_offline_tests():
    _sys.path.insert(0, os.path.join(HERE, "tools"))
    import c2force as C
    forms = [C.parse_inline("inline:add1#2=no", "_two"), C.parse_inline("inline:_nest,inner#2/add1=no", "_x"),
             C.parse_inline("inline:big=yes", "_callbig"), C.parse_inline("inlinelog:", "_two")]
    bad = []
    for t in ("inline:add1#0=no", "inline:add1=maybe", "inline:a#2#3=no", "inline:=no"):
        try:
            C.parse_inline(t, "_f")
        except SystemExit:
            bad.append(t)
    check("c2force inline: --force forms (CALLER defaults to --func; a nested PATH; inlinelog), bad ones refused before "
          "any compile (offline)",
          (forms, bad), (["inline _two add1#2 no", "inline _nest inner#2/add1 no", "inline _callbig big yes",
                          "inlinelog _two"], ["inline:add1#0=no", "inline:add1=maybe", "inline:a#2#3=no", "inline:=no"]))
    log = ("# c2force inline-site _nest 2 _inner#1/_add1#1 depth 2 limit 16 line 1 cost yes sict 1 -> inline\n"
           "# c2force inline-site _nest 1 _inner#1 depth 1 limit 16 line 1 cost yes sict 1 -> inline\n"
           "# c2force inline-site _callbig 1 _big#1 depth 1 limit 16 line 1 cost no sict 0 -> call\n"
           "# c2force inline-site _callfi 1 _fi#1 depth 1 limit 16 line 1 cost - sict 1 -> call\n")
    s = C.inline_sites(log)
    check("c2force inline: the site log in weighing order (a nested site after its enclosing one), cost '-' = decided "
          "before the cost model (offline)",
          [(x["func"], x["path"], x["callee"], x["depth"], x["cost"], x["sict"], x["inlined"]) for x in s],
          [("_callbig", "_big#1", "_big", 1, False, False, False), ("_callfi", "_fi#1", "_fi", 1, None, True, False),
           ("_nest", "_inner#1", "_inner", 1, True, True, True),
           ("_nest", "_inner#1/_add1#1", "_add1", 2, True, True, True)])
    check("c2force inline: the default derive runs inline first; it is a derive kind (offline)",
          (C.derive_kinds(None)[0], "inline" in C.DERIVE_KINDS, C.derive_kinds("inline,reg")), ("inline", True,
                                                                                                ["inline", "reg"]))
    old = list(C.INLINE_MORE)
    d = _tf.mkdtemp(prefix="c2force_inl_more_")
    C.INLINE_MORE[:] = ["inline _f g no"]
    C.set_flow(["tailmerge _f L1,L2 off"], d)
    more = open(os.environ["C2FORCE_MORE"]).read().splitlines()
    C.INLINE_MORE[:] = old
    os.environ.pop("C2FORCE_MORE", None)
    check("c2force inline: the inline lines reach every compile through C2FORCE_MORE, before the flow lines (offline)",
          more, ["inline _f g no", "tailmerge _f L1,L2 off"])
    import capstone as _cs, pefile as _pe
    old_b = os.environ.get("C2_BUILD")
    os.environ["C2_BUILD"] = "13.10.3052"
    try:
        ip = C.c2trace.force_point("inline")
        pe = _pe.PE(C.c2trace.c2build.orig_c2(), fast_load=True)
        base, img = pe.OPTIONAL_HEADER.ImageBase, pe.get_memory_mapped_image()
        md = _cs.Cs(_cs.CS_ARCH_X86, _cs.CS_MODE_32)
        ok = C.inline_shape("inline_sict", {"inline": ip, "sym": "@ShouldInlineCallTuple@28", "want": "ShouldInlineCallTuple"},
                            int(ip["sict"], 16), md, img, base)
        wrong = C.inline_shape("inline_sict", {"inline": dict(ip, cand="ecx"), "sym": "@ShouldInlineCallTuple@28",
                                               "want": "ShouldInlineCallTuple"}, int(ip["sict"], 16), md, img, base)
        name = C.inline_shape("inline_cc", {"inline": ip, "sym": "@GetInlinee@28", "want": "ConsiderCandidate"},
                              int(ip["cc"], 16), md, img, base)
    finally:
        if old_b is None:
            os.environ.pop("C2_BUILD", None)
        else:
            os.environ["C2_BUILD"] = old_b
    check("c2force inline: hookchk's shape test passes 3052's SICT, and fails a wrong CANDIDATES register and an entry of "
          "another function (offline)", (ok, len(wrong), len(name)), ([], 1, 1))


c2force_inline_offline_tests()


def c2force_inline_tests():
    if lacking("regs") or X64 or ARCH:
        skip("c2force inline (5 compiled checks)", lacking("regs") or "x86 only")
        return
    if not (_c2b.get("force", {}).get("inline") if _c2b.table() is not None else True):
        skip("c2force inline (5 compiled checks)", "no inline points in this build's table (force.inline)")
        return
    src = os.path.join(HERE, "tests", "data", "c2force", "inline.c")
    drv = os.path.join(HERE, "tests", "data", "c2force", "inlinedrv.c")
    d = _tf.mkdtemp(prefix="c2force_inline_")
    lines = ["inline _two add1#2 no", "inline _callbig big yes", "inline _callal al yes", "inline _deep inner yes",
             "inline _callva va yes", "inline _callfi fi no", "inline _nest inner#2/add1 no"]
    with open(os.path.join(d, "all.c2force"), "w") as f:
        f.writelines(x + "\n" for x in lines)
    rc, out = _c2fi(src, "--func", "nest", "--directives", os.path.join(d, "all.c2force"), "--run", drv, "--keep",
                    os.path.join(d, "all"), "--write-directives", os.path.join(d, "all.out.c2force"), "--",
                    "/O2", "/MT", "/Gy")
    asm = os.path.join(d, "all", "forced", "inline.asm")
    got = _inl(out)
    check("c2force inline: no on a site c2 inlines (add1#2 of two; the nested inner#2/add1; the __forceinline fi) applied, "
          "yes on a site the cost model keeps a call (big) applied; yes refused for c2's legal reasons: al later "
          "(GetInlinee: _alloca), inner depth (inline_depth(0)), va not a candidate (varargs)",
          got, {"add1#2 no": "applied", "big yes": "applied", "al yes": "REFUSED later", "inner yes": "REFUSED depth",
                "va yes": "REFUSED not a candidate", "fi no": "applied", "inner#2/add1 no": "applied"})
    check("c2force inline: the forced listing: two calls add1 once (#1 still inlined), callbig no longer calls big, "
          "callfi calls fi, nest calls add1 once (the second inner's copy); the forced program runs EQUAL",
          (_proc_calls(asm, "_two"), _proc_calls(asm, "_callbig"), _proc_calls(asm, "_callfi"),
           _proc_calls(asm, "_nest"), bool(_re.search(r"outputs EQUAL", out)), rc),
          (["_add1"], [], ["_fi"], ["_add1"], True, 0))
    wr = open(os.path.join(d, "all.out.c2force")).read() if os.path.exists(os.path.join(d, "all.out.c2force")) else ""
    live = [x for x in wr.splitlines() if x and not x.startswith("#")]
    check("c2force inline: --write-directives keeps the applied lines and comments out the refused ones (REFUSED + why)",
          (live, sorted(_re.findall(r"^# REFUSED: (inline \S+ \S+ yes)$", wr, _re.M))),
          (["inline _two add1#2 no", "inline _callbig big yes", "inline _callfi fi no", "inline _nest inner#2/add1 no"],
           ["inline _callal al yes", "inline _callva va yes", "inline _deep inner yes"]))
    # the derive: "originals" are forced compiles (two with add1#2 kept a call; callbig with big inlined)
    _c2fi(src, "--func", "two", "--force", "inline:add1#2=no", "--force", "inline:_callbig,big=yes", "--keep",
          os.path.join(d, "o"), "--", "/O2", "/MT", "/Gy")
    res = {}
    for fn in ("two", "callbig"):
        orig = _orig_listing(os.path.join(d, "o", "forced", "inline.obj"), "_" + fn, os.path.join(d, fn + ".s"))
        wd = os.path.join(d, fn + ".c2force")
        rc, out = _c2fi(src, "--func", fn, "--asm-vs", orig, "--derive", "inline,reg", "--write-directives", wd,
                        "--minimize", "--json", os.path.join(d, fn + ".json"), "--", "/O2", "/MT", "/Gy")
        try:
            j = _json.load(open(os.path.join(d, fn + ".json")))
        except (OSError, ValueError):
            j = {}
        res[fn] = (rc, j.get("verdict"), j.get("inline_lines"),
                   [x for x in (open(wd).read().splitlines() if os.path.exists(wd) else []) if x and not x.startswith("#")])
    check("c2force inline derive: from the original's listing alone, the line that makes two's second add1 a call (`no`, "
          "#k picks the site) and the one that inlines big into callbig (`yes`); MATCH, and --minimize keeps them",
          res, {"two": (0, "MATCH", ["inline _two _add1#2 no"], ["inline _two _add1#2 no"]),
                "callbig": (0, "MATCH", ["inline _callbig _big#1 yes"], ["inline _callbig _big#1 yes"])})


c2force_inline_tests()
