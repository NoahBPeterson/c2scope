# c2force's derive as a tool another program runs (the c2force audit of 2026-11-30, items C1-C5): --derive kinds
# checked by name, the eligibility line, the residual class, --json and the exit statuses, --target upstream4, rounds
# inside the derive (--rounds, --revise), --minimize to a fixed point and the `# dropped` lines a later round reads.
# Offline checks import tools/c2force.py; the compiled ones use tests/data/c2force/sched.c (a few traced compiles).
import json as _json, re as _re, subprocess as _sp, sys as _sys, tempfile as _tf


def _c2f(*args):
    """(exit status, stdout + stderr) of tools/c2force.py."""
    r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2force.py")] + list(args), capture_output=True,
                text=True, cwd=HERE)
    if VERBOSE:
        print(r.stdout[-3000:], r.stderr[-2000:])
    return r.returncode, r.stdout + r.stderr


def c2force_kind_names_tests():
    """C3: an unknown --derive kind (a typo) is an error before any compile, not a false "nothing derived"; the
    default kinds; the kinds a build lacks are named."""
    # (the names, the default kinds: cargo test -p c2force, kinds.rs)
    if lacking("regs") or X64 or ARCH:
        skip("c2force --derive typo, lacking kinds (2 checks)", lacking("regs") or "x86 only")
        return
    src = os.path.join(HERE, "tests", "data", "c2force", "sched.c")
    rc, out = _c2f(src, "--func", "args", "--asm-vs", src, "--derive", "scrach")
    rc2, out2 = _c2f(src, "--func", "args", "--derive", "scratch")
    check("c2force --derive scrach: exit 1 before any compile, naming the kind; --derive without --asm-vs: exit 1",
          (rc, "unknown kind scrach" in out, "compile(s)" in out, rc2, "--derive needs --asm-vs" in out2),
          (1, True, False, 1, True))
    every = "inline,dest,swap,reg,prio,slot,colour,unspill,scratch,riscify,flow,order,fpreg,spill".split(",")
    d = _tf.mkdtemp(prefix="c2force_kinds_")
    orig = os.path.join(d, "o.s")
    with open(orig, "w") as f:
        f.write("00000000 ret \n")            # (another shape: stopped before any derive)
    rc, out = _c2f(src, "--func", "args", "--asm-vs", orig, "--derive", ",".join(every), "--json", os.path.join(d, "l.json"))
    lk = _json_of(os.path.join(d, "l.json")).get("kinds_not_run")
    points = _c2b.get("force") or {}
    check("c2force --derive: the kinds this build lacks each say which decision point is missing",
          (isinstance(lk, dict) and all("decision point" in w for w in lk.values()) and set(lk) <= set(every),
           "dest" in (lk or {}), "riscify" in (lk or {})), (True, not points.get("dest"), not points.get("riscify")))


def _orig_of(obj, sym, path, drop=()):
    """A compiled object's function as an --asm-vs listing (capstone, up to its ret), without the instructions whose
    mnemonic is in `drop`: the "original" of a derive probe."""
    import capstone as _cs
    import coff as _coff
    secs, syms, _ = _coff.parse_coff(obj)
    si, off = syms[sym]
    md = _cs.Cs(_cs.CS_ARCH_X86, _cs.CS_MODE_32)
    with open(path, "w") as f:
        for i in md.disasm(secs[si]["data"][off:], off):
            if i.mnemonic not in drop:
                f.write("%08x %s %s\n" % (i.address, i.mnemonic, i.op_str))
            if i.mnemonic == "ret":
                break
    return path


def _json_of(path):
    try:
        return _json.load(open(path))
    except (OSError, ValueError):
        return {}


c2force_kind_names_tests()


def c2force_verdict_tests():
    """C2: eligibility (instruction counts and shape against --asm-vs, before deriving), the residual class, --json and
    the exit statuses (0 match, 4 not eligible, 5 stuck; 1 a usage error, with the record still written)."""
    # (eligibility, the residual's class and the verdicts' numbers: cargo test -p forcerun, tests.rs)
    if BUILD.startswith("17.") and not X64:
        skip("c2force verdicts (3 checks)", "cl 17.00 x86 has c2force17.py's options, no --derive")
        return
    d = _tf.mkdtemp(prefix="c2force_verdict_")
    src = os.path.join(HERE, "tests", "data", "c2force", "sched.c")
    rc, out = _c2f(src, "--func", "args", "--asm-vs", src, "--derive", "scrach", "--json", os.path.join(d, "e.json"))
    j = _json_of(os.path.join(d, "e.json"))
    check("c2force --json on a usage error: written anyway, verdict ERROR, exit 1, the message (offline)",
          (rc, j.get("verdict"), j.get("exit"), "scrach" in (j.get("error") or "")), (1, "ERROR", 1, True))
    if lacking("regs") or X64 or ARCH:
        skip("c2force verdicts (3 compiled checks)", lacking("regs") or "x86 only")
        return
    if not (_c2b.get("force", {}).get("sched") if _c2b.table() is not None else True):
        skip("c2force verdicts (3 compiled checks)", "no schedule decision point in this build's table (force.sched)")
        return
    # the "original": args forced with `order 0 4 < 2`; a derive finds the order again (exit 0)
    _c2f(src, "--func", "args", "--force", "order:0:4<2", "--keep", os.path.join(d, "k"))
    obj = os.path.join(d, "k", "forced", "sched.obj")
    orig = _orig_of(obj, "_args", os.path.join(d, "o.s"))
    rc, out = _c2f(src, "--func", "args", "--asm-vs", orig, "--derive", "reg,scratch,order", "--write-directives",
                   os.path.join(d, "m.c2force"), "--json", os.path.join(d, "m.json"))
    j = _json_of(os.path.join(d, "m.json"))
    check("c2force derive to a match: exit 0, `# eligibility` line with the original's count, --json verdict MATCH, "
          "bdiff 0, one round, the kinds that ran",
          (rc, bool(_re.search(r"^# eligibility against o\.s \(the original's / ours\): 10 / 10 instructions, calls 1 "
                               r"/ 1, conditional branches 0 / 0, returns 1 / 1: same shape$", out, _re.M)),
           j.get("verdict"), j.get("exit"), j.get("bdiff"), [x.get("exit") for x in j.get("rounds") or []],
           j.get("lines"),
           j.get("kinds_ran"), (j.get("eligibility") or {}).get("n_orig"), (j.get("residual") or {}).get("class")),
          (0, True, "MATCH", 0, 0, [0], 1, ["reg", "scratch", "order"], 10, None))
    # the same original without its call: another shape, nothing derived (exit 4); --force-eligible derives, stuck (5)
    nc = _orig_of(obj, "_args", os.path.join(d, "nc.s"), drop=("call",))
    rc, out = _c2f(src, "--func", "args", "--asm-vs", nc, "--derive", "reg,scratch,order", "--json",
                   os.path.join(d, "nc.json"))
    j = _json_of(os.path.join(d, "nc.json"))
    rc2, out2 = _c2f(src, "--func", "args", "--asm-vs", nc, "--derive", "reg,scratch,order", "--force-eligible",
                     "--json", os.path.join(d, "nc2.json"))
    j2 = _json_of(os.path.join(d, "nc2.json"))
    check("c2force not eligible: one call fewer in the original stops before deriving (exit 4, NOT_ELIGIBLE, no kind "
          "ran); --force-eligible derives and ends stuck (exit 5) with the residual class icount",
          (rc, "# NOT ELIGIBLE: the calls or conditional branches differ" in out, "# kinds that ran" in out,
           j.get("verdict"), (j.get("eligibility") or {}).get("eligible"), rc2, j2.get("verdict"),
           (j2.get("residual") or {}).get("class"), "# WARNING: not eligible" in out2),
          (4, True, False, "NOT_ELIGIBLE", False, 5, "STUCK", "icount", True))


c2force_verdict_tests()


def c2force_target_tests():
    """C4: --target upstream4 (spore-decomp's replay): only UPSTREAM4_KINDS derived and written, no chain turned into
    `hold` (each hold line that would have been tried is a `# dropped:` block), long comment lines wrapped, and a final
    file that breaks the target's limits fails (exit 6, verdict TARGET)."""
    import c2force as C
    t = C.TARGETS["upstream4"]
    check("c2force --target upstream4: its kinds and limits are the named constants (offline)",
          (t["kinds"] is C.UPSTREAM4_KINDS, sorted(C.UPSTREAM4_KINDS), t["lines"], t["line_bytes"], t["func"]),
          (True, ["order", "reg", "scratch", "slot"], 64, 511, 255))
    good = "# c2force derive\nreg f a esi\nscratch f 3 ecx\nslot f b 8\norder f 0 2 < 1\n# REFUSED: hold f 0 5 < 6\n"
    bad = ("reg f a esi\nhold f 0 5 < 6\ncolour f a k1\n# " + "x" * 520 + "\nreg " + "g" * 256 + " a esi\n" +
           "".join("reg f v%d esi\n" % k for k in range(61)))
    limits = dict(target="upstream4", kinds=list(t["kinds"]), lines=t["lines"], line_bytes=t["line_bytes"], func=t["func"])
    problems = lambda text: C.rs_call("text", dict(limits, op="target_problems", text=text))
    tp = problems(bad)
    check("c2force target_problems: a clean file passes (a comment may name hold); hold, colour, a 522-byte comment, a "
          "256-character FUNC and 65 directive lines are each named (offline)",
          (problems(good), len(tp), [bool(_re.search(p, " | ".join(tp))) for p in (
              r"line 2: kind hold", r"line 3: kind colour", r"line 4: 522 bytes", r"line 5: FUNC of 256",
              r"65 directive lines \(upstream4's DLL reads 64\)")]),
          ([], 5, [True, True, True, True, True]))
    long_ = "# trimmed (why): " + " ".join("word%d" % k for k in range(150))
    w = C.rs_call("text", dict(op="wrap_comments", text="reg f a esi\n" + long_ + "\n", width=511))
    wl = w.splitlines()
    check("c2force wrap_comments: a long comment becomes `#   ` lines of at most 511 bytes, every word kept in order; "
          "directive lines untouched (offline)",
          (wl[0], all(len(x.encode()) <= 511 for x in wl), all(x.startswith("#") for x in wl[1:]),
           " ".join(x.lstrip("# ") if k else x for k, x in enumerate(wl[1:])).split() == long_.split(),
           problems(w)),
          ("reg f a esi", True, True, True, []))
    if lacking("regs") or X64 or ARCH:
        skip("c2force --target (3 compiled checks)", lacking("regs") or "x86 only")
        return
    if not (_c2b.get("force", {}).get("sched") if _c2b.table() is not None else True):
        skip("c2force --target (3 compiled checks)", "no schedule decision point in this build's table (force.sched)")
        return
    d = _tf.mkdtemp(prefix="c2force_target_")
    src = os.path.join(HERE, "tests", "data", "c2force", "sched.c")
    # the "original": args forced with `hold 5<6` (test (3) of c2force_written_set_tests: the derive keeps hold)
    _c2f(src, "--func", "args", "--force", "hold:0:5<6", "--keep", os.path.join(d, "k"))
    orig = _orig_of(os.path.join(d, "k", "forced", "sched.obj"), "_args", os.path.join(d, "o.s"))
    h, hw = os.path.join(d, "h.c2force"), os.path.join(d, "hw.c2force")
    with open(h, "w") as f:
        f.write("order _args 0 5 < 6\n")
    _rc, out = _c2f(src, "--func", "args", "--asm-vs", orig, "--directives", h, "--derive", "scratch", "--revise",
                    "--target", "upstream4", "--write-directives", hw)
    text = open(hw).read() if os.path.exists(hw) else ""
    check("c2force --target upstream4: the refused `order 5<6` is not turned into hold; the hold line it would have "
          "tried is noted as dropped, and said so",
          (any(x.startswith("hold ") for x in text.splitlines() or ["hold "]), "# dropped: hold _args 0 5 < 6" in text,
           bool(_re.search(r"hold lines for the refused pairs: not tried \(--target upstream4", out))),
          (False, True, True))
    # the CLI: swap is outside the target (named, not derived); the written file has only the target's kinds (on
    # 15.00 the derive finds the order chain 4<3<5<6<7, the original's code without hold: exit 0)
    w = os.path.join(d, "w.c2force")
    rc, out = _c2f(src, "--func", "args", "--asm-vs", orig, "--derive", "swap,reg,order", "--target", "upstream4",
                   "--write-directives", w, "--json", os.path.join(d, "w.json"))
    j = _json_of(os.path.join(d, "w.json"))
    fl = C.file_lines(w) if os.path.exists(w) else None
    check("c2force --target upstream4 derive: swap not derived (named), only the target's kinds written (no hold), no "
          "target problem, the exit status the verdict's (MATCH or STUCK)",
          (bool(_re.search(r"^# --target upstream4: not derived: swap \(its replay reads reg, scratch, slot, order\)$",
                           out, _re.M)), j.get("kinds_ran"), fl is not None and all(
               x.split()[0] in C.UPSTREAM4_KINDS for x in fl), j.get("target_problems"), j.get("target"),
           j.get("verdict") in ("MATCH", "STUCK") and rc == C.EXIT[j.get("verdict")]),
          (True, ["reg", "order"], True, [], "upstream4", True))
    # a given hold line stays in the file (given lines are written as given): the target check fails it, though the
    # forced code is the original's
    g = os.path.join(d, "g.c2force")
    with open(g, "w") as f:
        f.write("hold _args 0 5 < 6\n")
    w2 = os.path.join(d, "w2.c2force")
    rc, out = _c2f(src, "--func", "args", "--asm-vs", orig, "--directives", g, "--target", "upstream4",
                   "--write-directives", w2, "--json", os.path.join(d, "w2.json"))
    j = _json_of(os.path.join(d, "w2.json"))
    check("c2force --target upstream4 with a given hold line: bdiff 0 but the file holds hold: TARGET (exit 6), the "
          "problem named",
          (rc, j.get("verdict"), j.get("bdiff"), bool(_re.search(r"^# TARGET upstream4: line \d+: kind hold", out,
                                                                    _re.M))), (6, "TARGET", 0, True))


c2force_target_tests()


def c2force_rounds_tests():
    """C1: --rounds N (each round its own process on the previous round's file, with --revise; stop at bdiff 0, when
    bdiff does not fall or the directive set repeats; the best round's file written) and --revise (the given lines
    judged with the derived ones; a given order chain whose region still differs derived again without it)."""
    import c2force as C
    # (the options left out of a later round and the line sets: cargo test -p forcerun)
    if BUILD.startswith("17.") and not X64:
        skip("c2force --rounds / --revise (3 checks)", "cl 17.00 x86 has c2force17.py's options, no --derive")
        return
    src = os.path.join(HERE, "tests", "data", "c2force", "sched.c")
    rc1, out1 = _c2f(src, "--func", "args", "--asm-vs", src, "--rounds", "5")
    rc2, out2 = _c2f(src, "--func", "args", "--asm-vs", src, "--revise")
    check("c2force --rounds 5 (past the cap of 4) and --revise without given lines: exit 1, saying why (offline)",
          (rc1, "--rounds 5: 1 to 4" in out1, rc2, "--revise needs --directives" in out2),
          (1, True, 1, True))
    if lacking("regs") or X64 or ARCH:
        skip("c2force --rounds / --revise (2 compiled checks)", lacking("regs") or "x86 only")
        return
    if not (_c2b.get("force", {}).get("sched") if _c2b.table() is not None else True):
        skip("c2force --rounds / --revise (2 compiled checks)", "no schedule decision point in this build's table "
             "(force.sched)")
        return
    # the "original": args forced with `order 0 4 < 2`; the given file holds a wrong chain for its region, `3 < 6`
    # (applied, worse): without --revise the region is the given chain's and the derive is stuck; with it the chain is
    # derived again without the wrong one and replaces it
    d = _tf.mkdtemp(prefix="c2force_rounds_")
    _c2f(src, "--func", "args", "--force", "order:0:4<2", "--keep", os.path.join(d, "k"))
    orig = _orig_of(os.path.join(d, "k", "forced", "sched.obj"), "_args", os.path.join(d, "o.s"))
    g = os.path.join(d, "g.c2force")
    with open(g, "w") as f:
        f.write("order _args 0 3 < 6\n")
    got = []
    for extra in ([], ["--revise"]):
        w = os.path.join(d, "w%d.c2force" % len(got))
        rc, out = _c2f(src, "--func", "args", "--asm-vs", orig, "--directives", g, "--derive", "reg,scratch,order",
                       "--write-directives", w, *extra)
        text = open(w).read() if os.path.exists(w) else ""
        got.append((rc, "order _args 0 3 < 6" in C.file_lines(w) if text else None,
                    "# dropped: order _args 0 3 < 6" in text))
    check("c2force --revise: a given chain whose region still differs (order 3<6) is kept without it (stuck, exit 5) "
          "and replaced with it (exit 0, the old chain a `# dropped:` block)", got,
          [(5, True, False), (0, False, True)])
    # --rounds 3 from the same file: round 1 (no --revise) stuck, round 2 (--revise) bdiff 0; the best file written
    w, j = os.path.join(d, "r.c2force"), os.path.join(d, "r.json")
    rc, out = _c2f(src, "--func", "args", "--asm-vs", orig, "--directives", g, "--derive", "reg,scratch,order",
                   "--rounds", "3", "--write-directives", w, "--json", j, "--keep", os.path.join(d, "rk"))
    jj = _json_of(j)
    rs = jj.get("rounds") or []
    same = os.path.exists(w) and os.path.exists(os.path.join(d, "rk", "round2", "derived.c2force")) and \
        open(w).read() == open(os.path.join(d, "rk", "round2", "derived.c2force")).read()
    check("c2force --rounds 3: round 1 stuck, round 2 (on round 1's file, --revise) bdiff 0, stopped there; exit 0, "
          "--json verdict MATCH with one entry per round and the best round; the best round's file written",
          (rc, [(x.get("round"), x.get("verdict"), x.get("bdiff", 1) > 0) for x in rs], jj.get("verdict"),
           jj.get("best_round"), jj.get("stop"), same,
           bool(_re.search(r"^# rounds: 1 bdiff \d+ .*; 2 bdiff 0 .*; stopped: bdiff 0 in round 2$", out, _re.M))),
          (0, [(1, "STUCK", True), (2, "MATCH", False)], "MATCH", 2, "bdiff 0 in round 2", True, True))


c2force_rounds_tests()


def c2force_minimize_tests():
    """C5: --minimize repeats its line and chain passes until neither changes anything (MINIMIZE_PASSES at most), and
    keeps a trial only when every order chain holds; a given file's `# dropped:` / `# REFUSED:` ... lines are read,
    not derived again, and carried into the file written."""
    import c2force as C
    # (the fixed point, the shortened chain: cargo test -p c2force, search.rs; the left-out lines read: -p forcerun, tests.rs)
    d = _tf.mkdtemp(prefix="c2force_min_")
    if lacking("regs") or X64 or ARCH:
        skip("c2force --minimize / dropped lines (2 compiled checks)", lacking("regs") or "x86 only")
        return
    if not (_c2b.get("force", {}).get("sched") if _c2b.table() is not None else True):
        skip("c2force --minimize / dropped lines (2 compiled checks)", "no schedule decision point in this build's "
             "table (force.sched)")
        return
    src = os.path.join(HERE, "tests", "data", "c2force", "sched.c")
    _c2f(src, "--func", "args", "--force", "order:0:4<2", "--keep", os.path.join(d, "k"))
    orig = _orig_of(os.path.join(d, "k", "forced", "sched.obj"), "_args", os.path.join(d, "o.s"))
    w = os.path.join(d, "m.c2force")
    rc, out = _c2f(src, "--func", "args", "--asm-vs", orig, "--derive", "reg,scratch,order", "--minimize",
                   "--write-directives", w)
    rc2, out2 = _c2f(src, "--func", "args", "--asm-vs", orig, "--directives", w)
    check("c2force --minimize on sched.c args: the derived chain shortened, minimized to a fixed point; the file "
          "replays every line applied, bdiff 0",
          (rc, bool(_re.search(r"^#   minimize: \d pass\(es\), the last changed nothing \(a fixed point\)$", out,
                               _re.M)),
           C.file_lines(w) if os.path.exists(w) else None,
           set(_re.findall(r"^  (?:order|hold) r\d+ +\S+ +(\S+)", out2, _re.M)),
           bool(_re.search(r"forced bdiff 0 rdiff 0$", out2, _re.M))),
          (0, True, ["order _args 0 4 < 2"], {"applied"}, True))
    # the derived chain named as dropped in the given file: skipped (said), nothing derived, exit 5; the written file
    # of a run that derives something carries the block
    g = os.path.join(d, "g.c2force")
    with open(g, "w") as f:
        f.write("# c2force directives\n# dropped: order _args 0 1 < 4 < 2 < 6\n#   a test\n")
    rc, out = _c2f(src, "--func", "args", "--asm-vs", orig, "--directives", g, "--derive", "reg,scratch,order")
    g2 = os.path.join(d, "g2.c2force")
    with open(g2, "w") as f:
        f.write("order _args 0 6 < 5\n# dropped: scratch _args t999 eax\n#   a test\n")
    w2 = os.path.join(d, "w2.c2force")
    _c2f(src, "--func", "args", "--asm-vs", orig, "--directives", g2, "--derive", "reg,scratch,order",
         "--write-directives", w2)
    text = open(w2).read() if os.path.exists(w2) else ""
    check("c2force --directives with `# dropped:` lines: the derived chain the file dropped is skipped and said, the "
          "verdict names it (exit 5); a written file carries the given file's dropped blocks",
          (rc, bool(_re.search(r"^#   skip order _args 0 1 < 4 < 2 < 6: dropped in g\.c2force$", out, _re.M)),
           "1 derived line(s) skipped, the given file left them out" in out,
           "# dropped: scratch _args t999 eax\n#   dropped in g2.c2force\n#   a test\n" in text),
          (5, True, True, True))


c2force_minimize_tests()
