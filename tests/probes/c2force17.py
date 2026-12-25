# c2force on cl 17.00.61030 (Visual C++ 2012), both compilers: every kind of line applied once (docs/c2/c2force.md
# "cl 17.00"), the code changed, and the forced program printing what the unforced one prints. tests/data/c2f17: f.cpp,
# t.cpp, s.cpp, p.c and their drivers; al.cpp, par.cpp, m.cpp, i.cpp, jp.cpp and sw.c have their own main. Runs once, whatever C2_BUILD
# is, when the two traced toolchains are set up.
import concurrent.futures as _cf, json as _json, re as _re, subprocess as _sp, sys as _sys, tempfile as _tf

# (source, function, --force lines, the status each must have, cl flags more, compilers: 86 / 64 / both[, False: the
# code must not change])
_F17 = [
    ("p.c", "classify", ["layout:0,2,4,6,7,3/1,5"], "applied", "", 0),
    # a layout ORDER over 255 characters is not a VAR: lyload reads it whole (8191; prove_layout's 127-block
    # functions). Here it names blocks the function has not, so it is refused at application, not `bad` at parse.
    ("p.c", "classify", ["layout:" + ",".join(str(i) for i in range(100))], "refused", "", 86, False),
    ("p.c", "classify", ["speed:off"], "applied", "", 0),
    ("p.c", "classify", ["speed:on"], "applied", "/O1", 0),
    # size or speed for NColor alone (x86): a load compared three times folded into its compares; four times, not (its
    # 3 bytes against 4); kept in a register in a function compiled for size
    ("nc.c", "in3", ["speed:on,ncolor=off"], "applied", "", 86),
    ("nc.c", "in3", ["speed:ncolor=on"], "applied", "/O1", 86),
    ("nc.c", "in3", ["speed:ncolor=on"], "same", "", 86, False),
    ("nc.c", "in4", ["speed:ncolor=off"], "applied", "", 86, False),
    ("nc.c", "in3", ["speed:on,ncolor=off"], "not reached", "/Od", 86, False),
    ("al.cpp", "tiny", ["frame:align=on"], "applied", "/O2 /Oy", 86),
    ("al.cpp", "tiny", ["frame:align=on"], "applied", "/O1", 86),
    ("al.cpp", "dbl", ["frame:align=off"], "applied", "/O2 /Oy", 86),
    ("al.cpp", "two", ["frame:align=pad"], "applied", "/O2 /Oy", 86),
    ("al.cpp", "one", ["frame:align=pad"], "applied", "/O1 /Oy-", 86),
    ("al.cpp", "one", ["frame:align=pad"], "applied", "/O2 /Oy", 86, False),
    # the node's "a callee relies on my alignment": set, the clean-ups of successive calls stay apart; clear, the frame
    # of a function without 8-byte data is not rounded (`two` gets a slot from plain `pad`)
    ("al.cpp", "pops", ["frame:align=pad+callee"], "applied", "/O2 /Oy", 86),
    ("al.cpp", "two", ["frame:align=pad+callee"], "applied", "/O2 /Oy", 86),
    ("al.cpp", "two", ["frame:align=pad-callee"], "applied", "/O2 /Oy", 86, False),
    # the callee is padded: the stack is 8-aligned at each call to it, also at one among another call's arguments
    ("al.cpp", "nest", ["conv:?g@@YAHPAH0@Z=align", "frame:align=pad"], "applied applied", "/O2 /Oy", 86),
    ("al.cpp", "nest", ["conv:?g@@YIHPAH0@Z=align", "frame:align=on"], "applied applied", "/O1 /Oy- /Gr", 86),
    ("f.cpp", "tm", ["layout:0,2,3,1"], "applied", "", 0),
    ("f.cpp", "tm", ["layout:*/1"], "applied", "", 0),
    ("f.cpp", "cm", ["layout:0,4,5,6,1,2,3,7,8,9"], "applied", "", 86),
    # `B~`: blocks 0 and 6 end `jcc T; jmp B+1` in this order (neither successor follows); `~` swaps the two
    ("f.cpp", "cm", ["layout:0~,4,5,6~,1,2,3,7,8,9"], "applied", "", 86),
    ("f.cpp", "cm", ["layout:0,4,5,6,1~,2,3,7,8,9"], "refused", "", 86, False),     # block 1 has no jcc
    ("f.cpp", "cm", ["layout:0,1,2~,3,4,5,6,7,8,9"], "refused", "", 86, False),     # block 3 follows block 2
    ("f.cpp", "cm", ["layout:0,3,4,5,1,2,6,7,8"], "applied", "", 64),
    # `B^`: a switch's `cmp; jg; je` with the two jumps the other way round (blocks 0 and 1); refused when block 1 does
    # not follow, when its target does (its jcc is then inverted), when it has other code, or when both can be taken
    ("jp.cpp", "sp", ["layout:0^,*"], "applied", "", 0),
    ("jp.cpp", "sp", ["layout:0^,1/*"], "applied", "", 0),
    ("jp.cpp", "sp", ["layout:0^,2,*"], "refused", "", 0, False),
    ("jp.cpp", "sp", ["layout:0^,1,8,*"], "refused", "", 0, False),
    ("jp.cpp", "sp", ["layout:2^,*"], "refused", "", 0, False),
    ("jp.cpp", "sp", ["layout:0,1,2^,*"], "refused", "", 0, False),
    ("jp.cpp", "fl", ["layout:0,1,2^,*"], "refused", "", 64, False),
    ("f.cpp", "cm", ["layout:*/4,7"], "applied", "", 0),
    ("t.cpp", "tj", ["layout:*/2,3,5"], "applied", "", 0),
    # blocks 1 and 3 end in a call that does not return: FgCodeMotion moves them to the end, except in a laid-out
    # function (a profile-use build never does)
    ("m.cpp", "nr", ["layout:0,1,2,3,4"], "applied", "", 86),
    # in this order FgCodeMotion pulls block 6 up behind block 4's jmp (pass 2); `blockmove off` at that jmp keeps it
    ("m.cpp", "fi", ["layout:0,1,2,3,4,7,5,6", "blockmove:L8#1=off"], "applied applied", "", 86),
    ("f.cpp", "tm", ["codemotion:L2=off"], "applied", "", 86),
    ("f.cpp", "tm", ["codemotion:L2=on"], "applied", "", 64),
    ("t.cpp", "tj", ["tailmerge:L3,L4=off"], "applied", "", 86),
    ("t.cpp", "tj", ["tailmerge:L5,L6=on"], "applied", "", 64),
    ("f.cpp", "in", ["inline:?sq@@YAHH@Z=no"], "applied", "", 0),
    ("f.cpp", "in", ["inline:?tw@@YAHH@Z=no"], "applied", "", 0),
    ("t.cpp", "ad", ["swap:3"], "applied", "", 0),
    ("f.cpp", "sw", ["order:0:13<11"], "applied", "", 64),
    ("f.cpp", "sw", ["hold:0:2<1"], "applied", "", 64),
    ("f.cpp", "sw", ["order:0:14<11"], "applied", "", 86),
    ("f.cpp", "sw", ["hold:0:11<9"], "applied", "", 86),
    ("f.cpp", "cm", ["spill:s"], "applied", "", 0),
    ("f.cpp", "cm", ["reg:s=ebp"], "applied", "", 0),
    ("f.cpp", "cm", ["reg:s=r12d"], "applied", "", 64),
    ("f.cpp", "cm", ["reg:t173=edx"], "applied", "", 86),
    ("f.cpp", "cm", ["reg:t220=edx"], "applied", "", 64),
    ("s.cpp", "cv", ["conv:two=dead=1"], "applied", "", 0),
    # an argument number of two digits (refused from 10 on before 2026-12-24)
    ("par.cpp", "manyc", ["conv:?many@@YAHHHHHHHHHHHHH@Z=dead=10,11"], "applied", "", 0),
    # the parameter order a whole-program link gives a padded function, in the function and in its caller
    ("par.cpp", "ordc", ["conv:?ord@@YAHUP@@H0H@Z=params"], "applied", "", 86),
    ("par.cpp", "?ord@@YAHUP@@H0H@Z", ["conv:?ord@@YAHUP@@H0H@Z=params"], "applied", "", 86),
    ("par.cpp", "loc", ["frame:align=pad+untrained"], "applied", "/O1 /Oy-", 86),
    ("s.cpp", "oc", ["cwidth:c1=4"], "applied", "", 86),
    ("f.cpp", "fp", ["fpreg:s=mem"], "applied", "/O2 /arch:IA32", 86),
    ("f.cpp", "fp", ["fpreg:b=st"], "applied", "/O2 /arch:IA32", 86),
    ("i.cpp", "cp", ["cse:L4#2=off"], "applied", "", 0),
    ("f.cpp", "cm", ["copyprop:L3#2=off"], "applied", "", 0),
    ("f.cpp", "cm", ["ftail:L9#1=off"], "applied", "", 0),
    ("i.cpp", "ca", ["inline:big=yes"], "applied", "", 0),
    ("i.cpp", "ca", ["unspill:b"], "applied", "", 86),
    ("t.cpp", "un", ["unspill:t140"], "applied", "", 64),
    ("m.cpp", "sk", ["headmerge:L3#1=off"], "applied", "", 0),
    ("m.cpp", "sk", ["crossjump:L13#1=off"], "applied", "", 64),
    ("m.cpp", "fi", ["blockmove:L0#1=off"], "applied", "", 86),
    ("f.cpp", "cm", ["prio:s=last"], "applied", "", 0),
    ("s.cpp", "fr", ["corder:v<u"], "applied", "", 0),
    ("s.cpp", "fr", ["sswap:u=v"], "applied applied", "", 0),
    # cyclic stack-slot permutations across singleton overlays and a parameter home (+8); sswap by @IDX
    ("cyc.c", "cyc5", ["slot:b=-4", "slot:c=-8", "slot:a=-12", "slot:e=-16", "slot:d=8"],
     "applied applied applied applied applied", "", 86),
    ("cyc.c", "cyc5", ["sswap:@3=@2"], "applied applied", "", 86),
    ("s.cpp", "sh", ["csplit:d"], "applied", "", 0),
    ("s.cpp", "sh", ["cjoin:d=a"], "applied", "", 0),
    # shrink-wrapping (x86): every save at the entry; one register at the entry; `on` a check: c2 shrink-wraps `early`,
    # and refuses to in a frame `pad` aligns (the `pad` line changes the code) or one c2 aligns itself
    ("sw.c", "early", ["shrinkwrap:off"], "applied", "", 86),
    ("sw.c", "early", ["shrinkwrap:esi=entry"], "applied", "", 86),
    ("sw.c", "early", ["shrinkwrap:on"], "same", "", 86, False),
    ("sw.c", "early", ["frame:align=pad", "shrinkwrap:on"], "applied refused", "", 86),
    ("al.cpp", "dbl", ["shrinkwrap:on"], "refused", "/O2 /Oy", 86, False),
    # constants (x86 NColor): a constant's lifetime named k<value>; `recalc` forces the size tests that keep it in a
    # register or rebuild it at each use (step 6, and step 7 where a call costs it reloads); spill a k-name
    ("k.c", "kc", ["recalc:k1357=on"], "applied", "/O1", 86),
    ("k.c", "kc", ["recalc:k0=off"], "applied", "/O1", 86),
    ("k.c", "kc", ["recalc:k1821=off"], "same", "/O1", 86, False),
    ("k.c", "kc", ["reg:k1357=ebx"], "applied", "/O1", 86),
    ("k.c", "kd", ["recalc:k1467=off"], "applied", "/O1", 86),
    ("k.c", "kz", ["spill:k0"], "applied", "/O1", 86),
    ("k.c", "kz", ["recalc:k0=on"], "refused", "/O1", 86, False),
    # a reload rebuilt from its source (NColLoadCanBeRecalcd): `off` reloads it, at every load, one (#k) or one point
    ("rl.c", "rl", ["recalcload:x=off"], "applied", "/O1", 86),
    ("rl.c", "rl", ["recalcload:x#2=off"], "applied", "/O1", 86),
    ("rl.c", "rl", ["recalcload:x@2a=off"], "applied", "/O1", 86),
    ("rl.c", "rl", ["recalcload:a=on"], "refused", "/O1", 86, False),
]


def _f17(job):
    c2, (src, fn, force, want, flags, only) = job[0], job[1][:6]
    D = os.path.join(HERE, "tests", "data", "c2f17")
    k = _tf.mkdtemp(prefix="c2f17_")
    drv = "-" if src in ("p.c", "i.cpp", "m.cpp", "al.cpp", "par.cpp", "sw.c", "k.c", "rl.c", "nc.c", "jp.cpp", "cyc.c") else os.path.join(D, "drv%s.cpp" % src[0])
    r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2force.py"), "--c2", c2, os.path.join(D, src), "--func",
                 fn] + [y for x in force for y in ("--force", x)] + ["--line", "blocks ."] +
                ["--run", drv, "--json", os.path.join(k, "j"), "--keep", k, "--", "/nologo", "/GS-"] +
                (flags or "/O2").split(), capture_output=True, text=True, cwd=HERE,
                env={x: v for x, v in os.environ.items() if x not in ("C2_BUILD", "C2FORCE", "C2FORCE_MORE")})
    j = _json.load(open(os.path.join(k, "j"))) if os.path.exists(os.path.join(k, "j")) else {}
    if not j.get("lines"):
        return "no result: " + (r.stdout + r.stderr)[-300:], 0, False
    return " ".join(x["status"] for x in j["lines"] if x["status"] != "list"), j["changed"], j["equal"]


def _shrink_hookchk():
    """Offline: shrink_shape passes the 17.00 x86 table's shrinkwrap points and reports each one moved to the next or the
    previous instruction -> (points, problems with the table's own, addresses tried, missed)."""
    import importlib
    sys_path = list(_sys.path)
    _sys.path.insert(0, os.path.join(HERE, "tools"))
    old = os.environ.get("C2_BUILD")
    try:
        c2f = importlib.import_module("c2force")
        import capstone, pefile
        os.environ["C2_BUILD"] = "17.00-x86"
        sw0 = dict(c2f.c2trace.force_point("shrinkwrap"))
        path = c2f.c2trace.c2build.orig_c2()
    finally:
        _sys.path[:] = sys_path
        if old is None:
            os.environ.pop("C2_BUILD", None)
        else:
            os.environ["C2_BUILD"] = old
    pe = pefile.PE(path, fast_load=True)
    base, img = pe.OPTIONAL_HEADER.ImageBase, pe.get_memory_mapped_image()
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    own = c2f.shrink_shape("17.00-x86", sw0)
    tried = missed = 0
    for k in ("prolog", "gate", "locs"):
        va = int(sw0[k], 16)
        nxt = va + next(md.disasm(img[va - base:va - base + 16], va)).size
        prv = next(va - n for n in range(1, 16) for i in [next(md.disasm(img[va - n - base:va - base], va - n), None)]
                   if i is not None and i.size == n)
        for w in (nxt, prv):
            tried += 1
            missed += not any(x.startswith("shrinkwrap_%s:" % k) for x in c2f.shrink_shape("17.00-x86",
                                                                                          dict(sw0, **{k: "%x" % w})))
    return 3, own, tried, missed


def _ncolor_fold():
    """in3's compares (memory, register) and small constants (`mov r, imm`, `push imm`) at /O2 without a line, with
    `speed on ncolor=off`, with `speed off`, and the x64 compiler's refusal of ncolor=."""
    out = []
    env = {x: v for x, v in os.environ.items() if x not in ("C2_BUILD", "C2FORCE", "C2FORCE_MORE")}
    src = os.path.join(HERE, "tests", "data", "c2f17", "nc.c")
    code = ("import sys, re; sys.path.insert(0, 'tools'); import c2force17\n"
            "for w in ('base', 'forced'):\n"
            "    t = [x for _, x in c2force17.functions(sys.argv[1] + '/' + w + '/nc.obj')['@in3@4']]\n"
            "    print(*[sum(bool(re.match(p, x)) for x in t) for p in (r'cmp dword ptr \\[', r'cmp e', r'mov e.., [39]$', "
            "r'push [39]$')])")
    for f in ("speed:on,ncolor=off", "speed:off"):
        k = _tf.mkdtemp(prefix="c2f17_")
        _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2force.py"), "--c2", "17.00-x86", src, "--func", "in3",
                 "--force", f, "--keep", k, "--", "/nologo", "/GS-", "/O2"], capture_output=True, cwd=HERE, env=env)
        r = _sp.run([_sys.executable, "-c", code, k], capture_output=True, text=True, cwd=HERE,
                    env=dict(env, C2_BUILD="17.00-x86"))
        out += r.stdout.split("\n")[:2]
    r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2force.py"), "--c2", "17.00", src, "--func", "in3",
                 "--force", "speed:ncolor=off", "--", "/nologo", "/O2"], capture_output=True, text=True, cwd=HERE, env=env)
    return out + [r.returncode != 0 and "ncolor= is not ported to c2 17.00" in r.stdout + r.stderr]


def _nest():
    """al.cpp's `nest` calls `g` while the 4 bytes of its call to `pick` are on the stack (/Gr: all but the third argument
    are in registers). -> its pushes, pops and calls, forced with `frame align pad` alone and with `conv g align` too"""
    src = os.path.join(HERE, "tests", "data", "c2f17", "al.cpp")
    env = {x: v for x, v in os.environ.items() if x not in ("C2_BUILD", "C2FORCE", "C2FORCE_MORE")}
    out = []
    for more in ([], ["--force", "conv:?g@@YIHPAH0@Z=align"]):
        k = _tf.mkdtemp(prefix="c2f17_")
        _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2force.py"), "--c2", "17.00-x86", src, "--func", "nest",
                 "--force", "frame:align=pad"] + more + ["--keep", k, "--", "/nologo", "/GS-", "/O1", "/Oy-", "/Gr"],
                capture_output=True, text=True, cwd=HERE, env=env)
        p = os.path.join(k, "forced", "al.asm")
        t = open(p, errors="replace").read() if os.path.exists(p) else ""
        m = _re.search(r"^\?nest@@\S+ PROC.*?ENDP", t, _re.M | _re.S)
        out.append([" ".join(x) for x in _re.findall(r"\b(push|pop|call)\s+(\??\w+)", m[0])] if m else None)
    return out


def _untrained():
    """par.cpp's `loc`, two 8-byte locals. -> its `sub esp` and the locals' distances from ebp: stock, with `pad` and with
    `pad+untrained`; and what `conv dead=31`, one past c2's own limit, says"""
    src = os.path.join(HERE, "tests", "data", "c2f17", "par.cpp")
    env = {x: v for x, v in os.environ.items() if x not in ("C2_BUILD", "C2FORCE", "C2FORCE_MORE")}
    out = []
    for f in ("blocks:", "frame:align=pad", "frame:align=pad+untrained", "conv:?many@@YAHHHHHHHHHHHHH@Z=dead=31"):
        k = _tf.mkdtemp(prefix="c2f17_")
        r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2force.py"), "--c2", "17.00-x86", src, "--func", "loc",
                     "--force", f, "--keep", k, "--", "/nologo", "/GS-", "/O1", "/Oy-"], capture_output=True, text=True,
                    cwd=HERE, env=env)
        if "dead" in f:
            out.append("c2 can drop arguments 0 to 30" in r.stdout + r.stderr)
            continue
        p = os.path.join(k, "forced", "par.asm")
        t = open(p, errors="replace").read() if os.path.exists(p) else ""
        m = _re.search(r"^\?loc@@\S+ PROC.*?ENDP", t, _re.M | _re.S)
        t = m[0] if m else ""
        at = {n: int(v) for n, v in _re.findall(r"^(_\w+\$) = (-\d+)", _re.sub(r"(?m)^\?.*", "", open(p, errors="replace").read()) if
                                               os.path.exists(p) else "", _re.M)}
        out.append((_re.findall(r"sub\s+esp, (\d+)", t), sorted(at.get(n, 0) for n in set(_re.findall(r"lea\s+\w+, DWORD PTR (_\w+\$)\[ebp\]", t)))))
    return out


def _pops():
    """al.cpp's `pops` makes two calls with 12 bytes of arguments. -> the bytes each `add esp` takes off, forced with
    `pad` and with `pad+callee`"""
    src = os.path.join(HERE, "tests", "data", "c2f17", "al.cpp")
    env = {x: v for x, v in os.environ.items() if x not in ("C2_BUILD", "C2FORCE", "C2FORCE_MORE")}
    out = []
    for mode in ("pad", "pad+callee"):
        k = _tf.mkdtemp(prefix="c2f17_")
        _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2force.py"), "--c2", "17.00-x86", src, "--func", "pops",
                 "--force", "frame:align=" + mode, "--keep", k, "--", "/nologo", "/GS-", "/O2", "/Oy"],
                capture_output=True, text=True, cwd=HERE, env=env)
        p = os.path.join(k, "forced", "al.asm")
        t = open(p, errors="replace").read() if os.path.exists(p) else ""
        m = _re.search(r"^\?pops@@\S+ PROC.*?ENDP", t, _re.M | _re.S)
        out.append([int(x) for x in _re.findall(r"add\s+esp, (\d+)", m[0])] if m else None)
    return out


def _many_lines():
    """The directive lines past the first 512 of a flow kind count (the old limit), and lines past the limit stop the run
    instead of being left out. -> [statuses of the last line at 1 and at 601 lines, stopped at 8193 lines, note]"""
    src = os.path.join(HERE, "tests", "data", "c2f17", "cse.cpp")
    env = {x: v for x, v in os.environ.items() if x not in ("C2_BUILD", "C2FORCE", "C2FORCE_MORE")}

    def run(*more):
        r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2force.py"), "--c2", "17.00-x86", src, "--func", "cs"] +
                    list(more) + ["--", "/nologo", "/O2"], capture_output=True, text=True, cwd=HERE, env=env)
        return r.stdout + r.stderr
    sites = run("--force", "flowlog:")
    m = _re.search(r"flow (\S+) cse (\S+) call 0   \(combined", sites)
    if not m:
        return "no cse site: " + sites[-300:]
    out = []
    for n in (0, 600, 8192):
        p = os.path.join(_tf.mkdtemp(prefix="c2f17_"), "d")
        open(p, "w").write("".join("cse %s L999#%d off\n" % (m[1], k + 1) for k in range(n)) + "cse %s %s off\n" % (m[1], m[2]))
        o = run("--directives", p)
        last = _re.search(r"^  (\w+) +cse \S+ %s off" % _re.escape(m[2]), o, _re.M)
        out.append(last[1] if last else "1 directive line(s) dropped" in o)
    return out


def _batch_logs():
    """Offline: which files of a batch log are taken: not one whose c2 failed, faulted or did not end, nor any after it."""
    import importlib
    _sys.path.insert(0, os.path.join(HERE, "tools"))
    try:
        bl = importlib.import_module("c2force17").batch_logs
    finally:
        _sys.path.pop(0)

    def f(n, rc="0", more="", end=True):
        return "# file %d a.cpp\nx%d\n%s# end seq 0\n" % (n, n, more) + ("# file %d end rc %s\n" % (n, rc) if end else "")
    out = []
    for t in (f(2) + f(1), f(2) + f(1, "1") + f(3), f(2) + f(1, more="# exception c0000005 at 1\n") + f(3),
              f(2) + f(1, end=False), f(2) + f(2) + f(3), f(0) + f(1), ""):
        done, bad, seen, at = bl("# batch hook 3 reset 9\n" + t)
        out.append([sorted(done), sorted(bad), sorted(seen), at])
    return out


def _many():
    """tests/data/c2f17/many.py on every x86 row: a batch against single compiles."""
    k = os.path.join(_tf.mkdtemp(prefix="c2f17_"), "rows.json")
    with open(k, "w") as f:
        _json.dump([[t[0], t[1], t[2], t[4]] for t in _F17 if t[5] in (0, 86)], f)
    env = {x: v for x, v in os.environ.items() if x not in ("C2_BUILD", "C2FORCE", "C2FORCE_MORE")}
    r = _sp.run([_sys.executable, os.path.join(HERE, "tests", "data", "c2f17", "many.py"), k], capture_output=True, text=True,
                cwd=HERE, env=dict(env, C2_BUILD="17.00-x86"))
    m = _re.search(r"^MANY (.*)$", r.stdout, _re.M)
    return _json.loads(m[1]) if m else {"differ": "no result: " + (r.stdout + r.stderr)[-1500:]}


def c2force17_tests():
    need = [os.path.join(HERE, "work", "toolchain", "c2-17.00.61030-%s-trace" % x) for x in ("x86", "x64")]
    if not all(os.path.isdir(x) for x in need):
        skip("c2force17", "the traced 17.00 toolchains are not set up (c2build.py setup --c2 17.00-x86 / 17.00)")
        return
    n, own, tried, missed = _shrink_hookchk()
    check("c2force17 hookchk shrinkwrap points (17.00 x86): the table's pass, and each moved to the next or the previous "
          "instruction is reported (%d points)" % n, (own, tried, missed), ([], 2 * n, 0))
    check("c2force17 17.00-x86 speed ncolor=off: in3's load folded into its 3 compares and the constants still `mov`, both "
          "for size under `speed off`; ncolor= refused on x64", _ncolor_fold(),
          ["0 3 2 0", "3 0 2 0", "0 3 2 0", "3 0 0 2", True])
    check("c2force17 17.00-x86: a cse line behind 600 others is applied, one line past 8,192 stops the run; flowlog says "
          "that `cse .. call 0` was combined", _many_lines(), ["applied", "applied", True])
    check("c2force17 17.00-x86 frame align: with `pad` one `add esp` after two cdecl calls, with `pad+callee` one after "
          "each", _pops(), [[24], [12, 12]])
    entry, leave = ["push ecx", "push esi", "push edi", "push 5"], ["call ?pick", "pop edi", "pop esi", "pop ecx"]
    check("c2force17 17.00-x86 frame align: `pad` puts the unused slot above the locals, `pad+untrained` below them; "
          "`conv dead=31` is refused with c2's own limit", _untrained(),
          [(["16"], [-16, -8]), (["20"], [-20, -12]), (["20"], [-16, -8]), True])
    check("c2force17 17.00-x86 conv align: a call among another call's arguments gets `push ecx` / `pop ecx` around it, and "
          "no register more is saved", _nest(), [entry + ["call ?g"] + leave,
                                                 entry + ["push ecx", "call ?g", "pop ecx"] + leave])
    jobs = [(c, t) for c, b in (("17.00-x86", 86), ("17.00", 64)) for t in _F17 if t[5] in (0, b)]
    with _cf.ThreadPoolExecutor(int(os.environ.get("C2F17_JOBS", "4"))) as ex:
        for (c, t), (got, n, same) in zip(jobs, ex.map(_f17, jobs)):
            moves = t[6] if len(t) > 6 else True
            check("c2force17 %s %s %s: %s, code %s, same output" % (c, t[1], " ".join(t[2]), t[3],
                                                                  "changed" if moves else "unchanged"),
                  (got, n > 0, same), (t[3], moves, True))
    check("c2force17 several files in one process, the log: a file whose c2 failed, faulted or did not end is at fault, "
          "and nothing after it is taken", _batch_logs(),
          [[[1, 2], [], [1, 2], None], [[2], [1], [1, 2, 3], None], [[2], [1], [1, 2, 3], None], [[2], [1], [1, 2], 1],
           [[], [2], [2, 3], None], [[1], [], [0, 1], None], [[], [], [], None]])
    m = _many()
    ks = {x.split(":")[0] for t in _F17 if t[5] in (0, 86) for x in t[2]}
    ks = (ks - {"sswap"}) | {"slot", "blocks"}
    check("c2force17 17.00-x86 several files in one process: objects, relocations and logs as one by one, in two orders, "
          "every kind a batch takes (%s runs in %s processes)" % (m.get("runs"), m.get("processes")),
          (m["differ"], sorted(ks - set(m.get("kinds", []))), m.get("processes", 99) <= 40), ([], [], True))
    check("c2force17 17.00-x86 several files: one that does not compile in the middle fails alone",
          m.get("middle"), [True] * 6 + [None, True])
    check("c2force17 17.00-x86 several files: the process killed, each file compiled on its own", m.get("killed"), [True] * 6)
    check("c2force17 17.00-x86 several files: one keep directory for two jobs is refused", m.get("dirs"), "refused")
    check("c2trace.dll: no variable outside the sections reset for each file; an added one is reported", m.get("statics"),
          [[], ["forgotten", "late"]])


c2force17_tests()
