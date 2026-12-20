# NColor on cl 17.00 x86 (17.00.61030-x86; docs/c2/ncolor.md 15): c2ncol's export on the x86 compiler and ncolsim's
# model with the x86 machine tables. Offline: tests/data/ncol_x86 (`c2ncol.py --c2 17.00-x86 --export --il` of
# tests/data/ncol/c1.c, c2.cpp, fp.cpp, sum.c at /O2) replayed and simulated; the x86 order walk on made-up inputs;
# the register numbering. zlib 1.2.1 (work/port1700/corpus_x86, when present): the measured numbers. Live, when the
# traced x86 toolchain is set up: one export of c1.c read back, and the x64 tables restored after an x86 load.
import contextlib as _ctx, glob as _glob, io as _io, subprocess as _sp, sys as _sys, tempfile as _tf
_sys.path.insert(0, os.path.join(HERE, "tools"))
import ncolsim as _N


def _counts(cmd, paths):
    b = _io.StringIO()
    fns = _N.load(paths)
    _N.WALK = _N.WALK_FULL
    with _ctx.redirect_stdout(b):
        {"replay": _N.cmd_replay, "sim": _N.cmd_sim}[cmd](fns, 0)
    out = [ln.split(":")[1].split("single")[0].strip() for ln in b.getvalue().splitlines() if ln.startswith(cmd)]
    _N.set_arch("x64")
    _N.WALK = ()
    return out


def ncol17x86_offline_tests():
    fx = sorted(_glob.glob(os.path.join(HERE, "tests", "data", "ncol_x86", "*.json.gz")))
    check("ncol17x86: x86 register numbers read as the x64 ones (eax, al, ax, ymm0, xmm0, fxmm0l, fxmm0s)",
          [_N.x86_num(n) for n in (1, 17, 9, 85, 101, 189, 197)], [1, 49, 33, 112, 144, 320, 336])
    fns = _N.load(fx)
    check("ncol17x86: an x86 export switches the tables (order eax ecx edx ebx ebp esi edi, callee-saved ebx ebp esi "
          "edi, one anti set {ebp})", (_N.INT_ORDER, sorted(_N.SAVED), _N.ANTI),
          (["rax", "rcx", "rdx", "rbx", "rbp", "rsi", "rdi"], ["rbp", "rbx", "rdi", "rsi"], {0: ("rbp",)}))
    st = fns[0]["state"]
    check("ncol17x86: availability keyed by the x64 masters (rax..rdi) and the xmm banks", sorted(int(k) for k in st["avail"]),
          list(range(1, 9)) + list(range(320, 328)) + list(range(336, 344)))
    check("ncol17x86: the x86 C decoration dropped from local names (`_s$1` -> `s$1`)",
          [c["name"] for c in fns[0]["cands"]][:3], ["t143", "t144", "s$1"])
    n = sum(1 for f in fns for c in f["cands"] if _N.prio(c, f["state"]) is not None and _N.prio(c, f["state"]) ==
            (c["prio"] - (1 << 32) if c["prio"] & 0x80000000 else c["prio"]))
    check("ncol17x86: NColor priorities of the fixtures as traced (the x64 formula)", n, 228)
    _N.set_arch("x64")
    check("ncol17x86: order walk = traced register, fixtures (int, xmm)", _counts("replay", fx), ["90 of 90", "108 of 111"])
    check("ncol17x86: the whole run from the traced start, fixtures", _counts("sim", fx), ["198 of 201"])
    # the walk on made-up availability: ebx / ebp only when nothing else covers; a byte candidate takes bl in order
    _N.set_arch("x86")
    av = {_N.NUM[r]: [(0, 100)] for r in ("rbx", "rbp", "rsi")}
    w = lambda av, **k: _N.order_walk(dict(av), [(10, 20)], **k)    # noqa: E731
    got = (w(av), w({k: v for k, v in av.items() if k != _N.NUM["rsi"]}), w(av, use={"rbx", "rbp"}),
           w(av, use={"rbx", "rbp"}, byte=True), w({**av, _N.NUM["rax"]: [(0, 100)]}, prefwin={1: [(15, 30)]}))
    check("ncol17x86: x86 walk: esi before ebx / ebp; ebx last resort; bl in order; a scratch register in a window "
          "is fallback B, taken before the ebx fallback", got, ("rsi", "rbx", "rbx", "rbx", "rsi"))
    _N.set_arch("x64")
    zl = sorted(_glob.glob(os.path.join(HERE, "work", "port1700", "corpus_x86", "*.json")))
    if len(zl) < 12:
        skip("ncol17x86: zlib 1.2.1", "work/port1700/corpus_x86 not exported (docs/c2/ncolor.md 15)")
    else:
        check("ncol17x86: zlib 1.2.1 /O2 x86, order walk = traced register (int, single region)", _counts("replay", zl)[:1],
              ["2069 of 2132"])
        check("ncol17x86: zlib 1.2.1 /O2 x86, the whole run from the traced start", _counts("sim", zl), ["2102 of 2132"])
    x64 = sorted(_glob.glob(os.path.join(HERE, "tests", "data", "ncol", "*.json")))
    _N.load(fx)
    check("ncol17x86: loading an x64 export after an x86 one restores the x64 tables (fixtures replay as with "
          "WALK_FULL, docs/c2/ncolor.md 4.9)", _counts("replay", x64), ["130 of 131", "160 of 160"])


def ncol17x86_live_tests():
    if not os.path.isdir(os.path.join(HERE, "work", "toolchain", "c2-17.00.61030-x86-trace")):
        skip("ncol17x86 live", "the traced 17.00 x86 toolchain is not set up (c2build.py setup --c2 17.00-x86)")
        return
    out = os.path.join(_tf.mkdtemp(), "c1.json")
    r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2ncol.py"), "--c2", "17.00-x86",
                 os.path.join(HERE, "tests", "data", "ncol", "c1.c"), "--export", out, "--il", "--", "/O2"],
                capture_output=True, text=True, cwd=HERE)
    fns = _N.load([out]) if r.returncode == 0 and os.path.exists(out) else []
    got = [(c["name"], c["regions"][0]["reg"]) for c in fns[0]["cands"]] if fns else (r.returncode, r.stderr[-300:])
    check("ncol17x86 live: c2ncol --c2 17.00-x86 --export of c1.c: candidates and registers",
          got, [("t143", "eax"), ("t144", "eax"), ("s$1", "ecx"), ("k$1", "esi"), ("n$1", "edi"), ("t146", "esi")])
    check("ncol17x86 live: the export's state has the x86 lists (8 + 16 availability lists, one anti set)",
          (len(fns[0]["state"]["avail"]), len(fns[0]["state"]["anti"])) if fns else None, (24, 1))
    w = _sp.run([_sys.executable, os.path.join(HERE, "tools", "ncolsim.py"), "whatif", out, "--func", "f",
                 "prio:k$1=700"], capture_output=True, text=True, cwd=HERE)
    check("ncol17x86 live: ncolsim whatif on the x86 export, in x86 register names",
          [ln.split()[0] + " " + ln.split()[-1] for ln in w.stdout.splitlines() if ln.strip()][:3],
          ["t143 eax", "t144 eax", "s$1 ecx"])
    _N.set_arch("x64")


ncol17x86_offline_tests()
ncol17x86_live_tests()
