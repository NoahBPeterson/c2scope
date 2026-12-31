#!/usr/bin/env python3
"""tools/tsweep.py against saved answers: its listing readers and scores on stored listings, objects and originals, and
its command line on a few templates.

usage: uv run python tests/tsweep_saved.py [--record] [--no-cli] [-v]
       uv run python tests/tsweep_saved.py --make        compile the stored inputs again (then --record)

tests/data/tsweep_saved/saved.json.gz: {"readers": [{name, build, asm, obj, orig, funcs, answers}], "cli": [{name,
build, args, out, rc, orig}]}. The listings and objects are compiles of tests/data/*.c[pp] with path strings blanked;
the originals are the /O1 compile of the same source as `VA mnemonic operands`, and hand-written listing forms. The
readers part needs no compiler; the command line part compiles. --record writes the present answers: only after
reading what changed (-v prints the differences). Exit 1 on a difference."""
import base64, gzip, json, os, re, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAVED = os.path.join(HERE, "tests", "data", "tsweep_saved", "saved.json.gz")
BUILDS = ["14.00.50727.762", "13.10.3077", "15.00.30729.1", "17.00.61030-x64"]
SOURCES = ["tests/data/tsweep_saved/readers.cpp", "tests/data/bdiff.c", "tests/data/addend.c"]

# forms of an original no compile of ours writes: the offset form, comments, a header line, #table lines, a long pad
# (`jmp` over it), an SDK region marker, a listing that runs into the next function, a jump table left in the code
HAND = {
    "offsets": "FUN_00401000  (40 bytes)\n+0x0  push ebp\n+0x1  mov ebp, esp ; frame\n+0x3  jne +0x12\n+0x5  call 0x402000 ; -> _ext\n"
               "+0xa  jmp +0x12\n+0xc  lea ecx, [ecx]\n+0x12  pop ebp\n+0x13  ret\n",
    "tables": "#table 00401030 00401010 00401018\n#btable 00401038 0 1 1 0\n00401000: jmp dword ptr [eax*4 + 0x401030]\n"
              "00401010: mov eax, dword ptr [ecx + 8]\n00401018: ret\n",
    "pads": "401000 xor eax, eax\n401002 jmp 0x401010\n401004 lea esp, [esp]\n40100b jmp 0x401010\n40100d lea ecx, [ecx]\n"
            "401010 add eax, 1\n401013 mov edi, edi\n401015 jmp 0x401030\n401017 push edi\n401018 dec esp\n401027 nop\n401030 ret\n",
    "marker": "401000 jmp 0x401012\n401002 push edi\n401003 dec esp\n401004 and al, 0x20\n401012 ret\n",
    "overrun": "401000 mov eax, 1\n401005 ret\n401006 int3\n401007 push ebp\n401008 mov ebp, esp\n40100a ret\n",
    "overrun2": "401000 ret\n401001 push ebp\n401002 mov ebp,esp\n401004 ret\n",
    "intable": "401000 cmp eax, 3\n401003 ja 0x401020\n401005 jmp dword ptr [eax*4 + 0x401014]\n40100c mov eax, 1\n401011 ret\n"
               "401014 add byte ptr [eax], al\n401018 inc eax\n401020 xor eax, eax\n401022 ret\n",
    "text": "401000 test eax, edx\n401002 xchg dword ptr [_g], ecx\n401008 rep movsd dword ptr es:[edi], dword ptr [esi]\n"
            "40100a lock inc dword ptr [eax]\n40100d fcompi st(1)\n40100f imul eax, eax, 5\n401012 movsb byte ptr es:[edi], byte ptr [esi]\n"
            "401013 call dword ptr [0x402000]\n401019 mov eax, dword ptr [0x403004]\n40101e push 0x404000\n401023 mov ecx, -1\n",
}


def scrub(data):
    """Path strings of a listing or object replaced by x of the same length."""
    return re.sub(rb"(?<![A-Za-z0-9_])[A-Za-z]:\\[^\x00\r\n\"]*", lambda m: b"x" * len(m.group(0)), data)


def make():
    cases = []
    with tempfile.TemporaryDirectory(prefix="tsweep_saved_") as d:
        for build in BUILDS:
            for src in SOURCES:
                stem = os.path.splitext(os.path.basename(src))[0]
                got = {}
                for opt in ("/O2", "/O1"):
                    out = os.path.join(d, "%s%s%s" % (stem, build, opt[1:]))
                    os.makedirs(out)
                    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "msvc.py"), "cl", "/nologo", "/c", opt, "/EHsc",
                                        "/FAsc", "/Fa%s/u.asm" % out, "/Fo%s/u.obj" % out, os.path.join(HERE, src)],
                                       capture_output=True, text=True, env=dict(os.environ, C2_BUILD=build), cwd=HERE)
                    if not os.path.exists(out + "/u.asm"):
                        sys.exit("%s %s: %s" % (build, src, r.stdout + r.stderr))
                    got[opt] = out
                asm = scrub(open(got["/O2"] + "/u.asm", "rb").read())
                funcs = [f for f in re.findall(rb"(?m)^(\S+)[ \t]+PROC\b", asm)]
                funcs = [f.decode() for f in funcs if not re.search(rb"\$\d*$|^__ehhandler|^__unwindfunclet", f)]
                orig = subprocess.run([sys.executable, __file__, "--orig-of", build, got["/O1"] + "/u.asm"] + funcs,
                                      capture_output=True, text=True, check=True).stdout
                cases.append(dict(name="%s %s" % (build, stem), build=build, asm=asm.decode("latin-1"),
                                  obj=base64.b64encode(scrub(open(got["/O2"] + "/u.obj", "rb").read())).decode(),
                                  orig=json.loads(orig), funcs=funcs))
        for name, text in HAND.items():
            for build in BUILDS[:1] + BUILDS[-1:]:
                cases.append(dict(name="%s hand %s" % (build, name), build=build, asm=None, obj=None, orig={"": text}, funcs=[""]))
        cli = cli_cases(d)
    store(dict(readers=cases, cli=cli))


def orig_of(build, asm, funcs):
    """{func: its code as `VA mnemonic operands`} of a compile: the originals of the reader cases."""
    sys.path.insert(0, os.path.join(HERE, "tools"))
    import tsweep
    out = {}
    for f in funcs:
        try:
            lst = tsweep.listing_instrs(asm, f)
        except KeyError:
            continue
        out[f] = "".join("%08x %s %s\n" % (a + 0x401000, d[0], d[1]) for a, d in zip(lst.addrs, lst.decoded))
    print(json.dumps(out))


def compile_one(d, src):
    """The /FAsc listing of one of our sources."""
    stem = os.path.join(d, os.path.splitext(os.path.basename(src))[0])
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "msvc.py"), "cl", "/nologo", "/c", "/O2", "/TP", "/GS-",
                        "/FAsc", "/Fa%s.asm" % stem, "/Fo%s.obj" % stem, os.path.join(HERE, src)], capture_output=True, text=True, cwd=HERE)
    if not os.path.exists(stem + ".asm"):
        sys.exit(r.stdout)
    return stem + ".asm"


def cli_cases(d):
    """The command lines, each with the original's listing it needs (made here from our own compile)."""
    D = os.path.join("tests", "data", "tsweep_cols")
    asm = compile_one(d, os.path.join(D, "orig.cpp"))
    orig = json.loads(subprocess.run([sys.executable, __file__, "--orig-of", BUILDS[0], asm, "?tf@@YAHHHPAH@Z"],
                                     capture_output=True, text=True, check=True).stdout)["?tf@@YAHHHPAH@Z"]
    tail = ["--jobs", "2", "--", "/TP", "/GS-"]

    def case(name, tmpl, *args):
        return dict(name=name, build=BUILDS[0], args=[D + "/" + tmpl, "--func", "?tf@@", "--asm-vs", "ORIG"] + list(args) + tail,
                    orig=orig)
    rg = json.loads(subprocess.run([sys.executable, __file__, "--orig-of", BUILDS[0], compile_one(d, "tests/data/tsweep_saved/regs_orig.cpp"),
                                    "?tf@@YAHPAHHH@Z"], capture_output=True, text=True, check=True).stdout)["?tf@@YAHPAHHH@Z"]

    def regs(name, build, *args):
        return dict(name=name, build=build, args=["tests/data/tsweep_saved/regs.cpp", "--func", "?tf@@", "--asm-vs", "ORIG"]
                    + list(args) + tail, orig=rg)
    names = ("prio('s')", "reg('s')", "reg('p', 2)", "pops('s')", "prio('s', 1)", "prio('i', 3)", "prio('zz', 2)", "cur(1)", "sreg(2)",
             "rot(1)", "off(2)", "gone()", "sat(off(1))", "ins(4)", "dst(4)", "regdiff", "posdiff", "ninstr_orig", "rdiff")
    shows = [x for n in names for x in ("--show", n)]
    return [
        case("default table", "t.cpp"),
        case("grid hill.cpp", "hill.cpp", "--top", "60"),
        case("inplace metric", "hill.cpp", "--metric", "inplace"),
        regs("regs default", BUILDS[0]),
        regs("regs and scratch names", BUILDS[0], "--metric", "(hinge(prio('s'), 20), reg('i') != 'esi', bdiff)", *shows),
        regs("regs hill", BUILDS[0], "--search", "hill", "--metric", "(reg('s') != 'edi', prio('s'), bdiff)", "--seed", "5"),
        regs("regs trace only", BUILDS[0], "--metric", "0 - prio('s')", "--show", "reg('n')"),
        regs("regs 13.10", BUILDS[1], "--metric", "(prio('s'), bdiff)", "--show", "reg('s')", "--show", "sreg(1)"),
        regs("regs 15.00", BUILDS[2], "--metric", "(prio('s'), bdiff)", "--show", "reg('s')", "--show", "sreg(1)"),
        case("name errors", "t.cpp", "--metric", "prio('nothing')"),
        case("some names fail", "hill.cpp", "--metric", "(prio('r'), bdiff)", "--top", "4"),
        case("expression operators", "t.cpp", "--metric", "max(bdiff, 3) * 2 - min(1.5, rdiff) / 4 + abs(-frame) % 7 // 1",
             "--show", "'esi' in (ins(0) or "")", "--show", "'esp' in ins(0)", "--show", "not bdiff", "--show", "(ninstr if frame > 0x10 else -1, frame & 0x1f | 1 << 2)",
             "--show", "0 < frame <= 48 and 'yes' or None", "--show", "inf", "--show", "2 ** 10"),
        case("string metric", "t.cpp", "--metric", "(ins(0) or '', frame)", "--show", "dst(0) == 'esp'"),
        case("hill inplace", "hill.cpp", "--search", "hill", "--metric", "inplace"),
        case("hill default", "hill.cpp", "--search", "hill", "--seed", "3"),
        case("hill start trials", "hill.cpp", "--search", "hill", "--start", "0,2,0,2", "--trials", "7"),
        case("hill far seeds", "hill.cpp", "--search", "hill", "--metric", "(ninstr == 0, frame, bdiff)", "--seed", "11", "--start", "2,2,1,2"),
        dict(name="grid too big", build=BUILDS[0], args=[D + "/hill.cpp", "--func", "?tf@@", "--metric", "frame", "--asm-vs", "ORIG",
                                                         "--max", "10"] + tail, orig=orig),
        dict(name="no asm-vs", build=BUILDS[0], args=[D + "/t.cpp", "--func", "?tf@@"] + tail, orig=orig),
        case("does not compile", "bad.cpp"),
        dict(name="13.10 table", build=BUILDS[1], args=[D + "/t.cpp", "--func", "?tf@@", "--asm-vs", "ORIG"] + tail, orig=orig),
        dict(name="15.00 hill", build=BUILDS[2], args=[D + "/hill.cpp", "--func", "?tf@@", "--asm-vs", "ORIG", "--search", "hill"]
             + tail, orig=orig),
    ]


# ---------------------------------------------------------------- answers
def plain(x):
    if isinstance(x, dict):
        return {str(k): plain(v) for k, v in x.items()}
    if isinstance(x, (list, tuple)):
        return [plain(v) for v in x]
    if isinstance(x, (set, frozenset)):
        return sorted(plain(v) for v in x)
    return x


def instrs(x):
    """An Instrs as the tools see it."""
    g = lambda k: getattr(x, k, None)
    return plain(dict(rows=list(x), decoded=g("decoded"), addrs=g("addrs"), va0=g("va0"), relocs=bool(g("relocs")),
                      listing=bool(g("listing")), jt=g("jt") or {}, bt=g("bt") or {}, tabref=g("tabref") or {}, labels=g("labels") or {},
                      cold=g("cold"), dropped=g("dropped") is not None, symat=g("symat") or {}))


def scores(T, ours, orig):
    why = []
    rparts = T._rparts(ours, orig, why=why)
    b = T._bside(ours, getattr(orig, "va0", None))
    return plain(dict(bdiff=T.bdiff(ours, orig), bparts=T._bparts(ours, orig), rdiff=T.rdiff(ours, orig), rparts=rparts, why=why,
                      regdiff=T.regdiff(ours, orig), addends=T.addend_diffs(ours, orig),
                      range=T.address_range(ours, getattr(orig, "va0", None)), bside=[b[0], b[1], b[2]],
                      bkeys=T.bkeys(orig), rscore=T._rscore(T.bkeys(ours), T.bkeys(orig))))


def child(path, out):
    """The readers' answers of the cases in `path` (all of one build)."""
    sys.path.insert(0, os.path.join(HERE, "tools"))
    import tsweep as T
    res = {}
    with open(path) as fp:
        cases = json.load(fp)
    for c in cases:
        with tempfile.TemporaryDirectory(prefix="tsweep_saved_") as d:
            a = {}
            asm = None
            if c["asm"] is not None:
                asm = os.path.join(d, "u.asm")
                open(asm, "w", encoding="latin-1", newline="").write(c["asm"])
                open(os.path.join(d, "u.obj"), "wb").write(base64.b64decode(c["obj"]))
            for f in c["funcs"]:
                got = a[f] = {}
                orig = None
                if f in c["orig"]:
                    p = os.path.join(d, "o.s")
                    open(p, "w").write(c["orig"][f])
                    orig = T.orig_instrs(p)
                    got["orig"] = instrs(orig)
                    got["overrun"] = T.listing_overrun(orig)
                    got["cs_orig"] = plain(T.cs_text(orig))
                    got["orig_keys"] = plain([T._key(x) for x in orig])
                    got["canon"] = plain([T.canon_listing(*x) for x in orig])
                if asm:
                    ours = T.listing_instrs(asm, f)
                    got["ours"] = instrs(ours)
                    got["cs"] = plain(T.cs_text(ours))
                    got["cs_offsets"] = plain(T.listing_cs_offsets(asm, f))
                    got["offsets"] = plain(T.listing_offsets(asm, f))
                    got["keys"] = plain([T._key(x) for x in ours])
                    got["obj_relocs"] = plain(T._obj_relocs(asm, f))
                    if orig is not None:
                        got["scores"] = scores(T, ours, orig)
                        got["self"] = scores(T, ours, ours)
                elif orig is not None:
                    got["self"] = scores(T, orig, orig)
            res[c["name"]] = a
    with open(out, "w") as fp:
        json.dump(res, fp)


def reader_answers(cases):
    res = {}
    with tempfile.TemporaryDirectory(prefix="tsweep_saved_") as d:
        for build in sorted({c["build"] for c in cases}):
            p, o = os.path.join(d, build + ".in"), os.path.join(d, build + ".out")
            with open(p, "w") as fp:
                json.dump([{k: v for k, v in c.items() if k != "answers"} for c in cases if c["build"] == build], fp)
            r = subprocess.run([sys.executable, __file__, "--child", p, o], env=dict(os.environ, C2_BUILD=build), capture_output=True,
                               text=True)
            if r.returncode:
                sys.exit("tsweep_saved: the %s readers failed:\n%s" % (build, r.stderr[-3000:]))
            with open(o) as fp:
                res.update(json.load(fp))
    return res


def cli_answer(c):
    """(normalised stdout, the last stderr line without the progress, exit status) of one command line."""
    with tempfile.TemporaryDirectory(prefix="tsweep_saved_") as d:
        orig = os.path.join(d, "orig.s")
        open(orig, "w").write(c["orig"])
        args = [orig if a == "ORIG" else a for a in c["args"]]
        r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "tsweep.py")] + args, capture_output=True, text=True, cwd=HERE,
                           env=dict(os.environ, C2_BUILD=c["build"], PYTHONHASHSEED="0", C2SCOPE_NO_UPDATE_CHECK="1"))

    def norm(t):
        t = t.replace(orig, "ORIG").replace(HERE, "ROOT")
        t = re.sub(r"ROOT[/\\]work[/\\]tsweep[/\\][^/\\\s]+", "VDIR", t)
        return t
    err = [l for l in norm(r.stderr).splitlines() if l.strip() and not re.match(r"\s+\[", l) and not l.startswith("c2trace:")]
    out = norm(r.stdout)
    if c["name"] in ("does not compile",):
        err = err[:1]
    return out, ("\n".join(err) if r.returncode else ""), r.returncode


def portable(t):
    """A command line's text without what differs between machines: the variant directory's path and separators (the
    saved answers name compiler errors with Wine's Z: path) and the elapsed time."""
    t = re.sub(r"\\(v\d+)", r"/\1", t or "")
    t = re.sub(r"[A-Z]:\\[^\s(]*?\\work\\tsweep\\[^\\/\s]+(?=/v\d)", "VDIR", t)
    return re.sub(r"in [\d.]+ ?s;", "in Ts;", t)


def traced(build):
    """Whether this checkout has the build's traced toolchain."""
    d = "vs2005-trace" if build == BUILDS[0] else "c2-%s-trace" % build
    return os.path.isdir(os.path.join(HERE, "work", "toolchain", d))


def store(data):
    with open(SAVED, "wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as fp:
        fp.write(json.dumps(data, sort_keys=True).encode())


def differences(a, b, path=""):
    if isinstance(a, dict) and isinstance(b, dict):
        return [x for k in sorted(set(a) | set(b)) for x in differences(a.get(k), b.get(k), path + "/" + k)]
    if isinstance(a, list) and isinstance(b, list) and len(a) == len(b):
        return [x for i, (p, q) in enumerate(zip(a, b)) for x in differences(p, q, "%s/%d" % (path, i))]
    return [] if a == b else ["%s: %s -> %s" % (path, json.dumps(a)[:150], json.dumps(b)[:150])]


def main(argv):
    if argv[:1] == ["--orig-of"]:
        os.environ["C2_BUILD"] = argv[1]
        return orig_of(argv[1], argv[2], argv[3:])
    if argv[:1] == ["--child"]:
        return child(argv[1], argv[2])
    if argv[:1] == ["--make"]:
        return make()
    with gzip.open(SAVED, "rt") as fp:
        data = json.load(fp)
    record, verbose = "--record" in argv, "-v" in argv
    bad = 0
    got = reader_answers(data["readers"])
    ok = 0
    for c in data["readers"]:
        g = got[c["name"]]
        if c.get("answers") == g:
            ok += 1
        else:
            print("  DIFF readers %s" % c["name"])
            if verbose:
                print("\n".join(differences(c.get("answers"), g)[:30]))
        c["answers"] = g
    bad += len(data["readers"]) - ok
    print("tsweep_saved readers: %d of %d the same" % (ok, len(data["readers"])))
    if "--no-cli" not in argv:
        ok = 0
        # (a command line compiles: the builds set up here)
        run = [c for c in data["cli"] if traced(c["build"])]
        for c in run:
            g = list(cli_answer(c))
            g[:2] = [portable(t) for t in g[:2]]
            want = [portable(c.get("out")), portable(c.get("err")), c.get("rc")]
            if g == want:
                ok += 1
            else:
                print("  DIFF cli %s" % c["name"])
                if verbose:
                    import difflib
                    for a, b in zip(want[:2], g[:2]):
                        print("\n".join(list(difflib.unified_diff((a or "").splitlines(), b.splitlines(), "saved", "now", lineterm="", n=1))[:40]))
                    if want[2] != g[2]:
                        print("exit %s -> %s" % (want[2], g[2]))
            c["out"], c["err"], c["rc"] = g
        bad += len(run) - ok
        print("tsweep_saved cli: %d of %d the same" % (ok, len(run)))
    if record:
        store(data)
        return 0
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
