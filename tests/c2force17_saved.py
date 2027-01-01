#!/usr/bin/env python3
"""c2force on cl 17.00 (`c2force.py --c2 17.00-x86 | 17.00`, crates/force17) against saved answers: exit code, output and
--json record of every row of tests/probes/c2force17.py and of the lists, sswap, --run, --asm-vs and bad command lines
below. Compiles tests/data/c2f17 with the traced compilers (or takes the compiles from the cache).

usage: uv run python tests/c2force17_saved.py [--record] [-v] [SUBSTRING ..]

tests/data/c2force17_saved.json.gz holds the answers in full; addresses are numbered in order of appearance. --record
writes it anew: only after looking at what changed. Prints `c2force17_saved: N of N the same`; exit 1 on a difference."""
import ast, concurrent.futures, difflib, gzip, json, os, re, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(HERE, "tests", "data", "c2f17")
SAVED = os.path.join(HERE, "tests", "data", "c2force17_saved.json.gz")
X86, X64 = "17.00-x86", "17.00"
# (compiler, source, options, cl flags) beside the probe's rows; ORIG: a listing of the forced build, written here
MORE = [
    (X86, "cyc.c", "--func cyc5 --force names:", ""), (X64, "cyc.c", "--func cyc5 --force names:", ""),
    (X86, "cyc.c", "--func cyc5 --force numbers:", ""), (X64, "cyc.c", "--func cyc5 --force numbers:", ""),
    (X86, "cn.c", "--func useh --force numbers:", ""), (X64, "cn.c", "--func useh --force numbers:", ""),
    (X86, "cn.c", "--func useh --force numbers: --force names: --line DOTcounts_._entry=1000_fill", ""),
    (X86, "k.c", "--func pick --force names: --force numbers:", ""), (X86, "k.c", "--func pick --force names:", "/Od"),
    (X86, "p.c", "--func classify --force numbers: --force order:0:1<3 --force order:77:1<3 --force order:0:1<999", ""),
    (X86, "p.c", "--func classify --force numbers: --force layout:0,99 --force reg:zork=esi", ""),
    (X86, "p.c", "--func classify --force flowlog: --force blocks: --force inlinelog: --force countslog: --force ncollog:", ""),
    (X64, "p.c", "--func classify --force flowlog: --force blocks: --force countsmap: --force ncollog:", ""),
    (X86, "p.c", "--func classify --force layout:0,2,4,6,7,3/1,5 --run -", ""),
    (X86, "p.c", "--func classify --force layout:0,2,4,6,7,3/1,5 --asm-vs ORIG --write-directives OUT", ""),
    (X86, "p.c", "--func classify --force speed:off --asm-vs ORIG", ""),
    (X86, "p.c", "--func nosuch --force blocks:", ""), (X86, "p.c", "--func classify", ""),
    (X86, "p.c", "--func classify --force wat:1", ""), (X86, "p.c", "--func classify --force scratch:t1=eax", ""),
    (X86, "p.c", "--func classify --force order:1", ""), (X86, "p.c", "--func classify --force speed:fast", ""),
    (X86, "p.c", "--func classify --line wat_.", ""), (X64, "p.c", "--func classify --line shrinkwrap_._off", ""),
    (X86, "p.c", "--func classify --force sswap:zork=x", ""), (X86, "p.c", "--func classify --force blocks:", "/DNO=%%"),
    (X86, "p.c", "--func classify --force reg:zork=esi --force corder:a<b --force cjoin:a=b --force csplit:a", ""),
    (X86, "p.c", "--func classify --directives FILE", ""), (X64, "p.c", "--func classify --directives FILE", ""),
    (X86, "p.c", "--func classify", "/NOSUCHFLAG /Fo"), (X86, "bad.c", "--func f --force blocks:", ""),
]


def probe_rows():
    tree = ast.parse(open(os.path.join(HERE, "tests", "probes", "c2force17.py")).read())
    node = next(n.value for n in tree.body if isinstance(n, ast.Assign) and n.targets[0].id == "_F17")
    return eval(compile(ast.Expression(node), "_F17", "eval"), {"__builtins__": {"str": str, "range": range}})


def runs():
    """[(name, compiler, source, options, flags)]"""
    out = []
    for r in probe_rows():
        for c, bits in ((X86, 86), (X64, 64)):
            if r[5] in (0, bits):
                out.append((c, r[0], ["--func", r[1]] + [w for x in r[2] for w in ("--force", x)], r[4]))
    for c, src, opts, fl in MORE:
        o = opts.split()
        for k, w in enumerate(o):
            if k and o[k - 1] == "--line":
                o[k] = w.replace("DOT", "").replace("_", " ")
        out.append((c, src, o, fl))
    return [(" ".join([c, s] + o + ["--", f]),) + (c, s, o, f) for c, s, o, f in out]


def heap(x):
    """An answer's text with its addresses numbered anew (`gr 1419164`, `lab 1369350`: one of digits alone, which clean() leaves; a
    trained call's callee is a heap address in the DLL's record of a line)."""
    m = {}
    text = re.sub(r'"L[0-9a-f]{6,8}"', '"L*"', json.dumps(x, sort_keys=True))
    text = re.sub(r"\bD\\+(?=[\w.])", "D/", text)   # (cl's own messages under Wine: `D\bad.c(1)`)
    return re.sub(r"(?<=\bgr )[0-9a-f]{5,8}\b|(?<=\blab )[0-9a-f]{5,8}\b|\bA\d+\b", lambda a: m.setdefault(a[0], "A%d" % len(m)), text)


def clean(text, d):
    m = {}
    if os.name == "nt":                             # (Windows: backslashes, doubled in JSON, and a short or a long name)
        for base in (d, os.path.realpath(d)):
            text = text.replace(base.replace("\\", "\\\\"), "D").replace(base, "D")
        text = re.sub(r"\bD(?:\\+[\w.]+)+", lambda x: re.sub(r"\\+", "/", x[0]), text)
    text = text.replace("Z:\\private" + d.replace("/", "\\"), "D").replace("/private" + d, "D").replace(d, "D").replace("Z:" + d.replace("/", "\\"), "D").replace(HERE, "ROOT").replace(
        HERE.replace("/", "\\"), "ROOT")
    text = re.sub(r"tests[/\\]data[/\\]c2f17", "DATA", text)
    return re.sub(r"(?<=\bl)[0-9a-f]{6,8}\b|\b(?!\d{6,8}\b)[0-9a-f]{6,8}\b|\b0[0-9]{7}\b", lambda x: m.setdefault(x[0], "A%d" % len(m)), text)


def answer(run):
    _name, c, src, opts, flags = run
    env = {k: v for k, v in os.environ.items() if k not in ("C2_BUILD", "C2FORCE", "C2FORCE_MORE", "C2FEED")}
    env["C2TRACE_REMOTE"] = env.get("C2TRACE_REMOTE", "0")
    with tempfile.TemporaryDirectory(prefix="c2f17_saved_") as d:
        path = os.path.join(DATA, src)
        if src == "bad.c":
            path = os.path.join(d, src)
            open(path, "w").write("int f( {\n")
        opts = list(opts)
        orig = os.path.join(d, "orig.txt")
        tool = [sys.executable, os.path.join(HERE, "tools", "c2force.py"), "--c2", c, path]
        fl = ["--", "/nologo", "/GS-"] + (flags or "/O2").split()

        def go(o, keep):
            return subprocess.run(tool + o + ["--keep", os.path.join(d, keep), "--json", os.path.join(d, "r.json")] + fl,
                                  capture_output=True, text=True, env=env, cwd=HERE, stdin=subprocess.DEVNULL)
        if "ORIG" in opts:                          # the forced code of the layout line, as an original's listing
            k = opts.index("ORIG")
            opts[k] = orig
            go(["--func", "classify", "--force", "layout:0,2,4,6,7,3/1,5"], "o")
            sys.path.insert(0, os.path.join(HERE, "tools"))
            import c2force17
            rows = [x for n, x in c2force17.functions(os.path.join(d, "o", "forced", "p.obj")).items() if "classify" in n][0]
            open(orig, "w").writelines("+0x%04x  %s\n" % (o, t.partition("  ;")[0]) for o, t in rows)
        opts = [os.path.join(d, x) if x in ("OUT", "FILE") else x for x in opts]
        open(os.path.join(d, "FILE"), "w").write("# head\nlayout _classify 0,2,4,6,7,3/1,5   # why\n\nlayout classify 0,2,4,6,7,3/1,5\nspill _classify zork#2\n")
        p = go(opts, "k")
        rec = json.load(open(os.path.join(d, "r.json"))) if os.path.exists(os.path.join(d, "r.json")) else None
        if rec:
            rec["error"] = bool(rec.get("error"))       # (its wording is free)
            for x in [rec] + rec.pop("rounds", []):
                for k in ("seconds", "compiles", "cached"):
                    x.pop(k, None)
        wrote = open(os.path.join(d, "OUT")).read() if os.path.exists(os.path.join(d, "OUT")) else None
        forced = os.path.join(d, "k", "forced", "c2force.txt")
        return dict(rc=p.returncode, out=clean(p.stdout, d).splitlines(), err=clean(p.stderr, d).splitlines(),
                    json=json.loads(clean(json.dumps(rec, sort_keys=True), d)), wrote=wrote,
                    file=open(forced).read() if os.path.exists(forced) else None)


def main():
    words = [x for x in sys.argv[1:] if not x.startswith("-")]
    todo = [r for r in runs() if all(w in r[0] for w in words)]
    with concurrent.futures.ThreadPoolExecutor(int(os.environ.get("C2F17_JOBS", "3"))) as ex:
        got = dict(zip([r[0] for r in todo], ex.map(answer, todo)))
    if "--record" in sys.argv:
        if words:                                   # these answers anew, the others kept
            got = dict(json.loads(gzip.open(SAVED).read()), **got)
        with gzip.GzipFile(SAVED, "wb", mtime=0) as f:
            f.write(json.dumps(got, sort_keys=True, indent=0).encode())
        print("c2force17_saved: %d answers recorded" % len(got))
        return 0
    want = json.loads(gzip.open(SAVED).read())
    bad = nolib = 0
    for k in sorted(got):
        if "--run" in k and any("LNK1104" in x and "LIBCMT" in x.upper() for x in got[k]["out"] + got[k]["err"]):
            print("NOT COMPARED %s: this machine has no LIBCMT.lib to link the program with" % k)
            nolib += 1
            continue
        w = dict(want.get(k) or {})
        g = dict(got[k])
        same = all(heap(w.get(x)) == heap(g[x]) for x in ("rc", "out", "json", "wrote", "file"))      # (stderr: wording only)
        bad += not same
        if not same:
            print("DIFFERENT %s" % k)
            for x in g:
                if w.get(x) != g[x]:
                    a, b = (v if isinstance(v, list) else json.dumps(v, indent=1, sort_keys=True).splitlines() for v in (w.get(x), g[x]))
                    print("  %s" % x)
                    print("\n".join("    " + ln for ln in list(difflib.unified_diff(a, b, lineterm="", n=0))[2:40 if "-v" in sys.argv else 8]))
    print("c2force17_saved: %d of %d the same%s" % (len(got) - bad - nolib, len(got), ", %d not compared" % nolib if nolib else ""))
    return int(bad > 0)


if __name__ == "__main__":
    sys.exit(main())
