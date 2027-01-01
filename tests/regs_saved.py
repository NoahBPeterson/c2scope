#!/usr/bin/env python3
"""The register reports (c2trace.py regs, scratch, regmap) against saved answers, no compile.

usage: uv run python tests/regs_saved.py [--record] [--dump DIR] [-v] [CASE ..]
       uv run python tests/regs_saved.py --make BUILD [BUILD ..]     (compiles: writes the cases of these builds anew)

tests/data/regs_saved/BUILD.json.gz holds the cases: the trace log of one compile of a file of tests/data, its listing,
and the listing it is compared with (the same source at other options). Each case runs the tools' own main() with the
compile replaced by the stored log, and the functions other tools import; saved.json.gz holds one digest per answer:
the exit status, stdout, every file written (JSON files by value) and every record. `hooks BUILD`: the hook lists.
--record writes the digests anew, only after looking at what changed (--dump DIR writes the answers as text).
Prints `regs_saved: N of N the same`; exit 1 on a difference."""
import collections, contextlib, glob, gzip, hashlib, json, os, re, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(HERE, "tools"))
D = os.path.join(HERE, "tests", "data", "regs_saved")
SAVED = os.path.join(D, "saved.json.gz")
SSE = ["/arch:SSE2"]
# build: [(kind, source, --func, cl options, options of the compile it is compared with)]
CASES = {
    "14.00": [("regs", "fpclasses.c", "", SSE, None), ("pieces", "splitnum.c", "_f4", [], None), ("regs", "immcand.c", "", [], None),
              ("regs", "regmissing.c", "", ["/O2"], None),
              ("scratch", "eh_helpers.cpp", "?eA@@", ["/TP", "/MT", "/GS", "/EHsc", "/Gy"], None),
              ("scratch", "scratch_gf.cpp", "?g_d@@YANNNNNNNN@Z", ["/O2"], None), ("scratch", "scratchphase.c", "big", [], ["/O1"]),
              ("regmap", "fpclasses.c", "_f", SSE, ["/arch:SSE2", "/O2", "/Oy-"]), ("regmap", "scratchphase.c", "big", [], ["/O1"]),
              ("regmap", "twoaddr.c", "addsum", [], ["/O1"])],
    "13.10.3077": [("regs", "fpcheck.c", "", [], None), ("regs", "immcand.c", "", [], None),
                   ("scratch", "riscify.c", "pick2", [], None), ("scratch", "scratchphase.c", "big", [], ["/O1"]),
                   ("regmap", "scratchphase.c", "big", [], ["/O1"]), ("regmap", "riscify.c", "pick2", [], ["/O1"])],
    "13.10.3052": [("regs", "tieorder.c", "", [], None), ("scratch", "riscify2.c", "", [], None), ("regmap", "twoaddr.c", "addsum", [], ["/O1"])],
    "15.00.30729.1": [("regs", "x87stack.cpp", "", [], None), ("regs", "tieorder.c", "", [], None), ("pieces", "splitnum.c", "_f4", [], None),
                      ("scratch", "scratch_gf.cpp", "?g_d@@YANNNNNNNN@Z", ["/O2"], None),
                      ("regmap", "fpclasses.c", "_f", SSE, ["/arch:SSE2", "/O2", "/Oy-"])],
    "13.00.9466": [("regs", "fpcheck.c", "", [], None), ("scratch", "scratchphase.c", "big", [], ["/O1"]),
                   ("regmap", "twoaddr.c", "addsum", [], ["/O1"])],
    "13.00.9044": [("regs", "immcand.c", "", [], None), ("regs", "fpcheck.c", "", [], None), ("scratch", "scratchphase.c", "big", [], ["/O1"]),
                   ("regmap", "twoaddr.c", "addsum", [], ["/O1"])],
    "12.00.8966": [("regs", "tieorder.c", "", [], None), ("regs", "immcand.c", "", [], None), ("scratch", "scratchphase.c", "big", [], None)],
    "14.00.6251-xbox360": [("regs", "x360_float.cpp", "", ["/O2"], None), ("regs", "x360_vec.cpp", "", ["/O2"], None)],
    "15.00.8153-xbox360": [("regs", "x360_ops.cpp", "", ["/O2"], None), ("regs", "x360_vec.cpp", "", ["/O2"], None)],
}
HOOK_BUILDS = sorted(CASES) + ["17.00.61030-x64", "17.00.61030-x86", "19.38.33145-x64"]


def plain(x):
    """JSON-able form with one order: sets sorted, dict keys as text."""
    if isinstance(x, dict):
        return {repr(k) if isinstance(k, tuple) else str(k): plain(v) for k, v in x.items()}
    if isinstance(x, (set, frozenset)):
        return sorted((plain(v) for v in x), key=repr)
    return [plain(v) for v in x] if isinstance(x, (list, tuple)) else x


def text_of(x):
    return x if isinstance(x, str) else json.dumps(plain(x), sort_keys=True, indent=1)


def digest(x):
    return hashlib.sha256(text_of(x).encode()).hexdigest()[:16]


def no_paths(t):
    return re.sub(r"(?i)\b[a-z]:\\[^\s\"]*\\|/(?:Users|home|private|tmp|var)/[^\s\"]*/", "", t)


def make(build):
    import c2regs, c2scratch, c2trace
    out = []
    for kind, src, func, cl, other in CASES[build]:
        hooks = c2regs.HOOKS
        if kind == "pieces":
            hooks = list(hooks) + [c2regs.PIECE_HOOK] + c2regs.PIECE_COST_HOOKS
            hooks[7] += "=" + c2regs.PIECE_HOOK.partition("=")[2]
        elif kind in ("scratch", "regmap"):
            hooks = (c2scratch.HOOKS_X if kind == "scratch" else c2scratch.HOOKS) + c2scratch._color_hooks() + \
                [h for _, h in c2scratch.origin_hooks()]
        c = dict(name="%s %s %s" % (kind, src, func), kind=kind, src=src, func=func, stem=os.path.splitext(src)[0])
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(HERE, "tests", "data", src)
            _, _, rc, so, log = c2trace.run_trace(path, hooks, cl, keep=os.path.join(d, "a"), quiet=True, func=func or False)
            if rc:
                sys.exit("%s %s: %s" % (build, c["name"], so[-400:]))
            c["log"] = no_paths(log)
            if kind in ("scratch", "regmap"):
                c["asm"] = no_paths(open(os.path.join(d, "a", c["stem"] + ".asm"), errors="replace").read())
            if other is not None:
                _, _, rc, so, _ = c2trace.run_trace(path, c2scratch.HOOKS[:1], other, keep=os.path.join(d, "b"), quiet=True)
                c["other"] = no_paths(open(os.path.join(d, "b", c["stem"] + ".asm"), errors="replace").read())
        out.append(c)
        print(build, c["name"], len(c["log"]))
    os.makedirs(D, exist_ok=True)
    with open(os.path.join(D, build + ".json.gz"), "wb") as fp:
        fp.write(gzip.compress(json.dumps(out).encode(), mtime=0))


def run_main(mod, argv, c, d):
    """[exit status, stdout, {file: value}] of mod.main(argv) with the compile replaced by case c's log."""
    import c2trace
    ex = os.path.join(d, "x")
    os.makedirs(ex)

    def run_trace(src, hooks, cl, keep=None, **kw):
        if keep:
            os.makedirs(keep, exist_ok=True)
            open(os.path.join(keep, "c2trace.log"), "w").write(c["log"])
            if c.get("asm"):
                open(os.path.join(keep, c["stem"] + ".asm"), "w").write(c["asm"])
        return None, None, 0, "", c["log"]
    old, c2trace.run_trace = c2trace.run_trace, run_trace
    sys.stdout.flush()
    keep1 = os.dup(1)
    with open(os.path.join(d, "out"), "w+") as fo:
        os.dup2(fo.fileno(), 1)
        try:
            rc = mod.main([a.replace("@D", ex) for a in argv]) or 0
        except SystemExit as e:
            rc = e.code if isinstance(e.code, int) else 1 if e.code else 0
        finally:
            sys.stdout.flush()
            os.dup2(keep1, 1)
            os.close(keep1)
            c2trace.run_trace = old
        fo.seek(0)
        so = re.sub(r"\S*%s[/\\]" % re.escape(os.path.basename(d)), "D/", fo.read())
        so = re.sub(r"\S*[/\\](?=(?:regmap|scratch_phase)_)", "", so)
    files = {}
    for f in sorted(os.listdir(ex)):
        if f.endswith(".json"):
            files[f] = json.load(open(os.path.join(ex, f)))
    return rc, so, files


def case_answers(c):
    import c2regs, c2scratch, c2trace, regmap, tsweep
    fn = ["--func", c["func"]] if c["func"] else []
    X = c["src"]
    with tempfile.TemporaryDirectory(prefix="regs_saved_") as d:
        k = [0]

        def main(mod, *argv):
            k[0] += 1
            sub = os.path.join(d, "r%d" % k[0])
            os.makedirs(sub)
            rc, so, files = run_main(mod, list(argv), c, sub)
            return dict(rc=rc, out=so, files=files)
        asm = os.path.join(d, c["stem"] + ".asm")
        orig = os.path.join(d, "orig.s")
        if c.get("asm"):
            open(asm, "w").write(c["asm"])
        if c.get("other"):
            oa = os.path.join(d, "other.asm")
            open(oa, "w").write(c["other"])
            open(orig, "w").write("".join("%08x %s\n" % (o + 0x401000, t) for o, t in sorted(tsweep.listing_cs_offsets(oa, c["func"]).items())
                                          if not t.startswith(("DD", "DB", "npad"))))
        if c["kind"] in ("regs", "pieces"):
            os.environ["C2X87"] = "0"
            pc = ["--pieces", "--spilldumps"] if c["kind"] == "pieces" else []
            yield "report", main(c2regs, X, *fn, *pc)
            yield "why", main(c2regs, X, "--all-classes", "--why", "*", "--export", "@D/%s.json", *fn, *pc)
            yield "blocks", main(c2regs, X, "--block", "1", "--blocks", "1-6", *fn, *pc)
            yield "pass2", main(c2regs, X, "--block", "2", "--blocks", "1-4", "--pass", "2", *fn, *pc)
            r = main(c2regs, X, "--func", "no_such_function", "--export", "@D/a.json", *pc)
            yield "none", [r["rc"], r["files"]]
            if not pc:
                keep = ("name", "rows", "bborder", "ilb", "bbs", "pcls", "blkP", "blkbb", "byblock", "immof", "splitrm",
                        "passes", "dec", "base", "lines", "_fields")
                fs = c2regs.parse(c["log"], c["func"])
                rows = [[{q: r.get(q) for q in ("gr", "cls", "name", "kind", "prio", "ben", "refs", "dord", "id", "cands", "out", "pop",
                                                "npass", "imm", "choice")} for r in f["rows"]] for f in fs]
                yield "records", [dict({q: f.get(q) or None for q in keep if q not in ("rows", "lines", "splitrm")}, rows=rw,
                                       lines={b: sorted(s) for b, s in f["lines"].items()},
                                       fp=[[e.get(q) for q in ("t", "name", "gr")] for e in (f.get("fp") or {}).get("ev", [])])
                                  for f, rw in zip(fs, rows)]
                yield "missing", [[list(m) for m in c2regs.missing(f) or []] for f in fs]
                yield "export", [c2regs.export(f) for f in fs]
                yield "kname", [[c2regs.kname(r) for r in f["rows"]] for f in fs]
            return
        n = len(c2scratch.HOOKS_X if c["kind"] == "scratch" else c2scratch.HOOKS)
        roles = [r for r, _ in c2scratch.origin_hooks()]
        segs, final = c2scratch.parse_segments(c["log"], c["func"], cbase=n, obase=n + 3, oroles=roles)
        segs = [s for s in segs if s["picks"]] or segs[:1]
        pos = c2scratch.offsets(final)
        yield "final", [final, pos]
        body = max(segs, key=lambda s: len(s["picks"]))
        named = {"t%d" % p["tmp"] for p in body["picks"] if p["tmp"] is not None}
        rc = c2scratch.riscify_calls(body, pos, final)
        yield "riscify", rc
        yield "origins", c2scratch.origins(body, final, named, rc)
        yield "color", [s["color"] for s in segs]
        yield "picks", [[dict(n=p["n"], tmp=p["tmp"], cur=p["cur"], pref=p["pref"] or "", instr=p["instr"], text=p["text"], rot=p["rot"],
                              reg=p["reg"], how=c2scratch._how(p), op=list(c2scratch._instr(p))) for p in s["picks"]] for s in segs]
        if c["kind"] == "scratch":
            F = ["--func", c["func"]]
            yield "why", main(c2scratch, X, *F, "--why", "--color", "--export", "@D/s.json")
            yield "all", main(c2scratch, X, *F, "--why", "--all")
            r = main(c2scratch, X, "--func", "no_such_function", "--why")
            yield "none", [r["rc"], r["files"]]
            if c.get("other"):
                yield "orig_regs", c2scratch.orig_regs(body["picks"], pos, asm, c["func"], orig, final)
                yield "orig_regs alone", c2scratch.orig_regs(body["picks"], pos, asm, c["func"], orig)
                yield "phase", main(c2scratch, X, *F, "--phase", orig, "--export", "@D/s.json", "--top", "4")
                yield "phase block", main(c2scratch, X, *F, "--phase", orig, "--no-scan", "--by", "block", "--brief", "--export", "@D/s.json")
        else:
            F = ["--func", c["func"], "--asm-vs", orig, "--asm-func", c["func"]]
            yield "plain scratch", main(c2scratch, X, "--func", c["func"])
            yield "regmap", main(regmap, X, *F)
            yield "regmap all", main(regmap, X, *F, "--all")
            srcs, fin = regmap.sources(c["log"], c["func"], n)
            yield "sources", [srcs, fin]
            oi = tsweep.orig_instrs(orig)
            for sg in (False, True):
                have, votes, where, agree, order, notes = regmap.analyse(final, asm, c["func"], oi, sg)
                yield "analyse %d" % sg, [{k: dict(v) for k, v in have.items()}, {k: dict(v) for k, v in votes.items() if v},
                                         {k: v for k, v in where.items() if v}, {k: v for k, v in agree.items() if v},
                                         {k: v for k, v in order.items() if v}, dict(notes["addr"]), notes["swapped"]]
            yield "final_ops", regmap.final_ops(regmap.name_constants(final))


def hook_lists():
    import c2regs, c2scratch
    return [list(c2regs.HOOKS), c2regs.PIECE_HOOK, list(c2regs.PIECE_COST_HOOKS or []), list(c2scratch.HOOKS), list(c2scratch.HOOKS_X),
            c2scratch._color_hooks() if c2regs.HOOKS else [], c2scratch.origin_hooks()]


def child(build, want, dump):
    """One build's answers (C2_BUILD is set)."""
    out = {}
    ans = [("hooks " + build, hook_lists)]
    p = os.path.join(D, build + ".json.gz")
    for c in json.loads(gzip.open(p).read()) if os.path.exists(p) else []:
        ans.append(("%s: %s" % (build, c["name"]), lambda c=c: case_answers(c)))
    for name, f in ans:
        if want and not any(w in name for w in want):
            continue
        r = f()
        for sub, x in [("", r)] if isinstance(r, list) else ((" " + s, x) for s, x in r):
            for part, y in [("", x)] if not isinstance(x, dict) or "out" not in x else \
                    [(" rc", x["rc"]), (" text", x["out"])] + [(" " + q, v) for q, v in x["files"].items()]:
                out[name + sub + part] = digest(y)
                if dump:
                    os.makedirs(dump, exist_ok=True)
                    with open(os.path.join(dump, re.sub(r"[^\w.@?]+", "_", name + sub + part)[:200]), "w") as fp:
                        fp.write(text_of(y))
    return out


def main():
    a = sys.argv[1:]
    if a[:1] == ["--make"]:
        for b in a[1:]:
            subprocess.run([sys.executable, os.path.abspath(__file__), "--make1", b], check=True, env=dict(os.environ, C2_BUILD=b, PYTHONHASHSEED="0"))
        return 0
    if a[:1] == ["--make1"]:
        return make(a[1])
    dump = None
    if "--dump" in a:
        k = a.index("--dump")
        dump = os.path.abspath(a[k + 1])
        del a[k:k + 2]
    want = [x for x in a if not x.startswith("-")]
    if a[:1] == ["--child"]:
        print(json.dumps(child(want[0], want[1:], dump)))
        return 0
    from concurrent.futures import ThreadPoolExecutor

    def one(b):
        r = subprocess.run([sys.executable, os.path.abspath(__file__), "--child", b] + want + (["--dump", dump] if dump else []),
                           capture_output=True, text=True, env=dict(os.environ, C2_BUILD=b, PYTHONHASHSEED="0"))
        if r.returncode:
            print("  %s: %s" % (b, r.stderr.strip()[-1500:]))
            return {}
        return json.loads(r.stdout.splitlines()[-1])
    got = {}
    with ThreadPoolExecutor(3) as ex:
        for g in ex.map(one, HOOK_BUILDS):
            got.update(g)
    if "--record" in a:
        with open(SAVED, "wb") as fp:
            fp.write(gzip.compress(json.dumps(got, indent=0, sort_keys=True).encode(), mtime=0))
        print("recorded %d answers" % len(got))
        return 0
    saved = json.loads(gzip.open(SAVED).read())
    keys = set(got) if want else set(got) | set(saved)
    bad = sorted(k for k in keys if got.get(k) != saved.get(k))
    for k in bad:
        print("  DIFF %s: saved %s, now %s" % (k, saved.get(k), got.get(k)))
    print("regs_saved: %d of %d the same" % (len(keys) - len(bad), len(keys)))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
