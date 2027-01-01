#!/usr/bin/env python3
"""`c2trace.py il | merges | loopheads` on saved trace logs against saved answers (tests/data/il_saved), no compile.

usage: uv run python tests/il_saved.py [--record] [--dump DIR] [-v]

tests/data/il_saved/BUILD__CASE.json.gz holds what a traced compile of our own test sources gave (il.cpp there,
tests/data/tailmerge.c, loopheads.cpp): the hooks, the log and, for loopheads, the listing. Each command of `commands()`
runs on it with c2trace.run_trace replaced by the saved compile; so do the readers other tools import (c2il.parse,
c2merges.parse). answers.json holds one digest per answer (exit code and output). --record writes it anew: only after
looking at what changed (--dump DIR writes every answer as text, to diff two versions).
Prints `il_saved: N of N the same`; exit 1 on a difference."""
import contextlib, glob, gzip, hashlib, io, json, os, re, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(HERE, "tools"))
DATA = os.path.join(HERE, "tests", "data", "il_saved")
SAVED = os.path.join(DATA, "answers.json")


def pick(log, keep):
    """The log with the events of the hooks `keep` alone (each with its IL lines), numbered as in that list."""
    num, out, on = {k: i for i, k in enumerate(keep)}, [], True
    for ln in log.splitlines():
        if ln[:2] in ("E ", "X "):
            f = ln.split(" ", 4)
            on = int(f[3]) in num
            if on:
                out.append(" ".join(f[:3] + [str(num[int(f[3])])] + f[4:]))
        elif on or not ln.startswith("T "):
            out.append(ln)
    return "\n".join(out) + "\n"


class Saved:
    """One saved case in the place of c2trace.run_trace."""

    def __init__(self, path):
        with gzip.open(path, "rt", encoding="utf-8") as f:
            self.d = json.load(f)
        self.case, self.runs, self.n = self.d["case"], self.d["runs"], 0
        self.img = self.image() if "image" in self.d else None

    def image(self):
        class Img:
            pass
        i = Img()
        i.base = self.d["image"]["base"]
        i.rows = [dict(va=v, size=n, symbol=s, flags=f) for v, n, s, f in self.d["image"]["rows"]]
        i.by_va = {r["va"]: r for r in i.rows}
        i.starts = sorted(i.by_va)
        return i

    def run_trace(self, src, texts, cl, keep=None, **_):
        r = next((x for x in self.runs if (x["ilraw"] or "") == (os.environ.get("C2TRACE_ILRAW") or "")), self.runs[0])
        self.n += 1
        have = [t.split("=", 1)[0] for t in r["texts"]]
        idx = [have.index(t.split("=", 1)[0]) for t in texts]
        log = r["log"] if idx == list(range(len(have))) else pick(r["log"], idx)
        if keep:
            os.makedirs(keep, exist_ok=True)
            stem = os.path.join(keep, os.path.splitext(os.path.basename(src))[0])
            for p, t in ((os.path.join(keep, "c2trace.log"), log), (stem + ".asm", r["asm"])):
                if t is not None:
                    with open(p, "w") as f:
                        f.write(t)
        return self.img, [dict(name=r["hooks"][k], va=0) for k in idx], r["rc"], r["out"], log


def originals(asm, d):
    """{name: path} of the "originals" loopheads compares with: another function of the same listing, and the
    function's own code without its pads (the later addresses moved back)."""
    import tsweep
    out = {}
    for name, func, nopad in (("off", "lh_off", False), ("pad", "lh_pad", True), ("call", "lh_call", True)):
        lst, rows, shift = tsweep.listing_instrs(asm, func), [], 0
        for k, (o, x) in enumerate(zip(lst.addrs, lst.decoded)):
            if x[0] == "npad" and nopad:
                shift += lst.addrs[k + 1] - o
                continue
            rows.append("%08x %s %s\n" % (o - shift, x[0], x[1]))
        out[name] = os.path.join(d, name + ".s")
        with open(out[name], "w") as f:
            f.writelines(rows)
    return out


def norm_event(r):
    """What icount.py reads of a merge event: the tuples it is about, its answer, the events inside it."""
    n = 2 if r["kind"] in ("dotail", "match", "dohead") else 1
    return [r["kind"], r["args"][:n], r["ret"], [norm_event(x) for x in r["sub"]]]


def commands(c, d):
    """[(name, function -> its output)] for one case."""
    import c2il, c2merges, c2loops
    T = os.path.join(HERE, "tests", "data")
    if c.case.startswith("il_"):
        fn = "?eh@" if c.case == "il_eh" else "?sw@"
        at = [t.split("=", 1)[0] for t in c.runs[0]["texts"]]
        src = os.path.join(DATA, "il.cpp")

        def il(*o, at=at):
            return lambda: c2il.main([src, "--func", fn] + (["--at", ",".join(at)] if at else []) + list(o))
        out = [("", il()), ("count", il("--count", r"\bOPASSIGN|\bmov ")), ("grep", il("--grep", "cc=|fconst|call|CALL|^C ")),
               ("diff", il("--diff", ",".join(at), at=None)), ("diff --addr", il("--diff", ",".join(at[1:3]), "--addr", at=None)),
               ("parse", lambda: print(json.dumps([list(x) for x in c2il.parse(
                   c.runs[0]["log"], [dict(name=h) for h in c.runs[0]["hooks"]], fn)])))]
        if len(c.runs) > 1 and c.runs[1]["ilraw"] == "3":
            out.append(("leafkind", il("--leafkind")))
        if c.case == "il_symtab":
            out = [("symtab", il("--symtab")), ("symraw leafkind", il("--symraw", "--leafkind"))]
        if c.case == "il_funcraw":
            out = [("funcraw", il("--funcraw"))]
        return out
    if c.case == "merges":
        src = os.path.join(T, "tailmerge.c")
        out = [("pairs all", lambda: c2merges.main([src, "--func", "", "--pairs", "--all"]))]
        for f in ("c1", "c2", "c3", "r1", "r2"):
            out.append((f, lambda f=f: c2merges.main([src, "--func", f])))
        out.append(("off", lambda: c2merges.main([src, "--func", "c2", "--pairs", "--off", "2c,31,3c,40,5a,60"])))
        out.append(("parse", lambda: print(json.dumps([[g["name"], [norm_event(r) for r in g["ev"]]] for g in c2merges.parse(
            c.runs[0]["log"], [dict(name=h) for h in c.runs[0]["hooks"]])]))))
        return out
    src = os.path.join(T, "loopheads.cpp")
    asm = os.path.join(d, "loopheads.asm")
    with open(asm, "w") as f:
        f.write(c.runs[0]["asm"])
    o = originals(asm, d)

    def lh(*a):
        return lambda: c2loops.main([src] + list(a))

    def search(sub, *a):                    # the report, then each variant's source
        rc = c2loops.main([src, "--search", "--jobs", "1", "--keep", os.path.join(d, sub)] + list(a))
        for p in sorted(glob.glob(os.path.join(d, sub, "v*", "*.cpp"))):
            with open(p) as f:
                print(p, f.read())
        return rc
    with open(src) as f:
        n = next(k for k, l in enumerate(f, 1) if l.startswith("void lh_call"))
    return [("", lh()), ("all", lh("--all")), ("orig off", lh("--func", "lh_pad", "--orig", o["off"])),
            ("orig pad", lh("--func", "lh_pad", "--orig", o["pad"])), ("orig call", lh("--func", "lh_call", "--orig", o["call"])),
            ("search helper", lambda: search("s", "--func", "lh_call", "--orig", o["call"])),
            ("search loop", lambda: search("t", "--func", "lh_x87", "--line", str(n - 3)))]


def build_answers(paths, dump=None):
    """{case and command: digest} of one build's cases (C2_BUILD is set)."""
    import c2trace, image
    out = {}
    for p in paths:
        c = Saved(p)
        name = os.path.basename(p)[:-len(".json.gz")]
        c2trace.run_trace = c.run_trace
        if c.img is not None:
            image.Image = c2trace.Image = lambda _n, i=c.img: i
        with tempfile.TemporaryDirectory(prefix="il_saved_") as d:
            for cmd, fn in commands(c, d):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    try:
                        rc = fn()
                    except SystemExit as e:
                        rc = e.code
                text = "exit %s\n%s" % (rc, re.sub(r"(?:/|[A-Za-z]:\\)[^\s:]*il_saved_\w+[/\\]?", lambda m: "D" + "/" * (m.group()[-1] in "/\\"),
                                                      buf.getvalue()).replace(HERE + os.sep, ""))
                if os.sep != "/" and name.endswith("__loops"):      # these print paths, and no other backslash
                    text = text.replace(os.sep, "/")
                text = "\n".join(x.rstrip() for x in text.splitlines()) + "\n"
                key = (name + " " + cmd).strip()
                out[key] = hashlib.sha256(text.encode()).hexdigest()[:16]
                if dump:
                    with open(os.path.join(dump, key.replace(" ", "_") + ".txt"), "w") as f:
                        f.write(text)
    return out


def main():
    dump = sys.argv[sys.argv.index("--dump") + 1] if "--dump" in sys.argv else None
    if "--build" in sys.argv:
        print(json.dumps(build_answers(sys.argv[sys.argv.index("--build") + 1:], os.environ.get("IL_SAVED_DUMP"))))
        return 0
    if dump:
        os.makedirs(dump, exist_ok=True)
    cases = {}
    for p in sorted(glob.glob(os.path.join(DATA, "*.json.gz"))):
        cases.setdefault(os.path.basename(p).split("__")[0], []).append(p)
    got, left, todo, run = {}, [], list(cases.items()), []
    while todo or run:
        while todo and len(run) < 3:
            b, ps = todo.pop(0)
            env = dict(os.environ, C2_BUILD=b, C2SCOPE_NO_UPDATE_CHECK="1", **({"IL_SAVED_DUMP": os.path.abspath(dump)} if dump else {}))
            env.pop("C2TRACE_FUNC", None)
            fo, fe = tempfile.TemporaryFile("w+"), tempfile.TemporaryFile("w+")
            run.append((b, fo, fe, subprocess.Popen([sys.executable, os.path.abspath(__file__), "--build"] + ps, stdout=fo, stderr=fe, env=env)))
        b, fo, fe, pr = run.pop(0)
        pr.wait()
        fo.seek(0), fe.seek(0)
        if pr.returncode:
            left.append("%s (%s)" % (b, (fe.read().strip().splitlines() or ["exit %d" % pr.returncode])[-1][:200]))
        else:
            got.update(json.loads(fo.read().splitlines()[-1]))
    if "--record" in sys.argv:
        if left:
            sys.exit("not recorded: no answer for " + "; ".join(left))
        with open(SAVED, "w") as f:
            json.dump(got, f, indent=0, sort_keys=True)
        print("recorded %d answers" % len(got))
        return 0
    with open(SAVED) as f:
        want = json.load(f)
    bad = sorted(k for k in set(want) | set(got) if want.get(k) != got.get(k))
    for k in bad:
        print("  DIFF %s: saved %s, now %s" % (k, want.get(k), got.get(k)))
    for b in left:
        print("  no answer: " + b)
    print("il_saved: %d of %d the same" % (len(set(want) | set(got)) - len(bad), len(set(want) | set(got))))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
