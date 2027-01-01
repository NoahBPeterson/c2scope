#!/usr/bin/env python3
"""The slot tools (crates/slots: tools/c2slots.py, tools/slotwant.py) against saved answers, no compile.

usage: uv run python tests/slots_saved.py [-v] [--dump DIR] [--record]

Inputs: tests/data/slots_rs/BUILD__NAME.{log,asm}.gz (kept trace logs and /FAsc listings of our own test sources,
slots hooks, nine builds), NAME.orig.s (our listing of the other source of a pair as "the original"), the snapshots of
tests/data/slots17/snap and the x64 originals of tests/data/slots17orig. Questions, per input:

  log      `c2scope slots log`: the report and every exported snapshot (parsed JSON)
  what     `slots what` with a set of edits made from each snapshot
  orig     `--orig ... --diff` and `--search`, `slots search`, `slots orig`
  ebpadj   on the kept snapshots
  slotwant `slotwant --replay`: the wants, the model's rows and the levers, without compiling

The answers were recorded from the Python code these replaced. --record writes tests/data/slots_rs/saved.json anew:
only after looking at what changed (--dump DIR writes every answer's full text to DIR)."""
import glob, gzip, hashlib, json, os, re, shutil, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(HERE, "tools"))
DATA = os.path.join(HERE, "tests", "data")
FIX = os.path.join(DATA, "slots_rs")
SAVED = os.path.join(FIX, "saved.json")
FUNC_OF = {"sw_init": "?f@@YAXH@Z"}
SW_SRC = {"sw_scope": "scope.cpp", "sw_size": "size.cpp", "sw_init": "init.cpp"}


def engine_run(args, env):
    import engine
    r = subprocess.run([engine.engine_exe()] + args, capture_output=True, text=True, env=env, cwd=HERE)
    return r.returncode, r.stdout, r.stderr


def edits_of(s):
    """A fixed set of what-if edits for a snapshot."""
    ids = sorted(int(i) for i in s["elems"])
    e = {i: s["elems"][str(i)] for i in ids}
    locs = [i for i in ids if not e[i]["param"]]
    out = []
    for i in locs[:3]:
        out += [["uses:#%d=%d" % (i, e[i]["uses"] + 2)], ["uses:#%d=%d^" % (i, e[i]["uses"] + 1)],
                ["size:#%d=%d" % (i, e[i]["size"] * 4)], ["pos:#%d=0" % i]]
    if len(locs) > 1:
        a, b = locs[0], locs[-1]
        out += [["conf+:#%d,#%d" % (a, b)], ["conf-:#%d,#%d" % (a, b)], ["conf+:#%d,#%d" % (a, b), "uses:#%d=9" % b]]
    for i in ids[:1]:
        out.append(["add:zz,200,3,conf=#%d" % i])
    out.append(["add:zz,4,1,0"])
    name = s.get("listing", {}).get(str(locs[0]), {}).get("lname") if locs else None
    if name:
        out.append(["uses:%s=7" % name])
    out.append(["uses:_nothing=1"])
    return out


class Run:
    def __init__(self, runner, work):
        self.runner, self.work, self.out = runner, work, {}

    def ask(self, key, args, build, clean=()):
        env = dict(os.environ, C2_BUILD=build)
        rc, out, _err = self.runner(args, env)
        swaps = [(self.work, "D"), (HERE, "R")] + list(clean)
        if os.sep != "/":                                                  # Windows: the same paths, its separator
            out = out.replace(os.sep, "/")
            swaps = [(a.replace(os.sep, "/"), b) for a, b in swaps]
        out = re.sub(r"(\.\./)+[^ )\n]*slots_saved_\w+", "D", out)          # a work directory named relative to the checkout
        for a, b in swaps:
            out = out.replace(a, b)
        self.out[key] = "exit %d\n%s" % (rc, out)
        return rc

    def snapshot_answers(self, tag, path, build):
        with open(path) as f:
            s = json.load(f)
        self.out["snap " + tag] = json.dumps(s, sort_keys=True, indent=1)
        self.ask("what %s" % tag, ["slots", "what", path, "uses:#0=1"], build)
        for eds in edits_of(s):
            self.ask("what %s %s" % (tag, " ".join(eds)), ["slots", "what", path] + eds, build)

    def case(self, stem):
        build, name = stem.split("__", 1)
        d = os.path.join(self.work, stem)
        os.makedirs(d, exist_ok=True)
        paths = {}
        for ext in ("log", "asm"):
            paths[ext] = os.path.join(d, "%s.%s" % (name, ext))
            with gzip.open(os.path.join(FIX, "%s.%s.gz" % (stem, ext))) as f, open(paths[ext], "wb") as g:
                g.write(f.read())
        log, asm = paths["log"], paths["asm"]
        export = os.path.join(d, "s.json")
        self.ask("log " + stem, ["slots", "log", log, "--asm", asm, "--all", "--export", export], build)
        snaps = sorted(glob.glob(os.path.join(d, "s*.json")))
        for p in snaps:
            self.snapshot_answers("%s %s" % (stem, os.path.basename(p)), p, build)
        orig = os.path.join(FIX, stem + ".orig.s")
        if os.path.exists(orig):
            self.ask("diff " + stem, ["slots", "log", log, "--asm", asm, "--func", FUNC_OF.get(name, "f"),
                                      "--orig", orig, "--diff", "--search"], build)
            self.ask("side " + stem, ["slots", "log", log, "--asm", asm, "--func", FUNC_OF.get(name, "f"), "--quiet",
                                      "--orig", orig], build)
            self.ask("orig " + stem, ["slots", "orig", "--orig", orig], build)
            for p in snaps[:1]:
                self.ask("search " + stem, ["slots", "search", p, "--asm", asm, "--orig", orig], build)
        if name in SW_SRC:
            src = os.path.join(DATA, "slotwant", SW_SRC[name])
            extra = ["/EHsc"] if name == "sw_init" else []
            base = ["slotwant", "--replay", log, asm, src, "--func", FUNC_OF.get(name, "f")]
            kd = os.path.join(d, "k")
            if os.path.exists(orig):
                self.ask("slotwant " + stem, base + ["--asm-vs", orig, "--no-verify", "--keep", kd, "--", "/O2"] + extra,
                         build)
                self.ask("slotwant-diag " + stem, base + ["--asm-vs", orig, "--diag", "--keep", kd, "--", "/O2"] + extra,
                         build)
                c2f = os.path.join(d, "w.c2force")
                self.ask("slotwant-c2force " + stem, base + ["--asm-vs", orig, "--no-verify", "--depth", "3", "--keep", kd,
                                                          "--emit-c2force", c2f, "--", "/O2"] + extra, build)
                if os.path.exists(c2f):
                    self.out["c2force-lines " + stem] = open(c2f).read()
            names = self.names(snaps)
            if len(names) > 1:
                a, b = names[0], names[1]
                self.ask("slotwant-want " + stem, base + ["--want", "with:%s,%s" % (a, b), "--want", "frame=64", "--want",
                                                          "apart:%s,%s" % (a, b), "--want", "at:%s=-8" % a, "--want",
                                                          "ncol:64=1", "--no-verify", "--keep", kd, "--", "/O2"] + extra,
                         build)

    def names(self, snaps):
        for p in snaps:
            with open(p) as f:
                s = json.load(f)
            names = ["#%s" % i for i in sorted(s["elems"], key=int) if not s["elems"][i]["param"]]
            if len(names) > 1:
                return names
        return []

    def kept(self):
        snaps = sorted(glob.glob(os.path.join(DATA, "slots17", "snap", "*.json")))
        self.ask("ebpadj slots17", ["slots", "ebpadj"] + snaps, "17.00")
        for p in snaps:
            self.snapshot_answers("slots17 " + os.path.basename(p), p, "17.00")
        for p in sorted(glob.glob(os.path.join(DATA, "slots17orig", "*.json"))):
            n = os.path.basename(p)[:-5]
            base = os.path.join(DATA, "slots17orig", n)
            self.ask("search17 " + n, ["slots", "search", p, "--asm", base + ".lst", "--orig", base + ".s"], "17.00")
            self.ask("orig17 " + n, ["slots", "orig", "--orig", base + ".s"], "17.00")


def answers(runner):
    """{question: full answer text}."""
    with tempfile.TemporaryDirectory(prefix="slots_saved_") as work:
        work = os.path.realpath(work)
        stems = sorted(os.path.basename(p)[:-7] for p in glob.glob(os.path.join(FIX, "*.log.gz")))
        runs = [Run(runner, work) for _ in range(len(stems) + 1)]
        with ThreadPoolExecutor(3) as ex:
            list(ex.map(lambda x: x[0].case(x[1]), zip(runs, stems)))
        runs[-1].kept()
        out = {}
        for r in runs:
            out.update(r.out)
        return out


def digest(t):
    return hashlib.sha256(t.encode()).hexdigest()[:16]


def main(runner=engine_run):
    got = answers(runner)
    if "--dump" in sys.argv:
        d = sys.argv[sys.argv.index("--dump") + 1]
        os.makedirs(d, exist_ok=True)
        for k, v in got.items():
            with open(os.path.join(d, re.sub(r"[^A-Za-z0-9_.#=+-]+", "_", k)[:150] + "." + digest(k)[:4]), "w") as f:
                f.write(k + "\n" + v)
    now = {k: digest(v) for k, v in got.items()}
    if "--record" in sys.argv:
        with open(SAVED, "w") as f:
            json.dump(now, f, indent=0, sort_keys=True)
        print("slots_saved: %d answers recorded" % len(now))
        return 0
    with open(SAVED) as f:
        saved = json.load(f)
    bad = sorted(k for k in set(now) | set(saved) if now.get(k) != saved.get(k))
    for k in bad[:40] if "-v" not in sys.argv else bad:
        print("DIFFERS  %s%s" % (k, "  (new question)" if k not in saved else "  (not asked)" if k not in now else ""))
        if "-v" in sys.argv and k in got:
            print(got[k][:3000])
    print("slots_saved: %d of %d the same" % (len(set(now) | set(saved)) - len(bad), len(set(now) | set(saved))))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
