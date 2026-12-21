"""run_tests.py's runner: splits the file into independent units and runs them in parallel, one process each.

usage: uv run python tests/run_tests.py [-j N] [--only PAT ..] [--changed [REF]] [--serial] [--list] [--times N] [-v]

  -j N            units at once (default: half the cores; C2TEST_JOBS sets it). Many units start 2 or 3 compiles
                  of their own, so N above half the cores overloads the machine
  --only PAT ..   the units whose name contains one of PAT (`--only neartriage`, `--only probes/lift`)
  --changed [REF] the units that can reach a file changed since REF (default origin/main, uncommitted and untracked
                  files included), read off imports, tool names and data file names: best effort. A quick
                  look while editing, NOT the full suite: run that before a push
  --serial        every unit in one process, in file order (what this file did before 2026-12-21)
  --list          the units, their last times, and stop
  --times N       the N slowest units at the end (default 5)
  --no-wait       start although another suite runs on this machine (default: wait for it; one suite at a time)

A unit is one top-level `foo_tests()` call (or the `if` around it), one tests/probes/*.py file (one
of its `foo_tests()` calls when the file is nothing but such calls and definitions), or `inline`: the checks
written at the top level of run_tests.py, with the test functions that read their results. Every unit gets the file's
definitions, imports and constants and nothing else, so no unit can change C2_BUILD or a module for another one. Output is
printed in file order. A unit that crashes is one failure; the others still run. The last line is `N of M passed`.
"""
import argparse, ast, glob, json, os, re, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUN = os.path.join(HERE, "tests", "run_tests.py")
TIMES = os.path.join(HERE, "work", "test-times.json")
START = 'print("regression tests'                      # the first statement after the shared head of the file
ALWAYS = {"build_table_names_tests", "unittest_files_tests"}    # they read the whole tree: --changed keeps them
HUBS = ("c2trace", "c2build")
PURE = {"name", "get", "join", "compile", "startswith", "table", "dirname", "abspath"}   # calls a constant may make


# ---------------------------------------------------------------------------------------------------------------- split
def _text(src, n, cache={}):
    """The source lines of a top-level statement (ast.get_source_segment splits the whole file at every call)."""
    if id(src) not in cache:
        cache[id(src)] = (src, src.splitlines(True))
    return "".join(cache[id(src)][1][n.lineno - 1:n.end_lineno])


def _loads(n):
    return {x.id for x in ast.walk(n) if isinstance(x, ast.Name) and isinstance(x.ctx, ast.Load)}


def _stores(n):
    return {x.id for x in ast.walk(n) if isinstance(x, ast.Name) and isinstance(x.ctx, ast.Store)}


def _called_units(n):
    """The *_tests functions a top-level statement calls, or None when it does anything else than that (a skip()
    line, a print and the conditions around them are allowed)."""
    if isinstance(n, ast.Expr) and isinstance(n.value, ast.Call) and isinstance(n.value.func, ast.Name):
        f = n.value.func.id
        return [f] if f.endswith("_tests") else [] if f in ("skip", "print") else None
    if isinstance(n, ast.If):
        out = []
        for x in n.body + n.orelse:
            u = _called_units(x)
            if u is None:
                return None
            out += u
        return out
    return None


def _constant(n):
    """A module constant: an assignment whose value only builds paths, regexes or reads the build's name / table."""
    if not isinstance(n, ast.Assign) or not all(isinstance(t, ast.Name) for t in n.targets):
        return False
    for c in ast.walk(n.value):
        if isinstance(c, ast.Call) and not (isinstance(c.func, ast.Attribute) and c.func.attr in PURE):
            return False
    return True


def _probe_calls(path):
    """The `foo_tests()` calls of a probe file that is only definitions, imports, constants and two or more such calls
    (at its top level or under `if X64:`): each is a unit of its own. Any other file: [], one unit."""
    calls = []
    for n in ast.parse(open(path).read()).body:
        if isinstance(n, (ast.FunctionDef, ast.Import, ast.ImportFrom)) or _constant(n) or \
                (isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant)):
            continue
        u = _called_units(n)
        if not u or (isinstance(n, ast.If) and not (isinstance(n.test, ast.Name) and n.test.id == "X64" and not n.orelse)):
            return []
        calls += u
    return calls if len(calls) > 1 and len(set(calls)) == len(calls) else []


def _probe_code(path, only):
    """The probe file as code; only: without its other test calls."""
    t = ast.parse(open(path).read())
    if only:
        guard = "if X64: " if any(isinstance(n, ast.If) for n in t.body) else ""       # _probe_calls allows only that `if`
        t.body = [n for n in t.body if _called_units(n) is None] + ast.parse(guard + only + "()").body
    return compile(t, path, "exec")


def _is_path_insert(txt):
    return txt.startswith("sys.path.insert(")


class Split:
    """run_tests.py as base statements (every unit gets them) and units {name: [statements]}, in file order.
    keep(function name, statement text): the build's filter (None: all units, the inline checks and the probes)."""

    def __init__(self, src, keep=None, probes=()):
        self.src, self.base, self.units, self.defs = src, [], {}, {}
        body, started, stmts = ast.parse(src).body, False, []
        computed = set()                   # names some top-level statement computes: what reads one is no constant
        for n in body[next((i for i, x in enumerate(body) if (_text(src, x)).startswith(START)), 0):]:
            if not isinstance(n, (ast.FunctionDef, ast.ClassDef, ast.Import, ast.ImportFrom)) and \
                    (not _constant(n) or _loads(n.value) & computed):
                computed |= _stores(n)
        for n in body:
            txt = _text(src, n)
            if not started:
                if txt.startswith(START):
                    started = True
                elif "_SUITE_MAIN" not in txt:
                    self.base.append(n)
                    if isinstance(n, ast.FunctionDef):
                        self.defs[n.name] = n
                continue
            if isinstance(n, (ast.FunctionDef, ast.ClassDef)):
                self.defs[n.name] = n
                self.base.append(n)
            elif isinstance(n, (ast.Import, ast.ImportFrom)) or _is_path_insert(txt) or \
                    (_constant(n) and not (_loads(n.value) | _stores(n)) & computed):
                self.base.append(n)
            elif txt.startswith(('print("%d of %d passed"', "sys.exit(0 if all(results)", "probe_modules()")):
                pass
            else:
                stmts.append((n, txt, _called_units(n)))
        made = set()                       # names the inline checks compute: a unit that reads one runs with them
        for n, txt, u in stmts:
            if u is None:
                made |= _stores(n)
        made -= set().union(*[_stores(b) for b in self.base if not isinstance(b, (ast.FunctionDef, ast.ClassDef))])
        inline = []
        for n, txt, u in stmts:
            if keep is not None:
                if u and keep(u, txt):
                    self._add(u, n)
            elif u is None or any(self.reads(f) & made for f in u):
                if not inline:
                    self.units["inline"] = inline
                inline.append(n)
            else:
                self._add(u, n)
        for p in probes:
            name = "probes/" + os.path.basename(p)
            calls = _probe_calls(p)
            for f in calls:
                self.units[name + ":" + f] = (p, f)
            if not calls:
                self.units[name] = (p, None)

    def _add(self, u, n):
        name = u[0] if u else "line%d" % n.lineno
        while name in self.units:
            name += "'"
        self.units[name] = [n]

    def closure(self, names):
        """The functions of the file reachable from names."""
        seen, todo = set(), [x for x in names if x in self.defs]
        while todo:
            f = todo.pop()
            if f not in seen:
                seen.add(f)
                todo += [x for x in _loads(self.defs[f]) if x in self.defs and x not in seen]
        return seen

    def reads(self, f):
        """Global names the function and its helpers read (locals and parameters left out)."""
        out = set()
        for g in self.closure([f]):
            d = self.defs[g]
            out |= _loads(d) - _stores(d) - {a.arg for a in ast.walk(d) if isinstance(a, ast.arg)}
        return out

    def text(self, unit):
        """The source a unit runs: its statements (or probe file) and every function it reaches."""
        u = self.units[unit]
        if isinstance(u, tuple):
            own = open(u[0]).read()
            names = _loads(ast.parse(own))
        else:
            own = "\n".join(_text(self.src, n) for n in u)
            names = set().union(*[_loads(n) for n in u])
        return own + "\n" + "\n".join(_text(self.src, self.defs[f]) for f in sorted(self.closure(names)))


# -------------------------------------------------------------------------------------------------------- one unit's run
def run_units(sp, names, g, report):
    """Child: run the units in this process with run_tests.py's globals g; write {unit: [passed, total, seconds]}."""
    import traceback
    g = dict(g, __name__="__suite__")
    sys.argv = [RUN] + (["-v"] if g["VERBOSE"] else [])       # tools imported by a test read sys.argv
    exec(compile(ast.Module(body=sp.base, type_ignores=[]), RUN, "exec"), g)
    out = {}
    for name in names:
        t0, n0, u = time.time(), len(g["results"]), sp.units[name]
        try:
            if isinstance(u, tuple):
                why = g["lacking"]("probe:" + os.path.basename(u[0]))
                if why:
                    g["skip"](name, why)
                else:
                    exec(_probe_code(*u), dict(g, __file__=u[0]))
            else:
                exec(compile(ast.Module(body=u, type_ignores=[]), RUN, "exec"), g)
        except BaseException as e:                     # SystemExit too: a tool's sys.exit must not end the suite
            if isinstance(e, KeyboardInterrupt):
                raise
            traceback.print_exc(file=sys.stdout)
            g["check"]("%s: runs to its end" % name, "%s: %s" % (type(e).__name__, str(e)[:200]), "no exception")
        res = g["results"][n0:]
        out[name] = [sum(res), len(res), round(time.time() - t0, 1)]
    json.dump(out, open(report, "w"))


# ------------------------------------------------------------------------------------------------------------ --changed
def _module_files(path, words=frozenset(), cache={}):
    """Files under tools/ a tool reaches: its imports and the "name.py" strings it runs, transitively. HUBS name
    most other tools (c2trace.py one per subcommand): from them only the modules whose name (c2slots: slots) is one of
    words, the words of the unit's text, are followed."""
    hubs = {_tool_index()[h] for h in HUBS}
    todo, seen = [path], set()
    while todo:
        p = todo.pop()
        if p in seen or not os.path.isfile(p):
            continue
        seen.add(p)
        if p not in cache:
            cache[p] = _refs(open(p, encoding="utf-8", errors="replace").read())
        todo += [q for q in cache[p] if p not in hubs or _stem(q) in words or os.path.basename(q)[:-3] in words]
    return seen


def _stem(path):
    n = os.path.basename(path)[:-3]
    return n[2:] if n.startswith("c2") else n


def _tool_index(cache={}):
    if not cache:
        for d in ("tools", "tools/x360"):
            for p in glob.glob(os.path.join(HERE, d, "*.py")):
                cache.setdefault(os.path.basename(p)[:-3], p)
    return cache


def _refs(src):
    idx, out = _tool_index(), set()
    try:
        t = ast.parse(src)
    except SyntaxError:
        return []
    for n in ast.walk(t):
        if isinstance(n, ast.Import):
            out |= {a.name.split(".")[0] for a in n.names}
        elif isinstance(n, ast.ImportFrom) and n.module:
            out.add(n.module.split(".")[0])
        elif isinstance(n, ast.Constant) and isinstance(n.value, str) and len(n.value) < 4000:
            out |= set(re.findall(r"(?:^|[\s/\"'(])(\w+)\.py\b", n.value) if "import" in n.value or len(n.value) < 60 else [])
            out |= set(re.findall(r"\bimport (\w+)", n.value))
    return [idx[x] for x in out if x in idx]


def changed_units(sp, ref):
    git = lambda *a: subprocess.run(["git"] + list(a), cwd=HERE, capture_output=True, text=True)
    base = git("merge-base", ref, "HEAD").stdout.strip()
    if not base:
        sys.exit("run_tests --changed: no common commit with %s" % ref)
    files = set(git("diff", "--name-only", base).stdout.split("\n") + git("ls-files", "-o", "--exclude-standard").stdout.split("\n"))
    files.discard("")
    code = {f for f in files if not f.endswith(".md")}
    every = [f for f in sorted(code) if f.startswith(("tools/c2builds/", "tools/c2rs/")) or f in ("pyproject.toml", "uv.lock", "setup.py")]
    if every:
        return list(sp.units), files, "%s reaches every unit" % every[0]
    old = Split(git("show", base + ":tests/run_tests.py").stdout or "", None, [])
    out = []
    for u in sp.units:
        txt = sp.text(u)
        words = set(re.findall(r"\w+", txt))
        roots = _refs(txt) + [_tool_index()["c2trace"]]
        own = {os.path.relpath(p, HERE).replace(os.sep, "/") for r in roots for p in _module_files(r, words)}
        data = {f for f in code if f.startswith("tests/data/") and any(part in txt for part in (os.path.basename(f), f.split("/")[2]))}
        same = u in old.units and old.text(u) == txt if not u.startswith("probes/") else "tests/" + u.split(":")[0] not in code
        if u in ALWAYS or not same or data or own & code:
            out.append(u)
    return out, files, None


# ------------------------------------------------------------------------------------------------------------- parallel
def suite_lock(wait):
    """One suite at a time on this machine (all checkouts): an flock on a file in the temp directory."""
    try:
        import fcntl
    except ImportError:
        return None
    f = open(os.path.join(tempfile.gettempdir(), "c2scope-suite.lock"), "a+")
    try:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        if not wait:
            return f
        f.seek(0)
        print("waiting for another suite on this machine (%s); --no-wait to start anyway" % (f.read().strip() or "?"), flush=True)
        fcntl.flock(f, fcntl.LOCK_EX)
    f.seek(0); f.truncate(); f.write("pid %d in %s" % (os.getpid(), HERE)); f.flush()
    return f


def load_times():
    try:
        return json.load(open(TIMES))
    except (OSError, ValueError):
        return {}


def parallel(sp, names, jobs, build, verbose, ntimes, full):
    times = load_times()
    known = times.get(build, {})
    d = tempfile.mkdtemp(prefix="c2suite_")
    order = sorted(names, key=lambda u: -known.get(u, 30))              # the longest first; an unknown one early
    running, done, shown, t0 = {}, {}, 0, time.time()

    def start(u):
        k = names.index(u)
        out, rep = os.path.join(d, "%03d.txt" % k), os.path.join(d, "%03d.json" % k)
        cmd = [sys.executable, RUN, "--unit", u, "--report", rep] + (["-v"] if verbose else [])
        running[u] = (subprocess.Popen(cmd, cwd=HERE, stdout=open(out, "w"), stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL),
                      out, rep)
    try:
        while order or running:
            while order and len(running) < jobs:
                start(order.pop(0))
            time.sleep(0.05)
            for u, (p, out, rep) in list(running.items()):
                if p.poll() is None:
                    continue
                del running[u]
                txt = open(out, errors="replace").read()
                if os.path.isfile(rep):
                    r = json.load(open(rep))[u]
                else:                                       # the process died (a crash before the report)
                    txt += "  %-58s FAIL  (exit %s)\n" % (u + ": runs to its end", p.returncode)
                    r = [0, 1, 0.0]
                done[u] = (r, txt)
            while shown < len(names) and names[shown] in done:
                sys.stdout.write(done[names[shown]][1]); sys.stdout.flush()
                shown += 1
    finally:
        for p, _, _ in running.values():
            p.terminate()
    known.update({u: r[2] for u, (r, _) in done.items()})
    times[build] = known
    try:
        os.makedirs(os.path.dirname(TIMES), exist_ok=True)
        json.dump(times, open(TIMES, "w"), indent=0, sort_keys=True)
    except OSError:
        pass
    ok, n = sum(r[0] for r, _ in done.values()), sum(r[1] for r, _ in done.values())
    spent = sum(r[2] for r, _ in done.values())
    if ntimes:
        slow = sorted(done, key=lambda u: -done[u][0][2])[:ntimes]
        print("slowest: " + ", ".join("%s %.0f s" % (u, done[u][0][2]) for u in slow))
    print("%d units, %d at once: %.0f s (%.0f s of unit time)" % (len(names), jobs, time.time() - t0, spent))
    bad = [ln for u in names for ln in done[u][1].splitlines() if re.search(r"\sFAIL(\s|$)", ln)]
    if bad:
        print("failed:")
        print("\n".join(ln[:240] for ln in bad))
    print("%d of %d passed%s" % (ok, n, "" if full else " (a part of the suite)"))
    return 0 if ok == n else 1


def main(g, keep, what, x64=False):
    """run_tests.py's entry point. g: its globals after the shared head; keep: the build's unit filter or None."""
    ap = argparse.ArgumentParser(prog="run_tests.py", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-j", "--jobs", type=int, default=int(os.environ.get("C2TEST_JOBS") or 0) or max(1, (os.cpu_count() or 2) // 2))
    ap.add_argument("--only", nargs="+", default=[])
    ap.add_argument("--changed", nargs="?", const="origin/main")
    ap.add_argument("--serial", action="store_true")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--times", type=int, default=5)
    ap.add_argument("--no-wait", action="store_true")
    ap.add_argument("-v", dest="verbose", action="store_true")
    ap.add_argument("--unit", nargs="+", help=argparse.SUPPRESS)
    ap.add_argument("--report", help=argparse.SUPPRESS)
    a = ap.parse_args()
    src = open(RUN).read()
    probes = sorted(glob.glob(os.path.join(HERE, "tests", "probes", "*.py")))
    if keep:                                  # not x86: the probe files run_tests.py's X64_PROBES names, on x64
        own = next(ast.literal_eval(n.value) for n in ast.parse(src).body
                   if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") == "X64_PROBES")
        probes = [p for p in probes if x64 and os.path.basename(p) in own]
    sp = Split(src, keep, probes)
    if a.unit:
        run_units(sp, a.unit, g, a.report)
        return 0
    names, build = list(sp.units), g["_c2b"].name()
    if a.changed:
        names, files, why = changed_units(sp, a.changed)
        print("--changed: %d file(s) since %s, %d of %d units%s" % (len(files), a.changed, len(names), len(sp.units), "; " + why if why else ""))
    if a.only:
        names = [u for u in names if any(p in u for p in a.only)]
        if not names:
            sys.exit("run_tests: no unit's name contains %s (--list shows them)" % " or ".join(a.only))
    if a.list:
        t = load_times().get(build, {})
        print("\n".join("%7s  %s" % ("%.0f s" % t[u] if u in t else "?", u) for u in names))
        return 0
    lock = suite_lock(not a.no_wait)                    # held until the process ends
    print("regression tests%s (each line is one traced compile or one rasim run)" % what, flush=True)
    if a.serial:
        rep = os.path.join(tempfile.mkdtemp(prefix="c2suite_"), "all.json")
        run_units(sp, names, g, rep)
        r = json.load(open(rep)).values()
        ok, n = sum(x[0] for x in r), sum(x[1] for x in r)
        print("%d of %d passed%s" % (ok, n, "" if len(names) == len(sp.units) else " (a part of the suite)"))
        return 0 if ok == n else 1
    return parallel(sp, names, max(1, a.jobs), build, a.verbose, a.times, len(names) == len(sp.units))
