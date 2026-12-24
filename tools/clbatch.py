#!/usr/bin/env python3
"""clbatch: many sources of one flag set in one cl process, each object as its own compile gives it.

usage: clbatch.py check SRC.cpp... [--batch N] -- FLAGS     compile the files one by one and together; say which objects
                                                           differ, and how long both took
       (a library otherwise: compile_many, Texts)

Starting cl costs more than compiling a small function (15.00 under wine on a 32-core machine: 105 ms for one file, 20 ms
each for 60 files on one command line). The searches that compile many versions of one function (lbench.py, nearmiss.py,
l2c_search.py) hand their next versions over together.

What makes the result that of single compiles:
  - only files with the same flags share a run, and none with a flag that names an output or state the files would share
    or that a single file's run treats differently (OWN: /Yu /Yc /Fp, /Zi /ZI /Fd, /Fa /Fe /Fm /FR, /MP, /GL ..);
  - cl writes one object per file into a new folder; an object counts when it is whole (whole()) and no error names it;
  - a file with an ordinary error has its own messages as its result; one that gave neither object nor error, or died of
    a fatal or internal error (C1xxx), is compiled again alone. When a run hangs, the file it hung on is compiled alone
    (unless cl had printed its fatal error) and those after it go into the next run;
  - every file has its own compile cache entry, under the key compile_one uses.
The object is then the single compile's byte for byte except its time stamp and the /Z7 record of the object's own path (the
path differs, and 13.10 leaves the byte or two that fill the record up as they were in memory). `check` shows it for given files; tests/run_tests.py (clbatch) for the cases above.

CLBATCH=N: at most N files in a run (default 60); CLBATCH=1 compiles one by one, as before.
"""
import itertools, os, re, shutil, struct, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

# flags of a file that is compiled alone
OWN = re.compile(r"^[/-](?:Y[cudlX]|Z[iI]$|F[aAdemprRx]|MP|GL|E$|EP$|P$|C$|Zs$|Zg$|LD|MAP|T[cp].|link|analyze|clr|doc|"
                 r"showIncludes|sourceDependencies|Bt|d1|d2|Bd|Bx)")
TAKES = ("/I", "-I", "/D", "-D", "/U", "-U", "/FI", "-FI")          # `/I dir`: the next word belongs to it
STEPS = (8, 20, 40, 60)                    # versions compiled ahead: few first, a match ends the search
CHUNK_S = 4.0                              # .. and about this many seconds of compiling at a time
LINE_MAX = 24000                           # a Windows command line holds 32,767 characters


def now():
    """The clock the searches' budgets count in: this process's own seconds of CPU with its compiles', so that a busy machine
    tries as many versions as an idle one. Where a child's time is not to be had (Windows; macOS counts little of what runs
    under Rosetta) or with L2C_CLOCK=wall: the time of day."""
    if CPU_CLOCK:
        return sum(os.times()[:4])
    return time.time()


CPU_CLOCK = sys.platform.startswith("linux") and os.environ.get("L2C_CLOCK", "cpu") != "wall"


def limit():
    try:
        return max(1, int(os.environ.get("CLBATCH", "60")))
    except ValueError:
        return 60


def can_share(flags):
    """Whether files compiled with these flags (a list) may share a cl run here."""
    import msvc
    if limit() < 2 or msvc.remote_on():
        return False
    was = ""
    for f in flags:
        if f[:1] not in "/-" and was not in TAKES or f[:1] == "@" or OWN.match(f):
            return False
        was = f
    return True


def whole(obj):
    """Whether an object file is complete: cl writes the header's symbol table and the string table after it last."""
    try:
        with open(obj, "rb") as f:
            h = f.read(20)
            at, n = struct.unpack_from("<II", h, 8)
            if not at:
                return False
            f.seek(at + 18 * n)
            z = f.read(4)
            return len(z) == 4 and os.path.getsize(obj) >= at + 18 * n + struct.unpack("<I", z)[0]
    except (OSError, struct.error):
        return False


def split_output(text, names):
    """cl's output for several files -> {file name: what its own compile would have printed}. The front end prints each
    name, then its messages; c2's come after `Generating Code...` and start with the file's path."""
    out, low, cur, head = {n: [] for n in names}, {n.lower(): n for n in names}, None, []
    for l in text.splitlines(True):
        s = l.strip()
        if s in out:
            cur = s
            out[s] += head                         # (a warning about the command line: every compile prints it)
            out[s].append(l)
        elif s in ("Generating Code...", "Compiling..."):
            cur = None
        elif cur is None and s.startswith("cl : Command line"):
            head.append(l)
        else:
            m = re.match(r"^(.*?)(?:\(\d+(?:,\d+)?\))? : ", s)
            n = m and low.get(re.split(r"[\\/]", m.group(1))[-1].lower())
            if n and (cur is None or l[:1] not in " \t"):
                cur = n
            if cur:
                out[cur].append(l)
    return {n: "".join(v) for n, v in out.items()}


def _run(jobs, flags, timeout):
    """One cl process for jobs [(k, src, obj)] -> ({k: (object moved to obj, or None; output)}, the k it hung on or None);
    a file in neither was not reached when the process hung, or has to be compiled alone."""
    import msvc
    base = os.path.dirname(os.path.dirname(jobs[0][2]))
    d = tempfile.mkdtemp(prefix="run_", dir=base)
    fo = d + os.sep if msvc.NATIVE else msvc.winpath(d) + "\\"
    try:
        _rc, text = msvc.run("cl", ["/nologo", "/c", *flags, "/Fo" + fo] + [s for _k, s, _o in jobs], capture=True,
                             timeout=timeout)
        said = split_output(text, [os.path.basename(s) for _k, s, _o in jobs])
        res, at = {}, None
        if "\nTIMEOUT: cl ran over" in text:       # the last file cl named: 13.10's cl under wine never ends after a fatal error
            names = {os.path.basename(s): k for k, s, _o in jobs}
            at = next((names[l.strip()] for l in reversed(text.splitlines()) if l.strip() in names), jobs[0][0])
        for k, s, obj in jobs:
            t, made = said[os.path.basename(s)], os.path.join(d, os.path.splitext(os.path.basename(s))[0] + ".obj")
            if re.search(r"error C1(?!003\b)\d\d\d\b|INTERNAL COMPILER ERROR", t):        # (C1003: too many errors)
                if k == at and " fatal error " in t:
                    res[k] = (None, t.split("\nTIMEOUT:")[0])
                continue
            bad = re.search(r"\berror [A-Z]+\d+\b", t)
            if bad and not os.path.exists(made):
                res[k] = (None, t)
            elif not bad and whole(made):
                os.replace(made, obj)
                res[k] = (obj, t)
        return res, at
    finally:
        shutil.rmtree(d, ignore_errors=True)


def compile_many(tasks, until=None, batch=None):
    """w8_score.compile_one for many: tasks [(src, flags, tag)] -> [(object or None, cl's output)] in that order. Files with
    the same flags share cl processes of up to `batch` files. until (now()): nothing new starts after it; the entry of
    a file not compiled by then is None."""
    import ccache, w8_score
    batch = min(limit(), batch or limit())
    res, groups = [None] * len(tasks), {}
    for k, t in enumerate(tasks):
        obj, _cl, key, hit = w8_score.lookup(t)
        if hit:
            res[k] = hit
        else:
            groups.setdefault(t[1], []).append((k, os.path.abspath(t[0]), obj, key))
    late = lambda: until is not None and now() > until
    for flags, todo in groups.items():
        fl = flags.split()
        alone = []
        if can_share(fl) and batch > 1:
            while todo and not late():
                run, names, size, rest = [], set(), 0, []
                for j in todo:                     # (an object is named after its source: one name once in a run)
                    n = os.path.splitext(os.path.basename(j[1]))[0].lower()
                    if len(run) < batch and n not in names and size + len(j[1]) + 8 < LINE_MAX:
                        run.append(j)
                        names.add(n)
                        size += len(j[1]) + 8
                    else:
                        rest.append(j)
                todo = rest
                if len(run) == 1:
                    alone += run
                    continue
                got, hung = _run([j[:3] for j in run], fl, min(20 + len(run), int(os.environ.get("W8_CL_TIMEOUT", "300"))))
                for j in run:
                    k, _s, obj, key = j
                    if k in got:
                        res[k] = got[k]
                        if got[k][0]:
                            ccache.put(key, {"obj": obj}, {"rc": 0, "out": got[k][1]})
                    elif hung is not None and k != hung and (got or len(run) > 2):
                        todo.append(j)                 # not reached: in the next run
                    else:
                        alone.append(j)
        for j in alone + todo:
            if late():
                break
            res[j[0]] = w8_score.compile_one(tasks[j[0]])
    return res


class Texts:
    """The versions of one function, compiled ahead of the search that asks for them one after another.

    tag(text) -> the object's tag; sources are written as STEM.<tag>.cpp and removed after their compile. build(text) gives
    (object, output) once and forgets it; ahead(items) yields the items unchanged, their texts compiled in groups before
    they are asked for; close() removes the objects nobody asked for."""

    def __init__(self, stem, flags, tag):
        self.stem, self.flags, self.tag, self.got, self.each = stem, flags, tag, {}, 0.1
        self.share, self.compiled, self.runs = can_share(flags.split()), 0, 0
        self.stop = None                           # (now()) after which nothing more is compiled, whoever asks

    def fetch(self, texts, until=None):
        todo = [t for t in dict.fromkeys(texts) if t not in self.got]
        if self.stop is not None:
            until = self.stop if until is None else min(until, self.stop)
        if not todo or self.stop is not None and now() > self.stop:
            return
        tasks = []
        for t in todo:
            tag = self.tag(t)
            p = "%s.%s.cpp" % (self.stem, tag)
            with open(p, "w") as f:
                f.write(t + "\n")
            tasks.append((p, self.flags, tag))
        t0 = now()
        try:
            for t, r in zip(todo, compile_many(tasks, until)):
                if r is not None:
                    self.got[t] = r
        finally:
            for p, _f, _t in tasks:
                os.remove(p)
        self.compiled += len(todo)
        self.runs += 1
        self.each = max(0.002, (now() - t0) / len(todo))

    def has(self, text):
        """Compiled already: costs nothing more than its scoring."""
        return text in self.got

    def build(self, text):
        if text not in self.got:
            self.fetch([text])
        return self.got.pop(text, (None, "out of time"))

    def ahead(self, items, until=None, seen=(), most=None, steps=STEPS):
        """items: tuples whose last member is a text. seen: stripped texts the search will skip. most(): how many more
        versions the search may ask for. steps: how many at a time."""
        items = iter(items)
        if not self.share:
            yield from items
            return
        for step in itertools.chain(steps, itertools.repeat(steps[-1])):
            left = CHUNK_S if until is None else min(CHUNK_S, until - now())
            n = min(step, limit(), max(1, int(left / self.each)))
            if most is not None:
                n = min(n, max(1, most()))
            chunk = list(itertools.islice(items, n))
            if not chunk:
                return
            new = [x[-1] for x in chunk if x[-1].strip() not in seen]
            if len(new) > 1 and left > 0:
                self.fetch(new, until)
            yield from chunk

    def close(self):
        for obj, _log in self.got.values():
            drop(obj)
        self.got.clear()


def drop(obj):
    if obj:
        try:
            os.remove(obj)
        except OSError:
            pass


def same(a, b):
    """Whether two objects are the same, the time stamp left out, and the bytes that fill the /Z7 record of the object's
    path up (S_OBJNAME: 13.10 leaves whatever its memory held there)."""
    def plain(x):
        x = bytearray(x)
        x[4:8] = bytes(4)
        for m in re.finditer(rb"(..)\x01\x11.{4}([^\0]+\.obj)\0", bytes(x), re.S | re.I):
            end = m.start() + 2 + struct.unpack("<H", m.group(1))[0]
            if m.end() < end < m.end() + 4:
                x[m.end():end] = bytes(end - m.end())
        return x
    return plain(a) == plain(b)


def main(argv):
    if argv[:1] != ["check"] or "--" not in argv:
        sys.exit(__doc__)
    import msvc
    at = argv.index("--")
    srcs, flags, n = argv[1:at], argv[at + 1:], limit()
    if "--batch" in srcs:
        k = srcs.index("--batch")
        n = int(srcs[k + 1])
        del srcs[k:k + 2]
    srcs = [os.path.abspath(s) for s in srcs]
    if not can_share(flags):
        sys.exit("these flags are compiled one file at a time")
    d = tempfile.mkdtemp(prefix="clbatch_")
    fo = "/Fo" + (d + os.sep if msvc.NATIVE else msvc.winpath(d) + "\\")

    def take():
        out = {}
        for s in srcs:
            p = os.path.join(d, os.path.splitext(os.path.basename(s))[0] + ".obj")
            if os.path.exists(p):
                with open(p, "rb") as f:
                    out[s] = f.read()
                os.remove(p)
        return out
    try:
        t0 = time.time()
        for s in srcs:
            msvc.run("cl", ["/nologo", "/c", *flags, fo, s], capture=True)
        one, t1 = take(), time.time()
        for k in range(0, len(srcs), n):
            msvc.run("cl", ["/nologo", "/c", *flags, fo] + srcs[k:k + n], capture=True)
        many, t2 = take(), time.time()
    finally:
        shutil.rmtree(d, ignore_errors=True)
    bad = [s for s in srcs if (s in one) != (s in many) or s in one and not same(one[s], many[s])]
    for s in bad:
        print("DIFFERS", s)
    print("%d files, %d objects, %d differ; one by one %.1f ms a file, together %.1f ms" % (
        len(srcs), len(one), len(bad), 1000 * (t1 - t0) / len(srcs), 1000 * (t2 - t1) / len(srcs)))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
