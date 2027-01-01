#!/usr/bin/env python3
"""Prove that a function of MSVC-2012-Decomp differs from the original only by the block order a profile chose, or by other
choices of c2's: `prove_layout.py --help` has the options, docs/c2/c2force.md "cl 17.00" the method.

  tools/prove_layout.py [0xVA ..] [--record] [--with KIND:ARGS ..] [--force KIND:ARGS ..] [--names] [--numbers] [--repo DIR]

The tool is Rust (tools/c2rs/crates/force17: `c2scope prove-layout`). This program starts it, and is what it starts in its
turn, `--host REPO`, to ask the project's own modules (tools/build.py, check.py, compare.py, markers.py ..: how a file is
built, which compiled function stands for an address, what is byte-exact, what a marker says): one JSON line in, one out.
derive17.py asks the same process. Scripts of that project import it for `load`, `compile_`, `compile_many` and `given_lines`."""
import contextlib
import io
import json
import os
import re
import sys
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))


def load(repo):
    """The project's modules first: both projects have a `coff`."""
    global coff, build, target, markers, compare, check, c2force17
    sys.path[:0] = [os.path.join(repo, "tools", "lib"), os.path.join(repo, "tools")]
    import build, check, coff, compare, markers, target  # noqa: E401
    sys.path.insert(0, HERE)
    os.environ["C2_BUILD"] = "17.00.61030-x86"
    import c2force17


def is_ltcg(repo, path):
    return build.settings(open(os.path.join(repo, path)).read())[0]


def cl_flags(repo, path):
    _ltcg, opts = build.settings(open(os.path.join(repo, path)).read())
    return [x for x in build.BASE if x != "/c" and not x.startswith("/I")] + opts + [
        "/I" + ("" if os.name == "nt" else "Z:") + os.path.join(repo, *d) for d in (("src", "include"), ("work", "vc11", "include"))]


def compile_(repo, path, lines, keep):
    """One file of the project built with these c2force lines -> (c2's log, the project's object)."""
    if is_ltcg(repo, path):
        return compile_ltcg(repo, path, lines, keep)
    log, obj = c2force17.compile17(os.path.join(repo, path), cl_flags(repo, path), keep, lines)
    return log, coff.Object(obj)


def compile_many(repo, jobs, procs=1, batch=64, timeout=None):
    """compile_ for many: jobs [(path, lines, keep), ...] -> [(log, object), ...] in the same order, with up to `batch`
    files in one cl process and `procs` processes at a time (c2force17.compile_many: the same results as one by one;
    docs/c2/c2force.md "Several files in one process"). path may repeat (one source, many sets of lines); one keep
    directory per job. A job that does not compile gives (message, None) and leaves the others alone. `// build: ltcg`
    files are linked one by one, as compile_ does. Loads the project's modules (load) when a script has not."""
    if "build" not in globals():
        load(os.path.abspath(repo))
    out, groups = [None] * len(jobs), {}
    for k, (path, lines, keep) in enumerate(jobs):
        if is_ltcg(repo, path):
            try:
                out[k] = compile_ltcg(repo, path, lines, keep)
            except (Exception, SystemExit) as e:
                out[k] = ("%s: %s" % (type(e).__name__, e), None)
        else:
            groups.setdefault(tuple(cl_flags(repo, path)), []).append(k)
    for fl, ks in groups.items():
        res = c2force17.compile_many([(os.path.join(repo, jobs[k][0]),) + tuple(jobs[k][1:]) for k in ks], list(fl), procs,
                                     batch, timeout)
        for k, (log, obj) in zip(ks, res):
            out[k] = (log, coff.Object(obj) if obj else None)
    return out


def compile_ltcg(repo, path, lines, keep):
    """A `// build: ltcg` file: the project's own build (cl /GL, then link /LTCG with its stand-ins), the link run by
    the traced toolchain's link.exe, in which c2 does its work; the lines go to the tracing DLL as in a compile."""
    link = c2force17._call("prepare_link", lines=list(lines), keep=keep)
    env = link["env"]
    saved = build.LINK, {k: os.environ.get(k) for k in list(env) + ["C2FORCE"]}
    os.environ.pop("C2FORCE", None)
    os.environ.update(env)
    build.LINK = link["link"]
    try:                     # an unused macro unique to this run: the project's build cache must not skip the link (no log)
        image = build.build(path, ltcg=True, extra=("/DC2FORCE_LINES_%s" % uuid.uuid4().hex[:12],))
    finally:
        build.LINK = saved[0]
        for k, v in saved[1].items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    log = os.path.join(keep, "c2trace.log")
    text = open(log, errors="replace").read() if os.path.exists(log) else ""
    c2force17._call("check_supported", log=text, lines=list(lines))
    return text, image


def ours_lines(code):
    """Our function's listing with relocated operands named as check.lines names the original's."""
    out = []
    for i in compare.MD.disasm(bytes(code.bytes), 0):
        ops = i.op_str
        at = [k for k in range(i.address, i.address + i.size) if k in code.rel]
        if at:
            name = check.short(code.rel[at[0]][1].name)
            v = int.from_bytes(bytes(code.bytes[at[0]:at[0] + 4]), "little")
            if i.bytes[0] in (0xE8, 0xE9):
                ops = name
            elif v:
                ops = ops.replace(hex(v), name)
            else:
                ops = re.sub(r"\[0\]|(?<=, )0$|^0$", lambda m: "[%s]" % name if m.group(0) == "[0]" else name, ops)
        out.append("%-6s %s" % (i.mnemonic, ops))
    return out


def given_lines(repo, func, extra):
    """A forced marker's other parts as c2force lines: `KIND ARGS` -> `KIND FUNC ARGS`; `conv CALLEE ARGS` as it is; `lines
    PATH`: the lines of a directives file in the project."""
    return c2force17._call("given_lines", repo=repo, func=func, extra=list(extra))


def pairing(image, f, code, over=(), extra=()):
    """The project's layout comparison (compare.layout) with our instructions at `over` and the original's at `extra`
    passed over: (its problems, the pairs it walked: (our offset, the original's address) after each skip). A jump table with
    holes is read to its end (whole_table) unless the two then do not pair."""
    def walk(table):
        pairs, real, plain = [], compare._skip, compare._table

        def spy(side, x):
            r = real(side, x)
            mine = isinstance(side, compare.Mine)
            while r in (over if mine else extra) and side.insn(r):
                r = real(side, r + side.insn(r)[1])
            pairs.append(r)
            return r
        compare._skip = spy
        if table:
            compare._table = table
        try:
            return compare.layout(image, f, code), list(zip(pairs[::2], pairs[1::2]))
        finally:
            compare._skip, compare._table = real, plain
    got = walk(whole_table)
    return walk(None) if got[0] else got


def whole_table(side, a, _own=None):
    """A jump table's targets, past its holes: a case that cannot happen (`default: __assume(0)`) has a 0 without a
    relocation, where the project's reader stops, so that the blocks after it would never be paired. A hole is given as
    the function's entry: two holes at one index are a pair already walked, a hole against a target is a difference."""
    out, holes = [], 0
    while side.inside(a) and side.inside(a + 3):
        if isinstance(side, compare.Mine):
            r = side.c.rel.get(a)
            t = side.local(r[0], r[1], int.from_bytes(side.b[a:a + 4], "little", signed=True)) \
                if r and r[0] == compare.DIR32 else None
            hole = not r and side.b[a:a + 4] == b"\0" * 4
        else:
            t = side.im.dword(a) if a in side.im.rel else None
            hole = a not in side.im.rel and side.im.dword(a) == 0
        if hole and out:
            holes += 1
        elif t is None or not side.inside(t):
            break
        else:
            out += [side.start] * holes + [t]
            holes = 0
        a += 4
    return out


class Host:
    """The answers for crates/force17/src/prove/host.rs, one method per question. It keeps one build of each kind (base,
    pinned, forced): (its object, the function in it)."""
    def __init__(self, repo):
        self.repo, self.image, self.codes, self.linked = repo, target.Image(), {}, None

    def marks(self):
        return [(va, dict(state=m[0], note=m[1], path=m[2])) for va, m in markers.read()[0].items()]

    def function(self, va):
        f = self.image.by_va[va]
        piece = lambda a, n: dict(va=a, bytes=bytes(self.image.bytes(a, n)).hex())     # noqa: E731
        return dict(name=f.name, main=piece(f.va, f.size), cold=[piece(a, n) for a, n in f.cold])

    def source(self, path):
        return dict(ltcg=is_ltcg(self.repo, path), cl=cl_flags(self.repo, path))

    def link(self, path, lines, keep):
        log, self.linked = compile_ltcg(self.repo, path, lines, keep)
        return log

    def pick(self, va, build, obj):
        code = check.pick(self.image, coff.Object(obj) if obj else self.linked, self.image.by_va[va])
        if not code:
            return None
        self.codes[build] = code
        m, rel = compare.Mine(code, compare.Names(None)), []
        for a, (t, sym) in sorted(code.rel.items()):
            addr = t == compare.DIR32
            rel.append(dict(at=a, symbol=sym.name, address=addr, to=m.local(
                t, sym, int.from_bytes(code.bytes[a:a + 4], "little", signed=True)) if addr else None))
        return dict(name=code.name, bytes=bytes(code.bytes).hex(), relocs=rel, pieces=[
            (base, n) for _s, _v, base, n in getattr(code, "pieces", None) or [(0, 0, 0, len(code.bytes))]])

    def judge(self, va, build):
        return check.judge(self.image, self.image.by_va[va], self.codes[build])

    def exact(self, va, build):
        return compare.exact(self.image, self.image.by_va[va], self.codes[build])

    def show(self, va, build):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            check.show(self.image, self.image.by_va[va], self.codes[build])
        return out.getvalue()

    def pairing(self, va, build, over, extra):
        bad, pairs = pairing(self.image, self.image.by_va[va], self.codes[build], over, extra)
        return dict(problems=bad, pairs=pairs)

    def original(self, va, at):
        i = compare.Theirs(self.image, self.image.by_va[va]).insn(at)
        return i and dict(mnemonic=i[3], address=bool(self.image.relocs(at, i[1])))

    def forced_parts(self, note):
        return markers.forced_parts(note)

    def set_state(self, path, va, note):
        markers.set_state(os.path.join(self.repo, path), va, "forced", note)

    # derive17's questions
    def original_lines(self, va):
        return check.lines(self.image, self.image.bytes(va, self.image.by_va[va].size), va)

    def listing(self, build, obj, name):
        code = coff.Object(obj).functions.get(name)
        if code is None:
            return None
        self.codes[build] = code
        return ours_lines(code)

    def why(self, path, name, keep, wants):
        import derive17
        return derive17.why_lines(os.path.join(self.repo, path), cl_flags(self.repo, path), keep, name, wants)


def host(repo):
    out = os.fdopen(os.dup(1), "w")          # the answers; anything the modules print goes to stderr
    os.dup2(2, 1)
    h = None
    for line in sys.stdin:
        q = json.loads(line)
        what, args = (q, {}) if isinstance(q, str) else next(iter(q.items()))
        try:
            if h is None:
                load(repo)
                h = Host(repo)
            a = {"ok": getattr(h, what)(**args)}
        except (Exception, SystemExit) as e:
            a = {"error": "%s %s" % (type(e).__name__, e)}
        out.write(json.dumps(a) + "\n")
        out.flush()


if __name__ == "__main__":
    if sys.argv[1:2] == ["--host"]:
        sys.exit(host(sys.argv[2]))
    import subprocess
    sys.path.insert(0, HERE)
    import c2trace
    cmd, env = [c2trace.engine_exe(), "prove-layout"] + sys.argv[1:], dict(os.environ, C2SCOPE_PYTHON=sys.executable)
    if os.name == "nt":
        sys.exit(subprocess.run(cmd, env=env).returncode)
    os.execve(cmd[0], cmd, env)              # (a caller that ends this process on its time limit ends the tool)
