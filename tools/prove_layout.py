#!/usr/bin/env python3
"""Prove that a function of MSVC-2012-Decomp differs from the original only by the block order a profile chose.

  tools/prove_layout.py                    every function marked `layout` or `forced` there
  tools/prove_layout.py 0x1004cd00 ...     these
  tools/prove_layout.py --record ...       write the order into the marker: `// @ 0x1004cd00 forced 0,3,1,4,2`
  tools/prove_layout.py 0xVA --force layout:ORDER --force reg:*=ecx --record
                                           byte-exact with these lines: write them all into the marker,
                                           `forced 0,3,1,5,7,2/4,6; reg * ecx` (not fpreg or conv: docs/acceptance.md)
  tools/prove_layout.py 0x1009cbb0 --force KIND:ARGS [--force ...]      force anything in one function, open ones too,
                                           and say how the result compares with the original (kinds: c2force.py's, see
                                           docs/c2/c2force.md "cl 17.00"; blocks:, flowlog: and inlinelog: only list)
  options: --repo DIR (default ../MSVC-2012-Decomp), --jobs N (3), --json FILE, --keep DIR

The order is read off the original: the project's own comparison walks both versions from the entry and pairs their
instructions, so each of our blocks has a place there. It is forced in c2 (`layout FUNC ORDER`, docs/c2/c2force.md
"cl 17.00"), nothing else is changed, and the result has to be byte-exact by the project's own check. A block that is only
a jump has no place of its own: every place for it is tried (at most --tries compiles, 200).
A function marked `forced` is checked with the order and lines its marker gives, and only those. A `// build: ltcg` file is
built as the project builds it, its /LTCG link run by the traced toolchain's link.exe (c2 works in the link). Exit status 1: a `forced` marker
is not true. Needs the 17.00-x86 compiler set up (docs/c2/c2force.md "cl 17.00", "Setup").
"""
import argparse
import concurrent.futures as cf
import itertools
import json
import os
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))


def load(repo):
    """The project's modules first: both projects have a `coff`."""
    global coff, build, target, markers, compare, check, c2force17
    sys.path[:0] = [os.path.join(repo, "tools", "lib"), os.path.join(repo, "tools")]
    import build, check, coff, compare, markers, target  # noqa: E401
    sys.path.insert(0, HERE)
    os.environ["C2_BUILD"] = "17.00.61030-x86"
    import c2force17


def cl_flags(repo, path):
    _ltcg, opts = build.settings(open(os.path.join(repo, path)).read())
    return [x for x in build.BASE if x != "/c" and not x.startswith("/I")] + opts + [
        "/I" + ("" if os.name == "nt" else "Z:") + os.path.join(repo, *d) for d in (("src", "include"), ("work", "vc11", "include"))]


def compile_(repo, path, lines, keep):
    if build.settings(open(os.path.join(repo, path)).read())[0]:
        return compile_ltcg(repo, path, lines, keep)
    log, obj = c2force17.compile17(os.path.join(repo, path), cl_flags(repo, path), keep, lines)
    return log, coff.Object(obj)


def compile_ltcg(repo, path, lines, keep):
    """A `// build: ltcg` file: the project's own build (cl /GL, then link /LTCG with its stand-ins), the link run by
    the traced toolchain's link.exe, in which c2 does its work; the lines go to the tracing DLL as in a compile."""
    import hashlib
    import c2trace, msvc
    os.makedirs(keep, exist_ok=True)
    ff = None
    if lines:
        ff = os.path.join(keep, "c2force.txt")
        with open(ff, "w") as f:
            f.write("# c2force directives (docs/c2/c2force.md \"cl 17.00\")\n" + "".join(x + "\n" for x in lines))
    cfg, log = os.path.join(keep, "c2trace.cfg"), os.path.join(keep, "c2trace.log")
    img = c2trace.Image("c2")
    c2trace.write_cfg(cfg, img, c2trace.force_hooks(img, [], [], ff) if ff else [], forced=bool(ff))
    if os.path.exists(log):
        os.remove(log)
    env = {"C2TRACE_CFG": msvc.winpath(cfg), "C2TRACE_LOG": msvc.winpath(log)}
    if ff:
        env["C2FORCE"] = msvc.winpath(ff)
    saved = build.LINK, {k: os.environ.get(k) for k in list(env) + ["C2FORCE"]}
    os.environ.pop("C2FORCE", None)
    os.environ.update(env)
    build.LINK = os.path.join(c2trace.TBIN, "link.exe")
    try:                     # an unused macro unique to this run: the project's build cache must not skip the link (no log)
        tag = hashlib.sha256(("\n".join(lines) + keep + repr(time.time())).encode()).hexdigest()[:12]
        image = build.build(path, ltcg=True, extra=("/DC2FORCE_LINES_%s" % tag,))
    finally:
        build.LINK = saved[0]
        for k, v in saved[1].items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    return (open(log, errors="replace").read() if os.path.exists(log) else ""), image


def lineups(code, rows):
    """Every way our blocks can line up with our code: [start offset or None per block]. rows: (instructions, how it
    ends) in our order. A jump c2 no longer needs is gone, and so may be a block of one instruction."""
    m, ins, a = compare.Mine(code, compare.Names(None)), [], 0
    while a < len(code.bytes):
        i = m.insn(a)
        if i is None:
            break
        if i[2] not in compare.NOPS and i[2] != b"\xcc":
            ins.append((a, i[3]))
        a += i[1]

    def walk(k, at):
        if k == len(rows):
            if at == len(ins):
                yield []
            return
        n, end = rows[k]
        for take, gone in [(n, False)] + ([(n - 1, True)] if end == "jmp" or n == 1 else []):
            if at + take > len(ins):
                continue
            last = ins[at + take - 1][1] if take else ""
            is_jcc = last.startswith("j") and last != "jmp"
            if not gone and ((end == "jcc") != is_jcc or (end == "jmp") != (last in ("jmp", "ret")) and end != "ends"):
                continue
            for rest in walk(k + 1, at + take):
                yield [ins[at][0] if take else None] + rest
    return list(itertools.islice(walk(0, 0), 50))


def places(image, f, code, starts, gone=()):
    """Where the original has each of our blocks: [address or None]; starts: their offsets in our code (lineups). gone:
    blocks of one instruction the original may lack (c2 drops an `xor eax, eax` where eax is already 0, which depends on
    the block before it): they are passed over and have no place."""
    m, t = compare.Mine(code, compare.Names(image)), compare.Theirs(image, f)
    pairs, real, over = [], compare._skip, {starts[k] for k in gone}

    def spy(side, x):
        r = real(side, x)
        while isinstance(side, compare.Mine) and r in over:
            r = real(side, r + side.insn(r)[1])
        pairs.append((isinstance(side, compare.Mine), r))
        return r
    compare._skip = spy
    try:
        bad = compare.layout(image, f, code)
    finally:
        compare._skip = real
    if bad:
        return None
    at = {}
    for (s, x), (_o, y) in zip(pairs[::2], pairs[1::2]):
        at.setdefault(x, []).append(y)
    out = []
    for k, lo in enumerate(starts):
        hi = next((x for x in starts[k + 1:] if x is not None), len(code.bytes))
        hit = [min(at[x]) for x in sorted(at) if lo is not None and lo <= x < hi]
        out.append(hit[0] if hit else None)
    return out


def orders(f, at):
    """Candidate ORDER texts: the blocks by their place in the original, blocks without one tried everywhere."""
    cold = [(a, a + n) for a, n in f.cold]
    main = [(a, k) for k, a in enumerate(at) if a is not None and f.va <= a < f.va + f.size]
    away = sorted((a, k) for k, a in enumerate(at) if a is not None and any(lo <= a < hi for lo, hi in cold))
    base = [k for _a, k in sorted(main)]
    if base[:1] != [0]:
        base = [0] + [k for k in base if k]
    free = [k for k, a in enumerate(at) if a is None and k]

    def put(seq, rest):
        if not rest:
            yield seq
            return
        k = rest[0]
        # nearest to its place in our own order first
        near = max((i for i, x in enumerate(seq) if x < k), key=lambda i: seq[i]) + 1
        spots = sorted(range(1, len(seq) + 1), key=lambda i: (abs(i - near), i))
        for i in spots:
            yield from put(seq[:i] + [k] + seq[i:], rest[1:])
    for s in put(base, free):
        yield ",".join(map(str, s)) + ("/" + ",".join(str(k) for _a, k in away) if away else "")


def round_robin(its):
    while its:
        for x in list(its):
            try:
                yield next(x)
            except StopIteration:
                its.remove(x)


def prove(image, repo, va, path, keep, tries, given, withs=()):
    """withs: --with lines (KIND:ARGS), in every compile of the search (a derived register set, derive17.py) and in
    the marker with the order found."""
    f = image.by_va[va]
    r = dict(va="%08x" % va, file=path, name=f.name)
    try:
        _, o = compile_(repo, path, [], os.path.join(keep, "base"))
        code = check.pick(image, o, f)
        if not code:
            return dict(r, result="no such function without /LTCG")
        pre = [c2force17.line_of(x, code.name) for x in withs]
        if pre:
            _, o = compile_(repo, path, pre, os.path.join(keep, "with"))
            code = check.pick(image, o, f) or code
        state, why = check.judge(image, f, code)
        r.update(symbol=code.name, unforced=state)
        order, extra = markers.forced_parts(given) if given else ("", [])
        if state != "layout" and not extra:
            return dict(r, result="not a layout function in this build: %s" % "; ".join(why[:2]))
        if given:
            lines = (["layout %s %s" % (code.name, order)] if order else []) + [
                "%s %s %s" % (x.split()[0], code.name, x.split(None, 1)[1] if " " in x else "") for x in extra]
            _, o = compile_(repo, path, lines, os.path.join(keep, "forced"))
            c = check.pick(image, o, f)
            e = compare.exact(image, f, c) if c else ["the function is gone"]
            return dict(r, result="proven" if not e else "NOT TRUE", line="; ".join(lines), order=given, first=e[:2])
        log, _ = compile_(repo, path, pre + ["blocks " + code.name], os.path.join(keep, "blocks"))
        rows = [x.split() for x in c2force17.events(log)[1] if x.startswith("block ")]
        rows = [(int(x[x.index("instrs") + 1]), x[x.index("instrs") + 2]) for x in rows]
        r.update(blocks=len(rows))
        # our own order pinned: without a line c2 may still move or merge a block after it counted them
        _, o = compile_(repo, path, pre + ["layout %s %s" % (code.name, ",".join(map(str, range(len(rows)))))],
                        os.path.join(keep, "pinned"))
        mine = check.pick(image, o, f)
        cands = []
        ones = [k for k, (n, end) in enumerate(rows) if k and n == 1 and end == "falls"]
        for many in range(3):
            for st in lineups(mine, rows):
                for gone in itertools.combinations([k for k in ones if st[k] is not None], many):
                    at = places(image, f, mine, st, gone)
                    if at and at not in cands:
                        cands.append(at)
            if cands:
                break
        if not cands:
            return dict(r, result="our blocks do not line up with our code")
        r.update(places=[["%x" % a if a else None for a in at] for at in cands])
        seen = []
        for order in itertools.islice(round_robin([orders(f, at) for at in cands]), tries):
            if order in seen:
                continue
            seen.append(order)
            line = "layout %s %s" % (code.name, order)
            _, o = compile_(repo, path, pre + [line], os.path.join(keep, "forced"))
            c = check.pick(image, o, f)
            e = compare.exact(image, f, c) if c else ["the function is gone"]
            if len(seen) == 1:
                r.update(first_order=order, first=e[:2])
            if not e:
                more = ["%s %s" % (x.split()[0], x.split(None, 2)[2]) for x in pre]
                return dict(r, result="proven", line="; ".join(pre + [line]), order="; ".join([order] + more),
                            compiles=len(seen))
        return dict(r, result="not proven in %d orders" % len(seen))
    except (Exception, SystemExit) as e:
        return dict(r, result="error: %s %s" % (type(e).__name__, str(e)[-200:]))


def force(image, repo, va, path, keep, texts, record=False):
    """Any c2force lines in one function: what c2 said to each, and the project's verdict before and after."""
    f = image.by_va[va]
    _, o = compile_(repo, path, [], os.path.join(keep, "base"))
    code = check.pick(image, o, f)
    if not code:
        sys.exit("%s compiles no function that stands for 0x%08x" % (path, va))
    lines = [c2force17.line_of(x, code.name) for x in texts]
    if any(x.startswith("sswap ") for x in lines):
        lines = c2force17.expand_sswaps(lines, os.path.join(repo, path), cl_flags(repo, path), os.path.join(keep, "frame"),
                                        code.name)
    log, o = compile_(repo, path, lines, os.path.join(keep, "forced"))
    ev, rows = c2force17.events(log)
    for k, x in enumerate(lines):
        kind = x.split()[0]
        print("  %-12s %s" % ("list" if kind in c2force17.LISTS else c2force17.status(kind, ev.get(k, [])), x))
        for w, t in ev.get(k, []):
            print("      %s %s" % (w, t))
    for x in rows:
        print("  " + x)
    forced = check.pick(image, o, f)
    for tag, c in (("unforced", code), ("forced", forced)):
        state, why = check.judge(image, f, c)
        print("%-9s %s%s" % (tag, state.upper(), "" if state == "exact" else ": " + "; ".join(why[:3])))
    if check.judge(image, f, forced)[0] == "differs":
        check.show(image, f, forced)
    if record:
        if check.judge(image, f, forced)[0] != "exact":
            sys.exit("--record: not byte-exact with these lines; the marker is unchanged")
        order, rest = "", []
        for x in lines:
            k, _fn, args = (x.split(None, 2) + [""])[:3]
            if k == "layout":
                order = args
            elif k in c2force17.LISTS:
                continue
            elif markers.forced_parts((k + " " + args).strip()) is None:
                # the project's markers.py says which lines a forced marker may hold (MSVC-2012-Decomp: the kinds
                # in KINDS, and `frame align pad` as a whole line but not `frame align on`)
                sys.exit("--record: `%s` changes what the code does or how it is called (docs/acceptance.md); not "
                         "recorded" % (k + " " + args).strip())
            else:
                rest.append((k + " " + args).strip())
        note = "; ".join(([order] if order else []) + rest)
        markers.set_state(os.path.join(repo, path), va, "forced", note)
        print("recorded: // @ 0x%08x forced %s" % (va, note))
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("va", nargs="*")
    ap.add_argument("--repo", default=os.path.join(os.path.dirname(HERE), "..", "MSVC-2012-Decomp"))
    ap.add_argument("--jobs", type=int, default=3)
    ap.add_argument("--tries", type=int, default=200)
    ap.add_argument("--force", action="append", default=[], metavar="KIND:ARGS")
    ap.add_argument("--with", dest="withs", action="append", default=[], metavar="KIND:ARGS",
                    help="a line in every compile of the order search (e.g. derive17.py's reg lines); recorded with the order")
    ap.add_argument("--record", action="store_true")
    ap.add_argument("--json")
    ap.add_argument("--keep")
    a = ap.parse_args()
    repo = os.path.abspath(a.repo)
    load(repo)
    image, (marks, _p) = target.Image(), markers.read()
    want = [int(x, 16) for x in a.va] or sorted(v for v, m in marks.items() if m[0] in ("layout", "forced"))
    keep = a.keep or tempfile.mkdtemp(prefix="prove_layout_")
    if a.force:
        if len(want) != 1 or want[0] not in marks:
            sys.exit("prove_layout: --force takes one address that has a marker in src/")
        return force(image, repo, want[0], marks[want[0]][2], keep, a.force, a.record)
    out = []
    # places() swaps a function of the compare module: one process per function
    with cf.ProcessPoolExecutor(a.jobs, initializer=load, initargs=(repo,)) as ex:
        for r in ex.map(prove, *zip(*[(image, repo, v, marks[v][2], os.path.join(keep, "%x" % v), a.tries,
                                             marks[v][1] if marks[v][0] == "forced" else "", a.withs) for v in want])):
            out.append(r)
            print("%-10s %s %s%s" % (r["result"][:60], r["va"], r["name"][:60], "\n           " + (
                r.get("line") or "%s blocks at %s; %s; %s" % (r.get("blocks"), r.get("places"), r.get("first_order"), r.get("first")))), flush=True)
    print("%d of %d proven" % (sum(r["result"] == "proven" for r in out), len(out)))
    if a.record:
        for r in out:
            if r["result"] == "proven":
                markers.set_state(os.path.join(repo, r["file"]), int(r["va"], 16), "forced", r["order"])
    if a.json:
        json.dump(out, open(a.json, "w"), indent=1)
    return int(any(r["result"] != "proven" and marks[int(r["va"], 16)][0] == "forced" for r in out))


if __name__ == "__main__":
    sys.exit(main())
