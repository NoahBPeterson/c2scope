#!/usr/bin/env python3
"""c2force on cl 17.00 (Visual C++ 2012), both compilers (--c2 17.00: x64 code, --c2 17.00-x86: x86 code): given
directives of every kind, in one forced compile (docs/c2/c2force.md "cl 17.00"). c2force.py sends a run here when the
compiler is the x86 one or a line is of a kind its x64 driver (registers, slots, colours, inlining) does not have;
`c2force.py --c2 17.00-x86 --help` has the options.

The tool is Rust (tools/c2rs/crates/force17: `c2scope force17`). This program starts it for c2force.py, and gives the
Python tools that compile with cl 17.00's lines (ncolsteps, derive_prio, pgolayout_trace, prove_layout) its functions."""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import c2trace  # noqa: E402

LISTS = ("blocks", "flowlog", "inlinelog", "countslog", "countsmap", "ncollog", "ncolsteps", "names", "numbers")   # nothing forced
BATCH_MAX = 64          # files per cl process: more gain little (docs/c2/c2force.md "Several files in one process")
RESULT = {}             # the run's record for --json (c2force.main writes it)


def _call(what, **kw):
    a = json.loads(c2trace.engine().force17_call(json.dumps({"root": c2trace.ROOT, "call": {what: kw} if kw else what})))
    for err, text in a["said"]:
        print(text, file=sys.stderr if err else sys.stdout, flush=not err)
    c2trace.STATS["compiles"] += a["compiles"]
    c2trace.STATS["cached"] += a["cached"]
    f = a["failed"]
    if not f:
        return a["value"]
    if f["output"]:
        sys.stdout.write(f["output"])
    if f["compile_failed"]:                 # c2force.py's record, and its verdict COMPILE_FAILED
        c2force = sys.modules.get("c2force")
        print("# ERROR " + f["why"], flush=True)
        if c2force:
            c2force.JSON.update(compile_failed=f["why"], error=f["why"])
        print(f["why"], file=sys.stderr)
        sys.exit(2)
    if f["misuse"]:
        raise ValueError(f["why"])
    sys.exit(f["why"])


def wanted(argv, arch):
    """Whether this run is for this driver: the x86 compiler, or a line kind the x64 driver does not have."""
    return arch != "x64" or _call("wanted", argv=argv)


def main(argv):
    r = _call("main", argv=argv)
    sys.stdout.write(r["stdout"])
    sys.stdout.flush()
    if r["compile_failed"]:
        c2force = sys.modules.get("c2force")
        if c2force:
            c2force.JSON.update(compile_failed=r["compile_failed"], error=r["compile_failed"])
    if r["error"]:
        if r["status"] == 1:
            sys.exit(r["error"])
        print(r["error"], file=sys.stderr)
        sys.exit(r["status"])
    RESULT.update(r["record"] or {})
    return r["status"]


def compile17(src, cl, keep, lines):
    """One traced compile under these C2FORCE lines -> (log, object)."""
    r = _call("compile", src=src, cl=list(cl), keep=keep, lines=list(lines))
    return r["log"], r["obj"]


def compile_many(jobs, cl, procs=1, batch=BATCH_MAX, timeout=None):
    """jobs: [(src, lines, keep directory)] -> [(log, object)] in the same order, up to `batch` files in one cl process, `procs`
    processes at a time: the results are those of compile17 one by one. A job that does not compile gives (message, None);
    ValueError when two jobs share a keep directory."""
    return [tuple(x) for x in _call("compile_many", jobs=[(s, list(l), k) for s, l, k in jobs], cl=list(cl), procs=procs,
                                    batch=batch, timeout=timeout)]


def functions(obj):
    """{name: [(offset, text)]} of a COFF object, relocated operands as symbols, a function's cold pieces after it."""
    return {n: [tuple(x) for x in rows] for n, rows in _call("functions", obj=obj)}


def sweep(x64, code, val, rel, relto, org=0):
    """[(offset, text)] of code whose switch tables are read as data. rel: {offset: symbol}; relto: {offset: the target, None
    outside the function}; val: the function's offset in both."""
    return [tuple(x) for x in _call("sweep", x64=x64, code=bytes(code).hex(), val=val, symbols=rel, table=relto, org=org)]


def line_of(text, f):
    """--force KIND:ARGS -> the C2FORCE line for function f."""
    return _call("line_of", text=text, func=f)


def said(lines, log):
    """What c2 answered: {rows: [{line, status, events}] per line, summary: a report's closing lines, lists: the lists' rows}."""
    return _call("said", lines=list(lines), log=log)


def expand_sswaps(lines, src, cl, keep, fn):
    """`sswap FUNC A B` -> two slot lines: each variable at the other's offset in the frame the other lines give."""
    return _call("expand_sswaps", lines=list(lines), src=src, cl=list(cl), keep=keep, func=fn)


def batch_logs(text):
    """A many-file log's sections -> ({file: its log}, files at fault, files c2 saw, the last one)."""
    r = _call("batch_log", text=text)
    return {int(k): v for k, v in r["done"].items()}, set(r["bad"]), set(r["seen"]), r["at"]


def hookchk(build):
    """The problems of the places c2force hooks in a build's c2.dll (c2force.py --hookchk)."""
    old = os.environ.get("C2_BUILD")
    os.environ["C2_BUILD"] = build
    try:
        return _call("hookchk")
    finally:
        os.environ.pop("C2_BUILD") if old is None else os.environ.update(C2_BUILD=old)
