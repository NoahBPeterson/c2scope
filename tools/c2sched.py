#!/usr/bin/env python3
"""What c2's list scheduler (sched.obj, Schedule@8) did to one function.  Doc: docs/c2/sched.md

usage: uv run tools/c2sched.py <src> --func SUBSTR [--keep DIR] [--all] [--verify [-v]] [-- <cl args>]
       uv run tools/c2sched.py --log LOG --func SUBSTR [--all] [--verify [-v]]      (a kept c2trace.log: no compile)

The tool is `c2scope c2sched` (tools/c2rs/crates/sched; `--help` prints what every column means). This module starts it
and gives the Python tools that import from it (c2force.py, effectmine.py, dagsim.py, ...) its functions.
"""
import json
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import c2trace   # noqa: E402  (c2build takes --c2 out of argv)


def call(cmd, **args):
    """One request to the scheduler crate (crates/sched/src/cli/api.rs); ValueError with its message."""
    return request(c2trace.c2build.name(), cmd, args)


def request(build, cmd, args, oprows=None):
    req = json.dumps(dict(req={cmd: args or None}, oprows=oprows))
    return json.loads(c2trace.engine().sched_call(c2trace.ROOT, build, req))


def start(tool, argv):
    """`c2scope TOOL ARGV` -> its exit status."""
    sys.stdout.flush()
    return subprocess.call([c2trace.engine_exe(), tool] + list(argv), env=dict(os.environ, C2_BUILD=c2trace.c2build.name()))


def traced_for_ltcg(src, hooks, cl, keep, **kw):
    """The compile through c2trace.run_trace (c2ltcg.py replaces the compiler behind it); -> (rc, output, log)."""
    _img, _hk, rc, out, log = c2trace.run_trace(src, hooks, cl, keep=keep, **kw)
    return rc, out, log


def _hooks():
    try:
        return call("hooks")
    except ValueError:               # a partial build table: c2build's note or exit
        return c2trace.c2build.hooks("sched", [])


HOOKS = _hooks()


def parse(log, funcpat):
    """-> [(funcname, pre IL lines, post IL lines, regions)]; region = dict(nodes={tuple: info}, issue=[(cyc, [t..])],
    ready, events, edges=[(from, to, latency, type, producer latency, break kind)], cpu, marked, rates, raw)."""
    out = []
    for f in call("parse", log=log, func=funcpat or ""):
        regions = []
        for r in f["regions"]:
            events = []
            for e in r["events"]:
                (kind, v), = e.items()
                events.append(("add", v) if kind == "Add" else ("sel", v) if kind == "Select" else ("iss", v[0], v[1]))
            regions.append(dict(nodes={int(t): n for t, n in r["nodes"].items()}, issue=[(c, ts) for c, ts in r["issue"]],
                                ready=[e[1] for e in events if e[0] == "add"], events=events,
                                edges=[(e["from"], e["to"], e["lat"], e["typ"], e["plat"], e["kind"]) for e in r["edges"]],
                                cpu=r["cpu"], marked=r["marked"], rates={int(c): n for c, n in r["rates"].items()},
                                raw=r))
        out.append((f["name"], f["pre"], f["post"], regions))
    return out


def instr_text(il, regions=None):
    """tuple -> instruction text; with regions, a code-less node the build table names gets `NAME | (no code)`."""
    got = call("instr_text", pre=il, regions=[r["raw"] for r in regions or ()])
    return {int(t): x for t, x in got.items()}


def short(text):
    return call("short", text=text)


_COST = {}


def op_cost(op):
    """OpSchedInfo[op] = (latency, cost, unit)."""
    if op not in _COST:
        _COST[op] = tuple(call("op_cost", op=op))
    return _COST[op]


def main(argv, ltcg=False):
    if not ltcg:
        return start("c2sched", argv)
    tool, cl = c2trace.split_cl(list(argv))
    import argparse
    ap = argparse.ArgumentParser(prog="c2sched.py", add_help=False)
    for o in ("--func", "--keep", "--log"):
        ap.add_argument(o)
    a, rest = ap.parse_known_args(tool)
    src = next((x for x in rest if not x.startswith("-")), None)
    if a.log or not src:
        return start("c2sched", argv)
    with tempfile.TemporaryDirectory(prefix="c2sched_") as tmp:
        d = a.keep or tmp
        rc, out, _log = traced_for_ltcg(src, HOOKS, cl, d)
        if rc:
            sys.stdout.write(out)
        return start("c2sched", ["--log", os.path.join(d, "c2trace.log"), "--func", a.func or ""]
                     + [x for x in rest if x != src]) or rc


if __name__ == "__main__":
    sys.exit(start("c2sched", sys.argv[1:]))
