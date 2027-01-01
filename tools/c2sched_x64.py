#!/usr/bin/env python3
"""The x64 scheduler of cl 17.00 and later, traced: in which order and why each region's instructions were issued.
Doc: docs/c2/sched17.md.

usage: c2sched_x64.py SRC --func F [--ready] [--check] [--predict] [--il] [--raw] [-- <cl args>]     (--c2 17.00/19.29/19.38)
       c2sched_x64.py diff SRC [--func F] [--verbose] [--json OUT] [--keep DIR] [-- <cl args>]       (--c2 17.00/19.16/19.29/19.38)
       c2sched_x64.py EXPORT.json [--predict]          (an --export file: no compile)

The tool is `c2scope c2sched64` (tools/c2rs/crates/sched/src/x64; `--help` prints what every column means). This module
starts it.
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import c2sched   # noqa: E402
import c2trace   # noqa: E402


SLOT = 10       # the index of the stack slot probe (build tables with slot=True)


def hooks(ready, il=False):
    """The x64 scheduler probes of the selected build."""
    return c2sched.call("hooks64", ready=ready, il=il)


def parse(log):
    """A trace of hooks() -> [{func, regions, model?}], the shape `--export` writes."""
    return c2sched.call("parse_x64", log=log)


def _opsched_k8_meta():
    """(OpSchedInfoK8, the opcode name table, the opcode count) of the selected build."""
    return tuple(c2sched.call("opsched_k8"))


def have_c2_1700():
    """The 17.00 c2.dll the model rows are read from is set up here."""
    return c2sched.call("have1700")


LTCG = False    # set by c2ltcg.py: the compile goes through its c2trace.run_tool


def main(argv):
    if not LTCG or argv[:1] == ["diff"]:
        return c2sched.start("c2sched64", argv)
    tool, cl = c2trace.split_cl(list(argv))
    import argparse
    ap = argparse.ArgumentParser(prog="c2sched_x64.py", add_help=False)
    for o in ("--func", "--keep", "--log", "--export"):
        ap.add_argument(o)
    for o in ("--ready", "--il", "--predict"):
        ap.add_argument(o, action="store_true")
    a, rest = ap.parse_known_args(tool)
    src = next((x for x in rest if not x.startswith("-")), None)
    if a.log or not src or src.endswith(".json"):
        return c2sched.start("c2sched64", argv)
    il = a.il or a.predict
    if il:      # memory leaves print their points-at-set index
        os.environ.setdefault("C2TRACE_ILPAS", "1")
    with tempfile.TemporaryDirectory(prefix="c2sched64_", ignore_cleanup_errors=True) as tmp:
        d = a.keep or tmp
        rc, out, _log = c2sched.traced_for_ltcg(src, hooks(a.ready, il), cl or ["/O2"], d,
                                                func=a.func)
        if rc:
            sys.stdout.write(out)
            return rc
        return c2sched.start("c2sched64", tool + ["--log", os.path.join(d, "c2trace.log"), "--"] + cl)


if __name__ == "__main__":
    sys.exit(c2sched.start("c2sched64", sys.argv[1:]))
