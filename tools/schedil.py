#!/usr/bin/env python3
"""Scheduler-INPUT inverse (x64, cl 17.00): which pre-schedule IL order of OUR tuples the Schedule model issues in the
original's order.  Doc: docs/c2/sched17.md

usage: schedil.py <src> --func F --asm-vs ORIG.s [--region K] [--json OUT] [--budget N] [--selftest N]
                  [--keep DIR | --from-keep DIR] [-- <cl args>]                        (--c2 17.00)

The tool is `c2scope schedil` (tools/c2rs/crates/sched/src/ilorder.rs; `--help` prints the method and the verdicts).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import c2sched   # noqa: E402

if __name__ == "__main__":
    sys.exit(c2sched.start("schedil", sys.argv[1:]))
