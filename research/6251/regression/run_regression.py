#!/usr/bin/env python3
"""CLI for the synthetic PowerPC alignment regression suite (standard library only).

usage: python -B research/6251/regression/run_regression.py [--impl both|research|ppcalign]
                                                           [--case SUBSTRING] [--json PATH]
                                                           [--list] [--no-probes]

Default: runs every case against both implementations and prints a human summary.
--json PATH writes the deterministic machine-readable report; PATH '-' prints the JSON only.
Exit status: 0 all expectations and build-table probes pass; 1 regression; 2 usage/harness error.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import fixtures        # noqa: E402
import harness         # noqa: E402


def main(argv=None):
    ap = argparse.ArgumentParser(add_help=True, description="Synthetic PowerPC alignment regression suite")
    ap.add_argument("--impl", choices=("both", "research", "ppcalign"), default="both")
    ap.add_argument("--case", default=None, help="run only cases whose id contains this substring")
    ap.add_argument("--json", dest="json_path", default=None, metavar="PATH",
                    help="write deterministic JSON report to PATH ('-' for stdout JSON only)")
    ap.add_argument("--list", action="store_true", help="list registered cases and exit")
    ap.add_argument("--no-probes", action="store_true", help="skip subprocess build-table probes")
    args = ap.parse_args(argv)

    if args.list:
        for c in fixtures.CASES:
            print("%-52s %-18s %s" % (c.id, c.category, c.title))
        return 0

    impls = harness.IMPL_IDS if args.impl == "both" else (args.impl,)
    try:
        report = harness.build_report(impls, case_filter=args.case, probes=not args.no_probes)
    except Exception as exc:
        print("regression harness error: %s: %s" % (type(exc).__name__, exc), file=sys.stderr)
        return 2

    text = harness.dump_report(report)
    if args.json_path == "-":
        sys.stdout.write(text)
    else:
        if args.json_path:
            Path(args.json_path).write_text(text, encoding="utf-8", newline="\n")
        print(harness.format_summary(report))
    return report["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
