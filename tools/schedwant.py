#!/usr/bin/env python3
"""Scheduler inverse: which DAG changes give the issue order the original has.  Doc: docs/c2/sched.md

usage: schedwant.py <src> --func F --asm-vs ORIG.s [--asm-func F] [--region K] [--depth 1|2] [--keep DIR | --from-keep DIR] [-- <cl args>]
       schedwant.py <src> --func F --asm-vs ORIG.s --dagdiff [--region K] [-- <cl args>]
       schedwant.py <src> --func F --region K --want-lex 1,2,4,3,... [-- <cl args>]
       schedwant.py <src> --func F --image GAME.pe --va VA [--size N] [-- <cl args>]     Xbox 360

The tool is `c2scope schedwant` (tools/c2rs/crates/sched; `--help` prints the method and every edit). This module starts
it and gives c2force.py the region reading it shares with the tool.
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import c2sched   # noqa: E402
import c2trace   # noqa: E402


def etype(t):
    return c2sched.call("etype", t=t)


class Region:
    """One x86 region of c2sched.parse: N = {tuple: node}, order = the issued tuples."""

    def __init__(self, r, txt):
        self.raw, self.txt = r["raw"], txt
        self.N = {t: dict(n) for t, n in r["nodes"].items() if t}
        self.args = dict(region=self.raw, txt=txt)
        got = c2sched.call("region", **self.args)
        self.order, self._holds = got["order"], {(a, b) for a, b in got["holds"]}

    def holds(self):
        """{(producer, consumer)}: the edges that hold the consumer back."""
        return self._holds

    @property
    def edges(self):
        """[(from, to, latency, type)] of the traced DAG."""
        return [(e["from"], e["to"], e["lat"], e["typ"]) for e in self.raw["edges"]]

    def replay(self, edges):
        """The tuples in the order the model issues them under this DAG."""
        return c2sched.call("replay", region=self.raw, edges=[list(e) for e in edges])


def anchor_map(ours, orig, text=False):
    """{our listing index: orig index} over the aligned instructions."""
    got = c2sched.call("anchor_map", ours=[list(x) for x in ours], orig=[list(x) for x in orig], text=text)
    return {int(k): v for k, v in got.items()}


def final_offsets(log, func, hk):
    """{tuple id: listing offset} from the final IL at @Encode@4 (hook index hk)."""
    return {int(k): v for k, v in c2sched.call("final_offsets", log=log, func=func, hk=hk).items()}


def want_from_orig(reg, orig, ours=None, amap=None):
    """(tuple order, original window start, instructions matched) or None, by instruction keys."""
    got = c2sched.call("want_from_orig", orig=[list(x) for x in orig], ours=ours and [list(x) for x in ours.cs],
                       amap=amap, **reg.args)
    return got and (got["order"], got["start"], got["matched"])


def want_from_listing(reg, offmap, ours, orig, amap, near=8, loose=False):
    """The same, read through our listing (reg.window: the two stretches' instruction counts)."""
    got, reg.window = c2sched.call("want_from_listing", offmap=offmap, ours=dict(cs=[list(x) for x in ours.cs],
                                   addrs=list(ours.addrs)), orig=[list(x) for x in orig], amap=amap, loose=loose,
                                   **reg.args)
    return got and (got["order"], got["start"], got["matched"])


def dagdiff(reg, want, name=None, region=None, say=print):
    """Our DAG against the original's order: says what blocks it; -> the blocking edges (from, to, latency, type)."""
    out, block = c2sched.call("dagdiff", want=list(want), name=name, k=region, **reg.args)
    for line in out.splitlines():
        say(line)
    return block


LTCG = False    # set by c2ltcg.py: the compile goes through its c2trace.run_tool


def main(argv):
    if not LTCG:
        return c2sched.start("schedwant", argv)
    tool, cl = c2trace.split_cl(list(argv))
    import argparse
    ap = argparse.ArgumentParser(prog="schedwant.py", add_help=False)
    for o in ("--func", "--keep", "--from-keep", "--asm-vs", "--asm-func", "--image", "--va", "--size", "--want-src",
              "--region", "--want-lex", "--depth", "--top"):
        ap.add_argument(o)
    a, rest = ap.parse_known_args(tool)
    src = next((x for x in rest if not x.startswith("-")), None)
    if a.from_keep or not src:
        return c2sched.start("schedwant", argv)
    with tempfile.TemporaryDirectory(prefix="schedwant_", ignore_cleanup_errors=True) as tmp:
        d = a.keep or tmp
        if c2trace.c2build.get("arch") == "x64":
            os.environ.setdefault("C2TRACE_ILPAS", "1")
            cl = cl or ["/O2"]
        rc, out, _log = c2sched.traced_for_ltcg(src, c2sched.call("schedwant_hooks"), cl, d, quiet=True)
        if rc:
            sys.stdout.write(out)
        return c2sched.start("schedwant", tool + ["--from-keep", d, "--"] + cl) or rc


if __name__ == "__main__":
    sys.exit(c2sched.start("schedwant", sys.argv[1:]))
