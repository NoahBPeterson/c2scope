#!/usr/bin/env python3
"""w8_probe: compile one hand-written candidate and score it against retail bytes.

usage: w8_probe.py <va> <src.cpp> [--flags FLAGS] [--dump]

The candidate is scored with the same machinery as the batch (w8_score: compile_one / score),
so MATCH means CI-safe: same size, zero differing bytes under the reloc mask, and our
relocations covered by retail's. With --dump, prints both side's hex on a size difference.
"""
import json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

import w8_score


def size_of(va):
    """The retail size, from spore-decomp's fingerprints (every residual function has one)."""
    for line in open(os.path.join(ROOT, "..", "spore-decomp", "tools", "ci", "fingerprints.jsonl")):
        r = json.loads(line)
        if r.get("va") == va:
            return r["size"]
    raise SystemExit("no fingerprint for %s" % va)


def main():
    argv = [a for a in sys.argv[1:] if not a.startswith("--")]
    flags = w8_score.DEF_FLAGS
    if "--flags" in sys.argv:
        flags = sys.argv[sys.argv.index("--flags") + 1]
    va, src = argv[0].lower(), argv[1]
    size = size_of(va)
    obj, log = w8_score.compile_one((src, flags, "probe_" + va))
    if obj is None:
        print("CL-ERROR:\n" + log[-1500:])
        return 2
    orig = w8_score.Orig()
    st, diffs = w8_score.score(obj, int(va, 16), size, orig)
    print("%s %s bdiff=%s retail=%d" % (va, st, diffs, size))
    if "--dump" in sys.argv:
        import w8_score as W
        name = "FUN_%s" % va
        secs, syms, _ = W.parse_coff(obj, sizes=True)
        for nm in syms:
            if W.undecorate(nm) == name:
                si, off, msz = syms[nm]
                mine = secs[si]["data"][off:off + msz]
                theirs, _m = orig.bytes_and_mask(int(va, 16), len(mine))
                print(" ours  :", mine.hex(" "))
                print(" retail:", theirs.hex(" "))
                break
    return 0


if __name__ == "__main__":
    sys.exit(main())
