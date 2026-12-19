#!/usr/bin/env python3
"""Mount & Blade's symbol rule, run with mountandblade-decomp's own modules (a separate process: both repos have a
coff.py / cmpobj.py of their own). corpus.py runs it with that checkout's .venv python, in that checkout.

usage: mb_resolve.py symbols < JOBS.json   -> JSON [{"syms": [NAME, ..], "how": H}, ..]; JOBS: [[obj, va, src, size], ..]
How tools/matching/chk.py binds a VA to an object symbol (its --symbol overrides are per call, never stored):
  manif   the source's own manifest sidecar row for the VA (chk.manifest_syms)
  marker  the definition after the source's `// @ 0x<va>` marker, matched on its qualified name (chk.marker_syms;
          several overloads can match: all are returned, the caller scores them)
  ~size   neither: every function symbol of a similar size (|n - size| <= max(8, size // 8)); the caller keeps the
          one with the fewest differing bytes, as chk does (a guess)
  none    no candidate at all
"""
import json, os, sys

MB = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "mountandblade-decomp")
MB = os.environ.get("MB_ROOT", MB)
sys.path[:0] = [os.path.join(MB, d) for d in ("tools/matching", "tools/difftest", "tools/common")]
import chk               # noqa: E402
from cmpobj import parse_coff   # noqa: E402


def functions(obj):
    """{name: size} of the object's function symbols (chk.build_funcs: to the next symbol, trailing int3 dropped)."""
    secs, syms = parse_coff(obj)
    starts = {}
    for si, off in syms.values():
        starts.setdefault(si, set()).add(off)
    out = {}
    for name, (si, off) in syms.items():
        if name.startswith(chk.SKIP) or not (0 <= si < len(secs)) or secs[si] is None:
            continue
        nxt = sorted(o for o in starts[si] if o > off)
        mine = secs[si]["data"][off:nxt[0] if nxt else len(secs[si]["data"])]
        if nxt:
            mine = mine.rstrip(b"\xcc")
        if mine:
            out[name] = len(mine)
    return out


def symbols():
    out, cache = [], {}
    for obj, va, src, size in json.load(sys.stdin):
        v = int(va, 16)
        try:
            if obj not in cache:
                cache[obj] = functions(obj)
            funcs = cache[obj]
            names = list(funcs)
            man = chk.manifest_syms(src)
            if man.get(v) in funcs:
                out.append({"syms": [man[v]], "how": "manif"})
                continue
            bound = chk.marker_syms(src, v, names)
            if bound:
                out.append({"syms": bound, "how": "marker"})
                continue
            near = [n for n, k in funcs.items() if abs(k - size) <= max(8, size // 8)]
            out.append({"syms": near, "how": "~size" if near else "none"})
        except Exception as e:
            out.append({"syms": [], "how": "error: %s: %s" % (type(e).__name__, str(e)[:120])})
    json.dump(out, sys.stdout)


if __name__ == "__main__":
    {"symbols": symbols}[sys.argv[1]]()
