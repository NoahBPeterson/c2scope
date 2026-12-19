#!/usr/bin/env python3
"""Spore's source and symbol rules, run with spore-decomp's own modules (a separate process: both repos have a coff.py).

usage: spore_resolve.py markers                 -> JSON {va: [file, ident, flags]} for every `// @ 0x<va>` marker
       spore_resolve.py symbols < JOBS.json     -> JSON [sym|null]; JOBS: [[obj, ident, va, src, size], ..]
markers follows task.py locate (src/game first, `(source in <file>)` pointers skipped) and slice.choose_flags;
symbols is slice.find_symbol, as check.py uses them.
"""
import glob, json, os, re, sys

SP = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "spore-decomp")
sys.path[:0] = [os.path.join(SP, d) for d in ("tools/contrib", "tools/difftest", "tools/matching", "tools/ci")]
import slice as S      # noqa: E402


def markers():
    pat = re.compile(r"(?mi)^//\s*@\s*0x([0-9a-f]+)\b(?![^\n]*\(source in )")
    out = {}
    for d in (os.path.join(SP, "src", "game"), os.path.join(SP, "match", "slices")):
        for f in sorted(glob.glob(os.path.join(d, "**", "*.c*"), recursive=True)):
            if not os.path.isfile(f):
                continue
            hits = pat.findall(open(f, errors="replace").read())
            if not hits:
                continue
            rel = os.path.relpath(f, SP)
            if rel.startswith("src" + os.sep):
                stem = os.path.splitext(os.path.basename(f))[0]
                ident = stem if S.module_dir(stem) else "%s/%s" % (os.path.basename(os.path.dirname(f)), stem)
            else:
                ident = rel.split(os.sep)[2]
            for h in hits:
                va = int(h, 16)
                if va in out:
                    continue
                try:
                    fl, _how = S.choose_flags(ident, va)
                except Exception:
                    fl = None
                out[va] = [f, ident, list(fl) if fl else None]
    json.dump({"%08x" % k: v for k, v in out.items()}, sys.stdout)


def symbols():
    from coff import Coff
    out = []
    for obj, ident, va, src, size in json.load(sys.stdin):
        try:
            sym, _how = S.find_symbol(Coff(obj), ident, int(va, 16), src, orig_size=size)
        except Exception:
            sym = None
        out.append(sym if isinstance(sym, str) else None)
    json.dump(out, sys.stdout)


if __name__ == "__main__":
    {"markers": markers, "symbols": symbols}[sys.argv[1]]()
