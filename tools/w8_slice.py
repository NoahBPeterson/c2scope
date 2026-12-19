"""Copy the wave-8 route-1 emitter's matched functions into spore-decomp as slice dirs.

usage: python3 tools/w8_slice.py <vas-file>            (one 8-hex VA per line)
Each slice: match/slices/s<va>/{s<va>.cpp, manifest.txt, nonmatching.txt} on the spore-decomp
branch that is checked out. Also writes work/scratch/w8b_manifest.txt with all rows for run_all.py.
"""
import os, sys

SPORE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "..", "spore-decomp")
EMIT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "work/scratch/w8_emit")

vas = [l.strip() for l in open(sys.argv[1]) if l.strip()]
rows = []
for va in vas:
    src_path = os.path.join(EMIT, "%s.cpp" % va)
    src = open(src_path).read()
    d = os.path.join(SPORE, "match/slices/s%s" % va)
    os.makedirs(d, exist_ok=True)
    open(os.path.join(d, "s%s.cpp" % va), "w").write(src)
    open(os.path.join(d, "manifest.txt"), "w").write(
        "# source (relative to match/)   symbol   original VA   [cl flags override]\n"
        "slices/s%s/s%s.cpp  FUN_%s  %s  /O2 /MD /Gy /TP /EHsc\n" % (va, va, va, va))
    open(os.path.join(d, "nonmatching.txt"), "w").write("# va  diff-bytes  reason\n")
    rows.append("slices/s%s/s%s.cpp  FUN_%s  %s  /O2 /MD /Gy /TP /EHsc" % (va, va, va, va))
open(os.path.join(EMIT, "..", "w8b_manifest.txt"), "w").write("\n".join(rows) + "\n")
print("wrote %d slices" % len(vas))
