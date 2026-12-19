#!/usr/bin/env python3
"""One function's card: index row, Ghidra decompile, original disassembly.

usage: card.py <bin> <va-hex | mangled-symbol>
       card.py <bin> --module <obj stem>      list a module's functions (va, size, symbol) from the index
"""
import os, re, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from image import Image, ROOT

img = Image(sys.argv[1])
if sys.argv[2] == "--module":
    stem = sys.argv[3].lower()
    for r in img.rows:
        if os.path.basename(r["obj"].replace("\\", "/")).lower().rsplit(".", 1)[0] == stem:
            print("%08x %5d  %s" % (r["va"], r["size"], r["symbol"]))
    sys.exit(0)
key = sys.argv[2]
try:
    va = int(key, 16)
except ValueError:
    va = img.func(key)["va"]
blk = os.path.join(ROOT, "work", "decomp", img.name, "c", "%04x0000.c" % (va >> 16))
if os.path.exists(blk):
    text = open(blk, encoding="utf-8", errors="replace").read()
    m = re.search(r"/\* ==== [^\n]* @ %08x ==== \*/\n(.*?)(?=/\* ==== |\Z)" % va, text, re.S)
    print(m.group(1).strip() if m else "(no decompile at %08x)" % va)
else:
    print("(no decompile: run tools/ghidra_analyze.py %s)" % img.name)
print()
subprocess.run([sys.executable, os.path.join(ROOT, "tools", "disasm.py"), sys.argv[1], "%x" % va])
