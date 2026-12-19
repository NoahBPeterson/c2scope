#!/usr/bin/env python3
"""The f4decomp pack adapter for unitcompose (local only: not part of the c2scope release).

f4pack:DIR (or --f4pack DIR on any tool) builds the spec from an f4decomp pack (pack.json: name, flags; cl 17.00 x64,
--c2 17.00): the candidate as it is, its `#include "X"` resolved against DIR/include and the checker's shared
include/ (the f4check folder: $F4CHECK_DIR, else ../fo4-decomp/f4check/f4check), and the checker's base flags
/W3 /Gy /Zc:wchar_t /Zc:forScope before the pack's flags; func = pack.json name.
"""
import json, os, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PREFIX = "f4pack:"
OPTION = "--f4pack"
F4_BASE_FLAGS = ["/W3", "/Gy", "/Zc:wchar_t", "/Zc:forScope"]   # what f4check puts before a pack's flags


def f4check_dir():
    d = os.environ.get("F4CHECK_DIR") or os.path.join(os.path.dirname(ROOT), "fo4-decomp", "f4check", "f4check")
    return os.path.abspath(d)


def spec(d):
    """The spec for an f4decomp pack directory (f4check's unit: the candidate itself, two include folders)."""
    d = os.path.abspath(d)
    try:
        pk = json.load(open(os.path.join(d, "pack.json")))
    except (OSError, ValueError) as e:
        sys.exit("f4pack %s: no readable pack.json (%s)" % (d, e))
    inc = [x for x in (os.path.join(d, "include"), os.path.join(f4check_dir(), "include")) if os.path.isdir(x)]
    if not any(x.startswith(f4check_dir()) for x in inc):
        sys.stderr.write("unitcompose: no f4check include/ at %s (set F4CHECK_DIR)\n" % f4check_dir())
    flags = F4_BASE_FLAGS + list(pk.get("flags") or []) + ["/I" + x for x in inc]
    return {"parts": [{"candidate": True, "incdirs": inc}], "flags": flags, "func": pk.get("name") or None,
            "origin": PREFIX + d}
