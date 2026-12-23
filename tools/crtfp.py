#!/usr/bin/env python3
"""Fingerprints of the CRT's x87 math helpers (`__CIsqrt`, `__CIexp`, ...), so lift2il can name a statically linked
one in a retail binary: cl calls them with the argument in st0 (st1, st0 for pow / atan2 / fmod) and the result in
st0, e.g. `fld qword [x]; call __CIsqrt` for `sqrt(x)` at /O2 (F3 0xcf74a0).

usage: crtfp.py build [--out tools/crtfp.json]     link one test exe per function (/MT, the toolchain's libcmt) and
                                                    record each helper's stub and the two routines it calls
       crtfp.py match BINARY VA                     which helper VA is, if any

A fingerprint is the stub's first 6 instructions and the first 14 of each routine it calls, with addresses
(4+ hex digits) erased: the library code is the same in every binary linked against that CRT.
"""
import json, os, re, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
FUNCS = {"sqrt": 1, "exp": 1, "log": 1, "log10": 1, "sin": 1, "cos": 1, "tan": 1, "asin": 1, "acos": 1,
         "atan": 1, "sinh": 1, "cosh": 1, "tanh": 1, "pow": 2, "atan2": 2, "fmod": 2}
DB = os.path.join(HERE, "crtfp.json")


def canon(img, va, n):
    return [re.sub(r"0x[0-9a-f]{4,}", "A", "%s %s" % (i.mnemonic, i.op_str)) for i in img.insns(va, 160)[:n]]


def callees(img, va):
    return [int(i.op_str, 16) for i in img.insns(va, 40)[:6] if i.mnemonic == "call" and i.op_str.startswith("0x")]


def fingerprint(img, va):
    return {"stub": canon(img, va, 6), "cores": [canon(img, c, 14) for c in callees(img, va)]}


def build(out):
    from w8_emit import Image
    d = tempfile.mkdtemp(prefix="crtfp")
    db = {}
    for f, n in FUNCS.items():
        src = os.path.join(d, "t_%s.cpp" % f)
        open(src, "w").write("#include <math.h>\nvolatile double p = 1.5;\nint main() { double x = p; "
                             "volatile double r = %s(x%s); return (int)r; }\n" % (f, ", (double)p" if n == 2 else ""))
        obj, exe, mp = (os.path.join(d, "t_%s.%s" % (f, e)) for e in ("obj", "exe", "map"))
        msvc = [sys.executable, os.path.join(HERE, "msvc.py")]
        subprocess.run(msvc + ["cl", "/nologo", "/O2", "/MT", "/c", src, "/Fo" + obj], capture_output=True)
        subprocess.run(msvc + ["link", "/nologo", "/MAP:" + mp, "/OUT:" + exe, obj], capture_output=True)
        m = os.path.exists(mp) and re.search(r"\s(__CI%s)\s+([0-9a-f]{8})" % f, open(mp, errors="replace").read())
        if not m or not os.path.exists(exe):
            print("%s: no __CI%s (inlined?)" % (f, f))
            continue
        db[f] = dict(fingerprint(Image(exe), int(m.group(2), 16)), args=n)
        print("%s: %s" % (f, m.group(1)))
    json.dump({"vs2005-libcmt": db}, open(out, "w"), indent=1)
    print("wrote", out)


_DB = None


def imports(img):
    """{address of an import slot: name}"""
    pe = getattr(img, "pe", None)
    if pe is None:
        return {}
    if not hasattr(img, "_iat"):
        import pefile
        img._iat = {}
        try:
            pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
            for e in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
                for imp in e.imports:
                    if imp.name:
                        img._iat[imp.address] = imp.name.decode()
        except Exception:
            pass
    return img._iat


def import_thunk(img, va):
    """The imported name an import thunk (`jmp dword ptr [IAT]`, a /MD binary's `__CIsqrt`) jumps through, else None."""
    try:
        i = img.insns(va, 8)[0]
    except Exception:
        return None
    m = re.match(r"^dword ptr \[(0x[0-9a-f]+)\]$", i.op_str)
    if i.mnemonic != "jmp" or not m or getattr(img, "pe", None) is None:
        return None
    return imports(img).get(int(m.group(1), 16))


def named(img, va):
    """(name, args) from the helper's own code: each one that can fail hands its name to the library's error handler
    (`mov edx, offset record`, the record \\x03exp\\0..; `lea ecx, [name]`). It must take its arguments from the x87 stack
    (`sin` itself takes its from memory). None when the code names no function, or two."""
    import x87flow
    if not hasattr(img, "off") or not hasattr(img, "data") or not x87flow.signature(img, va)[0]:
        return None
    got, todo, seen = set(), [(va, 1)], set()
    while todo and len(seen) < 400:
        a, deep = todo.pop()
        for i in img.insns(a, 400):
            if i.address in seen:
                break
            seen.add(i.address)
            t = int(i.op_str, 16) if re.match(r"^0x[0-9a-f]+$", i.op_str) else None
            if t and (i.mnemonic[0] == "j" or i.mnemonic == "call" and deep):
                todo.append((t, deep - (i.mnemonic == "call")))
            m = re.match(r"^(?:edx, (0x[0-9a-f]{5,})|ecx, \[(0x[0-9a-f]{5,})\])$", i.op_str)
            o = img.off(int(m[1] or m[2], 16)) if m and i.mnemonic in ("mov", "lea") else None
            if o is not None:
                b = img.data[o:o + 12]
                for n in FUNCS:
                    if b.startswith((bytes([len(n)]) + n.encode() + b"\0", n.encode() + b"\0")):
                        got.add(n)
            if i.mnemonic in ("ret", "jmp", "int3"):
                break
    if len(got) != 1:
        return None
    n = got.pop()
    return (n, FUNCS[n]) if x87flow.signature(img, va)[0] == FUNCS[n] else None


def match(img, va):
    """(name, args) of the CRT math helper at va, or None."""
    global _DB
    if _DB is None:
        _DB = json.load(open(DB)) if os.path.exists(DB) else {}
    imp = import_thunk(img, va)
    if imp is not None:
        f = imp[3:] if imp.startswith("_CI") else None
        return (f, FUNCS[f]) if f in FUNCS else None
    try:
        fp = fingerprint(img, va)
    except Exception:
        return None
    hit = [(name, e["args"]) for crt in _DB.values() for name, e in crt.items()
           if fp["stub"] == e["stub"] and fp["cores"] == e["cores"]]
    if len(hit) == 1 and fp["cores"]:
        return hit[0]
    return named(img, va)                                # (most of the stubs are the same: a test for SSE2)


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "build":
        build(sys.argv[sys.argv.index("--out") + 1] if "--out" in sys.argv else DB)
    elif len(sys.argv) == 4 and sys.argv[1] == "match":
        from w8_emit import Image
        print(match(Image(sys.argv[2]), int(sys.argv[3], 16)))
    else:
        sys.exit(__doc__)
