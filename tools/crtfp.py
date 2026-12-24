#!/usr/bin/env python3
"""Fingerprints of the CRT's x87 math helpers (`__CIsqrt`, `__CIexp`, ...), so lift2il can name a statically linked
one in a retail binary: cl calls them with the argument in st0 (st1, st0 for pow / atan2 / fmod) and the result in
st0, e.g. `fld qword [x]; call __CIsqrt` for `sqrt(x)` at /O2 (F3 0xcf74a0).

usage: crtfp.py build [--out tools/crtfp.json]     link one test exe per function (/MT, the toolchain's libcmt) and
                                                    record each helper's stub and the two routines it calls
                                                    (C2_BUILD=13.10: VS2003's library, added beside VS2005's)
       crtfp.py match BINARY VA                     which helper VA is, if any

A fingerprint is the stub's first 6 instructions and the first 14 of each routine it calls, with addresses
(4+ hex digits) erased: the library code is the same in every binary linked against that CRT. Most VS2005 helpers share
one stub (`cmp [__sse2_available], 0; je ..`), and asin / acos differ only by an fxch: `x87` is what tells them apart
(the x87 routine behind the stub). A helper that two entries fit is named by neither.
"""
import json, os, subprocess, sys, tempfile
import textre as re

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
FUNCS = {"sqrt": 1, "exp": 1, "log": 1, "log10": 1, "sin": 1, "cos": 1, "tan": 1, "asin": 1, "acos": 1,
         "atan": 1, "sinh": 1, "cosh": 1, "tanh": 1, "pow": 2, "atan2": 2, "fmod": 2}
DB = os.path.join(HERE, "crtfp.json")


def canon(img, va, n):
    return [re.sub(r"0x[0-9a-f]{4,}", "A", "%s %s" % (i.mnemonic, i.op_str)) for i in img.insns(va, 160)[:n]]


def callees(img, va):
    return [int(i.op_str, 16) for i in img.insns(va, 40)[:6] if i.mnemonic == "call" and i.op_str.startswith("0x")]


def body(img, va, n=48):
    """The first n instructions of the straight listing at va, up to its first `ret`."""
    out = canon(img, va, n)
    k = next((k for k, x in enumerate(out) if x.startswith("ret")), len(out))
    return out[:k + 1]


def x87_body(img, va):
    """What tells the helpers with one stub apart: the x87 routine behind the SSE2 dispatch (`cmp [sse2], 0; je X`) and
    the whole of what it calls; the name in the table a `mov edx, TABLE; jmp dispatcher` stub hands on."""
    i = img.insns(va, 32)[:2]
    if len(i) == 2 and i[0].mnemonic == "mov" and i[0].op_str.startswith("edx, 0x") and i[1].mnemonic == "jmp":
        o = img.off(int(i[0].op_str.split(", ")[1], 16))
        t = bytes(img.data[o:o + 16]) if o is not None else b""
        m = re.search(rb"[a-z][a-z0-9]{2,7}", t)
        return ["table " + (m.group(0).decode() if m else "?")]
    if len(i) == 2 and i[0].mnemonic == "cmp" and i[1].mnemonic == "je" and i[1].op_str.startswith("0x"):
        va = int(i[1].op_str, 16)
    return [canon(img, va, 6)] + [body(img, c) for c in callees(img, va)]


def fingerprint(img, va):
    return {"stub": canon(img, va, 6), "cores": [canon(img, c, 14) for c in callees(img, va)],
            "x87": x87_body(img, va)}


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
    key = {"13": "vs2003-libcmt", "14": "vs2005-libcmt", "15": "vs2008-libcmt"}.get(
        os.environ.get("C2_BUILD", "14").split(".")[0], "other-libcmt")
    old = json.load(open(out)) if os.path.exists(out) else {}
    json.dump(dict(old, **{key: db}), open(out, "w"), indent=1)
    print("wrote", out)


_DB = None


def imports(img):
    """{address of an import slot: name}"""
    pe = getattr(img, "pe", None)
    if pe is None:
        return {}
    if not hasattr(img, "_iat"):
        import pefile
        img._iat, img._iat_dll = {}, {}
        try:
            pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
            for e in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
                for imp in e.imports:
                    if imp.name:
                        img._iat[imp.address] = imp.name.decode()
                        img._iat_dll[imp.address] = (e.dll or b"").decode()
        except Exception:
            pass
    return img._iat


def import_dll(img, addr):
    """The name of the DLL the import slot at addr is filled from, "" when it is none"""
    imports(img)
    return getattr(img, "_iat_dll", {}).get(addr, "")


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
    """(name, args) of the x87 helper at va from the name its own code carries (for matherr), None when it is a function
    of the same family that takes its arguments on the stack (`pow` beside `__CIpow`), False when it is neither. The
    stubs of ten of them are alike to the last instruction the fingerprint looks at (`__CIexp`, `__CIlog`, `__CIpow`,
    `sin`, ..: the test for SSE2), so what they do next decides: `mov edx, TABLE; jmp core` with a TABLE that starts with
    the counted name (and has the argument count at +13), or a store of st0 (st1 first when there are two arguments)
    and a core that names itself."""
    def text(a, n=9):
        o = img.off(a & 0xFFFFFFFF) if a else None
        return bytes(img.data[o:o + n]) if o is not None else b""

    def at(a, n=80):
        return img.insns(a, n)
    ins = at(va)
    if len(ins) > 1 and ins[0].mnemonic == "cmp" and ins[1].mnemonic == "je":
        ins = at(int(ins[1].op_str, 16))                      # (its way without SSE2)
    if len(ins) < 3:
        return False
    t = re.match(r"^edx, 0x([0-9a-f]+)$", ins[0].op_str) if ins[0].mnemonic == "mov" else None
    if t and ins[1].mnemonic == "jmp" and ins[1].op_str.startswith("0x"):
        d = text(int(t.group(1), 16), 14)
        f = d[1:1 + d[0]].decode("latin1") if len(d) == 14 and d[0] < 8 else ""
        if FUNCS.get(f) != (d[13] if len(d) == 14 else 0):
            return False
        core = at(int(ins[1].op_str, 16))
        for _hop in range(3):                                 # (tanh's goes through cosh's `jmp core`)
            if core and core[0].mnemonic == "jmp" and core[0].op_str.startswith("0x"):
                core = at(int(core[0].op_str, 16))
        return None if any(i.mnemonic == "push" and "[ebp" in i.op_str for i in core[:8]) else (f, FUNCS[f])
    k = [i.mnemonic + " " + i.op_str for i in ins[:5]]
    two = k[1:3] == ["fxch st(1)", "fstp qword ptr [esp]"]
    if not re.match(r"^sub esp, ", k[0]) or not (two or k[1] == "fst qword ptr [esp]"):
        plain = k[0].startswith("lea edx, [esp + ")           # `lea edx, [esp + 4]; call load`: its own stack arguments
        return None if plain and ins[1].mnemonic == "call" and _name(img, ins[0].address, text) else False
    f = _name(img, ins[0].address, text)
    return (f, FUNCS[f]) if f and FUNCS[f] == 1 + two else False


def _name(img, va, text):
    """The name of a math function the code from va on points at (`lea ecx, [name]`), through its calls and jumps."""
    todo, seen = [va], set()
    while todo and len(seen) < 400:
        for i in img.insns(todo.pop(0), 400):
            if i.address in seen:
                break
            seen.add(i.address)
            for a in re.findall(r"0x([0-9a-f]{6,8})", i.op_str) if i.mnemonic in ("lea", "mov", "push") else ():
                f = text(int(a, 16)).split(b"\0")[0].decode("latin1")
                if f in FUNCS:
                    return f
            if i.mnemonic in ("ret", "int3"):
                break
            if (i.mnemonic[0] == "j" or i.mnemonic == "call") and i.op_str.startswith("0x"):
                todo.append(int(i.op_str, 16))
            if i.mnemonic == "jmp":
                break
    return None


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
        got = named(img, va)
        if got is not False:
            return got
        fp = fingerprint(img, va)
    except Exception:
        return None
    found = set()
    for crt in _DB.values():
        for name, e in crt.items():
            if fp["stub"] == e["stub"] and fp["cores"] == e["cores"] and fp["x87"] == e["x87"]:
                found.add((name, e["args"]))
    return found.pop() if len(found) == 1 else None      # (two helpers that look alike: neither)


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "build":
        build(sys.argv[sys.argv.index("--out") + 1] if "--out" in sys.argv else DB)
    elif len(sys.argv) == 4 and sys.argv[1] == "match":
        from w8_emit import Image
        print(match(Image(sys.argv[2]), int(sys.argv[3], 16)))
    else:
        sys.exit(__doc__)
