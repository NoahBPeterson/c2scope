# tools/relcheck.py: byte-exact with relocations masked, but do the addresses agree? The "original" is a compile of the
# same source linked by hand: names at the address they end in, the object's own data at 0x500000 and up
_RC = r'''
import json, os, re, struct, sys, tempfile
sys.path.insert(0, "tools")
import clbatch, coff, relcheck as R
HEAD = 'extern "C" { extern int g_00402000, g_00402010, g_00402020; extern float g_00403000, g_00403010; int f(int, const char*); float h(float); }\n'
def comp(d, n, body):
    p = os.path.join(d, n)
    open(p + ".cpp", "w").write(HEAD + body)
    return clbatch.compile_many([(p + ".cpp", "/O2 /GS- /arch:SSE /Gy /MT", "relcheck_" + n)])[0][0]
class Img:
    def __init__(self, obj, fn, va):
        secs, fs, _ = coff.parse_coff(obj, sizes=True)
        syms, self.mem, at, top = R.symbols(obj), {}, {}, [0x500000]
        def put(si):
            if si not in at:
                at[si] = top[0]; top[0] += (len(secs[si]["data"]) + 31) & ~15
                self.mem[at[si]] = bytearray(secs[si]["data"])
            return at[si]
        si, off, _n = fs[fn]
        code = bytearray(secs[si]["data"])
        for v, k, t in secs[si]["relocs"]:
            nm, ss, val = syms[k]
            m = R.HEX.search(R.ident(nm))
            a = int(m[1], 16) if m else va + val - off if ss == si else put(ss) + val if ss is not None else 0x600000 + 64 * k
            x = struct.unpack_from("<I", code, v)[0] + a - (va + v - off + 4 if t == R.REL32 else 0)
            struct.pack_into("<I", code, v, x & 0xffffffff)
        self.mem[va], self.size = code[off:], len(code) - off
    def bytes_at(self, a, n):
        for b, d in self.mem.items():
            if b <= a < b + len(d): return bytes((d + b"\0" * n)[a - b:a - b + n])
        return b""
out = {}
CASES = {
    "arms": ("int F(int a) { if (a == 1) f(g_00402000, 0); else f(g_00402010, 0); return a; }", [("00402000", "@2"), ("00402010", "00402000"), ("@2", "00402010")]),
    "mul": ("float F() { return h(g_00403000 * g_00403010) + 1; }", [("g_00403000 * g_00403010", "g_00403010 * g_00403000")]),
    "sub": ("float F() { return h(g_00403000 - g_00403010) + 1; }", [("g_00403000 - g_00403010", "g_00403010 - g_00403000")]),
    "real": ("float F() { return h(g_00403000 * 1.5f); }", [("1.5f", "2.5f")]),
    "text": ("int F(int a) { return f(a, \"one\") + a; }", [("one", "two")]),
    "table": ("int F(int a) { switch (a) { case 0: return f(1, 0); case 1: return f(2, 0); case 2: return f(1, 0); case 3: return f(9, 0); case 4: return f(2, 0); } return 7; }", []),
}
with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as d:
    for n, (src, edits) in CASES.items():
        o = comp(d, n, src)
        fn = next(s for s in coff.parse_coff(o)[1] if s.startswith("?F@@"))
        img, y = Img(o, fn, 0x401000), src
        for a, b in edits: y = y.replace(a, b)
        o2 = comp(d, n + "2", y)
        same = R.check(o, fn, 0x401000, img.size, img)
        w = R.check(o2, fn, 0x401000, img.size, img)[0]
        out[n] = [len(same[0]), same[2] > 0, len(w)]
print(json.dumps(out))
'''
_r = subprocess.run([sys.executable, "-c", _RC], capture_output=True, text=True, cwd=HERE, env=dict(os.environ, C2_BUILD="15.00"))
try:
    _got = json.loads(_r.stdout.strip().splitlines()[-1])
except Exception:
    _got = {"error": _r.stderr[-400:]}
for _n, _what, _want in (("arms", "an if's two arms with each other's global", [0, True, 2]),
                         ("mul", "a product's operands in the other order are the same value", [0, True, 0]),
                         ("sub", "a difference's are not", [0, True, 2]),
                         ("real", "another float constant", [0, True, 1]), ("text", "another string", [0, True, 1]),
                         ("table", "a jump table and its entries", [0, True, 0])):
    check("relcheck: " + _what, _got.get(_n, _got.get("error")), _want)
