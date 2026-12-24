# lift_lib.py: a library's algorithm written as the library writes it (docs/c2/lift2il.md "Library algorithms"; tools/libforms.py,
# vecinsert.py, vecone.py, vecrange.py, hashins.py). tests/data/lift/lift_lib.cpp is a vector of our own; its members are lifted from the linked image.
def _lib(flags, on="1", only=""):
    r = subprocess.run([sys.executable, "tests/data/lift/lift_lib_run.py", flags, only], capture_output=True, text=True, cwd=HERE,
                       env=dict(os.environ, C2_BUILD="15.00", L2C_LIBFORMS=on, L2C_RULERR="1"))
    try:
        return json.loads(r.stdout.strip().splitlines()[-1])
    except Exception:
        return {"?": (r.stdout + r.stderr)[-300:]}


_all = {"%s::%s" % (c, f): "MATCH" for c in ("Named", "Pair", "Large") for f in ("one", "many", "range")}
_all.update({"Pair::put": "MATCH", "Word::put": "MATCH"})
check("library algorithms: the first lift of a vector's insertions matches", _lib("/O2 /MD /Gy /TP /EHsc /GS-"), _all)
check("library algorithms: the same without exception handling", _lib("/O2 /MD /Gy /TP /GS-", only="Named"),
      {k: v for k, v in _all.items() if k.startswith("Named")})
_off = _lib("/O2 /MD /Gy /TP /EHsc /GS-", "0", "Pair")
check("library algorithms: L2C_LIBFORMS=0 is the plain reading", (len(_off), sum(v == "MATCH" for v in _off.values()) < 3), (4, True))

sys.path.insert(0, os.path.join(HERE, "tools"))
import libforms as _lb, vecinsert as _vi, vecone as _vo

# the evaluation: values as sums, a member's value with the time of its load
_ev = _vi.Eval(["a4"])
_w = _vi.Walk(_ev)
for _s in ("t1 = (int)(*(int*)((char*)self + 4));", "t2 = (int)(((int)(a4 * 3)) * 4);", "*(int*)((char*)self + 4) += (int)12;", "t3 = (int)(*(int*)((char*)self + 4));"):
    _w.stmt(_s)
check("vecinsert.Eval: a * 3 * 4 is a * 12", _ev.env["t2"], _vi.mul(_vi.atom(("p", "a4")), 12))
check("vecinsert.Eval: a member before and after a store are two values", (_vi.mem(_ev.env["t1"], 4), _vi.mem(_ev.env["t3"], 4), _ev.env["t1"] == _ev.env["t3"]),
      (True, True, False))
# a member read before a store is not written as a read behind it
_wr = _vi.Text(4)
_wr.seen = [0]
try:
    _got = _wr.of(_ev.env["t1"])
except _vi.No as _ex:
    _got = str(_ex)
check("vecinsert.Text: a stale member is refused", _got, "a member as it was before a call or store")
# a function that is none of these stays as it is, with the reason
_t = "void __fastcall FUN_00401000(char* self, int edx_unused, int a4, int a8)\n{\n    *(int*)((char*)(self) + 8) = (int)(a4 + a8);\n}\n"
check("libforms.rewrite: another function is left alone", (_lb.rewrite(_t), _vo.why(_t), _vi.why(_t)), (None, "no test for room", "signature"))

# a leaf that only reads gets a body; one that writes, calls or names a global does not
import types
import leafbody as _lf
class _Code:
    def __init__(self, hexa):
        self.b = bytes.fromhex(hexa)
    def insns(self, va, n):
        import capstone
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        md.detail = True
        return list(md.disasm(self.b[va - 0x401000:va - 0x401000 + n], va))
check("leafbody.only_reads: compare two words; store one; load a global",
      [_lf.only_reads(_Code(h), 0x401000) for h in ("8b4424048b4c24088b003b010f94c0c3", "8b4424048b4c2408890833c0c3", "a10020400083f8010f94c0c3")],
      [16, None, None])

# a variable in the home that cl also uses for a placement address: only cl's own store in front of the state goes
sys.path.insert(0, os.path.join(HERE, "tools"))
import il2c_lift as _il
_s = ["    *(int*)&(a4) = (int)(t1);", "    __EH(1);", "    t2 = (int)FUN_00401000(t1);", "    __EH(-1);", "    *(int*)&(a4) = (int)(t2);",
      "    FUN_00402000(t1);", "    *(int*)((char*)(t3)) = (int)((int)(a4));"]
check("il2c_lift._placement_copies: the variable's own store stays", _il._placement_copies(_s, 4, 1), _s[1:])
