# tools/liftil.py (a miss split: the original's IL against ours), framecopy.py and lift2il's alignment filler
sys.path.insert(0, os.path.join(HERE, "tools"))
_r = subprocess.run([sys.executable, "-c", r'''
import sys, json; sys.path.insert(0, "tools")
import capstone, lift2il, liftil, framecopy
out = {}
class Img:
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.detail = True
    code = bytes.fromhex("578b7c240833c08bff403bc77cfb5fc3")     # push edi; mov edi, [esp+8]; xor eax, eax; mov edi, edi;
    def insns(self, va, n):                                       # L: inc eax; cmp eax, edi; jl L; pop edi; ret
        return list(self.md.disasm(self.code[va - 0x401000:va - 0x401000 + n], va)) if va >= 0x401000 else []
    def off(self, va): return None
    def reloc_at(self, va): return False
il = lift2il.Lifter(Img(), 0x401000, len(Img.code), set()).run()
p = [l for l in il if " OPCMP " in l][0]
bound = p.split()[-1]
out["filler"] = any(" OPASSIGN " in l and "| %s <- _a4:" % bound in l for l in il)
want = ["I 1 OPASSIGN 0 0 | t1001:1004 <- [_this:1004+8]:1004",
        "I 2 OPCMP 0 0 | t1:9000 <- t1001:1004 0:1004", "I 2 OPBRANCH 0 0 |  <- s0:0 t1:9000 -> ; cc=e s0=L9",
        "L 3", "I 3 OPASSIGN 0 0 | t1002:1004 <- t1001:1004", "I 4 OPASSIGN 0 0 | [t1002:1004+4]:1004 <- %s:1004",
        "L 9", "I 9 OPRET 0 0 |  <- "]
ours = ["I e1 lea 5 0 | t128:1004 <- [_self:1004+8]:1004 _self:1004 ; s0=&",
        "I e2 OPASSIGN 5 0 | _t1001:1004 <- [t128:1004+0]:1004 t128:1004",
        "I e3 OPCMP 6 0 | t65:9000 <- _t1001:1004 0:1004", "I e4 OPBRANCH 6 0 | <- s0:0 t65:9000 -> ; cc=ne s0=Le8",
        "I e5 OPRET 7 0 | <- ", "L e8", "I e9 lea 8 0 | t132:1004 <- [_t1001:1004+4]:1004 _t1001:1004 ; s0=&",
        "I ea OPASSIGN 8 0 | [t132:1004+0]:1004 <- 7:1004 t132:1004", "I eb OPRET 9 0 | <- "]
ro = lambda va, n: None
out["same"] = liftil.match_il([l.replace("%s", "7") for l in want], ours, ro)
out["store"] = [d[0] for d in liftil.match_il([l.replace("%s", "6") for l in want], ours, ro)]
t = """extern "C" void __fastcall F(char* self, int edx_unused, float a4)
{
    float v_l12;
    float v_l8;
    int t1;
    int t2;
    v_l12 = (float)(a4);
    t1 = (int)((*(int*)&v_l12));
    v_l8 = (float)(0.0f);
    t2 = (int)((*(int*)&v_l8));
    *(int*)((char*)(self) + 12) = (int)(t1);
    *(int*)((char*)(self) + 16) = (int)(t2);
    return;
}
"""
r = framecopy.rewrite(t)
out["framecopy"] = [x in r for x in ("v_g12.f0 = (float)(a4);", "*(il2c_fs2*)((char*)(self) + 12) = v_g12;")] + ["t1" in r]
out["framecopy, escaped"] = framecopy.rewrite(t.replace("    return;", "    FUN_1((int)&v_l12);\n    return;")) is None
print(json.dumps(out))
'''], capture_output=True, text=True, cwd=HERE, env=dict(os.environ, C2_BUILD="15.00"))
try:
    _got = json.loads(_r.stdout.strip().splitlines()[-1])
except Exception:
    _got = {"error": _r.stderr[-400:]}
check("lift2il: alignment filler (mov edi, edi) is not a write: the loop bound keeps its variable", _got.get("filler"), True)
check("liftil: the same code in both IL dialects has no difference", _got.get("same", _got), [])
check("liftil: a store of another value is one difference", _got.get("store"), ["store"])
check("framecopy: a frame structure copied out by dwords is one assignment", _got.get("framecopy"), [True, True, False])
check("framecopy: none when a field's address escapes", _got.get("framecopy, escaped"), True)
