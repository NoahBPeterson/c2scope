# the form a value had in the source, read off the code (tools/valform.py): invented functions compiled, lifted from their
# own bytes, the first text scored; and each rule on invented lifted text with invented instructions
_r = subprocess.run([sys.executable, "-c", """
import sys, json
sys.path.insert(0, 'tools')
import il2c_od, il2c_lift
unit = il2c_lift.unit
def first(*a, **k):
    t, lf = unit(*a, **k)
    lf.alt_variants = None
    lf.goto_variants = [('first', t)] if getattr(lf, 'goto_variants', None) else []
    return t, lf
il2c_lift.unit = first
print(json.dumps(il2c_od.selfcheck('tests/data/lift/lift_valform.cpp', '/O2 /MD /Gy /TP /arch:SSE /fp:fast /GS-')))
"""], capture_output=True, text=True, cwd=HERE, env=dict(os.environ, C2_BUILD="15.00"))
try:
    _got = json.loads(_r.stdout.strip().splitlines()[-1])
except Exception:
    _got = {"?": _r.stderr[-300:]}
check("valform: the first C++ of each function compiles to its own bytes", (len(_got), {k: v for k, v in _got.items() if v != "MATCH"}), (4, {}))

import types
sys.path.insert(0, os.path.join(HERE, "tools"))
import valform as _v


def _ins(*ls):
    return types.SimpleNamespace(img=None, ins=[types.SimpleNamespace(
        address=0x1000 + 4 * k, mnemonic=l.split(" ", 1)[0], op_str=(l.split(" ", 1) + [""])[1], operands=()) for k, l in enumerate(ls)])


_T = "extern \"C\" void __cdecl f(int a4)\n{\n    __int64 t1;\n    __int64 t2;\n    int t3;\n    t2 = (__int64)(t1 >> (int)32);\n    t3 = (int)(t2);\n}\n"
check("valform.hi64: no sign word in the code, an unsigned shift", "(unsigned __int64)t1 >>" in (_v.hi64(_T, _ins("mov eax, edx", "ret")) or ""), True)
check("valform.hi64: the code has the sign word", _v.hi64(_T, _ins("mov eax, edx", "sar eax, 0x1f", "ret")), None)
check("valform.hi64: used as 64 bits", _v.hi64(_T.replace("(int)(t2)", "g(t2)"), _ins("ret")), None)

_T = "    if (((unsigned char)(*(unsigned char*)((char*)(t1) + 72))) == (unsigned char)0) {"
check("valform.tested: al read by the test alone", "volatile" in (_v.tested(_T, _ins(
    "mov al, byte ptr [ecx + 0x48]", "push esi", "test al, al", "mov eax, 1", "ret")) or ""), True)
check("valform.tested: al is read again", _v.tested(_T, _ins(
    "mov al, byte ptr [ecx + 0x48]", "test al, al", "mov byte ptr [edx], al", "ret")), None)

_T = "{\n    int t2;\n    t2 = (int)(t1 + (int)52);\n    f(t2);\n}"
check("valform.targets: the base is dead", "__restrict" in (_v.targets(_T, _ins(
    "lea eax, [esi + 0x34]", "push eax", "call 0x2000", "pop esi", "ret")) or ""), True)
check("valform.targets: the base is read after the call", _v.targets(_T, _ins(
    "lea eax, [esi + 0x34]", "push eax", "call 0x2000", "mov eax, esi", "pop esi", "ret")), None)

_T = """extern "C" int __cdecl FUN_00401000(...);

extern "C" bool __fastcall f(char* self, int edx_unused, int a4)
{
    int t1;
    int t2;
    int t3;
    int t4;
    t1 = (int)((int)(self));
    t2 = (int)(*(int*)((char*)(t1) + 12));
    t3 = (int)FUN_00401000((unsigned int)(((int)(*(int*)((char*)(t1) + 8)))), (unsigned int)(t2), (unsigned int)(((int)((int)&a4))), (unsigned int)(((int)(*(unsigned char*)((char*)(t1) + 20)))));
    if (t3 == t2 || !((unsigned int)(a4) >= (unsigned int)*(int*)((char*)(t3)) && (t4 = (int)(t3 + (int)8), t3 != t4))) {
        t3 = (int)(t2);
    }
    return t3 != t2;
}"""
_lf = types.SimpleNamespace(img=object(), ins=[])
_keep, _v._reads_only = _v._reads_only, lambda img, va: True
_x = _v.sorted_find(_T, _lf) or ""
check("valform.sorted_find: the members and the lower bound's body", ("->find(*(const unsigned int*)(" in _x, "noinline" in _x, "t3 != t4" in _x), (True, True, False))
_v._reads_only = lambda img, va: False
check("valform.sorted_find: a callee that writes", _v.sorted_find(_T, _lf), None)
_v._reads_only = _keep

_T = """extern "C" float __cdecl f(int a4)
{
    float t1;
    float t2;
    if (a4 > 3) {
        t1 = 1.0f;
        return t1;
    }
    t2 = (float)0;
    return t2;
}"""
_slot = _ins("jle 0x2000", "movss xmm0, dword ptr [0x3000]", "movss dword ptr [esp + 4], xmm0", "fld dword ptr [esp + 4]", "ret")
check("valform.chosen: constants that go through a slot", "return (a4 > 3) ? 1.0f : (float)0;" in (_v.chosen(_T, _slot) or ""), True)
check("valform.chosen: `fld1; ret`", _v.chosen(_T, _ins("jle 0x2000", "fld1", "ret", "fldz", "ret")), None)
