# tools/basearg.py, fltform.py, valplace.py, fpool.py: each rule on invented lifted text with invented instructions
import types
sys.path.insert(0, os.path.join(HERE, "tools"))
import basearg as _b, fltform as _f, valplace as _p, fpool as _fp


def _code(*ls, flags="/O2"):
    return types.SimpleNamespace(flags=flags, ins=[types.SimpleNamespace(
        address=0x1000 + 4 * k, mnemonic=l.split(" ", 1)[0], op_str=(l.split(" ", 1) + [""])[1]) for k, l in enumerate(ls)])


_T = ("struct il2c_vc0 {\n    virtual void s0();\n    virtual void s1(int);\n};\nextern \"C\" void __cdecl f(int a4)\n{\n"
      "    int t1;\n    t1 = a4;\n    ((il2c_vc0*)(t9))->s1((int)(((int)(t1 + (int)4))));\n}\n")
_early = _code("mov edx, dword ptr [ecx]", "lea eax, [esi + 4]", "push eax", "mov eax, dword ptr [edx + 4]", "call eax", "ret")
_late = _code("mov eax, dword ptr [ecx]", "mov eax, dword ptr [eax + 4]", "lea edx, [esi + 4]", "push edx", "call eax", "ret")
check("basearg: the address stands before the slot's load", "->s1((int)&(il2c_B&)*(il2c_D4*)(t1));" in _b.rewrite(_T, _early), True)
check("basearg: the slot's load stands first", _b.rewrite(_T, _late) == _T, True)

_T = "    t1 = (float)(a * 3.0f * 7.0f);"
check("fltform: two constants, two operations", _f.chains(_T, "/O2 /fp:fast"), "    t1 = (float)((a * 3.0f) * 7.0f);")
check("fltform: without /fp:fast cl folds nothing", _f.chains(_T, "/O2"), _T)

_T = ("void f()\n{\n    int t1;\n    int t2;\n    t1 = (int)(*(int*)((char*)(a4) + 60));\n    g(*(int*)((char*)(t1) - 20), *(int*)((char*)(t1) - 24));\n"
      "    t2 = (int)(t1 - (int)24);\n    h(t2);\n}")
_x = _p.header(_T)
check("valplace.header: the stepped pointer first", ("t1" in _x, "g(*(int*)((char*)(t2) + 4), *(int*)((char*)(t2)));" in _x), (False, True))
check("valplace.header: the unstepped one is used after it", _p.header(_T.replace("h(t2)", "h(t2 + t1)")) == _T.replace("h(t2)", "h(t2 + t1)"), True)
_T = ("void f()\n{\n    float t1;\n    float t2;\n    float t3;\n" + "".join(
    "    t%d = (float)(*(float*)((char*)(a4) + %d) - *(float*)((char*)(a8) + %d));\n" % (k + 1, 4 * k + 4, 4 * k) for k in range(3)) + "    g(t1, t2, t3);\n}")
check("valplace.vectors: three neighbours worked out alike", "g(fv1.x, fv1.y, fv1.z);" in _p.vectors(_T), True)
check("valplace.vectors: two of them are not", _p.vectors(_T.replace("+ 12) - ", "+ 12) * ")) == _T.replace("+ 12) - ", "+ 12) * "), True)
check("fpool: the address read far more often is the literal's, the next one a variable", _fp.pick({1: 20, 2: 3, 3: 2}, {1: b"a", 2: b"a", 3: b"b"}.get), frozenset({2}))
check("fpool: no address stands out, none is the literal's", _fp.pick({1: 5, 2: 4}, {1: b"a", 2: b"a"}.get), frozenset({1, 2}))
check("fpool: read often, a literal of another library", _fp.pick({1: 400, 2: 43}, {1: b"a", 2: b"a"}.get), frozenset())
