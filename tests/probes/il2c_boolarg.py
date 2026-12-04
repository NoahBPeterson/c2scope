# il2c_lift.bool_vars: a bool function returning the low byte of an argument read nowhere else takes that
# argument as `bool` (Scarface xb 0001e6a0 `bool f(bool a) { g = a; return a; }`: as int, cl tests the byte).
import il2c_lift as _il

_src = ('extern "C" unsigned char g_0047149a[];\n\n'
        'extern "C" bool __cdecl FUN_0001e6a0(int a4)\n{\n    unsigned char t1001;\n'
        '    t1001 = (unsigned char)((unsigned char)(a4));\n'
        '    *(unsigned char*)g_0047149a = (unsigned char)(t1001);\n    return (bool)(t1001);\n}\n')
_out = _il.bool_vars(_src)
check("il2c_lift bool_vars: an argument's byte returned and stored becomes a bool parameter",
      ("bool __cdecl FUN_0001e6a0(bool a4)" in _out, "t1001 = a4;" in _out, "return t1001;" in _out),
      (True, True, True))
_two = _src.replace("    return (bool)(t1001);", "    g_0047149a[1] = (unsigned char)a4;\n    return (bool)(t1001);")
check("il2c_lift bool_vars: an argument read elsewhere too keeps its int type",
      "(int a4)" in _il.bool_vars(_two), True)
