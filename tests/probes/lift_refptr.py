# tools/refptr.py, iterparam.py, grouped.py, argobj.py, vtstores.py: reference counts, iterators by value, member objects, last calls that are jumps and runs of
# vtable stores in the lifted C++. Self-made source compiled, lifted from its own bytes and recompiled: the first C++
_py = """
import sys, json
sys.path.insert(0, 'tools')
import il2c_od, il2c_lift
_unit = il2c_lift.unit
def first(*a, **k):
    t, lf = _unit(*a, **k)
    lf.alt_variants = lf.goto_variants = lf.goto_shapes = None
    return t, lf
il2c_lift.unit = first
print(json.dumps(il2c_od.selfcheck('tests/data/lift/lift_refptr.cpp', '/O2 /MD /Gy /TP /GS- /arch:SSE /fp:fast')))
"""
_r = subprocess.run([sys.executable, "-c", _py], capture_output=True, text=True, cwd=HERE,
                    env=dict(os.environ, C2_BUILD="15.00", L2C_VARIANT_BUDGET="0", L2C_SECOND="0"))
try:
    _got = json.loads(_r.stdout.strip().splitlines()[-1])
except Exception:
    _got = {"error": _r.stderr[-300:]}
for _nm, _what in (("rp_front", "counted pointers moved along an array"),
                   ("rp_made", "a counted local filled by a callee"),
                   ("it_copy", "iterators passed by value, one returned"),
                   ("gr_copy", "elements with member objects copied: cl's second pointer"),
                   ("rp_up", "a counted pointer passed by value"),
                   ("rp_all", "one copied into the argument's place"),
                   ("tc_made", "a last call that is a jump")):
    check("lift refptr: %s" % _what, next((v for k, v in _got.items() if k.startswith("?%s@@" % _nm)), _got.get("error", "?")),
          "MATCH")

import types as _ty
sys.path.insert(0, os.path.join(HERE, "tools"))
import refptr as _rp, vtstores as _vt, iterparam as _ip
_I = lambda *a: [_ty.SimpleNamespace(address=0x401000 + k, mnemonic=x.split(" ", 1)[0], op_str=(x.split(" ", 1) + [""])[1]) for k, x in enumerate(a)]
_t = ('struct il2c_vc0 { virtual void s0(); virtual void s1(); };\n\nint f(int a4)\n{\n    int v_l4;\n    int t1;\n    int t2;\n    int t3;\n'
      '    v_l4 = (int)((int)0);\n    FUN_00402000((unsigned int)((int)&v_l4));\n    t1 = (int)(v_l4);\n    if (t1 != (int)0) {\n'
      '        v_l4 = (int)((int)0);\n        ((il2c_vc0*)(t1))->s1();\n    }\n    FUN_00402000((unsigned int)((int)&v_l4));\n'
      '    t2 = (int)(v_l4);\n    if (t2 != (int)0) {\n        ((il2c_vc0*)(t2))->s1();\n    }\n    return;\n}')
_x = _rp.raised(_t, _ty.SimpleNamespace(ins=[])) or ""
check("lift refptr: a pointer cleared before its object is released keeps the value it had",
      ["il2c_rp0 rp1;" in _x, "t1 = (int)(rp1.p);" in _x, _x.split("int f(")[-1].count("->s1();")], [True, True, 1])
_t = ('int f(int a4)\n{\n    int v_l4;\n    int t1;\n    v_l4 = (int)((int)7);\n    ((il2c_vc0*)(a4))->s0((int)((int)&v_l4));\n'
      '    t1 = (int)((int)(a4));\n    ((il2c_vc1*)(t1))->s1();\n    return;\n}\n')
_x = _rp.tail_calls(_t, _ty.SimpleNamespace(ins=_I("lea ecx, [esp + 4]", "mov eax, dword ptr [edx + 4]", "add esp, 8", "jmp eax")))
check("lift refptr: the local is over before a last call that is a jump",
      ["    {\n        int v_l4;\n" in _x, "    }\n    {\n        il2c_vc1* __restrict rz1" in _x], [True, True])
_t = ("    *(int*)((char*)(t1)) = (int)((int)g_00500000);\n    int* vp1 = (int*)((char*)(t1) + 8);\n    *vp1 = (int)((int)g_00500010);\n")
check("lift refptr: vtable stores behind a pop are plain, behind the function's start through pointers",
      ["vp1" in _vt.plain(_t, _ty.SimpleNamespace(ins=_I(_b, "mov dword ptr [esi], 0x500000", "mov dword ptr [esi + 8], 0x500010", "ret")))
       for _b in ("pop edi", "mov esi, ecx")], [False, True])
_loop = ["mov eax, dword ptr [esp + 4]", "cmp eax, dword ptr [esp + 8]", "mov dword ptr [esp + 4], eax", "ret"]
check("lift refptr: a parameter is an iterator only while a register was left",
      [_ip.stepped(_ty.SimpleNamespace(ins=_I(*(_p + _loop))))[0] != set() for _p in ([], ["push ebx", "push ebp", "push esi", "push edi"])],
      [True, False])
# the object in a parameter's stack word, its address taken before the word is cleared: `t4 = &a8; a8 = 0; get(t4)`
_t = ('struct il2c_vc0 { virtual void s0(); virtual void s1(); };\n\nint f(int a4, int a8)\n{\n    int t1;\n    int t2;\n    int t3;\n    int t4;\n'
      '    t3 = (int)((int)(a8));\n%s    a8 = (int)((int)0);\n    FUN_00402000((unsigned int)(%s));\n    t1 = (int)((int)(a8));\n'
      '    if (t1 != (int)0) {\n        ((il2c_vc0*)(t1))->s0();\n    }\n    FUN_00402010((unsigned int)((int)&a8));\n'
      '    t2 = (int)((int)(a8));\n    if (t2 != (int)0) {\n        ((il2c_vc0*)(t2))->s1();\n    }\n    return t3;\n}')
_x = [_rp.raised(_t % a, _ty.SimpleNamespace(ins=[])) or "" for a in (("", "(int)&a8"), ("    t4 = (int)((int)&a8);\n    t3 = (int)(t3 + (int)1);\n", "t4"))]
check("lift refptr: an object in a parameter's word, unless the word's address was taken before it",
      ["il2c_rp0 rp1;" in _x[0], "il2c_rp0 rp1;" in _x[1]], [True, False])
