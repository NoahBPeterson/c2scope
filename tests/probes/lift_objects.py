# tools/objforms.py: objects and inline helpers in the lifted C++ (docs/c2/lift2il.md). Self-made source compiled,
# lifted from its own bytes and recompiled; then each rule that needs a call on a small C++ text
_r = subprocess.run([sys.executable, "-c", "import sys; sys.path.insert(0, 'tools'); import il2c_od, json; "
                     "print(json.dumps(il2c_od.selfcheck('tests/data/lift/lift_objects.cpp', "
                     "'/O2 /MD /Gy /TP /GS- /arch:SSE /fp:fast')))"],
                    capture_output=True, text=True, cwd=HERE,
                    env=dict(os.environ, C2_BUILD="15.00", L2C_VARIANT_BUDGET="0", L2C_SECOND="0"))
try:
    _got = json.loads(_r.stdout.strip().splitlines()[-1])
except Exception:
    _got = {"error": _r.stderr[-300:]}
for _nm, _what in (("ob_copy", "structure assignments, parameters stored before them"),      # (these two DIFF without)
                   ("ob_bits", "a set of enumerators tested"),
                   ("ob_zero", "structure assignments with constants before them"),
                   ("ob_made", "a small structure made and assigned"),
                   ("ob_built", "a small structure built from an argument"),
                   ("ob_append", "a node put at the end of a list"),
                   ("ob_pair", "a pair filled from a pointer")):
    check("lift objects: %s" % _what, next((v for k, v in _got.items() if k.startswith("?%s@@" % _nm)), _got.get("error", "?")),
          "MATCH")

import capstone as _cs
import types as _ty
sys.path.insert(0, os.path.join(HERE, "tools"))
import objforms as _of
_md = _cs.Cs(_cs.CS_ARCH_X86, _cs.CS_MODE_32)
_md.detail = True
# mov ecx, [ebx+4]; mov edx, [esp+0x18]; add eax, 0x2c; push eax; push ecx; push edx; call 0x401100
_early = _ty.SimpleNamespace(ins=list(_md.disasm(bytes.fromhex("8b4b048b54241883c02c505152e8ee000000"), 0x401000)))
# the same call with each argument loaded at its push
_late = _ty.SimpleNamespace(ins=list(_md.disasm(bytes.fromhex("83c02c508b4b04518b54242052e8ee000000"), 0x401000)))
_t = ('extern "C" int __cdecl FUN_00401100(...);\nextern "C" int __cdecl FUN_00401000(int a4)\n{\n    int t1;\n'
      '    t1 = (int)FUN_00401100((unsigned int)(a4), (unsigned int)(*(int*)((char*)(t2) + 4)), (unsigned int)(t3));\n'
      '    return t1;\n}')
check("lift objects: arguments all evaluated before the first push go through an inline function",
      ["return (int)FUN_00401100(b0, b1, b2);" in _of.wrapped(_t, _x) for _x in (_early, _late)], [True, False])
_t = ('struct C_1 { int FUN_1(unsigned int); };\nint f(int a4)\n{\n    t1 = (int)((C_1*)(a4))->FUN_1((unsigned int)(7));\n'
      '    if (t1 == (int)0) {\n        t1 = (int)((C_1*)(a4 + 8))->FUN_1((unsigned int)(7));\n    }\n    return t1;\n}')
check("lift objects: two calls tried in turn are one inline function with an early return",
      "    t1 = il2c_first_1((int)(a4), (int)(a4 + 8), (unsigned int)(7));\n    return t1;" in _of.first_of(_t), True)
# a dword, a 16-byte object, a dword: cl puts the smaller objects next to esp, so the last dword is the object's end
_lf = _ty.SimpleNamespace(pro=[0], ins=[_ty.SimpleNamespace(mnemonic="sub", op_str="esp, 0x18")], eh=None,
                          aggregates={(-20, 16)}, frame_offsets=lambda: [-24, -20, -4])
_of.frame_order("    int v_l24;\n    int v_l20;\n    int v_l4;\n", _lf)
check("lift objects: the frame's sizes in order", sorted(_lf.aggregates), [(-20, 20)])

# what a rule may not move: a store that may write into the copy's source, a member's value set after the first store
_cp = ["    *(int*)((char*)(a4) + %d) = *(int*)((char*)(a8) + %d);" % (4 * _q, 4 * _q) for _q in range(4)]
_w = lambda b: "int f(int a4, int a8, int a12)\n{\n%s\n}" % "\n".join(b)
check("lift objects: four members copied are one structure assignment", "(il2c_so4*)" in _of.struct_copies(_w(_cp)), True)
check("lift objects: not with a store through another pointer between them",
      "il2c_so" in _of.struct_copies(_w(_cp[:2] + ["    *(int*)((char*)(a12)) = 5;"] + _cp[2:])), False)
check("lift objects: a structure assignment as its members again",
      [_l.replace(" + 0)", ")") for _l in _of.as_fields(_of.struct_copies(_w(_cp))).split("\n") if "= *" in _l].__len__(), 4)
_v = lambda order: _w(["    int t1;", "    float v_l12;", "    float v_l8;"] + [{
    "s0": "    v_l12 = t1;", "s1": "    v_l8 = t2;", "d1": "    t1 = *(float*)((char*)(a8));", "d2": "    t2 = *(float*)((char*)(a8) + 4);",
    "m0": "    *(int*)((char*)(a4)) = *(int*)&v_l12;", "m1": "    *(int*)((char*)(a4) + 4) = *(int*)&v_l8;"}[_o] for _o in order.split()])
check("lift objects: a value set after the first member's store is not read before it",
      ["il2c_fv2(" in _of.built_values(_v(_o)) for _o in ("d1 d2 s0 s1 m0 m1", "d1 s0 m0 d2 s1 m1")], [True, False])
