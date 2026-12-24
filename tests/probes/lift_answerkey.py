# The lifter rules read off functions whose source is known (docs/c2/lift2il.md "Answer key").
import os
import re
import capstone as _cs
import lift2il as _l2
import l2c_nest as _ln
import il2c_lift as _il


class _Img:
    def __init__(self, code, base):
        self.code, self.base = code, base
        self.md = _cs.Cs(_cs.CS_ARCH_X86, _cs.CS_MODE_32)
        self.md.detail = True

    def insns(self, va, n):
        o = va - self.base
        return list(self.md.disasm(self.code[o:o + n], va)) if 0 <= o < len(self.code) else []

    def reloc_at(self, _a):
        return False

    def off(self, va):
        return va - self.base if 0 <= va - self.base < len(self.code) else None

    @property
    def data(self):
        return self.code


# 0x1000: mov eax, [ecx+4]; ret | 0x1010: mov ecx, 1; mov eax, ecx; ret | 0x1020: push ecx; mov eax, 1; pop ecx; ret
# 0x1030: jmp 0x1000 | 0x1040: call eax; ret | 0x1050: test edx, edx; je +2; mov eax, [ecx]; ret
_code = bytearray(b"\xcc" * 0x60)
_code[0x00:0x04] = b"\x8b\x41\x04\xc3"
_code[0x10:0x18] = b"\xb9\x01\x00\x00\x00\x89\xc8\xc3"
_code[0x20:0x28] = b"\x51\xb8\x01\x00\x00\x00\x59\xc3"
_code[0x30:0x35] = b"\xe9" + (0x1000 - 0x1035).to_bytes(4, "little", signed=True)
_code[0x40:0x43] = b"\xff\xd0\xc3"
_code[0x50:0x57] = b"\x85\xd2\x74\x02\x8b\x01\xc3"
_self = _l2.Lifter.__new__(_l2.Lifter)
_self.img = _Img(bytes(_code), 0x1000)
_self._ecx_deep = {}
_self.md = _self.img.md
check("lift2il callee_ecx: reads ecx; writes it first; `push ecx` a frame slot; a tail jump; a call through eax "
      "(cannot tell); on one path only",
      [_self.callee_ecx(0x1000 + o) for o in (0, 0x10, 0x20, 0x30, 0x40, 0x50)], [True, False, False, True, None, True])


def _lift(hexs, flags="/O2 /MD /Gy /TP /EHsc /GS-", callee=None):
    d = bytearray(bytes.fromhex(hexs))
    n = len(d)
    d += b"\xcc" * (0x100 - n) + (callee or b"")
    return _il.unit(_Img(bytes(d), 0x401000), 0x401000, n, set(), flags=flags)


# void f(int* p) { if (*p) g(*p); }: mov eax, [esp+4]; mov eax, [eax]; test eax, eax; je +9; push eax; call g;
# add esp, 4; ret. eax at the ret is the tested load or g's clobber: no return value
_t, _lf = _lift("8b4424048b0085c0740950e8f000000083c404c3")
check("lift: eax left over by a void function (a tested load on one path, a call's clobber on the other) is not returned",
      (bool(re.search(r"(?m)^extern \"C\" void \S* ?FUN_00401000\(", _t)), [n for n, _x in _lf.alt_variants or []][-1:] != []),
      (True, True))
# int f(C* p): mov eax, [esp+4]; mov eax, [eax+8]; ret
_t, _lf = _lift("8b4424048b4008c3")
check("lift: an eax only the ret reads is the return value", bool(re.search(r"(?m)^extern \"C\" int \S* ?FUN_00401000\(", _t)), True)
# push esi; mov esi, ecx; call 0x401100 (mov eax, 1; ret: reads no ecx); mov [esi], eax; pop esi; ret
_t, _lf = _lift("568bf1e8f80000008906" "5ec3", callee=b"\xb8\x01\x00\x00\x00\xc3")
check("lift: `this` still in ecx at a call whose callee does not read ecx is no argument (and the method reading is a "
      "variant)", ("C_00401100" in _t, any("ecx" in n and "C_00401100" in x for n, x in _lf.alt_variants)), (False, True))
_t, _lf = _lift("568bf1e8f80000008906" "5ec3", callee=b"\x8b\x41\x04\xc3")
check("lift: the same call of a callee that reads ecx is a method of `this`", "C_00401100" in _t, True)

# what every caller in the image says (tools/callees.py).  0x1000: mov ecx, [esp+4]; push ecx; call T; call T; ret |
# 0x1020: mov ecx, esi; call M; ret
import types as _ty
import callees as _cl
_code = bytearray(b"\xcc" * 0x40)
_code[0x00:0x10] = b"\x8b\x4c\x24\x04\x51\xe8" + (0x2000 - 0x100a).to_bytes(4, "little") + b"\xe8" + \
    (0x2000 - 0x100f).to_bytes(4, "little") + b"\xc3"
_code[0x20:0x28] = b"\x8b\xce\xe8" + (0x3000 - 0x1027).to_bytes(4, "little") + b"\xc3"
_img = _Img(bytes(_code), 0x1000)
_img.pe = _ty.SimpleNamespace(OPTIONAL_HEADER=_ty.SimpleNamespace(ImageBase=0), sections=[_ty.SimpleNamespace(
    VirtualAddress=0x1000, Misc_VirtualSize=0x40, Characteristics=0x20000000, get_data=lambda: bytes(_code))])
_s = _cl.sweep(_img)
check("callees: a target called with ecx also pushed, then with ecx left stale; one called with ecx set only for it",
      [(_s[k].fresh, _s[k].used, _s[k].stale) for k in (0x2000, 0x3000)], [(0, 1, 1), (1, 0, 0)])
_img._callees = {1: (0, 1, 1, {}), 2: (1, 0, 0, {}), 3: (3, 0, 1, {})}
check("callees this_vote: no method; a method; cannot tell; never called", [_cl.this_vote(_img, k) for k in (1, 2, 3, 4)],
      [False, True, None, None])
# call g; sub esp, 12; mov edx, esp; three dwords of the parameters copied through edx; call g; add esp, 12; ret
_t, _lf = _lift("e8fb00000083ec0c8bd48b4c2410890a8b4c2414894a048b4c2418894a08e8dd00000083c40cc3", callee=b"\xc3")
check("lift: a structure parameter passed on by value", ("*(il2c_bv12*)" in _t, "&a4" in _t), (True, True))
# push 1; call g; fld1; fstp [esp]; call g; add esp, 4; ret (g: ret)
_t, _lf = _lift("6a01e8f9000000d9e8d91c24e8ef00000083c404c3", callee=b"\xc3")
check("lift: a float stored into the dword an earlier call's arguments left is the next call's argument",
      "FUN_00401100((float)" in _t, True)

# mov eax, [esp+4]; push 7; mov edx, [eax]; mov ecx, eax; mov eax, [edx+8]; call eax; push eax; call g; add esp, 8; inc eax; ret
# (g: mov eax, [esp+4]; add eax, [esp+8]; ret): a virtual call pops its own, so the 7 is g's
_t, _lf = _lift("8b4424046a078b108bc88b4208ffd050e8eb00000083c40840c3", callee=b"\x8b\x44\x24\x04\x03\x44\x24\x08\xc3")
check("lift: an argument pushed before a virtual call, cleaned up with the next cdecl call's own, is that call's",
      (bool(re.search(r"->s2\(\)", _t)), bool(re.search(r"FUN_00401100\([^;]*\(int\)7\)\);", _t))), (True, True))

# ---- the text rewrites (tools/l2c_nest.py)
_H = 'extern "C" void __cdecl FUN_00401000(int a4, int a8)\n{\n'
_SC = (_H + "    int t1;\n    int t2;\n    int t3;\n    t1 = (int)(*(int*)((char*)(a4)));\n"
       "    *(int*)((char*)(a8) + 16) = (int)(t1);\n    t2 = (int)(*(int*)((char*)(a4) + 4));\n"
       "    *(int*)((char*)(a8) + 20) = (int)(t2);\n    t3 = (int)(*(int*)((char*)(a4) + 8));\n"
       "    *(int*)((char*)(a8) + 24) = (int)(t3);\n    return;\n}\n")
_t = _ln.struct_copies(_SC)
check("l2c_nest: dwords copied from consecutive offsets to consecutive offsets are one structure assignment",
      ("struct il2c_s12 { int d[3]; };" in _t,
       "*(il2c_s12*)((char*)(a8) + 16) = *(il2c_s12*)((char*)(a4));" in _t, "t2 = " in _t), (True, True, False))
check("l2c_nest: not when the source's next dword is read after a call in between",
      _ln.struct_copies(_SC.replace("    t2 = (int)(*(int*)((char*)(a4) + 4));", "    FUN_00402000();\n"
                                    "    t2 = (int)(*(int*)((char*)(a4) + 4));").replace(
                                        "    t3 = (int)(*(int*)", "    FUN_00402000();\n    t3 = (int)(*(int*)")), None)
_t = _ln.nest(_H + "    int t1;\n    int t2;\n    t1 = (int)(*(int*)((char*)(a4)));\n    t2 = (int)(t1 & (int)3);\n"
              "    FUN_00402000((unsigned int)(t2));\n    return;\n}\n")
check("l2c_nest: temporaries read once go into the call they are read by", "FUN_00402000((unsigned int)(((int)(((int)(*(int*)"
      "((char*)(a4)))) & (int)3))));" in _t and "t1" not in _t, True)
check("l2c_nest: a load does not move past a store",
      _ln.nest(_H + "    int t1;\n    t1 = (int)(*(int*)((char*)(a4)));\n    *(int*)((char*)(a8)) = (int)((int)0);\n"
               "    FUN_00402000((unsigned int)(t1));\n    return;\n}\n"), None)
_t = _ln.reuse(_H + "    int t1;\n    int t2;\n    t1 = (int)(*(int*)((char*)(a4)));\n    FUN_00402000((unsigned int)(t1));\n"
               "    t2 = (int)(*(int*)((char*)(a4) + 4));\n    FUN_00402000((unsigned int)(t2));\n    return;\n}\n")
check("l2c_nest: one variable for two values whose lives follow each other", ("t2" in _t, _t.count("t1 = ")), (False, 2))
_t = _ln.frame_struct(_H + "    int v_l12;\n    float v_l8;\n    int t1;\n    t1 = (int)((int)&v_l12);\n    v_l8 = (float)(1.0f);\n"
                      "    FUN_00402000((unsigned int)(t1));\n    return;\n}\n")
check("l2c_nest: the locals in memory as one structure", ("    int v_l12;\n    float v_l8;\n};" in _t, "(int)&fr0.v_l12" in _t,
                                                          "fr0.v_l8 = " in _t), (True, True, True))
_t = _ln.vtable_barrier(_H + "    int t1002;\n    *(int*)((char*)(t1002)) = (int)((int)g_0141a998);\n"
                        "    *(int*)((char*)(t1002) + 4) = (int)((int)g_0141a97c);\n"
                        "    t1003 = (int)(*(int*)((char*)(t1002) + 96));\n    return;\n}\n")
check("l2c_nest: vtable stores stay ahead of the loads after them (one barrier after the run)",
      (_t.count("    _ReadWriteBarrier();"), _t.index("g_0141a97c") < _t.index("    _ReadWriteBarrier();") < _t.index("+ 96")),
      (1, True))
# two floats of a method in the argument slots of the two ceil() calls that made them (Spore 008efde0). fld1; sub esp, 8;
# fstp qword [esp]; call [ceil]; push ecx; fstp dword [esp+8]; fldz; fstp qword [esp]; call [ceil]; add esp, 4;
# mov ecx, 0x2000; fstp dword [esp]; call m; ret     (m: fld dword [esp+4]; fsub dword [esp+8]; fstp dword [ecx]; ret 8)
_was, _cl.import_pop = _cl.import_pop, lambda img, a: 0
try:
    _t, _lf = _lift("d9e883ec08dd1c24ff1500300000" "51d95c2408d9eedd1c24ff1500300000" "83c404b900200000d91c24e8d2000000c3",
                    callee=bytes.fromhex("d9442404d8642408d919c20800"))
finally:
    _cl.import_pop = _was
check("lift: a slot written again after an import's call is the next call's argument, one written before it too",
      bool(re.search(r"->FUN_00401100\(\(float\)\(\(.*\)\(\(float\)0\)\), \(float\)\(\(.*\)\(\(float\)1\)\)\);", _t)), True)
# a call that throws never comes back: `this` is still in ecx behind it (Spore 00838020). mov eax, [ecx+4]; test eax, eax;
# jne L; push 0; push 0; call throw; L: mov eax, [ecx+8]; ret     (throw: mov ecx, 5; ret 8)
_was, _l2.Lifter.throws = _l2.Lifter.throws, lambda self, va: va == 0x401100
try:
    _t, _lf = _lift("8b410485c075096a006a00e8f00000008b4108c3", callee=bytes.fromhex("b905000000c20800"))
except _l2.Unsupported as _ex:
    _t = str(_ex)
finally:
    _l2.Lifter.throws = _was
check("lift: behind a call that throws a register holds what it held where the code came from",
      bool(re.search(r"\(self\)\) \+ 8\)", _t)), True)
