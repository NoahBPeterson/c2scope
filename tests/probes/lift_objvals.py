# small objects as values in the lift's first answer (docs/c2/lift2il.md "Small objects as values"; tools/objvals.py,
# condtemp.py, insertform.py): each rule on invented text, and that it leaves alone what differs in one thing
sys.path.insert(0, os.path.join(HERE, "tools"))
import calleebody as _cb, condtemp as _ct, insertform as _if, objvals as _ov

_fn = lambda body, pre="", ret="int": pre + 'extern "C" %s __fastcall FUN_00401000(char* self, int edx_unused, int a4)\n{\n%s\n}\n' % (ret, body)

# a pair made by its constructor: the key, and a value of two words that are each their own zero
_p = _fn("""    int v_l12[3];
    int t1;
    int t2;
    int t3;
    t1 = (int)(*(int*)((char*)((int)(a4))));
    t2 = (int)((int)0);
    t3 = (int)((int)0);
    (*(int*)&v_l12[1]) = (int)(t2);
    (*(int*)&v_l12[0]) = (int)(t1);
    (*(int*)&v_l12[2]) = (int)(t3);
    ((C_00402000*)((int)(self)))->FUN_00402000((unsigned int)(((int)((int)&v_l12))));
    return (int)((int)0);""", "struct C_00402000 { void FUN_00402000(unsigned int); };\n")
_o = _ov.pairs(_p)
check("objvals.pairs: a key and a value made on the spot", ["&v_l12" in _o, "il2c_mvii() : m0(0), m1(0)" in _o, "const il2c_pr1ii& " in _o or "const il2c_pr1ii&)" in _o],
      [False, True, True])
check("objvals.pairs: a word that is no copy and no zero", _ov.pairs(_p.replace("t3 = (int)((int)0)", "t3 = (int)((int)7)")) ==
      _p.replace("t3 = (int)((int)0)", "t3 = (int)((int)7)"), True)

# three arms that end in the same store; one of them with another count
_e = _fn("""    int t1;
    int t2;
    int t3;
    int t4;
    t1 = (int)((int)(self));
    t2 = (int)((int)(a4));
    if (t2 != t1) {
        if (t2 > (int)9) {
            t3 = (int)FUN_00403000((unsigned int)(t2));
            *(int*)((char*)(t1)) = (int)(t3);
            *(int*)((char*)(t1) + 4) = (int)(((int)(t2) * 8) + t3);
        } else {
            if (t2 > (int)3) {
                FUN_00403100((unsigned int)(t2));
                *(int*)((char*)(t1) + 4) = (int)(((int)(t2) * 8) + (int)*(int*)((char*)(t1)));
            } else {
                FUN_00403200((unsigned int)(t2));
                t4 = (int)(*(int*)((char*)(t1)));
                *(int*)((char*)(t1) + 4) = (int)(t4 + ((int)(t2) * 8));
            }
        }
    }
    return (int)(t1);""")
_o = _ov.one_end(_e)
check("objvals.one_end: one store behind the three arms", [_o.count("(t1) + 4) = "), _o.index("(t1) + 4) = ") > _o.index("FUN_00403200(")], [1, True])
_n = _e.replace("(int)(t4 + ((int)(t2) * 8))", "(int)(t4 + ((int)(t2) * 4))")
check("objvals.one_end: another sum in one arm", _ov.one_end(_n) == _n, True)

# n * 28 in cl's steps; a load handed on as a pointer; a load read again, but not over a call
_s = _fn("    int t1;\n    int t2;\n    int t3;\n    int t4;\n    int t5;\n    t5 = (int)(*(int*)(a4));\n    t1 = (int)(t5 * (int)8);\n    t2 = (int)(t1);\n    t3 = (int)(t2 - t5);\n"
         "    t4 = (int)(t3 * (int)4);\n    return (int)(t4);")
check("objvals.scaled: (n * 8 - n) * 4", "t4 = (int)(((int)(t5) * 28));" in _ov.scaled(_s), True)
_r = _fn("    int t1;\n    int t2;\n    t1 = (int)(*(int*)((char*)(a4) + 4));\n    FUN_00403000((unsigned int)(t1));\n%s    t2 = (int)(t1 + (int)1);\n"
         "    return (int)(t2);")
_l = "t2 = (int)(((int)(*(int*)((char*)(a4) + 4))) + (int)1);"
check("objvals.reread: not over a call", _l in _ov.reread(_r % ""), False)
check("objvals.reread: nothing written on the way", _l in _ov.reread((_r % "").replace("    FUN_00403000((unsigned int)(t1));\n", "")), True)

# an empty object by value: the callee's code says that it never looks at the parameter
_u = _fn("""    int x4;
    int t1;
    ((C_00402000*)((int)(self)))->FUN_00402000((unsigned int)((int)(a4)));
    t1 = (int)((int)&x4);
    FUN_00404000((unsigned int)(t1), (unsigned int)(((int)(*(int*)((char*)((int)(self)))))), (unsigned int)((int)7), (unsigned int)((int)(self)), (unsigned int)((int)(a4)));
    *(int*)((char*)((int)(self)) + 4) = (int)((int)(x4));
    return (int)((int)(self));""", 'struct C_00402000 { void FUN_00402000(unsigned int); };\nextern "C" void __cdecl FUN_00404000(...);\n')
_sum = _cb.summary
try:
    for _seen in (("no", "no", False, False), ("yes", "no", False, False)):
        _cb.summary = lambda path, va, conv, n, _seen=_seen: ([("yes", "yes", False, False)] * 4 + [_seen], None, None, None, frozenset())
        _o = _ov.spent(_u, "invented")
        check("objvals.spent: the last parameter %s" % ("never read" if _seen[0] == "no" else "read"),
              ["il2c_et()))" in _o, "= il2c_uc_00404000(" in _o, _o == _u], [True, True, False] if _seen[0] == "no" else [False, False, True])
finally:
    _cb.summary = _sum

# memcpy(d, f, l - f)
_m = _fn("    int t1;\n    t1 = (int)(((int)(*(int*)((char*)(a4) + 4))) - (int)(*(int*)((char*)(a4))));\n"
         "    memcpy((void*)((unsigned int)((int)(self))), (const void*)((unsigned int)((int)(*(int*)((char*)(a4))))), (unsigned int)((unsigned int)(t1)));\n"
         "    return (int)((int)0);", "#include <string.h>\n")
check("objvals.spans", "    il2c_span_memcpy(" in _ov.spans(_m), True)

# String s = n ? widen(n) : String();
_c = """extern "C" int __cdecl FUN_00405000(...);
struct C_00405100 { void FUN_00405100(unsigned int); };
struct C_00405200 { void FUN_00405200(unsigned int); };
extern "C" void __cdecl FUN_00405300(...);
extern "C" void __cdecl FUN_00405400(...);
extern "C" void __cdecl FUN_00401000(int a4)
{
    int t1;
    int t2;
    int t3;
    int t4;
    int v_l52;
    unsigned char t5;
    int t6;
    int t7;
    int t8;
    unsigned char t9;
    int t10;
    int t11;
    int t12;
    int t13;
    int t14;
    int t15;
    v_l52 = (int)((int)0);
    if (a4 != (int)9) {
        int v_l32[4];
        int v_l48[4];
        int v_l16[4];
        if ((int)(a4) != (int)0) {
            t1 = (int)((int)1);
            t2 = (int)FUN_00405000((unsigned int)(((int)((int)&v_l16))), (unsigned int)((int)(a4)));
        } else {
            t3 = (int)((int)&v_l48);
            t1 = (int)((int)2);
            (*(int*)&v_l48[0]) = (int)((int)0);
            (*(int*)&v_l48[1]) = (int)((int)0);
            (*(int*)&v_l48[2]) = (int)((int)0);
            ((C_00405100*)(t3))->FUN_00405100((unsigned int)((int)0));
            t2 = (int)((int)&v_l48);
        }
        t4 = (int)((int)&v_l32);
        ((C_00405200*)(t4))->FUN_00405200((unsigned int)(t2));
        t5 = (unsigned char)((unsigned char)(t1) & (unsigned char)2);
        if (t5 != (unsigned char)0) {
            t6 = (int)((*(int*)&v_l48[0]));
            t7 = (int)(((int)((*(int*)&v_l48[2]))) - t6);
            t8 = (int)(t7 & (int)(-2));
            t1 = (int)(t1 & (int)(-3));
            if (t8 > (int)2) {
                if (t6 != (int)0) {
                    FUN_00405300((unsigned int)(t6));
                }
            }
        }
        t9 = (unsigned char)((unsigned char)(t1) & (unsigned char)1);
        if (t9 != (unsigned char)0) {
            t10 = (int)((*(int*)&v_l16[0]));
            t11 = (int)(((int)((*(int*)&v_l16[2]))) - t10);
            t12 = (int)(t11 & (int)(-2));
            if (t12 > (int)2) {
                if (t10 != (int)0) {
                    FUN_00405300((unsigned int)(t10));
                }
            }
        }
        t13 = (int)((*(int*)&v_l32[0]));
        FUN_00405400((unsigned int)(t13));
        t14 = (int)(((int)((*(int*)&v_l32[2]))) - t13);
        t15 = (int)(t14 & (int)(-2));
        if (t15 > (int)2) {
            if (t13 != (int)0) {
                FUN_00405300((unsigned int)(t13));
            }
        }
    }
    return;
}
"""
_o = _ct.conditional(_c)
check("condtemp: one statement, the destructor in the class", [_o.count("il2c_s00405000 x732((") , _o.count("FUN_00405300((unsigned int)"), "v_l" in _o,
      "FUN_00405400((unsigned int)(x732.w[0]));" in _o], [1, 1, False, True])
for _w, _a, _b in (("a copy destroyed otherwise", "if (t12 > (int)2)", "if (t12 > (int)4)"), ("used behind its end", "    }\n    return;", "    FUN_00405400((unsigned int)(t13));\n    }\n    return;")):
    _x = _c.replace(_a, _b, 1)
    check("condtemp: %s" % _w, _x != _c and _ct.conditional(_x) == _x, True)

# insert() of a hash table
_h = _if._R + """struct D_00401000 { il2c_R FUN_00401000(int a8, int a12); };
il2c_R D_00401000::FUN_00401000(int a8, int a12)
{
    int t1;
    int t2;
    t1 = (int)(*(int*)((char*)(a12)));
    if (t1 != (int)0) {
        do {
            if (a8 != (int)*(int*)((char*)(t1))) {
                t1 = (int)(*(int*)((char*)(t1) + 4));
            } else {
                return il2c_R((t1), (a12), ((int)0));
            }
        } while (t1 != (int)0);
    }
    t2 = (int)FUN_00406000((unsigned int)(a8));
    return il2c_R((t2), (a12), ((int)1));
}
"""
_o = _if.found(_if.inserted(_h))
check("insertform: the pair, and the element found last", [l.strip() for l in _o.split("\n") if "return" in l or "for (" in l],
      ["for (; t1 != (int)0; t1 = (int)(*(int*)((char*)(t1) + 4))) {", "return il2c_P(il2c_I((t2), (a12)), true);", "return il2c_P(il2c_I((t1), (a12)), false);"])
_I = type("I", (), {})
def _ins(s):
    out = []
    for l in s.split("; "):
        i = _I()
        i.mnemonic, _x, i.op_str = l.partition(" ")
        i.op_str = i.op_str.replace("[", "dword ptr [") if "byte" not in l else i.op_str
        out.append(i)
    return out
_tail = "mov [eax], edi; pop edi; mov [eax + 4], esi; pop esi; mov byte ptr [eax + 8], 1; ret 0xc"
check("insertform.iterator_first", [_if.iterator_first(_ins("mov esi, [esi + 4]; add esi, ecx; mov eax, [esp + 0x1c]; " + _tail)),
                                    _if.iterator_first(_ins("mov eax, [esp + 0x1c]; mov esi, [esi + 4]; add esi, ecx; " + _tail))], [True, False])
check("insertform.ahead", _if.ahead(_ins("mov ecx, [esi + 8]; xor edx, edx; mov eax, ebp; div ecx; mov eax, [esi + 0xc]; push 1; push eax; mov eax, [esi + 8]; push eax; call 0x401000")),
      (frozenset({8}), frozenset({(12, 8)})))
# what cpuid fills is a local of the lifter's far below the frame: nothing of the frame lies between
_w = 'extern "C" int __cdecl f(int a4)\n{\n    int v_l16400[4];\n    g((int)&v_l16400);\n    return (*(int*)&v_l16400[3]);\n}\n'
check("objvals.widths: a local of the lifter's own keeps its size", [_ov.widths(_w, frozenset(), 0x4000) == _w, _ov.widths(_w, frozenset()) == _w], [True, False])
# a pointer declared in a block and used behind it: cl refuses the text, so no rule may leave it
import il2c_lift as _il
_t = "extern \"C\" void __cdecl f(int a4)\n{\n    do {\n        char* op1 = (char*)(a4) + 148;\n%s    } while (%s);\n}\n"
check("il2c_lift._compiles: a pointer used outside its block", [_il._compiles(_t % ("", "*(int*)(op1)")), _il._compiles(_t % ("        g(*(int*)(op1));\n", "a4"))], [False, True])
