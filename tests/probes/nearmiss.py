# The guided rewrite search on near misses (tools/nearmiss.py), on small lifted texts: what each rewrite makes, and what
# it must leave alone. (One of run_tests.py's probe modules: `check`, `HERE`, os, re, sys come from there.)
import types as _ty
sys.path.insert(0, os.path.join(HERE, "tools"))
import nearmiss as _nm, il2c_lift as _il2


def _unit(*body, sig="extern \"C\" void __cdecl FUN_00401000(int a4, int a8, int a12)"):
    return _nm.Unit("\n".join([sig, "{"] + ["    " + l for l in body] + ["}", ""]), 0x401000)


def _lines(text):
    return [l.strip() for l in text.split("\n")]


# frame objects: a slot that is only read belongs to the object below it whose address a callee got
_u = _unit("int t1;", "int t2;", "int v_l16;", "float v_l8;", "t1 = (int)((int)&v_l16);", "FUN_00402000((unsigned int)(t1));",
           "*(float*)((char*)(a4)) = (float)(v_l8);")
_A = [_ty.SimpleNamespace(mnemonic="sub", op_str="esp, 0x10")]
_fr = dict(_nm.rw_frame(_u, _A))
check("nearmiss: an out-structure takes the slots above it that are only read",
      [l for l in _lines(_fr.get("frame:ro", "")) if "v_l" in l],
      ["int v_l16[4];", "t1 = (int)((int)&v_l16);", "*(float*)((char*)(a4)) = (float)((*(float*)((char*)&v_l16 + 8)));"])
_lf = _ty.SimpleNamespace(aggregates=set(), pro=(), ins=[], eh=None)
_il2.unset_slots("\n".join(_u.body()), _lf)
check("il2c_lift: the same in the emitter (unset_slots), never for a slot that is written",
      (_lf.aggregates, _il2.unset_slots("    int v_l16;\n    float v_l8;\n    v_l8 = (float)(t1);\n    f(&v_l16, v_l8);",
                                        _lf), _lf.aggregates), ({(-16, 16)}, None, {(-16, 16)}))
# products
_u = _unit("int t1;", "int t2;", "int t3;", "t1 = (int)(a4 << (int)2);", "t2 = (int)(a4 + t1);", "t3 = (int)(t2 << (int)1);",
           "FUN_00402000((unsigned int)(t3));")
_t = _nm.products(_unit("int t0;", "int t1;", "int t2;", "int t3;", "t0 = (int)(*(int*)((char*)(a4)));",
                        "t1 = (int)(t0 << (int)2);", "t2 = (int)(t0 + t1);", "t3 = (int)(t2 << (int)1);",
                        "FUN_00402000((unsigned int)(t3));"))
check("nearmiss: a chain of shifts and adds is a product", "t3 = (int)(t0 * 10);" in _lines(_t) and "t1 = " not in _t, True)
check("nearmiss: a step with another reader keeps its chain", _nm.products(_unit(
    "int t0;", "int t1;", "int t2;", "t0 = (int)(*(int*)((char*)(a4)));", "t1 = (int)(t0 << (int)2);",
    "t2 = (int)(t0 + t1);", "FUN_00402000((unsigned int)(t2), (unsigned int)(t1));")).count(" * "), 0)
# the plain spelling: a float sum without the parentheses c1xx would keep as nodes
_u = _unit("float t1;", "float t2;", "float t3;", "t1 = (float)(*(float*)((char*)(a4)));",
           "t2 = (float)(*(float*)((char*)(a4) + 4));", "t3 = (float)((float)((t1 * t1)) + (float)((t2 * t2)));",
           "*(float*)((char*)(a8)) = (float)(t3);")
check("nearmiss: plain float expressions", [l for l in _lines(dict(_nm.rw_plain(_u, True))["plainall"]) if "*(float*)" in l][-1],
      "*(float*)(char*)a8 = *(float*)(char*)a4 * *(float*)(char*)a4 + *(float*)((char*)a4 + 4) * *(float*)((char*)a4 + 4);")
# a small vector's components
_u = _unit("float t1;", "float t2;", "t1 = (float)(*(float*)((char*)(a4)));", "t2 = (float)(*(float*)((char*)(a4) + 4));",
           "*(float*)((char*)(a8)) = (float)(t1);", "*(float*)((char*)(a8) + 4) = (float)(t2);")
check("nearmiss: components stored in a row are one vector's", "*(float*)((char*)(a8) + 4) = (float)(il2c_v0.y);" in _lines(
    dict(_nm.rw_vec(_u))["vecS"]), True)
# what may change places: not two accesses that may overlap, not across a call
_mk = lambda l: _nm.Stmt("    " + l, set())
_ind = lambda a, b: _nm.independent(_mk(a), _mk(b))
check("nearmiss: independent statements", (
    _ind("t1 = (int)(*(int*)((char*)(a4)));", "t2 = (int)(*(int*)((char*)(a8)));"),
    _ind("*(int*)((char*)(a4)) = (int)(t1);", "*(int*)((char*)(a4) + 4) = (int)(t2);"),
    _ind("*(int*)((char*)(a4)) = (int)(t1);", "*(int*)((char*)(a8) + 4) = (int)(t2);"),
    _ind("*(int*)((char*)(a4)) = (int)(t1);", "t2 = (int)(*(int*)((char*)(a8) + 4));"),
    _ind("t1 = (int)(t2 + (int)1);", "t3 = (int)(t1 << (int)2);"),
    _ind("FUN_00402000();", "t2 = (int)(*(int*)((char*)(a8) + 4));"),
    _ind("FUN_00402000();", "t2 = (int)(t3 + (int)4);")), (True, True, False, False, False, False, True))
# a load is not written out past a store that may change it
_u = _unit("int t1;", "t1 = (int)(*(int*)((char*)(a4)));", "*(int*)((char*)(a8)) = (int)((int)0);",
           "FUN_00402000((unsigned int)(t1));")
check("nearmiss: a load stays before a store that may change it", (_nm.dup(_u, ("load",)) == _u.text,
      list(_nm.rw_inline(_u, range(_u.lo, _u.hi)))), (True, []))
# a by-value structure argument where a parameter between read ones is never read
_u = _unit("FUN_00402000((unsigned int)(a4), (unsigned int)(a12));")
check("nearmiss: an unread parameter between two read ones: one structure by value",
      (next(_nm.rw_argstruct(_u))[0], "FUN_00402000((unsigned int)(p_s.a4), (unsigned int)(p_s.a12));" in _lines(
          next(_nm.rw_argstruct(_u))[1])), ("argstruct:0-2", True))
# the order of a float sum is changed only where the compiler may (/fp:fast)
_u = _unit("float t1;", "float t2;", "float t3;", "float t4;", "t4 = (float)(t1 + t2 + t3);")
_n1 = len({t for _g, t in _nm.rw_terms(_u, range(_u.lo, _u.hi))})
_u.fast = True
check("nearmiss: float sums", (_n1, len({t for _g, t in _nm.rw_terms(_u, range(_u.lo, _u.hi))})), (1, 5))
# class results, parameter homes, pointers, kept stores
_u = _unit("int t1;", "t1 = (int)((int)(a4));", "*(int*)((char*)(t1)) = (int)(a8);", "return (int)(t1);",
           sig='extern "C" int __fastcall FUN_00401000(char* self, int edx_unused, int a4, int a8)')
_t = _lines(dict(_nm.rw_sret(_u)).get("sret", ""))
check("nearmiss: a function that fills its first argument and returns it returns a class",
      ("return il2c_R((int)(a8));" in _t or "return il2c_R((a8));" in _t or "return il2c_R(a8);" in _t,
       "il2c_R D_00401000::FUN_00401000(int a8)" in _t), (True, True))
_u = _unit("int t1;", "t1 = (int)((int)(a4));", "*(int*)((char*)(t1)) = (int)(a8);", "FUN_00402000((unsigned int)(t1));",
           "return (int)(t1);", sig='extern "C" int __fastcall FUN_00401000(char* self, int edx_unused, int a4, int a8)')
check("nearmiss: not when a callee gets the result's address", list(_nm.rw_sret(_u)), [])
_u = _unit("*(int*)&(a4) = (int)(a8);", "FUN_00402000((unsigned int)((int)&a4));")
check("nearmiss: what is kept in a parameter's home is a local",
      [l for l in _lines(dict(_nm.rw_params(_u)).get("params", "")) if "hs_" in l][:1], ["int hs_a4;"])
_ks = lambda *b: "hs_p" in _nm.kept_stores(_unit(*b))
check("nearmiss: a store that a later one overwrites is kept, unless something between may read it",
      (_ks("*(int*)((char*)(a4)) = (int)(a8);", "*(int*)((char*)(a4) + 4) = (int)(0);", "*(int*)((char*)(a4)) = (int)(a12);"),
       _ks("*(int*)((char*)(a4)) = (int)(a8);", "FUN_00402000();", "*(int*)((char*)(a4)) = (int)(a12);"),
       _ks("*(int*)((char*)(a4)) = (int)(a8);", "*(int*)((char*)(a4) + 4) = (int)(a12);")), (True, False, False))
# one variable, two unrelated values: each can have a variable of its own; one read by both assignments cannot
_w = ("extern \"C\" int __cdecl FUN_00401000(int a4, int a8)\n{\n    int t1;\n    int t2;\n    t1 = (int)(a4 + 1);\n    if (a4 > t1) {\n        t1 = (int)(a8);\n"
      "    } else if (a4 == 3) {\n        t1 = (int)(a4 + 2);\n    }\n    t2 = (int)(t1);\n    t1 = (int)(a8 + 3);\n    return t2 * t1;\n}\n")
_u = _nm.Unit(_w, 0x401000)
_v = _nm.var_webs(_u)
check("nearmiss: a variable's separate values, through else if", {k: [[_u.lines[x[0]].strip()[:14] for x in w] for w in ws] for k, ws in _v.items()},
      {"t1": [["t1 = (int)(a4 ", "if (a4 > t1) {", "t1 = (int)(a8)", "t1 = (int)(a4 ", "t2 = (int)(t1)"], ["t1 = (int)(a8 ", "return t2 * t1"]]})
_t = dict(_nm.rw_webs(_u, []))
check("nearmiss: one of them renamed", ["t1w1 = (int)(a8 + 3);" in _t["web:t1#1"], "return t2 * t1w1;" in _t["web:t1#1"], "    int t1w1;" in _t["web:t1#1"].split("\n"),
                                       "t2 = (int)(t1);" in _t["web:t1#1"]], [True] * 4)
_u = _nm.Unit("extern \"C\" int __cdecl FUN_00401000(int a4)\n{\n    int t1;\n    int t2;\n    t1 = (int)((int)2);\n    t2 = (int)(a4 + t1);\n    return t2 * t1;\n}\n", 0x401000)
check("nearmiss: a constant's variable written out", _lines(dict(_nm.rw_const(_u, []))["const@4"])[-4:], ["t2 = (int)(a4 + (int)2);", "return t2 * (int)2;", "}", ""])

# calls that return a class by value (tools/structret.py)
import structret as _sr, rereads as _rr
_u = _unit("int t1;", "int t2;", "int v_l8[2];", "t1 = (int)FUN_00402000((unsigned int)(((int)((int)&v_l8))), (unsigned int)(a4));",
           "t2 = (int)FUN_00403000((unsigned int)(((int)(*(int*)((char*)(t1))))), (unsigned int)(((int)(*(int*)((char*)(t1) + 4)))), (unsigned int)(a8));",
           sig='extern "C" int __cdecl FUN_00402000(...);\nextern "C" int __cdecl FUN_00403000(...);\nextern "C" void __cdecl FUN_00401000(int a4, int a8, int a12)')
_v = dict(_sr.variants(_u.text))
check("structret: a callee that fills a local and returns it returns a class; the local is gone",
      [l for l in _lines(_v["byval"]) if "FUN_00402000" in l or "v_l8" in l],
      ["il2c_rv2 __cdecl FUN_00402000(unsigned int);", "t1 = (int)&(const il2c_rv2&)FUN_00402000((unsigned int)(a4));"])
check("structret: a result passed on as two words is one argument",
      [l for l in _lines(_v["byval+in"]) if l.startswith("t2")], ["t2 = (int)FUN_00403000(FUN_00402000((unsigned int)(a4)), (unsigned int)(a8));"])
check("structret: a result nobody reads through is left alone", list(_sr.variants(_u.text.replace("(char*)(t1)", "(char*)(a4)"))), [])
# variables the original did not have (tools/rereads.py)
_u = _unit("int t1;", "t1 = (int)(*(int*)((char*)(a4) + 8));", "if (t1 != (int)*(int*)((char*)(a4) + 12)) {",
           "    FUN_00402000((unsigned int)(((int)(*(volatile int*)((char*)(a4) + 12))) - t1));", "}")
_v = dict(_rr.variants(_u, [_u.lo + 2]))
_p = next(t for n, t in _v.items() if n.startswith("flat+pair@"))
check("rereads: two members compared and subtracted go through methods that read both",
      [l for l in _lines(_p) if "->g()" in l], ["if (((il2c_pne_8_12*)((char*)(a4) + 8))->g()) {",
                                                "FUN_00402000((unsigned int)(((il2c_psub_12_8*)((char*)(a4) + 12))->g()));"])
check("rereads: neither the variable nor the volatile is left", ("volatile" in _p, [l for l in _lines(_p) if l.startswith("t1 =")]), (False, []))

# a frame written as one structure, cut into objects (tools/framesplit.py)
import framesplit as _fs
_t = "\n".join(["struct il2c_fr0 {", "    int v_l24;", "    int v_l20;", "    int v_l16[2];", "    char pad0[4];", "    int v_l4;", "};",
                'extern "C" void __cdecl FUN_00401000()', "{", "    il2c_fr0 fr0;", "    FUN_00402000(&fr0.v_l24, &fr0.v_l16);",
                "    fr0.v_l20 = fr0.v_l4;", "}", ""])
_v = list(_fs.variants(_t))
check("framesplit: first the cut at the member whose address is taken; the unused bytes stay with the object below them",
      (_v[0][0], _lines(_v[0][1])[:9], [l for l in _lines(_v[0][1]) if l.endswith(("fr0;", "fr1;")) or "FUN_00402000" in l]),
      ("cut:v_l16", ["struct il2c_fr0 {", "int v_l24;", "int v_l20;", "};", "struct il2c_fr1 {", "int v_l16[2];", "char pad0[4];", "int v_l4;", "};"],
       ["il2c_fr0 fr0;", "il2c_fr1 fr1;", "FUN_00402000(&fr0.v_l24, &fr1.v_l16);"]))
check("framesplit: every cut once; a member alone is a local", (len(_v) == len({t for _n, t in _v}), "    v_l20 = v_l4;" in
      dict(_v)["cut:v_l20,v_l16,v_l4-pad"]), (True, True))
check("framesplit: a structure used as a whole is not cut", list(_fs.variants(_t.replace("&fr0.v_l24", "&fr0"))), [])
