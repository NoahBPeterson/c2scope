# the lifter at /O2 (docs/c2/lift2il.md): small sources compiled /O2 /arch:SSE /fp:fast, lifted from their own bytes
# and recompiled (o2_sx: a movsx load is a signed char); o2_fsel: `comiss; jbe` skips the code that runs when a > b
# (fcomi's flags: unordered jumps), written `a > b`, not the NaN-inclusive `!(a <= b)` that loads the operands the
# other way round (Spore 00745e00)
_r = subprocess.run([sys.executable, "-c", "import sys; sys.path.insert(0, 'tools'); import il2c_od, json; "
                     "print(json.dumps(il2c_od.selfcheck('tests/data/lift/lift_o2.cpp', "
                     "'/O2 /MD /Gy /TP /arch:SSE /fp:fast')))"],
                    capture_output=True, text=True, cwd=HERE, env=dict(os.environ, C2_BUILD="15.00"))
try:
    _got = json.loads(_r.stdout.strip().splitlines()[-1])
except Exception:
    _got = {"?o2_sx@@": _r.stderr[-300:]}
check("lift /O2: a movsx load is a signed char", next((v for k, v in _got.items() if k.startswith("?o2_sx@@")), "?"),
      "MATCH")
import glob as _glob, hashlib as _hl


def _gen(name):
    """The generated source of this run for a decorated name (the newest: gen_<name's md5>_<text's md5>.cpp)."""
    return max(_glob.glob(os.path.join(HERE, "work", "scratch", "il2c_od", "gen_%s_*.cpp" % _hl.md5(name).hexdigest()[:8])),
               key=os.path.getmtime, default="")


_g = _gen(b"?o2_fsel@@YAHPAUP@@HH@Z")
check("lift /O2: comiss + jbe skips the code that runs when a > b",
      bool(os.path.exists(_g) and re.search(r"if \([^\n]* > \(float\)", open(_g).read())), True)
_g = _gen(b"?o2_fcomip@@YAHPANH@Z")
check("lift /O2: fucomip / fcomip pop the x87 stack (an int function, no float left for the ret)",
      bool(os.path.exists(_g) and 'int __cdecl FUN_' in open(_g).read() and "return (float)" not in open(_g).read()),
      True)
for _nm, _what in (("?o2_vmem@@", "a virtual call on a member object, the vtable read through the owner's base"),
                   ("?o2_cfp@@", "merged cdecl cleanups and an esp frame's own teardown; `call ecx` passes no this"),
                   ("?o2_bret@@", "a bool variable returned as is (mov al, bl)"),
                   ("?o2_bret2@@", "a bool callee's result kept in a bool variable"),
                   ("?o2_subsw@@", "a chain of subs tested against 0 is a switch (sub eax, K; je; sub eax, 8; je)"),
                   ("?o2_com@@", "a COM-style call through the object's vtable, the object pushed first: __stdcall"),
                   ("?o2_pmf@@", "a call through a pointer to member (this in ecx, no virtual slot)"),
                   ("?o2_nest@@", "a call nested in another's arguments: its cleanup pops only its own"),
                   ("?o2_idx@@", "sar + lea of a scaled index: a multiply, not a shift")):
    check("lift /O2: %s" % _what, next((v for k, v in _got.items() if k.startswith(_nm)), "?"), "MATCH")
# no goto in the lift (docs/c2/lift2il.md "No goto"): each function's lift had a goto of the shape named (the
# `#goto:` entry: the shapes of the goto form, and the rewrite that matched); the goto-free rewrite matches
for _nm, _shape, _what in (("?o2_gback@@", "backward", "a loop test the structuring left as a goto"),
                           ("?o2_gbrk@@", "backward", "a counted loop with a break"),
                           ("?o2_gfwd@@", "to-return", "two arms reaching one return"),
                           ("?o2_subsw@@", "switch", "a switch's compare chain"),
                           ("?o2_gring@@", "forward-into-code", "a loop entered at two points (a shared `p = 0` block)"),
                           ("?o2_gfw@@", "forward", "forward gotos out of nested ifs")):
    _gs = next((v for k, v in _got.items() if k.startswith("#goto:" + _nm)), "")
    check("lift /O2, no goto: %s (%s)" % (_what, _shape),
          (next((v for k, v in _got.items() if k.startswith(_nm)), "?"), _shape in _gs.split()[0].split(",") if _gs else False),
          ("MATCH", True))
# degoto's rewrites on small goto texts (no compile): a goto to a loop's exit is a break; a loop exit to code placed
# after the return keeps it there behind a flag (one of the variants); a case sharing the default's code keeps a block
# of its own; a loop entered in its middle is `for (;;)` with the test inside
sys.path.insert(0, os.path.join(HERE, "tools"))
import degoto as _dg
_DG = {
    "break": ("int f(int* p, int n)\n{\n    int i;\n    i = 0;\n    do {\n        if (p[i] == 0) goto L1;\n"
              "        i = i + 1;\n    } while (i < n);\n    L1:;\n    p[1] = i;\n    return i;\n}", ["break;"]),
    "flagexit": ("int f(int* s, int c)\n{\n    int p;\n    do {\n        if (s[4] != 0) goto L2;\n        c = c - 1;\n"
                 "    } while (c != 0);\n    p = 0;\n    L1:;\n    s[1] = p;\n    return p;\n    L2:;\n    p = s[4];\n"
                 "    s[4] = 0;\n    goto L1;\n}", ["il2c_f1 = 1;", "if (il2c_f1 != 0) {"]),
    "switch": ("int f(int x)\n{\n    int r;\n    r = 5;\n    switch ((unsigned int)(x)) { case 0: goto L3; case 1: goto L1; "
               "case 2: goto L2; default: goto L3; }\n    goto L1;\n    goto L2;\n    goto L3;\n    L1:;\n    return 7;\n"
               "    L2:;\n    r = 9;\n    L3:;\n    return r;\n}", ["case 0:\n        return r;\n      case 1:", "default:"]),
    "into": ("int f(int* p, int n)\n{\n    int s;\n    s = 0;\n    goto L2;\n    L1:;\n    s = s ^ n;\n    L2:;\n"
             "    s = s + p[n];\n    n = n - 1;\n    if (n != 0) goto L1;\n    return s;\n}", ["for (;;) {", "break;"]),
    # a case that goes where the default goes is left out; the default's code is what follows the switch (00deb5d0)
    "switch, a hole": ("int f(int x)\n{\n    int r;\n    switch ((unsigned int)(x)) { case 0: goto L1; case 1: goto L9; "
                       "case 2: goto L2; default: goto L9; }\n    L1:;\n    return 7;\n    L2:;\n    x = 9;\n    L9:;\n"
                       "    return x;\n}", ["      case 0:\n        return 7;\n      case 2:\n        x = 9;\n    }\n    return x;"]),
    # a case's block placed after the code that follows the switch moves back into it (00dee890)
    "switch, gathered": ("int f(int x)\n{\n    switch ((unsigned int)(x)) { case 0: goto L1; case 1: goto L3; default: "
                         "goto L2; }\n    L1:;\n    x = 5;\n    L2:;\n    x = x + 1;\n    return x;\n    L3:;\n    x = 8;\n"
                         "    goto L2;\n}", ["      case 1:\n        x = 8;\n        break;\n"]),
}
# a case label is an entry into the statements it stands among: no flag initialised before it and read after it
_vs = [t for _n, t in _dg.variants("int f(int x, int y)\n{\n    switch ((unsigned int)(x)) { case 0: goto L1; default: goto L0; }\n"
       "    L0:;\n    x = 1;\n    if (y == 1) goto L2;\n    L1:;\n    x = 2;\n    if (y == 2) goto L3;\n    return x;\n"
       "    L2:;\n    x = 3;\n    L3:;\n    x = x + 4;\n    return x;\n}")]
check("degoto: no flag set before a case label and read after it", [t for t in _vs if "il2c_f" in t and "switch" in t and
      t.index("case 0:") > t.index("il2c_f", t.index("switch"))], [])
for _k, (_src, _want) in _DG.items():
    _vs = [t for _n, t in _dg.variants(_src)]
    check("degoto: %s" % _k, (any(_dg.HAS_GOTO.search(t) for t in _vs), any(all(w in t for w in _want) for t in _vs)),
          (False, True))
# 4-float vectors (docs/c2/lift2il.md "Vectors")
_r = subprocess.run([sys.executable, "-c", "import sys; sys.path.insert(0, 'tools'); import il2c_od, json; "
                     "print(json.dumps(il2c_od.selfcheck('tests/data/lift/lift_vec.cpp', "
                     "'/O2 /MD /Gy /TP /arch:SSE /fp:fast /GS-')))"],
                    capture_output=True, text=True, cwd=HERE, env=dict(os.environ, C2_BUILD="15.00"))
try:
    _got = json.loads(_r.stdout.strip().splitlines()[-1])
except Exception:
    _got = {"error": _r.stderr[-300:]}
check("lift /O2: vectors (a splat times a load, _mm_set_ps, a shuffle)", {k.split("@")[0]: v for k, v in _got.items()},
      {"?v_scale": "MATCH", "?v_set": "MATCH", "?v_perp": "MATCH"})
# EH states as scopes (docs/c2/lift2il.md "EH scopes"), on small texts: the object's slots become a class, the code
# after the leaving store its destructor; a state no class is found for becomes an empty guard, the code left alone
import types as _ty, eh_scopes as _es, il2c_lift as _il
def _ehs(states, body):
    _lf = _ty.SimpleNamespace(eh=dict(states=states, tries=[], node=-12), frame_offsets=lambda: {-16})
    return _es.scopes(_lf, None, 0x401000, ["self"], ["char* self"], lambda e: [], body, dict(
        pure=_il.pure, sig=lambda *a: "void __cdecl FUN_00401000(void)\n", split=lambda s: s.split(", "),
        drop_dead=lambda b: b))
_t = _ehs([dict(to=-1, kind="local", off=-16, add=0, dtor=0)],
          "{\n    int v_l16;\n    int t1;\n    v_l16 = (int)((int)0);\n    __EH(0);\n    FUN_00402000((int)&v_l16);\n"
          "    t1 = (int)(v_l16);\n    __EH(-1);\n    if (t1 != (int)0) {\n        FUN_00403000(t1);\n    }\n"
          "    FUN_00404000();\n    return;\n}")
check("EH scopes: an inlined smart pointer is a class of its slot, its release the destructor",
      (bool(re.search(r"struct G0_00401000 \{\n    int v_l16;", _t)), _t.count("FUN_00403000"), "__EH" in _t,
       _t.index("FUN_00403000") < _t.index("void __cdecl FUN_00401000") < _t.index("FUN_00404000")),
      (True, 1, False, True))
_t = _ehs([dict(to=-1, kind="slot", off=-16, add=4, dtor=0)],
          "{\n    __EH(0);\n    FUN_00402000();\n    __EH(-1);\n    FUN_00403000();\n    return;\n}")
check("EH scopes: a state with no class is an empty guard, the code unchanged",
      ("il2c_Et e0_0(" in _t, _t.index("e0_0(") < _t.index("FUN_00402000") < _t.rindex("    }\n") <
       _t.index("FUN_00403000")), (True, True))
# the flags a function's own code shows (tools/flagfix.py)
import flagfix as _ff
check("flagfix: SSE arithmetic is /arch:SSE /fp:fast, no cookie is /GS-; /Od has /Ob1 too",
      (_ff.fix("/O2 /MD", bytes.fromhex("f30f58c1c3"), 0x401000), _ff.fix("/Od /MD", bytes.fromhex("f30f58c1c3"), 0x401000)),
      ("/O2 /MD /arch:SSE /fp:fast /GS-", "/Od /Ob1 /MD /arch:SSE /fp:fast"))
# inlined member functions as member functions again (docs/c2/lift2il.md "Classes"), on small texts
import class_forms as _cf
_D = "    int t1;\n    int t2;\n    int t3;\n    int t4;\n"
_t = _cf.methods('void __cdecl FUN_00f00000(...);\n\nextern "C" void __fastcall FUN_00401000(char* self, int edx_unused)\n{\n' + _D +
                 "    t1 = (int)((int)(self));\n    t2 = (int)(*(int*)((char*)(t1) + 84));\n    if (t2 != (int)0) {\n"
                 "        if ((int)*(int*)((char*)(t2) - 4) != (int)0) {\n            FUN_00f00000((unsigned int)(t2));\n"
                 "        }\n    }\n    *(int*)((char*)(t1)) = (int)(0);\n    return;\n}\n", 0x401000) or ""
check("class_forms: a vector's inlined destructor is a member called on its address",
      ("((il2c_m1_00401000*)((int)(t1 + (int)84)))->f();" in _t, "t2 = (int)(*(int*)((char*)this));" in _t,
       _t.count("FUN_00f00000((unsigned"), _t.index("struct il2c_m1") < _t.index("FUN_00401000(char")), (True, True, 1, True))
_t = _cf.methods('struct C_00402000 { void FUN_00402000(int, int); };\n\nextern "C" void __fastcall FUN_00401000(char* self, int edx_unused)\n{\n' + _D +
                 "    t1 = (int)((int)(self));\n    t2 = (int)(t1 + (int)8);\n"
                 "    ((C_00402000*)(t2))->FUN_00402000((int)(1), (int)(2));\n    t3 = (int)(*(int*)((char*)(t2) + 4));\n"
                 "    *(int*)((char*)(t2)) = (int)(t3);\n    return;\n}\n", 0x401000) or ""
check("class_forms: the statements on a pointer to a subobject are one member function on it",
      ("((C_00402000*)((int)this))->FUN_00402000(" in _t, "*(int*)((char*)((int)this) + 4)" in _t,
       "((il2c_m1_00401000*)((int)(t1 + (int)8)))->f();" in _t), (True, True, True))
_t = _cf.methods('extern "C" int __cdecl FUN_00401000(int a4)\n{\n' + _D +
                 "    t1 = (int)(a4);\n    if (a4 != (int)0) {\n        t2 = (int)(t1 + (int)1);\n"
                 "        t3 = (int)(*(int*)((char*)(t2)));\n        *(int*)((char*)(t1)) = (int)(t3);\n"
                 "        t1 = (int)(t2);\n    }\n    return (int)(t1);\n}\n", 0x401000) or ""
check("class_forms: a variable the member reads before it sets it comes in as a parameter",
      ("__forceinline int f(int t1)" in _t, "->f(t1);" in _t), (True, True))
_t = _cf.releases("struct il2c_vc0 {\n    virtual ~il2c_vc0();\n};\nvoid f()\n{\n    t1 = (int)(*(int*)((char*)(t9)));\n"
                  "    if (t1 != (int)0) {\n        t2 = (int)(t1 + (int)4);\n"
                  "        t3 = (int)_InterlockedDecrement((long volatile*)(t2));\n        if (t3 == (int)0) {\n"
                  "            _InterlockedExchange((long volatile*)(t2), (long)((int)1));\n"
                  "            if (t1 != (int)0) {\n                delete (il2c_vc0*)(t1);\n            }\n        }\n    }\n}\n")
check("class_forms: a reference count dropped to 0, set to 1 and deleted is the class's Release()",
      ("((il2c_vc0*)(*(int*)((char*)(t9))))->il2c_release4();" in _t, "delete this;" in _t, "delete (il2c_vc0" in _t),
      (True, True, False))
_t = _il.param_homes("int __cdecl FUN_00401000(int a4)\n{\n    int t1;\n    t1 = (int)((int)(a4));\n    *(int*)&(a4) = (int)(5);\n"
                     "    g((int)&a4);\n    return (int)(t1);\n}\n", 0x401000) or ""
check("param_homes: a dead parameter's home that takes another value is a local",
      ("    int x4;" in _t, "x4 = " in _t or "&(x4) = " in _t, "&x4" in _t, "t1 = (int)((int)(a4));" in _t), (True,) * 4)
check("param_homes: a parameter only updated stays one",
      _il.param_homes("int __cdecl FUN_00401000(int a4)\n{\n    if (a4 == 0) {\n        a4 = (int)(5);\n    }\n"
                      "    return (int)(a4);\n}\n", 0x401000), None)
_t = _il.nothrow_frees("void __cdecl FUN_00f00000(...);\nvoid __cdecl FUN_00e00000(...);\nvoid f()\n{\n    if (t1 != (int)0) {\n"
                       "        if ((int)*(int*)((char*)(t1) - 4) != (int)0) {\n            FUN_00f00000((unsigned int)(t1));\n"
                       "        }\n    }\n    FUN_00e00000((unsigned int)(t1));\n}\n")
check("nothrow_frees: what frees a container's buffer throws nothing, another callee may",
      ("FUN_00f00000(...) throw();" in _t, "FUN_00e00000(...) throw();" in _t), (True, False))
check("cross_segments: a load read only after a state store goes after it",
      _il.cross_segments([["    f();", "    t1 = (int)(*(int*)(t9));"], ["    g(t1);"]]),
      [["    f();"], ["    t1 = (int)(*(int*)(t9));", "    g(t1);"]])
check("bool_callees: a callee every call of which is read as a byte returns bool",
      ("bool __cdecl FUN_00402000(...);" in _il.bool_callees("int __cdecl FUN_00402000(...);\nvoid f()\n{\n    x = (bool)FUN_00402000(1);\n}\n"),
       "int __cdecl FUN_00402000(...);" in _il.bool_callees("int __cdecl FUN_00402000(...);\nvoid f()\n{\n    x = (bool)FUN_00402000(1);\n    y = FUN_00402000(2);\n}\n")),
      (True, True))
