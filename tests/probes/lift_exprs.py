# expressions the lift had as chains of named steps (tools/exprform.py): self-made sources compiled, lifted from their own
# bytes and recompiled; ex_bytes and ex_bound are DIFFs with L2C_EXPRFORM=0
_r = subprocess.run([sys.executable, "-c", "import sys; sys.path.insert(0, 'tools'); import il2c_od, json; "
                     "print(json.dumps(il2c_od.selfcheck('tests/data/lift/lift_exprs.cpp', "
                     "'/O2 /MD /Gy /TP /GS-')))"],
                    capture_output=True, text=True, cwd=HERE, env=dict(os.environ, C2_BUILD="15.00"))
try:
    _got = json.loads(_r.stdout.strip().splitlines()[-1])
except Exception:
    _got = {"error": _r.stderr[-300:]}
for _nm, _what in (("ex_bytes", "a pointer and a count stepped in place, a sum built up in one variable"),
                   ("ex_max", "a maximum and a range test that read the member again"),
                   ("ex_mul8", "x * 8 made of three adds"),
                   ("ex_bound", "a loop's bound computed in its test"),
                   ("ex_find", "a loop's end read in its test")):
    check("lift expressions: %s" % _what, next((v for k, v in _got.items() if k.startswith("?%s@@" % _nm)), _got.get("error", "?")),
          "MATCH")
# rules that need a call between functions (a relocation, which selfcheck cannot have): on a text, no compiler
import exprform as _ef
_t = """extern "C" int __cdecl FUN_00402000(unsigned int, unsigned int);

extern "C" void __cdecl FUN_00401000(int a4, int a8, int a12)
{
    int t1;
    int t2;
    int t3;
    if ((int)(a8) > (int)1) {
        t1 = (int)((int)(a8) * (int)4);
        t2 = (int)((int)(a4) + t1);
        FUN_00402000((unsigned int)(t2), (unsigned int)((int)(a12)));
    } else {
        t3 = (int)((int)(a8) * (int)4);
        t2 = (int)((int)(a4) + t3);
        *(int*)((char*)(t2)) = (int)((int)0);
    }
    FUN_00402000((unsigned int)(t2), (unsigned int)((int)(a12)));
}
"""
_x = _ef._tree(_ef.again)(_t) or ""
check("lift expressions: `p + n` of both arms written at each use", (_x.count("(int)(a8) * (int)4"), "t2" in _x), (3, False))
_x = _ef.predicate(_t) or ""
check("lift expressions: a last argument only passed on is an object by value",
      ("int a4, int a8, il2c_dw a12)" in _x, _x.count(", a12);"), "FUN_00402000(unsigned int, il2c_dw);" in _x), (True, 2, True))
_x = _t.replace("t3 = (int)((int)(a8) * (int)4);", "t3 = (int)((int)(a8) * (int)8);")
check("lift expressions: two different values stay a variable", _ef._tree(_ef.again)(_x), None)
