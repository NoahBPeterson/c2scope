# loops with two ways out, choices between two locals and early returns (tools/flowform.py, tools/joinret.py): compiled
# /O2, lifted from their own bytes and recompiled; then the rules on texts alone (no compile)
_r = subprocess.run([sys.executable, "-c", "import sys; sys.path.insert(0, 'tools'); import il2c_od, json; "
                     "print(json.dumps(il2c_od.selfcheck('tests/data/lift/lift_flow.cpp', "
                     "'/O2 /MD /Gy /TP /GS-')))"],
                    capture_output=True, text=True, cwd=HERE, env=dict(os.environ, C2_BUILD="15.00"))
try:
    _got = json.loads(_r.stdout.strip().splitlines()[-1])
except Exception:
    _got = {"error": _r.stderr[-300:]}
for _nm, _what in (("fl_sift", "a break ahead of the work"), ("fl_skip", "two tests at the bottom"),
                   ("fl_larger", "the larger of two locals"), ("fl_early", "an early return")):
    check("lift /O2 flow: %s" % _what, next((v for k, v in _got.items() if k.startswith("?%s@@" % _nm)), _got.get("error", "?")),
          "MATCH")
sys.path.insert(0, os.path.join(HERE, "tools"))
import flowform as _ff
import joinret as _jr
_T = 'extern "C" int __cdecl FUN_00401000(int a4, int a8)\n{\n    int t1;\n    int t2;\n    int t3;\n%s}\n'
_LOOP = ("    t1 = (int)(a4);\n    if (t1 != (int)0) {\n        for (;;) {\n            t2 = (int)(*(int*)((char*)(t1) + 4));\n"
         "            if (t2 == a8) {\n                break;\n            }\n            t1 = (int)(*(int*)((char*)(t1)));\n"
         "            if (t1 == (int)0) {\n                return (int)(0);\n            }\n        }\n%s    }\n    return (int)(0);\n")
for _what, _f, _in, _want in (
        ("a guarded search is one while", _ff.first, _LOOP % "        return (int)(t2);\n",
         ["while (t1 != (int)0) {", "return (int)(t2);"]),
        ("a guard that is another test stays", _ff.first,
         (_LOOP % "        return (int)(t2);\n").replace("if (t1 != (int)0)", "if (t1 != (int)8)"), None),
        ("a loop's end that is not what follows stays", _ff.first,
         (_LOOP % "        return (int)(t2);\n").replace("return (int)(0);", "return (int)(7);", 1), None),
        ("two locals' addresses: the arm set first is the first", _ff.first,
         "    int v_l8;\n    int v_l4;\n    f((int)((int)&v_l4), (int)((int)&v_l8));\n    t1 = (int)((int)&v_l8);\n"
         "    if (v_l4 < v_l8) {\n        t1 = (int)((int)&v_l4);\n    }\n    return (int)(*(int*)((char*)(t1)));\n",
         ["if (v_l4 >= v_l8) {\n        t1 = (int)((int)&v_l8);\n    } else {\n        t1 = (int)((int)&v_l4);"]),
        ("... unless the test reads it", _ff.first,
         "    int v_l8;\n    int v_l4;\n    f((int)((int)&v_l4), (int)((int)&v_l8));\n    t1 = (int)((int)&v_l8);\n"
         "    if (t1 < a8) {\n        t1 = (int)((int)&v_l4);\n    }\n    return (int)(*(int*)((char*)(t1)));\n", None),
        ("an early return is not joined with the last", _jr.join,
         "    if (a4 == (int)0) {\n        return (int)(0);\n    }\n    f(a4);\n    return (int)(0);\n", None),
        ("one at the end of other work is", _jr.join,
         "    if (a4 == (int)0) {\n        f(a8);\n        return (int)(0);\n    }\n    f(a4);\n    return (int)(0);\n",
         ["} else {"])):
    _x = _f(_T % _in)
    check("flowform: %s" % _what, _x if _want is None else [w for w in _want if w not in (_x or "")], None if _want is None else [])
