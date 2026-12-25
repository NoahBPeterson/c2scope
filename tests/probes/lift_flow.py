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
# loops loopform.py leaves as they are (L2C_LOOPHALF)
import loopform as _lf
_DOWN = ("    if (a4 != (int)0) {\n%s        do {\n            f(a8);\n            t1 = (int)(t1 - (int)1);\n"
         "        } while (t1 != (int)0);\n    }\n    return (int)(0);\n") % "        t1 = (int)(a4);\n"
_BOTH = ("    t1 = (int)((int)0);\n    if ((int)(t1) < (int)(a8)) {\n        t2 = (int)(%s);\n        do {\n"
         "            f((int)(*(int*)((char*)(t2))));\n            t1 = (int)(t1 + (int)1);\n            t2 = (int)(t2 + (int)12);\n"
         "        } while ((int)(t1) < (int)(a8));\n    }\n    return (int)(0);\n")
for _what, _in, _want in (("a count copied behind the test keeps its loop", _DOWN, False),
                          ("a pointer read from memory, stepped beside the counter, keeps its loop",
                           _BOTH % "*(int*)((char*)(a4) + 8)", False),
                          ("a pointer at a field of a parameter is the counter's index", _BOTH % "a4 + (int)8", True)):
    _lf.KEEPHALF[0] = True
    _on = _lf.undo(_T % _in)
    _lf.KEEPHALF[0] = False
    _off = _lf.undo(_T % _in)
    _lf.KEEPHALF[0] = True
    check("loopform: %s" % _what, ["for (" in (_on or ""), "for (" in (_off or "")], [_want, True])
# two call results compared: the first call on the left, the casts of the comparison kept (Spore 00cd6130)
import branchform as _bfm
_t = ('extern "C" void __cdecl FUN_00401000(int a4)\n{\n    int t1;\n    int t2;\n    t1 = (int)((C_00402000*)(a4))->FUN_00402000();\n'
      '    t2 = (int)((C_00403000*)(a4))->FUN_00403000();\n    if (%s) {\n        FUN_00404000();\n    }\n}\n')
for _c, _w in (("(unsigned int)(t1) >= (unsigned int)(t2)", ["(unsigned int)", ">=", "00402000", "00403000"]),
               ("(int)(t2) < (int)(t1)", ["(int)", ">", "00402000", "00403000"])):
    _x = _bfm._tree(_bfm.cmpcalls)(_t % _c) or ""
    _i = next((l for l in _x.split("\n") if l.startswith("    if (")), "")
    check("lift: two calls compared, `%s`" % _c, [_i.count(_w[0]) >= 2, " %s " % _w[1] in _i, 0 < _i.find("FUN_" + _w[2]) < _i.find("FUN_" + _w[3])],
          [True, True, True])
