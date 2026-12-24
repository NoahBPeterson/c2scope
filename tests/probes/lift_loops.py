# counted loops written as the source has them (tools/loopform.py): compiled /O2, lifted from their own bytes and
# recompiled; lp_index and lp_find match no version without it. Then its steps on texts alone (no compile)
_r = subprocess.run([sys.executable, "-c", "import sys; sys.path.insert(0, 'tools'); import il2c_od, json; "
                     "print(json.dumps(il2c_od.selfcheck('tests/data/lift/lift_loops.cpp', "
                     "'/O2 /MD /Gy /TP /GS-')))"],
                    capture_output=True, text=True, cwd=HERE, env=dict(os.environ, C2_BUILD="15.00"))
try:
    _got = json.loads(_r.stdout.strip().splitlines()[-1])
except Exception:
    _got = {"error": _r.stderr[-300:]}
for _nm, _what in (("lp_index", "an index beside the counter"), ("lp_find", "a bound read in the test, a middle field"),
                   ("lp_fixed", "a fixed count"), ("lp_rows", "two arrays of one index"), ("lp_copy", "a string copy"),
                   ("lp_back", "pointers stepped down first"), ("lp_scan", "a search up to a member's end")):
    check("lift /O2 loops: %s" % _what, next((v for k, v in _got.items() if k.startswith("?%s@@" % _nm)), _got.get("error", "?")),
          "MATCH")
sys.path.insert(0, os.path.join(HERE, "tools"))
import loopform as _lf
_T = 'extern "C" int __cdecl FUN_00401000(int a4, int a8)\n{\n    int t1;\n    int t2;\n    int t3;\n%s    return 0;\n}\n'
for _what, _in, _want in (
        ("a down counter and an offset are one index",
         "    if (a8 > (int)0) {\n        t1 = (int)((int)0);\n        t2 = (int)(a8);\n        do {\n"
         "            f((int)(*(int*)((char*)(a4) + t1 + 8)));\n            t1 = (int)(t1 + (int)12);\n"
         "            t2 = (int)(t2 - (int)1);\n        } while (t2 != (int)0);\n    }\n",
         ["for (; t5001 < a8; t5001 = (int)(t5001 + (int)1)) {", "(char*)(a4) + (t5001)*12 + 8"]),
        ("a down counter alone stays",
         "    if (a8 > (int)0) {\n        t2 = (int)(a8);\n        do {\n            f(1);\n"
         "            t2 = (int)(t2 - (int)1);\n        } while (t2 != (int)0);\n    }\n", None),
        ("a pointer moved to a middle field, its start also read",
         "    t1 = (int)(a4 + (int)8);\n    do {\n        if ((int)(t1 - (int)8) != (int)0) {\n"
         "            *(int*)((char*)(t1) - 4) = (int)(t2);\n        }\n        t1 = (int)(t1 + (int)32);\n"
         "        t2 = (int)(g());\n    } while (t2 != (int)3);\n",
         ["t1 = (int)(a4);", "if ((int)(t1) != (int)0)", "*(int*)((char*)(t1) + 4)"]),
        ("a guard that is another test stays",
         "    t1 = (int)((int)0);\n    if (a8 > (int)3) {\n        do {\n            f(t1);\n"
         "            t1 = (int)(t1 + (int)1);\n        } while (t1 < a8);\n    }\n", None),
        ("a table's end address is a count",
         "    t1 = (int)((int)g_01488908);\n    do {\n        f((int)(*(int*)((char*)(t1) + 4)));\n"
         "        t1 = (int)(t1 + (int)12);\n    } while (t1 < (int)g_01488f44);\n",
         ["*12", "< (int)133"])):
    _x = _lf.undo(_T % _in)
    check("loopform: %s" % _what, _x if _want is None else [w for w in _want if w not in (_x or "")], None if _want is None else [])
