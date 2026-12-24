# il2c_od.od_forms: the last text rewrites at /Od, each as cl has to see it (docs/c2/lift2il.md "/Od mode")
import il2c_od as _O

for _what, _f, _in, _out in (
        ("a step in front of its loop is a for", _O.od_for_steps,
         "{\n    v_l8 = 0;\n    do {\n        break;\n        v_l8 = (int)(v_l8 + 1);\n    } while (0);\n    while (v_l8 < a4) {\n        FUN_00401000(v_l8);\n        v_l8 = (int)(v_l8 + 1);\n    }\n}",
         "    for (; v_l8 < a4; v_l8 = (int)(v_l8 + 1)) {\n        FUN_00401000(v_l8);\n    }\n"),
        ("a comma's chain of tests is not a value", _O.od_commas,
         "    if (a4 == 0 || (v_l8 = FUN_00401000(), !(v_l8 != 0 && a4 > 3))) {\n        return;\n    }\n",
         "if (a4 == 0 || (v_l8 = FUN_00401000(), v_l8 == 0) || a4 <= 3) {"),
        ("a 0/1 temporary is a condition's value", _O.od_flags,
         "{\n    int t1;\n    if (v_l8 > 3) {\n        t1 = 0;\n    } else {\n        t1 = 1;\n    }\n    v_l12 = t1;\n}\n",
         "    v_l12 = (v_l8 > 3 ? 0 : 1);\n"),
        ("a delete's result keeps its slot", _O.od_deletes,
         "    int t9;\n    if (v_l8 != 0) {\n        FUN_00401000(v_l8);\n        FUN_00402000(v_l8);\n        t9 = v_l8;\n    } else {\n        t9 = 0;\n    }\n",
         "    v_l8 != 0 ? (FUN_00401000(v_l8), FUN_00402000(v_l8), v_l8) : 0;\n"),
        ("a temporary read again stays", _O.od_flags,
         "{\n    int t1;\n    if (v_l8 > 3) {\n        t1 = 0;\n    } else {\n        t1 = 1;\n    }\n    v_l12 = t1;\n    v_l16 = t1;\n}\n",
         "    v_l12 = t1;\n    v_l16 = t1;\n"),
        ("a declaration nobody uses goes", _O.od_unused, "    int t1;\n    int t2;\n    t2 = a4;\n", "    int t2;\n    t2 = a4;\n")):
    _got = _f(_in)
    check("lift /Od: " + _what, _out in _got and (_f is not _O.od_unused or "t1" not in _got), True)
