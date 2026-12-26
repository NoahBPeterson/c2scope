# the /O2 lifter's readings that change a function's structure (docs/c2/lift2il.md "Readings lbench tries"): each pass
# on a small IL or C++ text, no compile
sys.path.insert(0, os.path.join(HERE, "tools"))
import types as _ty
import degoto as _dg, foldtmp as _ft, reloads as _rl, structcopy as _sc, swtree as _sw, unspill as _us
import whileloop as _wl

# a location read twice with nothing between is read volatile the second time; a store through another pointer kills it
_il = ["I 1 OPASSIGN 0 0 | t1:1004 <- [_this:1004+8]:1004", "I 2 OPASSIGN 0 0 | t2:1004 <- [_this:1004+8]:1004",
       "I 3 OPASSIGN 0 0 | [t1:1004]:1004 <- t2:1004", "I 4 OPASSIGN 0 0 | t3:1004 <- [_this:1004+8]:1004"]
check("reloads.mark: the second of two loads", ["rl=1" in l for l in _rl.mark(_il)[0]], [False, True, False, False])
# a load kept in a register for a compare alone is read in the compare, volatile (Spore 0113f9b0)
_out, _n = _rl.keep(["I 1 OPASSIGN 0 0 | t1:1004 <- [t9:1004+4]:1004", "I 2 OPCMP 0 0 | t2:9000 <- t1:1004 0:1004",
                     "I 2 OPBRANCH 0 0 |  <- s0:0 t2:9000 -> ; cc=e s0=L5"])
check("reloads.keep: mov r, [m]; test r, r", (_n, _out[0]), (1, "I 2 OPCMP 0 0 | t2:9000 <- [t9:1004+4]:1004 0:1004 ; rl=1"))
# a shift by a constant is a multiplication, not where bits are put together
check("reloads.muls", _rl.muls("    t2 = (int)(t1 << (int)5);\n    t3 = (int)(t1 << (int)4);\n    t4 = (int)(t3 | t2x);\n")
      .split("\n")[:2], ["    t2 = (int)(t1 * (int)32);", "    t3 = (int)(t1 << (int)4);"])
# a run of dwords copied between two pointers is one structure copy
_t = _sc.copies("void f(int a4, int a8)\n{\n    int t1;\n    int t2;\n    t1 = (int)(*(int*)((char*)(a8)));\n"
                "    *(int*)((char*)(a4)) = (int)(t1);\n    t2 = (int)(*(int*)((char*)(a8) + 4));\n"
                "    *(int*)((char*)(a4) + 4) = (int)(t2);\n}")
check("structcopy.copies", ("il2c_sc2" in _t, "t1" in _t), (True, False))
# a frame slot's web and the register's variable it is copied to are one variable; two that interfere are not
_lf = _ty.SimpleNamespace(eh=None, aggregates=set())
_k = [100]


def _tmp(ty="1004"):
    _k[0] += 1
    return "t%d:%s" % (_k[0], ty)


_lf.temp = _tmp
_o, _n = _us.run(["I 1 OPASSIGN 0 0 | _l8:1004 <- t1:1004", "I 2 OPCALL 0 0 |  <- ?f:1004 ; s0=?f",
                  "I 3 OPASSIGN 0 0 | t2:1004 <- _l8:1004", "I 4 OPRET 0 0 |  <- t2:1004"], _lf)
check("unspill: a spill and its reload are no copies", [l for l in _o if " OPASSIGN " in l], [])
_o, _n = _us.run(["I 1 OPASSIGN 0 0 | _l8:1004 <- t1:1004", "I 2 add 0 0 | t1:1004 <- t1:1004 1:1004",
                  "I 3 OPCALL 0 0 |  <- ?f:1004 t1:1004 ; s0=?f", "I 4 OPRET 0 0 |  <- _l8:1004"], _lf)
check("unspill: a copy of a variable that changes stays", len([l for l in _o if " OPASSIGN " in l]), 1)
# `cmp x, 20; jg R; je A; cmp x, 10; je B; goto D; R: cmp x, 30; jne D; C: ..` is a switch; the same without the jg not
_md = _ty.SimpleNamespace(reg_name=lambda r: r)
_ins = [_ty.SimpleNamespace(address=a, mnemonic="cmp", op_str="eax, 1", operands=[]) for a in range(1, 12)]
_lf = _ty.SimpleNamespace(ins=_ins, md=_md, reach_defs={}, fn_value=True, value_rets=set(), byte_rets=set())


def _cb(a, k, cc, lab):
    return ["I %d OPCMP 0 0 | t%d:9000 <- t1:1004 %d:1004" % (a, a + 50, k),
            "I %d OPBRANCH 0 0 |  <- s0:0 t%d:9000 -> ; cc=%s s0=L%s" % (a, a + 50, cc, lab)]


_tree = (_cb(1, 20, "g", "a0") + ["L 2"] + _cb(2, 20, "e", "b0") + ["L 3"] + _cb(3, 10, "e", "b1") + ["L 4"] +
         ["I 4 OPGOTO 0 0 |  <- s0:0 -> ; s0=Ld0", "L a0"] + _cb(5, 30, "ne", "d0") + ["L b2", "I 6 OPRET 0 0 |  <- 1:1004",
         "L b0", "I 7 OPRET 0 0 |  <- 2:1004", "L b1", "I 8 OPRET 0 0 |  <- 3:1004", "L d0", "I 9 OPRET 0 0 |  <- 4:1004"])
_sws = lambda o: [l.split("sw=")[1] for l in o if " OPSWITCH " in l]
check("swtree: cmp / jg / je is a switch's tree", _sws(_sw.run(_tree, _lf)), ["10:Lb1,20:Lb0,30:Lb2 def=Ld0 sgn=1"])
_chain = (_cb(1, 10, "e", "b0") + ["L 2"] + _cb(2, 20, "e", "b1") + ["L 3"] + _cb(3, 30, "ne", "d0") +
          ["L b2"] + _tree[-7:])
check("swtree: a plain chain of compares only when asked", (_sws(_sw.run(_chain, _lf)), _sws(_sw.run(_chain, _lf, True))),
      ([], ["10:Lb0,20:Lb1,30:Lb2 def=Ld0"]))
# a rotated loop is a while, the statements its end repeats in the condition
_t = _wl.whiles("int f(int t1)\n{\n    int t2;\n    int t3;\n    t2 = (int)(*(int*)((char*)(t1)));\n    if (t2 != (int)0) {\n"
                "        do {\n            t1 = (int)(t1 + (int)4);\n            t3 = (int)(*(int*)((char*)(t1)));\n"
                "            t2 = (int)(t3);\n        } while (t2 != (int)0);\n    }\n    return t1;\n}")
check("whileloop: if (c) do B while (c)", ("while (t2 != (int)0) {" in _t, "do {" in _t), (True, False))
_t = _wl.whiles("int f(int t1)\n{\n    int t2;\n    t2 = (int)(*(int*)((char*)(t1)));\n    if (t2 != (int)0) {\n"
                "        do {\n            t1 = (int)(t1 + (int)4);\n            t2 = (int)(*(int*)((char*)(t1)));\n"
                "        } while (t2 != (int)0);\n    }\n    return t1;\n}")
check("whileloop: the repeated load goes into the condition",
      "while (t2 = (int)(*(int*)((char*)(t1))), t2 != (int)0) {" in _t, True)
# a block that stood behind the code the goto skips stands behind it again (Spore 00922480)
_vs = dict(_dg.variants("int f(int x)\n{\n    if (x == 0) goto L2;\n    g(x);\n    L1:;\n    k(x);\n    if (x > 9) goto L3;\n"
                        "    return 1;\n    L3:;\n    return 5;\n    L2:;\n    h(x);\n    if (x < 0) goto L1;\n    return 2;\n}"))
check("degoto: the swapped strategy keeps the arms in the order they stood in",
      any("swapped" in n and t.index("g(x)") < t.index("h(x)") for n, t in _vs.items()), True)
# a variable read once is written where it is read; not past a store
check("foldtmp.fold", (_ft.fold("int f()\n{\n    int t1;\n    t1 = (int)(g());\n    if (t1 != 0) {\n        h();\n    }\n}"),
                       "t1" in _ft.fold("int f(int a4)\n{\n    int t1;\n    t1 = (int)(*(int*)(a4));\n    *(int*)(a4) = 5;\n"
                                        "    h(t1);\n}")),
      ("int f()\n{\n    if (((int)(g())) != 0) {\n        h();\n    }\n}", True))
# a loop's counter is no constant, though its only other write stands in the loop's head
_t = ("int f(int a4)\n{\n    int t1;\n    t1 = (int)((int)0);\n    for (; t1 < (int)(a4); t1 = (int)(t1 + (int)1)) {\n"
      "        g(t1);\n    }\n}")
check("foldtmp.fold: a counter stepped in the for head stays", _ft.fold(_t), _t)
_t = "int h(int t1)\n{\n    return t1;\n}\nint f(int a4)\n{\n    int t1;\n    t1 = (int)((int)0);\n    g(t1);\n    h(t1);\n}"
check("foldtmp.fold: a constant is not written over a helper's parameter of that name", "int h(int t1)" in _ft.fold(_t), True)
# a load both arms start with goes back under the test of the call before it
_t = _ft.fold("int f(int a4)\n{\n    int t1;\n    int t2;\n    t1 = (int)(g());\n    t2 = (int)(*(int*)(a4));\n"
              "    if (t1 != 0) {\n        h(t2);\n    } else {\n        k(t2);\n    }\n}", "call")
check("foldtmp: a call tested after a hoisted load", ("if (((int)(g())) != 0) {" in _t, _t.count("t2 = ")), (True, 2))
# a pointer tested again after its test: in memory first (an inline release()'s `delete this`)
_t = _rl.twice("void f(int a4)\n{\n    int t1;\n    t1 = (int)(*(int*)((char*)(a4) + 8));\n    if (t1 != (int)0) {\n        g(t1);\n"
               "        if (t1 != (int)0) {\n            h(t1);\n        }\n    }\n}")
check("reloads.twice", "    if (*(int*)((char*)(a4) + 8) != (int)0) {\n        t1 = " in _t, True)
# a member object's inline method that stores two pointers and tests both
_t = _rl.registrar("void f(int t1)\n{\n    int t2;\n    *(int*)((char*)(t1) + 84) = (int)(t2);\n    *(int*)((char*)(t1) + 88) = (int)(t1);\n"
                   "    if (t2 != (int)0) {\n        if (t1 != (int)0) {\n            g(t2, t1);\n        }\n    }\n}")
check("reloads.registrar", ("il2c_r0 = (char*)(t1) + 84;" in _t, "if (*(int*)(il2c_r0 + 4) != (int)0) {" in _t), (True, True))
# `g(p ? p->f() : 0)` whose tail cl copied into both arms
_t = _rl.joinzero("bool f(int t1)\n{\n    if (t1 != (int)0) {\n        t2 = (int)(h(t1));\n        g(5, (int)(t2));\n        t3 = false;\n"
                  "        return (bool)(t3);\n    }\n    t4 = (int)((int)0);\n    g(5, (int)(t4));\n    t5 = false;\n    return (bool)(t5);\n}")
check("reloads.joinzero", (_t.count("g(5"), "    } else {\n        t2 = (int)((int)0);\n    }\n    g(5, (int)(t2));" in _t), (1, True))
# an element's address kept, its first use folded
_t = _rl.element("int f(int t1, int t2)\n{\n    t3 = (int)(*(int*)((char*)(t1) + t2));\n    t4 = (int)(t1 + t2);\n"
                 "    t5 = (int)(*(int*)((char*)(t4) + 4));\n}")
check("reloads.element", "    t4 = (int)(t1 + t2);\n    t3 = (int)(*(int*)((char*)(t4)));" in _t, True)
# a range test is `x >= lo && x <= hi`; a parameter that changes is itself; a store the next ones overwrite stays
_t = _rl.ranges("int f(int t1)\n{\n    int t2;\n    t2 = (int)(t1 + (int)(-27));\n    if ((unsigned int)(t2) <= (unsigned int)1) {\n    }\n}")
check("reloads.ranges", "if (t1 >= (int)27 && t1 <= (int)28) {" in _t, True)
_t = _rl.params("int __cdecl FUN_00401000(int a4)\n{\n    int t1;\n    t1 = (int)((int)(a4));\n    t1 = (int)(t1 + (int)4);\n    return (int)(t1);\n}",
                0x401000)
check("reloads.params", ("a4 = (int)(a4 + (int)4);" in _t, "t1" in _t), (True, False))
_t = _rl.deadstores("int f(int t1)\n{\n    *(int*)((char*)(t1) + 4) = (int)((int)g_1);\n    *(int*)((char*)(t1)) = (int)((int)g_2);\n"
                    "    *(int*)((char*)(t1) + 4) = (int)((int)g_3);\n}")
check("reloads.deadstores", (_t.count("volatile"), _t.index("volatile") < _t.index("g_1")), (1, True))
_t = _rl.int64s("int f(int t1)\n{\n    int t2;\n    int t3;\n    t2 = (int)(*(int*)((char*)(t1) + 8));\n"
                "    t3 = (int)(t2 | (int)*(int*)((char*)(t1) + 12));\n    if (t3 != (int)0) {\n    }\n}")
check("reloads.int64s", "if (*(__int64*)((char*)(t1) + 8) != 0) {" in _t, True)
_t = _rl.empties("int f(int t1)\n{\n    t2 = (int)(*(int*)((char*)(t1) + 8));\n    if (t2 != (int)*(volatile int*)((char*)(t1) + 12)) {\n    }\n}")
check("reloads.empties", "if (t2 != (int)*(int*)(il2c_q0 + 4)) {" in _t, True)
# an inlined find: its loop, and its result compared with the end read again
_t = _wl.whiles("int f(int t1)\n{\n    t2 = (int)(*(int*)((char*)(t1) + 12));\n    t3 = (int)(*(int*)((char*)(t1) + 8));\n"
                "    if (t3 != t2) {\n        while ((int)*(int*)((char*)(t3)) != t4 && (t3 = (int)(t3 + (int)4), t3 != t2)) {\n        }\n"
                "        if (t3 != t2) {\n            return 1;\n        }\n    }\n    return 0;\n}")
check("whileloop.finds", ("for (; t3 != t2; t3 = (int)(t3 + (int)4)) {" in _t, "if (t3 != (int)*(int*)((char*)(t1) + 12)) {" in _t),
      (True, True))
# `cdq; push edx; push eax`: one __int64 argument
import il2c_lift as _il
_lf = _ty.SimpleNamespace(ins=[_ty.SimpleNamespace(mnemonic="cdq")], divs={}, var_written=lambda k, r: "t2",
                          var_read=lambda k, r: "t1")
check("il2c_lift.cdq_args", _il.cdq_args(["I 1 OPARG 0 0 | t5:1004 <- t1:1004", "I 1 OPARG 0 0 | t6:1004 <- t2:1004",
                                          "I 1 OPCALL 0 0 |  <- ?f:1004 t5:1004 t6:1004 ; s0=?f"], _lf),
      ["I 1 OPARG 0 0 | t5:1004 <- t1:1004 ; i64p=1", "I 1 OPCALL 0 0 |  <- ?f:1004 t5:1004 ; s0=?f"])
# two jumps on one cmp's flags (`cmp; jb; ja`) read the memory once; a compare further on is a reload
_i = ["I 1 OPASSIGN 0 0 | t1:1004 <- [t2:1004]:1004", "I 3 OPCMP 0 0 | t4:9000 <- t1:1004 [t3:1004+4]:1004",
      "I 3 OPBRANCH 0 0 |  <- s0:0 t4:9000 -> ; cc=b s0=L9", "L 5", "I 5 OPCMP 0 0 | t6:9000 <- t1:1004 [t3:1004+4]:1004",
      "I 5 OPBRANCH 0 0 |  <- s0:0 t6:9000 -> ; cc=a s0=L9", "L 7"]
check("reloads.mark: one cmp, two jumps", _rl.mark(_i + ["L 9", "I 9 OPRET 0 0 |  <- t1:1004"])[1], 0)
check("reloads.mark: a load between", _rl.mark(_i + ["I 7 OPASSIGN 0 0 | t8:1004 <- [t3:1004+4]:1004", "L 9",
                                                     "I 9 OPRET 0 0 |  <- t8:1004"])[1], 1)
# the table a virtual call reads back is stored volatile
_t = _rl.vtstores("int f(int t1)\n{\n    *(int*)((char*)(t1)) = (int)((int)g_01486870);\n    ((il2c_vc0*)(t1))->s9(1);\n}")
check("reloads.vtstores", "*(volatile int*)((char*)(t1)) = " in _t, True)
# a range copy that returns its cursor
import cursorcopy as _cc
_t = _cc.rewrite("int __cdecl FUN_00401000(int a4, int a8, int a12, int a16)\n{\n    *(int*)((char*)(a4)) = (int)(a16);\n"
                 "    if (a8 != (int)(a12)) {\n        do {\n            a8 = (int)(a8 + (int)16);\n            a16 = (int)(a16 + (int)16);\n"
                 "        } while (a8 != (int)(a12));\n        *(int*)((char*)(a4)) = (int)(a16);\n    }\n    return (int)(a4);\n}", 0x401000)
check("cursorcopy.rewrite", ("il2c_rv __cdecl FUN_00401000(il2c_it a8, il2c_it a12, int a16)" in _t, "return il2c_r;" in _t),
      (True, True))

import joinret as _jr
_t = _jr.join("""int FUN_00401000(int a4)
{
    int t1;
    int t2;
    if (a4 == 5) {
        g(1);
        t1 = (int)(a4 * (int)12);
        return (int)(t1);
    }
    g(2);
    t2 = (int)(a4 * (int)12);
    return (int)(t2);
}""")
check("joinret: two ways out that return the same value", (_t.count("return"), "} else {" in _t), (1, True))
