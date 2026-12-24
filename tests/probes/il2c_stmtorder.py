"""stmtorder: each rule on a few invented lines, with the machine code it asks for where it reads any."""


def il2c_stmtorder_tests():
    import types
    import stmtorder as so
    ok = lambda name, got: check(name, bool(got), True)
    ins = lambda s: types.SimpleNamespace(ins=[types.SimpleNamespace(mnemonic=l.split(" ", 1)[0], op_str=l.split(" ", 1)[1] if " " in l else "")
                                               for l in s.split("; ")])
    fn = lambda body, decl="": "void f(int a4)\n{\n%s%s}\n" % (decl, body)

    up = fn("    do {\n        t2 = (int)(t2 + (int)12);\n        t1 = (int)(t1 + (int)1);\n    } while (t1 < t3);\n")
    ok("stmtorder.counter: a counter compared with a value steps first",
          (so.counter(up) or "").index("t1 = (int)(t1") < so.counter(up).index("t2 = (int)(t2"))
    ok("stmtorder.counter: a count down to 0 stays last", so.counter(up.replace("t1 < t3", "t1 != (int)0")) is None)

    test = fn("    t1 = (int)((int)(*(int*)g_00500000));\n    if (t1 != (int)0) {\n        FUN_00401000((unsigned int)(t1));\n    }\n",
              "    int t1;\n")
    copied = ins("mov ecx, dword ptr [0x500000]; test ecx, ecx; je 0x401050; mov esi, ecx; call 0x401000; ret")
    kept = ins("mov esi, dword ptr [0x500000]; test esi, esi; je 0x401050; push esi; call 0x401000; ret")
    out = so.retest(test, copied) or ""
    ok("stmtorder.retest: tested in ecx, then copied to esi: two reads", out.count("g_00500000") == 2 and "t1" not in out)
    ok("stmtorder.retest: loaded into esi at once: one variable", so.retest(test, kept) is None)

    call = fn("    ((C_00401000*)((int)(*(int*)((char*)(t2) + 64))))->FUN_00401000((unsigned int)((int)(a4)));\n")
    first = ins("mov ecx, dword ptr [esi + 0x40]; mov eax, dword ptr [esp + 8]; push eax; call 0x401000; ret")
    after = ins("mov eax, dword ptr [esp + 8]; push eax; mov ecx, dword ptr [esi + 0x40]; call 0x401000; ret")
    ok("stmtorder.object: loaded before the argument: named", "nn1 = " in (so.object_(call, first) or ""))
    ok("stmtorder.object: loaded after it: in place", so.object_(call, after) is None)

    arms = fn("    if (t2 < (int)1) {\n        t1 = (int)((int)1);\n    } else {\n        t1 = (int)((int)0);\n    }\n"
              "    _InterlockedExchangeAdd((long volatile*)(t3), (long)(t1));\n", "    int t1;\n")
    out = so.armcall(arms, ins("jge 0x401020; ret")) or ""
    ok("stmtorder.armcall: a branch: a call in each arm", out.count("_InterlockedExchangeAdd(") == 2 and "t1" not in out)
    ok("stmtorder.armcall: a setcc: one call", so.armcall(arms, ins("setl dl; ret")) is None)

    bump = fn("    t1 = (int)((int)(*(int*)g_00500000));\n    t4 = (int)(t1);\n    t2 = (int)(t1 + (int)12);\n"
              "    *(int*)g_00500000 = (int)(t2);\n", "    int t1;\n")
    ok("stmtorder.globinc: the old value used before the store: read again", (so.globinc(bump) or "").count("*(int*)g_00500000") == 3)
    ok("stmtorder.globinc: used after the store: a variable",
          so.globinc(bump.replace("}\n", "    t5 = (int)(t1);\n}\n")) is None)
    ok("stmtorder.globinc: a call before the old value's use: a variable",
          so.globinc(bump.replace("    t4 =", "    ((C_1*)(a4))->s0((int)(a4));\n    t4 =")) is None)
    ok("stmtorder.globinc: used by one method call and not after it: read again",
       so.globinc(bump.replace("    t4 = (int)(t1);", "    ((C_1*)(t1))->FUN_00401000();")))
    later = test.replace("    }\n", "        FUN_00401000((unsigned int)(t1));\n    }\n", 1)
    out = so.retest(later, copied) or ""
    ok("stmtorder.retest: used after a call as well: read once more, into the variable",
          out.count("g_00500000") == 2 and out.count("(unsigned int)(t1)") == 2)


il2c_stmtorder_tests()
