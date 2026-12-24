"""lastform and its rules (iterform, stepbase, tailscope): a few invented lines each, with the machine code they ask for."""


def il2c_lastform_tests():
    import types
    import iterform
    import lastform
    import stepbase
    import tailscope
    ok = lambda name, got: check(name, bool(got), True)

    def ins(s):
        out = []
        for l in s.split("; "):
            a, _, b = l.partition(" ")
            out.append(types.SimpleNamespace(mnemonic=a, op_str=b))
        return types.SimpleNamespace(ins=out, is_tailjmp=lambda i: i.mnemonic == "jmp")
    fn = lambda body, sig="void f(int a4)": 'extern "C" %s\n{\n%s}\n' % (sig, body)
    before = lambda t, a, b: t and t.index(a) < t.index(b)
    rd = lambda p, k=0: "(int)(*(int*)((char*)(%s)%s))" % (p, " + %d" % k if k else "")

    # ---- iterators
    post = fn("    t2 = (int)(t1);\n    t3 = %s;\n    t1 = (int)(t1 + (int)4);\n" % rd("t2"))
    ok("iterform.post_increment: stepped before the read", before(iterform.post_increment(post), "t1 + (int)4", "t3 ="))
    ok("iterform.post_increment: a read through the stepped pointer stays",
       iterform.post_increment(post.replace("(char*)(t2)", "(char*)(t2) + t1")) == post.replace("(char*)(t2)", "(char*)(t2) + t1"))
    seg = fn("    t1 = %s;\n    t2 = (int)(t2 + (int)4);\n    t3 = (int)(t1 + (int)256);\n" % rd("t2", 4))
    out = iterform.next_segment(seg)
    ok("iterform.next_segment: the element pointer last", before(out, "t3 = (int)(il2c_sb1 + (int)256)", "t1 = (int)(il2c_sb1)"))
    loop = "    do {\n        t1 = %s;\n        t2 = (int)(t2 + (int)4);\n    } while (t1 == (int)0);\n" % rd("t2", 4)
    ok("iterform.next_bucket: stepped, then read", before(iterform.next_bucket(fn(loop)), "t2 + (int)4", "t1 ="))
    ok("iterform.next_bucket: two such loops are left", iterform.next_bucket(fn(loop + loop)) is None)
    key = fn("    int v_l8;\n    v_l8 = (int)((int)(a4));\n    FUN_00401000((unsigned int)(((int)((int)&v_l8))));\n")
    out = iterform.key_object(key)
    ok("iterform.key_object: parameter and copy are objects", out and "f(il2c_key a4)" in out and "v_l8.v = " in out and "&v_l8)" in out)
    ok("iterform.key_object: a parameter used again stays an int", iterform.key_object(key.replace("}\n", "    t1 = (int)((int)(a4));\n}\n")) is None)
    begin = fn("    t1 = %s;\n    t2 = %s;\n    t3 = (int)(t1);\n    if (t2 == (int)0) {\n        t3 = (int)(t3 + (int)4);\n"
               "        if ((int)*(int*)((char*)(t3)) == t2) {\n            t3 = (int)(t3 + (int)4);\n        }\n    }\n" % (rd("t9"), rd("t1")))
    out = iterform.first_bucket(begin, ins("mov edi, eax; cmp dword ptr [eax + 4], esi; lea edi, [eax + 4]; jne 0x401000"))
    ok("iterform.first_bucket: lea: from the array's pointer", out and "t3 = (int)(t1 + (int)4);" in out)
    out = iterform.first_bucket(begin, ins("mov edi, eax; add edi, 4; cmp dword ptr [edi], esi; jne 0x401000"))
    ok("iterform.first_bucket: add: from its own copy", out and "t3 = (int)(t3 + (int)4);" in out and "t3 = %s;" % rd("t9") in out)
    ok("iterform.first_bucket: neither: left", iterform.first_bucket(begin, ins("mov edi, eax; ret")) is None)
    twice = fn("    t1 = %s;\n    if (t1 != (int)0) {\n        FUN_00401000((unsigned int)((%s)));\n    }\n" % (rd("t2", 12), rd("t2", 12)))
    ok("iterform.tested_value: tested in a register: one read",
       iterform.tested_value(twice, ins("mov ecx, dword ptr [esi + 0xc]; test ecx, ecx")).count("*(int*)") == 1)
    ok("iterform.tested_value: tested in memory: two", iterform.tested_value(twice, ins("cmp dword ptr [esi + 0xc], 0; je 0x401000")) == twice)

    # ---- a container that is a member
    member = fn("    t2 = (int)(t1 + (int)4);\n    t3 = %s;\n    if (t3 != t2) {\n    }\n" % rd("t2", 4))
    stepped = ins("mov edi, dword ptr [ebx + 8]; add ebx, 4; cmp edi, ebx; je 0x401000")
    ok("stepbase: the first load through the object", before(stepbase.steps(member, stepped), rd("t1", 8), "t2 = (int)(t1 + (int)4)"))
    ok("stepbase: an lea: the member first", stepbase.steps(member, ins("lea esi, [ebx + 4]; mov edi, dword ptr [esi + 4]; cmp edi, esi")) is None)
    named = fn("    t2 = (int)(t1 + (int)8);\n    t3 = (int)((C_00401000*)((int)(t1 + (int)8)))->FUN_00401000();\n    t4 = %s;\n" % rd("t2"))
    ok("stepbase: a call on the named member", "((C_00401000*)(t2))->" in (stepbase.steps(named, ins("add edi, 8; mov ecx, edi; call 0x401000")) or ""))

    # ---- a last call that is a jump
    tail = fn("    int v_l8[2];\n    FUN_00401000((unsigned int)(((int)((int)&v_l8))));\n    FUN_00402000((unsigned int)((int)(a4)));\n    return;\n")
    out = tailscope.tails(tail, ins("call 0x401000; add esp, 8; jmp 0x402000"))
    ok("tailscope: the local's block ends before the call", out and "    {\n        int v_l8[2];" in out and before(out, "    }\n", "FUN_00402000("))
    ok("tailscope: a call that is a call: left", tailscope.tails(tail, ins("call 0x401000; call 0x402000; ret")) is None)
    ok("tailscope: a return inside is no declaration",
       "return;" in tailscope.tails(tail.replace("    FUN_00402000", "    if (a4 == (int)0) {\n        return;\n    }\n    FUN_00402000"),
                                    ins("jmp 0x402000")).split("FUN_00402000")[0])

    # ---- a float result, and the switch over all of them
    res = fn("    t1 = (float)(FUN_00401000());\n    *(float*)((char*)(t2) + 4) = (float)(t1);\n").replace("{\n", "{\n    float t1;\n", 1)
    out = lastform.float_result(res, None)
    ok("lastform.float_result: stored without a temporary", out and "= (float)(((float)(FUN_00401000())));" in out)
    ok("lastform.float_result: stored in the frame and read back: a variable", lastform.float_result(
        res, ins("call 0x401000; fstp dword ptr [esp + 8]; movss xmm0, dword ptr [esp + 8]; ret")) == res)
    far = '{\n    float t1;\n    t1 = (float)(FUN_00401000());\n    *(float*)((char*)(%s) + 44) = t1;\n}\n'
    ok("lastform.float_result: a temporary is the store's address", "= ((float)" in (lastform.float_result(far % "t2", None) or ""))
    for adr in ("(int)(*(int*)((char*)(t2) + 12))", "(int)g_01234560"):
        ok("lastform.float_result: the address read from memory: after the call", lastform.float_result(far % adr, None) == far % adr)
    ok("lastform.float_result: used twice: a temporary", lastform.float_result(res.replace("}\n", "    t3 = (int)(t1);\n}\n"), None) in (
        None, res.replace("}\n", "    t3 = (int)(t1);\n}\n")))
    ok("lastform.forms: a text that does not compile is not taken", lastform.forms(member, stepped, lambda t: False) == member)
    ok("lastform.forms: one that does is", lastform.forms(member, stepped, lambda t: True) != member)


il2c_lastform_tests()
