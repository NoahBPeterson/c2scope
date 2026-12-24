"""callcases_frame.py: more cases of liftcalls.py: whose bytes the pushes are, how deep the stack is, where the flags of a
jump come from. Each is the small form of functions in the two games that the lifter refused or read wrong."""
F = 'extern "C" void __cdecl C(float*p,int a,int b)'
I = 'extern "C" void __cdecl C(int*p,int a,int b)'
INT = lambda n: "[esi+%d]" % (4 * n)
FLT = lambda n: "[esi+%d]" % (64 + 4 * n)
RES = lambda n=0: "[esi+%d]" % (192 + 4 * n)
OBJ = "[esi+128]"


def written(case):
    """the cases in assembly (liftcalls.case)"""
    P = lambda n: "mov eax, %s|push eax|" % INT(n)
    R = "mov %s, eax" % RES()
    TH = "mov ecx, %s|" % OBJ
    T = "mov eax, %s|test eax, eax|" % INT(3)
    one, two = "mov eax, [esp+4]|lea eax, [eax+eax*4+3]|ret", "mov eax, [esp+4]|lea eax, [eax+eax*2]|add eax, [esp+8]|ret"
    two4 = two + " 8"
    call2 = P(1) + P(0) + "call @e|add esp, 8|" + R
    # flags: a jump that several compares reach, a compare that several jumps read
    a, b = "mov eax, [esp+4]|mov ecx, [esp+8]|", "xor eax, eax|ret|L3:|mov eax, 1|ret|L4:|mov eax, 2|ret"
    case("two compares share two jumps", call2, a + "test eax, 1|je L1|cmp eax, ecx|jmp L2|L1:|cmp ecx, 5|L2:|jl L3|je L4|" + b)
    case("two compares share a jump, one has another jump of its own", call2,
         a + "test eax, 1|je L1|cmp eax, ecx|je L4|jmp L2|L1:|cmp ecx, 5|L2:|jl L3|" + b)
    case("a compare and a test share a jump", call2, a + "test eax, 1|je L1|cmp eax, ecx|jmp L2|L1:|test ecx, eax|L2:|jle L3|" + b)
    case("a compare read in two blocks", call2, a + "cmp eax, ecx|jg L1|je L4|jmp L3|L1:|mov ecx, 7|jne L3|" + b)
    # /GS
    case("a security cookie", call2, "sub esp, 8|mov eax, dword ptr @g|xor eax, esp|mov [esp+4], eax|mov eax, [esp+12]|test eax, 1|"
         "je L1|add eax, [esp+16]|L1:|mov ecx, [esp+4]|xor ecx, esp|call @f|add esp, 8|ret",
         "cmp ecx, dword ptr @g|jne L1|ret|L1:|mov edx, 1|ret")
    # a function longer than callregs first reads: its `push esi` is a save, though the pop is far away
    case("a long callee that saves esi", P(0) + "call @e|add esp, 4|" + R, "push ebp|mov ebp, esp|push esi|mov eax, [ebp+8]|test eax, 1|je L1|" +
         "L2:|inc eax|test eax, 2|je L3|jmp L3|L1:|" + "imul eax, eax, 1000003|" * 1100 + "jmp L2|L3:|pop esi|pop ebp|ret", passed=1)
    # .. and its locals behind the jump out of what is read are no arguments
    case("a long callee with a frame", "mov ecx, %s|call @e|" % INT(0) + R, "sub esp, 96|mov eax, ecx|test al, 1|je L1|L2:|jmp L3|L1:|" +
         "imul eax, eax, 1000003|" * 1100 + "jmp L2|L3:|mov [esp+40], eax|inc eax|add eax, [esp+40]|add esp, 96|ret", passed=1)
    # esp kept in a local nobody reads: where the object is that was just pushed
    case("the address of a pushed object, kept for nothing", "sub esp, 24|mov edx, %s|push ecx|test edx, 1|mov eax, esp|mov [esp+20], esp|mov ecx, %s|"
         "mov [eax], edx|jne L1|call @e|mov %s, eax|jmp L2|L1:|call @f|mov %s, eax|L2:|add esp, 24" % (INT(1), OBJ, RES(), RES(1)),
         "mov eax, [esp+4]|xor eax, [ecx]|ret 4", "mov eax, [esp+4]|sub eax, [ecx+4]|ret 4")
    # a jump back to the first instruction
    case("a loop to the function's own entry", "mov ecx, %s|and ecx, 7|mov edx, %s|call @e|" % (INT(0), INT(1)) + R,
         "lea edx, [edx+edx*2+1]|add edx, ecx|dec ecx|jns @e|mov eax, edx|ret")
    # whose arguments
    case("arguments pushed on two ways, a virtual get between", T + "je L1|" + P(0) + "jmp L2|L1:|push 7|L2:|" + TH +
         "mov eax, [ecx]|call dword ptr [eax]|push eax|call @f|add esp, 8|" + R, "mov eax, [ecx+4]|ret", two)
    case("a virtual call that pops, its arguments pushed on two ways", P(2) + T + "je L1|" + P(0) + "jmp L2|L1:|push 7|L2:|" + TH +
         "mov eax, [ecx]|call dword ptr [eax]|push eax|call @f|add esp, 8|" + R, "mov eax, [esp+4]|xor eax, [ecx+4]|ret 4", two)
    case("room for an argument made by the frame's sub esp", call2, "sub esp, 12|mov eax, [esp+16]|mov [esp+4], eax|mov ecx, [esp+20]|"
         "mov [esp+8], ecx|lea edx, [ecx+1]|mov [esp], edx|call @f|add esp, 4|add eax, [esp]|add esp, 8|ret", one)
    case("ecx pushed for a callee, then for room", TH + "call @e|" + R, "push ecx|push ecx|mov eax, [ecx+4]|mov [esp+4], eax|call @f|add esp, 4|"
         "add eax, [esp]|pop ecx|ret", "mov eax, [esp+4]|mov eax, [eax+8]|ret")
    case("an object built on the pushed word through a copy of esp", call2, "push ebp|mov ebp, esp|sub esp, 8|push ecx|mov [ebp-8], esp|"
         "mov eax, [ebp-8]|mov ecx, [ebp+8]|mov [eax], ecx|mov eax, [ebp-8]|cmp dword ptr [eax], 3|jl L1|mov eax, [ebp-8]|mov edx, [ebp+12]|"
         "add [eax], edx|L1:|call @f|add esp, 4|mov esp, ebp|pop ebp|ret", one)
    vt = TH + "mov eax, [ecx]|call dword ptr [eax]|"
    case("virtual calls that pop in both arms, one more push before", P(2) + T + "je L1|" + P(0) + vt + "jmp L2|L1:|" + P(1) + vt + "L2:|push eax|call @f|add esp, 8|" + R,
         "mov eax, [esp+4]|xor eax, [ecx+4]|ret 4", two)
    case("a virtual call that pops in one arm", P(2) + T + "je L1|" + P(0) + vt + "L1:|push eax|call @f|add esp, 8|" + R, "mov eax, [esp+4]|xor eax, [ecx+4]|ret 4", two)
    case("a switch by a chain, its arms push", T + "sub eax, 1|je L1|dec eax|je L2|push 5|jmp L3|L1:|push 6|jmp L3|L2:|" + P(1) + "L3:|call @e|" + R, one + " 4")
    case("stdcall arguments of an outer call pushed first", P(0) + P(1) + P(2) + "call @f|push eax|call @e|" + R, two4, "mov eax, [esp+8]|sub eax, [esp+4]|ret 8")


def fill(unit):
    """the cases cl compiles"""
    def every(g, flags, name, text, roles="ce"):
        for fl in flags:
            unit(g, "%s: %s" % (fl, name), text, roles, fl)
    g = "compiled: frames and branches"
    O2, O1, OD, SSE = "/O2", "/O1", "/Od", "/O2 /arch:SSE"
    sw = "case 0: r=q[1]*3; break; case 1: r=q[2]^5; break; case 2: r=q[3]-q[1]; break; case 3: r=q[4]&q[2]; break; case 4: r=7; break; case 5: r=q[5]+1; break;"
    every(g, (O2, O1), "a switch whose default cannot happen", "N int E(int*q,int k){ int r; switch(k){ %s default: __assume(0); } return r; }" % sw + I + "{ p[48]=E(p,a&3); }")
    every(g, (O2, O1, OD), "a switch behind a compare with the same way out", "N int E(int*q,int k){ int r=9; if(k>4) return r; switch(k){ %s } return r; }" % sw + I + "{ p[48]=E(p,a&7); }")
    every(g, (O2, O1), "a switch, registers saved after its range check", "N void F(int*q,int v){ q[49]+=v; } N int E(int*q,int k){ int r; if(!q) return 0; switch(k){ case 0: r=q[1]*3; "
          "F(q,r); return r+q[3]; case 1: r=q[2]^5; F(q,1); return r; case 2: r=q[3]-q[1]; F(q,q[3]); F(q,r); return r; case 3: F(q,8); return q[4]; case 4: r=q[4]; F(q,3); return r^q[1]; } return 5; }"
          + I + "{ p[48]=E(p,a&7); }", "cef")
    every(g, (O2, OD), "a switch with x87 values kept", "N void E(float*p,int a){ float x=p[16]*p[17],y=p[18],r; switch(a&7){ case 0: r=x+y; break; case 1: r=x-y; break; case 2: r=y*3; break; "
          "case 3: r=x*x; break; case 4: r=y-x*2; break; default: r=x; } p[48]=r; }" + F + "{ E(p,a); }")
    every(g, (OD,), "a float returned in both arms", "N float E(float*q,int a){ if(a&1){ return q[1]*2; } else { return q[2]; } }" + F + "{ p[48]=E(p+16,a); }")
    every(g, (OD,), "an __int64 result", "N __int64 E(int*q){ return *(__int64*)(q+2)-*(__int64*)(q+4); }" + I + "{ *(__int64*)(p+48)=E(p); }")
    every(g, (OD, O2), "a 64-bit compare", "N int E(__int64*q){ if(q[0]-q[1]>=0) return 3; if(q[1]>q[2]) return 5; return 7; }" + I + "{ p[48]=E((__int64*)p); }")
    ob = "struct V{ int x,y,z; }; "
    every(g, (OD, O2), "a structure returned over an argument's room", ob + "N V E(int*q,int k){ V v; v.x=q[k&3]; v.y=k; v.z=q[2]*3; return v; } N int F(V v,int k){ return v.x*3+v.y-v.z*k; }"
          + I + "{ p[48]=F(E(p,a),b); }", "cef")
    every(g, (O2, O1, OD), "structures passed by value, one after the other", ob + "N int E(V v,int k){ return v.x*3+v.y-v.z*k; }" + I + "{ V v={p[0],p[1],p[2]},w={p[3],p[4],a}; p[48]=E(v,1); p[49]=E(w,2); }")
    every(g, (O2,), "variable arguments, none given twice", "N int E(int*q,const char*f,...){ return q[1]+f[0]; }" + I + '{ p[48]=E(p,"a")+E(p+1,"b"); }')
