"""callcases_seen.py: more cases of liftcalls.py, the small form of functions of the two games whose IL was wrong when 9,580 of
them ran beside their code (2026-12-24): what is still on the stack, whose a register is, what a function gives back."""
from callcases_frame import I, F, INT, RES, OBJ


def written(case):
    P = lambda n: "mov eax, %s|push eax|" % INT(n)
    R = "mov %s, eax" % RES()
    TH = "mov ecx, %s|" % OBJ
    two = "mov eax, [esp+4]|lea eax, [eax+eax*2]|add eax, [esp+8]|ret"
    call2 = P(1) + P(0) + "call @e|add esp, 8|" + R
    # what an argument was when it was pushed
    case("an argument's slot written again after it was pushed", call2, "push dword ptr [esp+4]|mov dword ptr [esp+8], 7|call @f|add esp, 4|add eax, [esp+4]|ret",
         "mov eax, [esp+4]|xor eax, 5|ret")
    case("a kept argument written over for the next call", P(0) + "call @e|mov [esp], eax|call @f|add esp, 4|" + R, "mov eax, [esp+4]|lea eax, [eax+eax*2]|ret", "mov eax, [esp+4]|xor eax, 5|ret")
    case("a kept argument written over through a copy of esp", P(0) + "call @e|mov edx, esp|mov [edx], eax|call @f|add esp, 4|" + R, "mov eax, [esp+4]|lea eax, [eax+eax*2]|ret",
         "mov eax, [esp+4]|xor eax, 5|ret")
    case("a byte object built in the argument's place", "push ecx|mov al, byte ptr %s|mov byte ptr [esp], al|%scall @e|" % (INT(0), TH) + R, "movsx eax, byte ptr [esp+4]|add eax, [ecx]|ret 4")
    case("arguments taken off behind a jump", P(0) + "mov ecx, %s|test ecx, ecx|je L1|call @e|jmp L2|L1:|call @f|L2:|add esp, 4|" % INT(1) + R, "mov eax, [esp+4]|xor eax, 5|ret", "mov eax, [esp+4]|inc eax|ret")
    # .. behind a call, which leaves nothing in ecx: the push is room
    case("room for an object behind a call, filled through a pointer to it", P(0) + "call @f|add esp, 4|push ecx|mov ecx, esp|mov edx, eax|mov [ecx], edx|mov ecx, %s|call @e|" % OBJ + R,
         "mov eax, [esp+4]|xor eax, [ecx+4]|ret 4", "mov eax, [esp+4]|lea eax, [eax+eax*2]|ret")
    case("room for an object behind a call, built there by a constructor of /Od", P(0) + "call @f|add esp, 4|mov %s, eax|push ecx|mov ecx, esp|lea eax, %s|push eax|call @h|mov ecx, %s|call @e|" % (
         RES(1), RES(1), OBJ) + R, "mov eax, [esp+4]|xor eax, [ecx+4]|ret 4", "mov eax, [esp+4]|lea eax, [eax+eax*2]|ret",
         "push ebp|mov ebp, esp|push ecx|mov [ebp-4], ecx|mov eax, [ebp-4]|mov ecx, [ebp+8]|mov edx, [ecx]|mov [eax], edx|mov eax, [ebp-4]|mov esp, ebp|pop ebp|ret 4")
    # whose room it is that a cdecl call used before
    case("a callee whose last call through a pointer takes the room of a cdecl call", "sub esp, 16|" + P(1) + P(0) + "call @e|add esp, 8|" + R + "|add esp, 16",
         "push ebx|push edi|mov ecx, [esp+12]|call dword ptr @pf|mov edi, eax|sub esp, 8|mov eax, [esp+24]|mov [esp], eax|call @f|mov [esp+4], edi|mov [esp], eax|"
         "call dword ptr @ph|pop edi|pop ebx|ret", "mov eax, 9|ret", "mov eax, [esp+4]|lea eax, [eax+eax*2]|sub eax, [esp+8]|ret 8", passed=2)
    # registers
    case("a quotient in its dividend's register", P(0) + "call @e|add esp, 4|" + R, "mov eax, [esp+4]|and eax, 0ffffh|push esi|xor esi, esi|mov ecx, 10|L1:|cdq|idiv ecx|"
         "lea esi, [esi+edx]|test eax, eax|jne L1|mov eax, esi|pop esi|ret")
    case("a dividend of 64 bits", call2, "mov edx, [esp+4]|mov ecx, [esp+8]|mov eax, ecx|and edx, 7|or ecx, 8|div ecx|lea eax, [eax+edx*2]|ret")
    case("a signed dividend of 64 bits", call2, "mov edx, [esp+4]|mov eax, [esp+8]|sar edx, 28|mov ecx, 1000|idiv ecx|lea eax, [eax+edx*2]|ret")
    case("eax and ecx taken, ecx set on two ways", "mov eax, %s|test eax, 1|je L1|movzx ecx, word ptr %s|jmp L2|L1:|movzx ecx, byte ptr %s|L2:|push 3|call @e|add esp, 4|" % (INT(0), INT(1), INT(2)) + R,
         "lea eax, [eax+ecx*2]|add eax, [esp+4]|ret")
    case("a constant for ecx by way of the stack", P(1) + P(0) + "push 2|pop ecx|push 4|pop eax|call @e|add esp, 8|" + R, "lea eax, [eax+ecx*8]|add eax, [esp+4]|xor eax, [esp+8]|ret")
    case("a fastcall whose callee leaves ecx alone", P(0) + "mov ecx, eax|call @e|add esp, 4|" + R, "mov ecx, [esp+4]|mov edx, 9|push ecx|call @f|pop ecx|ret", "lea eax, [edx+edx*2]|ret")
    case("arguments of a function that is only reached through a pointer, one of them ecx", TH + "mov eax, %s|push ecx|push eax|call @e|" % INT(1) + R, "jmp dword ptr @pf",
         "mov eax, [esp+8]|mov eax, [eax+4]|xor eax, [esp+4]|ret 8", passed=2)
    case("al assigned to itself", call2, "movzx eax, byte ptr [esp+4]|cmp eax, 77h|jae L1|mov al, byte ptr [esp+8]|L1:|mov al, al|movzx eax, al|ret")
    # /GS as 13.10's library has it: the cookie as it is; the check leaves eax alone
    case("a security cookie without xor", call2, "push ebp|mov ebp, esp|sub esp, 8|mov eax, dword ptr @g|mov [ebp-4], eax|mov eax, [ebp+8]|test eax, 1|je L1|add eax, [ebp+12]|L1:|"
         "mov ecx, [ebp-4]|call @f|leave|ret", "cmp ecx, dword ptr @g|jne L1|ret|L1:|mov edx, 1|ret")
    # `or` of four dwords in a row: two pairs, not three
    case("four dwords in a row, or'd", "push esi|call @e|add esp, 4", "push esi|push edi|mov esi, [esp+12]|mov eax, [esi]|mov ecx, [esi+4]|mov edx, [esi+8]|mov edi, [esi+12]|or eax, 11h|or ecx, 220h|"
         "or edx, 3300h|or edi, 44000h|mov [esi+192+16], eax|mov [esi+192+20], ecx|mov [esi+192+24], edx|mov [esi+192+28], edi|pop edi|pop esi|ret")

    case("four dwords or'd in place, then passed as one object", "sub esp, 16|mov edx, esp|push esi|push edx|call @e|add esp, 24", "push ebx|push ebp|push esi|push edi|mov eax, [esp+24]|mov ecx, [eax+16]|or ecx, [eax]|"
         "mov edx, [eax+20]|or edx, [eax+4]|mov edi, [eax+24]|or edi, [eax+8]|mov ebp, [eax+28]|or ebp, [eax+12]|sub esp, 16|mov ebx, eax|mov eax, esp|mov [eax], ecx|mov [eax+4], edx|"
         "mov [eax+8], edi|mov [eax+12], ebp|push ebx|call @f|add esp, 20|pop edi|pop esi|pop ebp|pop ebx|ret",
         "mov eax, [esp+4]|mov ecx, [esp+8]|mov [eax+192], ecx|mov ecx, [esp+12]|mov [eax+196], ecx|mov ecx, [esp+16]|mov [eax+200], ecx|mov ecx, [esp+20]|mov [eax+204], ecx|ret")


def fill(unit):
    def every(g, flags, name, text, roles="ce"):
        for fl in flags:
            unit(g, "%s: %s" % (fl, name), text, roles, fl)
    g = "compiled: seen in the games"
    O2, OD = "/O2", "/Od"
    every(g, (O2, OD), "the high half of an __int64 shifted by a variable", "N int E(unsigned __int64*q,int n){ return (int)(q[1]>>(n&63)); }" + I + "{ p[48]=E((unsigned __int64*)p,a); }")
    every(g, (O2, OD), "four flags words", "N void E(int*q){ q[48]=q[0]|0x11; q[49]=q[1]|0x220; q[50]=q[2]|0x3300; q[51]=q[3]|0x44000; }" + I + "{ E(p); }")
    every(g, (O2,), "a function that may only compare", "N void E(float*q){ if(q[0]>q[1]) q[32]=q[2]; }" + F + "{ E(p+16); }")
