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
    # .. whose room is made at the entry, for a callee that only part of the ways through it can be followed in
    case("two floats' room made at the entry, the callee's end not followed", call2, "movss xmm0, dword ptr [esp+8]|sub esp, 8|movss dword ptr [esp+4], xmm0|movss xmm0, dword ptr [esp+12]|movss dword ptr [esp], xmm0|call @f|add esp, 8|ret",
         "push ebp|mov ebp, esp|mov eax, dword ptr @ph|call eax|add eax, [ebp+8]|xor eax, [ebp+12]|mov esp, ebp|pop ebp|ret",
         "mov eax, 9|ret", passed=2)
    case("a call's room taken off in part, the rest filled for the next call", P(2) + P(1) + P(0) + "call @e|mov edx, eax|add esp, 4|mov eax, esp|mov dword ptr [eax], 5|mov [eax+4], edx|push esi|mov edx, dword ptr @pf|call edx|" + R,
         "push esi|mov esi, [esp+8]|mov eax, dword ptr @ph|call eax|add eax, esi|add eax, [esp+12]|xor eax, [esp+16]|pop esi|ret", "mov eax, [esp+4]|mov eax, [eax]|sub eax, [esp+8]|xor eax, [esp+12]|ret 12",
         "mov eax, 9|ret", passed=6)
    # an epilog in front of a jump through a register
    case("arguments pushed for a pointer's callee, then a tail call through a register", call2, "sub esp, 8|push esi|mov esi, [esp+16]|test esi, 1|je L1|mov eax, dword ptr @pf|push 3|push esi|call eax|mov [esp+16], eax|mov eax, dword ptr @ph|"
         "pop esi|add esp, 8|jmp eax|L1:|mov eax, esi|pop esi|add esp, 8|ret", "mov eax, [esp+4]|xor eax, [esp+8]|ret 8", "mov eax, [esp+4]|lea eax, [eax+eax*2]|sub eax, [esp+8]|ret", passed=2)
    # -1 in what a call left of ecx
    case("cl or'd with 0ffh behind a call", call2, "push dword ptr [esp+4]|call @f|add esp, 4|or cl, 0ffh|test eax, eax|je L1|mov edx, [esp+8]|mov cl, dl|or cl, byte ptr [esp+4]|L1:|movzx eax, cl|ret",
         "mov ecx, [esp+4]|mov eax, ecx|and eax, 1|ret")
    case("ecx or'd with a register of -1 behind a call", call2, "push dword ptr [esp+4]|call @f|add esp, 4|mov edx, eax|or eax, -1|or ecx, eax|sub ecx, edx|lea eax, [ecx+eax*2]|ret",
         "mov ecx, [esp+4]|lea eax, [ecx+7]|ret")
    # registers inline assembly saves at the entry
    case("eax saved and given back at the entry, then a call", call2, "push ebp|mov ebp, esp|sub esp, 8|push ebx|push esi|push eax|push ebx|push ecx|push edx|xor eax, eax|mov ecx, 7|lea eax, [eax+ecx*2]|mov [ebp-4], eax|pop edx|pop ecx|pop ebx|pop eax|"
         "mov eax, [ebp+8]|xor bl, bl|test eax, 1|je L1|lea eax, [ebp-4]|push eax|mov ecx, [ebp+12]|push ecx|mov edx, [ebp+8]|push edx|call @f|add esp, 12|jmp L2|L1:|movzx eax, bl|L2:|pop esi|pop ebx|mov esp, ebp|pop ebp|ret", 
         "push ebp|mov ebp, esp|mov eax, dword ptr @ph|call eax|add eax, [ebp+8]|sub eax, [ebp+12]|mov ecx, [ebp+16]|xor eax, [ecx]|mov esp, ebp|pop ebp|ret", "mov eax, 9|ret", passed=2)
    # a register that holds something else at a call of a function that does not read it, though what it calls is not known
    case("ecx compared, then a call of a function that calls through a pointer", call2, "push esi|mov eax, [esp+8]|mov esi, [esp+12]|mov ecx, 1024|cmp eax, ecx|jg L1|test esi, 1|je L1|not eax|mov ecx, eax|and ecx, esi|test cl, cl|js L1|inc esi|L1:|call @f|add eax, esi|pop esi|ret",
         "call dword ptr @ph|add eax, 8|ret", "mov eax, 7|ret", passed=2)
    # ecx an address at a call whose callee first calls something that saves ecx for itself, or gives it to cpuid
    case("ecx saved by the callee's callee, which calls nothing", call2, "mov ecx, [esp+4]|mov edx, [esp+8]|push edx|push ecx|call @f|add esp, 8|ret",
         "call @h|mov eax, [esp+4]|sub eax, [esp+8]|ret", "push ecx|cmp dword ptr @ph, 7|jb L1|xor ecx, ecx|L1:|mov ecx, esp|mov ecx, [ecx]|add esp, 4|ret", passed=2)
    case("ecx left in front of cpuid", call2, "mov ecx, [esp+4]|mov edx, [esp+8]|push edx|push ecx|call @f|add esp, 8|ret",
         "push ebx|mov eax, 0|cpuid|mov eax, [esp+8]|sub eax, [esp+12]|pop ebx|ret", passed=2)
    # a float result in xmm0 of a function that computes with vectors
    case("result xmm0, summed from a vector", "push esi|call @e|add esp, 4|movss dword ptr %s, xmm0" % RES(), "mov eax, [esp+4]|push ebp|mov ebp, esp|and esp, 0fffffff0h|sub esp, 32|movups xmm1, [eax+64]|"
         "addps xmm1, xmm1|movaps [esp], xmm1|movss xmm0, dword ptr [esp]|addss xmm0, dword ptr [esp+4]|mov esp, ebp|pop ebp|ret")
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

    # an ecx of the caller's pushed as an argument, by a function whose epilogue gives no slot back (Spore 00e4efb0)
    case("ecx pushed for a method called through a pointer, edi its object", "push edi|" + P(0) + "mov ecx, %s|lea edi, [esi+64]|mov dword ptr [edi], offset @pf|call @e|add esp, 4|pop edi|" % INT(1) + R,
         "mov eax, [edi]|mov edx, [eax]|push esi|push 2|push ecx|mov ecx, edi|call edx|mov esi, eax|test esi, 1|je L1|mov eax, [esp+8]|add esi, eax|L1:|mov eax, esi|pop esi|ret",
         "mov eax, [esp+4]|imul eax, [esp+8]|xor eax, [ecx+4]|ret 8", passed=3)
    # the frame of 16-byte vectors: ebx points at the arguments
    case("arguments read through ebx, the frame aligned to 16", call2, "push ebx|mov ebx, esp|sub esp, 8|and esp, 0fffffff0h|add esp, 4|push ebp|mov ebp, [ebx+4]|mov [esp+4], ebp|mov ebp, esp|sub esp, 24|mov eax, [ebx+8]|"
         "lea eax, [eax+eax*2]|sub eax, [ebx+12]|mov esp, ebp|pop ebp|mov esp, ebx|pop ebx|ret", passed=2)
    # what an empty function was given, taken off with the frame
    case("arguments of an empty function, taken off by the epilogue", call2, "push esi|mov esi, [esp+8]|push dword ptr [esp+12]|push esi|call @f|add esp, 8|push esi|push 7|call @h|lea eax, [eax+esi*2]|add esp, 8|pop esi|ret",
         "mov eax, [esp+4]|xor eax, [esp+8]|ret", "push ebp|mov ebp, esp|pop ebp|ret")
    # a saved register pushed late, in front of a method's call
    case("ebx saved behind an early way out, in front of a method's call", TH + P(0) + "mov dword ptr [ecx+64], offset @pf|add ecx, 64|call @e|" + R,
         "push esi|mov esi, ecx|push edi|mov edi, [esp+12]|test edi, 1|je L1|mov eax, [esi]|mov edx, [eax]|push ebx|mov ecx, esi|xor ebx, ebx|call edx|test eax, 2|jne L2|inc ebx|L2:|add edi, eax|mov eax, [esi]|mov edx, [eax]|"
         "mov ecx, esi|call edx|add edi, eax|add edi, ebx|pop ebx|L1:|mov eax, edi|pop edi|pop esi|ret 4", "mov eax, [ecx+4]|lea eax, [eax+eax*2]|ret", passed=2)
    # an object by value whose source is written over before the call: `T t = *q; *q = *p; f(t);`
    case("an old value passed as an object", "push esi|call @e|add esp, 4", "push ebx|push esi|push edi|mov eax, [esp+16]|mov ecx, [eax]|mov edx, [eax+4]|mov ebx, [eax+8]|mov esi, [eax+16]|mov [eax], esi|mov esi, [eax+20]|mov [eax+4], esi|"
         "mov esi, [eax+24]|mov [eax+8], esi|mov edi, eax|sub esp, 12|mov eax, esp|mov [eax], ecx|mov [eax+4], edx|mov [eax+8], ebx|push edi|call @f|add esp, 16|pop edi|pop esi|pop ebx|ret",
         "mov eax, [esp+4]|mov ecx, [esp+8]|mov [eax+192], ecx|mov ecx, [esp+12]|mov [eax+196], ecx|mov ecx, [esp+16]|mov [eax+200], ecx|ret")
    case("an object by value on one way, dwords pushed on the other", "push esi|call @e|add esp, 4", "push esi|mov esi, [esp+8]|test byte ptr [esi], 1|je L1|movss xmm0, dword ptr [esi+16]|sub esp, 12|mov eax, esp|movss [eax], xmm0|"
         "movss xmm0, dword ptr [esi+20]|movss [eax+4], xmm0|movss xmm0, dword ptr [esi+24]|movss [eax+8], xmm0|push esi|call @f|add esp, 16|pop esi|ret|L1:|push 3|push 2|lea ecx, [esi+16]|push ecx|push esi|call @h|add esp, 16|pop esi|ret",
         "mov eax, [esp+4]|mov ecx, [esp+8]|mov [eax+192], ecx|mov ecx, [esp+12]|mov [eax+196], ecx|mov ecx, [esp+16]|mov [eax+200], ecx|ret",
         "mov eax, [esp+4]|mov ecx, [esp+8]|mov ecx, [ecx]|add ecx, [esp+12]|sub ecx, [esp+16]|mov [eax+192], ecx|ret")
    # results
    case("a result that a cmov keeps", call2, "push dword ptr [esp+8]|call @f|add esp, 4|mov ecx, [esp+4]|and ecx, 1|cmp ecx, 0|cmovne eax, ecx|ret", "mov eax, [esp+4]|lea eax, [eax+eax*2]|ret")
    case("a pointer's result read from eax, the float from a call behind it", "sub esp, 4|call @e|fstp dword ptr %s|add esp, 4" % RES(), "sub esp, 4|mov eax, dword ptr @pf|call eax|test eax, eax|je L1|mov eax, dword ptr @ph|call eax|fadd st(0), st(0)|fstp dword ptr [esp]|"
         "fld dword ptr [esp]|add esp, 4|ret|L1:|fldz|add esp, 4|ret", "mov eax, 7|ret", "fld1|ret")
    case("a static function that leaves a float, eax kept over it", P(0) + "call @e|add esp, 4|" + R, "sub esp, 4|mov eax, [esp+8]|fld1|fstp dword ptr [esp]|call @f|fstp dword ptr [esp]|add eax, [esp]|add esp, 4|ret",
         "fld dword ptr [esp+4]|fadd st(0), st(0)|ret")
    case("al of a call read behind a lahf", call2, "push dword ptr [esp+8]|call @f|add esp, 4|movss xmm0, dword ptr @g|xorps xmm1, xmm1|ucomiss xmm0, xmm1|lahf|mov cl, al|test ah, 44h|jnp L1|xor cl, 1|L1:|movzx eax, cl|ret",
         "mov eax, [esp+4]|and eax, 1|ret")
    case("two float compares through lahf, then al cleared", call2, "movss xmm1, dword ptr [esp+4]|xorps xmm0, xmm0|ucomiss xmm1, xmm0|lahf|test ah, 44h|jnp L1|movss xmm1, dword ptr [esp+8]|ucomiss xmm1, xmm0|lahf|test ah, 44h|"
         "jnp L1|xor al, al|movzx eax, al|ret|L1:|mov eax, 5|ret")
    case("a float result in xmm0 read behind a branch", P(0) + "call @e|add esp, 4|" + R, "mov ecx, [esp+4]|call @f|test ecx, 1|je L1|cvttss2si eax, xmm0|ret|L1:|cvttss2si eax, xmm0|neg eax|ret",
         "movss xmm0, dword ptr @g|addss xmm0, xmm0|ret")
    case("a byte set, then doubled", "push esi|call @e|add esp, 4", "push esi|mov esi, [esp+8]|call dword ptr @pf|mov eax, [esi+4]|test eax, eax|setl cl|lea ecx, [ecx+ecx+2bh]|mov byte ptr [esi+192], cl|pop esi|ret",
         "mov eax, 7|ret")
    # a constant by way of the stack is no restored register; a restored one is no argument
    case("ecx or'd to -1", call2, "or cl, 0ffh|mov eax, [esp+4]|movzx ecx, cl|add eax, ecx|sub eax, [esp+8]|ret")
    case("an argument masked where it was pushed", P(1) + "push 2|" + P(0) + "and dword ptr [esp], 1|call @e|add esp, 12|" + R, "mov eax, [esp+4]|cmp eax, 1|ja L3|test eax, eax|je L1|mov eax, [esp+12]|ret|L1:|mov eax, [esp+8]|ret|L3:|xor eax, eax|ret")
    case("64 bits or'd in two dwords, one done with before the other", "push esi|call @e|add esp, 4", "mov eax, [esp+4]|mov ecx, [eax]|or ecx, [eax+8]|mov [eax+192], ecx|mov ecx, [eax+4]|or ecx, [eax+12]|mov [eax+196], ecx|ret")
    # an int beside a 64-bit value: widened by its sign
    case("64 bits compared with a widened int", "push esi|call @e|add esp, 4|" + R, "push esi|mov ecx, [esp+8]|mov eax, [ecx]|mov esi, [ecx+4]|cdq|cmp edx, [ecx+20]|mov eax, 1|jl L1|jg L2|mov esi, [ecx]|cmp esi, [ecx+16]|jb L1|L2:|xor eax, eax|L1:|pop esi|ret")
    case("a copy of n bytes with a load between its halves", "push esi|call @e|add esp, 4|" + R, "push esi|push edi|mov eax, [esp+12]|push eax|lea esi, [eax+16]|lea edi, [eax+192]|mov eax, [eax]|and eax, 15|mov ecx, eax|shr ecx, 2|rep movsd|"
         "mov ecx, eax|mov eax, [esp]|and ecx, 3|rep movsb|mov ecx, [esp]|mov ecx, [ecx+4]|add eax, ecx|pop ecx|sub eax, ecx|pop edi|pop esi|ret")
    case("room pushed behind a 64-bit result, filled on both sides of a jump", P(0) + "call @e|add esp, 4|" + R, "push esi|mov esi, [esp+8]|push 5|test esi, 1|je L3|cmp esi, 9|jl L4|push 7|jmp L5|L4:|push 8|jmp L5|L3:|push esi|L5:|call @h|add esp, 8|add esi, eax|call @f|add eax, edx|mov edx, eax|push ecx|movss xmm0, dword ptr @g|comiss xmm0, dword ptr @g|"
         "jbe L1|movss dword ptr [esp], xmm0|push edx|call @h|mov dword ptr [esp+4], 9|add esp, 4|add esi, eax|push esi|call @h|add esp, 8|add eax, esi|pop esi|ret|L1:|mov dword ptr [esp], 3|push edx|call @h|add esp, 8|add eax, esi|pop esi|ret",
         "mov ecx, 7|mov eax, dword ptr @g|mul ecx|add eax, 5|adc edx, 1|ret", "mov eax, [esp+4]|lea eax, [eax+eax*2]|sub eax, [esp+8]|ret")
    case("a store kept as it was over a write between compare and jump", call2, "mov eax, dword ptr @g|mov ecx, [esp+4]|and ecx, 3|mov edx, [esp+8]|and edx, 3|mov [esp+4], ecx|cmp [esp+4], edx|mov dword ptr [esp+4], 9|mov eax, [esp+4]|jge L1|inc eax|L1:|ret")

def fill(unit):
    def every(g, flags, name, text, roles="ce"):
        for fl in flags:
            unit(g, "%s: %s" % (fl, name), text, roles, fl)
    g = "compiled: seen in the games"
    O2, OD = "/O2", "/Od"
    every(g, (O2, OD), "the high half of an __int64 shifted by a variable", "N int E(unsigned __int64*q,int n){ return (int)(q[1]>>(n&63)); }" + I + "{ p[48]=E((unsigned __int64*)p,a); }")
    every(g, (O2, OD), "four flags words", "N void E(int*q){ q[48]=q[0]|0x11; q[49]=q[1]|0x220; q[50]=q[2]|0x3300; q[51]=q[3]|0x44000; }" + I + "{ E(p); }")
    every(g, (O2,), "a function that may only compare", "N void E(float*q){ if(q[0]>q[1]) q[32]=q[2]; }" + F + "{ E(p+16); }")
