#!/usr/bin/env python3
"""liftforms.py: does the lifter know every x86 / x87 / MMX / SSE / SSE2 instruction cl can write? One tiny function per form.

  liftforms.py run [--only REGEX] [--jobs N] [--all] [--keep DIR]
                                 build the functions (c2's own inline assembler), lift each (lift2il.py) and run the
                                 IL against the code (ilcheck.py); prints every form that is not right, and the totals
  liftforms.py run --cpp [..]    the whole way instead: each form's C++ from the lifter, compiled, and run beside the
                                 original instructions on the same made-up arguments
  liftforms.py show NAME         one case: its instructions, its IL and the verdict
  liftforms.py list [--c2dll F]  the instruction names in c2.dll's own table, each covered / left out (why) / MISSING

A form is an instruction with the kinds of its operands (r8 r8h r16 r32 m8..m128 i, sti, xmm, mm; r8h: ah bh ch dh). An
instruction that sets flags is also tried with every condition cl reads after it, as a jump and as a setcc.

The cases are single instructions between plain loads and stores, so they test what the lifter knows about each
instruction and nothing else: calling conventions (liftcalls.py), x87 values across jumps and calls (liftx87.py) and the
shapes cl makes of several instructions are other tests' work. A right case is right for the values tried (it is a test, not a proof).

Needs cl and link (VC/Bin of the default build) and a Python with unicorn (`uv sync --extra liftcheck`, or
LIFTCHECK_PYTHON=/path/to/python).
"""
import argparse, collections, json, os, re, struct, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

# ---- the cases ------------------------------------------------------------------------------------------------------
# A case: name -> (setup, instructions, results). edx = p, eax = a, ecx = b on entry; results are stored at [edx+32..].
CASES = {}
SYSTEM = set()                                     # those with an instruction sysins.py's model stands in for
GPR = "mov edx, [esp+4]|mov eax, [esp+8]|mov ecx, [esp+12]"
OUT = "mov [edx+32], eax|mov [edx+36], ecx"
DST = {"r8": "al", "r8h": "ah", "r16": "ax", "r32": "eax", "m8": "byte ptr [edx]", "m16": "word ptr [edx]",
       "m32": "dword ptr [edx]", "m64": "qword ptr [edx]"}
SRC = {"r8": "cl", "r8h": "ch", "r16": "cx", "r32": "ecx", "m8": "byte ptr [edx+8]", "m16": "word ptr [edx+8]",
       "m32": "dword ptr [edx+8]", "m64": "qword ptr [edx+8]"}
IMM = {"8": "13h", "16": "1234h", "32": "12345678h"}
W = {"r8": "8", "r8h": "8", "r16": "16", "r32": "32", "m8": "8", "m16": "16", "m32": "32"}
LOGIC = "e ne s ns l ge g le"
CMP = "e ne s ns l ge g le b ae a be"
ARI = "e ne s ns b ae"
INCD = "e ne s ns"
FLAGS = {"cmp": CMP, "sub": CMP, "test": LOGIC, "and": LOGIC, "or": LOGIC, "xor": LOGIC, "add": ARI, "adc": ARI,
         "sbb": ARI, "neg": ARI, "inc": INCD, "dec": INCD, "shl": "e ne s ns", "shr": "e ne", "sar": "e ne s ns"}


def case(name, body, setup=GPR, out=OUT):
    CASES[name] = [x.strip() for part in (setup, body, out) for x in part.split("|") if x.strip()]


def flagged(name, body, op, setup=GPR, out=OUT):
    """the case, and one per condition read after it"""
    case(name, body, setup, out)
    for cc in FLAGS.get(op, "").split():
        case("%s / j%s" % (name, cc), body + "|j%s skip|mov dword ptr [edx+40], 1|skip:" % cc, setup, out)
        case("%s / set%s" % (name, cc), body + "|set%s cl|movzx ecx, cl|mov [edx+40], ecx" % cc, setup,
             "mov [edx+32], eax")


def system_cases():
    """What has an intrinsic and no operator. sysins.py's instructions are not run by the emulator: a model of the
    hardware answers both sides, and the C++'s own instruction has to be the same one (listing() says which)"""
    S, E = "push ebx|push esi|mov esi, [esp+12]|mov eax, [esp+16]|mov ecx, [esp+20]", "|pop esi|pop ebx"
    R4 = "mov [esi+32], eax|mov [esi+36], ebx|mov [esi+40], ecx|mov [esi+44], edx" + E

    def sy(name, body, out="mov [esi+32], eax" + E, setup=S):
        case(name, body, setup, out)
        SYSTEM.add(name)
    sy("cpuid", "cpuid", R4)
    sy("cpuid (the subleaf set)", "mov ecx, 1|cpuid", R4)
    sy("cpuid (the subleaf 0)", "xor ecx, ecx|cpuid", R4)
    sy("cpuid (the subleaf set before a jump)", "mov ecx, 1|test eax, eax|jns skip|mov eax, 4|skip:|cpuid", R4)
    sy("cpuid (the subleaf set in one arm)", "xor ecx, ecx|test eax, eax|jns skip|mov ecx, 2|skip:|cpuid", R4)
    sy("cpuid (the subleaf set, eax by a loop)", "mov edx, eax|and edx, 3|mov ecx, 1|again:|inc eax|dec edx|jns again|cpuid", R4)
    sy("cpuid (edx only)", "mov eax, 1|cpuid|mov eax, edx")
    sy("cpuid (into four dwords)", "cpuid|lea esi, [esi+32]|mov [esi], eax|mov [esi+4], ebx|mov [esi+8], ecx|mov [esi+12], edx", E[1:])
    for op in "rdtsc rdmsr rdpmc".split():
        sy(op, op, "mov [esi+32], eax|mov [esi+36], edx" + E)
        sy(op + " (low half)", op)
    sy("wrmsr", "mov edx, [esi]|wrmsr")
    for w, r in (("8", "al"), ("16", "ax"), ("32", "eax")):
        sy("in r%s,dx" % w, "mov edx, ecx|in %s, dx" % r)
        sy("in r%s,i" % w, "in %s, 60h" % r)
        sy("out dx,r%s" % w, "mov edx, ecx|out dx, %s" % r)
        sy("out i,r%s" % w, "out 61h, %s" % r)
    for c in "bwd":
        s = S + "|push edi|mov edx, ecx|mov ecx, 3"
        sy("rep ins" + c, "lea edi, [esi+48]|rep ins" + c, "pop edi" + E, s)
        sy("rep outs" + c, "push esi|rep outs%s|mov eax, esi|pop esi|sub eax, esi" % c, "mov [esi+32], eax|pop edi" + E, s)
        sy("ins" + c, "lea edi, [esi+48]|ins" + c, "pop edi" + E, s)
        sy("outs" + c, "outs" + c, "pop edi" + E, s)
    for op in "hlt wbinvd cli sti pause sfence lfence mfence int~2ch".replace("~", "_").split():
        op = op.replace("_", " ")
        sy(op, op)
    sy("int 3", "int 3|add eax, ecx")
    for op in "invlpg lidt sidt clflush prefetcht0 prefetcht1 prefetcht2 prefetchnta".split():
        sy(op, "%s [esi+48]" % op)
        sy(op + " (register)", "%s [esi]" % op)
    sy("fxsave / fxrstor", "fxsave [esi-256]|fxrstor [esi-256]")
    sy("movnti m32,r32", "movnti [esi+48], eax")
    sy("ldmxcsr", "ldmxcsr dword ptr [esi+16]")
    sy("stmxcsr", "stmxcsr dword ptr [esi+48]")
    sy("stmxcsr / ldmxcsr (a local)", "push ecx|stmxcsr dword ptr [esp]|mov eax, [esp]|or eax, 8040h|mov [esp], eax|ldmxcsr dword ptr [esp]|pop ecx")
    sy("lsl r32,r32", "lsl eax, ecx")
    sy("pushfd / pop", "pushfd|pop eax")
    sy("push / popfd", "push ecx|popfd")
    sy("pushfd / popfd", "pushfd|pop eax|mov ecx, eax|xor eax, 200000h|push eax|popfd|pushfd|pop eax|xor eax, ecx")
    for r in ("cr0", "cr2", "cr3", "dr0", "dr3", "dr6", "dr7"):
        sy("mov r32,%s" % r, "mov eax, " + r)
        sy("mov %s,r32" % r, "mov %s, ecx" % r)
    for op, b, s in (("mov r32,cr4", "0f 20 e0", ""), ("mov cr4,r32", "0f 22 e1", ""), ("ud2", "0f 0b", ""), ("vmxoff", "0f 01 c4", ""),
                     ("clgi", "0f 01 dd", ""), ("stgi", "0f 01 dc", ""), ("skinit", "0f 01 de", ""), ("vmload", "0f 01 da", ""),
                     ("vmrun", "0f 01 d8", ""), ("vmsave", "0f 01 db", ""), ("invlpga", "0f 01 df", ""), ("vmptrst", "0f c7 7e 30", ""),
                     ("monitor", "0f 01 c8", "mov edx, 5"), ("mwait", "0f 01 c9", "")):       # (names cl's assembler lacks)
        sy(op, (s + "|" if s else "") + "|".join("_emit 0%sh" % x for x in b.split()))
    for w, r, r2 in (("byte", "al", "cl"), ("word", "ax", "cx"), ("dword", "eax", "ecx")):
        sy("mov r,fs:[i] (%s)" % w, "mov %s, %s ptr fs:[24h]" % (r, w))
        sy("mov r,fs:[r] (%s)" % w, "mov %s, %s ptr fs:[ecx]" % (r, w))
        if w != "dword":
            sy("movzx r32,fs:[i] (%s)" % w, "movzx eax, %s ptr fs:[24h]" % w)
            sy("movsx r32,fs:[i] (%s)" % w, "movsx eax, %s ptr fs:[24h]" % w)
        sy("mov fs:[i],r (%s)" % w, "mov %s ptr fs:[24h], %s|mov %s, %s ptr fs:[24h]" % (w, r2, r, w))
        sy("mov fs:[r],i (%s)" % w, "mov %s ptr fs:[ecx], 5" % w)
    # these the emulator does run
    for op in "bt bts btr btc".split():
        for k in ("", "lock ") if op in ("bts", "btr") else ("",):
            case("%s%s m32,r32 / setb" % (k, op), "and ecx, 7fh|%s%s dword ptr [edx], ecx|setb al|movzx eax, al" % (k, op))
            case("%s%s m32,r32 / jb" % (k, op), "and ecx, 7fh|%s%s dword ptr [edx+4], ecx|mov eax, 1|jb skip|mov eax, 2|skip:" % (k, op))
        for k in ("", "lock ") if op in ("bts", "btr") else ("",):
            case("%s%s m32,i / setb" % (k, op), "%s%s dword ptr [edx+4], 5|setb al|movzx eax, al" % (k, op))
    for op in "and or xor".split():
        case("lock %s m32,r32" % op, "lock %s dword ptr [edx], ecx" % op)
        case("lock %s m32,i" % op, "lock %s dword ptr [edx+8], 1234h" % op)
        case("lock %s m32,r32 / sete" % op, "lock %s dword ptr [edx], ecx|sete al|movzx eax, al" % op)
    case("lock cmpxchg m16,r16", "mov ax, word ptr [edx+8]|lock cmpxchg word ptr [edx+8], cx|movsx eax, ax")
    case("lock cmpxchg m32,r32 (an offset)", "lock cmpxchg dword ptr [edx+8], ecx")
    case("lock cmpxchg m32,r32 / sete", "mov eax, [edx+8]|lock cmpxchg dword ptr [edx+8], ecx|sete al|movzx eax, al")
    q = S + "|mov ebx, eax"
    case("lock cmpxchg8b m64", "mov eax, [esi+8]|mov edx, [esi+12]|lock cmpxchg8b qword ptr [esi+8]", q, "mov [esi+32], eax|mov [esi+36], edx" + E)
    case("lock cmpxchg8b m64 (not equal)", "mov eax, [esi]|mov edx, [esi+12]|lock cmpxchg8b qword ptr [esi+8]", q, "mov [esi+32], eax|mov [esi+36], edx" + E)
    case("lock cmpxchg8b m64 / sete", "mov eax, [esi]|mov edx, [esi+4]|lock cmpxchg8b qword ptr [esi]|sete al|movzx eax, al", q, "mov [esi+32], eax" + E)
    for op in "bsf bsr".split():
        case("%s r32,r32 (0 keeps the destination)" % op, "mov eax, -1|%s eax, ecx" % op)
        case("%s r32,m32 (0 keeps the destination)" % op, "mov eax, 32|%s eax, dword ptr [edx+8]" % op)


def build_cases():
    rm = ("r8", "r8h", "r16", "r32", "m8", "m16", "m32")
    # two operands
    for op in "mov add adc sub sbb and or xor cmp test".split():
        pre = {"adc": "add ecx, [edx+12]|", "sbb": "sub ecx, [edx+12]|"}.get(op, "")
        for d in rm:
            for s in rm + ("i",):
                if s != "i" and (W[s] != W[d] or s[0] == d[0] == "m") or op == "test" and s[0] == "m":
                    continue
                t = "%s %s, %s" % (op, DST[d], IMM[W[d]] if s == "i" else SRC[s])
                (flagged if op in FLAGS else case)("%s %s,%s" % (op, d, s), pre + t, *([op] if op in FLAGS else []))
    for w, r in (("8", "al"), ("16", "ax"), ("32", "eax")):               # a register with itself
        for op in "test or and".split():
            flagged("%s r%s,same" % (op, w), "%s %s, %s" % (op, r, r), op)
        for op in "xor sub sbb".split():
            case("%s r%s,same" % (op, w), ("cmp ecx, [edx]|" if op == "sbb" else "") + "%s %s, %s" % (op, r, r))
    flagged("test r8h,same", "test ah, ah", "test")
    for d, i in (("m32", "0"), ("m8", "0"), ("m16", "0"), ("r32", "0"), ("r32", "-1"), ("r8", "0"), ("r8h", "0")):
        flagged("cmp %s,%s" % (d, i), "cmp %s, %s" % (DST[d], i), "cmp")
    # one operand
    for op in "inc dec neg not".split():
        for d in rm:
            (flagged if op in FLAGS else case)("%s %s" % (op, d), "%s %s" % (op, DST[d]), *([op] if op in FLAGS else []))
    # shifts, rotates
    for op in "shl shr sar rol ror".split():
        for d in rm:
            for n in ("1", "3", "cl"):
                if op in FLAGS and n != "cl":
                    flagged("%s %s,%s" % (op, d, n), "%s %s, %s" % (op, DST[d], n), op)
                else:
                    case("%s %s,%s" % (op, d, n), "%s %s, %s" % (op, DST[d], n))
    for op in ("rcl", "rcr"):
        for d in ("r32", "m32"):
            case("%s %s,1" % (op, d), "add ecx, ecx|%s %s, 1" % (op, DST[d]))
    for op in ("shld", "shrd"):
        for n in ("5", "cl"):
            case("%s r32,r32,%s" % (op, n), "%s eax, [edx+4], %s" % (op, n) if 0 else
                 "push esi|mov esi, [edx+4]|%s eax, esi, %s|pop esi" % (op, n))
            case("%s m32,r32,%s" % (op, n), "%s dword ptr [edx], eax, %s" % (op, n))
    # multiply, divide: p in esi, since edx is an operand
    e = "push esi|mov esi, [esp+8]|mov eax, [esp+12]|mov ecx, [esp+16]"
    o = "mov [esi+32], eax|mov [esi+36], edx|pop esi"
    o1 = "mov [esi+32], eax|pop esi"
    ES = {"r8": "cl", "r8h": "ch", "r16": "cx", "r32": "ecx", "m8": "byte ptr [esi+8]", "m16": "word ptr [esi+8]",
          "m32": "dword ptr [esi+8]"}
    for op in ("mul", "imul"):
        for d in rm:
            wide = W[d] == "32"
            case("%s %s" % (op, d), "%s %s" % (op, ES[d]) + ("" if wide else "|and eax, 0ffffh"), e, o if wide else o1)
    for op, ext in (("div", "xor edx, edx"), ("idiv", "cdq")):
        case("%s r32" % op, "or ecx, 1|and ecx, 0ffffh|%s|%s ecx" % (ext, op), e, o)
        case("%s m32" % op, "%s|%s dword ptr [esi+8]" % (ext, op), e, o)
    case("div r8", "and eax, 0ffh|or ecx, 1|div cl|and eax, 0ffffh", e, o1)
    case("idiv r8", "and eax, 7fh|or ecx, 1|idiv cl|and eax, 0ffffh", e, o1)
    case("div r16", "or ecx, 1|xor edx, edx|div cx|movzx eax, ax", e, o1)
    case("idiv r16", "or ecx, 1|and ecx, 0ffh|cwd|idiv cx|movzx eax, ax", e, o1)
    for d in ("r16", "r32"):
        for s in (d, "m" + d[1:]):
            case("imul %s,%s" % (d, s), "imul %s, %s" % (DST[d], SRC[s]))
            case("imul %s,%s,i" % (d, s), "imul %s, %s, 77h" % (DST[d], SRC[s]))
    # widening, exchanging, bits
    for op in ("movzx", "movsx"):
        for d, ss in (("r32", ("r8", "r8h", "r16", "m8", "m16")), ("r16", ("r8", "r8h", "m8"))):
            for s in ss:
                case("%s %s,%s" % (op, d, s), "%s %s, %s" % (op, DST[d], SRC[s]))
    case("cdq", "cdq", e, o)
    case("cwde", "cwde")
    case("cbw", "cbw")
    case("cwd", "xor edx, edx|cwd", e, o)
    for d, s in (("r32", "r32"), ("m32", "r32"), ("r8", "r8"), ("r8", "r8h"), ("m8", "r8"), ("r16", "r16"), ("m16", "r16")):
        case("xchg %s,%s" % (d, s), "xchg %s, %s" % (DST[d], SRC[s]))
    case("bswap r32", "bswap eax")
    case("bsf r32,r32", "or ecx, 100h|bsf eax, ecx")
    case("bsr r32,r32", "or ecx, 100h|bsr eax, ecx")
    for op in ("bt", "bts", "btr", "btc"):
        for s in ("5", "ecx"):
            case("%s r32,%s" % (op, "i" if s == "5" else "r32"), "%s eax, %s|sbb ecx, ecx" % (op, s))
        case("%s m32,i" % op, "%s dword ptr [edx], 5|sbb ecx, ecx" % op)
    case("lock xadd m32,r32", "lock xadd dword ptr [edx], eax")
    case("lock cmpxchg m32,r32", "lock cmpxchg dword ptr [edx], ecx")
    case("lock inc m32", "lock inc dword ptr [edx]")
    case("lock dec m32", "lock dec dword ptr [edx]")
    case("lock add m32,r32", "lock add dword ptr [edx], ecx")
    for cc in "e ne s ns l ge g le b ae a be".split():
        case("cmov%s r32,r32" % cc, "cmp eax, [edx]|cmov%s eax, ecx" % cc)
        case("cmov%s r32,m32" % cc, "cmp eax, [edx]|cmov%s eax, dword ptr [edx+8]" % cc)
        case("set%s m8" % cc, "cmp eax, ecx|set%s byte ptr [edx]" % cc)
        case("set%s r8h" % cc, "cmp eax, ecx|set%s ah" % cc)
    case("jecxz", "jecxz skip|mov dword ptr [edx+40], 1|skip:")
    # addresses
    for n, a in (("b", "ecx"), ("b+d", "ecx+77h"), ("b+i", "ecx+eax"), ("b+i*2", "ecx+eax*2"), ("b+i*4+d", "ecx+eax*4+77h"),
                 ("b+i*8-d", "ecx+eax*8-77h"), ("i*4+d", "eax*4+77h"), ("i+i*2", "eax+eax*2"), ("i+i*8", "eax+eax*8"),
                 ("i*2", "eax*2")):
        case("lea r32,%s" % n, "lea eax, [%s]" % a)
        case("lea r16,%s" % n, "lea ax, [%s]" % a)
    case("push m32", "push dword ptr [edx]|pop eax")
    case("pop m32", "push eax|pop dword ptr [edx]")
    case("push i", "push 5|pop eax")
    # strings
    s_ = "push esi|push edi|mov esi, [esp+12]|mov edi, [esp+16]|lea edi, [edi+32]"
    r_ = "pop edi|pop esi"
    for x in "bwd":
        case("movs%s" % x, "movs%s" % x, s_, r_)
        case("stos%s" % x, "mov eax, [esp+20]|stos%s" % x, s_, r_)
        case("lods%s" % x, "xor eax, eax|lods%s|mov [edi], eax" % x, s_, r_)
        for n in (3, 8):
            case("rep movs%s,%d" % (x, n), "mov ecx, %d|rep movs%s" % (n, x), s_, r_)
            case("rep stos%s,%d" % (x, n), "mov eax, [esp+20]|mov ecx, %d|rep stos%s" % (n, x), s_, r_)
        case("rep movs%s,n" % x, "mov ecx, [esp+20]|and ecx, 7|rep movs%s" % x, s_, r_)
        case("rep stos%s,n" % x, "xor eax, eax|mov ecx, [esp+20]|and ecx, 7|rep stos%s" % x, s_, r_)
        case("cmps%s" % x, "cmps%s|sete al|movzx eax, al|mov [edi+16], eax" % x, s_, r_)
        case("scas%s" % x, "mov eax, [esp+20]|scas%s|sete al|movzx eax, al|mov [edi+16], eax" % x, s_, r_)
        case("repe cmps%s" % x, "mov ecx, 5|xor edx, edx|repe cmps%s|sete dl|mov eax, [esp+16]|mov [eax], edx" % x, s_, r_)
    # several in a row, each from where the one before left the pointers (a small struct copied or cleared at /O1)
    for t in ("movsd|movsd|movsd", "movsd|movsw|movsb", "movsb|movsb|movsd", "movsw|movsd|movsd", "mov ecx, 3|rep movsd|movsd|movsw",
              "mov ecx, 3|rep movsd|movsb", "mov ecx, 3|rep movsd|movsw|movsb", "mov ecx, 5|rep movsb|movsd|movsd",
              "mov ecx, 3|rep movsw|movsd", "mov ecx, 2|rep movsd|mov cl, 3|rep movsb", "mov ecx, 2|rep movsd|mov ecx, 2|rep movsd|movsd",
              "mov eax, [esp+20]|and eax, 7|mov ecx, eax|rep movsd|movsd|movsw", "movsd|add esi, 4|movsd|sub edi, 2|movsd",
              "lodsd|stosd|lodsd|add eax, 5|stosd|movsd", "lodsb|stosb|lodsw|stosw|movsb", "xor eax, eax|scasb|movsd|scasd|movsd"):
        case(t.replace("|", "; "), t, s_, r_)
    for t in ("stosd|stosd|stosd", "stosd|stosw|stosb", "stosb|stosd|stosw", "mov ecx, 3|rep stosd|stosw", "mov ecx, 3|rep stosd|stosb",
              "mov ecx, 3|rep stosd|stosw|stosb", "mov ecx, 3|rep stosd|stosd", "mov ecx, 5|rep stosb|stosd", "mov ecx, 3|rep stosw|stosd",
              "stosd|movsd|stosd|movsw|stosb", "mov ecx, 3|rep stosd|movsd|movsd"):
        for v, z in (("0", "xor eax, eax"), ("a", "mov eax, [esp+20]"), ("-1", "or eax, -1")):
            case("%s (eax = %s)" % (t.replace("|", "; "), v), z + "|" + t, s_, r_)
    case("movsd three times; the pointers after them", "movsd|movsd|movsd|mov eax, esi|sub eax, [esp+16]|mov [edi], eax|mov eax, edi|sub eax, [esp+12]|mov [edi+4], eax", s_, r_)
    case("repne scasb", "xor eax, eax|mov ecx, 5|repne scasb|mov eax, [esp+16]|mov [eax], ecx", s_, r_)
    # x87: st0 = x, st1 = y (doubles at p, p+8); results stored as doubles
    f1 = "mov edx, [esp+4]|fld qword ptr [edx]"
    f2 = "mov edx, [esp+4]|fld qword ptr [edx+8]|fld qword ptr [edx]"
    g1 = "fstp qword ptr [edx+32]"
    g2 = "fstp qword ptr [edx+32]|fstp qword ptr [edx+40]"
    for op in "fadd fsub fsubr fmul fdiv fdivr".split():
        for m in ("dword", "qword"):
            case("%s m%d" % (op, 32 if m == "dword" else 64), "%s %s ptr [edx+16]" % (op, m), f1, g1)
        case("%s st0,sti" % op, "%s st(0), st(1)" % op, f2, g2)
        case("%s sti,st0" % op, "%s st(1), st(0)" % op, f2, g2)
        case("%s st0,st0" % op, "%s st(0), st(0)" % op, f1, g1)
        case("%sp sti" % op, "%sp st(1), st(0)" % op, f2, g1)
        for m in ("word", "dword"):
            case("fi%s m%d" % (op[1:], 16 if m == "word" else 32), "fi%s %s ptr [edx+16]" % (op[1:], m), f1, g1)
    for op in "fchs fabs fsqrt fsin fcos fptan frndint f2xm1".split():
        case(op, "%s%s" % (op, "|fstp st(0)" if op == "fptan" else ""), f1, g1)
    case("fsincos", "fsincos", f1, g2)
    for op in "fpatan fyl2x fyl2xp1".split():
        case(op, op, f2, g1)
    for op in "fprem fprem1 fscale".split():
        case(op, op, f2, g2)
    for op in "fldz fld1 fldpi fldl2e fldl2t fldlg2 fldln2".split():
        case(op, op, "mov edx, [esp+4]", g1)
    case("fld m32", "fld dword ptr [edx]", "mov edx, [esp+4]", g1)
    for n, w in (("down", "0f7ffh"), ("up", "0fbffh"), ("to zero", "0ffffh")):          # (int)x by hand
        case("fistp under fldcw, %s" % n, "fld dword ptr [edx]|sub esp, 8|fnstcw word ptr [esp]|movzx eax, word ptr [esp]|or ah, 0ch|and eax, %s|mov [esp+4], eax|"
             "fldcw word ptr [esp+4]|fistp dword ptr [edx+36]|fldcw word ptr [esp]|add esp, 8" % w, "mov edx, [esp+4]", "mov eax, 5")
    case("fnstsw m16", "push ecx|mov dword ptr [esp], 0|fnstsw word ptr [esp]|pop ecx|and ecx, 3800h", GPR, "mov [edx+32], ecx")
    case("fld m64", "fld qword ptr [edx]", "mov edx, [esp+4]", "fstp dword ptr [edx+32]")
    case("fld st0", "fld st(0)", f1, g2)
    case("fld sti", "fld st(1)", f2, g2 + "|fstp qword ptr [edx+48]")
    case("fxch sti", "fxch st(1)", f2, g2)
    case("fxch st2", "fxch st(2)", "mov edx, [esp+4]|fld qword ptr [edx+16]|fld qword ptr [edx+8]|fld qword ptr [edx]",
         g2 + "|fstp qword ptr [edx+48]")
    case("fst m32", "fst dword ptr [edx+48]", f1, g1)
    case("fst m64", "fst qword ptr [edx+48]", f1, g1)
    case("fst sti", "fst st(1)", f2, g2)
    case("fstp sti", "fstp st(1)", f2, g1)
    case("fstp st0", "fstp st(0)", f2, g1)
    for m, n in (("word", 16), ("dword", 32), ("qword", 64)):
        case("fild m%d" % n, "fild %s ptr [edx]" % m, "mov edx, [esp+4]", g1)
        case("fistp m%d" % n, "fistp %s ptr [edx+32]" % m, f1, "")
        if n != 64:
            case("fist m%d" % n, "fist %s ptr [edx+48]" % m, f1, g1)
    # x87 compares: the status word tests cl writes (ah: C3 = 40h, C2 = 04h, C0 = 01h)
    tests = ("test ah, 1|jne", "test ah, 1|je", "test ah, 41h|jne", "test ah, 41h|je", "test ah, 40h|jne",
             "test ah, 40h|je", "test ah, 5|jp", "test ah, 5|jnp", "test ah, 44h|jp", "test ah, 44h|jnp",
             "test ah, 41h|jp", "test ah, 41h|jnp", "test ah, 5|jne", "test ah, 5|je", "sahf|ja", "sahf|jae",
             "sahf|jb", "sahf|jbe", "sahf|je", "sahf|jne")
    fc = (("fcom sti", "fcom st(1)", f2, "fstp st(0)|fstp st(0)"), ("fcomp sti", "fcomp st(1)", f2, "fstp st(0)"),
          ("fcompp", "fcompp", f2, ""), ("fucom sti", "fucom st(1)", f2, "fstp st(0)|fstp st(0)"),
          ("fucomp sti", "fucomp st(1)", f2, "fstp st(0)"), ("fucompp", "fucompp", f2, ""),
          ("fcom m32", "fcom dword ptr [edx+16]", f1, "fstp st(0)"), ("fcomp m32", "fcomp dword ptr [edx+16]", f1, ""),
          ("fcom m64", "fcom qword ptr [edx+16]", f1, "fstp st(0)"), ("fcomp m64", "fcomp qword ptr [edx+16]", f1, ""),
          ("ficom m16", "ficom word ptr [edx+16]", f1, "fstp st(0)"), ("ficomp m16", "ficomp word ptr [edx+16]", f1, ""),
          ("ficom m32", "ficom dword ptr [edx+16]", f1, "fstp st(0)"), ("ficomp m32", "ficomp dword ptr [edx+16]", f1, ""),
          ("ftst", "ftst", f1, "fstp st(0)"))
    for n, b, s, z in fc:
        for t in tests:
            case("%s / %s" % (n, t.replace("|", "; ")), "%s|fnstsw ax|%s skip|mov dword ptr [edx+40], 1|skip:" % (b, t), s, z)
    for op in "fcomi fcomip fucomi fucomip".split():
        for cc in "a ae b be e ne p np".split():
            case("%s sti / j%s" % (op, cc), "%s st(0), st(1)|j%s skip|mov dword ptr [edx+40], 1|skip:" % (op, cc), f2,
                 "fstp st(0)" + ("" if op.endswith("p") else "|fstp st(0)"))
            case("%s sti / set%s" % (op, cc), "%s st(0), st(1)|set%s al|movzx eax, al|mov [edx+40], eax" % (op, cc), f2,
                 "fstp st(0)" + ("" if op.endswith("p") else "|fstp st(0)"))
    for op in "fcomip fucomip".split():          # /arch:SSE code: the flags through ah
        for t in tests:
            if t.startswith("test ah"):
                case("%s sti; lahf / %s" % (op, t.replace("|", "; ")),
                     "%s st(0), st(1)|lahf|%s skip|mov dword ptr [edx+40], 1|skip:" % (op, t), f2, "fstp st(0)")
    for cc in "b e be nb ne nbe".split():
        case("fcmov%s st0,sti" % cc, "mov eax, [edx+16]|cmp eax, [edx+20]|fcmov%s st(0), st(1)" % cc, f2, g2)
    # SSE, SSE2 scalar
    for x, m, ld, k in (("ss", "dword", "movss", 4), ("sd", "qword", "movsd", 8)):
        s1 = "mov edx, [esp+4]|%s xmm0, %s ptr [edx]|%s xmm1, %s ptr [edx+8]" % (ld, m, ld, m)
        z1 = "%s %s ptr [edx+32], xmm0" % (ld, m)
        mm = "m%d" % (8 * k)
        case("%s xmm,%s" % (ld, mm), "", s1, z1)
        for op in "add sub mul div min max sqrt".split():
            case("%s%s xmm,xmm" % (op, x), "%s%s xmm0, xmm1" % (op, x), s1, z1)
            case("%s%s xmm,%s" % (op, x, mm), "%s%s xmm0, %s ptr [edx+16]" % (op, x, m), s1, z1)
        for op in ("comi", "ucomi"):
            for s, t in (("xmm", "xmm1"), (mm, "%s ptr [edx+16]" % m)):
                for cc in "a ae b be e ne p np".split():
                    case("%s%s xmm,%s / j%s" % (op, x, s, cc),
                         "%s%s xmm0, %s|j%s skip|mov dword ptr [edx+40], 1|skip:" % (op, x, t, cc), s1, "")
                for cc in "a ae b be p np".split():
                    case("%s%s xmm,%s / set%s" % (op, x, s, cc),
                         "%s%s xmm0, %s|set%s al|movzx eax, al|mov [edx+40], eax" % (op, x, t, cc), s1, "")
                case("%s%s xmm,%s / lahf; test ah, 44h; jp" % (op, x, s),
                     "%s%s xmm0, %s|lahf|test ah, 44h|jp skip|mov dword ptr [edx+40], 1|skip:" % (op, x, t), s1, "")
        for op in ("cvtt%s2si" % x, "cvt%s2si" % x):
            case("%s r32,xmm" % op, "%s eax, xmm0|mov [edx+40], eax" % op, s1, "")
            case("%s r32,%s" % (op, mm), "%s eax, %s ptr [edx]|mov [edx+40], eax" % (op, m), s1, "")
        case("cvtsi2%s xmm,r32" % x, "mov eax, [edx+16]|cvtsi2%s xmm0, eax" % x, s1, z1)
        case("cvtsi2%s xmm,m32" % x, "cvtsi2%s xmm0, dword ptr [edx+16]" % x, s1, z1)
        for p in ("xorp", "andp", "andnp", "orp"):
            case("%s%s xmm,xmm" % (p, x[1]), "%s%s xmm0, xmm1" % (p, x[1]), s1, z1)
        case("xorp%s xmm,same" % x[1], "xorp%s xmm0, xmm0" % x[1], s1, z1)
        case("movap%s xmm,xmm" % x[1], "movap%s xmm0, xmm1" % x[1], s1, z1)
    s1 = "mov edx, [esp+4]|movss xmm0, dword ptr [edx]"
    case("cvtss2sd xmm,xmm", "cvtss2sd xmm0, xmm0", s1, "movsd qword ptr [edx+32], xmm0")
    case("cvtss2sd xmm,m32", "cvtss2sd xmm0, dword ptr [edx+16]", s1, "movsd qword ptr [edx+32], xmm0")
    s2 = "mov edx, [esp+4]|movsd xmm0, qword ptr [edx]"
    case("cvtsd2ss xmm,xmm", "cvtsd2ss xmm0, xmm0", s2, "movss dword ptr [edx+32], xmm0")
    case("cvtsd2ss xmm,m64", "cvtsd2ss xmm0, qword ptr [edx+16]", s2, "movss dword ptr [edx+32], xmm0")
    case("cvtps2pd xmm,xmm", "cvtps2pd xmm0, xmm0", s1, "movsd qword ptr [edx+32], xmm0")
    case("cvtpd2ps xmm,xmm", "cvtpd2ps xmm0, xmm0", s2, "movss dword ptr [edx+32], xmm0")
    case("movd xmm,r32", "mov eax, [edx+16]|movd xmm0, eax", s1, "movss dword ptr [edx+32], xmm0")
    case("movd r32,xmm", "movd eax, xmm0|mov [edx+32], eax", s1, "")
    case("movd xmm,m32", "movd xmm0, dword ptr [edx+16]", s1, "movss dword ptr [edx+32], xmm0")
    case("movd m32,xmm", "movd dword ptr [edx+32], xmm0", s1, "")
    case("movq xmm,m64", "movq xmm0, qword ptr [edx+16]", s1, "movq qword ptr [edx+32], xmm0")
    case("movlpd xmm,m64", "xorps xmm0, xmm0|movlpd xmm0, qword ptr [edx+16]", s1, "movsd qword ptr [edx+32], xmm0")
    case("cvtdq2ps xmm,xmm", "movd xmm0, dword ptr [edx]|cvtdq2ps xmm0, xmm0", s1, "movss dword ptr [edx+32], xmm0")
    case("cvtdq2pd xmm,xmm", "movd xmm0, dword ptr [edx]|cvtdq2pd xmm0, xmm0", s1, "movsd qword ptr [edx+32], xmm0")
    # scalar SSE that only an intrinsic writes
    for x, n, m in (("ss", 32, "dword"), ("sd", 64, "qword")):
        s, z = ("mov edx, [esp+4]|mov%s xmm0, %s ptr [edx]|mov%s xmm1, %s ptr [edx+8]" % (x, m, x, m)), \
            "mov%s %s ptr [edx+32], xmm0" % (x, m)
        for op in "eq lt le neq nlt nle ord unord".split():
            case("cmp%s%s xmm,xmm" % (op, x), "cmp%s%s xmm0, xmm1" % (op, x), s, z)
            case("cmp%s%s xmm,m%d" % (op, x, n), "cmp%s%s xmm0, %s ptr [edx+16]" % (op, x, m), s, z)
        if x == "ss":
            for op in "rcpss rsqrtss".split():
                case("%s xmm,xmm" % op, "%s xmm0, xmm1" % op, s, z)
                case("%s xmm,m32" % op, "%s xmm0, dword ptr [edx+16]" % op, s, z)
            for op in "minss maxss".split():
                case("%s xmm,m32 (a parameter)" % op, "%s xmm0, dword ptr [esp+8]" % op, s, z)
            case("maxss, minss of a parameter an x87 store wrote last", "movss dword ptr [esp+8], xmm0|fld dword ptr [edx+20]|fstp dword ptr [esp+8]|"
                 "xorps xmm0, xmm0|maxss xmm0, dword ptr [esp+8]|minss xmm0, dword ptr [edx+16]", s, z)
            case("cvtss2si r32,xmm", "cvtss2si eax, xmm1|mov [edx+32], eax", s, "")
            case("cvtss2si r32,m32", "cvtss2si eax, dword ptr [edx+16]|mov [edx+32], eax", s, "")
            case("cvtss2si r32,m32 (a parameter)", "cvtss2si eax, dword ptr [esp+8]|mov [edx+32], eax", s, "")
    # packed
    p1 = "mov edx, [esp+4]|movups xmm0, [edx]|movups xmm1, [edx+16]"
    case("movss into an unset xmm register, the low lane carried on", "movss xmm5, xmm0|subps xmm5, xmm1|movss xmm1, xmm5|addps xmm1, xmm0|"
         "movups [edx+32], xmm1", p1, "")
    case("movss into an unset xmm register in a loop", "mov ecx, 3|again:|movss xmm5, xmm0|subps xmm5, xmm1|movss xmm1, xmm5|movss dword ptr [edx+ecx*4+32], xmm1|"
         "shufps xmm0, xmm0, 39h|dec ecx|jns again", p1, "")
    pz = "movups [edx+32], xmm0"
    case("movups xmm,m128", "", p1, pz)
    for op in "addps subps mulps divps minps maxps xorps andps andnps orps unpcklps unpckhps movhlps movlhps movaps".split():
        case("%s xmm,xmm" % op + (" (packed)" if op in ("xorps", "andps", "andnps", "orps", "movaps") else ""),
             "%s xmm0, xmm1" % op, p1, pz)
    for op in "sqrtps rcpps rsqrtps".split():
        case("%s xmm,xmm" % op, "%s xmm0, xmm1" % op, p1, pz)
    for op in "eq lt le neq nlt nle ord unord".split():
        case("cmp%sps xmm,xmm" % op, "cmp%sps xmm0, xmm1" % op, p1, pz)
    case("movmskps r32,xmm", "movmskps eax, xmm0|mov [edx+32], eax", p1, "")
    for i in ("0", "55h", "0e4h", "1bh"):
        case("shufps xmm,xmm,%s" % i, "shufps xmm0, xmm1, %s" % i, p1, pz)
    for op in "movlps movhps".split():
        case("%s xmm,m64" % op, "%s xmm0, qword ptr [edx+24]" % op, p1, pz)
        case("%s m64,xmm" % op, "%s qword ptr [edx+48], xmm0" % op, p1, "")
    for op in "eq lt le neq nlt nle ord unord".split():
        case("cmp%sss xmm,xmm (packed)" % op, "cmp%sss xmm0, xmm1" % op, p1, pz)
    for op in "rcpss rsqrtss sqrtss".split():
        case("%s xmm,xmm (packed)" % op, "%s xmm0, xmm1" % op, p1, pz)
        case("%s xmm,xmm (itself, packed)" % op, "%s xmm0, xmm0" % op, p1, pz)
    case("movntps m128,xmm", "movntps [edx+32], xmm0", p1, "")
    system_cases()
    simd_cases()


def simd_cases():
    """MMX, packed double and packed integer SSE2. Every instruction with a register and a memory source."""
    # 32 bytes at p, 16 more at p+48..63; the result at p+32
    pi = "mov edx, [esp+4]|movdqu xmm0, [edx]|movdqu xmm1, [edx+16]"
    zi = "movdqu [edx+32], xmm0"
    mi = "mov edx, [esp+4]|movq mm0, qword ptr [edx]|movq mm1, qword ptr [edx+8]"
    qi = "movq qword ptr [edx+32], mm0|emms"
    pd = "mov edx, [esp+4]|movupd xmm0, [edx]|movupd xmm1, [edx+16]"
    zd = "movupd [edx+32], xmm0"
    ps = "mov edx, [esp+4]|movups xmm0, [edx]|movups xmm1, [edx+16]"
    zs = "movups [edx+32], xmm0"

    def aligned(name, body, setup, out):
        """the case in a frame cl aligns for a vector, whose 16 bytes are at esp"""
        case(name, body, "push ebp|mov ebp, esp|and esp, -16|sub esp, 16|" + setup.replace("[esp+4]", "[ebp+8]"),
             out + "|mov esp, ebp|pop ebp")
    both = "paddb paddw paddd paddq psubb psubw psubd psubq paddsb paddsw paddusb paddusw psubsb psubsw psubusb psubusw pand " \
        "pandn por pxor pcmpeqb pcmpeqw pcmpeqd pcmpgtb pcmpgtw pcmpgtd pmaddwd pmulhw pmullw pmulhuw pmuludq pavgb pavgw " \
        "psadbw pmaxsw pmaxub pminsw pminub packsswb packssdw packuswb punpckhbw punpckhwd punpckhdq punpcklbw punpcklwd " \
        "punpckldq".split()
    shifts = "psllw pslld psllq psraw psrad psrlw psrld psrlq".split()
    for op in both + shifts + ["punpcklqdq", "punpckhqdq"]:
        cnt = "|pand xmm1, xmm2" if op in shifts else ""               # (a count above the width as well: 0..31)
        s_ = pi + ("|mov eax, 31|movd xmm2, eax" if cnt else "")
        case("%s xmm,xmm" % op, (cnt[1:] + "|" if cnt else "") + "%s xmm0, xmm1" % op, s_, zi)
        aligned("%s xmm,m128" % op, (cnt[1:] + "|" if cnt else "") + "movdqa [esp], xmm1|%s xmm0, [esp]" % op, s_, zi)
    for op in both + shifts:
        cnt = "pand mm1, mm2|" if op in shifts else ""
        s_ = mi + ("|mov eax, 31|movd mm2, eax" if cnt else "")
        case("%s mm,mm" % op, cnt + "%s mm0, mm1" % op, s_, qi)
        case("%s mm,m64" % op, "%s mm0, %s ptr [edx+16]" % (op, "dword" if op.startswith("punpckl") else "qword"), mi, qi)
    for op in shifts:
        for n in ("1", "7", "15", "40"):
            case("%s xmm,%s" % (op, n), "%s xmm0, %s" % (op, n), pi, zi)
            case("%s mm,%s" % (op, n), "%s mm0, %s" % (op, n), mi, qi)
    for op in ("pslldq", "psrldq"):
        for n in ("1", "4", "8", "15", "16"):
            case("%s xmm,%s" % (op, n), "%s xmm0, %s" % (op, n), pi, zi)
    for op in "pxor pandn psubd pcmpeqb pcmpeqw pcmpeqd pcmpgtd por pand".split():      # a register with itself
        case("%s xmm,same" % op, "%s xmm0, xmm0" % op, pi, zi)
        case("%s mm,same" % op, "%s mm0, mm0" % op, mi, qi)
    case("pcmpeqd xmm,same (unset)", "pcmpeqd xmm3, xmm3|psrld xmm3, 1|pand xmm0, xmm3", pi, zi)
    case("pxor mm,same (unset)", "pxor mm3, mm3|punpcklbw mm0, mm3", mi, qi)
    for i in ("0", "55h", "0e4h", "1bh", "4eh"):
        for op in "pshufd pshuflw pshufhw".split():
            case("%s xmm,xmm,%s" % (op, i), "%s xmm0, xmm1, %s" % (op, i), pi, zi)
        aligned("pshufd xmm,m128,%s" % i, "movdqa [esp], xmm1|pshufd xmm0, [esp], %s" % i, pi, zi)
        case("pshufw mm,mm,%s" % i, "pshufw mm0, mm1, %s" % i, mi, qi)
        case("pshufw mm,m64,%s" % i, "pshufw mm0, qword ptr [edx+16], %s" % i, mi, qi)
    for n in ("0", "1", "3"):
        case("pextrw r32,xmm,%s" % n, "pextrw eax, xmm0, %s|mov [edx+32], eax" % n, pi, "")
        case("pextrw r32,mm,%s" % n, "pextrw eax, mm0, %s|mov [edx+32], eax" % n, mi, "emms")
        case("pinsrw xmm,r32,%s" % n, "mov eax, [esp+8]|pinsrw xmm0, eax, %s" % n, pi, zi)
        case("pinsrw xmm,m16,%s" % n, "pinsrw xmm0, word ptr [edx+18], %s" % n, pi, zi)
        case("pinsrw mm,r32,%s" % n, "mov eax, [esp+8]|pinsrw mm0, eax, %s" % n, mi, qi)
        case("pinsrw mm,m16,%s" % n, "pinsrw mm0, word ptr [edx+18], %s" % n, mi, qi)
    case("pextrw r32,xmm,7", "pextrw eax, xmm0, 7|mov [edx+32], eax", pi, "")
    case("pinsrw xmm,r32,7", "mov eax, [esp+8]|pinsrw xmm0, eax, 7", pi, zi)
    case("pmovmskb r32,xmm", "pmovmskb eax, xmm0|mov [edx+32], eax", pi, "")
    case("pmovmskb r32,mm", "pmovmskb eax, mm0|mov [edx+32], eax", mi, "emms")
    m2 = "push edi|mov edi, [esp+8]"
    case("maskmovdqu xmm,xmm", "movdqu xmm0, [edi]|movdqu xmm1, [edi+16]|add edi, 32|maskmovdqu xmm0, xmm1", m2, "pop edi")
    case("maskmovq mm,mm", "movq mm0, qword ptr [edi]|movq mm1, qword ptr [edi+8]|add edi, 32|maskmovq mm0, mm1", m2, "emms|pop edi")
    # moves
    case("movdqa xmm,xmm", "movdqa xmm2, xmm0|paddd xmm0, xmm1|pxor xmm0, xmm2", pi, zi)
    aligned("movdqa xmm,m128 / m128,xmm", "movdqa [esp], xmm1|movdqa xmm0, [esp]", pi, zi)
    case("movdqu xmm,m128 / m128,xmm", "", pi, zi)
    case("movq xmm,xmm (packed)", "movq xmm0, xmm1", pi, zi)
    case("movq xmm,m64 (packed)", "movq xmm0, qword ptr [edx+24]|paddd xmm0, xmm1", pi, zi)
    case("movq m64,xmm (packed)", "paddd xmm0, xmm1|movq qword ptr [edx+48], xmm0", pi, "")
    case("movd xmm,r32 (packed)", "mov eax, [esp+8]|movd xmm0, eax|paddd xmm0, xmm1", pi, zi)
    case("movd xmm,m32 (packed)", "movd xmm0, dword ptr [edx+20]|paddd xmm0, xmm1", pi, zi)
    case("movd r32,xmm (packed)", "paddd xmm0, xmm1|movd eax, xmm0|mov [edx+32], eax", pi, "")
    case("movd m32,xmm (packed)", "paddd xmm0, xmm1|movd dword ptr [edx+32], xmm0", pi, "")
    case("movd mm,r32", "mov eax, [esp+8]|movd mm0, eax", mi, qi)
    case("movd mm,m32", "movd mm0, dword ptr [edx+20]", mi, qi)
    case("movd r32,mm", "movd eax, mm0|mov [edx+32], eax", mi, "emms")
    case("movd m32,mm", "movd dword ptr [edx+32], mm0", mi, "emms")
    case("movq mm,mm", "movq mm2, mm0|paddd mm0, mm1|pxor mm0, mm2", mi, qi)
    case("movq mm,m64 / m64,mm", "", mi, qi)
    case("movq2dq xmm,mm", "movq mm0, qword ptr [edx+8]|movq2dq xmm0, mm0|emms", pi, zi)
    case("movdq2q mm,xmm", "movdq2q mm0, xmm1", pi, qi)
    # (not to a local: cl 14.00 keeps one in a register and writes `movntdq xmm0, xmm0`, which no processor has)
    case("movntdq m128,xmm", "lea ecx, [edx+47]|and ecx, -16|movntdq [ecx], xmm1", pi, "")
    case("movntpd m128,xmm", "lea ecx, [edx+47]|and ecx, -16|movntpd [ecx], xmm1", pd, "")
    case("movntq m64,mm", "movntq qword ptr [edx+32], mm0", mi, "emms")
    case("splat movd; pshufd 0", "mov eax, [esp+8]|movd xmm0, eax|pshufd xmm0, xmm0, 0", pi, zi)
    case("mm stack slot", "sub esp, 8|movq qword ptr [esp], mm0|mov eax, [esp]|mov ecx, [esp+4]|add esp, 8|mov [edx+32], eax|"
         "mov [edx+36], ecx", mi, "emms")
    case("mm across a jump", "mov eax, [esp+8]|test eax, eax|je skip|paddw mm0, mm1|skip:", mi, qi)
    case("xmm across a jump", "mov eax, [esp+8]|test eax, eax|je skip|paddw xmm0, xmm1|skip:", pi, zi)
    case("mulss xmm,m32; the low float of a vector", "movss xmm2, dword ptr [edx+16]|mulss xmm2, xmm0|movss dword ptr [edx+32], xmm2|"
         "addps xmm0, xmm1|movups [edx+36], xmm0", ps, "")
    case("movq xmm,xmm (double)", "movsd xmm0, qword ptr [edx]|movq xmm1, xmm0|addsd xmm0, qword ptr [edx+8]|mulsd xmm1, xmm0|"
         "movsd qword ptr [edx+32], xmm1", "mov edx, [esp+4]", "")
    # variables loaded by halves or lanes and never set: what the registers held on entry does not reach the result
    case("movlps xmm (unset),m64", "movlps xmm2, qword ptr [edx]|mulps xmm2, xmm1|cvtps2pi mm0, xmm2|"
         "movq qword ptr [edx+32], mm0", ps, "emms")
    case("cvtpi2ps xmm (unset),mm", "movq mm0, qword ptr [edx]|movq mm1, qword ptr [edx+8]|cvtpi2ps xmm2, mm0|cvtpi2ps xmm3, mm1|"
         "shufps xmm2, xmm3, 44h|emms|movups [edx+32], xmm2", "mov edx, [esp+4]", "")
    case("punpckhwd mm (unset),mm; psrad", "punpckhwd mm2, mm0|punpcklwd mm3, mm0|psrad mm2, 16|psrad mm3, 16|packssdw mm2, mm3|"
         "movq qword ptr [edx+32], mm2", mi, "emms")
    case("punpcklwd xmm (unset),xmm; psrad", "punpcklwd xmm2, xmm0|punpckhwd xmm3, xmm0|psrad xmm2, 16|psrad xmm3, 20|"
         "packssdw xmm2, xmm3|movdqa xmm0, xmm2", pi, zi)
    # MMX, then x87 after emms
    case("emms; x87", "paddw mm0, mm1|movq qword ptr [edx+40], mm0|emms|fld qword ptr [edx+16]|fadd qword ptr [edx+24]|"
         "fstp qword ptr [edx+32]", mi, "")
    # packed double
    for op in "addpd subpd mulpd divpd minpd maxpd andpd andnpd orpd xorpd unpcklpd unpckhpd sqrtpd".split() + \
            ["cmp%spd" % c for c in "eq lt le unord neq nlt nle ord".split()]:
        case("%s xmm,xmm" % op + (" (packed)" if op in ("andpd", "andnpd", "orpd", "xorpd") else ""), "%s xmm0, xmm1" % op, pd, zd)
        aligned("%s xmm,m128" % op, "movapd [esp], xmm1|%s xmm0, [esp]" % op, pd, zd)
    case("xorpd xmm,same (packed)", "xorpd xmm0, xmm0|addpd xmm0, xmm1", pd, zd)
    for i in "0123":
        case("shufpd xmm,xmm,%s" % i, "shufpd xmm0, xmm1, %s" % i, pd, zd)
        aligned("shufpd xmm,m128,%s" % i, "movapd [esp], xmm1|shufpd xmm0, [esp], %s" % i, pd, zd)
    case("movmskpd r32,xmm", "movmskpd eax, xmm0|mov [edx+32], eax", pd, "")
    case("movapd xmm,xmm (packed)", "movapd xmm2, xmm0|addpd xmm0, xmm1|mulpd xmm0, xmm2", pd, zd)
    aligned("movapd xmm,m128 / m128,xmm", "movapd [esp], xmm1|movapd xmm0, [esp]", pd, zd)
    case("movupd xmm,m128 / m128,xmm", "", pd, zd)
    for op in ("movlpd", "movhpd"):
        case("%s xmm,m64 (packed)" % op, "%s xmm0, qword ptr [edx+24]" % op, pd, zd)
        case("%s m64,xmm" % op, "%s qword ptr [edx+48], xmm0" % op, pd, "")
    for op in "addsd subsd mulsd divsd minsd maxsd sqrtsd cmpltsd cmpneqsd".split():      # the low half of a vector
        case("%s xmm,xmm (packed)" % op, "%s xmm0, xmm1" % op, pd, zd)
        case("%s xmm,m64 (packed)" % op, "%s xmm0, qword ptr [edx+24]" % op, pd, zd)
    case("movsd xmm,xmm (packed)", "movsd xmm0, xmm1", pd, zd)
    case("movsd xmm,m64 (packed)", "movsd xmm0, qword ptr [edx+24]", pd, zd)
    case("movsd m64,xmm (packed)", "addpd xmm0, xmm1|movsd qword ptr [edx+32], xmm0", pd, "")
    case("movss xmm,xmm (packed)", "movss xmm0, xmm1", ps, zs)
    case("movss xmm (zeroed),xmm (packed)", "xorps xmm2, xmm2|movss xmm2, xmm0|addps xmm2, xmm1|movaps xmm0, xmm2", ps, zs)
    case("cvtsi2sd xmm,r32 (packed)", "mov eax, [esp+8]|cvtsi2sd xmm0, eax", pd, zd)
    case("cvtsi2ss xmm,r32 (packed)", "mov eax, [esp+8]|cvtsi2ss xmm0, eax", ps, zs)
    case("cvtss2sd xmm,m32 (packed)", "cvtss2sd xmm0, dword ptr [edx+16]", pd, zd)
    case("cvtsd2ss xmm,m64 (packed)", "cvtsd2ss xmm0, qword ptr [edx+16]", ps, zs)
    case("cvtss2sd xmm,xmm (packed)", "movups xmm2, [edx+16]|cvtss2sd xmm0, xmm2", pd, zd)
    case("cvtsd2ss xmm,xmm (packed)", "movupd xmm2, [edx+16]|cvtsd2ss xmm0, xmm2", ps, zs)
    case("cvttsd2si r32,xmm (packed)", "addpd xmm0, xmm1|cvttsd2si eax, xmm0|mov [edx+32], eax", pd, "")
    case("cvtsd2si r32,xmm (packed)", "addpd xmm0, xmm1|cvtsd2si eax, xmm0|mov [edx+32], eax", pd, "")
    case("comisd xmm,xmm (packed)", "addpd xmm0, xmm1|comisd xmm0, xmm1|ja skip|mov dword ptr [edx+32], 1|skip:", pd, "")
    case("return __m128i in xmm0", "paddd xmm0, xmm1", pi, "")
    case("return __m128d in xmm0", "addpd xmm0, xmm1", pd, "")
    case("return __m128 in xmm0", "addps xmm0, xmm1", ps, "")
    case("return __m64 in mm0", "paddd mm0, mm1", mi, "")
    case("splat movsd; unpcklpd", "movsd xmm0, qword ptr [edx+8]|unpcklpd xmm0, xmm0", pd, zd)
    # conversions
    for op, s_, z_ in (("cvtdq2ps", pi, zs), ("cvtps2dq", ps, zi), ("cvttps2dq", ps, zi), ("cvtdq2pd", pi, zd), ("cvtpd2dq", pd, zi),
                       ("cvttpd2dq", pd, zi), ("cvtps2pd", ps, zd), ("cvtpd2ps", pd, zs)):
        case("%s xmm,xmm (packed)" % op, "%s xmm0, xmm1" % op, s_, z_)
        if op in ("cvtdq2pd", "cvtps2pd"):
            case("%s xmm,m64" % op, "%s xmm0, qword ptr [edx+24]" % op, s_, z_)
        else:
            aligned("%s xmm,m128" % op, "movdqa [esp], xmm1|%s xmm0, [esp]" % op, s_, z_)
    for op, s_ in (("cvtps2pi", ps), ("cvttps2pi", ps), ("cvtpd2pi", pd), ("cvttpd2pi", pd)):
        case("%s mm,xmm" % op, "%s mm0, xmm1" % op, s_, qi)
        if op.endswith("ps2pi"):
            case("%s mm,m64" % op, "%s mm0, qword ptr [edx+24]" % op, s_, qi)
        else:
            aligned("%s mm,m128" % op, "movapd [esp], xmm1|%s mm0, [esp]" % op, s_, qi)
    for op, s_, z_ in (("cvtpi2ps", ps, zs), ("cvtpi2pd", pd, zd)):
        case("%s xmm,mm" % op, "movq mm0, qword ptr [edx+16]|%s xmm0, mm0|emms" % op, s_, z_)
        case("%s xmm,m64" % op, "%s xmm0, qword ptr [edx+16]|emms" % op, s_, z_)
    # one register as two kinds of vector
    case("int bits as float", "paddd xmm0, xmm1|addps xmm0, xmm1", ps, zs)
    case("float mask with pand", "cmpltps xmm0, xmm1|pand xmm0, xmm1", ps, zi)
    case("double mask with andps", "cmpltpd xmm0, xmm1|andps xmm0, xmm1", pd, zs)
    case("double through pshufd", "addpd xmm0, xmm1|pshufd xmm0, xmm0, 4eh|mulpd xmm0, xmm1", pd, zd)


def shape_cases():
    """a few instructions together whose reading went wrong or was refused once"""
    case("bsf r16,r16", "or cx, 100h|bsf ax, cx")
    case("bsr r16,r16", "or cx, 100h|bsr ax, cx")
    case("jcxz", "and ecx, 10003h|mov dword ptr [edx+40], 0|jcxz skip|mov dword ptr [edx+40], 1|skip:")
    case("al written between fnstsw and test ah", "fld dword ptr [edx]|fcomp dword ptr [edx+4]|fnstsw ax|mov al, byte ptr [edx+8]|"
         "test ah, 1|mov dword ptr [edx+40], 0|jne skip|mov dword ptr [edx+40], 1|skip:|and eax, 0ffh")
    case("flags kept across a 64-bit copy", "mov eax, [edx+8]|mov ecx, [edx+12]|cmp dword ptr [edx], 3|mov [edx+40], eax|"
         "mov [edx+44], ecx|jl skip|mov dword ptr [edx+48], 1|skip:")
    case("a block only a later jump reaches", "push ebx|mov ebx, eax|jmp L1|L2:|add ebx, ecx|mov [edx+40], ebx|pop ebx|ret|L1:|"
         "test ecx, ecx|jne L2|mov ebx, 5|jmp L2", out="")
    case("ebp below the saved one", "push ebx|mov ebx, [ebp+70h]|mov eax, [ebp+74h]|mov [ebp-8], eax|lea ecx, [ebp-8]|"
         "mov eax, [ecx]|mov [ebx+32], eax|pop ebx|add ebp, 68h|mov esp, ebp|pop ebp", "push ebp|lea ebp, [esp-68h]|sub esp, 80h", "")
    case("rep movsd onto itself, 8 bytes up", "push esi|push edi|lea esi, [edx+32]|lea edi, [edx+40]|mov ecx, 6|rep movsd|"
         "pop edi|pop esi", GPR + "|" + OUT, "")
    p1 = "mov edx, [esp+4]|movups xmm0, [edx]|movups xmm1, [edx+16]"
    case("movss into an unset xmm register, the low lane carried on", "movss xmm5, xmm0|subps xmm5, xmm1|movss xmm1, xmm5|addps xmm1, xmm0|"
         "movups [edx+32], xmm1", p1, "")
    case("movss into an unset xmm register in a loop", "mov ecx, 3|again:|movss xmm5, xmm0|subps xmm5, xmm1|movss xmm1, xmm5|movss dword ptr [edx+ecx*4+32], xmm1|"
         "shufps xmm0, xmm0, 39h|dec ecx|jns again", p1, "")
    case("the upper half of an unset xmm register", "movhlps xmm2, xmm0|maxps xmm2, xmm1|sqrtps xmm2, xmm2|addss xmm2, xmm1|"
         "movss dword ptr [edx+32], xmm2", p1, "")


build_cases()
shape_cases()


# ---- building, lifting, checking ------------------------------------------------------------------------------------
def source(names):
    out = ["// written by tools/liftforms.py: one naked function per instruction form"]
    for n in names:
        out.append('extern "C" __declspec(naked) void f%04d() { __asm {   // %s' % (names.index(n), n))
        out += ["    " + l for l in CASES[n]] + ["    ret", "} }"]
    return "\n".join(out) + "\n"


def build(names, d):
    """the cases as a DLL image and its corpus file. -> (image, corpus)"""
    import msvc
    src, obj, img, mp = (os.path.join(d, "forms" + x) for x in (".cpp", ".obj", ".dll", ".map"))
    with open(src, "w") as f:
        f.write(source(names))
    rc, txt = msvc.run("cl", ["/nologo", "/c", "/O2", "/TP", "/Gy", "/arch:SSE2", "/Fo" + obj, src], capture=True)
    if rc:
        sys.exit("liftforms: cl refuses the cases:\n" + "\n".join(l for l in txt.splitlines() if "error" in l)[:3000])
    rc, txt = msvc.run("link", ["/nologo", "/DLL", "/NOENTRY", "/NODEFAULTLIB", "/OPT:NOREF", "/OPT:NOICF", "/SAFESEH:NO", "/MAP:" + mp,
                                "/OUT:" + img, obj], capture=True)
    if rc:
        sys.exit("liftforms: link fails:\n" + txt[:2000])
    at = {}
    for l in open(mp, errors="replace"):
        m = re.match(r"\s*\d{4}:[0-9a-f]{8}\s+_f(\d{4})\s+([0-9a-f]{8})\s", l)
        if m:
            at[int(m.group(2), 16)] = int(m.group(1))
    import corpus
    im = corpus.Image(img)
    vas = sorted(at)
    end = im.hi if not vas else vas[-1] + 0x100
    path = os.path.join(d, "forms.jsonl")
    with open(path, "w") as f:
        f.write(json.dumps({"corpus": "forms", "image": img, "arch": "x86", "c2": "15.00", "flags": "/O2 /TP"}) + "\n")
        for va, nx in zip(vas, vas[1:] + [end]):
            b = bytes(im.bytes_at(va, nx - va)).rstrip(b"\x00\xcc\x90")
            f.write(json.dumps({"va": "%08x" % va, "size": len(b), "status": "matched", "mask": corpus.pack(im.mask(va, len(b))),
                                "fixups": [], "sym": names[at[va]]}) + "\n")
    return img, path


def check_python():
    """a Python with unicorn, for ilcheck.py"""
    for p in (os.environ.get("LIFTCHECK_PYTHON"), sys.executable):
        if p and subprocess.run([p, "-c", "import unicorn, pefile"], capture_output=True).returncode == 0:
            return p
    return None


def run(names, jobs, d):
    """-> {case: ilcheck's result, with the lifted `il` and `ins`}"""
    py = check_python()
    if not py:
        sys.exit("liftforms: no Python with unicorn: `uv sync --extra liftcheck`, or set LIFTCHECK_PYTHON")
    img, corp = build(names, d)
    rows = [json.loads(l) for l in open(corp)][1:]
    name = {r["va"]: r["sym"] for r in rows}
    vas, ex, res = (os.path.join(d, x) for x in ("vas.txt", "export.jsonl", "result.jsonl"))
    open(vas, "w").write("\n".join(name))
    subprocess.run([sys.executable, os.path.join(HERE, "ilexport.py"), vas, ex, str(jobs)], check=True,
                   env=dict(os.environ, CORPUS=corp, EXPORT_TEMP="1"))
    subprocess.run([py, os.path.join(HERE, "ilcheck.py"), ex, res, str(jobs)], check=True, stdout=subprocess.DEVNULL,
                   env=dict(os.environ, ILCHECK_IMAGE=img))
    out = {}
    for f in (ex, res):
        for l in open(f):
            r = json.loads(l)
            out.setdefault(name[r["va"]], {}).update(r)
    return out


# ---- c2's instruction table -------------------------------------------------------------------------------------------
# Why a name of the table has no case. The table is also the inline assembler's, so most of it is never generated.
LEFT_OUT = [
    ("control flow and the frame: every lifted function has them; no single-instruction case",
     "int ret call jmp push pop leave nop npad retf enter"),
    ("inline assembly only: no intrinsic in any cl from 13.00 to 17.00",
     "arpl bound esc les lar lgdt sgdt lldt lmsw ltr sldt smsw str verr verw aaa aad aam aas clc cld cmc daa das lds iret into "
     "popa pusha stc std wait lss lfs lgs invd clts xlat loop loopnz loopz rep repnz repz"),
    ("__writeeflags / __readeflags are the 32-bit forms, covered as pushfd and popfd", "popf pushf"),
    ("inline assembly only: rep lods", "rep_lods"),
    ("inline assembly only: x87 instructions no C++ makes",
     "fldenv frstor fsave fstenv fnsave fnstenv fninit fnclex fndisi fneni fclex fdecstp fdisi feni fincstp finit ffree "
     "ffreep fnop fsetpm fxam fxtract fbld fbstp fcmovu fcmovnu cmovo cmovno cmovp cmovnp seto setno"),
    ("the x87 control word: handled with the conversion around it (find_ftol), not alone",
     "fldcw fstcw fnstcw fstsw fwait"),
    ("NOT DONE: 3DNow! (its intrinsics)",
     "femms prefetchw prefetch pavgusb pf2id pfacc pfadd pfcmpeq pfcmpge pfcmpgt pfmax pfmin pfmul pfrcp pfrcpit1 pfrcpit2 "
     "pfrsqit1 pfrsqrt pfsub pfsubr pi2fd pmulhrw pf2iw pi2fw pswapd pfpnacc pfnacc"),
    ("NOT DONE: SSE3 and SSSE3 (their intrinsics)",
     "addsubps addsubpd haddps haddpd hsubps hsubpd fisttp lddqu movddup movshdup movsldup phaddw phaddd phaddsw phsubw "
     "phsubd phsubsw pmaddubsw pmulhrsw pshufb psignb psignw psignd palignr pabsb pabsw pabsd"),
]
PSEUDO = re.compile(r"^(_.*|LD[A-Z0-9]+|wbassign|cmov16|cmov|fcmov)$")      # groups whose members the table lists too, and c2's own


def table(path):
    """The instruction names c2.dll holds: the array of string pointers that starts at "_first" and ends at "_last"."""
    import pefile
    pe = pefile.PE(path, fast_load=True)
    base, img = pe.OPTIONAL_HEADER.ImageBase, pe.get_memory_mapped_image()
    for m in re.finditer(rb"\0_first\0", img):
        at = img.find(struct.pack("<I", base + m.start() + 1))
        out = []
        while at >= 0 and len(out) < 4096:
            q = struct.unpack_from("<I", img, at + 4 * len(out))[0] - base
            if not 0 <= q < len(img):
                break
            out.append(img[q:img.index(b"\0", q)].decode("latin-1"))
            if out[-1] == "_last":
                return out
    sys.exit("liftforms: %s has no instruction table" % path)


def listing(path):
    names = sorted(set(table(path)) - {"_first", "_last", "_lastp1"})
    done = set()
    for body in CASES.values():
        for i in body:
            w = i.split()
            done.update(w[:2] if w[0] in ("rep", "repe", "repne", "lock") else w[:1])
            if w[0] in ("rep", "repe", "repne"):
                done.add("%s %s" % (w[0], w[1][:-1]))
            for x in w[:2]:                              # the table has cmps, not cmpsb
                done.update([x[:-1]] if x[:4] in ("cmps", "scas", "movs", "stos", "lods") and len(x) == 5 else [])
    done.update(x.split()[0] for x in SYSTEM)                # (some are written as their bytes)
    done.update({"ins", "outs"})                             # the table's name; the cases have insb ..
    why = {n: w for w, ns in LEFT_OUT for n in ns.split()}
    why.update({k.replace("_", " "): w for k, w in why.items() if k.startswith("rep_")})
    groups = collections.OrderedDict((k, []) for k in ["covered", "MISSING"] + [w for w, _ in LEFT_OUT] + ["not an instruction"])
    for n in names:
        groups["covered" if n in done else why[n] if n in why else "not an instruction" if PSEUDO.match(n) else
               "MISSING"].append(n)
    model = sorted({n.split(" (")[0] if n.startswith("mov ") else n.split()[0 if n[:3] != "rep" else 1] for n in SYSTEM} - {"push"})
    print("of these, not run by the emulator (sysins.py's model answers in their place, and the C++'s own instruction is "
          "decoded and compared):\n      " + " ".join(model))
    for g, ns in groups.items():
        if ns or g == "MISSING":
            print("%4d  %s" % (len(ns), g))
            print("\n".join("      " + " ".join(ns[q:q + 14]) for q in range(0, len(ns), 14)))
    return 1 if groups["MISSING"] else 0


# ---- the way back: IL -> C++ -> cl -> run ----------------------------------------------------------------------------
_IMG = [None]


def _unit(job):
    """(worker) one case's C++ from the lifter. -> (name, text or None, why not)"""
    img, row = job
    import corpus, il2c_lift, w8_emit
    if _IMG[0] is None:
        import ilexport
        _IMG[0] = w8_emit.Image(img)
        ilexport.own_sweep(_IMG[0])
    try:
        t, _ = il2c_lift.unit(_IMG[0], int(row["va"], 16), row["size"], corpus.unpack(row["mask"]), flags="/O2 /TP")
        return row["sym"], t, None
    except Exception as e:
        return row["sym"], None, "%s: %s" % (type(e).__name__, str(e)[:100])


def _compile(job):
    """(worker) a batch of units in one cl process. -> {source file's stem: its first error}"""
    import msvc
    d, files, *flags = job
    fo = d + os.sep if os.name == "nt" else "Z:" + d.replace("/", "\\") + "\\"      # (msvc.convert drops a final slash)
    rc, txt = msvc.run("cl", ["/nologo", "/c", "/O2", "/TP", "/Gy", "/GS-", "/arch:SSE2"] + flags + ["/Fo" + fo] + files, capture=True)
    bad = {}
    for l in txt.splitlines():
        m = re.search(r"(u\d{4})\.cpp.*?(?:fatal )?error (C\d+: .*)", l)
        if m:
            bad.setdefault(m.group(1), m.group(2))
    if rc and not bad:
        raise RuntimeError("cl fails on a whole batch:\n" + txt[-1500:])
    return bad


def cpp(names, jobs, d, script=None, link=None):
    """The cases through the whole lifter: C++ of each, compiled, and run beside the original instructions. -> {case:
    (verdict, why)}: right / wrong / refused (no C++) / cl error. For a sibling with cases of its own (liftx87.py):
    script runs side_by_side with them; link(d, objs, a function that links) gives more linker arguments."""
    import msvc
    from concurrent.futures import ProcessPoolExecutor
    py = check_python()
    if not py:
        sys.exit("liftforms: no Python with unicorn: `uv sync --extra liftcheck`, or set LIFTCHECK_PYTHON")
    img, corp = build(names, d)
    rows = [json.loads(l) for l in open(corp)][1:]
    os.environ.setdefault("C2_BUILD", "14.00")
    out, files, at = {}, [], {}
    with ProcessPoolExecutor(jobs) as ex:
        for n, (sym, text, err) in enumerate(ex.map(_unit, [(img, r) for r in rows], chunksize=16)):
            if text is None:
                out[sym] = ("refused", err)
                continue
            stem = "u%04d" % n
            path = os.path.join(d, stem + ".cpp")
            open(path, "w").write(text)
            files.append(path)
            at[stem] = (sym, rows[n]["va"])
        for bad in ex.map(_compile, [(d, files[q:q + 60]) for q in range(0, len(files), 60)]):
            for stem, e in bad.items():
                out[at[stem][0]] = ("cl error", e)
    objs = [f[:-4] + ".obj" for f in files if os.path.exists(f[:-4] + ".obj")]
    dll, mp, rsp = (os.path.join(d, "back" + x) for x in (".dll", ".map", ".rsp"))
    lib = os.path.join(d, "back.lib")
    with open(rsp, "w") as f:
        f.write("\n".join('"Z:%s"' % o.replace("/", "\\") if os.name != "nt" else '"%s"' % o for o in objs))
    def linked(more):
        return msvc.run("link", ["/nologo", "/DLL", "/NOENTRY", "/FORCE:UNRESOLVED", "/OPT:NOREF", "/OPT:NOICF", "/SAFESEH:NO",
                                 "/IMPLIB:" + lib, "/MAP:" + mp, "/OUT:" + dll, "@" + rsp] + list(more), capture=True)[1]
    txt = linked(link(d, objs, linked) if link else [])
    if not os.path.exists(dll):
        sys.exit("liftforms: linking the recompiled cases fails:\n" + txt[-2000:])
    va = {}
    for l in open(mp, errors="replace"):
        m = re.search(r"FUN_([0-9a-f]{8})\S*\s+([0-9a-f]{8})\s", l)
        if m:
            va.setdefault(m.group(1), int(m.group(2), 16))
    todo = [(sym, int(v, 16), va[v], any("esi, [esp+12]" in x for x in CASES[sym]))
            for sym, v in at.values() if sym not in out and v in va]
    lost = {sym for sym, v in at.values() if sym not in out and v not in va}
    out.update({x: ("cl error", "no function of its name in the object") for x in lost})
    tf, rf = os.path.join(d, "runs.json"), os.path.join(d, "ran.json")
    json.dump(todo, open(tf, "w"))
    subprocess.run([py, script or os.path.abspath(__file__), "_run", tf, "--keep", rf, "--image", img, "--back", dll], check=True)
    out.update({k: tuple(v) for k, v in json.load(open(rf)).items()})
    return out


PLAIN = None                                      # (liftx87.py) cases to run on ordinary floats alone
FLOATS = re.compile(r"\bf[a-z]|xmm|[sp][sd]\b")


NAN = re.compile(r"f?u?com|ftst")                  # the compares: a NaN is one of the answers


def side_by_side(img, back, todo):
    """(needs unicorn) the original case and its recompiled C++ on the same made-up arguments: the memory both leave must
    be the same, floats up to rounding. -> {case: (verdict, why)}"""
    import math, random
    import pefile
    from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UcError
    from unicorn.x86_const import (UC_X86_REG_ESP, UC_X86_REG_EFLAGS, UC_X86_REG_FPCW, UC_X86_REG_FPTAG, UC_X86_REG_FPSW,
                                   UC_X86_REG_MXCSR, UC_X86_REG_EAX, UC_X86_REG_ECX, UC_X86_REG_EDX, UC_X86_REG_EIP, UC_X86_REG_XMM0, UC_X86_REG_FP0)
    def machine(path):
        pe = pefile.PE(path, fast_load=True)
        uc, base = Uc(UC_ARCH_X86, UC_MODE_32), pe.OPTIONAL_HEADER.ImageBase
        uc.mem_map(base, (pe.OPTIONAL_HEADER.SizeOfImage + 0xFFF) & ~0xFFF)
        for x in pe.sections:
            uc.mem_write(base + x.VirtualAddress, x.get_data()[:max(x.Misc_VirtualSize, 1)])
        for a in (0x20000000, 0x30000000, 0x40000000):          # the stack, the data, where the return goes
            uc.mem_map(a, 0x2000)
        return uc
    A, B = machine(img), machine(back)
    DATA, STK, RET = 0x30000800, 0x20001800, 0x40000000

    import sysins
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
    import unicorn.x86_const as ux
    md, known = Cs(CS_ARCH_X86, CS_MODE_32), {}
    md.detail = True
    GP = {r: getattr(ux, "UC_X86_REG_" + r.upper()) for r in ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp")}

    def system(uc, va, model):
        """run the function at va, sysins.Model doing the instructions it knows"""
        at = []

        def code(uc_, a, size, _):
            if (uc, a) not in known:
                i = next(md.disasm(bytes(uc.mem_read(a, 16)), a, 1), None)
                known[(uc, a)] = i and (sysins.decode(i, i.reg_name), i.size)
            if known[(uc, a)] and known[(uc, a)][0]:
                at.append(a)
                uc.emu_stop()
        h = uc.hook_add(ux.UC_HOOK_CODE if hasattr(ux, "UC_HOOK_CODE") else 4, code)
        try:
            while va != RET:
                del at[:]
                uc.emu_start(va, RET, count=20000)
                va = uc.reg_read(UC_X86_REG_EIP)
                if at:
                    d, size = known[(uc, at[0])]
                    va = at[0] + size
                    sysins.execute(d, model, lambda r: uc.reg_read(GP[r]), lambda r, v: uc.reg_write(GP[r], v),
                                   lambda a, n: bytes(uc.mem_read(a, n)), lambda a, b: uc.mem_write(a, b))
                    uc.reg_write(UC_X86_REG_EIP, va)
                elif va != RET:
                    raise UcError(0)
        finally:
            uc.hook_del(h)

    def subleaf(va):
        """does the original's cpuid take a subleaf: does its code set ecx for it?"""
        import calleefacts
        ins = []
        for i in md.disasm(bytes(A.mem_read(va, 256)), va):
            ins.append(i)
            if i.mnemonic == "ret":
                break
        return any(i.mnemonic == "cpuid" and calleefacts.only_for(ins, i, "ecx", md.reg_name) for i in ins)

    def go(uc, va, args, mem, ret, model=None):
        uc.mem_write(DATA - 0x100, mem)
        uc.mem_write(STK, struct.pack("<I3I", RET, *args))
        for r, v in ((UC_X86_REG_ESP, STK), (UC_X86_REG_EFLAGS, 0x202), (UC_X86_REG_FPCW, 0x27F), (UC_X86_REG_FPTAG, 0xFFFF),
                     (UC_X86_REG_FPSW, 0), (UC_X86_REG_MXCSR, 0x1F80), (UC_X86_REG_EAX, 0x5A5A5A5A),
                     (UC_X86_REG_ECX, 0x6B6B6B6B), (UC_X86_REG_EDX, 0x7C7C7C7C)):
            uc.reg_write(r, v)
        if model:
            system(uc, va, model)
        else:
            uc.emu_start(va, RET, count=20000)
        if uc.reg_read(UC_X86_REG_EIP) != RET:                   # (a division by zero can end a run without an error)
            raise UcError(0)
        out = bytes(uc.mem_read(DATA - 0x100, 0x300))            # and the vector it returns
        return out + (uc.reg_read(UC_X86_REG_XMM0).to_bytes(16, "little") if ret == "xmm0" else
                      uc.reg_read(UC_X86_REG_FP0)[0].to_bytes(8, "little") if ret == "mm0" else b"")

    def same(x, y):
        if x == y:
            return True
        for o in range(0, len(x), 4):                           # a float or a double a rounding apart
            if x[o:o + 4] == y[o:o + 4]:
                continue
            ok = False
            for c, n, q in (("<f", 4, o), ("<d", 8, o & ~7)):
                u, v = struct.unpack_from(c, x, q)[0], struct.unpack_from(c, y, q)[0]
                ok |= u != u and v != v or u == v or math.isfinite(u) and math.isfinite(v) and \
                    1e-30 < abs(u) and abs(u - v) <= 1e-3 * abs(u)
            if not ok:
                return False
        return True
    ints = (0, 1, 2, 5, 31, 0x7F, 0x80, 0xFF, 0x100, 0x7FFF, 0x8000, 0xFFFF, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0xFFFFFF80)
    out = {}
    for name, va, vb, two in todo:
        v = ("right", "")
        ret = name.split(" in ")[-1] if name.startswith("return ") else None
        for seed in range(24):
            rn = random.Random(seed)
            word = lambda: rn.choice(ints) if rn.random() < 0.6 else rn.getrandbits(32)
            mem = bytearray(struct.pack("<192I", *(word() for _ in range(192))))
            # what a float instruction makes of an integer's bits (a value past 2^63 in fsin, a denormal) is not asked
            kind = ("int", "double", "float")[1 + seed % 2 if FLOATS.search(" ; ".join(CASES[name])) else seed % 3]
            if PLAIN and PLAIN.search(name):
                kind = "float"
            fl = lambda: math.nan if NAN.search(name) and rn.random() < 0.15 else rn.choice((0.0, 1.0, -1.0, 0.5, 2.5, -3.25, 0.75, rn.uniform(-9, 9), rn.uniform(0, 1)))
            if kind != "int":
                for q in range(0, 64, 8 if kind == "double" else 4):
                    struct.pack_into("<d" if kind == "double" else "<f", mem, 0x100 + q, fl())
                if seed % 2:
                    struct.pack_into("<i", mem, 0x110, rn.randint(-50, 50))
            args = (DATA, DATA + 0x80 if two else word(), word())
            try:
                ma, mb = (sysins.Model(seed), sysins.Model(seed)) if name in SYSTEM else (None, None)
                want = go(A, va, args, bytes(mem), ret, ma)
            except UcError:
                continue                                         # (a division that overflows)
            try:
                got = go(B, vb, args, bytes(mem), ret, mb)
            except UcError as e:
                v = ("wrong", "the C++ fails: %s" % e)
                break
            if ma and seed == 0:
                leaf = subleaf(va)
            if ma and [x[0::2] if x[0] == "cpuid" and not leaf else x for x in ma.log] != [
                    x[0::2] if x[0] == "cpuid" and not leaf else x for x in mb.log]:
                v = ("wrong", "it does %s, the C++ %s" % (ma.log, mb.log))
                break
            if not same(want, got):
                k = next(q for q in range(0, len(want), 4) if want[q:q + 4] != got[q:q + 4])
                v = ("wrong", "at p%+d: %s, the C++ %s (a=%x b=%x, seed %d)" % (
                    k - 0x100, want[k:k + 4][::-1].hex(), got[k:k + 4][::-1].hex(), args[1], args[2], seed))
                break
        out[name] = v
    return out


KNOWN = {}                                 # a form that does not pass yet -> (why, what it fails with), as liftcalls.KNOWN


def known(k, v, m):
    if k not in KNOWN:
        return v, m
    if v in ("right", "agrees") and not m:
        return "passes", "is in KNOWN: take it out"
    return ("known", KNOWN[k][0]) if re.match(KNOWN[k][1], "%s: %s" % (v, m), re.S) else (v, m + " (known to fail, but with %s)" % KNOWN[k][1])


def why(r):
    v = r["verdict"]
    m = r.get("refused") or r.get("error") or r.get("msg") or "; ".join(r.get("nj") or ())
    if v == "agrees" and r["ins_run"] < r["nins"]:
        return "agrees", "only %d of %d instructions ran" % (r["ins_run"], r["nins"])
    if v == "agrees" and r.get("fpbr"):
        return "agrees", "%d float branches not judged (operands a rounding apart)" % r["fpbr"]
    return v, re.sub(r"\b1000[0-9a-f]{4}\b", "X", m or "")


# ---- c2's own list --------------------------------------------------------------------------------------------------
def table(path):
    """the instruction names of c2.dll's mnemonic table, in its order (from _first to _last)"""
    d = open(path, "rb").read()
    import pefile
    pe = pefile.PE(path, fast_load=True)
    base = pe.OPTIONAL_HEADER.ImageBase

    def s(o):
        a = struct.unpack_from("<I", d, o)[0]
        try:
            q = pe.get_offset_from_rva(a - base)
            t = d[q:d.index(b"\0", q, q + 40)]
            return t.decode("ascii") if t and t.isascii() else None
        except Exception:
            return None
    k = pe.get_rva_from_offset(d.index(b"\0_first\0") + 1) + base
    for m in re.finditer(re.escape(struct.pack("<I", k)), d):
        out, o = [], m.start()
        while s(o):
            out.append(s(o))
            if out[-1] == "_last":
                return out
            o += 4
    return []


def main():
    ap = argparse.ArgumentParser(usage=__doc__, add_help=True)
    ap.add_argument("cmd", choices=("run", "show", "list", "_run"))
    ap.add_argument("--cpp", action="store_true")
    ap.add_argument("--image")
    ap.add_argument("--back")
    ap.add_argument("name", nargs="?")
    ap.add_argument("--only")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--keep")
    ap.add_argument("--c2dll", default=os.path.join(ROOT, "work", "toolchain", "vs2005", "VC", "Bin", "c2.dll"))
    a = ap.parse_args()
    if a.cmd == "list":
        return listing(a.c2dll)
    if a.cmd == "_run":
        json.dump(side_by_side(a.image, a.back, json.load(open(a.name))), open(a.keep, "w"))
        return 0
    names = [n for n in CASES if (n == a.name if a.cmd == "show" else not a.only or re.search(a.only, n))]
    if not names:
        sys.exit("liftforms: no such case")
    with tempfile.TemporaryDirectory(prefix="liftforms-") as t:
        d = a.keep or t
        os.makedirs(d, exist_ok=True)
        if a.cpp:
            C = {k: known(k, *v) for k, v in cpp(names, a.jobs, d).items()}
            n = collections.Counter(C[k][0] for k in names)
            for k in names:
                if a.all or C[k][0] != "right":
                    print("%-9s %-46s %s" % (C[k][0], k, C[k][1][:110]))
            print("%d forms through C++ and back: %s" % (len(names), ", ".join("%d %s" % (c, k) for k, c in n.most_common())))
            return 0 if n["right"] + n["known"] == len(names) else 1
        R = run(names, a.jobs, d)
    if a.cmd == "show":
        r = R[names[0]]
        print("\n".join("  " + l for l in CASES[names[0]]), *(r.get("il") or []), "%s  %s" % why(r), sep="\n")
        return 0
    n = collections.Counter()
    for k in names:
        v, m = known(k, *why(R[k]))
        ok = v == "agrees" and not m
        n["right" if ok else v if v != "agrees" else "not all judged" if "not judged" in m else "not all run"] += 1
        if a.all or not ok:
            print("%-11s %-46s %s" % (v, k, m[:110]))
    print("%d forms: %s" % (len(names), ", ".join("%d %s" % (c, k) for k, c in n.most_common())))
    return 0 if n["right"] + n["known"] == len(names) else 1


if __name__ == "__main__":
    sys.exit(main())
