#!/usr/bin/env python3
"""lift2il64: retail x64 machine code (MSVC, written against cl 17.00 / VS2012) -> c2-style IL -> C++ (il2c's
emitter) -> x64check (compile and compare with the executable).

The x64 front end of lift2il (docs/c2/lift2il.md); lift2il.py decodes 32-bit x86 only.

usage: lift2il64.py il VA --binary EXE [--size N]       print the lifted IL of one function
       lift2il64.py unit VA --binary EXE [--size N]     print the C++ unit
       lift2il64.py check VA --binary EXE [--flags F]   lift, emit, compile with C2_CL64 and compare (x64check.py)
       lift2il64.py bench --binary EXE [--sample N] [--max-size B] [--min-size B] [--seed S] [--jobs J] [--json OUT]
                                                       the same on a random sample of the function index

EXE can also come from LIFT64_BINARY. Function sizes come from --index FILE (LIFT64_INDEX; JSON
{"functions": [{"address": "0x...", "size": N, "flags": [["/O1", ...], ...]}]}, "flags" optional: the flag sets to
try for that function), else from the executable's .pdata (functions with unwind data; leaf functions without it need
--size or an index). --flags is one set, comma-separated; several sets are separated by ';' (default /O2,/GS-).

What differs from x86 (the IL dialect is the same: lift2il's tokens, so il2c's Emitter writes the body):
  - registers: the 16 64-bit GPRs, one web per value (a 32-bit write zero-extends: a full write); sizes give the
    token types (8 -> 1008, 4 -> 2004 (zero-extending), 2 -> 2002, 1 -> 2001);
  - arguments: positions 0..3 in rcx / rdx / r8 / r9 or xmm0..3, then stack slots [rsp+0x28+8k] at entry
    (`_aK`); a home slot [rsp+8+8k] at entry is argument k's memory;
  - a call's arity: the highest position whose register (or outgoing slot [rsp+0x20+8j]) the code writes for
    it; calls clobber rax rcx rdx r8-r11 xmm0-5; one calling convention;
  - frame: pushes of callee-saved registers, `sub rsp, N`, saves into the home area (`mov [rsp+8], rbx`) and
    their restores leave no tuples;
  - rip-relative operands are globals by address (`g_<va>`), which x64check resolves to the original address.
"""
import argparse, collections, json, os, random, re, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import c2build
_C2_BUILD = os.environ.get("C2_BUILD")

import capstone
from capstone import x86 as X

TEMP_HI = 900000          # OPARG / compare temporaries past t999 (Lifter.temp)


def is_temp(n):
    """An OPARG / compare temporary's name (not a variable): t1..t999 and t900001.."""
    k = int(n[1:])
    return k < 1000 or k > TEMP_HI


GPR = ("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
       "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")
XMM = tuple("xmm%d" % n for n in range(16))
ARGR = ("rcx", "rdx", "r8", "r9")
ARGX = ("xmm0", "xmm1", "xmm2", "xmm3")
CLOBBER = {"rax", "rcx", "rdx", "r8", "r9", "r10", "r11"} | {"xmm%d" % n for n in range(6)}
CALLEE_SAVED = {"rbx", "rbp", "rdi", "rsi", "r12", "r13", "r14", "r15"} | {"xmm%d" % n for n in range(6, 16)}
CANON = {r: r for r in GPR + XMM}
for _a, _b in (("eax", "rax"), ("ecx", "rcx"), ("edx", "rdx"), ("ebx", "rbx"), ("esp", "rsp"), ("ebp", "rbp"),
               ("esi", "rsi"), ("edi", "rdi"), ("ax", "rax"), ("cx", "rcx"), ("dx", "rdx"), ("bx", "rbx"),
               ("sp", "rsp"), ("bp", "rbp"), ("si", "rsi"), ("di", "rdi"), ("al", "rax"), ("cl", "rcx"),
               ("dl", "rdx"), ("bl", "rbx"), ("ah", "rax"), ("ch", "rcx"), ("dh", "rdx"), ("bh", "rbx"),
               ("spl", "rsp"), ("bpl", "rbp"), ("sil", "rsi"), ("dil", "rdi")):
    CANON[_a] = _b
for _k in range(8, 16):
    for _s in ("d", "w", "b"):
        CANON["r%d%s" % (_k, _s)] = "r%d" % _k
CCOF = {"je": "e", "jne": "ne", "jl": "l", "jle": "le", "jg": "g", "jge": "ge",
        "jb": "b", "jbe": "be", "ja": "a", "jae": "ae", "js": "l", "jns": "ge"}
ARITH = {"add": "add", "sub": "sub", "and": "and", "or": "or", "xor": "xor", "shl": "shl", "sal": "shl",
         "shr": "shr", "sar": "sar"}
RTY = {1: "2001", 2: "2002", 4: "2004", 8: "1008"}          # register operands
MTY = {1: "2001", 2: "2002", 4: "1004", 8: "1008"}          # memory operands
SSE_OPS = {"addss": ("add", "e004"), "subss": ("sub", "e004"), "mulss": ("OPMUL", "e004"), "divss": ("OPDIV", "e004"),
           "addsd": ("add", "e008"), "subsd": ("sub", "e008"), "mulsd": ("OPMUL", "e008"), "divsd": ("OPDIV", "e008")}
SSE_MOVES = {"movss": "e004", "movsd": "e008", "movaps": "e004", "movapd": "e008", "movups": "e004"}
SSE_CMP = ("comiss", "ucomiss", "comisd", "ucomisd")
# a comiss / ucomiss sets CF / ZF like an unsigned compare
FCC = {"jb": "l", "jbe": "le", "ja": "g", "jae": "ge", "je": "e", "jne": "ne"}

BINARY = os.environ.get("LIFT64_BINARY")
INDEX = os.environ.get("LIFT64_INDEX")
DEFAULT_FLAGS = [["/O2", "/GS-"]]

# packed SSE: mnemonic -> (intrinsic, form, kind read, kind written); kinds: f = __m128, i = __m128i.
# forms: bin d = f(d, s); bini d = f(d, s, imm); un d = f(s); uni d = f(s, imm); shi d = f(d, imm)
VT = {"f": "a016", "i": "b016", "d": "c016"}
CASTN = {("i", "f"): "_mm_castsi128_ps", ("f", "i"): "_mm_castps_si128", ("f", "d"): "_mm_castps_pd",
         ("d", "f"): "_mm_castpd_ps", ("i", "d"): "_mm_castsi128_pd", ("d", "i"): "_mm_castpd_si128"}  # (from, to)
SETZERO = {"f": "_mm_setzero_ps", "i": "_mm_setzero_si128", "d": "_mm_setzero_pd"}
PACKED = {}
for _m, _f in (("mulps", "mul"), ("addps", "add"), ("subps", "sub"), ("divps", "div"), ("minps", "min"),
               ("maxps", "max"), ("andps", "and"), ("andnps", "andnot"), ("orps", "or"), ("xorps", "xor"),
               ("unpcklps", "unpacklo"), ("unpckhps", "unpackhi"), ("cmpeqps", "cmpeq"), ("cmpltps", "cmplt"),
               ("cmpleps", "cmple"), ("cmpneqps", "cmpneq"), ("cmpnltps", "cmpnlt"), ("cmpnleps", "cmpnle"),
               ("cmpordps", "cmpord"), ("cmpunordps", "cmpunord")):
    PACKED[_m] = ("_mm_%s_ps" % _f, "bin", "f", "f")
PACKED["movhlps"] = ("_mm_movehl_ps", "bin", "f", "f")
PACKED["movlhps"] = ("_mm_movelh_ps", "bin", "f", "f")
PACKED["shufps"] = ("_mm_shuffle_ps", "bini", "f", "f")
for _m, _f in (("sqrtps", "sqrt"), ("rsqrtps", "rsqrt"), ("rcpps", "rcp")):
    PACKED[_m] = ("_mm_%s_ps" % _f, "un", "f", "f")
PACKED["cvtdq2ps"] = ("_mm_cvtepi32_ps", "un", "i", "f")
PACKED["cvttps2dq"] = ("_mm_cvttps_epi32", "un", "f", "i")
PACKED["cvtps2dq"] = ("_mm_cvtps_epi32", "un", "f", "i")
for _m, _f in (("pand", "and_si128"), ("por", "or_si128"), ("pxor", "xor_si128"), ("pandn", "andnot_si128"),
               ("paddd", "add_epi32"), ("psubd", "sub_epi32"), ("paddw", "add_epi16"), ("psubw", "sub_epi16"),
               ("paddb", "add_epi8"), ("psubb", "sub_epi8"), ("paddq", "add_epi64"), ("psubq", "sub_epi64"),
               ("pcmpeqd", "cmpeq_epi32"), ("pcmpgtd", "cmpgt_epi32"), ("pcmpeqw", "cmpeq_epi16"),
               ("pcmpeqb", "cmpeq_epi8"), ("punpcklwd", "unpacklo_epi16"), ("punpckhwd", "unpackhi_epi16"),
               ("punpckldq", "unpacklo_epi32"), ("punpckhdq", "unpackhi_epi32"), ("punpcklbw", "unpacklo_epi8"),
               ("punpckhbw", "unpackhi_epi8"), ("punpcklqdq", "unpacklo_epi64"), ("punpckhqdq", "unpackhi_epi64"),
               ("packssdw", "packs_epi32"), ("packsswb", "packs_epi16"), ("packuswb", "packus_epi16"),
               ("pmullw", "mullo_epi16"), ("psadbw", "sad_epu8")):
    PACKED[_m] = ("_mm_" + _f, "bin", "i", "i")
for _m, _f in (("mulpd", "mul"), ("addpd", "add"), ("subpd", "sub"), ("divpd", "div"), ("minpd", "min"),
               ("maxpd", "max"), ("andpd", "and"), ("andnpd", "andnot"), ("orpd", "or"), ("xorpd", "xor"),
               ("unpcklpd", "unpacklo"), ("unpckhpd", "unpackhi")):
    PACKED[_m] = ("_mm_%s_pd" % _f, "bin", "d", "d")
for _m, _f in (("cmpeqpd", "cmpeq"), ("cmpltpd", "cmplt"), ("cmplepd", "cmple"), ("cmpneqpd", "cmpneq"),
               ("cmpnltpd", "cmpnlt"), ("cmpnlepd", "cmpnle"), ("cmpordpd", "cmpord"), ("cmpunordpd", "cmpunord")):
    PACKED[_m] = ("_mm_%s_pd" % _f, "bin", "d", "d")
SD_ON_VEC = {"addsd": "_mm_add_sd", "subsd": "_mm_sub_sd", "mulsd": "_mm_mul_sd", "divsd": "_mm_div_sd",
             "minsd": "_mm_min_sd", "maxsd": "_mm_max_sd"}
PACKED["shufpd"] = ("_mm_shuffle_pd", "bini", "d", "d")
PACKED["pshufb"] = ("_mm_shuffle_epi8", "bin", "i", "i")
PD_LOGIC = ("andpd", "andnpd", "orpd", "xorpd")      # also cl's scalar double fabs / negate: kind from other uses
PACKED["pshufd"] = ("_mm_shuffle_epi32", "uni", "i", "i")
PACKED["pshuflw"] = ("_mm_shufflelo_epi16", "uni", "i", "i")
PACKED["pshufhw"] = ("_mm_shufflehi_epi16", "uni", "i", "i")
for _m, _f in (("pslld", "slli_epi32"), ("psrld", "srli_epi32"), ("psrad", "srai_epi32"), ("psllq", "slli_epi64"),
               ("psrlq", "srli_epi64"), ("psllw", "slli_epi16"), ("psrlw", "srli_epi16"), ("psraw", "srai_epi16"),
               ("pslldq", "slli_si128"), ("psrldq", "srli_si128")):
    PACKED[_m] = ("_mm_" + _f, "shi", "i", "i")
# scalar ops on a value that is a vector elsewhere: the _ss intrinsics
SS_ON_VEC = {"addss": "_mm_add_ss", "subss": "_mm_sub_ss", "mulss": "_mm_mul_ss", "divss": "_mm_div_ss",
             "minss": "_mm_min_ss", "maxss": "_mm_max_ss"}
SCALAR_DEF = ("cvtsi2ss", "addss", "subss", "mulss", "divss", "cvtsd2ss", "minss", "maxss")
VEC_MOVES = ("movaps", "movups", "movdqa", "movdqu", "movss", "movd", "movq", "movmskps", "pinsrw", "pextrw",
             "sqrtss", "rsqrtss", "rcpss")
NEUTRAL = ("andps", "andnps", "orps", "xorps", "andpd", "xorpd", "pand", "pxor", "por")

# 128-bit / scalar AVX/AVX2/FMA3 VEX tables (tightly scoped to v* mnemonics; zero impact on non-AVX paths)
VEX_MOVES = {"vmovss": "e004", "vmovsd": "e008", "vmovaps": "e004", "vmovapd": "e008",
             "vmovups": "e004", "vmovupd": "e008", "vmovdqa": "b016", "vmovdqu": "b016"}
VEX_VEC_MOVES = ("vmovaps", "vmovups", "vmovdqa", "vmovdqu", "vmovapd", "vmovupd")
VEX_SCALAR_OPS = {"vaddss": ("add", "e004"), "vsubss": ("sub", "e004"), "vmulss": ("OPMUL", "e004"),
                  "vdivss": ("OPDIV", "e004"), "vaddsd": ("add", "e008"), "vsubsd": ("sub", "e008"),
                  "vmulsd": ("OPMUL", "e008"), "vdivsd": ("OPDIV", "e008")}
VEX_SCALAR_MINMAX = {"vminss": ("_mm_min_ss", "f", "e004"), "vmaxss": ("_mm_max_ss", "f", "e004"),
                     "vminsd": ("_mm_min_sd", "d", "e008"), "vmaxsd": ("_mm_max_sd", "d", "e008")}
VEX_CMP = ("vcomiss", "vucomiss", "vcomisd", "vucomisd")
VEX_PACKED = {"v" + _k: _v for _k, _v in PACKED.items()}
VEX_NEUTRAL = tuple("v" + _m for _m in NEUTRAL)
VEX_FMA = {}
for _op in ("fmadd", "fmsub", "fnmadd", "fnmsub"):
    for _ord, _perm in (("132", (0, 2, 1)), ("213", (0, 1, 2)), ("231", (1, 2, 0))):
        for _sfx, _kind, _sc in (("ss", "f", True), ("sd", "d", True), ("ps", "f", False), ("pd", "d", False)):
            VEX_FMA["v%s%s%s" % (_op, _ord, _sfx)] = ("_mm_%s_%s" % (_op, _sfx), _perm, _kind, _sc)



def canon(n):
    return CANON.get(n, n)


_EH = None
RETVAR = False           # the return value as its own variable (see webs); opts["retvar"] overrides
MARKS = False            # lsearch64: each statement ends in //@<address of its instruction>


class Unsupported(Exception):
    pass


# ---------------------------------------------------------------------------------------------------- the image

class Image:
    def __init__(self, path=None):
        import pefile
        path = path or BINARY
        if not path:
            raise SystemExit("lift2il64: give the executable with --binary (or LIFT64_BINARY)")
        self.pe = pefile.PE(path, fast_load=True)
        self.base = self.pe.OPTIONAL_HEADER.ImageBase
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.md.detail = True
        self.data = self.pe.__data__
        self.secs = [(self.base + s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData)
                     for s in self.pe.sections]
        self.ro_secs = [(self.base + s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData)
                        for s in self.pe.sections if not (s.Characteristics & 0x80000000)]
        self.dir64 = set()
        d = self.pe.OPTIONAL_HEADER.DATA_DIRECTORY[5]
        if d.VirtualAddress and d.Size:
            import struct
            raw = self.pe.get_data(d.VirtualAddress, d.Size)
            k = 0
            while k + 8 <= len(raw):
                page, blk = struct.unpack_from("<II", raw, k)
                if blk < 8:
                    break
                for j in range(k + 8, k + blk, 2):
                    (e,) = struct.unpack_from("<H", raw, j)
                    if e >> 12 == 10:
                        self.dir64.add(self.base + page + (e & 0xFFF))
                k += blk

    def off(self, va):
        for v, vs, p, ps in self.secs:
            if v <= va < v + min(vs, ps):
                return p + va - v
        return None

    def read(self, va, n):
        o = self.off(va)
        return bytes(self.data[o:o + n]) if o is not None else b""

    def is_ro(self, va, n):
        return any(v <= va and va + n <= v + min(vs, ps) for v, vs, _p, ps in self.ro_secs)

    def insns(self, va, size):
        return list(self.md.disasm(self.read(va, size), va))

    def tls_start(self):
        for sec in self.pe.sections:
            if sec.Name.rstrip(b"\0").startswith(b".tls"):
                return self.base + sec.VirtualAddress
        return None

    def is_code(self, va):
        s = self.pe.sections[0]
        return self.base + s.VirtualAddress <= va < self.base + s.VirtualAddress + s.Misc_VirtualSize


# --------------------------------------------------------------------------------------------------- the lifter

class Lifter:
    def __init__(self, img, va, size, opts=None):
        self.img, self.va, self.size = img, va, size
        self.opts = opts or {}
        self.md = img.md
        self.ins = img.insns(va, size)
        self.switches = {}
        if not self.ins:
            raise Unsupported("no code")
        for i in self.ins[:4]:                 # an unwind / catch funclet: rbp is the parent's frame (rdx)
            if i.mnemonic == "mov" and i.op_str == "rbp, rdx":
                raise Unsupported("funclet (rbp = the parent frame)")
        if len(self.ins) == 2 and self.ins[0].mnemonic in ("sub", "add") and self.ins[0].op_str.startswith("rcx, ") \
                and self.is_tailjmp(self.ins[1]):
            raise Unsupported("adjustor thunk (compiler-made)")
        end = self.ins[-1].address + self.ins[-1].size
        self.switches = {}
        self.find_switches()
        self.lines = []
        self.ntemp = 0
        self.args_read = {}                 # argument position -> type of its first read
        self.float_ret = None               # "e004" / "e008" when xmm0 carries the result
        self.ret_ty = None                  # "1008" / "1004" / "2001" when rax does
        self.value_ret = False
        self.calls = []                     # (index, arity, stack slots)
        self.slot_tys = {}                  # frame slot name -> the types it is read / written as
        self.hit_set = set(kept_hit_tests(self.ins)) if self.opts.get("keeptest") else set()
        if end - va < size and not self.switches:
            pass

    # ---- registers read / written
    def regs(self, i):
        if i.mnemonic == "nop":
            return set(), set()              # `nop dword ptr [rax + rax]` (padding) reads nothing: as a read of
                                             # rax it joined every value rax held across loops into one web
        r, w = i.regs_access()
        rn = {canon(self.md.reg_name(x)) for x in r}
        wn = {canon(self.md.reg_name(x)) for x in w}
        m = i.mnemonic
        if m in ("xor", "sub", "xorps", "xorpd", "pxor") and len(i.operands) == 2 and \
                i.operands[0].type == X.X86_OP_REG and i.operands[1].type == X.X86_OP_REG and \
                i.operands[0].reg == i.operands[1].reg:
            rn.discard(canon(self.md.reg_name(i.operands[0].reg)))
        if m in ("vxorps", "vxorpd", "vpxor") and len(i.operands) == 3 and \
                i.operands[1].type == X.X86_OP_REG and i.operands[2].type == X.X86_OP_REG and \
                i.operands[1].reg == i.operands[2].reg:
            rn.discard(canon(self.md.reg_name(i.operands[1].reg)))
        if m.startswith("cmov") and i.operands and i.operands[0].type == X.X86_OP_REG:
            rn.add(canon(self.md.reg_name(i.operands[0].reg)))     # the value kept when the condition fails
        if m in ("cmp", "test", "bt", "comiss", "ucomiss", "comisd", "ucomisd", "push") or m in VEX_CMP or m.startswith("j"):
            wn = set()                       # (capstone lists the first operand of test / cmp as written)
        if m in ("cmp", "test"):             # and leaves out a register operand of `test word ptr [m], dx`
            rn |= {canon(self.md.reg_name(op.reg)) for op in i.operands if op.type == X.X86_OP_REG}
        if m == "call":
            wn |= CLOBBER
        for op in i.operands:                # a partial write keeps the rest of the register
            if op.type == X.X86_OP_REG and op.access & capstone.CS_AC_WRITE:
                n = self.md.reg_name(op.reg)
                if (op.size < 4 and not n.startswith("xmm")) or (n.startswith("xmm") and m in ("movss", "movsd")
                                                                  and i.operands[1].type == X.X86_OP_REG):
                    rn.add(canon(n))
        keep = (set(GPR) - {"rsp", "rip"}) | set(XMM)
        return rn & keep, wn & keep

    def maybe_reads(self, k):
        """Registers an instruction may read as a call argument / return value: decided after the webs."""
        i = self.ins[k]
        if i.mnemonic == "call" or self.is_tailjmp(i):
            return set(ARGR) | set(ARGX)
        if self.is_ret(i):
            return {"rax", "xmm0"}
        return set()

    @staticmethod
    def is_ret(i):
        return i.mnemonic in ("ret", "repz ret", "rep ret")

    def is_tailjmp(self, i):
        if i.mnemonic != "jmp" or not i.operands:
            return False
        if i.operands[0].type == X.X86_OP_IMM:
            return not self.va <= i.operands[0].imm < self.va + self.size
        return i.address not in self.switches

    # ---- switches: `cmp r, N; ja D; lea rB, [__ImageBase]; [movzx r, byte [rB+r+BT];] mov r, [rB+r*4+T];
    #      add r, rB; jmp r`
    def find_switches(self):
        cut = None
        ins = self.ins
        for k, i in enumerate(ins):
            if i.mnemonic != "jmp" or not i.operands or i.operands[0].type != X.X86_OP_REG or k < 3:
                continue
            jr = i.operands[0].reg
            a = ins[k - 1]
            if a.mnemonic != "add" or a.operands[0].type != X.X86_OP_REG or a.operands[0].reg != jr:
                continue
            ld = ins[k - 2]
            if ld.mnemonic != "mov" or ld.operands[1].type != X.X86_OP_MEM or ld.operands[1].mem.scale != 4:
                continue
            T = self.img.base + (ld.operands[1].mem.disp & 0xFFFFFFFF)
            idx = canon(self.md.reg_name(ld.operands[1].mem.index))
            j = k - 3
            btab = None
            if ins[j].mnemonic == "movzx" and ins[j].operands[1].type == X.X86_OP_MEM:
                bm = ins[j].operands[1].mem
                btab = self.img.base + (bm.disp & 0xFFFFFFFF)
                idx = canon(self.md.reg_name(bm.index))
                j -= 1
            skip = {ins[k - 1].address, ins[k - 2].address}
            if btab is not None:
                skip.add(ins[k - 3].address)
            while j >= 0 and ins[j].mnemonic in ("lea", "movsxd", "mov") and not (
                    ins[j].mnemonic == "lea" and "rip" in ins[j].op_str):
                if ins[j].mnemonic == "lea":
                    break
                j -= 1
            if j >= 0 and ins[j].mnemonic == "lea" and "rip" in ins[j].op_str:
                skip.add(ins[j].address)
            q = next((q for q in range(k - 1, max(0, k - 10), -1) if ins[q].mnemonic == "ja"), None)
            if q is None or ins[q - 1].mnemonic != "cmp" or ins[q - 1].operands[1].type != X.X86_OP_IMM:
                continue
            n = ins[q - 1].operands[1].imm + 1
            default = ins[q].operands[0].imm
            if btab is not None:
                bvals = list(self.img.read(btab, n))
                ntab = max(bvals) + 1
                tgts_t = [self.img.base + int.from_bytes(self.img.read(T + 4 * b, 4), "little") for b in range(ntab)]
                tgts = [tgts_t[b] for b in bvals]
                lo = min(T, btab)
            else:
                tgts = [self.img.base + int.from_bytes(self.img.read(T + 4 * v, 4), "little") for v in range(n)]
                lo = T
            if any(not self.va <= t < self.va + self.size for t in tgts):
                continue
            # c1 lowers an int selector (also a promoted char/short or an enum) with a sign extension of the
            # rebased index before the table load (movsxd / cdqe), an unsigned int one without (probe compiles of
            # both; `movsxd rcx, edx` in the original): the selector's signedness is read off the dispatch
            sgn = any(ins[x].mnemonic in ("movsxd", "cdqe") for x in range(q + 1, k))
            self.switches[i.address] = dict(idx=canon(self.md.reg_name(ins[q - 1].operands[0].reg)),
                                            cases=list(enumerate(tgts)), default=default,
                                            cmp=ins[q - 1].address, ja=ins[q].address, skip=skip, signed=sgn)
            if self.va <= lo < self.va + self.size:
                cut = lo if cut is None else min(cut, lo)
        if cut is not None:
            self.ins = [i for i in self.ins if i.address < cut]

    # ---- the CFG
    def blocks(self):
        addrs = [i.address for i in self.ins]
        aset = set(addrs)
        lead = {addrs[0]}
        for k, i in enumerate(self.ins):
            if i.mnemonic.startswith("j") or self.is_ret(i):
                if k + 1 < len(self.ins):
                    lead.add(addrs[k + 1])
                op = i.operands[0] if i.operands else None
                if op is not None and op.type == X.X86_OP_IMM and self.va <= op.imm < self.va + self.size:
                    if op.imm not in aset:
                        raise Unsupported("branch into an instruction")
                    lead.add(op.imm)
        for sw in self.switches.values():
            lead.update(t for _v, t in sw["cases"])
            lead.add(sw["default"])
        starts = sorted(a for a in lead if a in aset)
        idx = {a: k for k, a in enumerate(addrs)}
        bl = []
        for n, s in enumerate(starts):
            e = idx[starts[n + 1]] if n + 1 < len(starts) else len(self.ins)
            bl.append(list(range(idx[s], e)))
        succ = collections.defaultdict(list)
        bstart = {self.ins[b[0]].address: n for n, b in enumerate(bl)}
        for n, b in enumerate(bl):
            last = self.ins[b[-1]]
            m = last.mnemonic
            tgt = last.operands[0].imm if last.operands and last.operands[0].type == X.X86_OP_IMM else None
            if self.is_ret(last):
                continue
            if last.address in self.switches:
                sw = self.switches[last.address]
                for t in sorted({t for _v, t in sw["cases"]} | {sw["default"]}):
                    succ[n].append(bstart[t])
                continue
            if m.startswith("j"):
                if tgt in bstart:
                    succ[n].append(bstart[tgt])
                if m == "jmp":
                    continue
            if n + 1 < len(bl):
                succ[n].append(n + 1)
        self.bl, self.succ, self.bstart = bl, succ, bstart

    # ---- reaching definitions; webs after the call arities are known
    def reaching(self):
        self.acc = [self.regs(i) for i in self.ins]
        n = len(self.bl)
        gen = []
        for b in self.bl:
            g = {}
            for k in b:
                for r in self.acc[k][1]:
                    g[r] = {(k, r)}
            gen.append(g)
        entry = {r: {("entry", r)} for r in GPR + XMM if r != "rsp"}
        IN = [dict() for _ in range(n)]
        OUT = [None] * n
        preds = collections.defaultdict(list)
        for a, ss in self.succ.items():
            for s in ss:
                preds[s].append(a)
        changed = True
        while changed:
            changed = False
            for bn in range(n):
                inn = {r: set(ds) for r, ds in entry.items()} if bn == 0 else {}
                for p in preds[bn]:
                    for r, ds in (OUT[p] or {}).items():
                        inn.setdefault(r, set()).update(ds)
                out = {r: set(ds) for r, ds in inn.items()}
                out.update({r: set(ds) for r, ds in gen[bn].items()})
                if inn != IN[bn] or out != OUT[bn]:
                    IN[bn], OUT[bn], changed = inn, out, True
        self.reach_defs = {}
        for bn, b in enumerate(self.bl):
            cur = {r: set(ds) for r, ds in IN[bn].items()}
            for k in b:
                rd, wr = self.acc[k]
                for r in rd | self.maybe_reads(k):
                    self.reach_defs[(k, r)] = set(cur.get(r) or {("undef", r)})
                for r in wr:
                    cur[r] = {(k, r)}

    def explicit(self, k, r):
        """Is r's value at k written by this function for that use (not a call's clobber, not the caller's, not
        the TLS block lookup's scratch)?"""
        ds = self.reach_defs.get((k, r), set())
        skip = getattr(self, "tls_skip", set())
        return bool(ds) and all(d[0] not in ("entry", "undef") and self.ins[d[0]].mnemonic != "call" and
                                d[0] not in skip for d in ds)

    def entry_only(self, k, r):
        ds = self.reach_defs.get((k, r), set())
        return ds == {("entry", r)}

    def webs(self):
        parent = {}

        def find(x):
            while parent.setdefault(x, x) != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x

        def union(a, b):
            ra, rb = find(a), find(b)
            if ra != rb:
                parent[rb] = ra
        self.find = find
        self.rv_defs = set()
        rv = self.ret_reg == "rax" and self.opts.get("retvar", RETVAR)
        for (k, r), ds in self.reach_defs.items():
            if r in self.maybe_reads(k) and r not in self.acc[k][0] and (k, r) not in self.real_maybe:
                continue
            if rv and r == "rax" and k != "exit" and isinstance(k, int) and self.is_ret(self.ins[k]):
                # the return value: its own variable, set after each def that reaches a ret (one `return x;`
                # each), not one web through every value that ever sits in rax at a ret
                self.rv_defs |= {d for d in ds if d[0] not in ("entry", "undef")}
                for d in ds:
                    find(d)
                continue
            if isinstance(k, int) and self.byte_keep(k, r):
                for d in ds:
                    find(d)
                continue
            ds = sorted(ds, key=str)
            find(ds[0])
            for d in ds[1:]:
                union(ds[0], d)
        for k, (rd, wr) in enumerate(self.acc):
            for r in wr:
                find((k, r))
        # webs in address order of their first definition (then register name): the names, and so the
        # declarations, must not follow set iteration order (the hash seed)
        def order(d):
            return (d[0] if isinstance(d[0], int) else -1, str(d))
        first = {}
        for key in parent:
            root = find(key)
            if root not in first or order(key) < order(first[root]):
                first[root] = key
        names = {root: None for root in sorted(first, key=lambda r: order(first[r]))}
        for key in list(parent):
            root = find(key)
            if key[0] == "entry":
                p = ARGR.index(key[1]) if key[1] in ARGR else ARGX.index(key[1]) if key[1] in ARGX else None
                if p is not None:
                    names[root] = "_a%d" % p
        n = 0
        for root in names:
            if names[root] is None:
                n += 1
                names[root] = "t%d" % (1000 + n)
        self.names = names
        self.nwebs = n                  # webs are t1001..t(1000+nwebs); see temp and vtemp for the other ranges

    def byte_keep(self, k, r):
        """The read of r at k is only the partial write's "rest of the register" (`mov al, 1`, `xor al, al`, setcc)
        and nothing reads the rest afterwards: every use of the byte is an 8-bit register read or the ret of a byte
        result. The bytes are the source's bool / unsigned char, a value of its own; read as a merge, every value
        rax held before (a pointer, a call's result) joined the result's web and was typed with it."""
        if self.opts.get("nobytesplit") or not getattr(self, "ret_byte", False):
            return False
        i = self.ins[k]
        o = i.operands
        if not o or o[0].type != X.X86_OP_REG or o[0].size != 1 or canon(self.md.reg_name(o[0].reg)) != r or \
                self.md.reg_name(o[0].reg).endswith("h"):
            return False
        m = i.mnemonic
        if not (m.startswith("set") or m == "mov" and o[1].type == X.X86_OP_IMM or
                m == "xor" and o[1].type == X.X86_OP_REG and o[1].reg == o[0].reg):
            return False
        B8 = {"al", "bl", "cl", "dl", "sil", "dil", "bpl", "spl"} | {"r%db" % n for n in range(8, 16)}
        uses = [k2 for (k2, r2), ds in self.reach_defs.items() if r2 == r and (k, r) in ds]
        if not uses:
            return False
        for k2 in uses:
            if not isinstance(k2, int):
                return False
            j = self.ins[k2]
            if self.is_ret(j):
                if r != "rax":
                    return False
                continue
            rd = [x for x in j.operands if x.type == X.X86_OP_REG and canon(self.md.reg_name(x.reg)) == r]
            mem = [x for x in j.operands if x.type == X.X86_OP_MEM and
                   r in (canon(self.md.reg_name(x.mem.base)) if x.mem.base else None,
                         canon(self.md.reg_name(x.mem.index)) if x.mem.index else None)]
            if mem or not rd or any(self.md.reg_name(x.reg) not in B8 for x in rd) or \
                    j.mnemonic == "call" or self.is_tailjmp(j):
                return False
        return True

    def var_read(self, k, r):
        if self.opts.get("zeroconst") and isinstance(k, int) and self.zero_reg(k, r):
            return "0"                          # a register holding 0 (xor r, r): the source's literal 0 (opt-in:
                                                # on five near-misses of a retail x64 game it changed nothing)
        ds = self.reach_defs.get((k, r))
        if not ds:
            return "_u_" + r
        return self.names.get(self.find(sorted(ds, key=str)[0]), "_u_" + r)

    def var_written(self, k, r):
        return self.names.get(self.find((k, r)), "_w_" + r)

    # ---- the frame
    def is_eh(self):
        """The executable's unwind data gives this function a C++ exception frame (a __CxxFrameHandler3 FuncInfo:
        ehinfo64.funcinfo_of)."""
        global _EH
        if _EH is None:
            _EH = {}
        if self.va not in _EH:
            try:
                import ehinfo64
                _EH[self.va] = ehinfo64.funcinfo_of(self.img, self.va) is not None
            except Exception:
                _EH[self.va] = False
        return _EH[self.va]

    def prologue(self):
        """Indices that leave no tuples: callee-saved pushes / pops, rsp adjustment, saves of callee-saved
        registers (and of the incoming arguments) into the frame and their restores. Returns the set; fills
        self.rsp_at (index -> rsp delta from the entry before it)."""
        out = set()
        # `mov r11, rsp` / `mov rax, rsp` first: that register is rsp at the entry, the saves and homes go through it
        # (cl 17.00 x64 uses rax in big functions with many saves; a peer session, 2026-12-04)
        i0 = self.ins[0]
        self.anchor = i0.op_str.split(",")[0] if i0.mnemonic == "mov" and i0.op_str in ("r11, rsp", "rax, rsp") else None
        self.r11_frame = self.anchor is not None
        self.eh_help = None
        if self.r11_frame:
            out.add(0)
        saves = {}                                   # frame offset -> register saved there
        self.spilled = set()
        rsp, rbp = 0, None
        self.rsp_at, self.rbp_at = {}, {}
        # rsp is the same along every path inside the body (x64 frames are fixed); propagate along the CFG
        at = {self.ins[0].address: (0, None)}
        for bn, b in enumerate(self.bl):
            a0 = self.ins[b[0]].address
            if a0 in at:
                rsp, rbp = at[a0]
            for k in b:
                i = self.ins[k]
                self.rsp_at[k], self.rbp_at[k] = rsp, rbp
                m, ops = i.mnemonic, i.operands
                if m == "push":
                    r = canon(self.md.reg_name(ops[0].reg)) if ops[0].type == X.X86_OP_REG else None
                    if r in CALLEE_SAVED and self.entry_only(k, r):
                        out.add(k)
                    elif r is None:
                        raise Unsupported("push of a non-register")
                    rsp -= 8
                elif m == "pop":
                    r = canon(self.md.reg_name(ops[0].reg))
                    if r not in CALLEE_SAVED:
                        raise Unsupported("pop of a scratch register")
                    out.add(k)
                    rsp += 8
                elif m in ("sub", "add") and ops[0].type == X.X86_OP_REG and self.md.reg_name(ops[0].reg) == "rsp":
                    n = ops[1].imm if ops[1].type == X.X86_OP_IMM else None
                    if n is None and m == "sub" and k >= 2 and i.op_str == "rsp, rax" and \
                            self.ins[k - 1].mnemonic == "call" and self.ins[k - 2].mnemonic == "mov" and \
                            self.ins[k - 2].op_str.startswith("eax, ") and \
                            self.ins[k - 2].operands[1].type == X.X86_OP_IMM:
                        n = self.ins[k - 2].operands[1].imm   # a frame over a page: mov eax, N; call __chkstk;
                        out |= {k - 2, k - 1}                 # sub rsp, rax (a big local array in the source)
                    if n is None:
                        raise Unsupported("rsp adjusted by a register (alloca)")
                    rsp += -n if m == "sub" else n
                    out.add(k)
                elif m == "lea" and ops[0].type == X.X86_OP_REG and self.md.reg_name(ops[0].reg) == "rbp" and \
                        ops[1].mem.base and self.md.reg_name(ops[1].mem.base) == "rsp" and not ops[1].mem.index:
                    rbp = rsp + ops[1].mem.disp
                    out.add(k)
                elif m == "lea" and ops[0].type == X.X86_OP_REG and self.md.reg_name(ops[0].reg) == "rbp" and \
                        ops[1].mem.base and self.md.reg_name(ops[1].mem.base) == self.anchor and \
                        not ops[1].mem.index and self.reach_defs.get((k, self.anchor)) == {(0, self.anchor)}:
                    # `mov rax, rsp; push ..; lea rbp, [rax - 0x5f]`: the frame pointer set through the entry-rsp
                    # anchor (cl 17.00 x64, a frame over 0x80 bytes). Without it rbp was lifted as `&lframe` and every
                    # [rbp + d] as an access beyond a one-qword frame object (one function: the lift's frame 0x70,
                    # the original's 0xc8, no rbp frame)
                    rbp = ops[1].mem.disp
                    out.add(k)
                elif m == "mov" and i.op_str == "rbp, rsp":
                    rbp = rsp
                    out.add(k)
                elif m == "mov" and ops[0].type == X.X86_OP_MEM and ops[0].size == 8 and bn == 0 and \
                        ops[1].type == X.X86_OP_IMM and ops[1].imm == -2 and self.is_eh() and \
                        self.frame_off(k, ops[0], rsp, rbp) is not None:
                    self.eh_help = self.frame_off(k, ops[0], rsp, rbp)    # /EHsc's UnwindHelp slot: cl writes it
                    out.add(k)
                elif m in ("mov", "movaps", "movdqa", "movups") + VEX_VEC_MOVES and ops[0].type == X.X86_OP_MEM and \
                        ops[1].type == X.X86_OP_REG:
                    r = canon(self.md.reg_name(ops[1].reg))
                    fo = self.frame_off(k, ops[0], rsp, rbp)
                    if fo is not None and r in CALLEE_SAVED and self.entry_only(k, r):
                        saves[fo] = r
                        out.add(k)
                    elif fo is not None and 8 <= fo < 0x28 and r in ARGR + ARGX and (fo - 8) // 8 == \
                            (ARGR + ARGX).index(r) % 4 and self.entry_only(k, r):
                        out.add(k)                  # an argument spilled to its own home: the argument itself
                        self.spilled.add((fo - 8) // 8)
                elif m in ("mov", "movaps", "movdqa", "movups") + VEX_VEC_MOVES and ops[0].type == X.X86_OP_REG and \
                        ops[1].type == X.X86_OP_MEM:
                    r = canon(self.md.reg_name(ops[0].reg))
                    fo = self.frame_off(k, ops[1], rsp, rbp)
                    if fo is not None and saves.get(fo) == r:
                        out.add(k)
                if m == "jmp" and ops[0].type == X.X86_OP_IMM and ops[0].imm in self.bstart_addr():
                    at.setdefault(ops[0].imm, (rsp, rbp))
                elif m in CCOF or m.startswith("j"):
                    if ops and ops[0].type == X.X86_OP_IMM:
                        at.setdefault(ops[0].imm, (rsp, rbp))
                if i.address in self.switches:
                    for _v, t in self.switches[i.address]["cases"]:
                        at.setdefault(t, (rsp, rbp))
                    at.setdefault(self.switches[i.address]["default"], (rsp, rbp))
            last = self.ins[b[-1]]
            if not (last.mnemonic == "jmp" or self.is_ret(last)) and bn + 1 < len(self.bl):
                at.setdefault(self.ins[self.bl[bn + 1][0]].address, (rsp, rbp))
        self.saves = saves
        for k, i in enumerate(self.ins):            # a spill later in the body (before a lea of the slot)
            ops = i.operands
            if i.mnemonic in ("mov", "movss", "movsd", "vmovss", "vmovsd") and len(ops) == 2 and ops[0].type == X.X86_OP_MEM and \
                    ops[1].type == X.X86_OP_REG:
                r = canon(self.md.reg_name(ops[1].reg))
                fo = self.frame_off(k, ops[0], self.rsp_at[k], self.rbp_at[k])
                if fo is not None and 8 <= fo < 0x28 and r in ARGR + ARGX and (fo - 8) // 8 == \
                        (ARGR + ARGX).index(r) % 4 and self.entry_only(k, r):
                    self.spilled.add((fo - 8) // 8)
        return out

    def bstart_addr(self):
        return self.bstart

    def frame_off(self, k, op, rsp, rbp):
        if op.type != X.X86_OP_MEM or op.mem.index:
            return None
        b = self.md.reg_name(op.mem.base) if op.mem.base else None
        if b == "rsp":
            return rsp + op.mem.disp
        if b == "rbp" and rbp is not None:
            return rbp + op.mem.disp
        if b and b == getattr(self, "anchor", None) and self.reach_defs.get((k, b)) == {(0, b)}:
            return op.mem.disp                       # `mov r11/rax, rsp` first: that register is rsp at the entry
        return None

    def frame_name(self, off, ty):
        if 8 <= off < 0x28 and (off - 8) // 8 not in self.spilled and (self.opts.get("home") != "param" or
                                                                    not self.reg_param((off - 8) // 8)):
            # the home slot of an argument the function does not take: cl's storage for a local
            return "_lh%d:%s" % ((off - 8) // 8, ty) if not (off - 8) % 8 else "_lh%d_%d:%s" % ((off - 8) // 8,
                                                                                              (off - 8) % 8, ty)
        if off >= 8:
            p = (off - 8) // 8 if off < 0x28 else 4 + (off - 0x28) // 8
            if (off - 8) % 8:
                raise Unsupported("unaligned argument slot")
            self.args_read.setdefault(p, ty)
            return "_a%d:%s" % (p, ty)
        if off == 0:
            raise Unsupported("the return address read")
        fr = getattr(self, "frame_region", None)
        if fr and fr[0] <= off < fr[1]:
            return "[_frame:1008+%d]:%s" % (off - fr[0], ty)
        if ty in ("a016", "b016", "c016"):
            # cl reuses a slot for a vector and a scalar (or two vector kinds): a variable each
            return "_l%dv%s:%s" % (-off, {"a016": "", "b016": "i", "c016": "d"}[ty], ty)
        return "_l%d:%s" % (-off, ty)

    def find_frame_region(self):
        """Address-taken locals: one aggregate from the lowest lea'd slot up to the last slot accessed below the
        saved registers (cl lays out one local object; scalar spill slots are its own)."""
        self.frame_region = None
        if self.opts.get("noframe"):
            return
        leas, acc = set(), []
        npush_top = min([self.rsp_at[k] for k in self.pro if self.ins[k].mnemonic == "push"] + [0])
        for k, i in enumerate(self.ins):
            if k in self.pro:
                continue
            for op in i.operands:
                if op.type != X.X86_OP_MEM:
                    continue
                fo = self.frame_off(k, op, self.rsp_at[k], self.rbp_at[k])
                if fo is None or fo >= npush_top or fo in self.saves:
                    continue
                if i.mnemonic == "lea":
                    leas.add(fo)
                else:
                    acc.append((fo, op.size))
            for op in i.operands:                     # a local array: [rsp + i*s + D]
                if op.type == X.X86_OP_MEM and op.mem.index and op.mem.base and \
                        (self.md.reg_name(op.mem.base) == "rsp" or
                         self.md.reg_name(op.mem.base) == "rbp" and self.rbp_at.get(k) is not None):
                    b = self.md.reg_name(op.mem.base)
                    fo = (self.rsp_at[k] if b == "rsp" else self.rbp_at[k]) + op.mem.disp
                    leas.add(fo)
                    acc.append((fo, op.size))
        if self.opts.get("overlap"):
            # slots read and written with overlapping accesses of other sizes (a 16-byte vector stored, its floats
            # read back one by one) are one object in memory: lifted as separate variables per type, the reads
            # never saw the store (C4700; a peer session, 2026-12-04). A variant, not the default:
            # on lbench64 near (128 functions) the default reading cost 4 functions (1402fe8f0 21 -> 150 differing
            # bytes) for 1 gained
            spans = sorted(set(acc))
            for x in range(len(spans)):
                a, n = spans[x]
                for y in range(x + 1, len(spans)):
                    b, m = spans[y]
                    if b >= a + n:
                        break
                    if (a, n) != (b, m):
                        leas.add(min(a, b))
        if not leas:
            return
        lo = min(leas)
        # up to the saved registers: the object's size is not in the code (a pointer to it is all a callee gets);
        # slots above it the code uses are fields (spilled in the original too)
        hi = min([fo for fo in self.saves if lo < fo < npush_top] + [npush_top])
        if hi <= lo and 8 <= lo < 0x28:              # a small local array in the home slots (no frame below)
            hi = 0x28
            for p in range((lo - 8) // 8, 4):
                self.spilled.discard(p)
        if self.opts.get("frame") != "wide":
            top = max([fo + n for fo, n in acc if fo >= lo] + [lo + 8] +
                      # an address-taken slot above the accessed ones (only callees touch it): the same object's
                      # field (two locals, cl may order and size the frame differently)
                      ([fo + 8 for fo in leas if fo < hi] if self.opts.get("framelea") else []))
            hi = min(lo + ((top - lo + 7) // 8) * 8, hi)
        self.frame_region = (lo, hi)
        self.lines.append("F frame %d" % (hi - lo))

    def reg_param(self, p):
        """Is argument p read from its register somewhere (the caller's value)?"""
        return p in getattr(self, "reg_params", set())

    # ---- operands
    def is_sse(self, i):
        m = i.mnemonic
        return m in SSE_OPS or m in SSE_MOVES or m in SSE_CMP or m in (
            "xorps", "xorpd", "cvtsi2ss", "cvtsi2sd", "cvttss2si", "cvttsd2si", "cvtss2sd", "cvtsd2ss", "movd", "movq",
            "cvtps2pd", "cvtpd2ps", "sqrtss", "maxss", "minss", "cvtdq2pd", "sqrtsd") or \
            m in VEX_SCALAR_OPS or m in VEX_SCALAR_MINMAX or m in VEX_CMP or m in VEX_MOVES or \
            (m in VEX_FMA and VEX_FMA[m][3])

    def src_ty(self, i):
        """The type an SSE instruction reads its source as (a conversion reads the other type)."""
        m = i.mnemonic
        if m in ("cvtsd2ss", "cvtpd2ps", "cvttsd2si", "cvtsd2si"):
            return "e008"
        if m in ("cvtss2sd", "cvtps2pd", "cvttss2si", "cvtss2si"):
            return "e004"
        return self.sse_ty(i)

    def sse_ty(self, i):
        m = i.mnemonic
        if m in ("cvtpd2ps", "vcvtpd2ps"):
            return "e004"
        return "e008" if m.endswith(("sd", "pd")) or m in ("cvtsi2sd", "cvtss2sd", "movapd", "vmovapd", "vmovupd") else "e004"

    def gaddr(self, i, m):
        return i.address + i.size + m.disp

    def opnd(self, k, op, ty_hint=None):
        i = self.ins[k]
        rsp, rbp = self.rsp_at[k], self.rbp_at[k]
        if op.type == X.X86_OP_REG:
            n = self.md.reg_name(op.reg)
            if n.startswith("xmm"):
                return self.xread(k, n, ty_hint or self.sse_ty(i))
            v = self.var_read(k, canon(n))
            return "%s:%s" % (v, RTY.get(op.size, "1008"))
        if op.type == X.X86_OP_IMM:
            v = op.imm
            if op.size == 8 and (i.address + i.size - 8) in self.img.dir64:
                return "?ga_%x@@3HA:1008" % (v & 0xFFFFFFFFFFFFFFFF)
            ty = RTY.get(op.size, "1008")
            bits = 8 * op.size
            v &= (1 << bits) - 1
            if ty == "1008" and v >> 63:
                v -= 1 << 64
            if ty == "2004":
                ty = "1004"
                if v >> 31:
                    v -= 1 << 32
            return "%d:%s" % (v, ty)
        m = op.mem
        ty = ty_hint or MTY.get(op.size, "1008")
        if self.is_sse(i) and not ty_hint and i.mnemonic not in ("cvtsi2ss", "cvtsi2sd", "movd", "movq"):
            ty = "e008" if op.size == 8 else "e004"
        if m.segment != X.X86_REG_INVALID:
            raise Unsupported("segment operand (TLS)")
        base = self.md.reg_name(m.base) if m.base else None
        idx = self.md.reg_name(m.index) if m.index else None
        if base and self.tls_base:
            tb = lambda r: (lambda ds: bool(ds) and all(d[0] in self.tls_base for d in ds))(
                self.reach_defs.get((k, canon(r)), set()))
            if not idx and tb(base):
                return "?gt_%x@@3HA:%s" % (self.img.tls_start() + m.disp, ty)     # a __declspec(thread) variable
            if idx and m.scale == 1 and (tb(base) or tb(idx)):
                off = idx if tb(base) else base             # [block + r], r = SECREL(var) loaded as a constant
                val = self.const_of(k, canon(off))     # through register copies (`mov ebp, edx`)
                if val is not None and val >= 0:
                    return "?gt_%x@@3HA:%s" % (self.img.tls_start() + val + m.disp, ty)
                raise Unsupported("TLS access through a computed offset")
        if base == "rip":
            gva = self.gaddr(i, m)
            if ty in ("e004", "e008") and not self.opts.get("noflit") and i.mnemonic != "lea" and \
                    not (op.access & capstone.CS_AC_WRITE):
                nbytes = 4 if ty == "e004" else 8
                if op.size == nbytes and self.img.is_ro(gva, nbytes):
                    raw = self.img.read(gva, nbytes)
                    if len(raw) == nbytes:
                        import math, struct
                        fmt = "<f" if nbytes == 4 else "<d"
                        val = struct.unpack(fmt, raw)[0]
                        if math.isfinite(val) and (val != 0.0 or (raw[-1] & 0x80) == 0):
                            lit = repr(val)
                            try:
                                if struct.pack(fmt, float(lit)) == raw:
                                    return "flit_%s:%s" % (raw.hex(), ty)
                            except (OverflowError, ValueError):
                                pass
            return "?g_%x@@3HA:%s" % (gva, ty)
        fo = self.frame_off(k, op, rsp, rbp)
        if fo == 0 and i.mnemonic == "mov" and i.operands[0].type == X.X86_OP_REG and op is i.operands[1] and \
                ty == "1008":
            t = self.temp("1008")                      # _ReturnAddress(): a read of the return slot
            self.intrin(k, "_ReturnAddress", t, [])
            return t
        if fo is not None:
            nm = self.frame_name(fo, ty)
            self.slot_tys.setdefault(nm.rsplit(":", 1)[0], set()).add(ty)
            if i.mnemonic == "mov" and op is i.operands[0] and not ty.startswith("e"):
                src = i.operands[1]           # an int store of a known 0 (bits and value agree for a float)
                z = src.type == X.X86_OP_IMM and src.imm == 0 or self.is_zero(k, src)
                self.slot_tys[nm.rsplit(":", 1)[0]].add("z" if z else "nz")
            return nm
        if idx and (base == "rsp" or base == "rbp" and rbp is not None):
            fr = self.frame_region
            fo = (rsp if base == "rsp" else rbp) + m.disp if (base == "rsp" or rbp is not None) else None
            if fr is None or fo is None or not fr[0] <= fo < fr[1]:
                raise Unsupported("indexed frame access (a local array)")
            return "[_frame:1008+%s:1008%s+%d]:%s" % (self.var_read(k, canon(idx)), "*%d" % m.scale if m.scale > 1
                                                      else "", fo - fr[0], ty)
        disp = m.disp
        adj = getattr(self, "_lea_disp_adj", None)
        if adj and adj[0] == k and base and canon(base) == adj[1]:
            disp += adj[2]
        terms = []
        if base:
            terms.append("%s:1008" % self.var_read(k, canon(base)))
        if idx:
            terms.append("%s:1008%s" % (self.var_read(k, canon(idx)), "*%d" % m.scale if m.scale > 1 else ""))
        if disp:
            terms.append("%d" % disp)
        if not base and not idx:
            return "?g_%x@@3HA:%s" % (m.disp & 0xFFFFFFFFFFFFFFFF, ty)
        return "[%s]:%s" % ("+".join(terms), ty)

    def dst(self, k, op, ty_hint=None):
        i = self.ins[k]
        if op.type == X.X86_OP_REG:
            n = self.md.reg_name(op.reg)
            if n.startswith("xmm"):
                return "%s:%s" % (self.var_written(k, n), ty_hint or self.sse_ty(i))
            return "%s:%s" % (self.var_written(k, canon(n)), RTY.get(op.size, "1008"))
        return self.opnd(k, op, ty_hint)

    def temp(self, ty="1008"):
        # t1..t999, then t900001..: a big function (over 999 OPARG / compare temporaries) ran into
        # the webs' t1001.. and gave one name two types (C2679)
        self.ntemp += 1
        if self.ntemp == 1000:
            self.ntemp = TEMP_HI + 1
        return "t%d:%s" % (self.ntemp, ty)

    def emit(self, k, op, dsts, srcs, notes=""):
        # il2c's parser drops trailing sources that repeat an address base (the traced dump lists them after a
        # store): `mov [rdx+8], rdx` needs its value listed twice to survive
        bases = re.findall(r"([\w?@$]+:[0-9a-f]{4})", " ".join(t.split("]")[0] for t in dsts + srcs
                                                               if t.startswith("[")))
        if srcs and not srcs[-1].startswith("[") and any(srcs[-1].split(":")[0] == b.split(":")[0] for b in bases):
            srcs = list(srcs) + [srcs[-1]]
        self.lines.append("I %x %s 0 0 | %s <- %s%s" % (self.ins[k].address, op, " ".join(dsts), " ".join(srcs),
                                                        (" ; " + notes) if notes else ""))

    # ---- calls
    def call_args(self, k, tail=False, decide=False):
        """The argument tokens of the call / tail jmp at k (decide: only mark the argument registers as read)."""
        rsp = self.rsp_at[k]
        stack = self.out_slots.get(k, {})
        nstack = max([j + 1 for j in stack] + [0])
        arity = 0
        kinds = []
        far_x = set()
        vthis = self.vcall_this(k)
        for p in range(4):
            r, x = ARGR[p], ARGX[p]
            if p == 0 and vthis:
                kinds.append("r")                # a virtual call: the object is the first argument
                arity = 1
                continue
            if self.explicit(k, x) and (not self.near_write(k, x) or not self.arg_only(k, x)):
                self.argnear_diff = True         # an xmm register set long before the call, or as scratch
                if self.opts.get("argnear", ARGNEAR):
                    far_x.add(x)
            ex = (lambda r_: self.explicit(k, r_) and r_ not in far_x)
            if self.explicit(k, x) and self.explicit(k, r) and self.arg_only(k, r) and not self.arg_only(k, x):
                self.xleft = True                # rcx set for the call alone, xmm0 also read by other work
            if ex(x) and not (self.opts.get("xleft") and self.explicit(k, r) and
                                            self.arg_only(k, r) and not self.arg_only(k, x)):
                kinds.append("x")
                arity = p + 1
            elif self.explicit(k, r):
                kinds.append("r")
                arity = p + 1
            elif tail and (self.entry_only(k, r) or self.entry_only(k, x)) and p < self.own_arity:
                kinds.append("x" if self.args_read.get(p, "")[:1] == "e" else "r")
                arity = p + 1
            elif self.entry_only(k, r) and p in self.args_read and self.args_read[p][:1] != "e" and \
                    self.passes_entry(k, r):
                kinds.append("r")
                arity = p + 1
            else:
                kinds.append(None)
        if not nstack and not tail and kinds[:arity] and self.ins[k].mnemonic == "call":
            # trailing argument registers written long before the call (another statement's value still in the
            # register) are not arguments: the call takes the ones its own block sets (opts argnear)
            last = arity
            while last > (1 if vthis else 0) and kinds[last - 1] == "r" and not self.near_write(k, ARGR[last - 1]) and \
                    not self.entry_only(k, ARGR[last - 1]):
                last -= 1
            if last < arity:
                self.argnear_diff = True
                if self.opts.get("argnear", ARGNEAR):
                    arity = last
                    kinds = kinds[:last] + [None] * (4 - last)
        if not nstack and None in kinds[:arity]:
            self.holes = True
        if self.opts.get("argtrim") and not nstack and None in kinds[:arity]:
            # a hole: an argument register nothing sets (dead after an earlier call). The registers after it hold
            # the caller's temporaries, not arguments: the call takes the arguments before the hole
            arity = kinds.index(None)
        op0 = self.ins[k].operands[0] if self.ins[k].operands else None
        if not nstack and op0 is not None and op0.type == X.X86_OP_MEM and op0.mem.base:
            # `call [r9 + 0x18]`: the argument register holding the callee's vtable is the call's address, not an
            # argument (cl puts the vptr in the first free one after the arguments: 0x1425004f0 passed it as a
            # 4th argument, `mov r9, r10` the original does not have)
            b = canon(self.md.reg_name(op0.mem.base))
            if b in ARGR and ARGR.index(b) < arity and ARGR.index(b) > 0:
                arity = ARGR.index(b)
        forced = (self.opts.get("callsig") or {}).get(self.ins[k].operands[0].imm) \
            if self.ins[k].operands and self.ins[k].operands[0].type == X.X86_OP_IMM else None
        if forced is not None:                   # one signature per callee (another call site decided it)
            kinds = list(forced[:4]) + [None] * (4 - min(4, len(forced)))
            arity = max(arity, min(4, len(forced))) if nstack else min(4, len(forced))
        if nstack:
            arity = 4 + nstack
        toks = []
        for p in range(arity):
            if p >= 4:
                j = p - 4
                if j not in stack:
                    if tail:
                        toks.append("_a%d:1008" % p)
                        continue
                    raise Unsupported("an outgoing argument slot the code does not write")
                if not decide:
                    kk = stack[j]
                    so = self.ins[kk].operands
                    ty = MTY.get(so[0].size, "1008")
                    if self.is_sse(self.ins[kk]):
                        ty = "e008" if so[0].size == 8 else "e004"
                    toks.append(self.opnd(kk, so[1], ty if ty[0] == "e" else None))
                    if ty[0] != "e" and toks[-1].endswith(":2004"):
                        toks[-1] = toks[-1][:-5] + ":1004"
                continue
            kd = kinds[p]
            r = ARGX[p] if kd == "x" else ARGR[p]
            self.real_maybe.add((k, r))
            if decide:
                continue
            if kd == "x":
                toks.append(self.xread(k, r, self.xmm_ty_at(k, r)))
            else:
                toks.append("%s:%s" % (self.var_read(k, r), self.width_at(k, r)))
        return toks

    def near_write(self, k, r):
        """Is r written for the call at k: by an instruction of k's own block, after its last call?"""
        b = next((b for b in self.bl if k in b), None)
        if b is None:
            return False
        for kk in range(k - 1, b[0] - 1, -1):
            if self.ins[kk].mnemonic == "call":
                return False
            if r in self.acc[kk][1]:
                return True
        return False

    def _vroot(self, k, r, n=4):
        """The definitions r's value at k comes from, followed through plain 64-bit register copies."""
        ds = self.reach_defs.get((k, r), set())
        if n and len(ds) == 1:
            d = next(iter(ds))[0]
            if isinstance(d, int):
                i = self.ins[d]
                if i.mnemonic == "mov" and len(i.operands) == 2 and i.operands[1].type == X.X86_OP_REG and \
                        i.operands[0].size == 8:
                    return self._vroot(d, canon(self.md.reg_name(i.operands[1].reg)), n - 1)
        return frozenset(ds)

    def vcall_this(self, k):
        """`call [b + d]` where b was loaded from [s] and rcx holds the value of s: a virtual call, whose first
        argument is the object (a `float f = 1.0f` before the call left the float in xmm0: the lift took it as the
        call's argument and dropped `this`; a member call never takes xmm0 first)."""
        i = self.ins[k]
        op = i.operands[0] if i.operands else None
        if i.mnemonic != "call" or op is None or op.type != X.X86_OP_MEM or not op.mem.base or op.mem.index:
            return False
        b = canon(self.md.reg_name(op.mem.base))
        db = self.reach_defs.get((k, b), set())
        if len(db) != 1:
            return False
        kb = next(iter(db))[0]
        if not isinstance(kb, int):
            return False
        ib = self.ins[kb]
        if ib.mnemonic != "mov" or len(ib.operands) != 2 or ib.operands[1].type != X.X86_OP_MEM:
            return False
        m = ib.operands[1].mem
        if not m.base or m.index or m.disp:
            return False
        s = canon(self.md.reg_name(m.base))
        if s in ("rip", "rsp"):
            return False
        vs, vc = self._vroot(kb, s), self._vroot(k, "rcx")
        return bool(vs) and vs == vc and not any(d[0] == "undef" for d in vs)

    def arg_only(self, k, r):
        """Is every value of r reaching k read by calls alone (set for an argument, not left over from other work)?"""
        ds = self.reach_defs.get((k, r), set())
        for (kk, rr), dd in self.reach_defs.items():
            if rr != r or not isinstance(kk, int) or not dd & ds:
                continue
            i = self.ins[kk]
            if i.mnemonic == "call" or self.is_tailjmp(i) or self.is_ret(i):
                continue
            if r in self.acc[kk][0]:
                return False
        return True

    def passes_entry(self, k, r):
        """The caller's argument still in its register at a call: passed on when the callee reads that register
        before writing it (opts["callee_args"]: a constructor passing `this` and `other` straight through)."""
        if not self.opts.get("callee_args"):
            return False
        i = self.ins[k]
        if not i.operands or i.operands[0].type != X.X86_OP_IMM:
            return False
        return ARGR.index(r) < callee_arity(self.img, i.operands[0].imm)

    def width_at(self, k, r):
        """The type a register value has at k: the width of the writes that reach it."""
        ws = set()
        for d in self.reach_defs.get((k, r), set()):
            if d[0] in ("entry", "undef"):
                p = ARGR.index(r) if r in ARGR else None
                ws.add(self.args_read.get(p, "1008") if p is not None else "1008")
                continue
            i = self.ins[d[0]]
            op = i.operands[0] if i.operands else None
            if op is not None and op.type == X.X86_OP_REG and canon(self.md.reg_name(op.reg)) == r:
                ws.add("2004" if i.mnemonic.startswith("set") and self.setcc_wide(d[0]) else RTY.get(op.size, "1008"))
            else:
                ws.add("1008")
        if ws == {"2004"} or ws == {"1004"}:
            return "1004"
        if ws == {"2001"}:
            return "2001"
        if ws == {"2002"}:
            return "2002"
        return "1008"

    def xmm_ty_at(self, k, x):
        ts = set()
        for d in self.reach_defs.get((k, x), set()):
            if d[0] in ("entry", "undef"):
                p = ARGX.index(x) if x in ARGX else None
                ts.add(self.args_read.get(p, "e004") if p is not None else "e004")
                continue
            i = self.ins[d[0]]
            m = i.mnemonic
            if m in ("cvtss2sd", "cvtsi2sd"):
                ts.add("e008")
            elif m in ("cvtsd2ss", "cvtsi2ss"):
                ts.add("e004")
            else:
                ts.add(self.sse_ty(i))
        return "e008" if ts == {"e008"} else "e004"

    def find_out_slots(self):
        """Stores into [rsp+0x20+8j] (relative to rsp at the call) between a call and the previous one, in the
        same block, not read before the call: stack arguments. out_slots: call index -> {j: store index}."""
        self.out_slots = {}
        self.arg_store = set()
        # frame offsets read or address-taken anywhere: a store there is to a local, not an argument
        local = set()
        for k, i in enumerate(self.ins):
            if k in self.pro:
                continue
            for n, op in enumerate(i.operands):
                if op.type != X.X86_OP_MEM:
                    continue
                fo = self.frame_off(k, op, self.rsp_at[k], self.rbp_at[k])
                if fo is None:
                    continue
                if i.mnemonic == "lea" or op.access & capstone.CS_AC_READ or n > 0:
                    for d in range(0, max(op.size, 1) if i.mnemonic != "lea" else 1):
                        local.add(fo + d)
                    if i.mnemonic == "lea":
                        local |= {fo + d for d in range(0, 64)}
        for b in self.bl:
            pend = {}
            for k in b:
                i = self.ins[k]
                if i.mnemonic == "call":
                    # stack arguments are slots 0..n-1 with no gap: a store further up is to a local (an EH
                    # state, a spill into the home area, a local the callee never sees)
                    n = 0
                    while n in pend:
                        n += 1
                    if n:
                        self.out_slots[k] = {j: pend[j] for j in range(n)}
                        self.arg_store |= set(self.out_slots[k].values())
                    pend = {}
                    continue
                for n, op in enumerate(i.operands):
                    fo = self.frame_off(k, op, self.rsp_at[k], self.rbp_at[k]) if k not in self.pro else None
                    disp = fo - self.rsp_at[k] if fo is not None else None
                    if fo is not None and disp >= 0x20 and fo < 0:
                        j = (disp - 0x20) // 8
                        if n == 0 and i.mnemonic in ("mov", "movss", "movsd") and len(i.operands) == 2 and \
                                (disp - 0x20) % 8 == 0 and i.operands[1].type != X.X86_OP_MEM and \
                                fo not in local:
                            pend[j] = k
                        elif j in pend:
                            del pend[j]

    def tls_index_def(self, j, ir, k):
        """The `mov r, [rip + _tls_index]` that the index register of the access at j comes from: the one def that
        reaches j (cl loads _tls_index once and reuses it), else the nearest such load before k."""
        r = canon(self.md.reg_name(ir))
        ds = self.reach_defs.get((j, r), set())
        if len(ds) == 1:
            d = next(iter(ds))
            if d[0] not in ("entry", "undef") and self.ins[d[0]].mnemonic == "mov" and "rip" in self.ins[d[0]].op_str:
                return d[0]
        return next((q for q in range(max(0, k - 6), j) if self.ins[q].mnemonic == "mov" and
                     self.ins[q].operands[0].type == X.X86_OP_REG and
                     canon(self.md.reg_name(self.ins[q].operands[0].reg)) == r and "rip" in self.ins[q].op_str), None)

    def imm_through_copies(self, q, r, depth=0):
        """The one immediate register r holds at instruction q, through `mov r, r2` copies: (imm, the index of the
        direct `mov r, imm` when it is r's only def, else None); None when any def is something else."""
        ds = self.reach_defs.get((q, r), set())
        if not ds or any(d[0] in ("entry", "undef") for d in ds):
            return None
        vals = set()
        for d in ds:
            i = self.ins[d[0]]
            if i.mnemonic != "mov" or len(i.operands) != 2:
                return None
            if i.operands[1].type == X.X86_OP_IMM:
                vals.add(i.operands[1].imm)
            elif i.operands[1].type == X.X86_OP_REG and depth < 4:
                got = self.imm_through_copies(d[0], canon(self.md.reg_name(i.operands[1].reg)), depth + 1)
                if got is None:
                    return None
                vals.add(got[0])
            else:
                return None
        if len(vals) != 1:
            return None
        d0 = next(iter(ds))[0]
        direct = d0 if depth == 0 and len(ds) == 1 and self.ins[d0].operands[1].type == X.X86_OP_IMM else None
        return vals.pop(), direct

    def find_tls(self):
        """`mov e, [rip+_tls_index]; mov b, gs:[0x58]; mov c, [b+e*8]`: c is this thread's TLS block; [c+D] is the
        __declspec(thread) variable at .tls+D."""
        self.tls_base, self.tls_skip, self.tls_addr = set(), set(), {}
        ins = self.ins
        for k, i in enumerate(ins):
            if not (i.mnemonic == "mov" and "gs:[0x58]" in i.op_str):
                continue
            b = i.operands[0].reg
            adds = [q for q in range(k + 1, min(k + 14, len(ins))) if ins[q].mnemonic == "add" and
                    ins[q].operands[1].type == X.X86_OP_MEM and ins[q].operands[1].mem.base == b and
                    ins[q].operands[1].mem.scale == 8]
            for q in adds:                         # `mov r, SECREL(v); add r, [block + e*8]`: r = &v
                r = canon(self.md.reg_name(ins[q].operands[0].reg))
                ds = self.reach_defs.get((q, r), set())
                d = next(iter(ds)) if len(ds) == 1 else None
                if d is None or d[0] in ("entry", "undef") or ins[d[0]].mnemonic != "mov" or \
                        ins[d[0]].operands[1].type != X.X86_OP_IMM:
                    raise Unsupported("TLS address shape")
                self.tls_addr[q] = self.img.tls_start() + ins[d[0]].operands[1].imm
                self.tls_skip.add(d[0])
            j = next((q for q in range(k + 1, min(k + 14, len(ins))) if ins[q].mnemonic == "mov" and
                      ins[q].operands[1].type == X.X86_OP_MEM and ins[q].operands[1].mem.base == b and
                      ins[q].operands[1].mem.scale == 8), None)
            if j is None and adds:
                q0 = min(adds)
                ir = ins[q0].operands[1].mem.index
                q = self.tls_index_def(q0, ir, k)
                if q is None:
                    raise Unsupported("TLS index load")
                self.tls_skip |= {q, k}
                continue
            if j is None:
                raise Unsupported("TLS access shape")
            ir = ins[j].operands[1].mem.index
            q = self.tls_index_def(j, ir, k)
            if q is None:
                raise Unsupported("TLS index load")
            self.tls_skip |= {q, k, j}
            self.tls_base.add(j)
            # `mov c, [b + e*8]; mov r, SECREL(v); add c, r`: c = &v (0x140b38fb0: a thread variable saved, set and
            # restored through the pointer); r may be a copy of the offset hoisted out of a loop (`mov ebx, SECREL`
            # before it and again after each pass, `mov ecx, ebx; add c, rcx` inside)
            c = canon(self.md.reg_name(ins[j].operands[0].reg))
            for q2 in range(j + 1, min(j + 14, len(ins))):
                i2 = ins[q2]
                if i2.mnemonic == "add" and len(i2.operands) == 2 and i2.operands[0].type == X.X86_OP_REG and \
                        canon(self.md.reg_name(i2.operands[0].reg)) == c and i2.operands[1].type == X.X86_OP_REG:
                    got = self.imm_through_copies(q2, canon(self.md.reg_name(i2.operands[1].reg)))
                    if got is not None:
                        self.tls_addr[q2] = self.img.tls_start() + got[0]
                        if got[1] is not None:
                            self.tls_skip.add(got[1])
                    break
                if c in (canon(self.md.reg_name(x)) for x in i2.regs_access()[1]):
                    break                                # c written by something else first

    @staticmethod
    def cc_of(jm, fl):
        """The IL condition of jcc / setcc / cmovcc mnemonic jm (as a j-form) after flags of kind fl."""
        if fl == "f":
            return FCC.get(jm)
        if fl == "bt":                         # CF is the tested bit
            return {"jb": "ne", "jae": "e"}.get(jm)
        if fl == "neg":                        # after neg x: CF = (x != 0), ZF = (x == 0)
            return {"jb": "ne", "jae": "e", "je": "e", "jne": "ne"}.get(jm)
        return CCOF.get(jm)

    # ---- division by a constant: cl's multiply-high sequences
    def find_divs(self):
        """`mov rax, M; imul x` (or `mul x`) and the shifts / adds after it that only feed each other: x / D.
        The value reached is found by running those instructions on sample inputs. div_at: mul index -> (x token
        reader, D, type, temp); div_res: index of the instruction whose result is x / D -> its register;
        div_skip: everything else in the sequence."""
        self.div_at, self.div_res, self.div_skip = {}, {}, set()
        users = collections.defaultdict(set)
        for (kk, r), ds in self.reach_defs.items():
            if r in self.acc[kk][0]:
                for d in ds:
                    users[d].add((kk, r))
        for k, i in enumerate(self.ins):
            if i.mnemonic not in ("imul", "mul") or len(i.operands) != 1:
                continue
            try:
                self.div_one(k, i, users)
            except Unsupported:
                pass

    def div_one(self, k, i, users):
        w = i.operands[0].size
        if w not in (4, 8):
            raise Unsupported("multiply-high width")
        signed = i.mnemonic == "imul"
        bits = 8 * w
        mask = (1 << bits) - 1
        chain = []                           # the constant's movs: rax <- r10 <- M
        kk, r = k, "rax"
        while True:
            ds = self.reach_defs.get((kk, r), set())
            if len(ds) != 1:
                raise Unsupported("multiplier")
            dm = next(iter(ds))
            if dm[0] in ("entry", "undef"):
                raise Unsupported("multiplier")
            mi = self.ins[dm[0]]
            if mi.mnemonic not in ("mov", "movabs") or mi.operands[0].type != X.X86_OP_REG:
                raise Unsupported("multiplier")
            chain.append(dm)
            if mi.operands[1].type == X.X86_OP_IMM:
                break
            if mi.operands[1].type != X.X86_OP_REG or len(chain) > 3:
                raise Unsupported("multiplier")
            kk, r = dm[0], canon(self.md.reg_name(mi.operands[1].reg))
        M = mi.operands[1].imm & mask
        xop = i.operands[0]
        xreg = canon(self.md.reg_name(xop.reg)) if xop.type == X.X86_OP_REG else None
        xdefs = self.reach_defs.get((k, xreg)) if xreg else None
        if xreg == "rax":
            raise Unsupported("x in rax")
        if users.get((k, "rax")):
            raise Unsupported("low half used")
        # the multiplier's movs leave no code when they feed only this multiply (one mov each)
        mskip = set()
        for n, d in enumerate(chain):
            want = {(k, "rax")} if n == 0 else {(chain[n - 1][0], d[1])}
            if set(users.get(d, ())) != want:
                break
            mskip.add(d[0])

        def sx(v, b):
            v &= (1 << b) - 1
            return v - (1 << b) if v >> (b - 1) else v
        tests = [1, 2, 3, 7, 100, 12345, 99999, (1 << (bits - 2)) + 12345, mask >> 1, (1 << (bits - 1)) - 7]
        if signed:
            tests += [-t for t in tests] + [-(1 << (bits - 1))]
        S = {(k, "rdx"): None}               # def -> instruction producing it (None: the multiply-high itself)
        order = [(k, "rdx")]

        def hi(x):
            prod = (sx(x, bits) if signed else x & mask) * (sx(M, bits) if signed else M)
            return (prod >> bits) & mask

        def value(d, x, memo):
            if d in memo:
                return memo[d]
            if d == (k, "rdx"):
                v = hi(x)
            else:
                v = run1(d[0], x, memo)
            memo[d] = v
            return v

        def src_val(kk, op, x, memo):
            if op.type == X.X86_OP_IMM:
                return op.imm & 0xFFFFFFFFFFFFFFFF
            if op.type != X.X86_OP_REG:
                raise Unsupported("memory in the sequence")
            r = canon(self.md.reg_name(op.reg))
            dd = self.reach_defs.get((kk, r), set())
            if xreg and dd == xdefs:
                v = x & mask
            elif len(dd) == 1 and next(iter(dd)) in S:
                v = value(next(iter(dd)), x, memo)
            else:
                raise Unsupported("outside input")
            return v & ((1 << (8 * op.size)) - 1)

        def run1(kk, x, memo):
            ii = self.ins[kk]
            m, ops = ii.mnemonic, ii.operands
            sz = ops[0].size
            b = 8 * sz
            if m == "mov":
                v = src_val(kk, ops[1], x, memo)
            elif m in ("sar", "shr", "shl"):
                a = src_val(kk, ops[0], x, memo)
                c = ops[1].imm if len(ops) > 1 else 1
                v = (sx(a, b) >> c) if m == "sar" else (a >> c) if m == "shr" else a << c
            elif m in ("add", "sub"):
                a, c = src_val(kk, ops[0], x, memo), src_val(kk, ops[1], x, memo)
                v = a + c if m == "add" else a - c
            else:
                raise Unsupported("op %s" % m)
            return v & ((1 << b) - 1)

        def quotient(d):
            """D when the value d holds is x / D for every sample, else None."""
            try:
                fx = {x: value(d, x, {}) for x in tests}
            except Unsupported:
                return None
            sz = 8 if d == (k, "rdx") else self.ins[d[0]].operands[0].size
            big = tests[-1] if not signed else tests[len(tests) // 2 - 1]
            q = sx(fx[big], 8 * sz) if signed else fx[big]
            if q <= 0:
                return None
            for D in {big // q, big // q + 1, big // (q + 1) + 1, (big + q - 1) // q}:
                if D < 2:
                    continue
                ok = True
                for x, v in fx.items():
                    xv = sx(x, bits) if signed else x & mask
                    want = int(xv / D) if signed and abs(xv) < (1 << 52) else (abs(xv) // D) * (1 if xv >= 0 else -1)
                    if (want & ((1 << (8 * sz)) - 1)) != v:
                        ok = False
                        break
                if ok:
                    return D
            return None

        res = None
        frontier = [(k, "rdx")]
        while frontier:
            frontier.sort(key=lambda d: d[0])
            d = frontier.pop(0)                # in instruction order: a def's inputs are in S before it
            D = quotient(d) if d != (k, "rdx") else None
            if D:
                if res and res[0] != d:
                    raise Unsupported("two results")
                res = (d, D)
                continue
            for (kk, r) in sorted(users.get(d, ())):
                ii = self.ins[kk]
                wr = self.acc[kk][1]
                if ii.mnemonic not in ("mov", "sar", "shr", "shl", "add", "sub") or len(wr) != 1 or \
                        ii.operands[0].type != X.X86_OP_REG:
                    continue                   # an outside user: allowed of the result only (checked below)
                nd = (kk, next(iter(wr)))
                if nd not in S:
                    S[nd] = kk
                    order.append(nd)
                    frontier.append(nd)
        if not res:
            raise Unsupported("no quotient")
        rd, D = res
        # only what the result needs; every def but the result is used only inside the sequence
        need, todo = set(), [rd]
        while todo:
            d = todo.pop()
            if d in need or d == (k, "rdx"):
                continue
            need.add(d)
            for r in self.acc[d[0]][0]:
                for dd in self.reach_defs.get((d[0], r), set()):
                    if dd in S:
                        todo.append(dd)
        S = {d: S[d] for d in S if d in need or d == (k, "rdx")}
        for d in S:
            if d == rd:
                continue
            for (kk, r) in users.get(d, ()):
                if not any(kk == dd[0] for dd in S if dd != (k, "rdx")):
                    raise Unsupported("intermediate used outside")
        ty = ("1" if signed else "2") + ("008" if w == 8 else "004")
        self.div_at[k] = (D, ty)
        self.div_res[rd[0]] = (rd[1], k)
        self.div_skip |= {dd[0] for dd in S if dd[0] != rd[0] and dd != (k, "rdx")} | mskip

    # ---- packed SSE: which xmm webs hold vectors
    def root_r(self, k, r):
        ds = self.reach_defs.get((k, r))
        return self.find(sorted(ds, key=str)[0]) if ds else None

    def xmm_ops(self, i):
        return [n for n, op in enumerate(i.operands) if op.type == X.X86_OP_REG and
                self.md.reg_name(op.reg).startswith("xmm")]

    def mark_vectors(self):
        """vk: web root -> "f" / "i" for xmm webs a packed instruction reads or writes (a web holding the
        caller's argument or a call's result stays scalar: it converts where a packed instruction reads it)."""
        self.vk = {}
        self.vtemps = 0
        copy16 = lambda k, i: i.mnemonic in ("movdqa", "movdqu", "movaps", "movups", "movapd", "movupd") + VEX_VEC_MOVES and \
            k not in self.pro and len(i.operands) == 2 and \
            any(op.type == X.X86_OP_MEM and op.size == 16 for op in i.operands)
        is_vex_packed = lambda i: (i.mnemonic in VEX_PACKED and not (
            i.mnemonic in ("vxorps", "vxorpd", "vpxor") and len(i.operands) == 3 and
            i.operands[1].type == X.X86_OP_REG and i.operands[2].type == X.X86_OP_REG and
            i.operands[1].reg == i.operands[2].reg)) or (i.mnemonic in VEX_FMA and not VEX_FMA[i.mnemonic][3])
        self.vec_used = any(i.mnemonic in PACKED or copy16(k, i) or is_vex_packed(i) for k, i in enumerate(self.ins))
        if not self.vec_used:
            return
        origin = set()
        # incoming xmm values some instruction other than a call really reads (a call's argument registers are only
        # maybe-reads: an int-only callee would tie an unused xmm0 to the caller's entry value)
        real_in = set()
        for (k, r), ds in self.reach_defs.items():
            if r.startswith("xmm") and r in self.acc[k][0] and self.ins[k].mnemonic != "call":
                real_in |= {d for d in ds if d[0] == "entry" or d[0] != "undef" and self.ins[d[0]].mnemonic == "call"}
        for (k, r), ds in self.reach_defs.items():
            for d in ds:
                if d[1].startswith("xmm") and d[0] != "undef" and d not in real_in:
                    continue
                # an incoming value: a float argument (xmm0-3 at entry) or a call's float result (xmm0); the other
                # xmm registers hold nothing there (a join where one path leaves the register unset)
                if d[0] == "entry" and d[1] in ARGX or d[0] not in ("entry", "undef") and \
                        self.ins[d[0]].mnemonic == "call" and d[1] == "xmm0" or \
                        d[0] in ("entry", "undef") and not d[1].startswith("xmm"):
                    origin.add(self.find(d))

        def mark(root, kind):
            if root is None or root in self.vk:
                return False
            if root in origin:
                return False
            self.vk[root] = kind
            return True
        for k, i in enumerate(self.ins):
            m = i.mnemonic
            if k in self.pro:
                continue
            if m in VEX_PACKED:
                if m in ("vxorps", "vxorpd", "vpxor") and len(i.operands) == 3 and \
                        i.operands[1].type == X.X86_OP_REG and i.operands[2].type == X.X86_OP_REG and \
                        i.operands[1].reg == i.operands[2].reg:
                    continue
                _f, form, kin, kout = VEX_PACKED[m]
                for n in self.xmm_ops(i):
                    r = self.md.reg_name(i.operands[n].reg)
                    if n == 0:
                        if self.find((k, r)) in origin:
                            raise Unsupported("a vector written into a scalar argument's web")
                        mark(self.find((k, r)), kout)
                    else:
                        mark(self.root_r(k, r), kin)
                continue
            if m in VEX_FMA and not VEX_FMA[m][3]:
                _f, _perm, kind, _sc = VEX_FMA[m]
                for n in self.xmm_ops(i):
                    r = self.md.reg_name(i.operands[n].reg)
                    if n == 0:
                        if (k, r) in self.reach_defs:
                            mark(self.root_r(k, r), kind)
                        if self.find((k, r)) in origin:
                            raise Unsupported("a vector written into a scalar argument's web")
                        mark(self.find((k, r)), kind)
                    else:
                        mark(self.root_r(k, r), kind)
                continue
            if m not in PACKED:
                continue
            if m in NEUTRAL and i.operands[1].type == X.X86_OP_MEM or m == "sqrtps" or m in PD_LOGIC or \
                    m in ("xorps", "pxor") and i.operands[1].type == X.X86_OP_REG and \
                    i.operands[0].reg == i.operands[1].reg:
                continue                              # decided by the other uses of its register (cl's
                                                      # sqrtf is sqrtps)
            _f, form, kin, kout = PACKED[m]
            if m == "shufps" and i.operands[1].type == X.X86_OP_REG and i.operands[0].reg == i.operands[1].reg and \
                    i.operands[2].imm == 0:
                r = self.md.reg_name(i.operands[0].reg)
                ds = self.reach_defs.get((k, r), set())
                # cl also converts a scalar double with the packed form (cvtpd2ps xmm6, xmm1; then
                # shufps xmm6, xmm6, 0: _mm_set1_ps((float)d)), lifted as the scalar conversion (sse_scalar)
                if ds and all(d[0] not in ("entry", "undef") and (self.ins[d[0]].mnemonic in SCALAR_DEF or
                              self.ins[d[0]].mnemonic in ("movss", "cvtpd2ps")) for d in ds):
                    mark(self.find((k, r)), "f")             # _mm_set1_ps(x): x stays a float
                    continue
            for n in self.xmm_ops(i):
                r = self.md.reg_name(i.operands[n].reg)
                if n == 0:
                    if (k, r) in self.reach_defs and form in ("bin", "bini", "shi"):
                        mark(self.root_r(k, r), kin)
                    if self.find((k, r)) in origin:
                        raise Unsupported("a vector written into a scalar argument's web")
                    mark(self.find((k, r)), kout)
                else:
                    mark(self.root_r(k, r), kin)
        for k, i in enumerate(self.ins):               # a 16-byte load / store: a vector (a struct copy)
            if copy16(k, i):
                bm = i.mnemonic[1:] if i.mnemonic.startswith("v") else i.mnemonic
                kind = "i" if bm.startswith("movdq") else "d" if bm.endswith("pd") else "f"
                r = self.md.reg_name(i.operands[0].reg if i.operands[0].type == X.X86_OP_REG else i.operands[1].reg)
                if i.operands[0].type == X.X86_OP_REG:
                    mark(self.find((k, r)), kind)
                else:
                    mark(self.root_r(k, r), kind)
        changed = True
        while changed:                                # copies and register-only logic ops carry the kind
            changed = False
            for k, i in enumerate(self.ins):
                m = i.mnemonic
                xs = self.xmm_ops(i)
                if k in self.pro or len(xs) != 2 or not (m in ("movaps", "movups", "movdqa", "movdqu", "movss", "movapd", "movupd") + VEX_VEC_MOVES or
                                                         m in NEUTRAL):
                    continue
                rd = self.md.reg_name(i.operands[0].reg)
                rs = self.md.reg_name(i.operands[1].reg)
                a, b = self.find((k, rd)), self.root_r(k, rs)
                kind = self.vk.get(a) or self.vk.get(b)
                if kind:
                    changed |= mark(a, kind) | mark(b, kind)
            for k, i in enumerate(self.ins):          # a scalar op on a vector's low lane keeps a vector
                m = i.mnemonic
                if k in self.pro or not (m in SS_ON_VEC or m in ("sqrtss", "rsqrtss", "rcpss")) or \
                        i.operands[0].type != X.X86_OP_REG:
                    continue
                rd = self.md.reg_name(i.operands[0].reg)
                srcs = [self.root_r(k, rd)]
                if i.operands[1].type == X.X86_OP_REG:
                    srcs.append(self.root_r(k, self.md.reg_name(i.operands[1].reg)))
                kind = next((self.vk[x] for x in srcs if x in self.vk), None)
                if kind:
                    changed |= mark(self.find((k, rd)), "f")
            for k, i in enumerate(self.ins):          # sqrtps of a vector is a vector
                if i.mnemonic == "sqrtps" and i.operands[1].type == X.X86_OP_REG:
                    a = self.find((k, self.md.reg_name(i.operands[0].reg)))
                    b = self.root_r(k, self.md.reg_name(i.operands[1].reg))
                    kind = self.vk.get(a) or self.vk.get(b)
                    if kind:
                        changed |= mark(a, kind) | mark(b, kind)
            for k, i in enumerate(self.ins):          # a logic op with a constant on a vector web
                if i.mnemonic in NEUTRAL and len(i.operands) == 2 and i.operands[1].type == X.X86_OP_MEM and \
                        i.operands[0].type == X.X86_OP_REG:
                    r = self.md.reg_name(i.operands[0].reg)
                    a, b = self.find((k, r)), self.root_r(k, r)
                    kind = self.vk.get(a) or self.vk.get(b)
                    if kind:
                        changed |= mark(a, kind) | mark(b, kind)

    def vtemp(self, ty):
        self.vtemps += 1
        return "t%d:%s" % (max(5000, 1000 + getattr(self, "nwebs", 0)) + self.vtemps, ty)   # past the webs

    def intrin(self, k, name, dst, args):
        """dst = name(args); args: (token, cast) where cast is "" or a pointer type for an address token."""
        if name in ("_mm_load_ss", "_mm_load_sd") and len(args) == 1 and args[0][0].startswith("flit_"):
            name = "_mm_set_ss" if name == "_mm_load_ss" else "_mm_set_sd"
            args = [(args[0][0], "")]
        temps, pc = [], []
        for n, (tok, cast) in enumerate(args):
            amp = bool(cast) and not cast.startswith("=")     # "=X": the value cast to pointer X, not &tok
            t = self.temp(tok.rsplit(":", 1)[1] if not amp else "1008")
            self.emit(k, "OPARG", [t], [tok], "s0=&" if amp else "")
            temps.append(t)
            if cast:
                pc.append("%d%s" % (n, cast.lstrip("=")))
        fn = "?__lift_fn_%s@@YAXXZ" % name
        self.emit(k, "OPCALL", [dst] if dst else [], [fn + ":1008"] + temps,
                  "s0=%s%s" % (fn, (" pc=" + ",".join(pc)) if pc else ""))
        self.intrin_used = True

    def vkind_r(self, k, r):
        return self.vk.get(self.root_r(k, r))

    def vkind_w(self, k, r):
        return self.vk.get(self.find((k, r)))

    def vread(self, k, op, kind, bcast=False):
        """A vector operand of kind f / i."""
        if op.type == X.X86_OP_MEM:
            return self.opnd(k, op, VT[kind])
        if op.type == X.X86_OP_IMM:
            return "%d:1004" % op.imm
        r = self.md.reg_name(op.reg)
        have = self.vkind_r(k, r)
        if have is None and kind == "d":              # a scalar double
            f = "%s:e008" % self.var_read(k, r)
            t = self.vtemp(VT["d"])
            self.intrin(k, "_mm_set1_pd" if bcast else "_mm_set_sd", t, [(f, "")])
            have, tok = "d", t
        elif have is None:                            # a scalar float (an argument, a call's result)
            f = "%s:e004" % self.var_read(k, r)
            t = self.vtemp(VT["f"])
            self.intrin(k, "_mm_set1_ps" if bcast else "_mm_set_ss", t, [(f, "")])
            have, tok = "f", t
        else:
            tok = "%s:%s" % (self.var_read(k, r), VT[have])
        if have != kind:
            t = self.vtemp(VT[kind])
            self.intrin(k, CASTN[(have, kind)], t, [(tok, "")])
            tok = t
        return tok

    def vwrite(self, k, op, kind, emit_value):
        """Write a vector of kind into register op: emit_value(dst token) emits it; a web of the other kind gets
        a cast."""
        r = self.md.reg_name(op.reg)
        have = self.vkind_w(k, r)
        if have is None and kind in ("f", "d"):       # only the low lane is read later: a scalar
            t = self.vtemp(VT[kind])
            emit_value(t)
            ty = "e004" if kind == "f" else "e008"
            self.intrin(k, "_mm_cvtss_f32" if kind == "f" else "_mm_cvtsd_f64", "%s:%s" % (self.var_written(k, r), ty),
                        [(t, "")])
            return
        if have is None:
            raise Unsupported("vector written to a scalar web")
        d = "%s:%s" % (self.var_written(k, r), VT[have])
        if have == kind:
            emit_value(d)
            return
        t = self.vtemp(VT[kind])
        emit_value(t)
        self.intrin(k, CASTN[(kind, have)], d, [(t, "")])

    def xread(self, k, r, ty):
        """xmm register r read as a scalar of type ty: a vector web gives its low lane."""
        kind = self.vkind_r(k, r) if self.vk else None
        if not kind:
            return "%s:%s" % (self.var_read(k, r), ty)
        if ty == "e008":
            v = self.vread(k, self.fake_reg(r), "d")
            t = self.vtemp("e008")
            self.intrin(k, "_mm_cvtsd_f64", t, [(v, "")])
            return t
        if ty != "e004":
            raise Unsupported("%s from a vector" % ty)
        v = self.vread(k, self.fake_reg(r), "f")
        t = self.vtemp("e004")
        self.intrin(k, "_mm_cvtss_f32", t, [(v, "")])
        return t

    def fake_reg(self, r):
        class O:
            pass
        o = O()
        o.type, o.reg, o.size = X.X86_OP_REG, next(x for x in range(1, 300) if self.md.reg_name(x) == r), 16
        return o

    def vec_insn(self, k, i):
        """Lift i as vector code when it is packed or touches a vector web; False: the scalar path takes it."""
        m, ops = i.mnemonic, i.operands
        if not self.vk:
            return False
        xs = self.xmm_ops(i)
        touch = any((n == 0 and self.vkind_w(k, self.md.reg_name(ops[n].reg))) or
                    ((k, self.md.reg_name(ops[n].reg)) in self.reach_defs and
                     self.vkind_r(k, self.md.reg_name(ops[n].reg))) for n in xs)
        zero = m in ("xorps", "pxor") and ops[1].type == X.X86_OP_REG and ops[0].reg == ops[1].reg
        zero = zero or m == "xorpd" and ops[1].type == X.X86_OP_REG and ops[0].reg == ops[1].reg
        if m in PACKED and not ((m in NEUTRAL and ops[1].type == X.X86_OP_MEM or m == "sqrtps" or zero or
                                 m in PD_LOGIC) and not touch):
            name, form, kin, kout = PACKED[m]
            if m in ("xorps", "pxor", "xorpd") and ops[1].type == X.X86_OP_REG and ops[0].reg == ops[1].reg:
                self.vwrite(k, ops[0], kout, lambda d: self.intrin(k, SETZERO[kout], d, []))
                return True
            if form == "bin":
                a, b = self.vread(k, ops[0], kin), self.vread(k, ops[1], kin)
                self.vwrite(k, ops[0], kout, lambda d: self.intrin(k, name, d, [(a, ""), (b, "")]))
            elif form == "bini":
                bc = m == "shufps" and ops[1].type == X.X86_OP_REG and ops[0].reg == ops[1].reg
                a = self.vread(k, ops[0], kin, bcast=bc and ops[2].imm == 0)
                b = a if bc else self.vread(k, ops[1], kin)
                if bc and ops[2].imm == 0 and not self.vkind_r(k, self.md.reg_name(ops[0].reg)):
                    self.vwrite(k, ops[0], kout, lambda d: self.emit(k, "OPASSIGN", [d], [a]))
                    return True
                self.vwrite(k, ops[0], kout, lambda d: self.intrin(k, name, d, [(a, ""), (b, ""),
                                                                                 ("%d:1004" % ops[2].imm, "")]))
            elif form == "un":
                a = self.vread(k, ops[1], kin)
                self.vwrite(k, ops[0], kout, lambda d: self.intrin(k, name, d, [(a, "")]))
            elif form == "uni":
                a = self.vread(k, ops[1], kin)
                self.vwrite(k, ops[0], kout, lambda d: self.intrin(k, name, d, [(a, ""),
                                                                                 ("%d:1004" % ops[2].imm, "")]))
            elif form == "shi":
                if ops[1].type != X.X86_OP_IMM:
                    raise Unsupported("vector shift by a register")
                a = self.vread(k, ops[0], kin)
                self.vwrite(k, ops[0], kout, lambda d: self.intrin(k, name, d, [(a, ""),
                                                                                 ("%d:1004" % ops[1].imm, "")]))
            return True
        if not touch:
            return False
        if m in ("movaps", "movups", "movdqa", "movdqu", "movapd", "movupd"):
            kind = "i" if m.startswith("movdq") else "d" if m.endswith("pd") else "f"
            una = m in ("movups", "movdqu", "movupd")
            if ops[0].type == X.X86_OP_REG and ops[1].type == X.X86_OP_REG:
                have = self.vkind_w(k, self.md.reg_name(ops[0].reg)) or kind
                a = self.vread(k, ops[1], have)
                self.vwrite(k, ops[0], have, lambda d: self.emit(k, "OPASSIGN", [d], [a]))
            elif ops[0].type == X.X86_OP_REG:
                have = self.vkind_w(k, self.md.reg_name(ops[0].reg)) or kind
                if una:
                    mt = self.opnd(k, ops[1], {"f": "e004", "d": "e008"}.get(kind, VT["i"]))
                    self.vwrite(k, ops[0], kind, lambda d: self.intrin(
                        k, {"f": "_mm_loadu_ps", "d": "_mm_loadu_pd"}.get(kind, "_mm_loadu_si128"), d,
                        [(mt, kind)]))
                else:
                    mt = self.opnd(k, ops[1], VT[have])
                    self.vwrite(k, ops[0], have, lambda d: self.emit(k, "OPASSIGN", [d], [mt]))
            else:
                have = self.vkind_r(k, self.md.reg_name(ops[1].reg)) or kind
                if una:
                    v = self.vread(k, ops[1], kind)
                    mt = self.opnd(k, ops[0], {"f": "e004", "d": "e008"}.get(kind, VT["i"]))
                    self.intrin(k, {"f": "_mm_storeu_ps", "d": "_mm_storeu_pd"}.get(kind, "_mm_storeu_si128"), None,
                                [(mt, kind), (v, "")])
                else:
                    v = self.vread(k, ops[1], have)
                    self.emit(k, "OPASSIGN", [self.opnd(k, ops[0], VT[have])], [v])
            return True
        if m == "movss" and ops[0].type == X.X86_OP_REG and ops[1].type == X.X86_OP_REG and \
                self.vkind_w(k, self.md.reg_name(ops[0].reg)) is None:
            self.emit(k, "OPASSIGN", [self.dst(k, ops[0], "e004")], [self.xread(k, self.md.reg_name(ops[1].reg), "e004")])
            return True                               # a scalar copy of the low lane
        if m == "movss":
            if ops[0].type == X.X86_OP_REG and ops[1].type == X.X86_OP_REG:
                a, b = self.vread(k, ops[0], "f"), self.vread(k, ops[1], "f")
                self.vwrite(k, ops[0], "f", lambda d: self.intrin(k, "_mm_move_ss", d, [(a, ""), (b, "")]))
            elif ops[0].type == X.X86_OP_REG:
                mt = self.opnd(k, ops[1], "e004")
                self.vwrite(k, ops[0], "f", lambda d: self.intrin(k, "_mm_load_ss", d, [(mt, "f")]))
            else:
                v = self.vread(k, ops[1], "f")
                self.intrin(k, "_mm_store_ss", None, [(self.opnd(k, ops[0], "e004"), "f"), (v, "")])
            return True
        if m == "movsd" and (ops[0].type == X.X86_OP_MEM) != (ops[1].type == X.X86_OP_MEM):
            if ops[0].type == X.X86_OP_MEM:                 # the low two lanes stored
                t = self.vread(k, ops[1], "d")
                self.intrin(k, "_mm_store_sd", None, [(self.opnd(k, ops[0], "e008"), "d"), (t, "")])
            else:
                mt = self.opnd(k, ops[1], "e008")
                self.vwrite(k, ops[0], "d", lambda d: self.intrin(k, "_mm_load_sd", d, [(mt, "d")]))
            return True
        if m == "movsd" and ops[0].type == X.X86_OP_REG and ops[1].type == X.X86_OP_REG:
            if self.vkind_w(k, self.md.reg_name(ops[0].reg)) is None:
                self.emit(k, "OPASSIGN", [self.dst(k, ops[0], "e008")],
                          [self.xread(k, self.md.reg_name(ops[1].reg), "e008")])
                return True
            a, b = self.vread(k, ops[0], "d"), self.vread(k, ops[1], "d")
            self.vwrite(k, ops[0], "d", lambda d: self.intrin(k, "_mm_move_sd", d, [(a, ""), (b, "")]))
            return True
        if m in SD_ON_VEC:
            a = self.vread(k, ops[0], "d")
            if ops[1].type == X.X86_OP_MEM:
                b = self.vtemp(VT["d"])
                self.intrin(k, "_mm_load_sd", b, [(self.opnd(k, ops[1], "e008"), "d")])
            else:
                b = self.vread(k, ops[1], "d")
            self.vwrite(k, ops[0], "d", lambda d: self.intrin(k, SD_ON_VEC[m], d, [(a, ""), (b, "")]))
            return True
        if m in SS_ON_VEC:
            a = self.vread(k, ops[0], "f")
            if ops[1].type == X.X86_OP_MEM:
                b = self.vtemp(VT["f"])
                self.intrin(k, "_mm_load_ss", b, [(self.opnd(k, ops[1], "e004"), "f")])
            else:
                b = self.vread(k, ops[1], "f")
            self.vwrite(k, ops[0], "f", lambda d: self.intrin(k, SS_ON_VEC[m], d, [(a, ""), (b, "")]))
            return True
        if m in ("sqrtss", "rsqrtss", "rcpss"):
            if ops[1].type == X.X86_OP_REG and ops[1].reg == ops[0].reg:
                a = self.vread(k, ops[1], "f")
                self.vwrite(k, ops[0], "f", lambda d: self.intrin(k, "_mm_%s_ss" % m[:-2], d, [(a, "")]))
                return True
            # another source: its low lane's result under the destination's upper lanes
            # (_mm_move_ss(dst, _mm_sqrt_ss(src)), which cl folds into the one instruction)
            if ops[1].type == X.X86_OP_MEM:
                b = self.vtemp(VT["f"])
                self.intrin(k, "_mm_load_ss", b, [(self.opnd(k, ops[1], "e004"), "f")])
            else:
                b = self.vread(k, ops[1], "f")
            a = self.vread(k, ops[0], "f")
            t = self.vtemp(VT["f"])
            self.intrin(k, "_mm_%s_ss" % m[:-2], t, [(b, "")])
            self.vwrite(k, ops[0], "f", lambda d: self.intrin(k, "_mm_move_ss", d, [(a, ""), (t, "")]))
            return True
        if m == "movmskpd":
            v = self.vread(k, ops[1], "d")
            self.intrin(k, "_mm_movemask_pd", self.dst(k, ops[0]).rsplit(":", 1)[0] + ":1004", [(v, "")])
            return True
        if m == "movmskps":
            v = self.vread(k, ops[1], "f")
            self.intrin(k, "_mm_movemask_ps", self.dst(k, ops[0]).rsplit(":", 1)[0] + ":1004", [(v, "")])
            return True
        if m in ("movd", "movq"):
            w = 4 if m == "movd" else 8
            if ops[0].type == X.X86_OP_REG and self.md.reg_name(ops[0].reg).startswith("xmm"):
                src = self.opnd(k, ops[1])
                src = src.rsplit(":", 1)[0] + (":1004" if w == 4 else ":1008")
                if ops[1].type == X.X86_OP_MEM and w == 8:
                    self.vwrite(k, ops[0], "i", lambda d: self.intrin(k, "_mm_loadl_epi64", d,
                                                                      [(self.opnd(k, ops[1], VT["i"]), "i")]))
                    return True
                self.vwrite(k, ops[0], "i", lambda d: self.intrin(
                    k, "_mm_cvtsi32_si128" if w == 4 else "_mm_cvtsi64_si128", d, [(src, "")]))
            else:
                v = self.vread(k, ops[1], "i")
                if ops[0].type == X.X86_OP_MEM:
                    if w == 8:
                        self.intrin(k, "_mm_storel_epi64", None, [(self.opnd(k, ops[0], VT["i"]), "i"), (v, "")])
                        return True
                    t = self.vtemp("1004")
                    self.intrin(k, "_mm_cvtsi128_si32", t, [(v, "")])
                    self.emit(k, "OPASSIGN", [self.opnd(k, ops[0], "1004")], [t])
                    return True
                d = self.dst(k, ops[0]).rsplit(":", 1)[0] + (":1004" if w == 4 else ":1008")
                self.intrin(k, "_mm_cvtsi128_si32" if w == 4 else "_mm_cvtsi128_si64", d, [(v, "")])
            return True
        if m == "pinsrw":
            a = self.vread(k, ops[0], "i")
            src = self.opnd(k, ops[1]).rsplit(":", 1)[0] + ":1004"
            self.vwrite(k, ops[0], "i", lambda d: self.intrin(k, "_mm_insert_epi16", d,
                                                              [(a, ""), (src, ""), ("%d:1004" % ops[2].imm, "")]))
            return True
        if m == "pextrw":
            v = self.vread(k, ops[1], "i")
            self.intrin(k, "_mm_extract_epi16", self.dst(k, ops[0]).rsplit(":", 1)[0] + ":1004",
                        [(v, ""), ("%d:1004" % ops[2].imm, "")])
            return True
        if m in ("comiss", "ucomiss", "cvtss2sd", "cvttss2si", "cvtss2si", "cvtps2pd", "cvtpd2ps", "cvtdq2pd",
                 "cvtsd2ss", "cvttsd2si", "cvtsd2si") or m in SSE_CMP:
            return False                              # scalar: the operand reads convert (xread)
        raise Unsupported("%s on a vector" % m)

    def vex_insn(self, k, i):
        """Lift 128-bit and scalar AVX/AVX2/FMA3 VEX instructions (v* mnemonics only).
        Tightly scoped so non-AVX SSE/x64 paths are untouched."""
        m, ops = i.mnemonic, i.operands
        if not m.startswith("v"):
            return False
        for op in ops:
            if op.type == X.X86_OP_REG and self.md.reg_name(op.reg).startswith(("ymm", "zmm")):
                raise Unsupported("256/512-bit VEX %s" % m)
        xs = self.xmm_ops(i)
        touch = bool(self.vk) and any((n == 0 and self.vkind_w(k, self.md.reg_name(ops[n].reg))) or
                                      (n > 0 and (k, self.md.reg_name(ops[n].reg)) in self.reach_defs and
                                       self.vkind_r(k, self.md.reg_name(ops[n].reg))) for n in xs)
        # 1. Zero idioms: vxorps/vxorpd/vpxor d, s, s
        if m in ("vxorps", "vxorpd", "vpxor") and len(ops) == 3 and \
                ops[1].type == X.X86_OP_REG and ops[2].type == X.X86_OP_REG and ops[1].reg == ops[2].reg:
            if self.vk and self.vkind_w(k, self.md.reg_name(ops[0].reg)):
                kout = "i" if m == "vpxor" else "d" if m == "vxorpd" else "f"
                self.vwrite(k, ops[0], kout, lambda d: self.intrin(k, SETZERO[kout], d, []))
            else:
                ty = "e008" if m in ("vxorpd", "vpxor") else "e004"
                self.emit(k, "OPASSIGN", [self.dst(k, ops[0], ty)], ["0:%s" % ty])
            return True
        # 2. FMA3: v(fmadd|fmsub|fnmadd|fnmsub)(132|213|231)(ss|sd|ps|pd)
        if m in VEX_FMA and len(ops) == 3:
            name, perm, kind, scalar = VEX_FMA[m]
            if not scalar or touch:
                def fma_op(op):
                    if scalar and op.type == X.X86_OP_MEM:
                        t = self.vtemp(VT[kind])
                        lt = "e004" if kind == "f" else "e008"
                        self.intrin(k, "_mm_load_ss" if kind == "f" else "_mm_load_sd", t, [(self.opnd(k, op, lt), kind)])
                        return t
                    return self.vread(k, op, kind)
                args = [fma_op(ops[p]) for p in perm]
                self.vwrite(k, ops[0], kind, lambda d: self.intrin(k, name, d, [(a, "") for a in args]))
            else:
                ty = "e004" if kind == "f" else "e008"
                def sc_wrap(op):
                    t = self.vtemp(VT[kind])
                    if op.type == X.X86_OP_MEM:
                        self.intrin(k, "_mm_load_ss" if kind == "f" else "_mm_load_sd", t, [(self.opnd(k, op, ty), kind)])
                    else:
                        self.intrin(k, "_mm_set_ss" if kind == "f" else "_mm_set_sd", t, [(self.opnd(k, op, ty), "")])
                    return t
                args = [sc_wrap(ops[p]) for p in perm]
                tv = self.vtemp(VT[kind])
                self.intrin(k, name, tv, [(a, "") for a in args])
                self.intrin(k, "_mm_cvtss_f32" if kind == "f" else "_mm_cvtsd_f64", self.dst(k, ops[0], ty), [(tv, "")])
            return True
        # 3. 128-bit packed VEX ops (3-operand bin/bini or 2-operand un/uni/shi)
        if m in VEX_PACKED and (touch or m not in VEX_NEUTRAL or len(ops) == 3):
            name, form, kin, kout = VEX_PACKED[m]
            if form == "bin" and len(ops) == 3:
                a, b = self.vread(k, ops[1], kin), self.vread(k, ops[2], kin)
                self.vwrite(k, ops[0], kout, lambda d: self.intrin(k, name, d, [(a, ""), (b, "")]))
                return True
            if form == "bini" and len(ops) == 4:
                a, b = self.vread(k, ops[1], kin), self.vread(k, ops[2], kin)
                self.vwrite(k, ops[0], kout, lambda d: self.intrin(k, name, d, [(a, ""), (b, ""), ("%d:1004" % ops[3].imm, "")]))
                return True
            if form == "un" and len(ops) == 2:
                a = self.vread(k, ops[1], kin)
                self.vwrite(k, ops[0], kout, lambda d: self.intrin(k, name, d, [(a, "")]))
                return True
            if form == "uni" and len(ops) == 3:
                a = self.vread(k, ops[1], kin)
                self.vwrite(k, ops[0], kout, lambda d: self.intrin(k, name, d, [(a, ""), ("%d:1004" % ops[2].imm, "")]))
                return True
            if form == "shi" and len(ops) == 3 and ops[2].type == X.X86_OP_IMM:
                a = self.vread(k, ops[1], kin)
                self.vwrite(k, ops[0], kout, lambda d: self.intrin(k, name, d, [(a, ""), ("%d:1004" % ops[2].imm, "")]))
                return True
        # 4. 128-bit VEX vector moves (vmovaps/vmovups/vmovdqa/vmovdqu/vmovapd/vmovupd)
        if m in VEX_VEC_MOVES and len(ops) == 2:
            if not touch and not any(op.type == X.X86_OP_MEM and op.size == 16 for op in ops):
                ty = VEX_MOVES[m]
                if ty in ("e004", "e008"):
                    if m in ("vmovaps", "vmovups") and ops[1].type == X.X86_OP_REG:
                        sr = self.md.reg_name(ops[1].reg)
                        ty = self.xmm_ty_at(k, sr)
                        if ty == "e004" and ops[0].type == X.X86_OP_REG:
                            dr = self.md.reg_name(ops[0].reg)
                            if any(self.sse_ty(self.ins[kk]) == "e008" for (kk, rr), ds in self.reach_defs.items()
                                   if rr == dr and (k, dr) in ds and isinstance(kk, int)):
                                ty = "e008"
                    self.emit(k, "OPASSIGN", [self.dst(k, ops[0], ty)], [self.opnd(k, ops[1], ty)])
                    return True
            bm = m[1:]
            kind = "i" if bm.startswith("movdq") else "d" if bm.endswith("pd") else "f"
            una = bm in ("movups", "movdqu", "movupd")
            if ops[0].type == X.X86_OP_REG and ops[1].type == X.X86_OP_REG:
                have = self.vkind_w(k, self.md.reg_name(ops[0].reg)) or kind
                a = self.vread(k, ops[1], have)
                self.vwrite(k, ops[0], have, lambda d: self.emit(k, "OPASSIGN", [d], [a]))
            elif ops[0].type == X.X86_OP_REG:
                have = self.vkind_w(k, self.md.reg_name(ops[0].reg)) or kind
                if una:
                    mt = self.opnd(k, ops[1], {"f": "e004", "d": "e008"}.get(kind, VT["i"]))
                    self.vwrite(k, ops[0], kind, lambda d: self.intrin(
                        k, {"f": "_mm_loadu_ps", "d": "_mm_loadu_pd"}.get(kind, "_mm_loadu_si128"), d, [(mt, kind)]))
                else:
                    mt = self.opnd(k, ops[1], VT[have])
                    self.vwrite(k, ops[0], have, lambda d: self.emit(k, "OPASSIGN", [d], [mt]))
            else:
                have = self.vkind_r(k, self.md.reg_name(ops[1].reg)) or kind
                if una:
                    v = self.vread(k, ops[1], kind)
                    mt = self.opnd(k, ops[0], {"f": "e004", "d": "e008"}.get(kind, VT["i"]))
                    self.intrin(k, {"f": "_mm_storeu_ps", "d": "_mm_storeu_pd"}.get(kind, "_mm_storeu_si128"), None,
                                [(mt, kind), (v, "")])
                else:
                    v = self.vread(k, ops[1], have)
                    self.emit(k, "OPASSIGN", [self.opnd(k, ops[0], VT[have])], [v])
            return True
        # 5. Scalar VEX moves: vmovss / vmovsd (2-op mem<->reg or 3-op reg,reg,reg)
        if m in ("vmovss", "vmovsd"):
            ty, kind = ("e004", "f") if m == "vmovss" else ("e008", "d")
            if len(ops) == 3:
                if touch and self.vkind_w(k, self.md.reg_name(ops[0].reg)):
                    a, b = self.vread(k, ops[1], kind), self.vread(k, ops[2], kind)
                    self.vwrite(k, ops[0], kind, lambda d: self.intrin(
                        k, "_mm_move_ss" if kind == "f" else "_mm_move_sd", d, [(a, ""), (b, "")]))
                else:
                    self.emit(k, "OPASSIGN", [self.dst(k, ops[0], ty)], [self.opnd(k, ops[2], ty)])
                return True
            if len(ops) == 2:
                if touch:
                    if ops[0].type == X.X86_OP_REG:
                        mt = self.opnd(k, ops[1], ty)
                        self.vwrite(k, ops[0], kind, lambda d: self.intrin(
                            k, "_mm_load_ss" if kind == "f" else "_mm_load_sd", d, [(mt, kind)]))
                    else:
                        v = self.vread(k, ops[1], kind)
                        self.intrin(k, "_mm_store_ss" if kind == "f" else "_mm_store_sd", None,
                                    [(self.opnd(k, ops[0], ty), kind), (v, "")])
                else:
                    self.emit(k, "OPASSIGN", [self.dst(k, ops[0], ty)], [self.opnd(k, ops[1], ty)])
                return True
        # 6. Scalar VEX 3-operand arithmetic: vaddss/vsubss/vmulss/vdivss + sd
        if m in VEX_SCALAR_OPS and len(ops) == 3:
            op, ty = VEX_SCALAR_OPS[m]
            self.emit(k, op, [self.dst(k, ops[0], ty)], [self.opnd(k, ops[1], ty), self.opnd(k, ops[2], ty)])
            return True
        # 7. Scalar VEX min/max: vminss/vmaxss/vminsd/vmaxsd
        if m in VEX_SCALAR_MINMAX and len(ops) == 3:
            iname, kind, ty = VEX_SCALAR_MINMAX[m]
            t1, t2, t3 = self.vtemp(VT[kind]), self.vtemp(VT[kind]), self.vtemp(VT[kind])
            self.intrin(k, "_mm_set_ss" if kind == "f" else "_mm_set_sd", t1, [(self.opnd(k, ops[1], ty), "")])
            if ops[2].type == X.X86_OP_MEM:
                self.intrin(k, "_mm_load_ss" if kind == "f" else "_mm_load_sd", t2, [(self.opnd(k, ops[2], ty), kind)])
            else:
                self.intrin(k, "_mm_set_ss" if kind == "f" else "_mm_set_sd", t2, [(self.opnd(k, ops[2], ty), "")])
            self.intrin(k, iname, t3, [(t1, ""), (t2, "")])
            self.intrin(k, "_mm_cvtss_f32" if kind == "f" else "_mm_cvtsd_f64", self.dst(k, ops[0], ty), [(t3, "")])
            return True
        raise Unsupported("vex %s" % m)

    # ---- the driver
    def run(self):
        self.blocks()
        self.reaching()
        self.real_maybe = set()
        self.find_tls()
        pro = self.prologue()
        self.pro = pro
        self.find_out_slots()
        self.find_frame_region()
        # what the function reads of its own arguments (before the bodies are lifted: arity of tail calls)
        self.reg_params = set()
        for k, i in enumerate(self.ins):
            if k in pro:
                continue
            for r in self.acc[k][0]:
                if (r in ARGR or r in ARGX) and ("entry", r) in self.reach_defs.get((k, r), set()):
                    self.reg_params.add(ARGR.index(r) if r in ARGR else ARGX.index(r))
        # Track incoming integer registers that are actually dereferenced (used in non-lea memory operands)
        mem_ptr_params = set()
        for k, i in enumerate(self.ins):
            if k in pro or i.mnemonic == "lea":
                continue
            for op in i.operands:
                if op.type == X.X86_OP_MEM:
                    for mr in (op.mem.base, op.mem.index):
                        if mr:
                            cr = canon(self.md.reg_name(mr))
                            if cr in ARGR and ("entry", cr) in self.reach_defs.get((k, cr), set()):
                                mem_ptr_params.add(cr)
        for k, i in enumerate(self.ins):
            if k in pro:
                continue
            for r in self.acc[k][0]:
                if (r in ARGR or r in ARGX) and ("entry", r) in self.reach_defs.get((k, r), set()):
                    p = (ARGR.index(r) if r in ARGR else ARGX.index(r))
                    op = next((o for o in i.operands if o.type == X.X86_OP_REG and
                               canon(self.md.reg_name(o.reg)) == r), None)
                    if r in ARGX:
                        if i.mnemonic in ("vmovaps", "vmovups", "movaps", "movups") and \
                                all(o.type == X.X86_OP_REG for o in i.operands):
                            continue
                        self.args_read.setdefault(p, self.src_ty(i) if self.is_sse(i) else "e004")
                    else:
                        sz = op.size if op is not None else 8
                        if op is None:          # an address register: a pointer (except 32-bit arithmetic lea)
                            sz = 4 if (i.mnemonic == "lea" and i.operands and i.operands[0].size == 4 and
                                       r not in mem_ptr_params) else 8
                        self.args_read.setdefault(p, "1008" if sz == 8 else "1004" if sz == 4 else
                                                  RTY.get(sz, "1008"))
            for op in i.operands:
                if op.type == X.X86_OP_MEM:
                    fo = self.frame_off(k, op, self.rsp_at[k], self.rbp_at[k])
                    if fo is not None and fo >= 8 and k not in pro:
                        p = (fo - 8) // 8 if fo < 0x28 else 4 + (fo - 0x28) // 8
                        if fo >= 0x28 or p in self.spilled or p in self.reg_params:
                            self.args_read.setdefault(p, MTY.get(op.size, "1008"))
        for p in sorted(self.reg_params):
            if p not in self.args_read:
                # An XMM param read only by untyped register copies (vmovaps/movaps) before a typed use
                r = ARGX[p]
                found = None
                for k, i in enumerate(self.ins):
                    if k in pro or i.mnemonic not in ("vmovaps", "vmovups", "movaps", "movups"):
                        continue
                    if r in self.acc[k][0] and ("entry", r) in self.reach_defs.get((k, r), set()) and \
                            i.operands and i.operands[0].type == X.X86_OP_REG:
                        dr = self.md.reg_name(i.operands[0].reg)
                        if any(self.sse_ty(self.ins[kk]) == "e008" for (kk, rr), ds in self.reach_defs.items()
                               if rr == dr and (k, dr) in ds and isinstance(kk, int)):
                            found = "e008"
                            break
                self.args_read[p] = found or "e004"
        self.own_arity = max(list(self.args_read) + [-1]) + 1
        # pass 1: decide call arguments and returns (which maybe-reads are real), then the webs
        self.call_toks = {}
        for k, i in enumerate(self.ins):
            if i.mnemonic == "call" or self.is_tailjmp(i):
                self.call_toks[k] = None
        self.decide_calls()
        # an argument passed on untouched (the caller's rdx still in rdx at a call that takes 3): a parameter
        for (k, r) in self.real_maybe:
            if (r in ARGR or r in ARGX) and self.entry_only(k, r):
                p = ARGR.index(r) if r in ARGR else ARGX.index(r)
                self.args_read.setdefault(p, "1008" if r in ARGR else self.xmm_ty_at(k, r))
                self.reg_params.add(p)
        self.own_arity = max(list(self.args_read) + [-1]) + 1
        # a recursive call passes more arguments than the body reads: the source declared them (unused here);
        # their types are the call's (unit lifts again with `selfsig`)
        for p, t in enumerate(self.opts.get("selfsig") or ()):
            if p >= self.own_arity:
                self.args_read.setdefault(p, {"float": "e004", "double": "e008"}.get(t, "1008"))
        self.own_arity = max(list(self.args_read) + [-1]) + 1
        self.decide_ret()
        self.find_divs()
        self.webs()
        self.mark_vectors()
        self.call_pre = {}
        for k in self.call_toks:
            n0 = len(self.lines)
            self.call_toks[k] = self.call_args(k, tail=self.ins[k].mnemonic == "jmp")
            # what reading the arguments emitted (a float taken from a vector web: _mm_cvtss_f32) belongs at the
            # call, not before the body, where it read values not yet set (C4700; a peer session, 2026-12-04)
            self.call_pre[k] = self.lines[n0:]
            del self.lines[n0:]
        self.lift_body()
        self.rv_copies()
        # cl gives an address-taken local the first home slot no parameter has: a local in home slot h means
        # the source declared h parameters (the ones past what the code reads are unused)
        hs = sorted({int(m) for l in self.lines for m in re.findall(r"\b_lh(\d+)", l)})
        if hs and hs[0] > self.own_arity and not self.opts.get("nopad"):
            self.own_arity = hs[0]
        return self.lines

    def decide_calls(self):
        for k in self.call_toks:
            self.call_args(k, tail=self.ins[k].mnemonic == "jmp", decide=True)

    def decide_ret(self):
        """rax / xmm0 at a ret is the return value when every path writes it in this function (a call's result
        counts: `call f; ret` is `return f()` when some other ret returns a value of its own)."""
        rets = [k for k, i in enumerate(self.ins) if self.is_ret(i)]
        tails = [k for k in self.call_toks if self.ins[k].mnemonic == "jmp"]
        own = lambda k, r: any(d[0] not in ("entry", "undef") and self.ins[d[0]].mnemonic != "call"
                               for d in self.reach_defs.get((k, r), set()))
        any_x = any(own(k, "xmm0") for k in rets)
        any_r = any(own(k, "rax") for k in rets)
        self.ret_reg = "xmm0" if any_x and not any_r else "rax" if any_r else None
        self.ret_both = any_x and any_r
        # ambiguous: rax left over from a call on some path, or own defs that are read elsewhere too
        clob = any(any(d[0] not in ("entry", "undef") and self.ins[d[0]].mnemonic == "call"
                       for d in self.reach_defs.get((k, "rax"), set())) for k in rets) or bool(tails)
        self.ret_ambiguous = clob or self.ret_reg is not None
        mode = self.opts.get("ret")
        if mode == "void":
            self.ret_reg = None
        elif mode == "rax":
            self.ret_reg = "rax"
        elif mode == "xmm0":
            self.ret_reg = "xmm0"
        if self.ret_reg:
            for k in rets:
                self.real_maybe.add((k, self.ret_reg))
        self.ret_byte = self.ret_reg == "rax" and not self.opts.get("retwide") and self.byte_ret(rets)
        self.ret_word = self.ret_reg == "rax" and not self.opts.get("retwide") and not self.ret_byte and \
            not self.opts.get("noretword") and self.byte_ret(rets, 2)

    def byte_ret(self, rets, width=1):
        """A byte result (bool / unsigned char): some ret's rax is written as al alone (`mov al, 1`, `xor al, al`,
        setcc) and every other one is that or a zero-extension of a byte (`movzx eax, bl`: cl's return of a bool
        variable). A 32-bit return of the same values would be `mov eax, 1` / `xor eax, eax`. width=2: the same for
        a 16-bit result (`xor ax, ax`, `mov ax, word ptr [m]`: unsigned short). A call's result that reaches a ret
        only on the zero arm of its own test (`call f; test rax, rax; je R`, R returning rax as it is) is cl reusing
        the known 0 for the `return 0` of either."""
        kinds = set()
        for k in rets:
            for d in self.reach_defs.get((k, "rax"), set()):
                if d[0] in ("entry", "undef"):
                    return False
                i = self.ins[d[0]]
                ops = i.operands
                if i.mnemonic == "call" and not self.opts.get("noretzero") and \
                        (self.zero_arm(d[0], k) or width == 1 and self.byte_uses(d[0])):
                    continue
                if not ops or ops[0].type != X.X86_OP_REG or canon(self.md.reg_name(ops[0].reg)) != "rax":
                    return False
                if ops[0].size == width and not (i.mnemonic.startswith("set") and self.setcc_wide(d[0])):
                    kinds.add("b")
                elif i.mnemonic == "movzx" and len(ops) == 2 and ops[1].size == width:
                    kinds.add("z")
                else:
                    return False
        return "b" in kinds

    def byte_uses(self, kc):
        """The result of the call at kc is read, and only as al (`test al, al`) or at a ret: a bool callee."""
        B8 = {"al"}
        n = 0
        for (k2, r2), ds in self.reach_defs.items():
            if r2 != "rax" or (kc, "rax") not in ds or not isinstance(k2, int):
                continue
            j = self.ins[k2]
            if self.is_ret(j):
                continue
            rd = [x for x in j.operands if x.type == X.X86_OP_REG and canon(self.md.reg_name(x.reg)) == "rax"]
            if not rd or any(self.md.reg_name(x.reg) not in B8 for x in rd) or j.mnemonic == "call" or \
                    any(x.type == X.X86_OP_MEM for x in j.operands):
                return False
            n += 1
        return n > 0

    def zero_arm(self, kc, kr):
        """The ret at kr is reached from the call at kc only through `test rax, rax` / `test eax, eax` and a je to
        the ret's block (rax is 0 there)."""
        b = next((b for b in self.bl if kr in b), None)
        if b is None or any(self.ins[j].mnemonic != "mov" and "rax" in self.acc[j][1] for j in b if j < kr):
            return False
        t = self.ins[b[0]].address
        jes = [j for j, i in enumerate(self.ins) if i.mnemonic == "je" and i.operands and
               i.operands[0].type == X.X86_OP_IMM and i.operands[0].imm == t]
        if not jes:
            return False
        for j in jes:
            tz = self.ins[j - 1] if j else None
            if tz is None or tz.mnemonic != "test" or tz.op_str not in ("rax, rax", "eax, eax"):
                return False
            if (kc, "rax") not in self.reach_defs.get((j - 1, "rax"), set()):
                return False
        # no other way in: the block before does not fall through into it
        if b[0] and not (self.ins[b[0] - 1].mnemonic == "jmp" or self.is_ret(self.ins[b[0] - 1]) or b[0] - 1 in jes):
            return False
        return True

    def rv_copies(self):
        """`t1999 = <def>` after the IL of every instruction whose rax value reaches a ret (retvar)."""
        if not getattr(self, "rv_defs", None):
            return
        w = self.ret_ty or "1008"
        last = {}
        for n, l in enumerate(self.lines):
            if l.startswith("I "):
                last[int(l.split()[1], 16)] = n
        ins_at = []
        for k, r in sorted(self.rv_defs):
            a = self.ins[k].address
            if a not in last:
                continue
            i = self.ins[k]
            dw = RTY.get(i.operands[0].size, w) if i.operands and i.operands[0].type == X.X86_OP_REG and \
                i.mnemonic != "call" else w
            src = "%s:%s" % (self.var_written(k, "rax"), dw)
            ins_at.append((last[a], "I %x OPASSIGN 0 0 | t1999:%s <- %s" % (a, w, src)))
        for n, l in sorted(ins_at, reverse=True):
            at = n + 1
            # not after a branch or goto the def's instruction ended with (a call's result, then its jmp)
            self.lines.insert(at, l)

    def byte_webs(self, width=1):
        """Web names (t10xx) whose every def writes a byte (mov r8, .. / xor r8, r8 / movzx r, byte / setcc) and
        whose every read is an 8-bit register read: the source's unsigned char / bool. Typed wider, cl allocates the
        web as a dword (a zero def becomes `mov ecx, edi` instead of `xor cl, cl`; docs/c2/immcand.md 7). width=2:
        the same for 16-bit webs (unsigned short; wider, a compare of it is `cmp ecx, 10`, not `cmp cx, 10`)."""
        B8 = {"al", "bl", "cl", "dl", "sil", "dil", "bpl", "spl"} | {"r%db" % n for n in range(8, 16)}
        if width == 2:
            B8 = {"ax", "bx", "cx", "dx", "si", "di", "bp", "sp"} | {"r%dw" % n for n in range(8, 16)}
        def byte_def(k, r):
            i = self.ins[k]
            o = i.operands
            if not o or o[0].type != X.X86_OP_REG or canon(self.md.reg_name(o[0].reg)) != r:
                return False
            if o[0].size == width:
                return not (width == 1 and i.mnemonic.startswith("set") and self.setcc_wide(k))
            if width == 1 and i.mnemonic == "xor" and len(o) == 2 and o[1].type == X.X86_OP_REG and \
                    o[1].reg == o[0].reg:
                return "zero"            # `xor edi, edi`: cl's 0 arm of a bool built from || / && (mov dil, 1)
            return i.mnemonic == "movzx" and len(o) == 2 and o[1].size == width
        defs, ok, real = {}, {}, set()
        for key in list(self.names):
            if not isinstance(key[0], int):
                continue
            root = self.find(key)
            nm = self.names.get(root)
            if not nm or not nm.startswith("t"):     # a web (t1001..; over 999 webs, t2000.. too)
                continue
            defs.setdefault(nm, []).append(key)
            bd = byte_def(*key)
            ok[nm] = ok.get(nm, True) and bool(bd)
            if bd is True:
                real.add(nm)
        for ds in self.reach_defs.values():      # a byte write (`mov dil, 1`) joins the web of the zero before it
            for d in ds:
                if isinstance(d[0], int) and byte_def(*d) is True:
                    real.add(self.names.get(self.find(d)))
        for nm in ok:
            if nm not in real:
                ok[nm] = False           # a web of 32-bit zeroes only is not a byte web
        for (k, r), ds in self.reach_defs.items():
            if not isinstance(k, int) or not ds:
                continue
            nms = {self.names.get(self.find(d)) for d in ds}
            for nm in nms:
                if nm not in ok or not ok[nm]:
                    continue
                i = self.ins[k]
                rd = [x for x in i.operands if x.type == X.X86_OP_REG and canon(self.md.reg_name(x.reg)) == r]
                mem = [x for x in i.operands if x.type == X.X86_OP_MEM and
                       r in (canon(self.md.reg_name(x.mem.base)) if x.mem.base else None,
                             canon(self.md.reg_name(x.mem.index)) if x.mem.index else None)]
                if mem or not rd or any(self.md.reg_name(x.reg) not in B8 for x in rd):
                    if r in self.acc[k][0] or rd or mem:
                        ok[nm] = False
        return sorted(n for n, v in ok.items() if v)

    def masked_byte_cmp(self, k):
        """`and eax, 0x8f; cmp al, 9`: a byte compare of a register whose every reaching def is a 32-bit `and` with
        a mask below 0x100 is the source's 32-bit compare `(x & 0x8f) == 9`; cl compares the low byte because the
        rest is known zero (shorter). Lifted as a byte compare, cl narrows the load and the `and` as well
        (`movzx eax, byte ptr [m]; and al, 0x8f`). Only where the low byte and the dword compare alike: the mask
        and the constant below 0x80, or an equality / unsigned branch after it. Returns the two operands, or None."""
        i = self.ins[k]
        ops = i.operands
        if i.mnemonic != "cmp" or len(ops) != 2 or ops[0].type != X.X86_OP_REG or ops[0].size != 1 or \
                ops[1].type != X.X86_OP_IMM:
            return None
        n = self.md.reg_name(ops[0].reg)
        if n.endswith("h"):
            return None
        r = canon(n)
        ds = self.reach_defs.get((k, r), set())
        masks = []
        for d in ds:
            if d[0] in ("entry", "undef"):
                return None
            j = self.ins[d[0]]
            o = j.operands
            if j.mnemonic != "and" or len(o) != 2 or o[0].type != X.X86_OP_REG or o[0].size != 4 or \
                    o[1].type != X.X86_OP_IMM or not 0 <= o[1].imm < 0x100:
                return None
            masks.append(o[1].imm)
        if not masks:
            return None
        nx = self.ins[k + 1] if k + 1 < len(self.ins) else None
        if (max(masks) >= 0x80 or ops[1].imm & 0x80) and \
                (nx is None or nx.mnemonic not in ("je", "jne", "ja", "jb", "jae", "jbe")):
            return None
        return "%s:2004" % self.var_read(k, r), "%d:1004" % (ops[1].imm & 0xFF)

    def setcc_wide(self, k):
        """`xor eax, eax; cmp ..; sete al`: a setcc whose register's one reaching def is a 32-bit `xor` of itself
        (placed before the compare, which it would clobber otherwise) is cl's int-wide compare result (`int r = a ==
        b;`, a function returning int). A byte result is the bare `sete al`. The compare's operand that reads the
        zero register is cl's own substitution of the literal 0 (docs/c2/immcand.md 7.3)."""
        if self.opts.get("nosetwide"):
            return False
        o = self.ins[k].operands
        if not o or o[0].type != X.X86_OP_REG or o[0].size != 1 or self.md.reg_name(o[0].reg).endswith("h"):
            return False
        r = canon(self.md.reg_name(o[0].reg))
        ds = self.reach_defs.get((k, r), set())
        if len(ds) != 1:
            return False
        d = next(iter(ds))[0]
        if not isinstance(d, int):
            return False
        z = self.ins[d]
        return z.mnemonic == "xor" and len(z.operands) == 2 and z.operands[0].type == X.X86_OP_REG and \
            z.operands[0].size == 4 and z.operands[1].type == X.X86_OP_REG and z.operands[0].reg == z.operands[1].reg

    def word_pair(self, k, op, v):
        """`mov word ptr [m], imm16` as two byte stores [(dst, value)]: cl 17.00 never stores a 16-bit immediate
        (a length-changing prefix; it loads the value into a register, docs/c2/immcand.md 7.1), so the original's
        word immediate is two adjacent byte stores it combined. None for a named frame slot (a home slot or a
        scalar local: split, the halves would be two variables)."""
        t = self.opnd(k, op, "2001")
        base, ty = t.rsplit(":", 1)
        if base.startswith("[") and base.endswith("]"):
            terms = base[1:-1].split("+")
            if re.fullmatch(r"-?\d+", terms[-1]) and len(terms) > 1:
                hi = "[%s]" % "+".join(terms[:-1] + ["%d" % (int(terms[-1]) + 1)])
            else:
                hi = "[%s+1]" % base[1:-1]
        else:
            g = re.fullmatch(r"\?g_([0-9a-f]+)@@3HA", base)
            if not g:
                return None
            hi = "?g_%x@@3HA" % (int(g.group(1), 16) + 1)
        return [(t, v & 0xFF), ("%s:2001" % hi, v >> 8)]

    def zero_reg(self, k, r):
        """Register r at k holds 0: its one reaching def is `xor r, r` (any width)."""
        ds = self.reach_defs.get((k, r), set())
        if len(ds) != 1:
            return False
        d = next(iter(ds))[0]
        if d in ("entry", "undef") or not isinstance(d, int):
            return False
        z = self.ins[d]
        return z.mnemonic == "xor" and len(z.operands) == 2 and z.operands[0].type == X.X86_OP_REG and \
            z.operands[1].type == X.X86_OP_REG and z.operands[0].reg == z.operands[1].reg

    def is_zero(self, k, op):
        """op (a register operand at k) holds 0: `xor z, z` is its one reaching def."""
        if op.type != X.X86_OP_REG:
            return False
        ds = self.reach_defs.get((k, canon(self.md.reg_name(op.reg))), set())
        if len(ds) != 1:
            return False
        d = next(iter(ds))[0]
        if d in ("entry", "undef"):
            return False
        z = self.ins[d]
        return z.mnemonic == "xor" and z.operands[0].type == X.X86_OP_REG and z.operands[1].type == X.X86_OP_REG \
            and z.operands[0].reg == z.operands[1].reg

    def zeroes(self, k, r):
        """The instruction at k sets register r to 0 (xor r, r / mov r32, zero-register)."""
        i = self.ins[k]
        if not i.operands or i.operands[0].type != X.X86_OP_REG or canon(self.md.reg_name(i.operands[0].reg)) != r:
            return False
        if i.mnemonic == "xor" and i.operands[1].type == X.X86_OP_REG and i.operands[1].reg == i.operands[0].reg:
            return True
        return i.mnemonic == "mov" and self.is_zero(k, i.operands[1])

    def nullcast_at(self, k):
        """cl's null-checked pointer adjustment (a static_cast between classes at different offsets):
             lea r, [x+D]; test x, x; jne L; <r = 0>; L:            or
             test x, x; je Z; lea r, [x+D]; jmp L; Z: <r = 0>; L:
        -> (r, x, D, instructions to skip)."""
        if self.opts.get("nonullcast"):
            return None
        ins, n = self.ins, len(self.ins)
        def lea(q):
            i = ins[q]
            if i.mnemonic != "lea" or i.operands[1].mem.index or not i.operands[1].mem.base:
                return None
            x = canon(self.md.reg_name(i.operands[1].mem.base))
            r = canon(self.md.reg_name(i.operands[0].reg))
            d = i.operands[1].mem.disp
            return (r, x, d) if d and r != x and x not in ("rsp", "rbp", "rip") and i.operands[0].size == 8 else None
        def tests(q, x):
            i = ins[q]
            return i.mnemonic == "test" and all(o.type == X.X86_OP_REG and canon(self.md.reg_name(o.reg)) == x
                                                and o.size == 8 for o in i.operands)
        if k + 3 < n:
            l = lea(k)
            if l and tests(k + 1, l[1]) and ins[k + 2].mnemonic == "jne" and \
                    ins[k + 2].operands[0].imm == ins[k + 4].address if k + 4 < n else False:
                if self.zeroes(k + 3, l[0]):
                    return l[0], l[1], l[2], [k + 1, k + 2, k + 3]
        if k + 5 < n and ins[k].mnemonic == "test" and ins[k + 1].mnemonic == "je":
            l = lea(k + 2)
            if l and tests(k, l[1]) and ins[k + 3].mnemonic == "jmp" and ins[k + 1].operands[0].imm == \
                    ins[k + 4].address and ins[k + 3].operands[0].imm == ins[k + 5].address and self.zeroes(k + 4, l[0]):
                return l[0], l[1], l[2], [k + 1, k + 2, k + 3, k + 4]
        return None

    def lift_body(self):
        flags = None
        labels = {self.ins[b[0]].address for n, b in enumerate(self.bl) if n and
                  any(n in s for s in self.succ.values())}
        sw_skip = set()
        for sw in self.switches.values():
            sw_skip |= sw["skip"] | {sw["ja"]}
        for bn, b in enumerate(self.bl):
            a0 = self.ins[b[0]].address
            if a0 in labels:
                self.lines.append("L %x" % a0)
            pending_lea = None
            self._lea_disp_adj = None
            for bi, k in enumerate(b):
                if pending_lea is not None and (not self._lea_disp_adj or k != self._lea_disp_adj[0]):
                    self._lea_disp_adj = None
                    pk, pops = pending_lea
                    pending_lea = None
                    self.lea(pk, pops)
                i = self.ins[k]
                m, ops = i.mnemonic, i.operands
                if k in self.pro or k in self.arg_store or k in self.tls_skip or k in self.div_skip:
                    continue
                nc = self.nullcast_at(k)
                if nc:
                    r, x, delta, skip = nc
                    nm = "nullcast_%s%d" % ("down" if delta < 0 else "up", abs(delta))
                    self.intrin(k, nm, "%s:1008" % self.var_written(k, r), [("%s:1008" % self.var_read(k, x), "")])
                    self.div_skip |= set(skip)
                    flags = None
                    continue
                if k in self.div_at:
                    D, ty = self.div_at[k]
                    x = self.opnd(k, ops[0])
                    q = self.temp(ty)
                    self.emit(k, "OPDIV", [q], [x.rsplit(":", 1)[0] + ":" + ty, "%d:%s" % (D, ty)])
                    self.div_q = getattr(self, "div_q", {})
                    self.div_q[k] = q
                    continue
                if k in self.div_res:
                    r, mk = self.div_res[k]
                    q = getattr(self, "div_q", {}).get(mk)
                    if q is None:
                        raise Unsupported("division result before its multiply")
                    sz = ops[0].size
                    self.emit(k, "OPASSIGN", ["%s:%s" % (self.var_written(k, r), RTY.get(sz, "1008"))], [q])
                    flags = None
                    continue
                if i.address in sw_skip:
                    continue
                sw = next((x for x in self.switches.values() if i.address == x["cmp"]), None)
                if sw is not None:
                    sw["idxtok"] = "%s:%s" % (self.var_read(k, sw["idx"]), "1004" if sw.get("signed") else "2004")
                    continue
                if i.address in self.switches:
                    sw = self.switches[i.address]
                    cases = ",".join("%d:L%x" % (v, t) for v, t in sw["cases"])
                    self.emit(k, "OPSWITCH", [], [sw["idxtok"]], "sw=%s def=L%x" % (cases, sw["default"]))
                    continue
                if m == "call" or self.is_tailjmp(i):
                    self.lift_call(k, i)
                    flags = None
                    continue
                if self.is_ret(i):
                    if self.ret_reg == "rax":
                        self.value_ret = True
                        w = "2001" if self.ret_byte else "2002" if self.ret_word else self.width_at(k, "rax")
                        self.ret_ty = w if self.ret_ty in (None, w) else "1008"
                        if self.rv_defs:
                            self.emit(k, "OPRET", [], ["t1999:%s" % w])
                        else:
                            self.emit(k, "OPRET", [], ["%s:%s" % (self.var_read(k, "rax"), w)])
                    elif self.ret_reg == "xmm0":
                        self.value_ret = True
                        t = self.xmm_ty_at(k, "xmm0")
                        self.float_ret = t
                        self.emit(k, "OPRET", [], [self.xread(k, "xmm0", t)])
                    else:
                        self.emit(k, "OPRET", [], [])
                    continue
                if m == "jmp":
                    tgt = ops[0]
                    if tgt.type == X.X86_OP_IMM:
                        # a jmp to a block that is only a jcc: that jcc tests THIS path's flags, not those of the
                        # instruction before it in memory (`dec ebp; test ebp, ebp; jmp J` with J: `jg top` shared
                        # with `test r15d, r15d` falling into it: a loop whose two arms each test their own counter,
                        # 0x1419e57d0). The jcc is duplicated here with these flags, then on to its fall-through.
                        jb = self.bstart.get(tgt.imm)
                        jx = self.bl[jb][0] if jb is not None and len(self.bl[jb]) == 1 else None
                        ji = self.ins[jx] if jx is not None else None
                        if flags and ji is not None and ji.mnemonic in CCOF and jx + 1 < len(self.ins) and \
                                ji.operands and ji.operands[0].type == X.X86_OP_IMM:
                            a, b2, fl = flags
                            cc = self.cc_of(ji.mnemonic, fl)
                            if cc is not None:
                                t = self.temp("9000")
                                self.emit(k, "OPCMP", [t], [a, b2])
                                self.emit(k, "OPBRANCH", [], ["s0:0", t, "->"], "cc=%s s0=L%x" % (cc, ji.operands[0].imm))
                                self.emit(k, "OPGOTO", [], ["s0:0", "->"], "s0=L%x" % self.ins[jx + 1].address)
                                continue
                        self.emit(k, "OPGOTO", [], ["s0:0", "->"], "s0=L%x" % tgt.imm)
                        continue
                    raise Unsupported("indirect jmp")
                if m in CCOF or m in ("jp", "jnp"):
                    if m == "jp" and k + 1 < len(self.ins) and flags and flags[2] == "f":
                        # /fp:precise: `jp T; jne T` is a != b (NaN unequal); `jp past; je Y` is a == b
                        nx = self.ins[k + 1]
                        if nx.mnemonic == "jne" and nx.operands[0].imm == ops[0].imm or \
                                nx.mnemonic == "je" and ops[0].imm == nx.address + nx.size:
                            continue
                    if m in ("jp", "jnp"):
                        raise Unsupported("parity branch (a float compare)")
                    t = self.temp("9000")
                    a, b2, fl = flags or ("0:1004", "0:1004", "i")
                    cc = self.cc_of(m, fl)
                    if cc is None:
                        raise Unsupported("%s after %s" % (m, {"f": "a float compare", "bt": "bt"}.get(fl, fl)))
                    self.emit(k, "OPCMP", [t], [a, b2])
                    self.emit(k, "OPBRANCH", [], ["s0:0", t, "->"], "cc=%s s0=L%x" % (cc, ops[0].imm))
                    continue
                if m in ("cmp", "test"):
                    a, b2 = self.opnd(k, ops[0]), self.opnd(k, ops[1])
                    wide = self.masked_byte_cmp(k)
                    if wide:
                        a, b2 = wide
                    if m == "test":
                        if a == b2:
                            b2 = "0:%s" % a.rsplit(":", 1)[1]
                            if self.opts.get("keeptest") and i.address in self.hit_set and a.endswith(":1008"):
                                t = self.temp("1008")        # a lookup's kept hit-arc test (kept_hit_tests)
                                self.intrin(k, "hold16p", t, [(a, "")])
                                a = t
                        else:
                            t = self.temp(a.rsplit(":", 1)[1])
                            self.emit(k, "and", [t], [a, b2])
                            a, b2 = t, "0:%s" % a.rsplit(":", 1)[1]
                    flags = (a, b2, "i")
                    continue
                if m in SSE_CMP or m in VEX_CMP:
                    flags = (self.opnd(k, ops[0]), self.opnd(k, ops[1]), "f")
                    continue
                if m == "mov" and ops[0].type == X.X86_OP_MEM and ops[0].size == 2 and ops[1].type == X.X86_OP_IMM \
                        and not self.opts.get("nowordpair"):
                    pair = self.word_pair(k, ops[0], ops[1].imm & 0xFFFF)
                    if pair:
                        for d, v in pair:
                            self.emit(k, "OPASSIGN", [d], ["%d:2001" % v])
                        continue
                if m in ("mov", "movzx", "movabs"):
                    s = self.opnd(k, ops[1])
                    self.emit(k, "OPASSIGN", [self.dst(k, ops[0])], [s])
                    continue
                if m in ("movsx", "movsxd"):
                    s = self.opnd(k, ops[1])
                    sty = {1: "1001", 2: "1002", 4: "1004"}[ops[1].size]
                    self.emit(k, "OPASSIGN", [self.dst(k, ops[0])], [s.rsplit(":", 1)[0] + ":" + sty])
                    continue
                if m in ("cdqe",):
                    self.emit(k, "OPASSIGN", ["%s:1008" % self.var_written(k, "rax")],
                              ["%s:1004" % self.var_read(k, "rax")])
                    continue
                if m in ("cwde",):                       # eax = (int)(short)ax
                    self.emit(k, "OPASSIGN", ["%s:1004" % self.var_written(k, "rax")],
                              ["%s:1002" % self.var_read(k, "rax")])
                    continue
                if k in self.tls_addr:
                    self.emit(k, "OPASSIGN", [self.dst(k, ops[0])], ["?gta_%x@@3HA:1008" % self.tls_addr[k]])
                    continue
                if m == "lea":
                    if not self.opts.get("nopostinc") and len(ops) == 2 and ops[0].type == X.X86_OP_REG and \
                            ops[0].size == 8 and ops[1].type == X.X86_OP_MEM and bi + 1 < len(b):
                        lr = canon(self.md.reg_name(ops[0].reg))
                        lm = ops[1].mem
                        if lr != "rsp" and lm.base and canon(self.md.reg_name(lm.base)) == lr and not lm.index and \
                                lm.disp != 0 and self.var_read(k, lr) == self.var_written(k, lr):
                            nk = b[bi + 1]
                            ni = self.ins[nk]
                            if nk not in self.pro and nk not in self.arg_store and nk not in self.tls_skip and \
                                    nk not in self.div_skip and ni.address not in sw_skip and \
                                    ni.address not in self.switches and ni.mnemonic not in ("lea", "call", "jmp") and \
                                    not ni.mnemonic.startswith("j") and not self.is_ret(ni) and \
                                    lr not in self.acc[nk][1]:
                                bad_use = any((o.type == X.X86_OP_REG and canon(self.md.reg_name(o.reg)) == lr) or
                                              (o.type == X.X86_OP_MEM and o.mem.index and
                                               canon(self.md.reg_name(o.mem.index)) == lr) or
                                              (o.type == X.X86_OP_MEM and o.mem.base and
                                               canon(self.md.reg_name(o.mem.base)) == lr and o.mem.disp != -lm.disp)
                                              for o in ni.operands)
                                has_mem = any(o.type == X.X86_OP_MEM and o.mem.base and
                                              canon(self.md.reg_name(o.mem.base)) == lr and o.mem.disp == -lm.disp
                                              for o in ni.operands)
                                if has_mem and not bad_use:
                                    pending_lea = (k, ops)
                                    self._lea_disp_adj = (nk, lr, lm.disp)
                                    continue
                    if not self.opts.get("noleamul") and len(ops) == 2 and ops[0].type == X.X86_OP_REG and \
                            ops[0].size == 4 and ops[1].type == X.X86_OP_MEM:
                        lm = ops[1].mem
                        if lm.base and lm.index and lm.scale in (2, 4, 8) and not lm.disp:
                            dr = canon(self.md.reg_name(ops[0].reg))
                            br = canon(self.md.reg_name(lm.base))
                            xr = canon(self.md.reg_name(lm.index))
                            if br != xr:
                                # cl's `x * (s+1) + y`: `lea d, [y + x*s]; ...; add d, x`
                                uses = [(kk, rr) for (kk, rr), ds in self.reach_defs.items()
                                        if rr == dr and (k, dr) in ds and (rr in self.acc[kk][0] or (kk, rr) in self.real_maybe)]
                                if len(uses) == 1 and uses[0][0] in b[bi + 1:]:
                                    nk = uses[0][0]
                                    ni = self.ins[nk]
                                    if ni.mnemonic == "add" and len(ni.operands) == 2 and \
                                            all(o.type == X.X86_OP_REG and o.size == 4 for o in ni.operands) and \
                                            canon(self.md.reg_name(ni.operands[0].reg)) == dr and \
                                            canon(self.md.reg_name(ni.operands[1].reg)) == xr:
                                        mid = b[bi + 1:b.index(nk)]
                                        safe_mid = all(dr not in self.acc[j][1] and xr not in self.acc[j][1] and
                                                       self.ins[j].mnemonic != "call" for j in mid)
                                        # Ensure add's flags are not consumed before next flag-setter or block end
                                        after = b[b.index(nk) + 1:]
                                        flag_used = False
                                        for j in after:
                                            jm = self.ins[j].mnemonic
                                            if jm.startswith(("j", "set", "cmov")) or jm in ("sbb", "adc"):
                                                flag_used = True
                                                break
                                            if jm in ("cmp", "test", "add", "sub", "and", "or", "xor", "shl", "shr",
                                                      "sar", "imul", "inc", "dec", "neg", "comiss", "ucomiss", "comisd",
                                                      "ucomisd", "call"):
                                                break
                                        if safe_mid and not flag_used:
                                            t = self.temp("2004")
                                            xv = "%s:2004" % self.var_read(k, xr)
                                            bv = "%s:2004" % self.var_read(k, br)
                                            self.emit(k, "imul", [t], [xv, "%d:1004" % (lm.scale + 1)])
                                            self.emit(nk, "add", ["%s:2004" % self.var_written(nk, dr)], [t, bv])
                                            self.div_skip.add(nk)
                                            continue
                    self.lea(k, ops)
                    continue
                if m in ARITH:
                    d = self.dst(k, ops[0])
                    if m in ("xor", "sub") and ops[0].type == X.X86_OP_REG and ops[1].type == X.X86_OP_REG and \
                            ops[0].reg == ops[1].reg:
                        self.emit(k, "OPASSIGN", [d], ["0:%s" % d.rsplit(":", 1)[1]])
                        flags = (d, "0:%s" % d.rsplit(":", 1)[1], "i")
                        continue
                    if m == "or" and ops[0].type == X.X86_OP_REG and len(ops) > 1 and ops[1].type == X.X86_OP_IMM and \
                            (ops[1].imm & ((1 << (8 * ops[0].size)) - 1)) == (1 << (8 * ops[0].size)) - 1 and \
                            not self.opts.get("orm1"):
                        # `or r, -1`: cl's short load of the constant -1 (the register's old value is not read)
                        ty = d.rsplit(":", 1)[1]
                        self.emit(k, "OPASSIGN", [d], ["-1:%s" % ("1004" if ty == "2004" else ty)])
                        flags = (d, "0:%s" % ty, "i")
                        continue
                    a = self.opnd(k, ops[0])
                    b2 = self.opnd(k, ops[1]) if len(ops) > 1 else "1:1004"
                    if m in ("shl", "shr", "sar") and len(ops) > 1 and ops[1].type == X.X86_OP_REG:
                        b2 = "%s:1004" % self.var_read(k, "rcx")    # a C shift count is an int (cl)
                    self.emit(k, ARITH[m], [d], [a, b2])
                    flags = (d, "0:%s" % d.rsplit(":", 1)[1], "i")
                    if m in ("sub",) and a.rsplit(":", 1)[0] != d.rsplit(":", 1)[0]:
                        flags = (a, b2, "i")
                    continue
                if m == "imul":
                    d = self.dst(k, ops[0])
                    if len(ops) == 3:
                        srcs = [self.opnd(k, ops[1]), self.opnd(k, ops[2])]
                    elif len(ops) == 2:
                        srcs = [self.opnd(k, ops[0]), self.opnd(k, ops[1])]
                    else:
                        self.mul1(k, i)
                        continue
                    self.emit(k, "OPMUL", [d], srcs)
                    continue
                if m in ("inc", "dec"):
                    d = self.dst(k, ops[0])
                    self.emit(k, "add" if m == "inc" else "sub", [d], [self.opnd(k, ops[0]), "1:1004"])
                    flags = (d, "0:%s" % d.rsplit(":", 1)[1], "i")
                    continue
                if m in ("neg", "not"):
                    d = self.dst(k, ops[0])
                    a = self.opnd(k, ops[0])
                    self.emit(k, m, [d], [a])
                    flags = (d, "0:%s" % d.rsplit(":", 1)[1], "i")
                    if m == "neg":                  # CF = (x != 0), ZF = (x == 0)
                        flags = (a, "0:%s" % a.rsplit(":", 1)[1], "neg")
                    continue
                if m == "sbb" and ops[0].type == X.X86_OP_REG and ops[1].type == X.X86_OP_REG and \
                        ops[0].reg == ops[1].reg:
                    # r = -(CF): all ones when the carry is set
                    a, b2, fl = flags or (None, None, None)
                    cc = self.cc_of("jb", fl) if flags else None
                    if cc is None:
                        raise Unsupported("sbb without a compare")
                    d = self.dst(k, ops[0])
                    t = self.temp("9000")
                    self.emit(k, "OPCMP", [t], [a, b2])
                    if self.opts.get("sbb") == "neg":
                        self.emit(k, "OPSETCC", [d], [t], "cc=%s" % cc)
                        self.emit(k, "neg", [d], [d])
                    else:                           # cond ? -1 : 0, cl's own reading of `c ? x : x - 1`
                        ty = d.rsplit(":", 1)[1]
                        lt = "1004" if ty == "2004" else ty
                        self.emit(k, "OPCMOV", [d], [t, "-1:%s" % lt, "0:%s" % lt], "cc=%s" % cc)
                    flags = (d, "0:%s" % d.rsplit(":", 1)[1], "i")
                    continue
                if m == "bt" and ops[0].type == X.X86_OP_REG or m == "bt" and ops[1].type == X.X86_OP_IMM:
                    a = self.opnd(k, ops[0])
                    ty = a.rsplit(":", 1)[1]
                    lt = "1008" if ty == "1008" else "1004"
                    if ops[1].type == X.X86_OP_IMM:
                        t = self.temp(ty)
                        self.emit(k, "and", [t], [a, "%d:%s" % (1 << ops[1].imm, "1008" if ops[1].imm >= 31 else lt)])
                    else:
                        b2 = "%s:1004" % self.var_read(k, canon(self.md.reg_name(ops[1].reg)))
                        t0 = self.temp(ty)
                        if self.opts.get("bt") == "mask":
                            self.emit(k, "shl", [t0], ["1:%s" % lt, b2])
                            t = self.temp(ty)
                            self.emit(k, "and", [t], [a, t0])
                        else:
                            self.emit(k, "shr" if ty[0] == "2" else "sar", [t0], [a, b2])
                            t = self.temp(ty)
                            self.emit(k, "and", [t], [t0, "1:%s" % lt])
                    flags = (t, "0:%s" % ty, "bt")
                    continue
                if self.vex_insn(k, i):
                    continue
                if self.vec_insn(k, i):
                    continue
                if m in ("movq", "movd") and ops[0].type == X.X86_OP_REG and ops[1].type == X.X86_OP_REG and \
                        canon(self.md.reg_name(ops[0].reg)) in ARGR and self.md.reg_name(ops[1].reg) in ARGX and \
                        ARGR.index(canon(self.md.reg_name(ops[0].reg))) == ARGX.index(self.md.reg_name(ops[1].reg)):
                    g = canon(self.md.reg_name(ops[0].reg))
                    real = [kk for (kk, r), ds in self.reach_defs.items() if r == g and (k, g) in ds and
                            r in self.acc[kk][0]]
                    nxt = next((kk for kk in range(k + 1, len(self.ins)) if self.ins[kk].mnemonic == "call"), None)
                    if not real and nxt is not None and (k, g) in self.reach_defs.get((nxt, g), set()):
                        self.vararg = getattr(self, "vararg", {})   # a variadic call: the double goes in both
                        p = ARGR.index(g)
                        self.vararg[nxt] = min(self.vararg.get(nxt, p), p)
                        continue
                if m == "sqrtps" and ops[1].type == X.X86_OP_REG and self.opts.get("sqrt") == "f":
                    self.intrin(k, "sqrtf", self.dst(k, ops[0], "e004"), [(self.opnd(k, ops[1], "e004"), "")])
                    continue                        # /fp:fast: sqrtf is the bare sqrtps
                if m == "sqrtps" and ops[1].type == X.X86_OP_REG:     # cl's sqrtf
                    # sqrtf(x) with errno checks becomes a call; _mm_sqrt_ps of the scalar is the bare sqrtps
                    a = self.opnd(k, ops[1], "e004")
                    t1, t2 = self.vtemp(VT["f"]), self.vtemp(VT["f"])
                    self.intrin(k, "_mm_set_ss", t1, [(a, "")])
                    self.intrin(k, "_mm_sqrt_ps", t2, [(t1, "")])
                    self.intrin(k, "_mm_cvtss_f32", self.dst(k, ops[0], "e004"), [(t2, "")])
                    continue
                if self.is_sse(i) or m in NEUTRAL:
                    flags = self.sse(k, i, flags)
                    continue
                if m.startswith("set") and ("j" + m[3:]) in CCOF or m.startswith("cmov") and ("j" + m[4:]) in CCOF:
                    jm = "j" + (m[3:] if m.startswith("set") else m[4:])
                    a, b2, fl = flags or ("0:1004", "0:1004", "i")
                    cc = self.cc_of(jm, fl)
                    if cc is None:
                        raise Unsupported("%s after %s" % (m, {"f": "a float compare", "bt": "bt"}.get(fl, fl)))
                    t = self.temp("9000")
                    self.emit(k, "OPCMP", [t], [a, b2])
                    if m.startswith("set"):
                        d = self.dst(k, ops[0])
                        if self.setcc_wide(k):
                            d = d.rsplit(":", 1)[0] + ":2004"
                        self.emit(k, "OPSETCC", [d], [t], "cc=%s" % cc)
                    else:
                        self.emit(k, "OPCMOV", [self.dst(k, ops[0])], [t, self.opnd(k, ops[1]), self.opnd(k, ops[0])],
                                  "cc=%s" % cc)
                    continue
                if m.startswith("set") or m.startswith("cmov"):
                    raise Unsupported("condition %s" % m)
                if m in ("lock inc", "lock dec", "lock xadd", "lock cmpxchg", "xchg", "lock add", "lock or",
                         "lock and", "lock xchg"):
                    self.atomic(k, i, m, ops)
                    flags = self.atomic_flags if m in ("lock cmpxchg", "lock inc", "lock dec") or \
                        getattr(self, "xadd_fused", False) else None
                    continue
                if m in ("cdq", "cqo"):
                    continue
                if m in ("idiv", "div"):
                    w = ops[0].size
                    ty = ("1" if m == "idiv" else "2") + ("008" if w == 8 else "004")
                    num = "%s:%s" % (self.var_read(k, "rax"), ty)
                    den = self.opnd(k, ops[0]).rsplit(":", 1)[0] + ":" + ty
                    self.emit(k, "OPDIV", ["%s:%s" % (self.var_written(k, "rax"), ty)], [num, den])
                    self.emit(k, "OPMOD", ["%s:%s" % (self.var_written(k, "rdx"), ty)], [num, den])
                    continue
                if m == "rdtsc":
                    # cl's __rdtsc(): rdtsc; shl rdx, 32; or rax, rdx
                    n1 = self.ins[k + 1] if k + 1 < len(self.ins) else None
                    n2 = self.ins[k + 2] if k + 2 < len(self.ins) else None
                    if n1 is None or n2 is None or (n1.mnemonic, n1.op_str) != ("shl", "rdx, 0x20") or \
                            (n2.mnemonic, n2.op_str) != ("or", "rax, rdx"):
                        raise Unsupported("rdtsc without its combine")
                    self.intrin(k, "__rdtsc", "%s:2008" % self.var_written(k + 2, "rax"), [])
                    self.div_skip |= {k + 1, k + 2}
                    continue
                if m in ("rol", "ror") and ops[0].type == X.X86_OP_REG and ops[0].size in (1, 2, 4, 8):
                    nm = {1: "_rot%s8", 2: "_rot%s16", 4: "_rot%s", 8: "_rot%s64"}[ops[0].size] % m[2]
                    ty = {1: "2001", 2: "2002", 4: "2004", 8: "2008"}[ops[0].size]
                    src = self.opnd(k, ops[0], ty)
                    if ops[1].type == X.X86_OP_IMM:
                        cnt = "%d:2001" % ops[1].imm
                    elif ops[1].type == X.X86_OP_REG and self.md.reg_name(ops[1].reg) == "cl":
                        cnt = "%s:2001" % self.var_read(k, "rcx")
                    else:
                        raise Unsupported("rotate count")
                    self.intrin(k, nm, self.dst(k, ops[0], ty), [(src, ""), (cnt, "")])
                    flags = None
                    continue
                if m in ("nop", "int3", "pause") or m.startswith(("npad", "prefetch")):
                    continue
                if m in ("mfence", "lfence", "sfence"):
                    fn = "?__lift_mm_%s@@YAXXZ" % m
                    self.emit(k, "OPCALL", [], [fn + ":1008"], "s0=" + fn)
                    continue
                if m in ("bts", "btr", "btc") and ops[1].type == X.X86_OP_IMM:
                    d = self.dst(k, ops[0])
                    ty = d.rsplit(":", 1)[1]
                    bit = 1 << ops[1].imm
                    if m == "btr":
                        mask = ~bit & ((1 << (8 * ops[0].size)) - 1)
                        mask = mask - (1 << 64) if ops[0].size == 8 and mask >> 63 else mask
                        mask = mask - (1 << 32) if ops[0].size == 4 and mask >> 31 else mask
                        self.emit(k, "and", [d], [self.opnd(k, ops[0]), "%d:%s" % (mask, ty if ty != "2004" else "1004")])
                    else:
                        self.emit(k, "or" if m == "bts" else "xor", [d],
                                  [self.opnd(k, ops[0]), "%d:%s" % (bit, ty if ty != "2004" else "1004")])
                    flags = None
                    continue
                if m == "mul" and len(ops) == 1 and self.new_size(k, i):
                    flags = None
                    continue
                if m == "mul" and len(ops) == 1:
                    self.mul1(k, i)
                    flags = None
                    continue
                if m == "stmxcsr" and ops[0].type == X.X86_OP_MEM:
                    self.intrin(k, "_mm_getcsr", self.opnd(k, ops[0], "2004"), [])
                    continue
                if m == "popcnt":
                    w = ops[0].size
                    src = self.opnd(k, ops[1], "2008" if w == 8 else "2004")
                    self.intrin(k, "__popcnt64" if w == 8 else "__popcnt", self.dst(k, ops[0]), [(src, "")])
                    flags = None
                    continue
                if m.startswith("rep ") and m[4:-1] in ("stos", "movs") and m[-1] in "bwdq":
                    ch = m[-1]
                    pty = {"b": "2001", "w": "2002", "d": "2004", "q": "2008"}[ch]
                    for r in ("rdi", "rcx", "rsi"):
                        if self.def_used(k, r):
                            raise Unsupported("%s with rdi / rcx / rsi read after" % m)
                    cnt = "%s:2008" % self.var_read(k, "rcx")
                    dp = "%s:1008" % self.var_read(k, "rdi")
                    pc = {"b": "=b", "w": "=w", "d": "=l", "q": "=q"}[ch]
                    nm = {"b": "b", "w": "w", "d": "d", "q": "q"}[ch]
                    if m[4:-1] == "stos":
                        self.intrin(k, "__stos" + nm, None, [(dp, pc), ("%s:%s" % (self.var_read(k, "rax"), pty), ""),
                                                            (cnt, "")])
                    else:
                        self.intrin(k, "__movs" + nm, None, [(dp, pc), ("%s:1008" % self.var_read(k, "rsi"), pc),
                                                            (cnt, "")])
                    flags = None
                    continue
                raise Unsupported("instruction %s" % m)
            if pending_lea is not None:
                self._lea_disp_adj = None
                pk, pops = pending_lea
                pending_lea = None
                self.lea(pk, pops)
            self._lea_disp_adj = None

    def const_of(self, k, r, depth=0):
        """The constant register r holds at k: every reaching def is `mov r, imm` / `or r, -1` of one value, or a
        register copy of such a value (cl hoists a -1 into a callee-saved register and copies it in a loop)."""
        ds = self.reach_defs.get((k, r), set())
        vals = set()
        for d in ds:
            if d[0] in ("entry", "undef"):
                return None
            i = self.ins[d[0]]
            o = i.operands
            if i.mnemonic == "or" and len(o) == 2 and o[1].type == X.X86_OP_IMM and \
                    (o[1].imm & ((1 << (8 * o[0].size)) - 1)) == (1 << (8 * o[0].size)) - 1:
                vals.add(-1)
            elif i.mnemonic == "mov" and len(o) == 2 and o[1].type == X.X86_OP_IMM:
                v = o[1].imm & ((1 << (8 * o[0].size)) - 1)
                vals.add(v - (1 << (8 * o[0].size)) if v >> (8 * o[0].size - 1) else v)
            elif i.mnemonic == "mov" and len(o) == 2 and o[1].type == X.X86_OP_REG and depth < 2:
                vals.add(self.const_of(d[0], canon(self.md.reg_name(o[1].reg)), depth + 1))
            else:
                return None
        return vals.pop() if len(vals) == 1 else None

    def atomic(self, k, i, m, ops):
        """lock-prefixed read-modify-writes: the _Interlocked* intrinsics."""
        if ops[0].type != X.X86_OP_MEM:
            if m == "xchg" and ops[1].type == X.X86_OP_REG:
                raise Unsupported("xchg of registers")
            ops = list(reversed(ops)) if m == "xchg" else ops
            if ops[0].type != X.X86_OP_MEM:
                raise Unsupported("atomic on a register")
        w = ops[0].size
        sfx = {4: "", 8: "64", 2: "16", 1: "8"}[w]
        ty = {4: "1004", 8: "1008", 2: "1002", 1: "1001"}[w]
        mt = self.opnd(k, ops[0])
        addr = self.temp("1008")
        self.emit(k, "OPASSIGN", [addr], [mt], "s0=&")
        a1 = self.temp("1008")
        self.emit(k, "OPARG", [a1], [addr])
        if m in ("lock inc", "lock dec"):
            fn = "?__lift_Interlocked%s%s@@YAXXZ" % ("Increment" if m == "lock inc" else "Decrement", sfx)
            res = self.temp(ty)                       # the new value: what the flags test (`lock dec; jne`)
            self.emit(k, "OPCALL", [res], [fn + ":1008", a1], "s0=" + fn)
            self.atomic_flags = (res, "0:%s" % ty, "i")
            return
        if m in ("lock add", "lock or", "lock and") and ops[1].type == X.X86_OP_IMM or m in ("lock add", "lock or",
                                                                                             "lock and"):
            fn = "?__lift_Interlocked%s%s@@YAXXZ" % ({"lock add": "ExchangeAdd", "lock or": "Or",
                                                     "lock and": "And"}[m], sfx)
            a2 = self.temp(ty)
            self.emit(k, "OPARG", [a2], [self.opnd(k, ops[1]).rsplit(":", 1)[0] + ":" + ty])
            self.emit(k, "OPCALL", [], [fn + ":1008", a1, a2], "s0=" + fn)
            return
        self.xadd_fused = False
        if m == "lock xadd" and ops[1].type == X.X86_OP_REG:
            r = canon(self.md.reg_name(ops[1].reg))
            c = self.const_of(k, r)
            nx = self.ins[k + 1] if k + 1 < len(self.ins) else None
            step = None
            if nx is not None and nx.operands and nx.operands[0].type == X.X86_OP_REG and \
                    canon(self.md.reg_name(nx.operands[0].reg)) == r and nx.operands[0].size == w:
                if nx.mnemonic in ("dec", "inc") and len(nx.operands) == 1:
                    step = -1 if nx.mnemonic == "dec" else 1
                elif nx.mnemonic in ("add", "sub") and len(nx.operands) == 2 and nx.operands[1].type == X.X86_OP_IMM:
                    v = nx.operands[1].imm
                    v = v - (1 << 64) if v >> 63 else v
                    step = v if nx.mnemonic == "add" else -v
            if c in (-1, 1) and step == c and not self.opts.get("noxaddfuse"):
                # cl's _InterlockedDecrement / _InterlockedIncrement: t = -1; lock xadd [m], t; t = t - 1. With the
                # xadd's result as a variable of its own, the chain splits from a hoisted -1 and takes another
                # register (docs/c2/port-1700.md 13)
                fn = "?__lift_Interlocked%s%s@@YAXXZ" % ("Decrement" if c < 0 else "Increment", sfx)
                res = "%s:%s" % (self.var_written(k + 1, r), ty)
                self.emit(k, "OPCALL", [res], [fn + ":1008", a1], "s0=" + fn)
                self.div_skip.add(k + 1)
                self.atomic_flags = (res, "0:%s" % ty, "i")
                self.xadd_fused = True
                self.xadd_kept = True    # cl kept the xadd: a -1 with two definitions (join_releases)
                return
        if m in ("lock xadd", "xchg", "lock xchg"):
            fn = "?__lift_Interlocked%s%s@@YAXXZ" % ("ExchangeAdd" if m == "lock xadd" else "Exchange", sfx)
            r = canon(self.md.reg_name(ops[1].reg))
            a2 = self.temp(ty)
            self.emit(k, "OPARG", [a2], ["%s:%s" % (self.var_read(k, r), ty)])
            self.emit(k, "OPCALL", ["%s:%s" % (self.var_written(k, r), ty)], [fn + ":1008", a1, a2], "s0=" + fn)
            return
        if m == "lock cmpxchg":
            fn = "?__lift_InterlockedCompareExchange%s@@YAXXZ" % sfx
            r = canon(self.md.reg_name(ops[1].reg))
            a2, a3 = self.temp(ty), self.temp(ty)
            old = "%s:%s" % (self.var_read(k, "rax"), ty)
            self.emit(k, "OPARG", [a2], ["%s:%s" % (self.var_read(k, r), ty)])
            self.emit(k, "OPARG", [a3], [old])
            new = "%s:%s" % (self.var_written(k, "rax"), ty)
            self.emit(k, "OPCALL", [new], [fn + ":1008", a1, a2, a3], "s0=" + fn)
            self.atomic_flags = (new, old, "i")
            return
        raise Unsupported("atomic %s" % m)

    def lift_call(self, k, i):
        self.lines.extend(getattr(self, "call_pre", {}).pop(k, []))
        toks = self.call_toks[k]
        tgt = i.operands[0]
        targs = []
        for x in toks:
            t = self.temp(x.rsplit(":", 1)[1])
            self.emit(k, "OPARG", [t], [x])
            targs.append(t)
        if tgt.type == X.X86_OP_IMM:
            fn = "?FUN_%x@@YAXXZ" % tgt.imm
            callee, note = fn + ":1008", "s0=" + fn
            if k in getattr(self, "vararg", {}):
                note += " va=%d" % self.vararg[k]
        else:
            callee, note = self.opnd(k, tgt), ""
        tail = i.mnemonic == "jmp"
        d = []
        if tail:
            if self.ret_reg:
                ty = (self.ret_ty or "1008") if self.ret_reg == "rax" else (self.float_ret or "e004")
                r = self.temp(ty)
                self.emit(k, "OPCALL", [r], [callee] + targs, note)
                self.emit(k, "OPRET", [], [r])
                self.value_ret = True
            else:
                self.emit(k, "OPCALL", [], [callee] + targs, note)
                self.emit(k, "OPRET", [], [])
            return
        used_r = self.result_used(k, "rax")
        used_x = self.result_used(k, "xmm0")
        if used_x and not used_r:
            d = ["%s:%s" % (self.var_written(k, "xmm0"), used_x)]
        elif used_r:
            d = ["%s:%s" % (self.var_written(k, "rax"), used_r)]
        self.emit(k, "OPCALL", d, [callee] + targs, note)

    def result_used(self, k, r):
        """The type a call's result is read with, when something reads it (None when nothing does)."""
        tys = set()
        for (kk, rr), ds in self.reach_defs.items():
            if rr != r or (k, r) not in ds:
                continue
            if r in self.maybe_reads(kk) and r not in self.acc[kk][0] and (kk, r) not in self.real_maybe:
                continue
            i = self.ins[kk]
            op = next((o for o in i.operands if o.type == X.X86_OP_REG and canon(self.md.reg_name(o.reg)) == r),
                      None)
            if r == "xmm0":
                tys.add(self.sse_ty(i) if self.is_sse(i) else "e004")
            else:
                tys.add(RTY.get(op.size, "1008") if op is not None else "1008")
        if not tys:
            return None
        if r == "xmm0":
            return "e008" if tys == {"e008"} else "e004"
        if tys <= {"2001"}:
            return "2001"
        if tys <= {"2004", "2001", "2002"}:
            return "1004"
        return "1008"

    def lea(self, k, ops):
        i = self.ins[k]
        d = self.dst(k, ops[0])
        m = ops[1].mem
        base = self.md.reg_name(m.base) if m.base else None
        idx = self.md.reg_name(m.index) if m.index else None
        if base == "rip":
            self.emit(k, "OPASSIGN", [d], ["?ga_%x@@3HA:1008" % self.gaddr(i, m)])
            return
        fo = self.frame_off(k, ops[1], self.rsp_at[k], self.rbp_at[k])
        fr = self.frame_region
        if fo is not None and fr and fr[0] <= fo < fr[1]:
            if fo == fr[0]:
                self.emit(k, "OPASSIGN", [d], ["_frame:1008"])
            else:
                self.emit(k, "add", [d], ["_frame:1008", "%d:1008" % (fo - fr[0])])
            return
        if fo == 0:                                    # lea r, [return slot]
            self.intrin(k, "_AddressOfReturnAddress", d, [])
            return
        if fo is not None:
            self.emit(k, "OPASSIGN", [d], [self.frame_name(fo, "1008")], "s0=&")
            return
        ty = d.rsplit(":", 1)[1]
        if (self.opts.get("leamul") or (ty == "2004" and not m.disp and not self.opts.get("noleamul"))) and \
                base and idx and canon(base) == canon(idx) and m.scale in (2, 4, 8):
            # `lea r, [x + x*2]` is cl's `x * 3` (x*5, x*9: an index times a 24/40/72-byte element). Lifted as a
            # shift and an add, cl compiled it back as a 32-bit add (`mov eax, ecx; add rax, rax; add eax, ecx`);
            # a peer session's stepper `mulfold` undid it per line. A reading, not the default: 8 functions
            # with the lea, 7 equal, 1 worse (0x140031f30 125 -> 130) as the default. 2026-12-05
            ct = "1004" if ty == "2004" else ty
            xv = "%s:%s" % (self.var_read(k, canon(base)), ty)
            if m.disp:
                t = self.temp(ty)
                self.emit(k, "imul", [t], [xv, "%d:%s" % (m.scale + 1, ct)])
                self.emit(k, "add", [d], [t, "%d:%s" % (m.disp, ct)])
            else:
                self.emit(k, "imul", [d], [xv, "%d:%s" % (m.scale + 1, ct)])
            return
        terms = []
        if base:
            terms.append("%s:%s" % (self.var_read(k, canon(base)), ty))
        if idx:
            iv = "%s:%s" % (self.var_read(k, canon(idx)), ty)
            if m.scale > 1:
                t = self.temp(ty)
                self.emit(k, "shl", [t], [iv, "%d:1004" % {2: 1, 4: 2, 8: 3}[m.scale]])
                iv = t
            terms.append(iv)
        if m.disp:
            terms.append("%d:%s" % (m.disp, "1004" if ty == "2004" else ty))
        if not terms:
            terms = ["0:1004"]
        if len(terms) == 1:
            self.emit(k, "OPASSIGN", [d], terms)
            return
        acc = terms[0]
        for n, t in enumerate(terms[1:]):
            out = d if n == len(terms) - 2 else self.temp(ty)
            self.emit(k, "add", [out], [acc, t])
            acc = out

    def def_used(self, k, r):
        """Is the value instruction k writes to register r read anywhere?"""
        return any(rr == r and r in self.acc[kk][0] and any(d[0] == k for d in ds)
                   for (kk, rr), ds in self.reach_defs.items())

    def new_size(self, k, i):
        """cl's `new T[n]` size: `mov eax, S; mul n; [mov d, rax]; cmovo d, <-1>` (count * sizeof(T), -1 on
        overflow; the -1 may be loaded in between, other instructions may interleave). Lifted as d = newsizeS(n),
        a new-expression of an S-byte class whose operator new[] returns its argument (the allocation that follows
        lifts as itself). With `add d, 8; cmovb d, <-1>` (the array cookie of a T with a destructor): not lifted."""
        op = i.operands[0]
        if op.size != 8 or op.type != X.X86_OP_REG:
            return False
        S = self.const_of(k, "rax")
        if not S or S <= 1:
            return False
        held, skip, kc = {"rax"}, [], None
        for j in range(k + 1, min(k + 7, len(self.ins))):
            x = self.ins[j]
            o = x.operands
            regs = {canon(self.md.reg_name(r)) for r in list(self.acc_regs(j))}
            if x.mnemonic == "mov" and len(o) == 2 and o[0].type == X.X86_OP_REG and o[1].type == X.X86_OP_REG and \
                    canon(self.md.reg_name(o[1].reg)) == "rax" and o[0].size == 8:
                held.add(canon(self.md.reg_name(o[0].reg)))
                skip.append(j)
                continue
            if x.mnemonic == "cmovo" and canon(self.md.reg_name(o[0].reg)) in held and \
                    self.const_of(j, canon(self.md.reg_name(o[1].reg))) == -1:
                kc = j
                break
            if x.mnemonic in ("mov", "movabs") and len(o) == 2 and o[0].type == X.X86_OP_REG and \
                    o[1].type == X.X86_OP_IMM and o[1].imm & 0xFFFFFFFFFFFFFFFF == 0xFFFFFFFFFFFFFFFF:
                r = canon(self.md.reg_name(o[0].reg))
                if r in held:
                    held.discard(r)                   # the product was copied out first (mov d, rax; mov rax, -1)
                    if not held:
                        return False
                skip.append(j) if self.def_used_only(j, r, None) else None
                continue                              # the -1
            if regs & held or x.mnemonic in ("call", "jmp") or x.mnemonic.startswith("j"):
                return False
        if kc is None:
            return False
        d = canon(self.md.reg_name(self.ins[kc].operands[0].reg))
        nx = self.ins[kc + 1] if kc + 1 < len(self.ins) else None
        if nx is not None and nx.mnemonic == "add" and nx.op_str == "%s, 8" % self.md.reg_name(self.ins[kc].operands[0].reg):
            raise Unsupported("new T[n] with an array cookie")
        if self.def_used(k, "rdx"):
            return False
        # the raw product is read only by the copies and the cmovo
        for (kk, rr), ds in self.reach_defs.items():
            if rr == "rax" and "rax" in self.acc[kk][0] and any(dd[0] == k for dd in ds) and kk not in skip + [kc]:
                return False
        for j in skip:
            r = canon(self.md.reg_name(self.ins[j].operands[0].reg))
            if r != d and not self.def_used_only(j, r, None):
                return False                          # a copy or the -1 is read again later
        n = "%s:2008" % self.var_read(k, canon(self.md.reg_name(op.reg)))
        self.intrin(k, "newsize%d" % S, "%s:1008" % self.var_written(kc, d), [(n, "")])
        self.div_skip |= set(skip + [kc])
        return True

    def def_used_only(self, j, r, by):
        """Is the value j writes to r read only by cmovo instructions (by None) or not at all?"""
        for (kk, rr), ds in self.reach_defs.items():
            if rr == r and r in self.acc[kk][0] and any(dd[0] == j for dd in ds) and self.ins[kk].mnemonic != "cmovo":
                return False
        return True

    def acc_regs(self, j):
        x = self.ins[j]
        try:
            rd, wr = x.regs_access()
            return list(rd) + list(wr)
        except Exception:
            return [o.reg for o in x.operands if o.type == X.X86_OP_REG]

    def mul1(self, k, i):
        """One-operand mul / imul: rdx:rax = rax * src. 64-bit: __umulh / __mulh when only the high half is read
        (a 128-bit product's low half read too: _umul128 / _mul128, not lifted); 32-bit: a 64-bit product."""
        m, op = i.mnemonic, i.operands[0]
        w, un = op.size, m == "mul"
        if w == 8:
            ty = "2008" if un else "1008"
            a = "%s:%s" % (self.var_read(k, "rax"), ty)
            b = self.opnd(k, op, ty)
            if self.def_used(k, "rax"):               # lo = _umul128(a, b, &hi)
                hi = "%s:%s" % (self.var_written(k, "rdx"), ty)
                self.intrin(k, "_umul128" if un else "_mul128", "%s:%s" % (self.var_written(k, "rax"), ty),
                            [(a, ""), (b, ""), (hi, "q" if un else "Q")])
                return
            self.intrin(k, "__umulh" if un else "__mulh", "%s:%s" % (self.var_written(k, "rdx"), ty), [(a, ""), (b, "")])
            return
        if w != 4:
            raise Unsupported("%d-byte one-operand %s" % (w, m))
        t32, t64 = ("2004", "2008") if un else ("1004", "1008")
        a, b = self.temp(t64), self.temp(t64)
        self.emit(k, "OPASSIGN", [a], ["%s:%s" % (self.var_read(k, "rax"), t32)])
        self.emit(k, "OPASSIGN", [b], [self.opnd(k, op, t32)])
        p = self.temp(t64)
        self.emit(k, "OPMUL", [p], [a, b])
        if self.def_used(k, "rax"):
            self.emit(k, "OPASSIGN", ["%s:%s" % (self.var_written(k, "rax"), t32)], [p])
        if self.def_used(k, "rdx"):
            h = self.temp(t64)
            self.emit(k, "shr" if un else "sar", [h], [p, "32:1004"])
            self.emit(k, "OPASSIGN", ["%s:%s" % (self.var_written(k, "rdx"), t32)], [h])

    def xconst(self, k, r):
        """The 8-byte constant xmm register r holds at k: its one reaching def loads it from a rip address."""
        ds = self.reach_defs.get((k, r), set())
        if len(ds) != 1:
            return None
        d = next(iter(ds))[0]
        if not isinstance(d, int):
            return None
        z = self.ins[d]
        if z.mnemonic not in ("movsd", "movss", "movaps", "movapd", "movdqa", "movq") or len(z.operands) != 2 or \
                z.operands[1].type != X.X86_OP_MEM or not z.operands[1].mem.base or \
                self.md.reg_name(z.operands[1].mem.base) != "rip":
            return None
        b = self.img.read(self.gaddr(z, z.operands[1].mem), 8)
        return int.from_bytes(b if z.mnemonic != "movss" else b[:4], "little")

    def feeds_cvtdq2pd(self, k, r):
        uses = [kk for (kk, rr), ds in self.reach_defs.items() if rr == r and any(d[0] == k for d in ds)]
        return bool(uses) and all(self.ins[kk].mnemonic == "cvtdq2pd" and self.ins[kk].operands[1].type ==
                                  X.X86_OP_REG and self.md.reg_name(self.ins[kk].operands[1].reg) == r for kk in uses)

    def mask_idiom(self, k, i, flags):
        """xorps x, [sign mask] is -x; andps x, [abs mask] is fabsf(x) (both on a scalar float)."""
        m, ops = i.mnemonic, i.operands
        mem = ops[1].mem
        if ops[1].type != X.X86_OP_MEM or not mem.base or self.md.reg_name(mem.base) != "rip":
            raise Unsupported("%s with a non-constant" % m)
        b = self.img.read(self.gaddr(i, mem), 8)
        dbl = m.endswith("pd")
        lo = int.from_bytes(b[:8] if dbl else b[:4], "little")
        ty = "e008" if dbl else "e004"
        sign = 1 << (63 if dbl else 31)
        d, a = self.dst(k, ops[0], ty), self.opnd(k, ops[0], ty)
        if m.startswith("xor") and lo == sign:
            self.emit(k, "neg", [d], [a])
            return flags
        if m.startswith("and") and lo == sign - 1:
            self.intrin(k, "fabs" if dbl else "fabsf", d, [(a, "")])
            self.math_used = True
            return flags
        raise Unsupported("%s with a constant 0x%x" % (m, lo))

    def sse(self, k, i, flags):
        m, ops = i.mnemonic, i.operands
        if m in SSE_MOVES:
            ty = SSE_MOVES[m] if m in ("movss", "movsd") else None
            if ops[0].type == X.X86_OP_REG and ops[1].type == X.X86_OP_REG and m in ("movss", "movsd"):
                pass                                  # on a scalar web: a plain copy (only the low lane is read)
            self.emit(k, "OPASSIGN", [self.dst(k, ops[0], ty)], [self.opnd(k, ops[1], ty)])
            return flags
        if m in SSE_OPS:
            op, ty = SSE_OPS[m]
            self.emit(k, op, [self.dst(k, ops[0], ty)], [self.opnd(k, ops[0], ty), self.opnd(k, ops[1], ty)])
            return flags
        if m == "pxor" and ops[1].type == X.X86_OP_REG and ops[1].reg == ops[0].reg:
            self.emit(k, "OPASSIGN", [self.dst(k, ops[0], "e008")], ["0:e008"])   # cl's break before a cvtsi2sd
            return flags
        if m in ("andps", "andpd") and ops[1].type == X.X86_OP_REG:
            c = self.xconst(k, self.md.reg_name(ops[1].reg))      # a mask loaded into a register: fabs
            if c is not None and c == (1 << (63 if m == "andpd" else 31)) - 1:
                ty = "e008" if m == "andpd" else "e004"
                self.intrin(k, "fabs" if ty == "e008" else "fabsf", self.dst(k, ops[0], ty),
                            [(self.opnd(k, ops[0], ty), "")])
                self.math_used = True
                return flags
            raise Unsupported("sse %s with a register" % m)
        if m == "cvtdq2pd":                           # (double)int: cl 17 converts through movd + cvtdq2pd
            self.emit(k, "OPASSIGN", [self.dst(k, ops[0], "e008")], [self.opnd(k, ops[1], "1004")])
            return flags
        if m == "movd" and ops[0].type == X.X86_OP_REG and self.md.reg_name(ops[0].reg).startswith("xmm") and \
                self.feeds_cvtdq2pd(k, self.md.reg_name(ops[0].reg)):
            src = self.opnd(k, ops[1], "1004")
            src = src.rsplit(":", 1)[0] + ":1004"
            self.emit(k, "OPASSIGN", [self.dst(k, ops[0], "1004")], [src])
            return flags
        if m == "movd" and ops[0].type == X.X86_OP_REG and ops[1].type == X.X86_OP_MEM:   # a float's 4 bytes
            self.emit(k, "OPASSIGN", [self.dst(k, ops[0], "e004")], [self.opnd(k, ops[1], "e004")])
            return flags
        if m in ("xorps", "xorpd"):
            if ops[1].type == X.X86_OP_REG and ops[1].reg == ops[0].reg:
                self.emit(k, "OPASSIGN", [self.dst(k, ops[0])], ["0:%s" % self.sse_ty(i)])
                return flags
            return self.mask_idiom(k, i, flags)
        if m in ("andps", "andpd") and ops[1].type == X.X86_OP_MEM:
            return self.mask_idiom(k, i, flags)
        if m in ("cvtsi2ss", "cvtsi2sd"):
            ty = "e004" if m == "cvtsi2ss" else "e008"
            s = self.opnd(k, ops[1])
            s = s.rsplit(":", 1)[0] + ":" + ("1008" if ops[1].size == 8 else "1004")
            self.emit(k, "OPASSIGN", [self.dst(k, ops[0], ty)], [s])
            return flags
        if m in ("cvttss2si", "cvttsd2si"):
            sty = "e004" if m == "cvttss2si" else "e008"
            d = self.dst(k, ops[0])
            d = d.rsplit(":", 1)[0] + (":1008" if ops[0].size == 8 else ":1004")
            self.emit(k, "OPASSIGN", [d], [self.opnd(k, ops[1], sty)])
            return flags
        if m == "sqrtsd":                             # sqrt(double): inline sqrtsd
            self.intrin(k, "sqrt", self.dst(k, ops[0], "e008"), [(self.opnd(k, ops[1], "e008"), "")])
            self.math_used = True
            return flags
        if m in ("sqrtss", "maxss", "minss"):       # scalar: through the _ss intrinsics (or sqrtf, /fp:fast)
            a = self.opnd(k, ops[1], "e004") if m == "sqrtss" else self.opnd(k, ops[0], "e004")
            d = self.dst(k, ops[0], "e004")
            if m == "sqrtss" and self.opts.get("sqrt") == "f":
                self.intrin(k, "sqrtf", d, [(a, "")])
                self.math_used = True
                return flags
            t1 = self.vtemp(VT["f"])
            self.intrin(k, "_mm_set_ss", t1, [(a, "")])
            if m == "sqrtss":
                t3 = self.vtemp(VT["f"])
                self.intrin(k, "_mm_sqrt_ss", t3, [(t1, "")])
            else:
                t2 = self.vtemp(VT["f"])
                if ops[1].type == X.X86_OP_MEM:
                    self.intrin(k, "_mm_load_ss", t2, [(self.opnd(k, ops[1], "e004"), "f")])
                else:
                    self.intrin(k, "_mm_set_ss", t2, [(self.opnd(k, ops[1], "e004"), "")])
                t3 = self.vtemp(VT["f"])
                self.intrin(k, "_mm_%s_ss" % m[:3], t3, [(t1, ""), (t2, "")])
            self.intrin(k, "_mm_cvtss_f32", d, [(t3, "")])
            return flags
        if m == "movd" and all(op.type == X.X86_OP_REG for op in ops):     # a float's bits
            if self.md.reg_name(ops[0].reg).startswith("xmm"):
                src = self.opnd(k, ops[1]).rsplit(":", 1)[0] + ":1004"
                t1, t2 = self.vtemp(VT["i"]), self.vtemp(VT["f"])
                self.intrin(k, "_mm_cvtsi32_si128", t1, [(src, "")])
                self.intrin(k, "_mm_castsi128_ps", t2, [(t1, "")])
                self.intrin(k, "_mm_cvtss_f32", self.dst(k, ops[0], "e004"), [(t2, "")])
            else:
                f = self.opnd(k, ops[1], "e004")
                t1, t2 = self.vtemp(VT["f"]), self.vtemp(VT["i"])
                self.intrin(k, "_mm_set_ss", t1, [(f, "")])
                self.intrin(k, "_mm_castps_si128", t2, [(t1, "")])
                self.intrin(k, "_mm_cvtsi128_si32", self.dst(k, ops[0]).rsplit(":", 1)[0] + ":1004", [(t2, "")])
            return flags
        if m in ("cvtss2sd", "cvtsd2ss", "cvtps2pd", "cvtpd2ps"):     # the packed forms on a scalar: cl's
            dty, sty = ("e008", "e004") if m in ("cvtss2sd", "cvtps2pd") else ("e004", "e008")   # conversions
            self.emit(k, "OPASSIGN", [self.dst(k, ops[0], dty)], [self.opnd(k, ops[1], sty)])
            return flags
        raise Unsupported("sse %s" % m)


# ----------------------------------------------------------------------------------------------------- C++ side

def emitter_mod():
    os.environ.pop("C2_BUILD", None)          # il2c's parse_line: lift2il's dialect, not traced x64 IL
    import il2c
    return il2c


_LAYOUT = [None]


def layout_dupret(text, va):
    """Early returns: a `goto L` to a short tail (at most 3 statements ending in `return ...;`, no label, goto or
    brace in it) becomes a copy of the tail. cl lays a shared return block out once and jumps to it; the
    original's separate `ret`s are the source's separate return statements."""
    lines = text.split("\n")
    tails = {}
    for n, ln in enumerate(lines):
        m = re.match(r"^(\s*)(L[0-9a-f]+):;$", ln)
        if not m:
            continue
        tail = []
        for x in lines[n + 1:n + 5]:
            if re.match(r"^\s*(L[0-9a-f]+:;|.*\bgoto\b|.*[{}]\s*$|\})", x):
                break
            tail.append(x.strip())
            if x.strip().startswith("return"):
                tails[m.group(2)] = tail
                break
    if not tails:
        return text
    out = []
    for ln in lines:
        m = re.match(r"^(\s*)goto (L[0-9a-f]+);$", ln)
        if m and m.group(2) in tails:
            out += [m.group(1) + t for t in tails[m.group(2)]]
            continue
        m = re.match(r"^(\s*)if \((.*)\) goto (L[0-9a-f]+);$", ln)
        if m and m.group(3) in tails:
            out.append("%sif (%s) {" % (m.group(1), m.group(2)))
            out += [m.group(1) + "    " + t for t in tails[m.group(3)]]
            out.append(m.group(1) + "}")
            continue
        out.append(ln)
    text = "\n".join(out)
    used = set(re.findall(r"\bgoto (L[0-9a-f]+);", text))
    return re.sub(r"^\s*(L[0-9a-f]+):;\n", lambda m: m.group(0) if m.group(1) in used else "", text, flags=re.M)


def _negate(c):
    """!(c), with a lone top-level == / != flipped (cl reads both the same; the source's spelling)."""
    depth, ops = 0, []
    for n, ch in enumerate(c):
        depth += ch == "("
        depth -= ch == ")"
        if depth == 0 and c[n:n + 4] in (" == ", " != "):
            ops.append(n)
    if len(ops) == 1 and not re.search(r"&&|\|\||\?", c):
        n = ops[0]
        return c[:n] + (" != " if c[n:n + 4] == " == " else " == ") + c[n + 4:]
    return "!(%s)" % c


def early_returns(text):
    """`if (c) goto L; ..; return x; L:;` (a short tail ending in a return, just above the label) as
    `if (!c) { ..; return x; }`: the source's early return. As a goto over the tail cl lays the return out where
    the label's code would go and merges later identical returns into another one."""
    lines = text.split("\n")
    out, k = [], 0
    while k < len(lines):
        m = re.match(r"^(\s*)if \((.*)\) goto (L[0-9a-f]+);$", lines[k])
        if m:
            ind, lab = m.group(1), m.group(3)
            tail, j = [], k + 1
            while j < len(lines) and j <= k + 4 and lines[j].startswith(ind) and \
                    not lines[j].startswith(ind + " ") and not re.search(r"[{}:]|\bgoto\b", lines[j]):
                tail.append(lines[j])
                if lines[j].strip().startswith("return"):
                    break
                j += 1
            if tail and tail[-1].strip().startswith("return") and j + 1 < len(lines) and \
                    lines[j + 1] == "%s%s:;" % (ind, lab):
                out.append("%sif (%s) {" % (ind, _negate(m.group(2))))
                out += ["    " + t for t in tail]
                out.append(ind + "}")
                k = j + 1
                if not re.search(r"\bgoto %s;" % lab, "\n".join(out + lines[k + 1:])):
                    k += 1                       # the label's last goto is gone
                continue
        out.append(lines[k])
        k += 1
    return "\n".join(out)


def layout_elseswap(text, va):
    """Every `if (c) { A } else { B }` as `if (!(c)) { B } else { A }` (cl lays the then-arm first)."""
    lines = text.split("\n")

    def swap(lo, hi):
        out, k = [], lo
        while k < hi:
            ln = lines[k]
            m = re.match(r"^(\s*)if \((.*)\) \{$", ln)
            if m:
                ind = m.group(1)
                j, e = None, None
                for q in range(k + 1, hi):
                    if lines[q] == ind + "} else {" and j is None:
                        j = q
                    elif lines[q] == ind + "}" :
                        e = q
                        break
                    elif lines[q].startswith(ind) and not lines[q].startswith(ind + " ") and lines[q] != ind + "} else {":
                        break
                if j is not None and e is not None:
                    out.append("%sif (!(%s)) {" % (ind, m.group(2)))
                    out += swap(j + 1, e)
                    out.append(ind + "} else {")
                    out += swap(k + 1, j)
                    out.append(ind + "}")
                    k = e + 1
                    continue
            out.append(ln)
            k += 1
        return out
    return "\n".join(swap(0, len(lines)))


def make_emitter(il, params, ret):
    il2c = emitter_mod()
    il2c.CTYPE.setdefault("a016", "__m128")
    il2c.CTYPE.setdefault("b016", "__m128i")
    il2c.CTYPE.setdefault("c016", "__m128d")
    CTYPE, strip_reg = il2c.CTYPE, il2c.strip_reg

    class E(il2c.Emitter):
        def __init__(self):
            super().__init__(il, params, ret, False)
            self.gl = set()
            self.gl16 = set()                 # globals read / written as a 16-byte vector: declared aligned
            self.calls = {}                   # va -> {"sigs": set of param tuples, "ret": type or None}
            self.argty = {}
            self.intrin = False
            self.tls = set()
            for l in il:
                if l.startswith("F frame "):
                    n = int(l.split()[2])
                    self.decl["lframe"] = "struct { __int64 q[%d]; }" % ((n + 7) // 8)
            # one declaration per variable, of its widest type: a narrower write converts (a 32-bit write
            # zero-extends), never `*(T*)&v`, which would take the variable's address and give it a stack home
            rank = ["2001", "1001", "2002", "1002", "1004", "2004", "e004", "e008", "1008", "a016", "b016", "c016"]
            wide, addr_only = {}, {}
            for l in il:
                amp = " s0=&" in l or "; s0=&" in l
                src = l.split("<-", 1)[1] if amp and "<-" in l else ""
                for n, t in re.findall(r"(?<![\w?@$])(t\d+|_l\d+v?\w?|_lh\d+(?:_\d+)?):([0-9a-f]{4})\b", l):
                    if amp and n.startswith("_l") and re.search(r"(?<![\w?@$])%s:" % re.escape(n), src):
                        addr_only.setdefault(n, t)    # &local: not an access of the local's own width
                        continue
                    if t in rank and (n not in wide or rank.index(t) > rank.index(wide[n])):
                        wide[n] = t
            for n, t in addr_only.items():
                wide.setdefault(n, t)
            for n, t in wide.items():
                if re.match(r"^t\d+$", n) and is_temp(n):
                    continue                  # OPARG / compare temporaries: not variables
                self.decl[self.name_of(n)] = CTYPE[t if t != "2004" else "2004"]

        def gva(self, n):
            m = re.match(r"^\?g_([0-9a-f]+)@@3HA$", n)
            return int(m.group(1), 16) if m else None

        def var(self, n, ty):
            if n == "_frame":
                return "(%s)&lframe" % CTYPE.get(ty, "__int64")
            mta = re.match(r"^\?gta_([0-9a-f]+)@@3HA$", n)
            if mta:
                self.tls.add(int(mta.group(1), 16))
                return "(%s)g_%s" % (CTYPE.get(ty, "__int64"), mta.group(1))
            mt = re.match(r"^\?gt_([0-9a-f]+)@@3HA$", n)
            if mt:
                va = int(mt.group(1), 16)
                self.tls.add(va)
                return "(%s)(*(%s*)g_%x)" % (CTYPE.get(ty, "int"), CTYPE.get(ty, "int"), va)
            m = re.match(r"^\?ga_([0-9a-f]+)@@3HA$", n)
            if m:
                va = int(m.group(1), 16)
                self.gl.add(va)
                return "(%s)g_%x" % (CTYPE.get(ty, "__int64"), va)
            va = self.gva(n)
            if va is not None:
                self.gl.add(va)
                if ty in ("a016", "b016", "c016") and va % 16 == 0:
                    self.gl16.add(va)
                return "(%s)(*(%s*)g_%x)" % (CTYPE.get(ty, "int"), CTYPE.get(ty, "int"), va)
            return super().var(n, ty)

        def lvalue(self, tok):
            t = strip_reg(tok)
            m = re.match(r"^([^:\[]+):([0-9a-f]+)$", t)
            if m:
                va = self.gva(m.group(1))
                if va is not None:
                    self.gl.add(va)
                    if m.group(2) in ("a016", "b016", "c016") and va % 16 == 0:
                        self.gl16.add(va)
                    return "*(%s*)g_%x" % (CTYPE.get(m.group(2), "int"), va)
                mt = re.match(r"^\?gt_([0-9a-f]+)@@3HA$", m.group(1))
                if mt:
                    self.tls.add(int(mt.group(1), 16))
                    return "*(%s*)g_%s" % (CTYPE.get(m.group(2), "int"), mt.group(1))
                n = m.group(1)
                nm = self.name_of(n)
                if (n.startswith("_a") and n[1:] in self.params) or nm in self.decl:
                    return nm                 # the assignment converts
            return super().lvalue(tok)

        def mem(self, tok, vol=False):
            m = re.match(r"^\[(.*)\]:([0-9a-f]+)$", tok)
            if not m:
                raise il2c.Unsupported("memory %s" % tok)
            inner, ty = m.groups()
            parts = []
            for term in re.split(r"\+(?=[^+]*?(?:[\w?$@]|-))", inner):
                term = term.strip()
                mm = re.match(r"^([^:*]+):([0-9a-f]+)(?:\*(\d+))?$", term)
                if mm:
                    e = self.var(mm.group(1), "1008")
                    parts.append(e if not mm.group(3) else "(%s)*%s" % (e, mm.group(3)))
                elif re.match(r"^-?\d+$", term):
                    if term not in ("0", "-0"):
                        parts.append(term)
                else:
                    raise il2c.Unsupported("address term %s" % term)
            base = parts[0] if parts else "0"
            rest = "".join(" + " + p if not p.startswith("-") else " - " + p[1:] for p in parts[1:])
            return "*(%s%s*)((char*)(%s)%s)" % ("volatile " if vol else "", CTYPE[ty], base, rest)

        def rvalue(self, tok, line, want=None):
            t = strip_reg(tok)
            if t.startswith("flit_"):
                import struct
                hx, fty = t[5:].split(":", 1)
                raw = bytes.fromhex(hx)
                if fty == "e004":
                    v = repr(struct.unpack("<f", raw)[0])
                    return v + ("f" if "." in v or "e" in v or "E" in v else ".0f")
                v = repr(struct.unpack("<d", raw)[0])
                return v if "." in v or "e" in v or "E" in v else v + ".0"
            if line["notes"].get("s0") == "&" and t.startswith("["):
                return "(%s)&%s" % (CTYPE.get(want, "__int64"), self.mem(t))
            if line["notes"].get("s0") == "&" and t.startswith("?g_"):
                va = self.gva(t.rsplit(":", 1)[0])
                self.gl.add(va)
                return "(%s)g_%x" % (CTYPE.get(want, "__int64"), va)
            if line["notes"].get("s0") == "&" and re.match(r"^_(?:a|l|lh)\d+(?:_\d+|v)?:", t):
                n = t.rsplit(":", 1)[0]
                nm = self.name_of(n)
                if n.startswith("_l"):
                    self.decl.setdefault(nm, "__int64")
                return "(%s)&%s" % (CTYPE.get(want, "__int64"), nm)
            return super().rvalue(tok, line, want)

        def stmt(self, L):
            if L["op"] == "OPARG" and L["dsts"] and L["srcs"]:
                self.argty[strip_reg(L["dsts"][0]).rsplit(":", 1)[0]] = self.ty(strip_reg(L["srcs"][0]))
            if L["op"] == "OPBRANCH":
                # 2004 operands of a signed condition: compare as int (a 32-bit register is typed unsigned)
                f = next((t for t in L["srcs"] if t.endswith(":9000")), None)
                cc = L["notes"].get("cc")
                if f and cc in ("l", "le", "g", "ge"):
                    key = strip_reg(f).rsplit(":", 1)[0]
                    if key in self.flags:
                        a, b, ty, LC = self.flags[key]
                        if ty[0] == "2":
                            self.flags[key] = (a, b, "1" + ty[1:], LC)
            if L["op"] in ("OPSETCC", "OPCMOV"):
                f = strip_reg(L["srcs"][0]).rsplit(":", 1)[0]
                a, b, ty, LC = self.flags.pop(f)
                cc = L["notes"]["cc"]
                want = ty
                if ty[0] == "1" and cc in il2c.UNSIGNED_CC:
                    want = "2" + ty[1:]
                if ty[0] == "2" and cc in ("l", "le", "g", "ge"):
                    want = "1" + ty[1:]
                cond = "%s %s %s" % (self.rvalue(a, LC, want), il2c.CC[cc], self.rvalue(b, LC, want))
                dt = self.ty(L["dsts"][0])
                if L["op"] == "OPSETCC":
                    return "%s = (%s)(%s);" % (self.lvalue(L["dsts"][0]), CTYPE.get(dt, "int"), cond)
                return "%s = (%s)((%s) ? %s : %s);" % (self.lvalue(L["dsts"][0]), CTYPE.get(dt, "int"), cond,
                                                       self.rvalue(L["srcs"][1], L, dt),
                                                       self.rvalue(L["srcs"][2], L, dt))
            if L["op"] == "OPSWITCH":
                idx = self.rvalue(L["srcs"][0], L, "1004" if L["srcs"][0].endswith(":1004") else "2004")
                cases = [c.split(":") for c in L["notes"]["sw"].split(",")]
                byt = collections.OrderedDict()
                for v, lab in cases:
                    byt.setdefault(lab, []).append(int(v))
                lines = ["switch (%s) {" % idx]
                for lab, vs in byt.items():
                    lines.append("".join("case %d: " % v for v in sorted(vs)) + "goto %s;" % lab)
                lines.append("default: goto %s;" % L["notes"]["def"])
                lines.append("}")
                return ("switch", " ".join(lines), sorted(set(byt) | {L["notes"]["def"]}))
            return super().stmt(L)

        def body(self):
            orig = self.stmt
            pending = []

            def stmt2(L):
                r = orig(L)
                if MARKS and isinstance(r, str) and r and "\n" not in r:
                    r = r + "  //@" + L["text"].split()[1]       # the instruction it came from (lsearch64)
                if isinstance(r, tuple) and r[0] == "switch":
                    pending.append(r)
                    return ("stmt", "__SWITCH%d__" % (len(pending) - 1))
                return r
            self.stmt = stmt2
            saved = il2c.structure

            def structure2(items):
                out = []
                for it in items:
                    if it[0] == "stmt" and isinstance(it[1], str) and it[1].startswith("__SWITCH"):
                        n = int(it[1][8:-2])
                        out.append(("stmt", pending[n][1]))
                        out += [("goto", lab) for lab in pending[n][2]]
                    else:
                        out.append(it)
                if _LAYOUT[0] == "gotos":             # no structuring: the address order, all gotos
                    refs = {it[-1] for it in out if it[0] in ("br", "goto")}
                    flat = []
                    for it in out:
                        if it[0] == "stmt":
                            flat.append("    " + it[1])
                        elif it[0] == "label":
                            if it[1] in refs:
                                flat.append("    %s:;" % it[1])
                        elif it[0] == "goto":
                            flat.append("    goto %s;" % it[1])
                        else:
                            flat.append("    if (%s) goto %s;" % (it[1], it[3]))
                    return flat
                return saved(out)
            il2c.structure = structure2
            try:
                return super().body()
            finally:
                il2c.structure = saved
                self.stmt = orig

        def arg_ctype(self, tok):
            base = strip_reg(tok).rsplit(":", 1)[0]
            t = self.argty.get(base) or self.ty(strip_reg(tok)) or "1008"
            return {"e004": "float", "e008": "double", "1008": "__int64", "1004": "int", "2004": "unsigned int",
                    "2001": "unsigned char", "1001": "signed char", "2002": "unsigned short",
                    "1002": "short"}.get(t, "__int64")

        def ret_ctype(self, d):
            return CTYPE.get(self.ty(d[0]), "__int64") if d else "void"

        def call(self, L):
            d = [t for t in L["dsts"] if not re.match(r"^pas\d+", t)]
            srcs = [t for t in L["srcs"] if not re.match(r"^pas\d+", t)]
            tgt = strip_reg(srcs[0]).rsplit(":", 1)[0]
            rty = self.ret_ctype(d)
            argv = [self.rvalue(a, L) for a in srcs[1:]]
            tys = [self.arg_ctype(a) for a in srcs[1:]]
            mfn = re.match(r"^\?__lift_fn_(\w+)@@YAXXZ$", tgt)
            if mfn:
                self.intrin = True
                nm = mfn.group(1)
                if nm in ("fabs", "fabsf", "sqrtf", "sqrt"):
                    self.mathh = True
                pc = dict((x[:-1], x[-1]) for x in L["notes"].get("pc", "").split(",") if x)
                av = []
                for n, a in enumerate(argv):
                    c = {"f": "float*", "i": "__m128i*", "m": "__m128*", "d": "double*", "b": "unsigned char*",
                         "w": "unsigned short*", "l": "unsigned long*", "q": "unsigned __int64*", "Q": "__int64*"}.get(pc.get(str(n)))
                    av.append("(%s)(%s)" % (c, a) if c else a)
                mns = re.match(r"^newsize(\d+)$", nm)
                if mns:
                    S = int(mns.group(1))
                    if not any("NewArr%d " % S in p for p in self.prelude):
                        self.prelude.append(
                            "struct NewArr%d { char b[%d]; static void* operator new[](size_t sz) { return (void*)sz; } };\n"
                            "inline __int64 newsize%d(unsigned __int64 n) { return (__int64)new NewArr%d[n]; }\n"
                            % (S, S, S, S))
                if nm == "hold16p" and not any("Hold16 " in p for p in self.prelude):
                    self.prelude.append(HOLD16P)
                mnc = re.match(r"^nullcast_(down|up)(\d+)$", nm)
                if mnc:
                    K = int(mnc.group(2))
                    if not any("BaseAt%d " % K in p for p in self.prelude):
                        self.prelude.append(
                            "struct PadTo%d { char pad[%d]; };\nstruct BaseAt%d { char b; };\n"
                            "struct DerivedWithBaseAt%d : PadTo%d, BaseAt%d { };\n"
                            "inline __int64 nullcast_down%d(__int64 p) { return (__int64)static_cast<DerivedWithBaseAt%d*>((BaseAt%d*)p); }\n"
                            "inline __int64 nullcast_up%d(__int64 p) { return (__int64)static_cast<BaseAt%d*>((DerivedWithBaseAt%d*)p); }\n"
                            % ((K,) * 12))
                e = "%s(%s)" % (nm, ", ".join(av))
                if d and nm in ("_ReturnAddress", "_AddressOfReturnAddress"):     # void*
                    return "%s = (%s)%s;" % (self.lvalue(d[0]), rty, e)
                if d:
                    return "%s = %s;" % (self.lvalue(d[0]), e)
                return e + ";"
            mf = re.match(r"^\?__lift_mm_(\w+)@@YAXXZ$", tgt)
            if mf:
                self.intrin = True
                return "_mm_%s();" % mf.group(1)
            mi = re.match(r"^\?__lift_(Interlocked\w+)@@YAXXZ$", tgt)
            if mi:
                self.intrin = True
                nm = mi.group(1)
                w = re.search(r"(64|16|8)$", nm)
                pt = {"64": "__int64", "16": "short", "8": "char"}.get(w.group(1) if w else "", "long")
                # (T*) not (T volatile*): the same code, and a volatile in a function body is refused at submit (Q1)
                e = "_%s((%s*)(%s)%s)" % (nm, pt, argv[0], "".join(", (%s)(%s)" % (pt, x) for x in argv[1:]))
                if d:
                    return "%s = (%s)%s;" % (self.lvalue(d[0]), rty, e)
                return e + ";"
            m = re.match(r"^\?FUN_([0-9a-f]+)@@YAXXZ$", tgt)
            if m:
                va = int(m.group(1), 16)
                c = self.calls.setdefault(va, {"sigs": set(), "ret": None})
                if "va" in L["notes"]:
                    c["sigs"].add(tuple(tys[:int(L["notes"]["va"])]) + ("...",))
                else:
                    c["sigs"].add(tuple(tys))
                    c.setdefault("lens", []).append(len(tys))
                if d:
                    c["ret"] = rty if c["ret"] in (None, rty) else "__int64"
                e = "FUN_%x(%s)" % (va, ", ".join("(%s)(%s)" % (t, a) for t, a in zip(tys, argv)))
            else:
                tk = strip_reg(srcs[0])
                mv = re.match(r"^\[(t\d+):1008\+?(\d*)\]:1008$", tk)
                fp = None
                if mv and argv and mv.group(1) in self.loads:
                    vp_src = self.loads[mv.group(1)]
                    mo = re.match(r"^\[([^+\]]+):1008\]:1008$", vp_src)
                    a0 = strip_reg(srcs[1]).rsplit(":", 1)[0]
                    a0 = self.argsrc.get(a0, a0)
                    disp = int(mv.group(2) or 0)

                    def root(n, seen=()):
                        while n in self.copies and n not in seen:
                            seen += (n,)
                            n = self.copies[n]
                        return n
                    if mo and mo.group(1) != a0 and root(mo.group(1)) == root(a0):
                        a0 = mo.group(1)            # `this` passed through a copy of the vptr's base (0x1425004f0)
                    if mo and mo.group(1) == a0 and disp % 8 == 0:
                        slot = disp // 8
                        cls = "vc%d" % len(self.prelude)
                        self.prelude.append("struct %s {\n%s    virtual %s s%d(%s);\n};\n" % (
                            cls, "".join("    virtual void s%d();\n" % q for q in range(slot)), rty, slot,
                            ", ".join(tys[1:])))
                        e = "((%s*)(%s))->s%d(%s)" % (cls, argv[0], slot, ", ".join(
                            "(%s)(%s)" % (t, a) for t, a in zip(tys[1:], argv[1:])))
                        return ("%s = (%s)%s;" % (self.lvalue(d[0]), rty, e)) if d else e + ";"
                if tk.startswith("["):
                    fp = self.mem(tk)
                else:
                    fp = self.rvalue(srcs[0], L, "1008")
                e = "((%s (*)(%s))(%s))(%s)" % (rty, ", ".join(tys) or "void", fp, ", ".join(
                    "(%s)(%s)" % (t, a) for t, a in zip(tys, argv)))
            if d:
                return "%s = (%s)%s;" % (self.lvalue(d[0]), rty, e)
            return e + ";"

    return E()


CT = {"e004": "float", "e008": "double", "1008": "__int64", "1004": "int", "2004": "unsigned int",
      "2001": "unsigned char", "1001": "signed char", "2002": "unsigned short", "1002": "short"}


RV_SIZES = {"__int64": 8, "unsigned __int64": 8, "int": 4, "unsigned int": 4}


def _split_args(s):
    out, depth, cur = [], 0, ""
    for ch in s:
        depth += ch == "("
        depth -= ch == ")"
        if ch == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


PCOPY = False            # param_copies by default (opts pcopy overrides; a variant, see variants: on 300 functions of a
                         # retail x64 game shape better 14 / worse 16, so not the default)
OUTSIZE = False          # outparam_sizes by default (opts outsize overrides)


def param_copies(text, va):
    """A parameter copied into a variable at entry (`v1009 = (__int64)((__int64)(a0));`, cl's move to a callee-saved
    register) and the copy never set again: the parameter itself. The source passes `this` / a parameter to calls
    directly; with the copy the parameter's home is free and a local takes it (cl 17.00's packer: a parameter used
    only as call arguments keeps its home, docs/c2/slots.md 6.3)."""
    head, sep, body = text.partition("\n{\n")
    if not sep or not re.search(r"^\S[^\n]* FUN_%x\(" % va, head, re.M):
        return text
    for _ in range(8):
        hit = None
        for m in re.finditer(r"^\s*(v\d+) = \(__int64\)\(\(__int64\)\((a\d+)\)\);$", body, re.M):
            v, a = m.group(1), m.group(2)
            defs = re.findall(r"^\s*%s = " % v, body, re.M)
            if len(defs) == 1 and not re.search(r"^\s*%s = " % a, body, re.M) and \
                    not re.search(r"&%s\b" % a, body) and not re.search(r"&%s\b" % v, body):
                hit = (m, v, a)
                break
        if not hit:
            break
        m, v, a = hit
        body = body[:m.start()] + body[m.end() + 1:]
        body = re.sub(r"^    [\w ]+ %s;\n" % v, "", body, flags=re.M)
        body = re.sub(r"\b%s\b" % v, a, body)
    return head + sep + body


def store_width(img, va, reg, depth=0):
    """Bytes of the first store the function at va makes through its pointer argument `reg` (following copies of it
    into other registers), or None."""
    pd = None
    try:
        import ehinfo64
        pd = ehinfo64.pdata(img)
    except Exception:
        pass
    end = pd.get(va, (va + 0x200,))[0] if pd else va + 0x200
    alias = {reg}
    for i in img.insns(va, max(16, min(end - va, 0x400))):
        if i.mnemonic in ("ret", "jmp") and depth == 0 and i.operands and i.operands[0].type == X.X86_OP_IMM and \
                i.mnemonic == "jmp" and i is not None:
            break
        ops = i.operands
        if i.mnemonic == "mov" and len(ops) == 2 and ops[0].type == X.X86_OP_MEM and ops[0].mem.base and \
                not ops[0].mem.index and ops[0].mem.disp == 0 and canon(i.reg_name(ops[0].mem.base)) in alias:
            return ops[0].size
        if i.mnemonic == "mov" and len(ops) == 2 and ops[0].type == X.X86_OP_REG and ops[1].type == X.X86_OP_REG:
            d, s_ = canon(i.reg_name(ops[0].reg)), canon(i.reg_name(ops[1].reg))
            if s_ in alias and ops[0].size == 8:
                alias.add(d)
            elif d in alias:
                alias.discard(d)
        elif ops and ops[0].type == X.X86_OP_REG and canon(i.reg_name(ops[0].reg)) in alias and \
                i.mnemonic not in ("cmp", "test", "push"):
            alias.discard(canon(i.reg_name(ops[0].reg)))
        if i.mnemonic == "call":
            alias &= {"rbx", "rbp", "rsi", "rdi", "r12", "r13", "r14", "r15"}
        if not alias or i.mnemonic in ("ret", "repz ret"):
            break
    return None


def outparam_sizes(text, img):
    """A local whose address is only passed to calls (never read or written here): typed by the width of the
    callee's first store through it (`int` for a 4-byte store). cl 17.00's packer visits frame locals by size first,
    so a 4-byte out parameter goes before an 8-byte local with more uses (docs/c2/slots.md 6.3)."""
    import frameinfo64
    lines = text.split("\n")
    decl = {}
    for n, ln in enumerate(lines):
        m = re.match(r"^    (__int64) (v_\w+);$", ln)
        if m:
            decl[m.group(2)] = n
    want = {}
    for name, dn in decl.items():
        uses = [x for k, x in enumerate(lines) if k != dn and re.search(r"\b%s\b" % name, x)]
        if not uses or not all(re.match(r"^\s*(v\d+) = \(__int64\)\(\(__int64\)&%s\);$" % name, x) for x in uses):
            continue
        widths = set()
        for x in uses:
            tmp = re.match(r"^\s*(v\d+) = ", x).group(1)
            for c in lines:
                m = re.match(r"^\s*(?:v\d+ = \([\w ]+\))?FUN_([0-9a-f]+)\((.*)\);$", c)
                if not m:
                    continue
                args = _split_args(m.group(2))
                for p, a in enumerate(args[:4]):
                    if re.sub(r"[()]|__int64", "", a) == tmp:
                        callee = int(m.group(1), 16)
                        if ("rcx", "rdx", "r8", "r9")[p] in frameinfo64.returns_arg(img, callee):
                            widths.add(None)
                        else:
                            widths.add(store_width(img, callee, ("rcx", "rdx", "r8", "r9")[p]))
        if len(widths) == 1 and list(widths)[0] in (1, 2, 4):
            want[dn] = {1: "unsigned char", 2: "unsigned short", 4: "int"}[list(widths)[0]]
    for dn, ty in want.items():
        lines[dn] = re.sub(r"^    __int64 ", "    %s " % ty, lines[dn])
    return "\n".join(lines)


ZSTORE = re.compile(r"^(\s*)\*\(__int64\*\)\(\(char\*\)(.+?)( \+ (\d+))?\) = \(__int64\)\(\(__int64\)0\);$")
DEADLOAD = re.compile(r"^(\s*)\(\*\(([\w ]+)\*\)\(\(char\*\)\((.+?)\)( \+ -?\d+)?\)\);$")


def dead_loads(text, va):
    """A load the original keeps although nothing reads it (`mov rax, qword ptr [rax]` after a call), which the lifter
    writes as a bare `(*(T*)(x));` and cl drops: a read of a volatile member, `((DeadLoad_T*)(x))->v;` (lint takes
    volatile members, not volatile casts). Not the vtable read before a virtual call through the same pointer, which
    the call itself repeats."""
    lines = text.split("\n")
    kinds = set()
    for k, ln in enumerate(lines):
        m = DEADLOAD.match(ln)
        if not m:
            continue
        nxt = "\n".join([x for x in lines[k + 1:] if x.strip()][:3])     # argument setup may come in between
        if re.search(r"\(\(vc\d+\*\)\(%s\)\)->" % re.escape(m.group(3)), nxt):
            continue
        name = "DeadLoad_" + m.group(2).replace(" ", "_")
        kinds.add((name, m.group(2)))
        lines[k] = "%s((%s*)((char*)(%s)%s))->v;" % (m.group(1), name, m.group(3), m.group(4) or "")
    # a frame local only ever written (`mov dword ptr [rsp + N], 0` kept: in the original, cl's own flag variable for
    # conditionally built temporaries): a local whose volatile member takes the stores
    body = "\n".join(lines)
    for m in re.finditer(r"^    ([\w ]+) (v_lh\d+);$", body, re.M):
        ty, name = m.group(1), m.group(2)
        uses = re.findall(r"^(.*)\b%s\b(.*)$" % name, body, re.M)
        if len(uses) > 1 and all(re.match(r"^\s*$", a) and re.match(r"^ = .*;$", b) for a, b in uses[1:]):
            k = "Kept_" + ty.replace(" ", "_")
            kinds.add((k, ty))
            body = body.replace(m.group(0), "    %s %s;" % (k, name), 1)
            body = re.sub(r"^(\s*)%s = " % name, r"\1%s.v = " % name, body, flags=re.M)
    lines = body.split("\n")
    if not kinds:
        return text
    text = "\n".join(lines)
    m = re.search(r"^\S[^\n]* FUN_%x\(" % va, text, re.M)
    decl = "".join("struct %s { volatile %s v; };\n" % k for k in sorted(kinds))
    return text[:m.start()] + decl + "\n" + text[m.start():] if m else text


def kept_null_joins(ins):
    """Offsets of the original's unthreaded null-check joins: `test r, r; je/jne T` where T starts with `test r, r;
    je/jne` again. cl 17.00 threads such an arc for a plain `if (p) p = p->f; if (p) ..` (opt.md 8.1 item 6)."""
    at = {i.address: k for k, i in enumerate(ins)}
    out = []
    for k in range(len(ins) - 1):
        a, b = ins[k], ins[k + 1]
        if a.mnemonic != "test" or b.mnemonic not in ("je", "jne"):
            continue
        r = a.op_str.split(", ")
        if len(r) != 2 or r[0] != r[1] or not b.op_str.startswith("0x"):
            continue
        j = at.get(int(b.op_str, 16))
        if j is not None and j != k and j + 1 < len(ins) and ins[j].mnemonic == "test" and \
                ins[j].op_str == a.op_str and ins[j + 1].mnemonic in ("je", "jne"):
            out.append(b.address - ins[0].address)
    return out


def frame_tailjmp(lf):
    """The original ends a path in a tail jump after tearing its frame down (`add rsp, N` / `pop r; jmp target`)."""
    return any(lf.is_tailjmp(i) and k > 0 and (lf.ins[k - 1].mnemonic == "pop" or
                                              lf.ins[k - 1].mnemonic == "add" and lf.ins[k - 1].op_str.startswith("rsp"))
               for k, i in enumerate(lf.ins))


VCALL = re.compile(r"^(\s*(?:\w+ = \([\w ]+\))?)\(\((vc\d+)\*\)\((\w+)\)\)->s(\d+)\((.*)\);$")

RELDEC = re.compile(r"^\s*(\w+) = \(int\)_InterlockedDecrement(?:64)?\(\(long(?: long)?\*\)\((\w+)\)\);$")


def _release_at(lines, n, ind):
    """The release statements starting at line n at indent `ind`: `t = &..; c = _InterlockedDecrement(t);
    if (c == 0) { .. }` -> the index after them, or None."""
    if n + 2 >= len(lines) or not lines[n].startswith(ind) or lines[n].startswith(ind + " "):
        return None
    m = RELDEC.match(lines[n + 1])
    if not m or not lines[n].strip().startswith(m.group(2) + " = ") or \
            lines[n + 2] != "%sif (%s == (int)0) {" % (ind, m.group(1)):
        return None
    for j in range(n + 3, len(lines)):
        if lines[j] == ind + "}":
            return j + 1
        if not lines[j].startswith(ind + " "):
            return None
    return None


def join_releases(text):
    """A reference-count release kept as `lock xadd [m],r; dec r; jcc` with r dead after it: cl 17.00 keeps the xadd
    only when the -1 in r has two definitions where the fold runs (docs/c2/port-1700.md 16): the paths into the
    preceding join each released the same way and the compiler merged those releases afterwards. A release right
    after an if/else that is followed by another release goes back into each arm."""
    lines = text.split("\n")
    for i, ln in enumerate(lines):
        mi = re.match(r"^(\s*)\}$", ln)
        if not mi:
            continue
        ind = mi.group(1)
        end = _release_at(lines, i + 1, ind)
        if end is None or end + 1 >= len(lines) or _release_at(lines, end, ind) is None:
            continue
        k = i - 1                    # the else of this if: the nearest line at the same indent above
        while k >= 0 and lines[k].startswith(ind + " "):
            k -= 1
        if k < 0 or lines[k] != ind + "} else {":
            continue
        rel = ["    " + x for x in lines[i + 1:end]]
        return "\n".join(lines[:k] + rel + lines[k:i] + rel + [ln] + lines[end:])
    return text


def tail_blocks(text, va):
    """cl 17.00 x64 makes no tail call while a local whose address escaped is in scope. The locals whose address
    is taken (`&v_lh0`, `&lframe`) are declared in a block that ends with the last statement naming them, and a
    virtual call followed by a return is written through a function pointer (a member call through the vtable is
    not tail-called even then). For an original that tears its frame down and jumps to the callee."""
    m = re.search(r"^\S[^\n]* FUN_%x\([^\n]*\)\n\{\n" % va, text, re.M)
    if not m:
        return text
    head, lines = text[:m.end()], text[m.end():].split("\n")
    body = "\n".join(lines)
    esc = sorted(set(re.findall(r"&(v_l\w+|lframe)\b", body)))
    decl = {}
    for n, ln in enumerate(lines):
        d = re.match(r"^    [^\s(][^;()]* (\w+);$", ln)
        if d and d.group(1) in esc:
            decl[d.group(1)] = n
    if not esc or set(esc) - set(decl):
        return text
    ndecl = max(n for n, ln in enumerate(lines) if re.match(r"^    [^\s(][^;=()]* \w+(\[\d+\])?;$", ln) or
                ln.startswith("    struct {")) + 1 if lines else 0
    names = set(esc)                  # and the variables that carry one of their addresses
    while True:
        more = {q.group(1) for q in re.finditer(r"^\s*(v\d+) = \(__int64\)\((\(__int64\)&)?(\w+)\);$", body,
                                               re.M) if q.group(3) in names and (q.group(2) or q.group(3) not in esc)}
        more -= names
        if not more:
            break
        names |= more
    pat = re.compile(r"\b(%s)\b" % "|".join(sorted(names)))
    uses = [n for n in range(ndecl, len(lines)) if pat.search(lines[n])]
    if not uses:
        return text
    depth, before, after = 1, [], []
    for ln in lines:
        before.append(depth)
        depth += ln.count("{") - ln.count("}")
        after.append(depth)
    first = max(j for j in range(ndecl, uses[0] + 1) if before[j] == 1)
    last = min([j for j in range(uses[-1], len(lines)) if after[j] == 1] or [None]) if True else None
    if last is None or last + 1 >= len(lines) or not lines[last + 1:] or \
            not any(l.strip().startswith("return") or VCALL.match(l) or re.match(r"^\s*FUN_", l)
                    for l in lines[last + 1:]):
        return text
    out = []
    for n, ln in enumerate(lines):
        if n in decl.values():
            continue
        if n == first:
            out.append("    {")
            out += ["    " + lines[decl[x]] for x in esc]
        out.append("    " + ln if first <= n <= last and ln.strip() else ln)
        if n == last:
            out.append("    }")
    vcs = dict(re.findall(r"^struct (vc\d+) \{\n(?:    virtual void s\d+\(\);\n)*    virtual ([^\n]*);\n\};", head,
                          re.M) and [])
    for st in re.finditer(r"^struct (vc\d+) \{\n((?:    virtual [^\n]*\n)+)\};", head, re.M):
        vcs[st.group(1)] = st.group(2).strip().split("\n")[-1].strip()
    for n in range(len(out) - 1):
        v = VCALL.match(out[n])
        if v and out[n + 1].strip().startswith("return") and v.group(2) in vcs:
            dm = re.match(r"virtual (.+) s(\d+)\((.*)\);$", vcs[v.group(2)])
            if not dm or dm.group(2) != v.group(4):
                continue
            tys = ["__int64"] + [t for t in dm.group(3).split(", ") if t]
            out[n] = "%s((%s (*)(%s))(*(__int64*)(*(__int64*)(%s) + %d)))(%s);" % (
                v.group(1), dm.group(1), ", ".join(tys), v.group(3), 8 * int(v.group(4)),
                ", ".join(["(__int64)(%s)" % v.group(3)] + ([v.group(5)] if v.group(5) else [])))
    return head + "\n".join(out)


def kept_hit_tests(ins):
    """Addresses of null tests the original keeps on a lookup's hit arc: `F: test r, r; je/jne` where F is not
    reached by falling through, and every jump into F is a `je F` right after a compare that reads memory through r
    (`cmp [r + N], key; je F`: the hit compare of an inlined hash-table find). Every path into F has r tested non-null
    already and cl threads the test away for every plain spelling."""
    at = {i.address: k for k, i in enumerate(ins)}
    into = {}
    for k, i in enumerate(ins):
        if i.mnemonic.startswith("j") and i.op_str.startswith("0x"):
            into.setdefault(int(i.op_str, 16), []).append(k)
    out = []
    for k in range(1, len(ins) - 1):
        a, b, p = ins[k], ins[k + 1], ins[k - 1]
        if a.mnemonic != "test" or b.mnemonic not in ("je", "jne"):
            continue
        r = a.op_str.split(", ")
        if len(r) != 2 or r[0] != r[1] or not r[0].startswith("r") or p.mnemonic not in ("ret", "jmp"):
            continue
        js = into.get(a.address, [])
        if js and all(ins[j].mnemonic == "je" and j > 0 and ins[j - 1].mnemonic == "cmp" and
                      re.search(r"\[%s(?: [+-] [^\]]*)?\]" % r[0], ins[j - 1].op_str) for j in js):
            out.append(a.address)
    return out


# a value read through an inline function returning a 16-byte struct (a hidden return slot): cl no longer knows
# it from the dominating tests and keeps a test of it (the source's find() returning an iterator {entry, end})
HOLD16P = ("struct Hold16 { __int64 p; __int64 q; };\n"
           "inline Hold16 hold16(__int64 p) { Hold16 r; r.p = p; r.q = 0; return r; }\n"
           "inline __int64 hold16p(__int64 p) { return hold16(p).p; }\n")


NULLJOIN = re.compile(r"^(\s*)if \((v\d+) != \(__int64\)0\) \{\n\1    \2 = \(__int64\)\(\*\(([\w ]+)\*\)\(\(char\*\)\(\2\)"
                      r"( \+ (\d+))?\)\);\n\1\}\n(?=\1if \(\(?\2 [!=]= \(__int64\)0\))", re.M)


def null_join_accessors(text, va):
    """`if (p) p = *(T*)(p + N); if (p) ..` as `p = p ? ((Acc_N*)p)->Get() : 0;`: the load as an inline accessor in
    a `?:` arm. Its inlined body leaves a copy at the join's head, so cl keeps the original's unthreaded null-check
    join (opt.md 8.1 item 6) where the plain `if` form is threaded."""
    kinds = set()

    def rep(m):
        off = int(m.group(5) or 0)
        name = "Acc_%d_%s" % (off, m.group(3).replace(" ", "_"))
        kinds.add((name, off, m.group(3)))
        return "%s%s = %s ? (__int64)((%s*)(%s))->Get() : 0;\n" % (m.group(1), m.group(2), m.group(2), name,
                                                                   m.group(2))
    text = NULLJOIN.sub(rep, text)
    if not kinds:
        return text
    m = re.search(r"^\S[^\n]* FUN_%x\(" % va, text, re.M)
    decl = "".join("struct %s { %s%s f; %s Get() const { return f; } };\n" % (
        n, "char pad[%d]; " % off if off else "", ty, ty) for n, off, ty in sorted(kinds))
    return text[:m.start()] + decl + "\n" + text[m.start():] if m else text


GPCALL = re.compile(r"\(\(([\w ]+?) \(\*\)\(([^()]*)\)\)\(\(__int64\)\(\*\(__int64\*\)(g_[0-9a-f]+)\)\)\)\(")


def global_fnptrs(text):
    """A call through a pointer in a global (an import slot, `call qword ptr [rip + X]`), lifted as
    `((R (*)(A))((__int64)(*(__int64*)g_X)))(..)` on a byte array, as a call through a declared function pointer:
    `extern R (*g_X)(A);` and `g_X(..)`. Only for a global read nowhere else and called with one signature."""
    sigs = {}
    for m in GPCALL.finditer(text):
        sigs.setdefault(m.group(3), set()).add((m.group(1), m.group(2)))
    for g, s in sigs.items():
        if len(s) != 1:
            continue
        rt, args = next(iter(s))
        uses = len(re.findall(r"\b%s\b" % g, text))
        calls = len([m for m in GPCALL.finditer(text) if m.group(3) == g])
        decl = "extern unsigned char %s[];" % g
        if decl not in text or uses != calls + 1:
            continue
        text = text.replace(decl, "extern %s (*%s)(%s);" % (rt, g, args))
        text = GPCALL.sub(lambda m: m.group(3) + "(" if m.group(3) == g else m.group(0), text)
    return text


TSIZE = {"unsigned char": 1, "char": 1, "unsigned short": 2, "short": 2, "int": 4, "unsigned int": 4, "float": 4,
         "__int64": 8, "double": 8}


def slot_structs(text):
    """A home slot whose address is taken and that the lift splits by offset (`v_lh1` and `v_lh1_2`) as one struct
    local: `struct { unsigned short f0; unsigned char f2; } v_lh1;`. Split, a part only ever stored is dead to cl
    and its store dropped; the callee reading the slot through the pointer sees the whole object."""
    decls = {m.group(2): (m.group(1), m.group(0)) for m in re.finditer(r"^    ([\w ]+) (v_lh\d+(?:_\d+)?);$", text, re.M)}
    for base in sorted({n.split("_")[1] for n in decls if n.count("_") == 2}):
        root = "v_" + base
        if root not in decls or not re.search(r"&%s\b(?!_)" % root, text):
            continue
        parts = sorted([(0, root)] + [(int(n.split("_")[2]), n) for n in decls if n.startswith(root + "_")])
        fields, at, ok = [], 0, True
        for off, n in parts:
            ty = decls[n][0]
            sz = TSIZE.get(ty)
            if sz is None or off < at or off % sz:
                ok = False
                break
            if off > at:
                fields.append("char p%d[%d];" % (at, off - at))
            fields.append("%s f%d;" % (ty, off))
            at = off + sz
        if not ok:
            continue
        for off, n in parts[1:]:
            text = text.replace(decls[n][1] + "\n", "")
            text = re.sub(r"\b%s\b" % n, "%s.f%d" % (root, off), text)
        text = text.replace(decls[root][1], "    struct { %s } %s;" % (" ".join(fields), root))
        text = re.sub(r"(?<![&\w])%s\b(?![._\w])" % root, root + ".f0", text)
        text = text.replace("struct { %s } %s.f0;" % (" ".join(fields), root), "struct { %s } %s;" % (" ".join(fields), root))
    return text


def drop_unused_decls(text, va):
    """Locals declared and never referenced (cl /W3 warns C4101, refused at submit as Q11)."""
    m = re.search(r"^\S[^\n]* FUN_%x\([^\n]*\)\n\{\n" % va, text, re.M)
    if not m:
        return text
    body = text[m.end():]
    out = []
    for ln in body.split("\n"):
        d = re.match(r"^    [\w ]+ (\w+);$", ln)
        if d and len(re.findall(r"\b%s\b" % re.escape(d.group(1)), body)) == 1:
            continue
        out.append(ln)
    return text[:m.end()] + "\n".join(out)


def zero_pairs(text):
    """A literal 8-byte zero store (the original's `mov qword ptr [m], 0`) as two 4-byte zero stores. cl 17.00 keeps
    a known-zero register for zero stores (`mov [m], rbp`) and writes `mov qword ptr [m], 0` only when it combines two
    adjacent int stores of 0 reached by two zero defs (docs/c2/immcand.md 7)."""
    out = []
    for ln in text.split("\n"):
        m = ZSTORE.match(ln)
        if not m:
            out.append(ln)
            continue
        ind, base, off = m.group(1), m.group(2), int(m.group(4) or 0)
        for o in (off, off + 4):
            out.append("%s*(int*)((char*)%s%s) = (int)0;" % (ind, base, " + %d" % o if o else ""))
    return "\n".join(out)


SELARM = re.compile(r"^(\s*)(v\d+) = \(__int64\)\((v\d+|\(__int64\)\(a\d+\)) \+ \(__int64\)(\d+)\);\n"
                    r"\1if \((.+)\) \{\n"
                    r"\1    \2 = \(__int64\)\(\*\(__int64\*\)\(\(char\*\)\(\3\) \+ \4\)\);\n"
                    r"\1\}$", re.M)


def select_arms(text):
    """`p = b + N; if (c) p = *(b + N);` (an inline buffer or a pointer to the heap stored in the same place) as
    `p = !(c) ? b + N : *(b + N);`. As an if, the assignment dominates the load and cl reads it through p
    (`lea rdx, [r8 + 0x18]; ..; mov rdx, [rdx]`); as two arms of ?: it loads `[r8 + 0x18]` as the original does."""
    return SELARM.sub(lambda m: "%s%s = !(%s) ? (__int64)(%s + (__int64)%s) : (__int64)(*(__int64*)((char*)(%s) + %s));"
                      % (m.group(1), m.group(2), m.group(5), m.group(3), m.group(4), m.group(3), m.group(4)), text)


FNEG = re.compile(r"!\(((?:v\d+|\((?:float|double)\)[^;]*?)) (<=?) ([^;]*?)\)\) \{$", re.M)


def float_negs(text):
    """`if (!(a <= b))` / `if (!(a < b))` on floats as `if (a > b)` / `if (a >= b)`: the fall-through of
    `comiss a, b; jbe` / `jb` is exactly the ordered `>` / `>=` (both branches are taken when unordered).
    Written negated, cl may compare the other way round (`movss xmm0, b; comiss xmm0, a; jae`)."""
    flt = set(re.findall(r"^    (?:float|double) (v\d+);$", text, re.M))

    def rep(m):
        a = m.group(1)
        if a.startswith("v") and a not in flt:
            return m.group(0)
        return "%s %s %s) {" % (a, {"<=": ">", "<": ">="}[m.group(2)], m.group(3))
    return FNEG.sub(rep, text)


PREDEC = re.compile(r"^(\s*)\*\((int|__int64|short|char)\*\)(\(\(char\*\)\(\w+\)(?: \+ \d+)?\)) ([-+])= \(\2\)1;\n"
                    r"\1if \(\(\2\)\*\(\2\*\)\3 (==|!=) \(\2\)0\) \{$", re.M)


def pre_decrements(text):
    """`*m -= 1; if (*m == 0)` (`dec dword ptr [m]; jne`: the branch on the flags of the dec) as
    `if (--*m == 0)`. As two statements cl reloads the counter for the test (`cmp dword ptr [m], 0`)."""
    return PREDEC.sub(lambda m: "%sif (%s*(%s*)%s %s (%s)0) {" % (m.group(1), "--" if m.group(4) == "-" else "++",
                                                                  m.group(2), m.group(3), m.group(5), m.group(2)),
                      text)


def retslots(text, img, va):
    """A call that fills a local through the callee's hidden return pointer (the callee returns that same pointer:
    frameinfo64.returns_arg) as a class returned by value, initialised in place:
        v1063 = (__int64)&v_lh3;  v1012 = FUN_X(this, v1063);  ... v_lh3 ...
    ->  RetVal8 v_lh3 = ((RvObj_FUN_X*)(this))->call();  v1012 = (__int64)&v_lh3;  ... v_lh3.v ...
    RetVal<N> has a declared copy constructor, so cl returns it through the hidden pointer (a POD of 1/2/4/8 bytes
    would come back in rax). Only when every later use of the local stays inside the call's block; the slot in rcx is
    a free function FUN_X_rv(...), the slot in rdx a member function of its rcx.
    Opt-in (opts retslot=1), not a default variant: on 150 open functions of a retail cl 17.00 x64 game that pass a
    return slot it gave no match, shape better 2 / worse 28 / same 113 (2026-11-27), and the frame packer still
    visits the object by its uses like the plain local (0x1406e7170's home-slot order unchanged)."""
    import frameinfo64
    lines = text.split("\n")
    decl = {}
    for n, ln in enumerate(lines):
        m = re.match(r"^    ([\w ]+) (v_\w+);$", ln)
        if m and m.group(1) in RV_SIZES:
            decl[m.group(2)] = (n, m.group(1))
    addr = {}                                      # temp -> local whose address it holds
    for n, ln in enumerate(lines):
        m = re.match(r"^\s*(v\d+) = \(__int64\)\(\(__int64\)&(v_\w+)\);$", ln)
        if m and m.group(2) in decl:
            addr[m.group(1)] = (n, m.group(2))
    types, structs, drop = {}, [], set()
    for n, ln in enumerate(lines):
        m = re.match(r"^(\s*)(?:(v\d+) = \([\w ]+\))?FUN_([0-9a-f]+)\((.*)\);$", ln)
        if not m:
            continue
        ind, dst, callee, args = m.group(1), m.group(2), int(m.group(3), 16), _split_args(m.group(4))
        slot = [(p, a) for p, a in enumerate(args[:2]) if re.sub(r"[()]|__int64", "", a) in addr]
        if len(slot) != 1:
            continue
        p, a = slot[0]
        tmp = re.sub(r"[()]|__int64", "", a)
        an, local = addr[tmp]
        if ("rcx", "rdx")[p] not in frameinfo64.returns_arg(img, callee):
            continue
        uses = [k for k, x in enumerate(lines) if k not in (decl[local][0], an) and re.search(r"\b%s\b" % local, x)]
        tdecl = [k for k, x in enumerate(lines) if re.match(r"^    [\w ]+ %s;$" % tmp, x)]
        if not uses or any(k < n for k in uses) or any(re.search(r"\b%s\b" % tmp, x) for k, x in enumerate(lines)
                                                         if k not in [an, n] + tdecl):
            continue
        depth, ok = 0, True                        # the uses stay inside the call's block
        for k in range(n + 1, max(uses) + 1):
            depth += lines[k].count("{") - lines[k].count("}")
            if depth < 0:
                ok = False
                break
        if not ok:
            continue
        ty = decl[local][1]
        sz = RV_SIZES[ty]
        rv = "RetVal%d" % sz
        types[rv] = "struct %s { %s v; %s(const %s&); };" % (rv, ty, rv, rv)
        rest = [x for k, x in enumerate(args) if k != p]
        if p == 1:
            obj = "RvObj_FUN_%x" % callee
            structs.append("struct %s { %s call(%s); };" % (obj, rv, ", ".join("__int64" for _ in rest[1:])))
            call = "((%s*)(%s))->call(%s)" % (obj, rest[0], ", ".join(rest[1:]))
        else:
            fn = "FUN_%x_rv" % callee
            structs.append("%s %s(%s);" % (rv, fn, ", ".join("__int64" for _ in rest)))
            call = "%s(%s)" % (fn, ", ".join(rest))
        new = ["%s%s %s = %s;" % (ind, rv, local, call)]
        if dst:
            new.append("%s%s = (__int64)&%s;" % (ind, dst, local))
        lines[n] = "\n".join(new)
        drop |= {an, decl[local][0]} | set(tdecl)
        for k in uses:
            lines[k] = re.sub(r"\b%s\b(?!\.)" % local, local + ".v", lines[k])
    if not types:
        return text
    lines = [x for k, x in enumerate(lines) if k not in drop]
    out = "\n".join(lines)
    for c in sorted(set(re.findall(r"^\S[^\n]* FUN_([0-9a-f]+)\([^\n]*\);$", out, re.M))):
        if not re.search(r"\bFUN_%s\(" % c, out.split("\n{", 1)[-1]):
            out = re.sub(r"^\S[^\n]* FUN_%s\([^\n]*\);\n" % c, "", out, flags=re.M)
    sig = re.search(r"^\S[^\n]* FUN_%x\(" % va, out, re.M)
    extra = "\n".join(sorted(types.values()) + sorted(set(structs))) + "\n"
    return out[:sig.start()] + extra + out[sig.start():]


BITSLOT_INT = {4: ("1004", "2004"), 8: ("1008", "2008")}
BITSLOT_FLT = {4: "e004", 8: "e008"}


def bit_slots(text, slot_tys):
    """A frame slot stored as a float and loaded as an int of the same size, or the other way round (`movss
    [rsp + N], xmm0; mov eax, [rsp + N]`: cl spilling a float and copying its bits): every access of the other kind
    through a pointer to the slot, `*(unsigned int*)&v_lh2`. Lifted as the declared variable with a cast, the copy
    is a conversion (cvttss2si; and `float = (int)x` warns C4244, refused)."""
    for nm, tys in sorted(slot_tys.items()):
        for sz in (4, 8):
            if BITSLOT_FLT[sz] not in tys or not tys & set(BITSLOT_INT[sz]):
                continue
            v = "v" + nm
            m = re.search(r"^    ([\w ]+) %s;$" % re.escape(v), text, re.M)
            if not m:
                continue
            decl = m.group(1)
            flt = "float" if sz == 4 else "double"
            ints = ("int", "unsigned int") if sz == 4 else ("__int64", "unsigned __int64")
            if decl == flt:
                other = "|".join(re.escape(t) for t in ints)
            elif decl in ints:
                other = re.escape(flt)
            else:
                continue
            if decl == flt and "nz" not in tys:
                # only zeros stored as int: the source's `x = 0.0f` (cl storing a zero register); a conversion,
                # written explicitly (C4244)
                text = re.sub(r"^(\s*)%s = (\((?:%s)\)[^;]*);$" % (re.escape(v), other),
                              lambda q: "%s%s = (%s)(%s);" % (q.group(1), v, flt, q.group(2)), text, flags=re.M)
            text = re.sub(r"^(\s*)%s = \((%s)\)" % (re.escape(v), other),
                          lambda q: "%s*(%s*)&%s = (%s)" % (q.group(1), q.group(2), v, q.group(2)), text, flags=re.M)
            text = re.sub(r"\((%s)\)\(%s\)" % (other, re.escape(v)),
                          lambda q: "(*(%s*)&%s)" % (q.group(1), v), text)
    return text


def variants(img, va, size):
    """[(opts, C++ text)]: the default lifting first, then the readings the bytes leave open (whether rax / xmm0
    at a ret is a value), each text once."""
    out, seen = [], set()
    text, lf = unit(img, va, size)
    out.append(({}, text))
    seen.add(text)
    alts = []
    rets = [{"ret": "void"}] if lf.ret_reg else [{"ret": "rax"}]
    if getattr(lf, "ret_both", False):
        rets.append({"ret": "xmm0"})
    frames = [{"frame": "wide"}] if lf.frame_region else []
    alts = rets + frames + [dict(r, **f) for r in rets for f in frames]
    if any(i.mnemonic == "bt" and i.operands[1].type == X.X86_OP_REG for i in lf.ins):
        alts.append({"bt": "mask"})
    if any(i.mnemonic in ("sqrtps", "sqrtss") for i in lf.ins):
        alts.append({"sqrt": "f"})
    if any(i.mnemonic == "sbb" for i in lf.ins):
        alts.append({"sbb": "neg"})
    try:
        if lf.byte_webs():
            alts = alts + [dict(a, bytewebs=1) for a in [{}] + alts]   # byte-wide webs as unsigned char
    except Exception:
        pass
    try:
        if lf.byte_webs(2):
            alts = alts + [dict(a, shortwebs=1) for a in [{}] + alts]   # 16-bit webs as unsigned short
    except Exception:
        pass
    if any(ZSTORE.match(x) for x in text.split("\n")):
        alts = alts + [dict(a, zeropair=1) for a in [{}] + alts]   # a literal qword 0 store as two int stores
    if re.search(r"^\s*v\d+ = \(__int64\)\(\(__int64\)\(a\d+\)\);$", text, re.M):
        alts.append({"pcopy": 1})                # a parameter copied at entry: passed itself (14 better / 16 worse)
    if slot_structs(text) != text:
        alts = alts + [dict(a, slotstruct=1) for a in [{}] + alts]   # a split home slot whose address is taken
    if getattr(lf, "holes", False):            # a call whose argument registers have a hole: cut there
        alts = alts + [dict(a, argtrim=1) for a in [{}] + alts]
    if dead_loads(text, va) != text:
        alts = alts + [dict(a, deadload=1) for a in [{}] + alts]   # a kept unused load as a volatile member read
    if getattr(lf, "argnear_diff", False):     # an xmm argument register set long before the call
        alts = alts + [dict(a, argnear=1) for a in [{}] + alts]
    if getattr(lf, "xleft", False):            # rcx and xmm0 both set before a call, xmm0 also read elsewhere
        alts = alts + [dict(a, xleft=1) for a in [{}] + alts]
    if getattr(lf, "ret_byte", False) or getattr(lf, "ret_word", False):
        alts.append({"retwide": 1})            # the byte result typed by the widest write (the old reading)
    if lf.frame_region:
        try:
            if unit(img, va, size, {"framelea": 1})[0] != text:   # a slot only lea'd, above the accessed ones,
                alts = alts + [dict(a, framelea=1) for a in [{}] + alts]   # as a field of the frame object
        except Exception:
            pass
    try:
        if unit(img, va, size, {"overlap": 1})[0] != text:   # overlapping slot accesses of other sizes as one object
            alts = alts + [dict(a, overlap=1) for a in [{}] + alts]
    except Exception:
        pass
    if select_arms(text) != text:
        alts = alts + [dict(a, selarm=1) for a in [{}] + alts]   # an inline buffer or its heap pointer as ?:
    if float_negs(text) != text:
        alts = alts + [dict(a, fneg=1) for a in [{}] + alts]   # a negated float compare as the ordered one
    if kept_null_joins(lf.ins) and null_join_accessors(text, va) != text:
        alts = alts + [dict(a, nulljoin=1) for a in [{}] + alts]   # an unthreaded null-check join: ?: accessor

    if frame_tailjmp(lf) and tail_blocks(text, va) != text:
        alts = alts + [dict(a, tailblock=1) for a in [{}] + alts]   # escaped locals in a block: the tail jump
    if kept_hit_tests(lf.ins):
        alts = alts + [dict(a, keeptest=1) for a in [{}] + alts]   # a lookup's kept hit-arc null test
    if getattr(lf, "xadd_kept", False) and join_releases(text) != text:
        alts = alts + [dict(a, joinrel=1) for a in [{}] + alts]   # a kept xadd release: the join's release per arm
    alts += [{"layout": "dupret"}, {"layout": "gotos"}]   # early returns copied / no structuring: the best of
    # 4 readings in 7% of 590 fo4 near-misses (best edits -0.8%, no match); last, so a --vs 4 bench skips them
    if lf.eh_help is not None:                   # the game has a C++ exception frame here: only an EH body can match
        alts = [dict(a, eh=m) for m in ("try", "swallow") for a in [{}] + alts]
        out, seen = [], set()
    for o in alts:
        try:
            t, _ = unit(img, va, size, o)
        except Exception:
            continue
        if t not in seen:
            seen.add(t)
            out.append((o, t))
    return out


_CALLEE_AR = {}
SUBREG = {"rcx": ("rcx", "ecx", "cx", "cl", "ch"), "rdx": ("rdx", "edx", "dx", "dl", "dh"),
          "r8": ("r8", "r8d", "r8w", "r8b"), "r9": ("r9", "r9d", "r9w", "r9b")}


def callee_arity(img, va, depth=0):
    """How many of rcx, rdx, r8, r9 the function at va reads before writing them (the highest such position + 1),
    following jmp thunks and up to its first call / ret / indirect jump; 0 when unknown."""
    if va in _CALLEE_AR:
        return _CALLEE_AR[va]
    _CALLEE_AR[va] = 0
    read, dead = set(), set()
    n = 0
    try:
        for i in img.md.disasm(img.read(va, 0x200), va):
            n += 1
            if n > 80:
                break
            if i.mnemonic == "jmp" and i.operands[0].type == X.X86_OP_IMM and depth < 3 and n == 1:
                _CALLEE_AR[va] = callee_arity(img, i.operands[0].imm, depth + 1)
                return _CALLEE_AR[va]
            try:
                rr, ww = i.regs_access()
            except Exception:
                break
            rn = {i.reg_name(x) for x in rr}
            wn = {i.reg_name(x) for x in ww}
            if i.mnemonic == "xor" and len(i.operands) == 2 and i.op_str.split(",")[0].strip() == \
                    i.op_str.split(",")[1].strip():
                rn = set()
            for p, r in enumerate(ARGR):
                if r in dead:
                    continue
                if rn & set(SUBREG[r]):
                    read.add(p)
                if wn & set(SUBREG[r]):
                    dead.add(r)
            if i.mnemonic in ("call", "ret", "jmp"):
                break
    except Exception:
        pass
    _CALLEE_AR[va] = max(read) + 1 if read else 0
    return _CALLEE_AR[va]


def eh_wrap(body, mode, ret):
    """The body inside try { } catch (...): rethrown ("try") or swallowed ("swallow"). cl gives the function a C++
    exception frame (the UnwindHelp store, no tail calls inside the try) and keeps the catch in a funclet."""
    lines = body.split("\n")
    assert lines[0] == "{" and lines[-1] == "}"
    k = 1
    while k < len(lines) - 1 and (re.match(r"^    [\w ]+\*? \w+(\[\d+\])?;$", lines[k]) or
                                  lines[k].startswith("    struct {")):
        k += 1
    inner = ["    " + l if l.strip() else l for l in lines[k:-1]]
    if mode == "try":
        tail = ["    } catch (...) {", "        throw;", "    }"]
    else:
        tail = ["    } catch (...) {", "    }"] + (["    return 0;"] if ret != "void" else [])
    return "\n".join(lines[:k] + ["    try {"] + inner + tail + ["}"])


def unit(img, va, size, opts=None):
    lf = Lifter(img, va, size, opts)
    il = lf.run()
    nargs = lf.own_arity
    params = ["a%d" % p for p in range(nargs)]
    if lf.float_ret:
        ret = CT[lf.float_ret]
    elif lf.value_ret:
        ret = {"2001": "unsigned char", "1004": "int", "2004": "int", "2002": "unsigned short"}.get(lf.ret_ty,
                                                                                                 "__int64")
    else:
        ret = "void"
    _LAYOUT[0] = (opts or {}).get("layout")
    em = make_emitter(il, params, ret)
    body = em.body()
    have = lf.opts.get("callsig") or {}
    conflict = {cva: c for cva, c in em.calls.items() if len(c["sigs"]) > 1 and cva not in have}
    if conflict:
        # one callee, two signatures: a stale xmm / integer register read as an argument at some call site. Take
        # an integer register wherever the call sites disagree and lift again.
        fs = {}
        for cva, c in conflict.items():
            sigs = sorted(c["sigs"], key=len)
            n = max(len(x) for x in sigs)
            if lf.opts.get("argnear", ARGNEAR) and c.get("lens") and not any("..." in x for x in sigs):
                # the arity most call sites set (ties: the longer): the extra registers elsewhere are stale
                cnt = collections.Counter(c["lens"])
                n = max(cnt, key=lambda m: (cnt[m], m))
            kinds = []
            for p in range(n):
                ts = {x[p] for x in sigs if p < len(x)}
                kinds.append("x" if ts and all(t in ("float", "double") for t in ts) else "r")
            fs[cva] = kinds
        return unit(img, va, size, dict(lf.opts, callsig={**have, **fs}))
    own = em.calls.get(va)
    if own and not lf.opts.get("selfsig"):
        n = max((len(x) for x in own["sigs"] if "..." not in x), default=0)
        if n > nargs:
            longest = max((x for x in own["sigs"] if "..." not in x), key=len)
            return unit(img, va, size, dict(lf.opts, selfsig=list(longest)))
    try:
        import il2c_lift
        body = il2c_lift.drop_dead(body)
    except Exception:
        pass
    if ret != "void":
        body = re.sub(r"\breturn;", "return 0;", body)
    # the register webs (t1001..) are variables, not compiler temporaries: named v1001.. so that tools keying on
    # `t\d+` for cl's own temporaries (ncolsim.named, realize --from-ncol) keep them; after drop_dead, which
    # works on the t-names
    body = re.sub(r"\bt(\d+)\b", lambda m: "v" + m.group(1) if 1000 < int(m.group(1)) <= 1000 + lf.nwebs
                  else m.group(0), body)
    if lf.opts.get("eh"):
        body = eh_wrap(body, lf.opts["eh"], ret)
    typed = ["%s a%d" % (CT.get(lf.args_read.get(p, "1008"), "__int64"), p) for p in range(nargs)]
    need_imm = any(k in body for k in ("_mm_fmadd_", "_mm_fmsub_", "_mm_fnmadd_", "_mm_fnmsub_"))
    head = ["#include <immintrin.h>"] if need_imm else (["#include <intrin.h>"] if em.intrin or "__m128" in body else [])
    if getattr(em, "mathh", False):
        head.insert(0, "#include <math.h>")
    if em.prelude:
        head.append("".join(em.prelude))
    # a char array is 1-aligned: cl moves a vector through it with movups; one used as a vector is 16-aligned
    head += ["extern %sunsigned char g_%x[];" % ("__declspec(align(16)) " if g in em.gl16 else "", g)
             for g in sorted(em.gl)]
    head += ["extern __declspec(thread) unsigned char g_%x[];" % g for g in sorted(em.tls)]
    for cva, c in sorted(em.calls.items()):
        if cva == va and len(c["sigs"]) == 1:
            continue                         # a recursive call: the definition declares it (with its own type)
        r = c["ret"] or "void"
        for sig in sorted(c["sigs"]):
            head.append("%s FUN_%x(%s);" % (r, cva, ", ".join(sig)))
    sig = "%s FUN_%x(%s)\n" % (ret, va, ", ".join(typed) or "void")
    text = "\n".join(head) + ("\n\n" if head else "") + sig + body + "\n"
    if not lf.opts.get("nobitslot"):
        text = bit_slots(text, lf.slot_tys)
    if lf.opts.get("pcopy", PCOPY):
        text = param_copies(text, va)
    if lf.opts.get("outsize", OUTSIZE):
        text = outparam_sizes(text, img)
    if lf.opts.get("retslot"):
        text = retslots(text, img, va)
    if lf.opts.get("zeropair"):
        text = zero_pairs(text)
    if lf.opts.get("selarm"):
        text = select_arms(text)
    if not lf.opts.get("nopredec"):
        text = pre_decrements(text)
    if lf.opts.get("layout") == "dupret":
        text = layout_dupret(text, va)
    if lf.opts.get("layout") == "dupret" and not lf.opts.get("noearlyret") or lf.opts.get("earlyret"):
        text = early_returns(text)
    if lf.opts.get("layout") == "elseswap":
        text = layout_elseswap(text, va)
    if lf.opts.get("deadload"):
        text = dead_loads(text, va)
    if lf.opts.get("slotstruct"):
        text = slot_structs(text)
    if lf.opts.get("nulljoin"):
        text = null_join_accessors(text, va)
    if lf.opts.get("fneg"):
        text = float_negs(text)
    if lf.opts.get("tailblock"):
        text = tail_blocks(text, va)
    if lf.opts.get("joinrel"):
        text = join_releases(text)
    if not lf.opts.get("nofnptr"):
        text = global_fnptrs(text)
    # INT_MIN: `-2147483648` is unary minus on an unsigned literal (C4146, refused as Q11; +2^31 in an __int64)
    text = re.sub(r"(?<![\w.])-2147483648(?![\w.])", "(-2147483647 - 1)", text)
    text = drop_unused_decls(text, va)
    if lf.opts.get("bytewebs"):
        for n in lf.byte_webs():
            text = re.sub(r"^    (?:unsigned int|int|unsigned short) v%s;$" % n[1:], "    unsigned char v%s;" % n[1:],
                          text, flags=re.M)
    if lf.opts.get("shortwebs"):
        for n in lf.byte_webs(2):
            text = re.sub(r"^    (?:unsigned int|int) v%s;$" % n[1:], "    unsigned short v%s;" % n[1:], text, flags=re.M)
    return text, lf


# ------------------------------------------------------------------------------------------------------ checking

_pe = {}


def index(img=None):
    """va -> {"size": N, "flags": [...]} from INDEX, else from the image's .pdata (unchained entries)."""
    if INDEX:
        d = json.load(open(INDEX))
        return {int(f["address"], 16): f for f in d["functions"]}
    import struct
    img = img or Image()
    dd = img.pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
    raw = img.pe.get_data(dd.VirtualAddress, dd.Size) if dd.Size else b""
    out = {}
    for k in range(0, len(raw) - 11, 12):
        b, e, u = struct.unpack_from("<III", raw, k)
        try:
            flags = img.pe.get_data(u, 1)[0] >> 3
        except Exception:
            continue
        if b and not flags & 4:                    # UNW_FLAG_CHAININFO: a later part of a split function
            out[img.base + b] = {"size": e - b}
    return out


EXTRA_SETS = []      # --extra-set: whole flag sets tried after the usual ones
ONLY_EXTRA = [False]  # --only-extra: try those alone
# also try /fp:fast where the bytes do not say which float model (a site that accepts /fp:fast for every function)
ARGNEAR = False     # call arities from the argument registers each call's own block sets (opts argnear)
FP_FALLBACK = os.environ.get("LIFT64_FPFAST") == "1"


def flag_sets(va, entry=None, flags=None):
    """The flag sets to try: --flags, else the index entry's, else /O2 /GS-; each with /fp:fast first when the
    function's bytes say /fp:fast (fp_mode), never when they say /fp:precise; then --extra-set's."""
    if flags:
        return flags
    extra = [list(x) for x in EXTRA_SETS]
    if ONLY_EXTRA[0]:
        return extra
    sets = [list(f) for f in (entry or {}).get("flags") or []] or [list(f) for f in DEFAULT_FLAGS]
    if any(f.startswith("/fp:") for s in sets for f in s):
        return sets + extra
    fast = [s + ["/fp:fast"] for s in sets]
    fp = fp_mode(va, (entry or {}).get("size"))
    if fp == "fast":                             # the bytes say /fp:fast: try it first
        return fast + sets + extra
    if fp == "precise" or not FP_FALLBACK and fp != "compare":
        return sets + extra
    return sets + fast + extra


_FP = {}


def fp_mode(va, size=None):
    """"fast" when a float compare's equality branch has no parity check (je/jne right after ucomiss/comiss),
    "precise" when it has one (jp/jnp), "compare" for float compares with neither, else None. Reads `size` bytes
    (default 0x400)."""
    if va in _FP:
        return _FP[va]
    try:
        ins = Image().insns(va, size or 0x400)
    except Exception:
        ins = []
    mode = None
    for k, i in enumerate(ins):
        if i.mnemonic not in ("ucomiss", "comiss", "ucomisd", "comisd"):
            continue
        mode = mode or "compare"                   # float compares, no equality evidence (yet): try both modes
        # (`comiss a, b; jb` is a < b under /fp:fast, but also !(a >= b) under /fp:precise: not evidence)
        nxt = [x.mnemonic for x in ins[k + 1:k + 3]]
        if nxt and nxt[0] in ("jp", "jnp"):
            mode = "precise"
            break
        if nxt and nxt[0] in ("je", "jne", "sete", "setne"):
            mode = "fast"
    _FP[va] = mode
    return mode


def check(va, size, text, workdir, flags=None, entry=None):
    import x64check
    path = BINARY
    if path not in _pe:
        _pe[path] = x64check.Pe(path)
    d = os.path.join(workdir, "%x" % va)
    os.makedirs(d, exist_ok=True)
    sets = flag_sets(va, entry, flags)
    if not flags and not re.search(r"\b(float|double|__m128\w*)\b", text):   # /fp:fast changes only float code
        sets = [f for f in sets if "/fp:fast" not in f or f in EXTRA_SETS] or sets
    json.dump(dict(address="0x%x" % va, size=size, name="FUN_%x" % va, flags=sets[0], accept_also=sets[1:]),
              open(os.path.join(d, "pack.json"), "w"))
    src = os.path.join(d, "lifted.cpp")
    open(src, "w").write(text)
    best = None
    for fl in sets:
        prev_c2 = os.environ.get("C2_BUILD")
        if _C2_BUILD and not os.environ.get("C2_CL64"):
            os.environ["C2_BUILD"] = _C2_BUILD
        try:
            res = x64check.check(_pe[path], va, size, src, fl, full_diff=os.path.join(d, "diff.txt"))
        finally:
            if prev_c2 is None:
                os.environ.pop("C2_BUILD", None)
            else:
                os.environ["C2_BUILD"] = prev_c2
        if res["status"] == "match":
            return res
        if res.get("rows"):
            import x64metrics
            res["metrics"] = x64metrics.metrics_of(res)       # edits, shape, mapcost, regpairs (x64metrics.py)
            del res["rows"]
        if best is None or res.get("differing_instructions", 1 << 30) < best.get("differing_instructions", 1 << 30):
            best = res
    return best


def _one(args):
    global BINARY
    va, entry, workdir, BINARY, flags, EXTRA_SETS[:], ONLY_EXTRA[0] = args
    size = entry["size"]
    t0 = time.time()
    out = dict(va="%x" % va, size=size)
    try:
        img = Image()
        vs = variants(img, va, size)
    except Unsupported as e:
        out.update(status="UNSUPPORTED", why=str(e)[:100])
        return out
    except Exception as e:
        if type(e).__name__ == "Unsupported":
            out.update(status="UNSUPPORTED", why="emit: " + str(e)[:100])
        else:
            out.update(status="ERROR", why=("%s: %s" % (type(e).__name__, e))[:140])
        return out
    res = None
    try:
        for n, (o, text) in enumerate(vs):
            r = check(va, size, text, workdir, flags, entry)
            r["opts"] = o
            if res is None or r["status"] == "match" or (res["status"] != "match" and r.get(
                    "differing_instructions", 1 << 30) < res.get("differing_instructions", 1 << 30)):
                res = r
                if n:
                    open(os.path.join(workdir, "%x" % va, "lifted.cpp"), "w").write(text)
            if r["status"] == "match":
                break
        if res["opts"] != vs[-1][0] and res["status"] != "match":
            open(os.path.join(workdir, "%x" % va, "lifted.cpp"), "w").write(dict((repr(o), t) for o, t in vs)[
                repr(res["opts"])])
    except Exception as e:
        out.update(status="CHECK-ERROR", why=("%s: %s" % (type(e).__name__, e))[:140])
        return out
    out["opts"] = res.get("opts")
    st = res["status"]
    ninst = len(Image().insns(va, size))
    out.update(status={"match": "MATCH", "no match": "DIFF", "does not build": "CL-ERROR"}.get(st, st.upper()),
               ninst=ninst, diff=res.get("differing_instructions"), flags=" ".join(res.get("flags") or []),
               secs=round(time.time() - t0, 1))
    if res.get("metrics"):
        m = res["metrics"]
        out.update(edits=m["edits"], shape=m["edits_noreg"], mapcost=m["mapcost"], n_orig=m["n_orig"])
    if st == "does not build":
        out["why"] = "; ".join(res.get("errors") or [])[:160]
    if st == "no match" and res.get("differing_instructions") is None:
        out["why"] = "; ".join(str(e) for e in res.get("errors") or [])[:160]
    return out


def laptop_backend():
    """tools/laptop64.py, the optional Windows compile machine (not part of every checkout): its module, or a clear
    exit when it is absent."""
    try:
        import laptop64
    except ImportError:
        raise SystemExit("--laptop needs tools/laptop64.py (the Windows compile-machine client), which this checkout "
                         "does not have; run without --laptop to compile here")
    return laptop64


def bench_laptop(img, vas, idx, flags=None, nvar=4):
    """The bench on the Windows compile machine (tools/laptop64.py: one upload per chunk of 120 functions; lint off,
    /W0). Each function: its first `nvar` lifter variants under its flag sets, the best kept. Rows as _one's."""
    laptop64 = laptop_backend()
    jobs, rows = [], []
    for va in vas:
        size = idx[va]["size"]
        try:
            vs = variants(img, va, size)
        except Exception as e:
            st = "UNSUPPORTED" if type(e).__name__ == "Unsupported" else "ERROR"
            rows.append(dict(va="%x" % va, size=size, status=st, why=str(e)[:100]))
            continue
        fl = flags or flag_sets(va, idx[va])
        jobs.append({"key": "%x" % va, "addr": va, "size": size, "cands": [t for _, t in vs][:nvar], "flagsets": fl})
    res = laptop64.run_batch(jobs, chunk=120)
    for j in jobs:
        r = res.get(j["key"]) or {"status": "error"}
        st = {"match": "MATCH", "no match": "DIFF", "does not build": "CL-ERROR"}.get(r.get("status"),
                                                                                   str(r.get("status")).upper())
        rows.append(dict(va=j["key"], size=j["size"], status=st, flags=" ".join(r.get("flags") or []),
                         edits=r.get("edits"), shape=r.get("edits_noreg"), mapcost=r.get("mapcost"),
                         why="" if st == "MATCH" else "; ".join(map(str, r.get("errors") or []))[:160]))
    for r in rows:
        print(json.dumps(r), flush=True)
    return rows


def main(argv):
    global BINARY, INDEX
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=("il", "unit", "check", "bench"))
    ap.add_argument("va", nargs="?")
    ap.add_argument("--binary", help="the x64 executable (or LIFT64_BINARY)")
    ap.add_argument("--index", help="function index JSON (or LIFT64_INDEX); default: the executable's .pdata")
    ap.add_argument("--size", type=int, help="the function's size in bytes (il / unit / check)")
    ap.add_argument("--sample", type=int, default=40)
    ap.add_argument("--max-size", type=int, default=256)
    ap.add_argument("--min-size", type=int, default=8)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--flags", help="one flag set, comma-separated; several separated by ';'")
    ap.add_argument("--json")
    ap.add_argument("--work", default=os.path.join(os.path.dirname(HERE), "work", "lift64"))
    ap.add_argument("--vas", help="file of addresses (one per line) instead of a random sample")
    ap.add_argument("--extra-set", action="append", default=[],
                    help="one more whole flag set, comma-separated (repeatable), e.g. a proven PDB unit set")
    ap.add_argument("--only-extra", action="store_true", help="try only the --extra-set flag sets")
    ap.add_argument("--laptop", action="store_true",
                    help="bench: compile and compare on the Windows compile machine (tools/laptop64.py) instead of here")
    a = ap.parse_args(argv)
    BINARY, INDEX = a.binary or BINARY, a.index or INDEX
    EXTRA_SETS[:] = [x.split(",") for x in a.extra_set]
    ONLY_EXTRA[0] = a.only_extra
    flags = [f.split(",") for f in a.flags.split(";")] if a.flags else None
    img = Image()
    idx = {} if a.size and a.cmd != "bench" else index(img)
    if a.cmd in ("il", "unit", "check"):
        va = int(a.va, 16)
        if a.size:
            idx[va] = dict(idx.get(va) or {}, size=a.size)
        if va not in idx:
            sys.exit("lift2il64: no size for 0x%x (not in the index or .pdata): give --size" % va)
        size = idx[va]["size"]
        if a.cmd == "il":
            print("\n".join(Lifter(img, va, size).run()))
            return 0
        text, lf = unit(img, va, size)
        if a.cmd == "unit":
            print(text)
            return 0
        res = check(va, size, text, a.work, flags, idx[va])
        m = res.get("metrics")
        print(res["status"].upper(), res.get("differing_instructions", ""), " ".join(res.get("flags") or []),
              "  edits %d shape %d mapcost %d" % (m["edits"], m["edits_noreg"], m["mapcost"]) if m else "")
        if res.get("diff"):
            print(res["diff"])
        if res.get("errors"):
            print("\n".join(map(str, res["errors"]))[:2000])
        return 0 if res["status"] == "match" else 1
    if a.vas:
        vas = [int(l.split()[0], 16) for l in open(a.vas) if l.strip()]
    else:
        pool = sorted(v for v, f in idx.items() if a.min_size <= f["size"] <= a.max_size)
        random.Random(a.seed).shuffle(pool)
        vas = pool[:a.sample]
    os.makedirs(a.work, exist_ok=True)
    if a.laptop:
        rows = bench_laptop(img, vas, idx, flags)
    else:
        from concurrent.futures import ProcessPoolExecutor
        rows = []
        with ProcessPoolExecutor(a.jobs) as ex:
            for r in ex.map(_one, [(v, idx[v], a.work, BINARY, flags, EXTRA_SETS, a.only_extra) for v in vas]):
                rows.append(r)
                print(json.dumps(r), flush=True)
    c = collections.Counter(r["status"] for r in rows)
    print("summary:", dict(c), "of", len(rows))
    why = collections.Counter(re.sub(r"0x[0-9a-f]+|\d+", "N", r.get("why", "")) for r in rows if r["status"] != "MATCH"
                              and r.get("why"))
    for w, n in why.most_common(25):
        print("  %4d  %s" % (n, w))
    if a.json:
        json.dump(rows, open(a.json, "w"), indent=0)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
