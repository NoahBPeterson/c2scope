# asmlift.asm_unit: an /Od function that is one inline-asm block is written back as that block, its parameter
# slots named (a4), its saves left to cl; a body that lives in frame homes (cl's own /Od code) is refused, so the
# fallback never passes compiled output off as asm (Spore 004f90a0, 00fd1e50; the mixed 004f8f70 refused).
import capstone as _cs
import asmlift as _al


class _Img:
    def __init__(self, code, base):
        self.code, self.base, self.relocs = code, base, []
        self.md = _cs.Cs(_cs.CS_ARCH_X86, _cs.CS_MODE_32)
        self.md.detail = True

    def insns(self, va, n):
        o = va - self.base
        return list(self.md.disasm(self.code[o:o + n], va)) if 0 <= o < len(self.code) else []

    def off(self, va):
        return va - self.base if 0 <= va - self.base < len(self.code) else None


# push ebp; mov ebp, esp; push ebx; mov ebx, [ebp+8]; movaps xmm0, [ebx]; addps xmm0, xmm0; mulps xmm0, xmm0;
# movaps [ebx], xmm0; pop ebx; pop ebp; ret 4
_asm = bytes.fromhex("55" "8bec" "53" "8b5d08" "0f2803" "0f58c0" "0f59c0" "0f2903" "5b" "5d" "c20400")
_t, _lf = _al.asm_unit(_Img(_asm, 0x1000), 0x1000, len(_asm), set(), "/Od /TP")
check("asmlift: a register-only /Od body is an __asm block on the parameter a4, stdcall, no push of ebx",
      ("__asm {" in _t, "mov ebx, a4" in _t, "__stdcall FUN_00001000(int a4)" in _t, "push ebx" in _t,
       _lf.goto_shapes), (True, True, True, False, []))

# cl's /Od style: push ebp; mov ebp, esp; sub esp, 8; mov eax, [ebp+8]; mov [ebp-4], eax; mov ecx, [ebp-4];
# mov [ebp-8], ecx; movaps xmm0, [ecx]; mov esp, ebp; pop ebp; ret 4
_od = bytes.fromhex("55" "8bec" "83ec08" "8b4508" "8945fc" "8b4dfc" "894df8" "0f2801" "8be5" "5d" "c20400")
try:
    _al.asm_unit(_Img(_od, 0x1000), 0x1000, len(_od), set(), "/Od /TP")
    _r = "lifted"
except Exception as _e:
    _r = str(_e).split(" (")[0]
check("asmlift: a body in its frame homes (cl's own /Od code) is refused", _r, "asm: compiled code")
