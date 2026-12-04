# lift2il.Lifter.callee_pop: what a function pops on return, read from its own `ret`, following a function-ending
# tail jump (`jmp X; int3`). A __thiscall tail call passes the caller's argument slots only up to what the callee
# pops, so `mov ecx, [esp+4]; jmp m` (`o->m();`) passes no stack argument (Scarface xb 001d7560, 001782a0).
import capstone as _cs
import lift2il as _l2


class _Img:
    def __init__(self, code, base):
        self.code, self.base = code, base
        self.md = _cs.Cs(_cs.CS_ARCH_X86, _cs.CS_MODE_32)
        self.md.detail = True

    def insns(self, va, n):
        o = va - self.base
        return list(self.md.disasm(self.code[o:o + n], va)) if 0 <= o < len(self.code) else []


# 0x1000: ret 8 | 0x1010: mov eax, 1; ret | 0x1020: add ecx, 0x88; jmp 0x1000 | 0x1030: jmp 0x1030 (a cycle)
_code = bytearray(b"\xcc" * 0x40)
_code[0x00:0x03] = b"\xc2\x08\x00"
_code[0x10:0x16] = b"\xb8\x01\x00\x00\x00\xc3"
_code[0x20:0x2b] = b"\x81\xc1\x88\x00\x00\x00\xe9" + (0x1000 - 0x102B).to_bytes(4, "little", signed=True)
_code[0x30:0x35] = b"\xe9" + (0x1030 - 0x1035).to_bytes(4, "little", signed=True)
_self = _l2.Lifter.__new__(_l2.Lifter)    # only img is needed
_self.img = _Img(bytes(_code), 0x1000)
_pop = _self.callee_pop
check("lift2il callee_pop: `ret 8` -> 8, `ret` -> 0, a tail jump to `ret 8` -> 8, a jump to itself -> None",
      (_pop(0x1000), _pop(0x1010), _pop(0x1020), _pop(0x1030)), (8, 0, 8, None))
