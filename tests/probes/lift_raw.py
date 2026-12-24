# lift_raw.py: what the lifter says of a few functions given as bytes, at the places where it has to refuse, or where the
# function never comes back so that nothing can run beside it (docs/c2/lift2il.md).
import capstone as _cs
import lift2il as _l2


class _Raw:
    """an image of a few functions at fixed addresses"""
    def __init__(self, **at):
        self.md = _cs.Cs(_cs.CS_ARCH_X86, _cs.CS_MODE_32)
        self.md.detail = True
        self.base, self.mem = 0x1000, bytearray(b"\xcc" * 0x1000)
        for k, v in at.items():
            b = bytes.fromhex(v)
            self.mem[int(k[1:], 16) - self.base:int(k[1:], 16) - self.base + len(b)] = b
        self.secs, self.data = [(self.base, len(self.mem), 0)], bytes(self.mem)

    def bytes(self, va, n):
        return bytes(self.mem[va - self.base:va - self.base + n])

    def off(self, va):
        return va - self.base if self.is_code(va) else None

    def reloc_at(self, va):
        return False

    def is_code(self, va):
        return self.base <= va < self.base + len(self.mem)

    def insns(self, va, n):
        return list(self.md.disasm(self.bytes(va, n), va))


def _raw(n, **at):
    try:
        lf, il = _l2.run_checked(_Raw(**at), 0x1000, n)
        return [l.split(" ", 2)[2].replace("0 0 | ", "") for l in il if l[:2] == "I "]
    except _l2.Unsupported as ex:
        return "refused: %s" % ex


# push ebp; mov ebp, esp; push ecx; cmp dword [ebp+8], 0; je L; mov eax, 1; leave; ret; L: jmp 1100  (1100: never returns)
_t = _raw(0x1b, _1000="55 8bec 51 837d0800 7407 b801000000 c9 c3 e9ea000000", _1100="6a05 ff1500180000 cc")
check("lift2il: a jump out of a standing frame is a call that never comes back, without arguments",
      _t[-1] if isinstance(_t, list) else _t, "OPCALL  <- ?FUN_00001100@@YAXXZ:1004 ; s0=?FUN_00001100@@YAXXZ noreturn=1")
# push edi; mov edi, [esp+8]; jmp 1100  (1100: mov ecx, [esp+0xc]; pop edi; ret)
_t = _raw(10, _1000="57 8b7c2408 e9f6000000", _1100="8b4c240c 5f c3")
check("lift2il: .. a target that takes the frame over is the function's own code", _t, ["OPASSIGN t1001:1004 <- _a4:1004", "OPGOTO  <- s0:0 -> ; s0=L1100",
                                                                                   "OPASSIGN t1002:1004 <- _a8:1004", "OPRET  <- "])
# fld xword [esp+4]; ret
check("lift2il: an 80-bit x87 value in memory is refused", _raw(5, _1000="db6c2404 c3"), "refused: an 80-bit x87 value in memory (fld)")
# fild dword [esp+4]; fmul dword [esp+8]; jmp __ftol2 (push ebp; mov ebp, esp; sub esp, 0x20; and esp, -16; fld st0; fst [esp+18]; fistp qword [esp+10]; ..)
_t = _raw(13, _1000="db442404 d84c2408 e9f3000000", _1100="55 8bec 83ec20 83e4f0 d9c0 d9542418 df7c2410 df6c2410 8b542418 8b442410 85c0 743c dee9 85d2 791e c9 c3")
check("lift2il: a tail jump to _ftol returns the int", _t[-1] if isinstance(_t, list) else _t, "OPRET  <- t3:1004")
# sub esp, 16; mov [esp], 7; mov eax, [esp+20]; push 0; push eax (three times); call 1100; mov edx, eax; add esp, 16; mov eax, [esp]; ..
# 1100: push esi; mov esi, [esp+8]; push 5; push 3; call [1800]; mov ecx, [esp+24]; push eax; call [1804]; ..: the slot is the fourth
# argument or the fifth, by which of the two calls takes the 5 off
_t = _raw(0x26, _1000="83ec10 c7042407000000 8b442414 6a00 50 50 50 e8e8000000 8bd0 83c410 8b0424 03c2 83c410 c3",
          _1100="56 8b742408 6a05 6a03 ff1500180000 8b4c2418 50 ff1504180000 03c6 5e c3")
check("lift2il: a callee that may read four or five arguments gets what its caller takes off", len([x for x in _t if x.startswith("OPARG")]), 4)
