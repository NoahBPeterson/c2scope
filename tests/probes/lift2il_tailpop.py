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
# what an import pops: the C runtime's functions and a C++ name that says __cdecl nothing (Spore 0095c420, ceil)
import callees as _ce
_im = type("I", (), {})()
_im.pe, _im._iat = object(), {1: "ceil", 2: "ceil", 3: "?f@@YAXH@Z", 4: "?f@@YGXH@Z", 5: "Sleep", 6: "_CxxThrowException"}
_im._iat_dll = {1: "MSVCR80.dll", 2: "other.dll", 3: "other.dll", 4: "other.dll", 5: "KERNEL32.dll", 6: "MSVCR80.dll"}
check("callees import_pop: 0 for the C runtime's and for a name with __cdecl in it, else what the SDK says, or None",
      [_ce.import_pop(_im, _a) for _a in (1, 2, 3, 4, 5, 6, 7)], [0, None, 0, None, 4, 8, None])
# a slot an unwind funclet reads: its stores are the function's own where it reads the slot too (Spore 0071ac50, 007cc7f0);
# the others stay marked eh=home (ehlift.plain leaves those out)
_self.lines = ["I 1 OPASSIGN 0 0 | _l16:1004 <- t1:1004 ; eh=home", "I 2 OPASSIGN 0 0 | _l20:1004 <- t1:1004 ; eh=home",
               "I 3 OPASSIGN 0 0 | _a4:1004 <- t1:1004 ; eh=home", "I 4 OPASSIGN 0 0 | _l24:1004 <- _l20:1004", "I 5 OPRET 0 0 |  <- [_a4:1004+8]:1004"]
_self.eh_unread()
check("lift2il eh_unread: only the stores to a slot nothing in the function reads are the funclet's alone",
      ([_l.split()[1] for _l in _self.lines], [_l.split()[1] for _l in _self.lines if "eh=home" in _l]), (["1", "2", "3", "4", "5"], ["1"]))
# callee_reads looks at 0x800 bytes: a branch further on goes to the function's own code, whose [esp+24] is a local there,
# and is no tail call (Spore 00a32550). mov eax, [esp+4]; je 0x1900; nops; .. | 0x1900: mov eax, [esp+0x18]; ret
_code = bytearray(b"\x90" * 0xA00)
_code[0:10] = b"\x8b\x44\x24\x04\x0f\x84" + (0x1900 - 0x100A).to_bytes(4, "little")
_code[0x900:0x905] = b"\x8b\x44\x24\x18\xc3"
_far = _l2.Lifter.__new__(_l2.Lifter)
_far.img, _far.va, _far.size = _Img(bytes(_code), 0x1000), 0x9000, 16
_far.md = _far.img.md
check("lift2il callee_reads: a branch past what is read is not a tail call", _far.callee_reads(0x1000), (4, False))
# a stand-in for a static callee may call what takes a register no declaration names; the function itself may not
import il2c_lift as _il
_code = bytearray(b"\xcc" * 0x20)
_code[0:4] = b"\x8d\x46\x04\xc3"                                    # 0x2000: lea eax, [esi+4]; ret
_far.img, _far.ins, _far.inside = _Img(bytes(_code), 0x2000), [1], lambda a: False
_far.__dict__.pop("_custom_regs", None)


def _refused(text):
    try:
        _il.check_regs(_far.img, 0x9000, _far, text)
    except _il.Unsupported as ex:
        return "esi" in str(ex)
    return False


check("il2c_lift check_regs: a call that loses a register argument is refused, in a static callee's stand-in it is not",
      (_refused("void FUN_00009000()\n{\n    FUN_00002000();\n}\n"),
       _refused("static void FUN_00003000()\n{\n    FUNr003000_00002000();\n}\nvoid FUN_00009000()\n{\n    FUN_00003000();\n}\n")),
      (True, False))
