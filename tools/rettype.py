#!/usr/bin/env python3
"""rettype.py: does the original return a value? Read from its direct callers, compared with the draft's declaration.

usage: rettype.py IMAGE VA SIZE [DECORATED_NAME]      (x86; neartriage.py asks it by itself with --image)

A draft that returns a pointer or an int where the original returns nothing keeps a value in eax up to every `ret`:
other registers, another block order, another issue order, and nothing in the difference names the return type. What the
original's callers do with eax after the call does. After each direct call the code is followed over jumps to the first
instruction that reads eax (`read`), writes it or calls again (`dead`), or to the caller's own `ret` (`ret`: the caller
may hand it on).

  draft returns a value, some caller drops eax and none reads it  -> perhaps void
  draft is void, a caller reads eax                               -> perhaps it returns a value

The original's own code says it more surely one way: a write of eax before a `ret` that nothing reads is there to be
returned (`xor al, al`; `mov eax, esi`), or the optimizer had dropped it. With one there is no "void" hint, and a void
draft gets the other hint without any caller. (Optimized code only: /Od keeps dead writes.) Constructors return `this` by the ABI, floats come back in st0, and a class
by value in memory: not judged. Calls through pointers and tables are not seen, so this is a hint, not a proof.
Idea and first version: voidscan.py of the Mount & Blade decompilation.
"""
import struct, sys
import textre as re

EAX = ("eax", "ax", "al", "ah")


def declared(name):
    """'void' | 'value' | None (not judged) from an x86 decorated name."""
    m = re.match(r"\?(\?.)?", name or "")
    if not m or re.match(r"\?\?[01_]", name):               # C names, constructors, destructors, compiler helpers
        return None
    # after the qualified name's @@: access letter, this's cv letter for a non-static member, calling convention
    m = re.search(r"@@(?:[CDKLST Y]|[AEIMQUBFJNRV][A-D])[A-J](\?[A-D])?(.)", name)
    if not m:
        return None
    r = m.group(2)
    return "void" if r == "X" and not m.group(1) else None if m.group(1) or r in "@MNOTUV" else "value"


def _regs(i, k):
    return {i.reg_name(r) for r in i.regs_access()[k]}


class Image:
    """read(va, n), and the code sections of a PE image"""

    def __init__(self, path):
        import capstone, pefile, pemem
        pe = pefile.PE(path, fast_load=True)
        self.mem, self.base = pemem.mapped(pe), pe.OPTIONAL_HEADER.ImageBase
        self.code = [(s.VirtualAddress, s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData))
                     for s in pe.sections if s.Characteristics & 0x20000000]
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        self.md.detail = True

    def insn(self, va):
        o = va - self.base
        return next(self.md.disasm(bytes(self.mem[o:o + 16]), va, 1), None) if 0 <= o < len(self.mem) else None

    def callers(self, va):
        """[address after the call] of each `call va` (every E8 whose distance is right: a data byte can look like one)"""
        out = []
        for lo, hi in self.code:
            b = bytes(self.mem[lo:hi])
            at = b.find(b"\xe8")
            while 0 <= at <= len(b) - 5:
                if (self.base + lo + at + 5 + struct.unpack_from("<i", b, at + 1)[0]) & 0xffffffff == va:
                    out.append(self.base + lo + at + 5)
                at = b.find(b"\xe8", at + 1)
        return out

    def fate(self, a, depth=0, seen=None):
        """What becomes of eax from address a on: read | dead | ret | ? (lost: an indirect jump, too far)."""
        seen = set() if seen is None else seen
        for _ in range(60):
            if a in seen:
                return "dead"
            seen.add(a)
            i = self.insn(a)
            if i is None or i.mnemonic == "int3":
                return "?"
            m, r, w = i.mnemonic, _regs(i, 0), _regs(i, 1)
            if m.startswith("ret"):
                return "ret"
            zero = m in ("xor", "sub") and i.op_str in ("eax, eax", "al, al")
            if not zero and r & set(EAX):
                return "read"
            if m == "call" or w & set(EAX):
                return "dead"
            if m == "jmp" or m.startswith("j"):
                if i.operands[0].type != 2:                 # (X86_OP_IMM)
                    return "?"
                t = i.operands[0].imm & 0xffffffff
                if m == "jmp":
                    a = t
                    continue
                f = [self.fate(t, depth + 1, seen), self.fate(a + i.size, depth + 1, seen)] if depth < 6 else ["?"]
                return next((k for k in ("read", "?", "ret") if k in f), "dead")
            a += i.size
        return "?"

    def sets_result(self, va, size):
        """The address of a write of eax that only the return can be for: in the straight code before a `ret`, nothing reads
        it, and it is no call and no instruction that is there for something else (its flags, edx, memory). cl's optimizer
        would have dropped it in a void function. None if there is none. One dead write does stay behind: `add eax, ebx`
        of an address that was folded into the accesses beside it (`mov edx, [eax + ebx + 48h]; add eax, ebx`)."""
        a, last, folded = va, None, set()
        while a < va + size:
            i = self.insn(a)
            if i is None:
                return None
            m, r, w = i.mnemonic, _regs(i, 0), _regs(i, 1)
            zero = m in ("xor", "sub") and i.op_str in ("eax, eax", "al, al")
            for o in i.operands:
                if o.type == 3 and o.mem.base and o.mem.index and m != "lea":
                    folded.add(frozenset((i.reg_name(o.mem.base), i.reg_name(o.mem.index))))
            if m.startswith("ret"):
                if last:
                    return last
                last = None
            elif m.startswith("j") or m == "call" or not zero and r & set(EAX) and not w & set(EAX):
                last = None
            elif w & set(EAX):
                last = a if zero or m in ("mov", "movzx", "movsx", "lea", "or", "and", "add", "sub", "neg", "not", "shl",
                                          "shr", "sar", "imul", "inc", "dec", "sbb") or m.startswith("set") else None
                if i.operands and i.operands[0].type == 3 or m == "add" and frozenset(i.op_str.split(", ")) in folded:   # (X86_OP_MEM)
                    last = None
            a += i.size
        return None


def hint(img, va, size, name):
    """One line, or None. img: an Image, or a path."""
    d = declared(name)
    if d is None:
        return None
    img = Image(img) if isinstance(img, str) else img
    f = [img.fate(x) for x in img.callers(va)]
    n = {k: f.count(k) for k in ("read", "dead", "ret", "?")}
    if d == "value" and n["dead"] and not n["read"] and not n["?"] and not img.sets_result(va, size):
        return ("return type: the draft returns a value, but none of the original's %d direct call(s) reads eax afterwards "
                "(%d drop it%s): try void" % (len(f), n["dead"], ", %d pass it on or do" % n["ret"] if n["ret"] else ""))
    at = img.sets_result(va, size) if d == "void" else None
    if at and not n["dead"]:
        return ("return type: the draft is void, but the original sets eax at %08x and nothing reads it before the ret: "
                "does it return a value?" % at)
    if d == "void" and n["read"]:
        return ("return type: the draft is void, but %d of the original's %d direct call(s) read eax afterwards: "
                "does it return a value?" % (n["read"], len(f)))
    return None


def main(argv):
    if len(argv) not in (3, 4) or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0 if argv and argv[0] in ("-h", "--help") else 2
    img, va, size = Image(argv[0]), int(argv[1], 16), int(argv[2], 0)
    f, at = [img.fate(x) for x in img.callers(va)], img.sets_result(va, size)
    print("%d direct call(s): %s; eax set only to be returned: %s" % (len(f), ", ".join(
        "%s %d" % (k, f.count(k)) for k in ("read", "dead", "ret", "?")), "at %08x" % at if at else "no"))
    if len(argv) == 4:
        print(hint(img, va, size, argv[3]) or "no hint (declared: %s)" % (declared(argv[3]) or "not judged"))
    return 0


if __name__ == "__main__":
    import os
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    sys.exit(main(sys.argv[1:]))
