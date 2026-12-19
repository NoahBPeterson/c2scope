#!/usr/bin/env python3
"""w8_emit64: the missing link of the wave-8 chain, for x64 (cl 17.00 / MSVC 2012).

The wave-8 plan is: retail bytes -> c2 IL tokens (lift.py) -> C++ (an emitter).  lift.py gives the
token stream; this is the emitter it was waiting for, reading capstone operands directly (the notes'
"the emitter must read raw capstone operands", since the tokens carry no operands).

It is a *mechanical* translator, deliberately: one statement per surviving instruction, registers as
locals, frame slots as locals, rip-relative as extern globals.  It does not invent types, does not
recover structs, and does not fold expressions -- those are the parts a human/agent does afterwards.
What it measures is the ceiling of the mechanical route.

usage: w8_emit64.py --image FALLOUT4.exe --va 0x1405a4470 --size 43 [--out x.cpp]
"""
import argparse, re, sys

import capstone
import pefile

R64 = ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]
CANON = {}
for r in R64:
    CANON[r] = r
for a, b in [("eax", "rax"), ("ebx", "rbx"), ("ecx", "rcx"), ("edx", "rdx"), ("esi", "rsi"), ("edi", "rdi"),
             ("ebp", "rbp"), ("esp", "rsp")]:
    CANON[a] = b
for k in range(8, 16):
    CANON["r%dd" % k] = "r%d" % k
    CANON["r%dw" % k] = "r%d" % k
    CANON["r%db" % k] = "r%d" % k
for a, b in [("ax", "rax"), ("bx", "rbx"), ("cx", "rcx"), ("dx", "rdx"), ("si", "rsi"), ("di", "rdi"),
             ("bp", "rbp"), ("sp", "rsp"), ("al", "rax"), ("bl", "rbx"), ("cl", "rcx"), ("dl", "rdx"),
             ("ah", "rax"), ("bh", "rbx"), ("ch", "rcx"), ("dh", "rdx"), ("sil", "rsi"), ("dil", "rdi")]:
    CANON[a] = b


def regw(n):
    n = n.lower()
    if n in ("al", "bl", "cl", "dl", "ah", "bh", "ch", "dh", "sil", "dil"):
        return 1
    if n in ("ax", "bx", "cx", "dx", "si", "di", "bp", "sp"):
        return 2
    if n in ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp") or re.match(r"^r\d+d$", n):
        return 4
    if re.match(r"^r\d+w$", n):
        return 2
    if re.match(r"^r\d+b$", n):
        return 1
    return 8


CT = {1: "unsigned char", 2: "unsigned short", 4: "unsigned int", 8: "unsigned long long"}


def image_bytes(path, va, size):
    pe = pefile.PE(path, fast_load=True)
    base = pe.OPTIONAL_HEADER.ImageBase
    data = open(path, "rb").read()
    for s in pe.sections:
        sva = s.VirtualAddress + base
        if sva <= va < sva + s.SizeOfRawData:
            o = s.PointerToRawData + va - sva
            return data[o:o + size]
    raise SystemExit("va not in a section")


class Emit:
    def __init__(self, va, size, md):
        self.va, self.size, self.md = va, size, md
        self.lo, self.hi = va, va + size
        self.slots = {}
        self.globals = {}
        self.labels = set()
        self.body = []
        self.unsupported = []
        self.calls = []
        self.flags = None
        self.emitted = self.skipped = 0
        self.regs = set()
        self.temps = set()
        self.retv = None

    # ---- operand text
    def mem(self, op, width, ins=None):
        md = self.md
        bn = md.reg_name(op.mem.base) if op.mem.base != 0 else None
        seg = md.reg_name(op.mem.segment) if op.mem.segment != 0 else None
        if bn in ("rsp", "rbp") and ins is not None and not (op.mem.index != 0 and False):
            # a frame slot: a named local, not an address
            off = op.mem.disp
            if bn == "rbp":
                off = -4096 + off          # a separate half of the frame
            key = (bn, off)
            if key not in self.slots:
                self.slots[key] = (width, "l_%s%d" % ("" if off >= 0 else "m", abs(off)))
            sw, name = self.slots[key]
            if sw == width:
                return ("SLOT", name)
            return "*(%s*)((char*)&%s)" % (CT[width], name)
        if seg and seg != "rip":
            base = "(%s_seg)" % seg
            self.regs.add(seg)
        elif bn == "rip":
            target = (ins.address + ins.size + op.mem.disp) & 0xffffffffffffffff if ins is not None else op.mem.disp
            base = self.glob(target)
        elif bn:
            base = bn
            self.regs.add(bn)
        else:
            base = "0"
        expr = base
        if op.mem.index != 0:
            iname = md.reg_name(op.mem.index)
            self.regs.add(iname)
            sc = op.mem.scale
            expr += " + " + ("%s * %d" % (iname, sc) if sc != 1 else iname)
        if op.mem.disp or not bn:
            d = op.mem.disp
            expr += (" + %d" % d) if d >= 0 else (" - %d" % -d)
        return "*(%s*)((char*)(%s))" % (CT[width], expr)

    def glob(self, addr):
        if addr not in self.globals:
            self.globals[addr] = "DAT_%x" % addr
        return self.globals[addr]

    def rd(self, ins, i):
        op = ins.operands[i]
        if op.type == capstone.x86.X86_OP_REG:
            n = self.md.reg_name(op.reg)
            c = CANON[n.lower()]
            w = regw(n)
            self.regs.add(c)
            return c if w == 8 else "(%s)%s" % (CT[w], c)
        if op.type == capstone.x86.X86_OP_IMM:
            v = op.imm
            return str(v) if -2**31 <= v < 2**31 else "0x%xULL" % (v & 0xffffffffffffffff)
        if op.type == capstone.x86.X86_OP_MEM:
            t = self.mem(op, self.owidth(ins, i), ins)
            if isinstance(t, tuple):
                w = self.owidth(ins, i)
                return t[1] if t[0] == w else "(%s)%s" % (CT[w], t[1])
            return t
        raise ValueError("op type %d" % op.type)

    def owidth(self, ins, i):
        op = ins.operands[i]
        if op.type == capstone.x86.X86_OP_REG:
            return regw(self.md.reg_name(op.reg))
        return op.size or 8

    def store(self, ins, i, expr):
        """dst <- expr, with the destination's own width applied."""
        op = ins.operands[i]
        w = self.owidth(ins, i)
        if op.type == capstone.x86.X86_OP_REG:
            n = self.md.reg_name(op.reg)
            c = CANON[n.lower()]
            self.regs.add(c)
            if w < 8:
                self.line("%s = (%s)(%s);" % (c, CT[w], expr))
            else:
                self.line("%s = (unsigned long long)(%s);" % (c, expr))
        else:
            t = self.mem(op, w, ins)
            if isinstance(t, tuple):
                self.line("%s = (%s)(%s);" % (t[1], CT[w], expr))
            else:
                self.line("%s = (%s)(%s);" % (t, CT[w], expr))

    def line(self, s):
        self.body.append("    " + s)

    # ---- driver
    def run(self, insns):
        for ins in insns:
            if ins.mnemonic.startswith("j"):
                for op in ins.operands:
                    if op.type == capstone.x86.X86_OP_IMM and self.lo <= op.imm < self.hi:
                        self.labels.add(op.imm)
        for ins in insns:
            self.ins(ins)
        return self

    def ins(self, ins):
        m = ins.mnemonic
        md = self.md
        if ins.address in self.labels:
            self.body.append("L_%x:;" % ins.address)
        # the frame: dropped, the compiler re-derives it
        if m in ("push", "pop", "nop", "endbr64"):
            self.skipped += 1
            return
        if ins.operands and ins.operands[0].type == capstone.x86.X86_OP_REG:
            n0 = md.reg_name(ins.operands[0].reg)
            if n0 in ("rsp", "esp") and m in ("add", "sub", "lea"):
                self.skipped += 1
                return
        if m == "ret":
            self.line("return %s;" % (self.retv or "(unsigned int)rax"))
            self.emitted += 1
            return
        try:
            if m in ("mov", "movabs"):
                self.store(ins, 0, self.rd(ins, 1))
            elif m in ("movzx", "movsx", "movsxd"):
                self.store(ins, 0, self.rd(ins, 1))
            elif m == "cdqe":
                self.line("rax = (unsigned int)rax;")
            elif m == "lea":
                op = ins.operands[1]
                if op.type == capstone.x86.X86_OP_MEM and (op.mem.segment == 0) and \
                        md.reg_name(op.mem.base) != "rip":
                    t = self.mem(op, 8, ins)
                    t = t.replace("*(unsigned long long*)((char*)(", "(").replace("))", ")")
                    self.store(ins, 0, t)
                else:
                    self.store(ins, 0, self.rd(ins, 1))
            elif m in ("add", "sub", "and", "or", "xor", "imul", "shl", "shr", "sar"):
                op = {"add": "+", "sub": "-", "and": "&", "or": "|", "xor": "^", "imul": "*",
                      "shl": "<<", "shr": ">>", "sar": ">>"}[m]
                w = self.owidth(ins, 0)
                dst = self.rd(ins, 0)
                self.store(ins, 0, "%s %s %s" % (dst if w == 8 else "(%s)%s" % (CT[w], dst.strip("()").split(")")[-1]) if False else dst, op, self.rd(ins, 1)))
            elif m in ("neg", "not"):
                self.store(ins, 0, ("-" if m == "neg" else "~") + "(%s)" % self.rd(ins, 0))
            elif m in ("inc", "dec"):
                self.store(ins, 0, "%s %s 1" % (self.rd(ins, 0), "+" if m == "inc" else "-"))
            elif m in ("cmp", "test"):
                self.flags = (self.rd(ins, 0), self.rd(ins, 1), m, self.owidth(ins, 0))
            elif m == "jmp":
                t = ins.operands[0].imm
                if self.lo <= t < self.hi:
                    self.line("goto L_%x;" % t)
                else:                      # a tail jump: a call that does not return here
                    self.line("/* tailjmp 0x%x */ (void)FUN_%x(rcx, rdx, r8, r9); return rax;" % (t, t))
                    self.calls.append("FUN_%x" % t)
            elif m.startswith("j"):
                cc = m[1:]
                cond = {"e": "==", "z": "==", "ne": "!=", "nz": "!=", "l": "<", "b": "<", "g": ">", "a": ">",
                        "le": "<=", "be": "<=", "ge": ">=", "ae": ">=", "s": "<0", "ns": ">=0",
                        "p": "!=0", "np": "==0"}.get(cc)
                if cond is None:
                    raise ValueError("cc %s" % cc)
                if self.flags is None:
                    raise ValueError("jcc with no flags")
                x, y, kind, w = self.flags
                if kind == "test":
                    expr = "(%s & %s) %s 0" % (x, y, "==" if cond in ("==",) else "!=" if cond == "!=" else cond)
                    self.line("if (%s) goto L_%x;" % (expr, ins.operands[0].imm))
                elif cond in ("<0", ">=0"):
                    self.line("if ((long long)(%s) %s) goto L_%x;" % (x, cond, ins.operands[0].imm))
                else:
                    self.line("if ((%s) %s (%s)) goto L_%x;" % (x, cond, y, ins.operands[0].imm))
            elif m == "call":
                op = ins.operands[0]
                args = ", ".join(self.regs and ["rcx", "rdx", "r8", "r9"] or [])
                args = "rcx, rdx, r8, r9"
                if op.type == capstone.x86.X86_OP_IMM:
                    fn = "FUN_%x" % op.imm
                    self.calls.append(fn)
                    self.temps.add(ins.address)
                    self.line("t_%d = %s(%s);" % (ins.address, fn, args))
                    self.line("rax = t_%d;" % ins.address)
                else:
                    self.temps.add(ins.address)
                    self.line("t_%d = ((unsigned long long (__fastcall*)(unsigned long long,unsigned long long,unsigned long long,unsigned long long))(%s))(%s);"
                              % (ins.address, self.rd(ins, 0), args))
                    self.line("rax = t_%d;" % ins.address)
            else:
                raise ValueError("mnemonic %s" % m)
            self.emitted += 1
        except Exception as ex:
            self.unsupported.append((ins.address, "%s %s" % (m, ins.op_str), str(ex)))
            self.skipped += 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--image", required=True)
    ap.add_argument("--va", required=True)
    ap.add_argument("--size", type=int, required=True)
    ap.add_argument("--out")
    ap.add_argument("--ret", default="(unsigned int)rax")
    args = ap.parse_args()
    va = int(args.va, 16)
    code = image_bytes(args.image, va, args.size)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    insns = list(md.disasm(code, va))
    e = Emit(va, args.size, md)
    e.retv = args.ret
    e.run(insns)
    print("# %x size %d: %d insns, %d emitted, %d skipped, %d unsupported"
          % (va, args.size, len(insns), e.emitted, e.skipped, len(e.unsupported)))
    for u in e.unsupported:
        print("#   unsupported +0x%04x  %s   (%s)" % (u[0] - va, u[1], u[2]))
    if args.out:
        with open(args.out, "w") as f:
            f.write("typedef unsigned long long u64;\ntypedef unsigned int u32;\n")
            f.write("extern unsigned char gs_seg;\n")
            for g in sorted(set(e.globals.values()) or []):
                f.write("unsigned char %s[4096];\n" % g)
            for c in sorted(set(e.calls)):
                f.write("extern u64 %s(u64,u64,u64,u64);\n" % c)
            f.write("\nu64 FUN_%x(u64 rcx, u64 rdx, u64 r8, u64 r9)\n{\n" % va)
            for g in sorted(e.globals.values()):
                pass
            for r in sorted(e.regs - {"rcx", "rdx", "r8", "r9"}):
                f.write("    u64 %s = 0;\n" % r)
            for (w, n) in sorted(e.slots.values(), key=lambda x: x[1]):
                f.write("    %s %s = 0;\n" % (CT[w], n))
            for t in sorted(e.temps):
                f.write("    u64 t_%d = 0;\n" % t)
            if any("DAT_" in ln for ln in e.body):
                for g in sorted(e.globals.values()):
                    f.write("    unsigned char* %s = 0;\n" % g)
            for s in e.body:
                f.write("    %s\n" % s)
            f.write("}\n")
        print("# wrote %s" % args.out)


if __name__ == "__main__":
    main()
