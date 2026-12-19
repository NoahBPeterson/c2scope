"""A function written as one inline-asm block, lifted back to that block.

At /Od cl keeps every value in its stack home: a body that works in registers (ebx, edi, xmm*, mm*) across many
instructions, with no spills, is not cl's code but an `__asm { ... }` block (Spore 004f90a0: SSE written by hand
in an /Od unit). cl compiles such a block verbatim and adds only what it always adds: the frame
(`push ebp; mov ebp, esp`), room for `this` (`push ecx` / `sub esp, N` and `mov [ebp-4], ecx` for a member
function), a push / pop of each callee-saved register the block names, and the epilogue. So the source is the
body's instructions as written, with C names where the block named C variables:

  [ebp+8+4k] -> the parameter a(4+4k)     [ebp-4] -> this (a member function)
  [0xADDR]   -> the global g_ADDR          jumps inside -> labels L_<addr>     call ADDR -> call FUN_<addr>

Used by il2c_lift.unit only when the normal lift refuses an instruction it does not model, and the body shows no sign
of cl's own code (frame memory and register shares, below). Refused otherwise.

Whether such a source counts is the project's call: spore-decomp takes __asm / _emit / naked only with a
maintainer's asm-approved label (its AGENTS.md, docs/matching.md). staticbench reports inline-asm matches apart; set
L2C_ASMBLOCK=0 (whole functions) and L2C_ASMBLK=0 (blocks inside /Od code) to lift without them."""
import re

import capstone.x86 as X

import lift2il

Unsupported = lift2il.Unsupported

SAVED = ("ebx", "esi", "edi")


def asm_unit(img, va, size, mask=None, flags=None):
    """(C++ text, a stand-in lifter) for an /Od function that is one inline-asm block."""
    if not flags:
        raise Unsupported("asm: no flags")
    od = "/Od" in flags.split()
    ins = img.insns(va, size) if hasattr(img, "insns") else None
    if not ins:
        raise Unsupported("asm: no instructions")
    ins = [i for i in ins if i.address < va + size]
    while ins and ins[-1].mnemonic == "int3":
        ins.pop()
    mask = mask or set()
    k = 0
    def at(n, m, o=None):
        return n < len(ins) and ins[n].mnemonic == m and (o is None or ins[n].op_str == o)
    if not (at(0, "push", "ebp") and at(1, "mov", "ebp, esp")):
        raise Unsupported("asm: no ebp frame")
    k = 2
    room = 0
    if at(k, "push", "ecx"):
        room, k = 4, k + 1
    elif at(k, "sub") and ins[k].op_str.startswith("esp, ") and ins[k].operands[1].type == X.X86_OP_IMM:
        room, k = ins[k].operands[1].imm, k + 1
    saved = []
    while at(k, "push") and ins[k].op_str in SAVED:
        saved.append(ins[k].op_str)
        k += 1
    this = False
    if room >= 4 and at(k, "mov", "dword ptr [ebp - %s], ecx" % (hex(room) if room > 9 else room)):
        this, k = True, k + 1                         # cl puts this below the locals
    if room % 4:
        raise Unsupported("asm: an odd frame")
    nloc = (room - 4 if this else room) // 4          # the block's C locals: one int array (/GS guards only
    #                                                   char arrays), [ebp-d] its byte room*4-d
    # the epilogue, from the end
    e = len(ins) - 1
    if not at(e, "ret"):
        raise Unsupported("asm: no ret at the end")
    pop = ins[e].operands[0].imm if ins[e].operands else 0
    e -= 1
    if not at(e, "pop", "ebp"):
        raise Unsupported("asm: epilogue")
    e -= 1
    if at(e, "mov", "esp, ebp"):
        e -= 1
    restored = []
    while e >= k and at(e, "pop") and ins[e].op_str in SAVED:
        restored.append(ins[e].op_str)
        e -= 1
    if restored != saved:
        raise Unsupported("asm: saves and restores differ")
    order = sorted(saved, key=SAVED.index)
    if saved != order:
        raise Unsupported("asm: saves in an order cl does not use")
    body = ins[k:e + 1]
    if not body:
        raise Unsupported("asm: empty body")
    used = set()
    for i in body:
        r_, w_ = i.regs_access()
        used |= {i.reg_name(x) for x in list(r_) + list(w_)}
    if any(r in used for r in SAVED if r not in saved):
        raise Unsupported("asm: a callee-saved register the frame does not save")
    ASMONLY = ("cpuid", "emms", "pushal", "popal", "rdtsc", "fnstcw", "fldcw", "stmxcsr", "ldmxcsr")
    if not any(r in used for r in saved) and not any(re.match(r"^(x?mm\d)$", r) for r in used) and \
            not any(i.mnemonic in ASMONLY for i in body):
        raise Unsupported("asm: nothing only an asm block would do")
    # hand-written, not cl's: compiled code (cl's around a small block too) lives in its frame homes and
    # eax / ecx / edx; a block works in registers (Spore: the asm rows 5-17% frame memory and 42-79% callee-saved
    # / vector registers, the mixed ones 47-49% and 7-13%)
    frm = sum(1 for i in body if "[ebp" in i.op_str) / len(body)
    reg = sum(1 for i in body if re.search(r"\b(ebx|esi|edi|x?mm\d)\b", i.op_str)) / len(body)
    if frm > 0.25 or reg < 0.35:
        raise Unsupported("asm: compiled code (%.0f%% frame memory, %.0f%% asm registers)" % (100 * frm, 100 * reg))
    if not od and not (any(re.match(r"^mm\d$", r) for r in used) or any(i.mnemonic in ASMONLY for i in body) or
                       any(i.mnemonic.endswith("ps") and i.mnemonic not in ("movaps", "movups", "xorps", "andps",
                                                                         "orps", "andnps") for i in body)):
        # at /O2 cl keeps an ebp frame for a function with __asm (no frame-pointer omission there); intrinsics
        # code has no frame, but ask for something an intrinsic-free compile would not emit
        raise Unsupported("asm: an optimized unit without asm-only instructions")
    addrs = {i.address for i in body}
    labels = set()
    for i in body:
        if (i.mnemonic.startswith("j") or i.mnemonic == "loop") and i.operands and \
                i.operands[0].type == X.X86_OP_IMM:
            t = i.operands[0].imm
            if t not in addrs and not (e + 1 < len(ins) and t == ins[e + 1].address):
                raise Unsupported("asm: a jump out of the block")
            labels.add(t)                             # (the epilogue: a label after the block)
    externs, calls = set(), set()
    rel = set(getattr(img, "relocs", ()))
    nparam = pop // 4
    params_read = set()
    out = []
    for i in body:
        if i.address in labels:
            out.append("    L_%x:" % i.address)
        m, o = {"pushal": "pushad", "popal": "popad"}.get(i.mnemonic, i.mnemonic), i.op_str
        if (m.startswith("j") or m == "loop") and i.operands and i.operands[0].type == X.X86_OP_IMM:
            o = "L_%x" % i.operands[0].imm
        elif m == "call":
            if not i.operands or i.operands[0].type != X.X86_OP_IMM:
                raise Unsupported("asm: an indirect call")
            calls.add(i.operands[0].imm & 0xFFFFFFFF)
            o = "FUN_%08x" % (i.operands[0].imm & 0xFFFFFFFF)
        else:
            for op in i.operands:
                if op.type == X.X86_OP_MEM:
                    mm = op.mem
                    base = i.reg_name(mm.base) if mm.base else None
                    if base in ("esp",):
                        raise Unsupported("asm: esp-relative memory")
                    if base == "ebp":
                        if mm.index:
                            raise Unsupported("asm: indexed frame memory")
                        if this and mm.disp == -room and op.size == 4:
                            name = "this"
                        elif -4 * nloc <= mm.disp < 0:
                            name = "il2c_fr[%d]" % (4 * nloc + mm.disp)
                            o = re.sub(r"(ptr )\[ebp - (0x[0-9a-f]+|\d+)\]", r"\g<1>%s" % name, o, count=1)
                            continue
                        elif mm.disp >= 8 and (mm.disp - 8) % 4 == 0 and op.size == 4:
                            name = "a%d" % (mm.disp - 4)
                            params_read.add(mm.disp - 4)
                        else:
                            raise Unsupported("asm: a frame slot that is not a parameter")
                        o = re.sub(r"dword ptr \[ebp [+-] (0x[0-9a-f]+|\d+)\]", name, o, count=1)
                    elif not mm.base and not mm.index and mm.disp:
                        a = mm.disp & 0xFFFFFFFF
                        if img.off(a) is None:
                            raise Unsupported("asm: an absolute address outside the image")
                        externs.add(a)
                        o = re.sub(r"\[0x%x\]" % a, "g_%08x" % a, o, count=1)
                elif op.type == X.X86_OP_IMM and any(i.address <= r < i.address + i.size for r in rel):
                    a = op.imm & 0xFFFFFFFF                  # a relocated immediate: the global's address
                    if img.off(a) is None:
                        raise Unsupported("asm: an address outside the image")
                    externs.add(a)
                    o = re.sub(r"\b0x%x\b" % a, "offset g_%08x" % a, o, count=1)
        if re.match(r"^(rep[a-z]* )?(movs|stos|lods|scas|cmps)[bwd]$", m):
            o = ""                                    # string instructions: the operands are implied
        out.append("        %s %s" % (m, o) if o else "        %s" % m)
    if pop % 4:
        raise Unsupported("asm: an odd ret")
    nargs = max([nparam] + [(p - 4) // 4 + 1 for p in params_read])
    params = ["int a%d" % (4 + 4 * q) for q in range(nargs)]
    conv = "__stdcall" if pop and not this else "__cdecl"
    if this and pop != 4 * nargs:
        raise Unsupported("asm: a member function's pop differs from its parameters")
    if not this and pop and pop != 4 * nargs:
        raise Unsupported("asm: pop differs from the parameters")
    head = ['extern "C" unsigned char g_%08x[];' % a for a in sorted(externs)] + \
        ['extern "C" void __cdecl FUN_%08x();' % c for c in sorted(calls)]
    if e + 1 < len(ins) and ins[e + 1].address in labels:
        out.append("    L_%x:" % ins[e + 1].address)
    blk = ("    int il2c_fr[%d];\n" % nloc if nloc else "") + "    __asm {\n" + "\n".join(out) + "\n    }"
    if this:
        cls = "D_%08x" % va
        head.append("struct %s { void FUN_%08x(%s); };" % (cls, va, ", ".join(params)))
        fn = "void %s::FUN_%08x(%s)\n{\n%s\n}\n" % (cls, va, ", ".join(params), blk)
    else:
        fn = 'extern "C" void %s FUN_%08x(%s)\n{\n%s\n}\n' % (conv, va, ", ".join(params) or "void", blk)
    text = "\n".join(head) + "\n\n" + fn

    class Stand:
        goto_shapes, goto_variants, alt_variants = [], [], None
    return text, Stand()
