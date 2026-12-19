"""What a destructor in the binary touches: the extent of the object it destroys, read from its machine code.

An EH state's unwind funclet calls the object's real destructor, so its code says how big the object is even where the
function inlined it: every byte it reads or writes through `this`, and every subobject whose destructor it calls
(followed, a few levels). Optimized and /Od code (`this` kept in a frame slot) are both read. Doc: docs/c2/lift2il.md,
"Classes".

    extent(img, va) -> (bytes, {offset: callee}, whole)      whole: every call with `this` in it was followed
    calls(img, va) -> ({callee}, {virtual slot})             what it calls, itself and its subobjects' destructors included
"""
import capstone.x86 as X

REGS = ("eax", "ecx", "edx", "ebx", "esi", "edi")


def code(img, va, limit=0x400):
    """The function's instructions: up to the first ret / jmp no branch goes past."""
    out, far = [], va
    for i in img.insns(va, limit):
        if i.mnemonic == "int3":
            break
        out.append(i)
        tgt = i.operands[0].imm & 0xFFFFFFFF if i.operands and i.operands[0].type == X.X86_OP_IMM else None
        if i.mnemonic.startswith("j") and tgt and va < tgt < va + limit and \
                (i.mnemonic != "jmp" or i.address < far or tgt - i.address < 64):
            far = max(far, tgt)
        if i.mnemonic in ("ret", "jmp") and i.address >= far:
            break
    return out


def extent(img, va, depth=5, cache=None):
    cache = {} if cache is None else cache
    if va in cache:
        return cache[va]
    cache[va] = (0, {}, True)
    md = img.md
    this, frame = {"ecx": 0}, {}                               # register -> offset from `this`; ebp slot -> offset
    size, subs, whole, pushed = 0, {}, True, []
    for i in code(img, va):
        ops = i.operands
        mem = next((o for o in ops if o.type == X.X86_OP_MEM), None)
        base = md.reg_name(mem.mem.base) if mem is not None and mem.mem.base else None
        if mem is not None and base in this and i.mnemonic != "lea":
            end = this[base] + mem.mem.disp + mem.size
            if not mem.mem.index and 0 < end < 0x2000:
                size = max(size, end)
        dst = md.reg_name(ops[0].reg) if ops and ops[0].type == X.X86_OP_REG else None
        src = md.reg_name(ops[1].reg) if len(ops) > 1 and ops[1].type == X.X86_OP_REG else None
        if i.mnemonic == "mov" and dst in REGS and src in this:
            this[dst] = this[src]
        elif i.mnemonic == "mov" and src in this and base == "ebp":
            frame[mem.mem.disp] = this[src]
        elif i.mnemonic == "mov" and dst in REGS and base == "ebp" and mem.mem.disp in frame:
            this[dst] = frame[mem.mem.disp]
        elif i.mnemonic == "lea" and dst in REGS and base in this and not mem.mem.index:
            this[dst] = this[base] + mem.mem.disp
        elif i.mnemonic in ("add", "sub") and dst in this and ops[1].type == X.X86_OP_IMM:
            this[dst] += ops[1].imm if i.mnemonic == "add" else -ops[1].imm
        elif i.mnemonic == "push":
            o = ops[0]
            r = md.reg_name(o.reg) if o.type == X.X86_OP_REG else None
            pushed.append(("this", this[r]) if r in this else ("imm", o.imm) if o.type == X.X86_OP_IMM else ("?", 0))
        elif i.mnemonic in ("call", "jmp") and ops[0].type == X.X86_OP_IMM and \
                not va <= ops[0].imm & 0xFFFFFFFF <= va + 0x400:
            callee, p = ops[0].imm & 0xFFFFFFFF, pushed[::-1]
            if len(p) >= 4 and p[0][0] == "this" and all(x[0] == "imm" for x in p[1:4]) and 0 < p[1][1] < 0x1000 and \
                    0 < p[2][1] < 0x1000:                      # the array destructor: (p, size, n, dtor)
                size = max(size, p[0][1] + p[1][1] * p[2][1])
                subs[p[0][1]] = p[3][1] & 0xFFFFFFFF
            elif "ecx" in this and not any(x[0] == "this" for x in pushed):
                subs[this["ecx"]] = callee
                if depth:
                    n, _s, w = extent(img, callee, depth - 1, cache)
                    size = max(size, this["ecx"] + n)
                    whole = whole and w
                else:
                    whole = False
            pushed = []
            for r in ("eax", "ecx", "edx"):
                this.pop(r, None)
        elif i.mnemonic == "call":
            pushed = []
            for r in ("eax", "ecx", "edx"):
                this.pop(r, None)
        elif dst in this and i.mnemonic not in ("cmp", "test"):
            this.pop(dst, None)
    cache[va] = (size, subs, whole)
    return cache[va]


def calls(img, va, depth=4, seen=None):
    seen = set() if seen is None else seen
    if va in seen:
        return set(), set()
    seen.add(va)
    fs, vs, load = {va}, set(), {}                             # load: register -> the offset it was loaded from
    for i in code(img, va):
        ops = i.operands
        if i.mnemonic in ("call", "jmp") and ops:
            o = ops[0]
            if o.type == X.X86_OP_IMM:
                a = o.imm & 0xFFFFFFFF
                if not va <= a <= va + 0x400:
                    fs.add(a)
                    if depth:
                        f2, v2 = calls(img, a, depth - 1, seen)
                        fs |= f2
                        vs |= v2
            elif o.type == X.X86_OP_MEM and o.mem.base:
                vs.add(o.mem.disp // 4)
            elif o.type == X.X86_OP_REG and o.reg in load:
                vs.add(load[o.reg] // 4)
        elif i.mnemonic == "push" and ops[0].type == X.X86_OP_IMM and img.is_code(ops[0].imm & 0xFFFFFFFF) and depth:
            f2, v2 = calls(img, ops[0].imm & 0xFFFFFFFF, depth - 1, seen)      # an array destructor's argument
            fs |= f2
            vs |= v2
        elif i.mnemonic == "mov" and ops[0].type == X.X86_OP_REG and ops[1].type == X.X86_OP_MEM and ops[1].mem.base:
            load[ops[0].reg] = ops[1].mem.disp
    return fs, vs
