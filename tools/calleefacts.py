"""calleefacts.py: what a function's own code says of its calling convention, read for the checker (ilexport.py).

facts(img, va) -> {"pop": bytes its `ret` takes, None when no path to a ret adds up,
                   "mod": the registers a call of it may change (of the seven; ebp too),
                   "words": the stack arguments it reads before it writes them, on some path (0 = the first),
                   "regs": the registers it reads before it writes them: its register arguments,
                   "fp": does it come back with a value on the x87 stack? None: not known,
                   "sizes": {stack argument: how many of its bytes, from the lowest, any path reads}: an argument that is not in it
                   is one the function never looks at. None where something could read one unseen: an argument's address
                   taken, an index register, esp or a path not known, an exception handler. An argument given on to
                   another function counts as read.}

It is written apart from the lifter's own readers (lift2il's callee_reads, callee_writes, callregs.py) and shares no code
with them: a rule that is wrong there shows as a difference here. Every path is followed with what it does to esp and ebp,
calls and jump tables included. What is not known stays out: a call through a pointer changes eax, ecx and edx and reads
nothing that can be named, and after it esp is only known again where ebp gives it back.

No read of a register: a `push` (a save, or `push ecx` for a dword of room: both look like passing the value on),
`xor r, r` and its like, `or r, -1`, the fillers. No read of an argument: `lea`, and an access with an index register."""
import capstone.x86 as X

import ehtables

GPR = ("eax", "ecx", "edx", "ebx", "esi", "edi", "ebp")
WIDE = {"al": "eax", "ah": "eax", "ax": "eax", "cl": "ecx", "ch": "ecx", "cx": "ecx", "dl": "edx", "dh": "edx", "dx": "edx",
        "bl": "ebx", "bh": "ebx", "bx": "ebx", "si": "esi", "di": "edi", "bp": "ebp"}
WIDE.update({r: r for r in GPR})
FPOP2 = {"fcompp", "fucompp"}
FPOP = {"fstp", "fistp", "fisttp", "faddp", "fmulp", "fsubp", "fsubrp", "fdivp", "fdivrp", "fcomp", "fcompi", "fcomip",
        "fucomp", "fucompi", "fucomip", "ficomp", "fbstp", "fyl2x", "fyl2xp1", "fpatan", "fstpnce"}
FPUSH = {"fld", "fld1", "fldz", "fldpi", "fldl2e", "fldl2t", "fldlg2", "fldln2", "fild", "fbld", "fptan", "fxtract", "fsincos"}
LOST = "lost"                                               # esp was moved by something not known (__chkstk, _alloca)
MOST = 6000                                                 # instructions of one function
ASM = {"fxam", "stmxcsr", "fnstenv", "fldenv", "fnsave", "frstor"}      # the runtime library's hand-written math
UNKNOWN = {"pop": None, "mod": frozenset(("eax", "ecx", "edx")), "words": frozenset(), "regs": frozenset(), "fp": None, "sizes": None}


def plus(esp, n):
    return esp + ((n + 0x80000000 & 0xFFFFFFFF) - 0x80000000) if type(esp) is int else esp


def cases(img, i, most=1024):
    """How many entries the table of the jump i has at most, by the compare in front of it: `cmp eax, 28; ja D; push esi;
    jmp [eax*4 + T]`: 29 (another switch's table may follow at once)"""
    for back in range(5, 25):
        r, n = img.md.reg_name(i.operands[0].mem.index), None
        part = img.insns(i.address - back, back) or ()
        if not part or part[-1].address + part[-1].size != i.address:
            continue
        for a, b in zip(part, part[1:]):
            if a.mnemonic == "cmp" and b.mnemonic == "ja" and a.operands[0].type == X.X86_OP_REG and \
                    img.md.reg_name(a.operands[0].reg) == r and a.operands[1].type == X.X86_OP_IMM:
                n = a.operands[1].imm + 1
            elif n is not None and r in {WIDE.get(img.md.reg_name(x)) for x in b.regs_access()[1]}:
                n = None                                   # (an index table's entry, not the value compared)
        if n is not None and 0 < n < most:
            return n
    return most


def jump_table(img, i, lo, hi):
    """where `jmp [reg*4 + T]` goes: the entries at T that point into lo .. hi"""
    m = i.operands[0].mem
    if i.operands[0].type != X.X86_OP_MEM or not m.index or m.scale != 4 or m.base:
        return []
    out, t = [], m.disp & 0xFFFFFFFF
    most = cases(img, i)
    while len(out) < most:
        o = img.off(t + 4 * len(out))
        v = int.from_bytes(img.data[o:o + 4], "little") if o is not None else 0
        if not lo <= v < hi:
            break
        out.append(v)
    return out


class Facts:
    def __init__(self, img, size=None):
        self.img, self.size = img, size or (lambda va: None)
        self.done, self.busy, self.code, self.use = {}, {}, {}, {}
        self.guess, self.part, self.open, self.met = {}, {}, [], set()       # (cycles of calls: _of)

    def ins(self, a):
        if a not in self.code:
            for i in self.img.insns(a, 240) or ():
                if i.address in self.code:
                    break
                self.code[i.address] = i
        return self.code.get(a)

    def of(self, va):
        """facts of the function at va"""
        return self._of(va, 0)[0]

    def _of(self, va, deep):
        """-> (facts, the depth of the outermost function being read that they depend on). A cycle of calls is read again
        from its outermost function until nothing changes; what its members are is kept only then. Which registers a call
        in the cycle reads counts once it is settled which ones it changes: a register read behind the call (`call self;
        inc eax`) looks like an argument as long as the call seems to leave it alone."""
        if va in self.done:
            return self.done[va], deep
        if va in self.busy:
            self.met.add(va)
            return self.guess.get(va) or dict(UNKNOWN, mod=frozenset()), self.busy[va]
        if va in self.part:
            return self.part[va]
        if deep > 200 or not self.img.insns(va, 240):
            return UNKNOWN, deep
        self.busy[va], first = deep, len(self.open)
        self.met.discard(va)
        for _n in range(8):
            got, low = self.walk(va, deep)
            if low < deep or va not in self.met or got == self.guess.get(va):
                break
            same = got["mod"] == self.guess.get(va, {}).get("mod")
            self.guess[va] = got if same else dict(got, regs=frozenset())
            for q in self.open[first:]:
                del self.part[q]
            del self.open[first:]
        del self.busy[va]
        self.guess.pop(va, None)
        if low < deep:
            self.part[va] = got, low
            self.open.append(va)
        else:
            self.done[va] = got
            for q in self.open[first:]:
                self.done[q] = self.part.pop(q)[0]
            del self.open[first:]
        return got, low

    def walk(self, va, deep):
        """one reading of the function at va; its instructions are kept no longer than that (a function's callees and
        theirs can be thousands)"""
        keep, self.code, self.use = (self.code, self.use), {}, {}
        try:
            return self._walk(va, deep)
        finally:
            self.code, self.use = keep

    def _walk(self, va, deep):
        n = self.size(va)
        lo, hi = (va, va + n) if n else (va - 0x1000, va + 0x4000)
        # a state: esp and ebp against the entry's esp (None: not known; LOST), registers changed, argument words written,
        # saved registers {offset: register}, values on the x87 stack
        first = (0, None, frozenset(), frozenset(), frozenset(), 0)
        at, todo, low = {va: first}, [va], deep
        words, regs, mod, pops, fps, bad, dump = set(), set(), set(), set(), set(), False, set()
        while todo:
            a = todo.pop()
            i, s = self.ins(a), at[a]
            if i is None or len(at) > MOST:
                bad = True
                continue
            nexts, s, k, w, r, l = self.step(i, s, lo, hi, deep)
            low = min(low, l)
            if i.mnemonic == "mov" and i.operands[0].type == X.X86_OP_MEM and i.operands[1].type == X.X86_OP_REG and not i.operands[0].mem.index:
                dump |= r & {self.img.md.reg_name(i.operands[1].reg)}
            words |= w
            regs |= r
            if k is not None:                                # an end: the bytes its ret pops, -1: not known
                esp, _e, m, _w, _s, fp = s
                mod |= m
                fps.add(fp)
                pops.add(k if esp in (0, None) and k >= 0 else None)
            for t in nexts:
                o = at.get(t)
                q = s if o is None else tuple((x if x == y else None) if j in (0, 1, 5) else x | y if j == 2 else x & y
                                              for j, (x, y) in enumerate(zip(o, s)))
                if q != o:
                    at[t] = q
                    todo.append(t)
        if any(self.code[a].mnemonic in ASM for a in at if a in self.code):
            words, regs = set(), set()                       # (its helpers serve one and two operands: which is data)
        segs = any(self.code[a].mnemonic == "mov" and self.code[a].op_str.endswith((", cs", ", ss")) for a in at if a in self.code)
        if len(dump) > 4 or segs and len(dump) > 1:                                    # (__report_gsfailure, _invoke_watson write every register down: no arguments)
            regs -= dump
        if bad or not pops:
            mod |= {"eax", "ecx", "edx"}
        pop = next(iter(pops)) if len(pops) == 1 else None
        fp = None if bad or len(fps) != 1 or None in fps else fps == {1} if fps <= {0, 1} else None
        return {"pop": pop, "mod": frozenset(mod), "words": frozenset(words), "regs": frozenset(regs), "fp": fp, "lost": bad or not pops or None in pops,
                "sizes": None if bad or not pops or None in pops or None in self.use else dict(self.use)}, low

    def before(self, i, most=1, want=None):
        """the instruction in front of i, or the nearest of `most` that `want` accepts"""
        for _k in range(most):
            i = next((self.code[i.address - n] for n in range(1, 12) if i.address - n in self.code and
                      self.code[i.address - n].size == n), None)
            if i is None or want is None or want(i):
                return i
        return None

    def step(self, i, s, lo, hi, deep):
        """-> (next addresses, the state there, bytes popped at an end or None, argument words and registers read, the
        depth of the outermost function of a cycle met)"""
        esp, ebp, mod, wr, sav, fp = s
        m, ops, name = i.mnemonic.split()[-1], i.operands, self.img.md.reg_name
        nx, words, regs, low = [i.address + i.size], set(), set(), deep
        mod, wr, sav = set(mod), set(wr), dict(sav)
        reg = lambda o: name(o.reg) if o.type == X.X86_OP_REG else ""
        if m == "nop" or m == "int3":
            return ([] if m == "int3" else nx), s, None, words, regs, low

        def slot(o):
            """a memory operand's offset from the entry's esp"""
            if o.type != X.X86_OP_MEM:
                return None
            if o.mem.index or o.mem.segment and name(o.mem.segment) == "fs":
                return None
            b = {"esp": esp, "ebp": ebp}.get(name(o.mem.base)) if o.mem.base else None
            return plus(b, o.mem.disp) if type(b) is int else None
        # what it reads and writes
        rd, wt = ({WIDE.get(name(x)) for x in z} - {None} for z in i.regs_access())
        if m in ("test", "cmp"):
            rd |= {WIDE.get(reg(o)) for o in ops} - {None}
            wt = set()
        for o in ops:
            if o.type == X.X86_OP_MEM:                       # (its address)
                rd |= {WIDE.get(name(x)) for x in (o.mem.base, o.mem.index) if x} - {None}
        if len(ops) == 2 and reg(ops[0]):
            d = WIDE.get(reg(ops[0]))
            if m in ("xor", "sub", "sbb") and ops[0].type == ops[1].type and ops[0].reg == ops[1].reg or \
                    m == "or" and ops[1].type == X.X86_OP_IMM and (ops[1].imm + 1) % (1 << 8 * ops[0].size) == 0 or \
                    m == "and" and ops[1].type == X.X86_OP_IMM and ops[1].imm == 0 or \
                    m == "or" and reg(ops[1]) and self.before(i, 8, lambda b: b.mnemonic == "or" and b.op_str == reg(ops[1]) + ", 0xffffffff"):
                rd -= {d}
            if m == "mov" and reg(ops[1]) == reg(ops[0]) or m == "lea" and name(ops[1].mem.base or 0) == reg(ops[0]) and \
                    not ops[1].mem.index and not ops[1].mem.disp:
                rd, wt = set(), set()
        if m == "push" and reg(ops[0]) or m in ("pushal", "popal"):
            rd = set()
        if m == "cpuid":
            rd -= {"ecx"}                                    # (the subleaf, where the function sets it: never an argument)
        if m == "mov" and reg(ops[1]) and slot(ops[0]) is not None:
            k = next(iter(self.img.insns(i.address + i.size, 16)), None)
            if k is not None and k.mnemonic == "mov" and k.op_str.split(", ")[0] == i.op_str.split(", ")[0] and k.operands[1].type != X.X86_OP_MEM:
                rd -= {reg(ops[1])}                          # (overwritten at once: nothing reads it)
        # `mov [ebp-4], ebx` .. `mov ebx, [ebp-4]`: a save too (memcpy's); a read when anything else takes the slot
        keep = m == "mov" and len(ops) == 2 and slot(ops[0]) is not None and slot(ops[0]) < 0 and reg(ops[1]) in ("ebx", "esi", "edi") and \
            reg(ops[1]) not in mod and reg(ops[1])
        if keep:
            rd -= {keep}
        back = None
        for o in ops:
            q = slot(o) if o.type == X.X86_OP_MEM and o.access & 1 else None
            if q is not None and sav.get(q, "")[:2] == "m:":
                r = sav[q][2:]
                if m == "mov" and reg(ops[0]) == r:
                    back = r
                else:
                    regs.add(r)
        if m not in ("call",):
            regs |= {r for r in rd if r not in mod and r != "ebp"}
        if m == "mov" and len(ops) == 2 and "esp" in (reg(ops[1]), ebp is not None and reg(ops[1]) == "ebp" and "esp") and \
                reg(ops[0]) not in ("ebp", "esp") or m in ("pushal", "enter", "xchg") and "esp" in i.op_str or m == "enter":
            self.use[None] = 0                               # (an address of the stack in a register: what it reaches is not followed)
        for o in ops:
            if o.type == X.X86_OP_MEM and (o.mem.segment and name(o.mem.segment) == "fs"):
                self.use[None] = 0                           # (a handler reads the frame too)
            b = name(o.mem.base) if o.type == X.X86_OP_MEM and o.mem.base else ""
            if b == "esp" or b == "ebp" and (ebp is not None or "ebp" not in mod or
                                             any(c.mnemonic == "mov" and c.op_str == "ebp, esp" for c in self.code.values())):
                z = plus({"esp": esp, "ebp": ebp}[b], o.mem.disp)
                if type(z) is not int or (o.mem.index or m == "lea") and z >= 4 and not (m == "lea" and reg(ops[0]) in ("esp", "ebp")):
                    self.use[None] = 0
        for o in ops:
            if o.type != X.X86_OP_MEM or m == "lea":
                continue
            q, size = slot(o), max(o.size, 1)
            if q is None or q < 4:
                continue
            ws = set(range((q - 4) // 4, (q - 4 + size - 1) // 4 + 1)) if q % 4 == 0 else {(q - 4) // 4}
            #    (the runtime library takes a double's top 16 bits with `mov eax, [ebp+0xe]`: two bytes too many)
            if o.access & 1 or m in ("fld", "fild", "push", "call", "jmp", "cmp", "test") or m[0] == "f" and m not in ("fst", "fstp", "fist", "fistp", "fisttp", "fnstcw", "fnstsw"):
                words |= ws - wr
                for z in ws - wr:
                    self.use[z] = max(self.use.get(z, 0), min(4, q + size - 4 - 4 * z))
            elif size >= 4:
                wr |= ws
        # `push ecx; mov eax, esp; movss [eax], xmm0`: room, filled through a pointer
        q = esp if m == "mov" and reg(ops[1]) == "esp" else slot(ops[1]) if m == "lea" else None
        for z in [z for z, r in sav.items() if type(q) is int and z >= q and r == "ecx"]:
            del sav[z]
        # esp, ebp and the saves
        if m == "push":
            esp = plus(esp, -4)
            if type(esp) is int:
                sav.pop(esp, None)
                r = WIDE.get(reg(ops[0]))
                if r and r not in mod:
                    sav[esp] = r
        elif m == "pop":
            r = WIDE.get(reg(ops[0])) if ops[0].type == X.X86_OP_REG else None
            if r:
                mod.add(r)
                if sav.get(esp) == r:
                    mod.discard(r)
                if r == "ebp":
                    ebp = None
            esp = plus(esp, 4)
        elif m == "leave":
            if ebp is not None and sav.get(ebp) == "ebp":
                mod.discard("ebp")
            esp, ebp = plus(ebp, 4), None
        elif m == "ret":
            return [], (esp, ebp, frozenset(mod), frozenset(wr), frozenset(), fp), ops[0].imm if ops else 0, words, regs, low
        elif m in ("pushal", "pushfd", "popfd", "popal", "enter"):
            if m == "pushal":
                sav[1 << 30] = tuple(sorted(mod))
            elif m == "popal" and (1 << 30) in sav:              # (as they were at the pushal)
                mod = set(sav.pop(1 << 30))
            esp = plus(esp, {"pushfd": -4, "popfd": 4, "pushal": -32, "popal": 32}.get(m, 0)) if m != "enter" else LOST
        elif m in ("call", "jmp") and ops[0].type != X.X86_OP_IMM:
            if m == "jmp":
                nx = jump_table(self.img, i, lo, hi)
                if not nx:
                    mod |= {"eax", "ecx", "edx"}
                    self.use[None] = 0
                    return [], (esp, ebp, frozenset(mod), frozenset(wr), frozenset(), None), -1, words, regs, low
            else:
                mod |= {"eax", "ecx", "edx"}
                esp = None if type(esp) is int else esp
                fp = None
        elif m == "call":
            t = ops[0].imm & 0xFFFFFFFF
            if t == i.address + i.size:                      # (`call $+5; pop eax`)
                esp = plus(esp, -4)
            elif ehtables.runtime_prolog(self.img, t):       # (__SEH_prolog and its like: the caller's frame made for it)
                esp, ebp = None, -4
                mod |= {"eax", "ebp"}
                self.use[None] = 0
            elif ehtables.runtime_epilog(self.img, t):       # (and taken down: the saved registers back)
                esp, ebp = 0, None
                mod = mod - {"ebx", "esi", "edi", "ebp"} | {"ecx"}
            else:
                f, low = self._of(t, deep + 1)
                low = min(low, deep)
                regs |= {r for r in f["regs"] if r not in mod and r != "ebp"}
                if type(esp) is int:
                    over = {k for k in ((esp + 4 * w - 4) // 4 for w in f["words"]) if k >= 0 and k not in wr}
                    words |= over
                    self.use.update(dict.fromkeys(over, 4))
                    regs |= {sav[z][-3:] for z in (esp + 4 * w for w in f["words"]) if z in sav and sav[z] != "ebp"}   # (pushed for it)
                mod |= f["mod"]
                b = self.before(i)
                if f["pop"] is None and f["regs"] == {"eax"} and f["mod"] <= {"eax", "ecx"} and b is not None and \
                        b.mnemonic == "mov" and b.operands[1].type == X.X86_OP_IMM and reg(b.operands[0]) == "eax":
                    esp = plus(esp, -b.operands[1].imm)      # (__chkstk)
                else:
                    esp = plus(esp, f["pop"]) if f["pop"] is not None else None if type(esp) is int else esp
                if f["pop"] is None and "ebp" in f["mod"]:
                    ebp = None
                fp = None if fp is None or f["fp"] is None else fp + f["fp"]
                b = self.ins(nx[0])
                if self.size(lo) and nx[0] >= hi and (b is None or b.mnemonic in ("int3", "nop") or self.size(nx[0])):
                    # its last instruction: a call that does not return
                    return [], s, None, words, regs, low
        elif m[0] == "j" or m in ("loop", "loope", "loopne"):
            t = ops[0].imm & 0xFFFFFFFF
            nx = [t] if m == "jmp" else nx + [t]
        elif reg(ops[0]) == "esp" if ops else False:
            b = ops[1] if len(ops) > 1 else None
            if m in ("add", "sub") and b.type == X.X86_OP_IMM:
                esp = plus(esp, b.imm if m == "add" else -b.imm)
            elif m == "mov" and reg(b) == "ebp":
                esp = ebp
            elif m == "lea":
                esp = slot(b)
                esp = LOST if esp is None else esp
            else:
                esp = LOST
        else:
            if m == "mov" and len(ops) == 2 and reg(ops[0]) == "ebp" and reg(ops[1]) == "esp":
                ebp = esp
                mod.add("ebp")
            elif m == "lea" and reg(ops[0]) == "ebp":
                ebp = slot(ops[1])
                mod.add("ebp")
            else:
                mod |= wt
                if "ebp" in wt:
                    ebp = None
                if m not in ("cmp", "test") and any(name(x) == "esp" for x in i.regs_access()[1]):
                    esp = LOST                               # (`xchg eax, esp`: __chkstk)
            for o in ops:
                if o.type == X.X86_OP_MEM and (o.access & 2 or m in ("fst", "fstp", "fist", "fistp", "fisttp", "fnstcw", "fnstsw")) and m != "lea":
                    q = slot(o)
                    if q is not None:
                        for z in list(sav):
                            if z < q + o.size and q < z + 4:
                                del sav[z]
            if keep:
                sav[slot(ops[0])] = "m:" + keep
            if back:
                mod.discard(back)
        if m[0] == "f" and fp is not None:
            fp += -2 if m in FPOP2 else -1 if m in FPOP else 1 if m in FPUSH else 0
            if m in ("fninit", "finit"):
                fp = 0
            elif m in ("ffree", "ffreep", "fincstp", "fdecstp", "frstor", "fldenv") or fp < 0:
                fp = None
        elif m == "emms":
            fp = 0
        return nx, (esp, ebp, frozenset(mod), frozenset(wr), frozenset(sav.items()), fp), None, words, regs, low


def starts(img, va):
    """Can a function start at va: the bytes in front of it are padding, a `ret` or a jmp? (A call that is not filled in,
    in a packed or partly relocated image, points into the middle of anything.)"""
    o = img.off(va) if hasattr(img, "off") else None
    if not o:
        return hasattr(img, "off") is False
    b = img.data[o - 5:o]
    return b[-1:] in (b"\xcc", b"\x90", b"\xc3", b"\0") or b[2:3] == b"\xc2" or b[:1] == b"\xe9" or b[3:4] == b"\xeb" or img.off(va - 1) is None


def facts(img, va, size=None):
    if not (size and size(va)) and not starts(img, va):
        return UNKNOWN
    f = img.__dict__.get("_callee_facts")
    if f is None:
        f = img._callee_facts = Facts(img, size)
    r = f.of(va)
    if "ebp" in r["mod"]:                        # (no compiled function comes back with another ebp: a prolog and an epilog
        r = dict(r, regs=frozenset())            #  of the runtime library are in its way, and what it saves is not known)
    return r


def only_for(ins, at, r, name):
    """Does a value of register r that the function put there reach instruction `at` (one of ins) and nothing else? Then
    `at` takes it: a compiler does not compute a value nothing reads. Over every path: `mov ecx, 1; test eax, eax;
    jns L; mov eax, 4; L: cpuid` gives cpuid its ecx, a pointer in ecx that other code uses too does not."""
    order = {i.address: k for k, i in enumerate(ins)}

    def use(i):
        rd, wt = ({WIDE.get(name(x)) for x in z} for z in i.regs_access())
        ops, m = i.operands, i.mnemonic
        if m in ("test", "cmp"):
            rd |= {WIDE.get(name(o.reg)) for o in ops if o.type == X.X86_OP_REG}
            wt = set()
        if m in ("xor", "sub", "sbb") and len(ops) == 2 and ops[0].type == ops[1].type == X.X86_OP_REG and ops[0].reg == ops[1].reg:
            rd -= {r}
        whole = any(name(x) == r for x in i.regs_access()[1]) and m not in ("test", "cmp")
        return r in rd, whole or m == "call", m == "call"

    def after(k):
        i = ins[k]
        nx = [] if i.mnemonic in ("ret", "jmp", "int3") else [k + 1] if k + 1 < len(ins) else []
        if i.mnemonic[0] == "j" and i.operands and i.operands[0].type == X.X86_OP_IMM:
            nx += [order[t] for t in (i.operands[0].imm & 0xFFFFFFFF,) if t in order]
        return nx
    goal = order[at.address]
    for k, i in enumerate(ins):
        rd, wt, call = use(i)
        if not wt or call or i.mnemonic in ("cpuid", "pop"):
            continue
        seen, todo, hit, other = set(), after(k), False, False
        while todo and not other:
            q = todo.pop()
            if q in seen:
                continue
            seen.add(q)
            if q == goal:
                hit = True
                continue
            a, b, _c = use(ins[q])
            other |= a
            if not b:
                todo += after(q)
        if hit and not other:
            return True
    return False
