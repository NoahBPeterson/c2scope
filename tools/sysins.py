"""sysins.py: the system and hardware instructions with an MSVC intrinsic (cpuid, rdtsc, in, out, rdmsr, pushfd ..), one
description shared by the lifter (lift2il), the C++ writer (il2c_lift), the checker (ilcheck) and the test (liftforms).

decode(i, reg_name) reads one: which helper it is, what it takes, where its results go. CXX says how C++ writes it. Which
compiler has which intrinsic was found by compiling each: 13.10 has only the fs: reads and writes, 14.00 / 15.00 the rest;
where one is missing the C++ is a small function around the instruction itself.

An emulator cannot run most of them (in, rdmsr, hlt) and none gives a value to compare (rdtsc, cpuid). So Model stands in
for the hardware: made-up results that depend on the inputs and on what was done before, the same for both sides of a
comparison, and a record of every one executed. What this tests: the inputs, their order, where the results go. What it
does not: that the helper's name is the right instruction; that is tested by compiling the C++ and decoding cl's code.
"""

SIZES = {"b": 1, "w": 2, "d": 4}
PREFETCH = {"prefetchnta": "NTA", "prefetcht0": "T0", "prefetcht1": "T1", "prefetcht2": "T2"}
PLAIN = {"hlt": "halt", "wbinvd": "wbinvd", "cli": "cli", "sti": "sti", "ud2": "ud2", "int3": "debugbreak", "vmxoff": "vmxoff",
         "clgi": "clgi", "stgi": "stgi", "pause": "pause", "sfence": "sfence", "lfence": "lfence", "mfence": "mfence"}
ADDR = {"invlpg": "invlpg", "lidt": "lidt", "sidt": "sidt", "vmptrst": "vmptrst", "clflush": "clflush", "fxsave": "fxsave",
        "fxrstor": "fxrstor"}
AXOP = {"skinit": "skinit", "vmload": "vmload", "vmrun": "vmrun", "vmsave": "vmsave"}
WIDE = [["r", "eax", 4, 0], ["r", "edx", 4, 32]]

_U, _P, _LL = "unsigned long", "void*", "unsigned __int64"
_ML = "{ __int64 v; __asm { %s } __asm { mov dword ptr [v], eax } __asm { mov dword ptr [v + 4], edx } return v; }"


def _in(n, c, r):
    return ["unsigned short"], c, "__in%s({0})" % n, 14, "{ __asm { mov dx, a } __asm { in %s, dx } }" % r


def _out(n, c, r):
    return ["unsigned short", c], None, "__out%s({0}, {1})" % n, 14, \
        "{ __asm { mov dx, a } __asm { mov %s, b } __asm { out dx, %s } }" % (r, r)


def _str(d, n, c, x):
    r = "edi" if d == "in" else "esi"
    return ["unsigned short", c + "*", _U], None, "__%s%sstring({0}, {1}, {2})" % (d, n), 14, \
        "{ __asm { mov dx, a } __asm { mov %s, b } __asm { mov ecx, c } __asm { rep %ss%s } }" % (r, d, x)


def _asm0(x):
    return [], None, None, 99, "{ __asm { %s } }" % x


# helper -> (its parameters' C types, its result's, the intrinsic's call, the first compiler that has it (major version),
# the body of the function that stands in where it is missing: parameters a, b, c)
CXX = {
    "rdtsc": ([], _LL, "__rdtsc()", 14, _ML % "rdtsc"),
    "rdmsr": ([_U], _LL, "__readmsr({0})", 14, _ML % "mov ecx, a } __asm { rdmsr"),
    "rdpmc": ([_U], _LL, "__readpmc({0})", 14, _ML % "mov ecx, a } __asm { rdpmc"),
    "wrmsr": ([_U, _LL], None, "__writemsr({0}, {1})", 14,
              "{ __asm { mov ecx, a } __asm { mov eax, dword ptr [b] } __asm { mov edx, dword ptr [b + 4] } __asm { wrmsr } }"),
    "in8": _in("byte", "unsigned char", "al"), "in16": _in("word", "unsigned short", "ax"), "in32": _in("dword", _U, "eax"),
    "out8": _out("byte", "unsigned char", "al"), "out16": _out("word", "unsigned short", "ax"), "out32": _out("dword", _U, "eax"),
    "ins8": _str("in", "byte", "unsigned char", "b"), "ins16": _str("in", "word", "unsigned short", "w"),
    "ins32": _str("in", "dword", _U, "d"), "outs8": _str("out", "byte", "unsigned char", "b"),
    "outs16": _str("out", "word", "unsigned short", "w"), "outs32": _str("out", "dword", _U, "d"),
    "seglim": ([_U], _U, "__segmentlimit({0})", 14, "{ __asm { mov eax, a } __asm { lsl eax, eax } }"),
    "readeflags": ([], "unsigned int", "__readeflags()", 14, "{ __asm { pushfd } __asm { pop eax } }"),
    "callerflags": ([], "unsigned int", "__getcallerseflags()", 14, None),
    "writeeflags": (["unsigned int"], None, "__writeeflags({0})", 14, "{ __asm { push a } __asm { popfd } }"),
    "getcsr": ([], "unsigned int", "_mm_getcsr()", 13, None),
    "setcsr": (["unsigned int"], None, "_mm_setcsr({0})", 13, None),
    "movnti": (["int*", "int"], None, "_mm_stream_si32({0}, {1})", 13, None),
    "monitor": (["void const*", "unsigned int", "unsigned int"], None, "_mm_monitor({0}, {1}, {2})", 14, None),
    "mwait": (["unsigned int", "unsigned int"], None, "_mm_mwait({0}, {1})", 14, None),
    "invlpga": ([_P, "int"], None, "__svm_invlpga({0}, {1})", 14, None),
}
for _n, _f in (("halt", "__halt"), ("wbinvd", "__wbinvd"), ("cli", "_disable"), ("sti", "_enable"), ("ud2", "__ud2"),
               ("int2c", "__int2c"), ("vmxoff", "__vmx_off"), ("clgi", "__svm_clgi"), ("stgi", "__svm_stgi")):
    CXX[_n] = ([], None, _f + "()", 14, "{ __asm { %s } }" % {"halt": "hlt", "int2c": "int 2ch", "ud2": "_emit 0x0f } __asm { _emit 0x0b"}.get(_n, _n)
               if _n not in ("vmxoff", "clgi", "stgi") else None)
CXX["debugbreak"] = ([], None, "__debugbreak()", 13, None)
for _n in ("pause", "sfence", "lfence", "mfence"):
    CXX[_n] = ([], None, "_mm_%s()" % _n, 13, None)
CXX["clflush"] = (["void const*"], None, "_mm_clflush({0})", 13, None)
for _n in PREFETCH.values():
    CXX["prefetch" + _n] = (["char const*"], None, "_mm_prefetch({0}, _MM_HINT_%s)" % _n, 13, None)
for _n, _a in (("invlpg", "__invlpg"), ("lidt", "__lidt"), ("sidt", "__sidt")):
    CXX[_n] = ([_P], None, _a + "({0})", 14, "{ __asm { mov eax, a } __asm { %s [eax] } }" % _n)
CXX["vmptrst"] = ([_LL + "*"], None, "__vmx_vmptrst({0})", 14, None)
for _n in ("fxsave", "fxrstor"):                             # no intrinsic in any of these compilers
    CXX[_n] = ([_P], None, None, 99, "{ __asm { mov eax, a } __asm { %s [eax] } }" % _n)
for _n in AXOP.values():
    CXX[_n] = (["int" if _n == "skinit" else "unsigned int"], None, "__svm_%s({0})" % _n, 14, None)
for _n in (0, 2, 3, 4, 8):
    CXX["rcr%d" % _n] = ([], _U, "__readcr%d()" % _n, 14, "{ __asm { mov eax, cr%d } }" % _n if _n != 8 else None)
    CXX["wcr%d" % _n] = (["unsigned int"], None, "__writecr%d({0})" % _n if _n != 2 else None, 14 if _n != 2 else 99,
                         "{ __asm { mov eax, a } __asm { mov cr%d, eax } }" % _n if _n != 8 else None)
for _n in range(8):
    CXX["rdr%d" % _n] = ([], "unsigned int", "__readdr(%d)" % _n, 14, "{ __asm { mov eax, dr%d } }" % _n)
    CXX["wdr%d" % _n] = (["unsigned int"], None, "__writedr(%d, {0})" % _n, 14, "{ __asm { mov eax, a } __asm { mov dr%d, eax } }" % _n)
for _n, _b, _c in (("byte", 1, "unsigned char"), ("word", 2, "unsigned short"), ("dword", 4, _U)):
    CXX["readfs%d" % _b] = ([_U], _c, "__readfs%s({0})" % _n, 13, None)
    CXX["writefs%d" % _b] = ([_U, _c], None, "__writefs%s({0}, {1})" % _n, 13, None)
for _n, _s, _x in (("vmxoff", "", "0f 01 c4"), ("clgi", "", "0f 01 dd"), ("stgi", "", "0f 01 dc"), ("skinit", "eax", "0f 01 de"),
                   ("vmload", "eax", "0f 01 da"), ("vmrun", "eax", "0f 01 d8"), ("vmsave", "eax", "0f 01 db"),
                   ("invlpga", "eax ecx", "0f 01 df"), ("monitor", "eax ecx edx", "0f 01 c8"), ("mwait", "ecx eax", "0f 01 c9"),
                   ("vmptrst", "eax", "0f c7 38"), ("rcr4", "", "0f 20 e0"), ("wcr4", "eax", "0f 22 e0")):     # bytes: 13.10's
    #                                                                                assembler does not know them all
    CXX[_n] = CXX[_n][:4] + ("{ %s }" % " ".join(["__asm { mov %s, %s }" % (_r, "abc"[_q]) for _q, _r in enumerate(_s.split())] +
                                                 ["__asm { _emit 0x%s }" % _b for _b in _x.split()]),)
CXX["cpuid"] = (["int*", "int"], None, "__cpuid({0}, {1})", 14,
                "{ __asm { mov eax, b } __asm { xor ecx, ecx } __asm { cpuid } __asm { push esi } __asm { mov esi, a } __asm { mov [esi], eax } "
                "__asm { mov [esi + 4], ebx } __asm { mov [esi + 8], ecx } __asm { mov [esi + 12], edx } __asm { pop esi } }")
CXX["cpuidex"] = (["int*", "int", "int"], None, "__cpuidex({0}, {1}, {2})", 15, CXX["cpuid"][4].replace("xor ecx, ecx", "mov ecx, c"))
# the bits of a memory operand (_bittest(p, n) takes the whole string of bits at p) and the locked logic and swaps
for _n, _i, _x in (("bittest", "_bittest", "bt"), ("bittestandset", "_bittestandset", "bts"), ("bittestandreset", "_bittestandreset", "btr"),
                   ("bittestandcomplement", "_bittestandcomplement", "btc"), ("ibittestandset", "_interlockedbittestandset", "lock bts"),
                   ("ibittestandreset", "_interlockedbittestandreset", "lock btr")):
    CXX[_n] = (["long*", "long"], "unsigned char", _i + "({0}, {1})", 14,
               "{ __asm { mov eax, a } __asm { mov ecx, b } __asm { %s dword ptr [eax], ecx } __asm { setb al } }" % _x)
for _n, _x in (("bittest", ""), ("bittestandset", "a[b >> 5] |= 1L << (b & 31); "), ("bittestandreset", "a[b >> 5] &= ~(1L << (b & 31)); "),
               ("bittestandcomplement", "a[b >> 5] ^= 1L << (b & 31); ")):                # (no lock: C says it)
    CXX[_n] = CXX[_n][:4] + ("{ unsigned char r = (unsigned char)(a[b >> 5] >> (b & 31) & 1); %sreturn r; }" % _x,)
for _n, _i in (("iand", "_InterlockedAnd"), ("ior", "_InterlockedOr"), ("ixor", "_InterlockedXor")):
    CXX[_n] = (["long volatile*", "long"], "long", _i + "({0}, {1})", 14,
               "{ __asm { mov ecx, a } __asm { mov eax, [ecx] } __asm { l: } __asm { mov edx, eax } __asm { %s edx, b } "
               "__asm { lock cmpxchg [ecx], edx } __asm { jne l } }" % _n[1:])
CXX["cas16"] = (["short volatile*", "short", "short"], "short", "_InterlockedCompareExchange16({0}, {1}, {2})", 14,
                "{ __asm { mov edx, a } __asm { mov cx, b } __asm { mov ax, c } __asm { lock cmpxchg word ptr [edx], cx } }")
CXX["casq"] = (["__int64 volatile*", "__int64", "__int64"], "__int64", "_InterlockedCompareExchange64({0}, {1}, {2})", 14,
               "{ __asm { push ebx } __asm { push esi } __asm { mov esi, a } __asm { mov ebx, dword ptr [b] } __asm { mov ecx, dword ptr [b + 4] } "
               "__asm { mov eax, dword ptr [c] } __asm { mov edx, dword ptr [c + 4] } __asm { lock cmpxchg8b qword ptr [esi] } "
               "__asm { pop esi } __asm { pop ebx } }")
XMMINTRIN = ("getcsr", "setcsr", "movnti", "clflush", "pause", "sfence", "lfence", "mfence") + tuple("prefetch" + x for x in PREFETCH.values())


def decode(i, reg_name):
    """instruction i as {name, args, outs, ..}, None when it is not one of these. args: ["r", register, bytes], ["i",
    value], ["ea", base, index, scale, disp] (an address), ["m", base, index, scale, disp, bytes] (what is there).
    outs: the same places with the bit of the result they get. esp: what it adds to esp; rep: [pointer, bytes]"""
    m, ops = i.mnemonic, i.operands
    REG, IMM, MEM = 1, 2, 3
    full = {"al": "eax", "ax": "eax", "cl": "ecx", "cx": "ecx", "dl": "edx", "dx": "edx", "bl": "ebx", "bx": "ebx", "si": "esi",
            "di": "edi", "bp": "ebp"}

    def mem(o, kind="ea"):
        t = [reg_name(o.mem.base) if o.mem.base else None, reg_name(o.mem.index) if o.mem.index else None, o.mem.scale,
             o.mem.disp]
        return [kind] + t + ([o.size] if kind == "m" else [])

    def val(o):
        if o.type == REG:
            return ["r", full.get(reg_name(o.reg), reg_name(o.reg)), o.size]
        return ["i", o.imm & 0xFFFFFFFF] if o.type == IMM else mem(o, "m")

    def got(name, args=(), outs=(), **kw):
        return dict(kw, name=name, args=list(args), outs=list(outs))
    if m in PLAIN:
        return got(PLAIN[m])
    if m == "int" and ops[0].imm & 0xFF in (3, 0x2C):
        return got("debugbreak" if ops[0].imm & 0xFF == 3 else "int2c")
    if m == "cpuid":
        return got("cpuid", [["r", "eax", 4], ["r", "ecx", 4]], [["r", r, 4, 32 * n] for n, r in enumerate(("eax", "ebx", "ecx", "edx"))])
    if m in ("rdtsc", "rdmsr", "rdpmc"):
        return got(m, [] if m == "rdtsc" else [["r", "ecx", 4]], WIDE)
    if m == "wrmsr":
        return got(m, [["r", "ecx", 4], ["pair", "eax", "edx"]])
    if m == "in":
        d = val(ops[0])
        return got("in%d" % (8 * d[2]), [val(ops[1])], [d + [0]])
    if m == "out":
        return got("out%d" % (8 * ops[1].size), [val(ops[0]), val(ops[1])])
    w = m.split()
    if w[-1][:-1] in ("ins", "outs") and w[-1][-1] in SIZES and w[:-1] in ([], ["rep"]) and "xmm" not in i.op_str:
        n, p = SIZES[w[-1][-1]], "edi" if w[-1][0] == "i" else "esi"
        return got("%s%d" % (w[-1][:-1], 8 * n), [["r", "edx", 2], ["r", p, 4], ["r", "ecx", 4] if len(w) == 2 else ["i", 1]],
                   step=[p, n, len(w) == 2])
    if m in ADDR or m in PREFETCH:
        return got(ADDR.get(m) or "prefetch" + PREFETCH[m], [mem(ops[0])])
    if m in AXOP:
        return got(AXOP[m], [["r", "eax", 4]])
    if m == "invlpga":
        return got(m, [["r", "eax", 4], ["r", "ecx", 4]])
    if m == "monitor":
        return got(m, [["r", r, 4] for r in ("eax", "ecx", "edx")])
    if m == "mwait":
        return got(m, [["r", r, 4] for r in ("ecx", "eax")])
    if m == "lsl" and ops[0].size == 4:
        return got("seglim", [val(ops[1])[:-1] + [2]], [val(ops[0]) + [0]])
    if m == "movnti":
        return got(m, [mem(ops[0]), val(ops[1])])
    if m == "stmxcsr":
        return got("getcsr", [], [mem(ops[0], "m") + [0]])
    if m == "ldmxcsr":
        return got("setcsr", [mem(ops[0], "m")])
    if m == "pushfd":
        return got("readeflags", [], [["m", "esp", None, 1, -4, 4, 0]], esp=-4)
    if m == "popfd":
        return got("writeeflags", [["m", "esp", None, 1, 0, 4]], esp=4)
    if m in ("movzx", "movsx") and ops[1].type == MEM and ops[1].mem.segment and reg_name(ops[1].mem.segment) == "fs":
        return got("readfs%d" % ops[1].size, [mem(ops[1])], [val(ops[0]) + [0]], widen=[ops[1].size, m == "movsx"])
    if m == "mov" and len(ops) == 2:
        for n, o in enumerate(ops):
            r = reg_name(o.reg) if o.type == REG else ""
            if r and r[:2] in ("cr", "dr"):
                name = "%s%s" % ("w" if n == 0 else "r", r)
                if name in CXX:
                    return got(name, [val(ops[1])]) if n == 0 else got(name, [], [val(ops[0]) + [0]])
            if o.type == MEM and reg_name(o.mem.segment) == "fs" if o.type == MEM and o.mem.segment else False:
                if n == 0:
                    return got("writefs%d" % o.size, [mem(o), val(ops[1])])
                return got("readfs%d" % o.size, [mem(o)], [val(ops[0]) + [0]])
    return None


def _mix(*a):
    h = 0x9E3779B97F4A7C15
    for x in a:
        h = ((h ^ (x & 0xFFFFFFFFFFFFFFFF)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
        h ^= h >> 29
    h = (h * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
    return h ^ (h >> 32)


WIDTH = {"unsigned char": 1, "unsigned short": 2, "short": 2, _LL: 8, "__int64": 8}


class Model:
    """The hardware behind these instructions, made up from a seed. log: every one done, as (name, inputs, bytes read)"""

    def __init__(self, seed):
        self.seed, self.log = seed, []
        self.state = {"efl": 0x202 | _mix(seed, 1) & 0x2008D5, "csr": 0x1F80}
        self.teb = {}

    def do(self, name, args, rd, wr):
        """the instruction with these inputs: its result. rd(address, bytes) and wr(address, bytes): memory"""
        name = {"callerflags": "readeflags", "cpuidex": "cpuid"}.get(name, name)
        args = [a & ((1 << 8 * WIDTH.get(t, 4)) - 1) for a, t in zip(args, CXX[name][0])] if name != "cpuid" else [a & 0xFFFFFFFF for a in args]
        raw, st = b"", self.state
        h = [_mix(self.seed, len(self.log), n, sum(map(ord, name)), *args) for n in range(2)]
        r = h[0]
        if name == "cpuid":                                   # (the same leaf gives the same answer)
            args = [args[0], args[1] if len(args) > 1 else 0]
            r = _mix(self.seed, 3, *args) | _mix(self.seed, 4, *args) << 64
        elif name in ("readeflags", "getcsr"):
            r = st["efl" if name[0] == "r" else "csr"]
        elif name == "writeeflags":
            st["efl"] = args[0] & 0x244DD5 | 0x202
        elif name == "setcsr":
            st["csr"] = args[0]
        elif name[:3] in ("rcr", "rdr"):
            r = st.get(name[1:], r)
        elif name[:3] in ("wcr", "wdr"):
            st[name[1:]] = args[0]
        elif name.startswith("readfs"):
            r = sum(self.teb.get(args[0] + q, _mix(self.seed, 5, args[0] + q) & 255) << 8 * q for q in range(int(name[6:])))
        elif name.startswith("writefs"):
            self.teb.update((args[0] + q, args[1] >> 8 * q & 255) for q in range(int(name[7:])))
        elif name[:3] == "ins":
            n = int(name[3:]) // 8 * min(args[2], 64)
            wr(args[1], b"".join(_mix(h[0], q).to_bytes(8, "little") for q in range(n // 8 + 1))[:n])
        elif name[:4] == "outs":
            raw = rd(args[1], int(name[4:]) // 8 * min(args[2], 64))
        elif name in ("lidt", "fxrstor"):
            raw = rd(args[0], 6 if name == "lidt" else 512)
        elif name in ("sidt", "vmptrst", "fxsave"):
            n = {"sidt": 6, "vmptrst": 8, "fxsave": 512}[name]
            wr(args[0], b"".join(_mix(h[0], q).to_bytes(8, "little") for q in range(n // 8 + 1))[:n])
        elif name == "movnti":
            wr(args[0], args[1].to_bytes(4, "little"))
        self.log.append((name, tuple(args), raw))
        return r


def execute(spec, model, reg, setreg, rd, wr):
    """Do decoded instruction spec on a machine: reg(name) / setreg(name, value) its registers, rd / wr its memory"""
    M = 0xFFFFFFFF

    def ea(a):
        return ((reg(a[1]) if a[1] else 0) + (reg(a[2]) * a[3] if a[2] else 0) + a[4]) & M

    def value(a):
        if a[0] == "r":
            return reg(a[1]) & ((1 << 8 * a[2]) - 1)
        if a[0] == "pair":
            return reg(a[1]) | reg(a[2]) << 32
        return a[1] if a[0] == "i" else ea(a) if a[0] == "ea" else int.from_bytes(rd(ea(a), a[5]), "little")
    args = [value(a) for a in spec["args"]]
    if spec["name"] == "cpuid" and spec.get("leaf"):
        args = args[:1]
    places = [ea(o) if o[0] == "m" else None for o in spec["outs"]]
    r = model.do(spec["name"], args, rd, wr)
    if spec.get("widen"):
        n, sign = spec["widen"]
        r &= (1 << 8 * n) - 1
        r = r - (1 << 8 * n) if sign and r >> 8 * n - 1 else r
    for o, at in zip(spec["outs"], places):
        n, v = o[2] if o[0] == "r" else o[5], r >> o[-1]
        if o[0] == "m":
            wr(at, (v & ((1 << 8 * n) - 1)).to_bytes(n, "little"))
        else:
            keep = 0 if n == 4 else M << 8 * n & M
            setreg(o[1], reg(o[1]) & keep | v & ~keep & M)
    if spec.get("step"):
        p, n, rep = spec["step"]
        setreg(p, (reg(p) + n * args[2]) & M)
        if rep:
            setreg("ecx", 0)
    if spec.get("esp"):
        setreg("esp", (reg("esp") + spec["esp"]) & M)


def bits(name, args, rd, wr):
    """The bit-string, locked-logic and swap helpers, which the emulator does run: what they do, for the IL's side"""
    M = 0xFFFFFFFF
    p, v = args[0] & M, args[1]
    if name.startswith(("bittest", "ibittest")):
        n = (v & M) - ((v & 0x80000000) << 1)
        p, b = (p + (n >> 5) * 4) & M, 1 << (n & 31)
        old = int.from_bytes(rd(p, 4), "little")
        if name != "bittest":
            wr(p, {"set": old | b, "reset": old & ~b, "complement": old ^ b}[name.split("and")[1]].to_bytes(4, "little"))
        return int(bool(old & b))
    n = {"cas16": 2, "casq": 8}.get(name, 4)
    k = (1 << 8 * n) - 1
    old = int.from_bytes(rd(p, n), "little")
    new = {"iand": lambda: old & v, "ior": lambda: old | v, "ixor": lambda: old ^ v}.get(
        name, lambda: v if old == args[2] & k else None)()
    if new is not None:
        wr(p, (new & k).to_bytes(n, "little"))
    return old
