#!/usr/bin/env python3
"""ppcvmx: the Xbox 360's vector instructions (VMX and VMX128) decoded from their words, spelled as the Xbox 360 cl's
/FAsc listing spells them.  Standard library only.  Doc: docs/c2/port-x360-6251.md 5.5.

    decode(word) -> (mnemonic, [operands]) or None      None: not a vector instruction
    listing(word, build="6251") -> "vmaddfp128 vr1,vr127,vr126,vr1"   (the cl listing's text; build "8153" or "6251")
    text(word) -> "vmaddfp128 vr1, vr127, vr126, vr1"   (x360check's disassembly style)
    vregs(word) -> [(vr number, "d" | "s")]              the vector registers in operand order, written or read

What is decoded: primary opcode 4 (VMX: VA, VX and VC forms, the 32-register AltiVec set the Xenon has, and the
VMX128 loads, stores and vsldoi128), 5 and 6 (VMX128 only) and the vector loads and stores of primary opcode 31
(lvx .. stvxl, and the Xenon's lvlx / lvrx / stvlx / stvrx and their `l` forms).  VMX128 widens every vector register
field to 7 bits (vr0 .. vr127):

    VD128 = VD (bits 21..25) | VDh (bits 2..3) << 5          (bit 0 = the word's lowest bit)
    VA128 = VA (bits 16..20) | VAh (bit 5) << 5 | VAH (bit 10) << 6
    VB128 = VB (bits 11..15) | VBh (bits 0..1) << 5

Why not capstone: capstone 5 reads no VMX128 word (`.long`), and reads some as POWER8 instructions that the Xenon does
not have (lvx128 as vcmpequd, stvlx128 as vcmpnezb., vsldoi128 as maddhd: 258 such words in Grand Theft Auto IV's
.text), so text compares and register votes were wrong on those words.  Checked against the cl listing of every
vector word of tests/data/x360_vec.cpp on both Xbox 360 builds (tests/run_tests.py), of a probe of every intrinsic
(both builds) and of 616 GTA IV reconstruction sources compiled with the 6251 cl (9,606 rows).
"""

# ------------------------------------------------------------------------------------------------ AltiVec (VMX), op 4
# VA form (xo = the low 6 bits): operands as the listing writes them.  vmaddfp / vnmsubfp: vD, vA, vC, vB.
VA_FORM = {32: "vmhaddshs", 33: "vmhraddshs", 34: "vmladduhm", 36: "vmsumubm", 37: "vmsummbm", 38: "vmsumuhm",
           39: "vmsumuhs", 40: "vmsumshm", 41: "vmsumshs", 42: "vsel", 43: "vperm", 44: "vsldoi", 46: "vmaddfp",
           47: "vnmsubfp"}
# VC form (xo = the low 10 bits, Rc = bit 10): compares
VC_FORM = {6: "vcmpequb", 70: "vcmpequh", 134: "vcmpequw", 198: "vcmpeqfp", 454: "vcmpgefp", 518: "vcmpgtub",
           582: "vcmpgtuh", 646: "vcmpgtuw", 710: "vcmpgtfp", 774: "vcmpgtsb", 838: "vcmpgtsh", 902: "vcmpgtsw",
           966: "vcmpbfp"}
# VX form (xo = the low 11 bits).  Kinds: "dab" vD, vA, vB; "db" vD, vB; "dbu" vD, vB, UIMM (the vA field);
# "ds" vD, SIMM (the vA field, written unsigned); "d" vD; "b" vB.
VX_FORM = {}
for _k, _names in {
    "dab": "0 vaddubm 2 vmaxub 4 vrlb 8 vmuloub 10 vaddfp 12 vmrghb 14 vpkuhum 64 vadduhm 66 vmaxuh 68 vrlh "
           "72 vmulouh 74 vsubfp 76 vmrghh 78 vpkuwum 128 vadduwm 130 vmaxuw 132 vrlw 140 vmrghw 142 vpkuhus "
           "206 vpkuwus 258 vmaxsb 260 vslb 264 vmulosb 268 vmrglb 270 vpkshus 322 vmaxsh 324 vslh 328 vmulosh "
           "332 vmrglh 334 vpkswus 384 vaddcuw 386 vmaxsw 388 vslw 396 vmrglw 398 vpkshss 452 vsl 462 vpkswss "
           "512 vaddubs 514 vminub 516 vsrb 520 vmuleub 576 vadduhs 578 vminuh 580 vsrh 584 vmuleuh 640 vadduws "
           "642 vminuw 644 vsrw 708 vsr 768 vaddsbs 770 vminsb 772 vsrab 776 vmulesb 782 vpkpx 832 vaddshs "
           "834 vminsh 836 vsrah 840 vmulesh 896 vaddsws 898 vminsw 900 vsraw 1024 vsububm 1026 vavgub 1028 vand "
           "1034 vmaxfp 1036 vslo 1088 vsubuhm 1090 vavguh 1092 vandc 1098 vminfp 1100 vsro 1152 vsubuwm "
           "1154 vavguw 1156 vor 1220 vxor 1282 vavgsb 1284 vnor 1346 vavgsh 1408 vsubcuw 1410 vavgsw 1536 vsububs "
           "1544 vsum4ubs 1600 vsubuhs 1608 vsum4shs 1664 vsubuws 1672 vsum2sws 1792 vsubsbs 1800 vsum4sbs "
           "1856 vsubshs 1920 vsubsws 1928 vsumsws",
    "db": "266 vrefp 330 vrsqrtefp 394 vexptefp 458 vlogefp 522 vrfin 526 vupkhsb 586 vrfiz 590 vupkhsh 650 vrfip "
          "654 vupklsb 714 vrfim 718 vupklsh 846 vupkhpx 974 vupklpx",
    "dbu": "524 vspltb 588 vsplth 652 vspltw 778 vcfux 842 vcfsx 906 vctuxs 970 vctsxs",
    "ds": "780 vspltisb 844 vspltish 908 vspltisw",
    "d": "1540 mfvscr",
    "b": "1604 mtvscr",
}.items():
    _t = _names.split()
    for _i in range(0, len(_t), 2):
        VX_FORM[int(_t[_i])] = (_t[_i + 1], _k)

# ------------------------------------------------------------------------------------------------ VMX128
# op 4: loads and stores, selected by the word & 0x7f3 (vD128, rA, rB)
OP4_MEM = {0x003: "lvsl128", 0x043: "lvsr128", 0x083: "lvewx128", 0x0c3: "lvx128", 0x183: "stvewx128",
           0x1c3: "stvx128", 0x2c3: "lvxl128", 0x3c3: "stvxl128", 0x403: "lvlx128", 0x443: "lvrx128",
           0x503: "stvlx128", 0x543: "stvrx128", 0x603: "lvlxl128", 0x643: "lvrxl128", 0x703: "stvlxl128",
           0x743: "stvrxl128"}
# op 5, selected by the word & 0x3d0 (vperm128: & 0x210 == 0).  Kinds as VX_FORM's, plus "dabd" vD, vA, vB, vD (vD
# is also read: vmaddfp128 vD = vA * vB + vD, vnmsubfp128, vsel128) and "dadb" (vmaddcfp128 vD = vA * vD + vB).
OP5 = {0x010: ("vaddfp128", "dab"), 0x050: ("vsubfp128", "dab"), 0x090: ("vmulfp128", "dab"),
       0x0d0: ("vmaddfp128", "dabd"), 0x110: ("vmaddcfp128", "dadb"), 0x150: ("vnmsubfp128", "dabd"),
       0x190: ("vmsum3fp128", "dab"), 0x1d0: ("vmsum4fp128", "dab"), 0x200: ("vpkshss128", "dab"),
       0x210: ("vand128", "dab"), 0x240: ("vpkshus128", "dab"), 0x250: ("vandc128", "dab"),
       0x280: ("vpkswss128", "dab"), 0x290: ("vnor128", "dab"), 0x2c0: ("vpkswus128", "dab"),
       0x2d0: ("vor128", "dab"), 0x300: ("vpkuhum128", "dab"), 0x310: ("vxor128", "dab"),
       0x340: ("vpkuhus128", "dab"), 0x350: ("vsel128", "dabd"), 0x380: ("vpkuwum128", "dab"),
       0x390: ("vslo128", "dab"), 0x3c0: ("vpkuwus128", "dab"), 0x3d0: ("vsro128", "dab")}
# op 6, one source and an immediate in the vA field, selected by the word & 0x7f0.  "db": vD, vB; "dbu": vD, vB, UIMM;
# "ds": vD, SIMM (6251 writes `vr0,` before it: the empty vB field); "dbt": vD, vB, the pack type (vupkd3d128).
OP6_ONE = {0x230: ("vcfpsxws128", "dbu"), 0x270: ("vcfpuxws128", "dbu"), 0x2b0: ("vcsxwfp128", "dbu"),
           0x2f0: ("vcuxwfp128", "dbu"), 0x330: ("vrfim128", "db"), 0x370: ("vrfin128", "db"),
           0x3b0: ("vrfip128", "db"), 0x3f0: ("vrfiz128", "db"), 0x380: ("vupkhsb128", "db"),
           0x3c0: ("vupklsb128", "db"), 0x630: ("vrefp128", "db"), 0x670: ("vrsqrtefp128", "db"),
           0x6b0: ("vexptefp128", "db"), 0x6f0: ("vlogefp128", "db"), 0x730: ("vspltw128", "dbu"),
           0x770: ("vspltisw128", "ds"), 0x7a0: ("vupkhsh128", "db"), 0x7e0: ("vupklsh128", "db"),
           0x7f0: ("vupkd3d128", "dbt")}
# (vupkhsh128 0x7a0 and vupklsh128 0x7e0 are not in Xenia's tables; the cl listing names them, both builds)
# op 6, two sources, selected by the word & 0x3d0
OP6_TWO = {0x050: "vrlw128", 0x0d0: "vslw128", 0x150: "vsraw128", 0x1d0: "vsrw128", 0x280: "vmaxfp128",
           0x2c0: "vminfp128", 0x300: "vmrghw128", 0x340: "vmrglw128"}
# op 6 compares, selected by the word & 0x390 (Rc = bit 6)
OP6_CMP = {0x000: "vcmpeqfp128", 0x080: "vcmpgefp128", 0x100: "vcmpgtfp128", 0x180: "vcmpbfp128",
           0x200: "vcmpequw128"}
PACK = {0: "D3DCOLOR", 1: "NORMSHORT2", 2: "NORMPACKED32", 3: "FLOAT16-2", 4: "NORMSHORT4", 5: "FLOAT16-4",
        6: "NORMPACKED64"}

# op 31: the vector loads and stores (vD, rA or r0, rB), by the extended opcode (bits 1..10)
OP31 = {6: "lvsl", 38: "lvsr", 7: "lvebx", 39: "lvehx", 71: "lvewx", 103: "lvx", 359: "lvxl", 135: "stvebx",
        167: "stvehx", 199: "stvewx", 231: "stvx", 487: "stvxl", 519: "lvlx", 551: "lvrx", 647: "stvlx",
        679: "stvrx", 775: "lvlxl", 807: "lvrxl", 903: "stvlxl", 935: "stvrxl"}


def _vd(w):
    return (w >> 21 & 31) | (w >> 2 & 3) << 5


def _va(w):
    return (w >> 16 & 31) | (w >> 5 & 1) << 5 | (w >> 10 & 1) << 6


def _vb(w):
    return (w >> 11 & 31) | (w & 3) << 5


def _ops(kind, d, a, b, imm):
    """Operand list of a kind: ('v', n) a vector register written ('d') or read, ('r', n) a GPR, ('i', text)."""
    v = lambda n, role="s": ("v", n, role)
    return {"dab": lambda: [v(d, "d"), v(a), v(b)],
            "dabd": lambda: [v(d, "d"), v(a), v(b), v(d)],
            "dadb": lambda: [v(d, "d"), v(a), v(d), v(b)],
            "db": lambda: [v(d, "d"), v(b)],
            "dbu": lambda: [v(d, "d"), v(b), ("i", str(imm))],
            "ds": lambda: [v(d, "d"), ("i", str(imm))],
            "d": lambda: [v(d, "d")],
            "b": lambda: [v(b)]}[kind]()


def fields(w):
    """(mnemonic, [operand]) with operands ('v', n, 'd'|'s') / ('r', n) / ('i', text) / ('v0', 0) (6251's empty vB of
    vspltisw128), or None for a word that is not a vector instruction."""
    p = w >> 26
    if p == 31:
        name = OP31.get(w >> 1 & 0x3FF)
        if name is None or w & 1:
            return None
        store = name.startswith("st")
        return name, [("v", w >> 21 & 31, "s" if store else "d"), ("r", w >> 16 & 31), ("r", w >> 11 & 31)]
    if p == 4:
        if w & 0x10:                                            # vsldoi128 (no AltiVec opcode-4 form sets bit 4)
            return "vsldoi128", [("v", _vd(w), "d"), ("v", _va(w), "s"), ("v", _vb(w), "s"), ("i", str(w >> 6 & 15))]
        d, a, b, c = w >> 21 & 31, w >> 16 & 31, w >> 11 & 31, w >> 6 & 31
        xo6 = w & 0x3F
        if w & 0x30 != 0x20 and w & 3 == 3:                     # VMX128 loads and stores: bits 0, 1 set, 4, 5 clear
            name = OP4_MEM.get(w & 0x7F3)                       # (an AltiVec VA form has bit 5 set, VX / VC bit 0
            if name is None:                                    # clear)
                return None
            return name, [("v", _vd(w), "s" if name.startswith("st") else "d"), ("r", w >> 16 & 31),
                          ("r", w >> 11 & 31)]
        if w & 0x30 == 0x20:
            if xo6 not in VA_FORM:
                return None
            name = VA_FORM[xo6]
            if name in ("vmaddfp", "vnmsubfp"):
                return name, [("v", d, "d"), ("v", a, "s"), ("v", c, "s"), ("v", b, "s")]
            if name == "vsldoi":
                return name, [("v", d, "d"), ("v", a, "s"), ("v", b, "s"), ("i", str(c & 15))]
            return name, [("v", d, "d"), ("v", a, "s"), ("v", b, "s"), ("v", c, "s")]
        if w & 0x3FF in VC_FORM:
            return VC_FORM[w & 0x3FF] + ("." if w & 0x400 else ""), [("v", d, "d"), ("v", a, "s"), ("v", b, "s")]
        if w & 0x7FF in VX_FORM:
            name, kind = VX_FORM[w & 0x7FF]
            return name, _ops(kind, d, a, b, a)
        return None
    if p == 5:
        d, a, b = _vd(w), _va(w), _vb(w)
        if w & 0x210 == 0:
            return "vperm128", [("v", d, "d"), ("v", a, "s"), ("v", b, "s"), ("v", w >> 6 & 7, "s")]
        if w & 0x3D0 not in OP5:
            return None
        name, kind = OP5[w & 0x3D0]
        return name, _ops(kind, d, a, b, 0)
    if p == 6:
        d, a, b, imm = _vd(w), _va(w), _vb(w), w >> 16 & 31
        if w & 0x630 == 0x210:                                  # vpermwi128: the permute in vA and bits 6..8
            return "vpermwi128", [("v", d, "d"), ("v", b, "s"), ("i", str(imm | (w >> 6 & 7) << 5))]
        if w & 0x730 in (0x610, 0x710):                         # vpkd3d128 / vrlimi128: vD is read as well
            z = w >> 6 & 3
            if w & 0x730 == 0x710:
                return "vrlimi128", [("v", d, "d"), ("v", b, "s"), ("i", str(imm)), ("i", str(z))]
            dt = imm >> 2
            return "vpkd3d128", [("v", d, "d"), ("v", b, "s"), ("i", "%d<%s>" % (dt, PACK[dt]) if dt in PACK else
                                                             str(dt)), ("i", str(imm & 3)), ("i", str(z))]
        if w & 0x7F0 in OP6_ONE:
            name, kind = OP6_ONE[w & 0x7F0]
            if kind == "dbt":
                dt = imm >> 2
                return name, [("v", d, "d"), ("v", b, "s"), ("i", "%d<%s>" % (dt, PACK[dt]) if dt in PACK else str(dt))]
            if kind == "ds":
                return name, [("v", d, "d"), ("v0", b), ("i", str(imm))]
            return name, _ops(kind, d, a, b, imm)
        if w & 0x3D0 in OP6_TWO:                                # (no compare, with or without Rc, has these bits)
            return OP6_TWO[w & 0x3D0], [("v", d, "d"), ("v", a, "s"), ("v", b, "s")]
        name = OP6_CMP.get(w & 0x390)
        return name and (name + ("." if w & 0x40 else ""), [("v", d, "d"), ("v", a, "s"), ("v", b, "s")])
    return None


def _spell(o, build, sep):
    if o[0] == "v":
        return "vr%d" % o[1]
    if o[0] == "r":
        return "r%d" % o[1]
    if o[0] == "v0":
        return None if build == "8153" else "vr%d" % o[1]
    return o[1]


def decode(w):
    """(mnemonic, [operand text]) of a vector instruction word (6251's listing spelling), or None."""
    f = fields(w)
    if f is None:
        return None
    return f[0], [x for x in (_spell(o, "6251", ",") for o in f[1]) if x is not None]


def listing(w, build="6251"):
    """The word as the Xbox 360 cl's /FAsc listing writes it (`build` 6251 or 8153), or None."""
    f = fields(w)
    if f is None:
        return None
    return "%s %s" % (f[0], ",".join(x for x in (_spell(o, build, ",") for o in f[1]) if x is not None))


def text(w):
    """x360check's style: `vmaddfp128 vr1, vr127, vr126, vr1`, or None."""
    d = decode(w)
    return d and ("%s %s" % (d[0], ", ".join(d[1]))).strip()


def vregs(w):
    """The vector registers of a vector instruction word, in operand order: [(n, 'd' written | 's' read)]."""
    f = fields(w)
    return [(o[1], o[2]) for o in f[1] if o[0] == "v"] if f else []


if __name__ == "__main__":
    import sys
    for a in sys.argv[1:]:
        print(a, listing(int(a, 16)))
