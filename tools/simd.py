"""simd.py: MMX, packed integer SSE2 and packed double SSE2 for the static lifter (lift2il.py uses it, il2c_lift.py writes
its C++, ilsimd.py is the checker's model of the same instructions).

Each instruction becomes a call of the intrinsic it is (`?__lift_mm_add_epi32`, no arguments pushed: the operands stand
on the call), a move an OPASSIGN. The type codes are the ones c2's own IL has at Lower's entry [C: a traced 14.00
compile]: f010 __m128i, e010 __m128d, c008 __m64. (c2 has e010 for __m128 too; the lifter writes e016 there, to keep the
two apart.) A register that is one kind of vector here and another there is one variable, read at the type of the
instruction: a reinterpretation of the same 128 bits, never a conversion.
"""
import re

I, D, S, M = "f010", "e010", "e016", "c008"
VEC = {I: "__m128i", D: "__m128d", S: "__m128", M: "__m64"}       # IL type -> C type

# dst = f(dst, src): mnemonic -> the intrinsic on xmm, on mm (None: xmm only)
INT2 = {}
for _op, _x, _m in (
        ("padd%s", "add_epi%d", "add_pi%d"), ("psub%s", "sub_epi%d", "sub_pi%d")):
    for _c, _w in (("b", 8), ("w", 16), ("d", 32), ("q", 64)):
        INT2[_op % _c] = (_x % _w, _m % _w if _w < 64 else _x[:3] + "_si64")
for _op, _f in (("padd", "adds"), ("psub", "subs")):
    for _c, _w in (("b", 8), ("w", 16)):
        INT2["%ss%s" % (_op, _c)] = ("%s_epi%d" % (_f, _w), "%s_pi%d" % (_f, _w))
        INT2["%sus%s" % (_op, _c)] = ("%s_epu%d" % (_f, _w), "%s_pu%d" % (_f, _w))
for _c, _w in (("b", 8), ("w", 16), ("d", 32)):
    INT2["pcmpeq" + _c] = ("cmpeq_epi%d" % _w, "cmpeq_pi%d" % _w)
    INT2["pcmpgt" + _c] = ("cmpgt_epi%d" % _w, "cmpgt_pi%d" % _w)
for _c, _w in (("bw", 8), ("wd", 16), ("dq", 32)):
    INT2["punpckl" + _c] = ("unpacklo_epi%d" % _w, "unpacklo_pi%d" % _w)
    INT2["punpckh" + _c] = ("unpackhi_epi%d" % _w, "unpackhi_pi%d" % _w)
INT2.update({
    "punpcklqdq": ("unpacklo_epi64", None), "punpckhqdq": ("unpackhi_epi64", None),
    "pand": ("and_si128", "and_si64"), "pandn": ("andnot_si128", "andnot_si64"), "por": ("or_si128", "or_si64"),
    "pxor": ("xor_si128", "xor_si64"), "pmaddwd": ("madd_epi16", "madd_pi16"), "pmulhw": ("mulhi_epi16", "mulhi_pi16"),
    "pmullw": ("mullo_epi16", "mullo_pi16"), "pmulhuw": ("mulhi_epu16", "mulhi_pu16"),
    "pmuludq": ("mul_epu32", "mul_su32"), "pavgb": ("avg_epu8", "avg_pu8"), "pavgw": ("avg_epu16", "avg_pu16"),
    "psadbw": ("sad_epu8", "sad_pu8"), "pmaxsw": ("max_epi16", "max_pi16"), "pmaxub": ("max_epu8", "max_pu8"),
    "pminsw": ("min_epi16", "min_pi16"), "pminub": ("min_epu8", "min_pu8"),
    "packsswb": ("packs_epi16", "packs_pi16"), "packssdw": ("packs_epi32", "packs_pi32"),
    "packuswb": ("packus_epi16", "packs_pu16")})
# shifts: by an immediate slli.., by a register or memory sll..
SHIFT = {}
for _op, _f, _cs in (("psll", "sll", "wdq"), ("psrl", "srl", "wdq"), ("psra", "sra", "wd")):
    for _c in _cs:
        _w = {"w": 16, "d": 32, "q": 64}[_c]
        SHIFT[_op + _c] = tuple("%s%s_%s" % (_f, _n, _t) for _t in ("epi%d" % _w, "pi%d" % _w if _w < 64 else "si64")
                                for _n in ("i", ""))
# d = f(s, imm)
SHUF1 = {"pshufd": ("shuffle_epi32", I), "pshuflw": ("shufflelo_epi16", I), "pshufhw": ("shufflehi_epi16", I),
         "pshufw": ("shuffle_pi16", M)}
DBL2 = {"%spd" % f: "%s_pd" % f for f in ("add", "sub", "mul", "div", "min", "max")}
DBL2.update({"unpcklpd": "unpacklo_pd", "unpckhpd": "unpackhi_pd"})
DBL2.update({"cmp%spd" % c: "cmp%s_pd" % c for c in ("eq", "lt", "le", "neq", "nlt", "nle", "ord", "unord")})
DBIT = {"andpd": "and_pd", "andnpd": "andnot_pd", "orpd": "or_pd", "xorpd": "xor_pd"}    # (scalar abs / negation too)
DSD = {"addsd": "add_sd", "subsd": "sub_sd", "mulsd": "mul_sd", "divsd": "div_sd", "minsd": "min_sd", "maxsd": "max_sd",
       "sqrtsd": "sqrt_sd"}                                                             # (scalar unless the web is a vector)
DSD.update({"cmp%ssd" % c: "cmp%s_sd" % c for c in ("eq", "lt", "le", "neq", "nlt", "nle", "ord", "unord")})
# d = f(s): (intrinsic, type written, type read, bytes read from memory)
CVT = {"cvtps2dq": ("cvtps_epi32", I, S, 16), "cvttps2dq": ("cvttps_epi32", I, S, 16), "cvtpd2dq": ("cvtpd_epi32", I, D, 16),
       "cvttpd2dq": ("cvttpd_epi32", I, D, 16), "sqrtpd": ("sqrt_pd", D, D, 16), "cvtps2pi": ("cvtps_pi32", M, S, 8),
       "cvttps2pi": ("cvttps_pi32", M, S, 8), "cvtpd2pi": ("cvtpd_pi32", M, D, 16), "cvttpd2pi": ("cvttpd_pi32", M, D, 16),
       "cvtpi2pd": ("cvtpi32_pd", D, M, 8), "movq2dq": ("movpi64_epi64", I, M, 8), "movdq2q": ("movepi64_pi64", M, I, 8)}
CVTS = {"cvtdq2ps": ("cvtepi32_ps", S, I, 16), "cvtdq2pd": ("cvtepi32_pd", D, I, 8), "cvtps2pd": ("cvtps_pd", D, S, 8),
        "cvtpd2ps": ("cvtpd_ps", S, D, 16)}                    # (scalar code uses these as well)
MOVA = {"movdqa": I, "movapd": D}                              # 16 aligned bytes
MOVU = {"movdqu": (I, "si128"), "movupd": (D, "pd")}
STREAM = {"movntdq": (I, "stream_si128"), "movntpd": (D, "stream_pd"), "movntq": (M, "stream_pi")}
MASKMOV = {"maskmovdqu": (I, "maskmoveu_si128"), "maskmovq": (M, "maskmove_si64")}
# xmm instructions only a vector has
STRONG = set(INT2) | set(SHIFT) | set(SHUF1) | set(DBL2) | set(CVT) | set(MOVU) | set(STREAM) | set(MASKMOV) | {
    "pslldq", "psrldq", "shufpd", "movmskpd", "movdqa", "movhpd", "pinsrw", "pextrw", "pmovmskb", "cvtpi2ps"}
# scalar code has these too: vectors where the register is one anyway
EITHER = set(DBIT) | set(DSD) | set(CVTS) | {"movapd", "movsd", "movlpd", "movd", "movq", "cvtsi2sd", "cvtsi2ss", "cvtss2sd",
                                             "cvtsd2ss"}
ALL = STRONG | EITHER | {"emms"}
# they write the low element and keep the rest of the register, which capstone does not call a read
LOWWRITE = ("sqrtsd", "cvtsi2sd", "cvtsi2ss", "cvtss2sd", "cvtsd2ss")
# x op x: the same whatever x holds
SAME0 = {"pxor", "psubb", "psubw", "psubd", "psubq", "pcmpgtb", "pcmpgtw", "pcmpgtd", "pandn"}
SAME1 = {"pcmpeqb", "pcmpeqw", "pcmpeqd"}
# intrinsics that take a place in memory: name -> (which argument of the IL call, its pointer type)
PLACE = {"loadu_ps": (0, "float"), "storeu_ps": (0, "float"), "loadu_si128": (0, "__m128i"), "storeu_si128": (0, "__m128i"),
         "loadu_pd": (0, "double"), "storeu_pd": (0, "double"), "loadl_epi64": (0, "__m128i"), "storel_epi64": (0, "__m128i"),
         "loadl_pd": (1, "double"), "loadh_pd": (1, "double"), "storel_pd": (0, "double"), "storeh_pd": (0, "double"),
         "loadl_pi": (1, "__m64"), "loadh_pi": (1, "__m64"), "storel_pi": (0, "__m64"), "storeh_pi": (0, "__m64"),
         "stream_si128": (0, "__m128i"), "stream_pd": (0, "double"), "stream_pi": (0, "__m64"),
         "maskmoveu_si128": (2, "char"), "maskmove_si64": (2, "char")}
# the C++ type of a call's result where it is no vector
CASTS = {(S, I): "castps_si128", (S, D): "castps_pd", (I, S): "castsi128_ps", (I, D): "castsi128_pd", (D, S): "castpd_ps",
         (D, I): "castpd_si128"}
# what the headers before 15.00 do not have (13.10: no emmintrin.h casts at all): the same bits read through memory
COMPAT = "#if _MSC_VER < 1500\n" + "".join(
    "__forceinline %s _mm_%s(%s v) { return *(%s*)&v; }\n" % (VEC[b], f, VEC[a], VEC[b]) for (a, b), f in sorted(
        CASTS.items(), key=lambda x: x[1])) + "__forceinline double _mm_cvtsd_f64(__m128d v) { return *(double*)&v; }\n#endif\n"
# cl (13.10 to 15.00) makes cvtps2pd / cvtpd2ps of these two where the source is loaded, and those do not keep the first
# operand's high part
COMPAT_LOW = """#define _mm_cvtss_sd(a, b) _mm_move_sd(a, _mm_cvtss_sd(a, b))
#define _mm_cvtsd_ss(a, b) _mm_move_ss(a, _mm_cvtsd_ss(a, b))
"""


def reg_kind(lf, i, n):
    """"x" / "m": operand n is an xmm / mm register; None: another operand"""
    if len(i.operands) <= n or i.operands[n].type != 1:                 # X86_OP_REG
        return None
    r = lf.md.reg_name(i.operands[n].reg)
    return "x" if r.startswith("xmm") else "m" if r.startswith("mm") else None


def same_reg(i):
    o = i.operands
    return len(o) == 2 and o[0].type == o[1].type == 1 and o[0].reg == o[1].reg


def is_mmx(lf, i):
    """does the instruction touch the mm registers (which are the x87 stack's)"""
    return i.mnemonic != "emms" and any(reg_kind(lf, i, n) == "m" for n in range(len(i.operands)))


def scalar_ty(i):
    """the type of the scalar in the xmm register an instruction reads as its last operand"""
    m = i.mnemonic
    return {"cvtss2sd": "e004", "cvtsd2si": "e008", "cvttsd2si": "e008", "cvtss2si": "e004", "cvttss2si": "e004"}.get(
        m, "e008" if m.endswith(("sd", "pd")) or m in ("cvtsd2ss", "cvtsi2sd", "movq", "cvtpd2ps") else "e004")


def mark(k, i, V, weak, links, rd, wr):
    """(lift2il.find_vecs) which webs instruction k makes vectors; links: two webs that are both one or neither.
    True: the instruction is one of this file's"""
    m = i.mnemonic
    if m in ("andpd", "andnpd", "orpd", "xorpd"):
        if not (m == "xorpd" and same_reg(i)):
            links += [(wr(k, 0), rd(k, 0)), (wr(k, 0), rd(k, 1))]
    elif m == "unpcklpd":                                    # (x, x: a splat, of a scalar unless the web is a vector)
        V.add(wr(k, 0))
        if not same_reg(i):
            V.update((rd(k, 0), rd(k, 1)))
    elif m in STRONG:
        for n in range(len(i.operands)):
            V.update((wr(k, n) if n == 0 else None, rd(k, n)))
    elif m == "movapd":
        if i.operands[0].type != 1:
            V.add(rd(k, 1))                                  # 16 bytes stored
        elif i.operands[1].type == 1:
            links.append((wr(k, 0), rd(k, 1)))
    elif m in DSD or m == "movlpd":
        if i.operands[0].type == 1:
            links.append((wr(k, 0), rd(k, 0)))
    elif m in CVTS or m == "movq":
        links.append((wr(k, 0), rd(k, 1)))
    else:
        return m in EITHER
    return True


def mmx_x87(lf):
    """Refuse x87 code reached with the mm registers in use: they are the x87 stack's own registers, and until an emms
    every x87 push finds it full (cl warns, C4799 / C4730; its own code never does it)."""
    from collections import deque
    if not any(is_mmx(lf, i) for i in lf.ins):
        return
    IN, todo = {0: False}, deque([0])
    while todo:
        b = todo.popleft()
        d = IN[b]
        for k in lf.bl[b]:
            i = lf.ins[k]
            if i.mnemonic == "emms":
                d = False
            elif is_mmx(lf, i):
                d = True
            elif d and i.mnemonic.startswith("f") and i.mnemonic not in ("fldcw", "fnstcw", "fstcw", "fnstsw"):
                from lift2il import Unsupported
                raise Unsupported("x87 code after MMX without emms")
        for s in lf.succ.get(b, ()):
            if s not in IN or d and not IN[s]:
                IN[s] = IN.get(s, False) or d
                todo.append(s)


LANE = re.compile(r"^p(?:add|sub|mull|mulh|cmpeq|cmpgt|max|min|avg|mulhu|addus?|subus?|adds|subs)(?:u|s|us)?([bwdq])$")


def wants(i, need):
    """the bytes of the register operands (0, 1) that decide the bytes `need` (a mask) of what the instruction leaves in
    its destination: all of them unless the instruction works on lanes or moves them"""
    m, o = i.mnemonic, i.operands
    size = max([x.size for x in o if x.type == 1] or [16])
    full = (1 << size) - 1
    reg = o[0].type == 1
    need &= full
    lanes = lambda w: sum(((1 << w) - 1) << k for k in range(0, size, w) if need >> k & (1 << w) - 1)

    def moved(at):                                           # byte k of the result is byte q of operand n
        r = [0, 0]
        for k, (n, q) in enumerate(at):
            if need >> k & 1:
                r[n] |= 1 << q
        return r

    if not reg:                                              # stores
        return full, {"movlps": 0xFF, "movlpd": 0xFF, "movsd": 0xFF, "movss": 0xF, "movd": 0xF, "movhps": 0xFF00,
                      "movhpd": 0xFF00, "movq": 0xFF}.get(m, full)
    if m in ("movaps", "movups", "movapd", "movupd", "movdqa", "movdqu", "pand", "pandn", "por", "pxor", "andps", "andnps",
             "orps", "xorps", "andpd", "andnpd", "orpd", "xorpd") or m == "movq" and size == 8:
        return need, need
    g = LANE.match(m)
    if g:
        w = {"b": 1, "w": 2, "d": 4, "q": 8}[g.group(1)]
        return lanes(w), lanes(w)
    if m[:-2] in ("add", "sub", "mul", "div", "min", "max") and m[-2:] in ("ps", "pd"):
        w = 4 if m[-1] == "s" else 8
        return lanes(w), lanes(w)
    if m in ("movss", "movsd") and len(o) == 2:              # from a register: the low element only; from memory: all
        w = 0xF if m == "movss" else 0xFF
        return (need & ~w, need & w) if o[1].type == 1 else (0, 0)
    if m in ("sqrtps", "sqrtpd", "rcpps", "rsqrtps"):
        return 0, lanes(8 if m[-1] == "d" else 4)
    g = re.match(r"^cmp\w+p([sd])$", m)
    if g:
        w = 4 if g.group(1) == "s" else 8
        return lanes(w), lanes(w)
    g = re.match(r"^(add|sub|mul|div|min|max|sqrt|rcp|rsqrt|cmp\w+)s([sd])$", m)
    if g:                                                    # the low element of both, the rest of the destination's
        w = (1 << (4 if g.group(2) == "s" else 8)) - 1
        low = w if need & w else 0
        return need & ~w | (0 if g.group(1) in ("sqrt", "rcp", "rsqrt") else low), low
    if m in ("movlps", "movlpd", "movhps", "movhpd"):        # half from memory
        return need & (0xFF00 if m[3] == "l" else 0xFF), 0
    if m == "cvtpi2ps":
        return need & 0xFF00, 0xFF if need & 0xFF else 0
    if m == "cvtps2pi" or m == "cvttps2pi":
        return 0, 0xFF
    if m == "movlhps":
        return moved([(0, k) for k in range(8)] + [(1, k) for k in range(8)])
    if m == "movhlps":
        return moved([(1, k + 8) for k in range(8)] + [(0, k + 8) for k in range(8)])
    if m in ("shufps", "pshufd"):
        c = o[2].imm
        return moved([(1 if m == "pshufd" or d > 1 else 0, (c >> 2 * d & 3) * 4 + b) for d in range(4) for b in range(4)])
    g = re.match(r"^punpck([lh])(bw|wd|dq|qdq)$", m) or re.match(r"^unpck([lh])(ps|pd)$", m)
    if g:
        w = {"bw": 1, "wd": 2, "dq": 4, "qdq": 8, "ps": 4, "pd": 8}[g.group(2)]
        h = size // 2 if g.group(1) == "h" else 0
        return moved([(n, h + k + b) for k in range(0, size // 2, w) for n in (0, 1) for b in range(w)])
    g = re.match(r"^ps(ll|rl|ra)([wdq])$", m)
    if g and o[1].type == 2:
        w, c, r = {"w": 2, "d": 4, "q": 8}[g.group(2)], min(o[1].imm & 0xFF, 64), 0
        for k in range(size):
            if need >> k & 1:
                lo, b = k // w * w, 8 * (k % w)              # the bits of byte k come from these bits of its lane
                for q in range(b - c, b - c + 8) if g.group(1) == "ll" else range(b + c, b + c + 8):
                    if g.group(1) == "ra":
                        q = min(q, 8 * w - 1)
                    if 0 <= q < 8 * w:
                        r |= 1 << lo + q // 8
        return r, 0
    return full, full


def unread(lf, k, r):
    """No byte that instruction k takes from register r decides anything: `movlps xmm0, [esi]` keeps the upper half of
    whatever xmm0 held, `punpckhwd mm1, mm4; psrad mm1, 16` shifts mm1's old words out. (The source loads into a
    variable it never set.)"""
    if getattr(lf, "_wants_of", None) is not lf.reach_defs:
        need, todo = {}, []                                  # definition -> the bytes of it that something needs
        at = [q for q, i in enumerate(lf.ins) if any(x.type == 1 and lf.md.reg_name(x.reg)[:1] in "xm" and "mm" in
                                                     lf.md.reg_name(x.reg) for x in i.operands)]
        mine = set(at)
        use, changed = {}, True
        out = {}                                             # instruction -> the bytes needed of its result
        for (q, x), ds in lf.reach_defs.items():             # (anything else that reads one: a ret, a call)
            if "mm" in x and q not in mine and x in lf.regs(lf.ins[q])[0]:
                for d in ds:
                    if isinstance(d[0], int):
                        out[d[0]] = 0xFFFF
        while changed:
            changed = False
            for q in reversed(at):
                i, o = lf.ins[q], lf.ins[q].operands
                r0 = lf.md.reg_name(o[0].reg) if o[0].type == 1 else ""
                w = wants(i, out.get(q, 0) if "mm" in r0 else 0xFFFF)
                u = {}
                for n in (0, 1):
                    if n < len(o) and o[n].type == 1 and "mm" in lf.md.reg_name(o[n].reg):
                        x = lf.md.reg_name(o[n].reg)
                        u[x] = u.get(x, 0) | w[n]
                use[q] = u
                for x, b in u.items():
                    for d in lf.reach_defs.get((q, x), ()):
                        if isinstance(d[0], int) and b & ~out.get(d[0], 0):
                            out[d[0]] = out.get(d[0], 0) | b
                            changed = True
        lf._wants_of, lf._wants = lf.reach_defs, use
    return lf._wants.get(k, {}).get(r) == 0


def vec_ret(lf):
    """A __m128 / __m128i / __m128d result is in xmm0, an __m64 in mm0 (cl). Nothing in the function reads the last write
    of the register, which cl does not leave behind for nothing: with a write on the way to every ret it is the
    result; a path without one says it is a leftover of assembly code. Sets lf.vec_ret."""
    if not lf.vecs and not any(is_mmx(lf, i) for i in lf.ins):
        return
    for r in ("xmm0", "mm0"):
        if r == "mm0" and any(i.mnemonic == "emms" for i in lf.ins):
            continue
        dead = {k for k, i in enumerate(lf.ins) if r in lf.regs(i)[1] and not lf.readers((k, r)) and (
            r == "mm0" or lf.var_written(k, r) in lf.vecs)}
        rets = [k for k, i in enumerate(lf.ins) if i.mnemonic == "ret"]
        if not dead or not rets:
            continue
        lf.vec_ret = r
        lf.webs()
        lf.find_vecs()
        ds = [lf.reach_defs.get((k, r), set()) for k in rets]
        if any(x[0] in dead for d in ds for x in d) and all(d and all(isinstance(x[0], int) and (r == "mm0" or lf.var_written(x[0], r) in lf.vecs) for x in d) for d in ds):
            return
        lf.vec_ret = None
        lf.webs()
        lf.find_vecs()


def last_type(lf, v):
    """the vector type the variable v was last written with"""
    for l in reversed(lf.lines):
        m = re.search(r"\| (?:.* )?%s:(\w{4}) .*<-" % re.escape(v), l)
        if m and m.group(1) in VEC:
            return m.group(1)
    return M if lf.vec_ret == "mm0" else S


class Simd:
    """one instruction k of a Lifter, lifted"""
    def __init__(self, lf, k, i, esp, ebp):
        self.lf, self.k, self.i, self.esp, self.ebp = lf, k, i, esp, ebp
        from lift2il import Unsupported
        self.U = Unsupported

    def call(self, fn, d, srcs):
        self.lf.vcall(self.k, fn, d, srcs)
        return d

    def rname(self, n):
        return self.lf.md.reg_name(self.i.operands[n].reg)

    def mem(self, n, ty):
        lf = self.lf
        t = lf.opnd(self.k, self.i.operands[n], self.esp, self.ebp).rsplit(":", 1)[0]
        ml = re.match(r"^_l(\d+)$", t)
        if ml and ty in VEC:                                 # a vector in the frame: one object of 16 or 8 bytes
            lf.aggregates.add((-int(ml.group(1)), 8 if ty == M else 16))
        return t + ":" + ty

    def dst(self, ty):
        return "%s:%s" % (self.lf.var_written(self.k, self.rname(0)), ty)

    def is_vec(self, n):
        r = self.rname(n)
        return r.startswith("mm") or self.lf.var_read(self.k, r) in self.lf.vecs

    def known(self, n):
        """does something in this function define the register operand n reads"""
        ds = self.lf.reach_defs.get((self.k, self.rname(n)), ())
        return bool(ds) and not any(d[0] == "entry" for d in ds)

    def read(self, n, ty):
        """operand n as a vector of type ty"""
        lf, k = self.lf, self.k
        if self.i.operands[n].type != 1:
            return self.mem(n, ty)
        r = self.rname(n)
        v = lf.var_read(k, r)
        if self.is_vec(n):
            if not self.known(n):
                if not unread(lf, k, r):
                    raise self.U("a vector argument in %s" % r)
                return self.call("setzero_si64" if ty == M else "setzero_ps", lf.temp(M if ty == M else S), [])[:-4] + ty
            return "%s:%s" % (v, ty)
        t = lf.temp(ty)                                      # a scalar read as a vector: its low element
        self.call("set_sd" if ty == D else "set_ss", t, ["%s:%s" % (v, "e008" if ty == D else "e004")])
        return t

    def narrow(self, n, ty, size):
        """operand n as a vector where only `size` of its bytes are read from memory"""
        o = self.i.operands[n]
        if o.type == 1 or size == 16 or ty == M and o.size == 8:
            return self.read(n, ty)
        t = self.lf.temp(M if ty == M else I)
        if ty == M:                                          # punpckl* mm, m32
            return self.call("cvtsi32_si64", t, [self.mem(n, "1004")])
        self.call("loadl_epi64", t, [self.mem(n, "e008")])
        return t.rsplit(":", 1)[0] + ":" + ty

    def gpr(self, n):
        """an r32 / m32 / m16 source"""
        lf, o = self.lf, self.i.operands[n]
        if o.type != 1 and o.size == 2:
            t = lf.temp()
            lf.emit(self.k, "OPASSIGN", [t], [self.mem(n, "2002")])
            return t
        return lf.opnd(self.k, o, self.esp, self.ebp).rsplit(":", 1)[0] + ":1004"

    def scalar(self, n, ty):
        """operand n's low float or double"""
        lf, o = self.lf, self.i.operands[n]
        if o.type != 1:
            return self.mem(n, ty)
        if not self.is_vec(n):
            return "%s:%s" % (lf.var_read(self.k, self.rname(n)), ty)
        return self.call("cvtsd_f64" if ty == "e008" else "cvtss_f32", lf.temp(ty), [self.read(n, D if ty == "e008" else S)])

    def lift(self):
        """True: lifted; None: scalar code (lift2il.sse)"""
        lf, k, i, m, o = self.lf, self.k, self.i, self.i.mnemonic, self.i.operands
        if m == "emms":
            self.call("empty", None, [])
            return True
        k0, k1 = reg_kind(lf, i, 0), reg_kind(lf, i, 1)
        if "m" in (k0, k1) and lf.fpu:
            raise self.U("MMX with x87 values live")
        if k0 == "m":
            v0 = True
        else:
            v0 = k0 == "x" and lf.var_written(k, self.rname(0)) in lf.vecs
        v1 = k1 == "m" or k1 == "x" and self.is_vec(1)
        if m not in STRONG and not v0 and not (k0 != "x" and v1):
            return None                                      # (a scalar read of a vector: scalar code's opnd does it)
        imm = lambda n: "%d:1004" % (o[n].imm & 0xFF)
        ty = M if k0 == "m" else I
        if m in SAME0 and same_reg(i):
            self.call("setzero_si64" if ty == M else "setzero_si128", self.dst(ty), [])
        elif m in SAME1 and same_reg(i):
            self.call("set1_pi32" if ty == M else "set1_epi32", self.dst(ty), ["-1:1004"])
        elif m in INT2:
            self.call(INT2[m][ty == M], self.dst(ty), [self.read(0, ty), self.narrow(1, ty, o[1].size) if ty == M else self.read(1, ty)])
        elif m in SHIFT:
            f = SHIFT[m][2 if ty == M else 0:][:2]
            if o[1].type == 2:                               # X86_OP_IMM
                self.call(f[0], self.dst(ty), [self.read(0, ty), imm(1)])
            else:
                self.call(f[1], self.dst(ty), [self.read(0, ty), self.read(1, ty)])
        elif m in ("pslldq", "psrldq"):
            self.call("s%sli_si128" % m[2], self.dst(I), [self.read(0, I), imm(1)])
        elif m in SHUF1:
            f, ty = SHUF1[m]
            self.call(f, self.dst(ty), [self.read(1, ty), imm(2)])
        elif m == "xorpd" and same_reg(i):
            self.call("setzero_pd", self.dst(D), [])
        elif m == "unpcklpd" and same_reg(i) and not v1:
            self.call("set1_pd", self.dst(D), ["%s:e008" % lf.var_read(k, self.rname(1))])
        elif m in DBL2 or m in DBIT:
            self.call(DBL2.get(m) or DBIT[m], self.dst(D), [self.read(0, D), self.read(1, D)])
        elif m == "shufpd":
            self.call("shuffle_pd", self.dst(D), [self.read(0, D), self.read(1, D), imm(2)])
        elif m in CVT or m in CVTS:
            f, w, r, n = CVT.get(m) or CVTS[m]
            self.call(f, self.dst(w), [self.narrow(1, r, n)])
        elif m == "cvtpi2ps":
            self.call("cvtpi32_ps", self.dst(S), [self.read(0, S), self.read(1, M)])
        elif m in ("movmskpd", "pmovmskb"):
            self.call("movemask_pd" if m == "movmskpd" else "movemask_pi8" if k1 == "m" else "movemask_epi8",
                      "%s:1004" % lf.var_written(k, self.rname(0)), [self.read(1, D if m == "movmskpd" else M if k1 == "m" else I)])
        elif m == "pextrw":
            self.call("extract_pi16" if k1 == "m" else "extract_epi16", "%s:1004" % lf.var_written(k, self.rname(0)),
                      [self.read(1, M if k1 == "m" else I), imm(2)])
        elif m == "pinsrw":
            self.call("insert_pi16" if ty == M else "insert_epi16", self.dst(ty), [self.read(0, ty), self.gpr(1), imm(2)])
        elif m in MASKMOV:
            ty, f = MASKMOV[m]
            self.call(f, None, [self.read(0, ty), self.read(1, ty), "[%s:1004]:2001" % lf.var_read(k, "edi")])
        elif m in STREAM:
            ty, f = STREAM[m]
            self.call(f, None, [self.mem(0, ty), self.read(1, ty)])
        else:
            self.move(m, k0, k1, v1)
        return True

    def move(self, m, k0, k1, v1):
        lf, k, o = self.lf, self.k, self.i.operands
        if m in MOVA or m == "movq" and "m" in (k0, k1):
            ty = MOVA.get(m, M)
            if k0 and k1 and not v1:                         # (a scalar copied into a vector)
                lf.emit(k, "OPASSIGN", [self.dst(ty)], [self.read(1, ty)])
                return
            lf.emit(k, "OPASSIGN", [self.dst(ty) if k0 else self.mem(0, ty)], [self.read(1, ty)])
        elif m in MOVU:
            ty, f = MOVU[m]
            if k0 and k1:
                lf.emit(k, "OPASSIGN", [self.dst(ty)], [self.read(1, ty)])
            elif k0:
                self.call("loadu_" + f, self.dst(ty), [self.mem(1, ty)])
            else:
                self.call("storeu_" + f, None, [self.mem(0, ty), self.read(1, ty)])
        elif m == "movq":
            if not k0:
                self.call("storel_epi64", None, [self.mem(0, "e008"), self.read(1, I)])
            elif not k1:
                self.call("loadl_epi64", self.dst(I), [self.mem(1, "e008")])
            else:
                self.call("move_epi64", self.dst(I), [self.read(1, I)])
        elif m == "movd":
            if "m" in (k0, k1):
                to, frm, ty = "cvtsi32_si64", "cvtsi64_si32", M
            else:
                to, frm, ty = "cvtsi32_si128", "cvtsi128_si32", I
            if k0:
                self.call(to, self.dst(ty), [self.gpr(1)])
            elif o[0].type == 1:
                self.call(frm, "%s:1004" % lf.var_written(k, self.rname(0)), [self.read(1, ty)])
            else:
                t = self.call(frm, lf.temp(), [self.read(1, ty)])
                lf.emit(k, "OPASSIGN", [self.mem(0, "1004")], [t])
        elif m in ("movlpd", "movhpd"):
            hl = m[3]
            if not k0:
                self.call("store%s_pd" % hl, None, [self.mem(0, "e008"), self.read(1, D)])
            elif hl == "l" and not self.known(0):
                self.call("set_sd", self.dst(D), [self.mem(1, "e008")])
            else:
                self.call("load%s_pd" % hl, self.dst(D), [self.read(0, D), self.mem(1, "e008")])
        elif m == "movsd" and not k0:
            self.call("storel_pd", None, [self.mem(0, "e008"), self.read(1, D)])
        elif m == "movsd" and not k1:
            self.call("set_sd", self.dst(D), [self.mem(1, "e008")])
        elif m == "movsd":
            if not self.known(0):
                self.call("set_sd", self.dst(D), [self.scalar(1, "e008")])
            else:
                self.call("move_sd", self.dst(D), [self.read(0, D), self.read(1, D)])
        elif m in DSD:
            if k1:
                src = self.read(1, D)
            else:
                src = self.call("set_sd", lf.temp(D), [self.mem(1, "e008")])
            if m == "sqrtsd" and not self.known(0):
                self.call("sqrt_sd", self.dst(D), [src, src])
            else:
                self.call(DSD[m], self.dst(D), [self.read(0, D), src])
        elif m in ("cvtsi2sd", "cvtsi2ss", "cvtss2sd", "cvtsd2ss"):
            sd = m.endswith("sd")
            ty, el, c = (D, "e008", "sd") if sd else (S, "e004", "ss")
            if not self.known(0):                            # the rest of the register is nobody's
                t = lf.temp(el)
                lf.emit(k, "OPASSIGN", [t], [self.gpr(1) if m.startswith("cvtsi") else self.scalar(1, scalar_ty(self.i))])
                self.call("set_" + c, self.dst(ty), [t])
            elif m.startswith("cvtsi"):
                self.call("cvtsi32_" + c, self.dst(ty), [self.read(0, ty), self.gpr(1)])
            else:
                fr, fe = (S, "e004") if sd else (D, "e008")
                src = self.read(1, fr) if k1 else self.call("set_%s" % ("ss" if sd else "sd"), lf.temp(fr), [self.mem(1, fe)])
                self.call("cvtss_sd" if sd else "cvtsd_ss", self.dst(ty), [self.read(0, ty), src])
        else:
            raise self.U("sse %s into a vector" % m)
