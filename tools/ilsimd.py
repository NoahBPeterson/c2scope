"""ilsimd.py: what the MMX, packed integer and packed double intrinsics do, for ilcheck.py (which runs the lifted IL).

model(f, a, place, mem) -> the result of the intrinsic f (`mm_add_epi16`): bytes for a vector, an int or a float else,
None where it has none. a: its operands (bytes, int, float); place(n): the address of operand n; mem: rd(a, n), wr(a, b).
Written from the instruction set manual, not from the lifter's tables, so that a wrong table shows. Every value is
computed on its bits: a NaN operand passes on quieted (of two, nan2), an invalid operation gives the default NaN.
Raises KeyError for a name it does not know.
"""
import math, re, struct

M128 = (1 << 128) - 1
DNAN = 0xFFF8000000000000


def U(b, w):
    return [int.from_bytes(b[k:k + w], "little") for k in range(0, len(b), w)]


def S(b, w):
    return [x - (1 << 8 * w) if x >> (8 * w - 1) else x for x in U(b, w)]


def P(v, w):
    return b"".join((x & ((1 << 8 * w) - 1)).to_bytes(w, "little") for x in v)


def clamp(x, lo, hi):
    return lo if x < lo else hi if x > hi else x


def d_of(u):
    return struct.unpack("<d", struct.pack("<Q", u))[0]


def u_of(x):
    return struct.unpack("<Q", struct.pack("<d", x))[0]


def isnan(u):
    return u & 0x7FFFFFFFFFFFFFFF > 0x7FF0000000000000


def nan2(a, b, m=52):
    """the NaN an operation on a and b gives, one of them a NaN (bits; m: the significand's). Of two, the emulator that
    runs the code keeps the quiet one, then the larger significand (a processor the first operand: C says neither)"""
    top, inf = 1 << m, ((1 << (11 if m == 52 else 8)) - 1) << m
    na, nb = (x & (inf | top - 1) > inf for x in (a, b))
    q = top >> 1
    if na and nb and (a & q) == (b & q):
        return max((a, b), key=lambda x: (x & (top - 1), not x >> (63 if m == 52 else 31))) | q
    return (a if na and (not nb or a & q) else b) | q


def ps(op, a, b):
    """addps, subps, mulps, divps, minps, maxps on 16 bytes"""
    r = []
    for x, y in zip(U(a, 4), U(b, 4)):
        if op in ("min", "max"):                             # (one of the two, bit for bit)
            r.append(x if arith(op, widen(x), widen(y)) == widen(x) and widen(x) != widen(y) else y)
            continue
        if max(x & 0x7FFFFFFF, y & 0x7FFFFFFF) > 0x7F800000:
            r.append(nan2(x, y, 23))
            continue
        z = narrow(arith(op, widen(x), widen(y)))
        r.append(z)
    return P(r, 4)


def arith(op, a, b):
    """one double operation on bits"""
    if op in ("min", "max"):                                 # (the second operand, whenever the compare is false)
        x, y = d_of(a), d_of(b)
        return a if (x < y if op == "min" else x > y) else b
    if op == "sqrt":
        a = b
    if isnan(a) or isnan(b):
        return nan2(a, b)
    x, y = d_of(a), d_of(b)
    if op == "sqrt":
        r = math.nan if x < 0 else math.sqrt(x)
    elif op == "div":
        r = math.nan if y == 0 and x == 0 else math.copysign(math.inf, x) * math.copysign(1, y) if y == 0 else x / y
    else:
        r = {"add": x + y, "sub": x - y, "mul": x * y}[op]
    return DNAN if r != r else u_of(r)


def compare(op, a, b):
    x, y = d_of(a), d_of(b)
    un = x != x or y != y
    return {"eq": not un and x == y, "lt": x < y, "le": x <= y, "unord": un, "neq": un or x != y, "nlt": not x < y,
            "nle": not x <= y, "ord": not un}[op]


def widen(u):
    """a float's bits as a double's"""
    if u & 0x7FFFFFFF > 0x7F800000:
        return (u >> 31) << 63 | 0x7FF8000000000000 | (u & 0x3FFFFF) << 29
    return u_of(struct.unpack("<f", struct.pack("<I", u))[0])


def narrow(u):
    """a double's bits as a float's"""
    if isnan(u):
        return (u >> 63) << 31 | 0x7FC00000 | (u >> 29) & 0x3FFFFF
    try:
        return struct.unpack("<I", struct.pack("<f", d_of(u)))[0]
    except OverflowError:
        return (u >> 63) << 31 | 0x7F800000


def to_int(u, trunc):
    x = d_of(u)
    if x != x or abs(x) > 2.0 ** 32:
        return 0x80000000
    r = int(x) if trunc else round(x)                        # (Python rounds halves to even, as the default mode does)
    return r if -2 ** 31 <= r < 2 ** 31 else 0x80000000


def of_int(n):
    """an int as a float's bits (rounded once)"""
    return struct.unpack("<I", struct.pack("<f", float(n)))[0]


WIDTH = {"8": 1, "16": 2, "32": 4, "64": 8}


def model(f, a, place, mem):
    f = f[3:]
    v = a[0] if a else None
    # ---- moves
    if f in ("setzero_si128", "setzero_pd"):
        return bytes(16)
    if f == "setzero_si64":
        return bytes(8)
    if f in ("set1_epi32", "set1_pi32"):
        return P([v], 4) * (4 if f[5] == "e" else 2)
    if f == "empty":
        return None
    if f in ("loadu_si128", "loadu_pd"):
        return mem.rd(place(0), 16)
    if f in ("storeu_si128", "storeu_pd", "stream_si128", "stream_pd", "stream_pi"):
        mem.wr(place(0), a[1])
        return None
    if f == "loadl_epi64":
        return mem.rd(place(0), 8) + bytes(8)
    if f in ("storel_epi64", "storel_pd", "storeh_pd"):
        mem.wr(place(0), a[1][8:] if f[5] == "h" else a[1][:8])
        return None
    if f in ("loadl_pd", "loadh_pd"):
        b = mem.rd(place(1), 8)
        return b + v[8:] if f[4] == "l" else v[:8] + b
    if f == "move_epi64":
        return v[:8] + bytes(8)
    if f == "move_sd":
        return a[1][:8] + v[8:]
    if f == "set_sd":
        return struct.pack("<d", v) + bytes(8)
    if f == "set1_pd":
        return struct.pack("<d", v) * 2
    if f == "cvtsd_f64":
        return struct.unpack("<d", v[:8])[0]
    if f == "cvtsi32_si128":
        return P([v], 4) + bytes(12)
    if f == "cvtsi32_si64":
        return P([v], 4) + bytes(4)
    if f in ("cvtsi128_si32", "cvtsi64_si32"):
        return S(v[:4], 4)[0]
    if f == "movpi64_epi64":
        return v + bytes(8)
    if f == "movepi64_pi64":
        return v[:8]
    if f in ("maskmoveu_si128", "maskmove_si64"):
        at = place(2)
        for n, (x, m) in enumerate(zip(v, a[1])):
            if m & 0x80:
                mem.wr((at + n) & 0xFFFFFFFF, bytes([x]))
        return None
    # ---- shuffles, masks, one element
    if f == "shuffle_epi32":
        x = U(v, 4)
        return P([x[a[1] >> 2 * n & 3] for n in range(4)], 4)
    if f in ("shuffle_pi16", "shufflelo_epi16"):
        x = U(v[:8], 2)
        return P([x[a[1] >> 2 * n & 3] for n in range(4)], 2) + v[8:]
    if f == "shufflehi_epi16":
        x = U(v[8:], 2)
        return v[:8] + P([x[a[1] >> 2 * n & 3] for n in range(4)], 2)
    if f == "shuffle_pd":
        return U_pick(v, a[2] & 1) + U_pick(a[1], a[2] >> 1 & 1)
    if f in ("movemask_epi8", "movemask_pi8"):
        return sum((x >> 7) << n for n, x in enumerate(v))
    if f == "movemask_pd":
        return v[7] >> 7 | (v[15] >> 7) << 1
    if f in ("extract_epi16", "extract_pi16"):
        x = U(v, 2)
        return x[a[1] & (len(x) - 1)]
    if f in ("insert_epi16", "insert_pi16"):
        x = U(v, 2)
        x[a[2] & (len(x) - 1)] = a[1]
        return P(x, 2)
    # ---- bits
    g = re.match(r"^(and|andnot|or|xor)_(si128|si64|pd)$", f)
    if g:
        x, y, n = int.from_bytes(v, "little"), int.from_bytes(a[1], "little"), len(v)
        r = {"and": x & y, "or": x | y, "xor": x ^ y, "andnot": ~x & y}[g.group(1)]
        return (r & M128).to_bytes(16, "little")[:n]
    # ---- shifts
    if f in ("slli_si128", "srli_si128"):
        n = min(a[1] & 0xFF, 16)
        return bytes(n) + v[:16 - n] if f[1] == "l" else v[n:] + bytes(n)
    g = re.match(r"^s(l|r)(l|a)(i?)_(?:epi|pi|si)(\d+)$", f)
    if g:
        w = WIDTH[g.group(4)]
        n = a[1] & 0xFF if g.group(3) else int.from_bytes(a[1][:8], "little")
        if g.group(2) == "a":
            return P([x >> min(n, 8 * w - 1) for x in S(v, w)], w)
        if n >= 8 * w:
            return bytes(len(v))
        return P([x << n if g.group(1) == "l" else x >> n for x in U(v, w)], w)
    # ---- integers
    if f in ("add_si64", "sub_si64"):
        f = f[:4] + "epi64"
    g = re.match(r"^(\w+?)_(?:epi|epu|pi|pu|su)(\d+)$", f)
    if g and not f.startswith("cvt"):
        op, un, w = g.group(1), "_epu" in f or "_pu" in f or "_su" in f, WIDTH[g.group(2)]
        x, y = (U(v, w), U(a[1], w)) if un else (S(v, w), S(a[1], w))
        lo, hi = (0, (1 << 8 * w) - 1) if un else (-(1 << 8 * w - 1), (1 << 8 * w - 1) - 1)
        zi = list(zip(x, y))
        if op in ("add", "sub", "adds", "subs"):
            r = [p + q if op[0] == "a" else p - q for p, q in zi]
            return P([clamp(q, lo, hi) for q in r] if op[-1] == "s" else r, w)
        if op in ("min", "max"):
            return P([min(q) if op == "min" else max(q) for q in zi], w)
        if op in ("cmpeq", "cmpgt"):
            return P([-(p == q) if op == "cmpeq" else -(p > q) for p, q in zi], w)
        if op == "avg":
            return P([p + q + 1 >> 1 for p, q in zi], w)
        if op in ("mullo", "mulhi"):
            return P([p * q >> (0 if op == "mullo" else 8 * w) for p, q in zi], w)
        if op == "madd":
            r = [p * q for p, q in zi]
            return P([r[n] + r[n + 1] for n in range(0, len(r), 2)], 4)
        if op == "mul" and w == 4:                           # (mul_epu32, mul_su32: unsigned, each second one)
            p, q = U(v, 4), U(a[1], 4)
            return P([p[n] * q[n] for n in range(0, len(p), 2)], 8)
        if op == "sad":
            d = [abs(p - q) for p, q in zi]
            return P([sum(d[n:n + 8]) for n in range(0, len(d), 8)], 8)
        if op in ("packs", "packus"):
            # (the name gives the source's width; packs_pu16 is packuswb: signed words in, unsigned bytes out)
            t = op == "packus" or un
            h = w // 2
            lo, hi = (0, (1 << 8 * h) - 1) if t else (-(1 << 8 * h - 1), (1 << 8 * h - 1) - 1)
            return P([clamp(q, lo, hi) for q in S(v, w) + S(a[1], w)], h)
        if op in ("unpacklo", "unpackhi"):
            n = len(zi) // 2
            return P([q for z in (zi[:n] if op[-1] == "o" else zi[n:]) for q in z], w)
        raise KeyError(f)
    # ---- doubles
    g = re.match(r"^(add|sub|mul|div|min|max|sqrt)_(pd|sd)$", f)
    if g:
        x = U(v, 8)
        y = U(a[1], 8) if len(a) > 1 else x
        r = [arith(g.group(1), p, q) for p, q in zip(x, y)]
        return P(r if g.group(2) == "pd" else [r[0], x[1]], 8)
    g = re.match(r"^cmp(\w+)_(pd|sd)$", f)
    if g:
        r = P([-compare(g.group(1), p, q) for p, q in zip(U(v, 8), U(a[1], 8))], 8)
        return r if g.group(2) == "pd" else r[:8] + v[8:]
    if f in ("unpacklo_pd", "unpackhi_pd"):
        n = 0 if "lo" in f else 8
        return v[n:n + 8] + a[1][n:n + 8]
    # ---- conversions
    if f in ("cvtepi32_ps", "cvtepi32_pd", "cvtpi32_pd"):
        if f.endswith("ps"):
            return P([of_int(x) for x in S(v, 4)], 4)
        return P([u_of(float(x)) for x in S(v[:8], 4)], 8)
    if f == "cvtpi32_ps":
        return P([of_int(x) for x in S(a[1], 4)], 4) + v[8:]
    g = re.match(r"^cvt(t?)(ps|pd)_(epi32|pi32)$", f)
    if g:
        x = [widen(q) for q in U(v if g.group(3) == "epi32" else v[:8], 4)] if g.group(2) == "ps" else U(v, 8)
        r = P([to_int(q, bool(g.group(1))) for q in x], 4)
        return r if g.group(3) == "pi32" else r + bytes(16 - len(r))
    if f == "cvtps_pd":
        return P([widen(q) for q in U(v[:8], 4)], 8)
    if f == "cvtpd_ps":
        return P([narrow(q) for q in U(v, 8)], 4) + bytes(8)
    if f == "cvtss_sd":
        return P([widen(U(a[1][:4], 4)[0])], 8) + v[8:]
    if f == "cvtsd_ss":
        return P([narrow(U(a[1][:8], 8)[0])], 4) + v[4:]
    if f == "cvtsi32_sd":
        return P([u_of(float(a[1]))], 8) + v[8:]
    if f == "cvtsi32_ss":
        return P([of_int(a[1])], 4) + v[4:]
    raise KeyError(f)


def U_pick(b, n):
    return b[8 * n:8 * n + 8]
