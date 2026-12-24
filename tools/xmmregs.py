"""xmmregs.py: a function that takes floats in xmm registers, or returns one in xmm0.

No convention of 32-bit C++ does either for a float or a double. cl does both for a static function when it sees every
caller (/arch:SSE, /arch:SSE2; no /GL needed): the first floats go in xmm0, xmm1 .., the result comes back in xmm0.

  takes(img, va)     {register: bytes} some path reads before it writes them: 4 a float, 8 a double, 16 a vector (__m128
                     arguments are in xmm0 to xmm2 by the ordinary conventions). A callee's own are read at its call.
  changes(img, va)   the registers the function writes, its callees' included; None where a call through a pointer hides it
  gives(img, va)     the bytes of the result in xmm0 (4 or 8), else 0: every path to a `ret` sets xmm0 last, and some caller
                     reads it after the call. (An ordinary function leaves its last float there too; no caller reads that.)
"""
import re

import callregs
import simd

NAMES = tuple("xmm%d" % n for n in range(8))
_X = re.compile(r"xmm[0-7]")
ARITH = {a + s for a in ("add", "sub", "mul", "div", "min", "max") for s in ("ss", "sd")}
MOVES = {"movss": 4, "movsd": 8, "movaps": 4, "movapd": 8, "movups": 4}
BITS = {"andps": 4, "orps": 4, "xorps": 4, "andnps": 4, "andpd": 8, "orpd": 8, "xorpd": 8, "andnpd": 8}
FROM = {"cvtss2sd": 4, "cvtps2pd": 4, "cvtsd2ss": 8, "cvtpd2ps": 8, "cvttss2si": 4, "cvtss2si": 4, "cvttsd2si": 8,
        "cvtsd2si": 8, "sqrtss": 4, "sqrtsd": 8, "rsqrtss": 4, "rcpss": 4, "cvtsi2ss": 0, "cvtsi2sd": 0}
TO = {"cvtss2sd": 8, "cvtps2pd": 8, "cvtsi2sd": 8, "sqrtsd": 8}
TESTS = {"comiss": 4, "ucomiss": 4, "comisd": 8, "ucomisd": 8}


def access(i):
    """({register: bytes read}, {register: bytes of the float left there}) of one instruction"""
    if "xmm" not in i.op_str:
        return {}, {}
    m, ops = i.mnemonic, i.op_str.split(", ")
    x = [o if _X.fullmatch(o) else None for o in ops] + [None]
    rd, wr = {}, {}

    def reads(r, n):
        if r:
            rd[r] = max(rd.get(r, 0), n)
    if m in ARITH:
        n = 4 if m.endswith("ss") else 8
        reads(x[0], n)
        reads(x[1], n)
        wr = {x[0]: n}
    elif m in MOVES:
        if m[3] in "au" and not x[0] and x[1] or m[3] in "au" and not x[1]:
            n = 16                                            # (all of it from or to memory)
        else:
            n = MOVES[m]
        reads(x[1], n)
        wr = {x[0]: n} if x[0] else {}
    elif m in BITS and not (x[0] == x[1] and m[0] == "x"):
        reads(x[0], BITS[m])
        reads(x[1], BITS[m])
        wr = {x[0]: BITS[m]}
    elif m in BITS or m == "pxor" and x[0] == x[1]:
        wr = {x[0]: BITS.get(m, 4)}                           # (0.0)
    elif m in FROM:
        reads(x[1], FROM[m])
        wr = {x[0]: TO.get(m, 4)} if x[0] else {}
    elif m in TESTS:
        reads(x[0], TESTS[m])
        reads(x[1], TESTS[m])
    else:                                                     # a vector's, or an integer's
        first = m.startswith(("mov", "lddqu", "pshuf", "cvt", "sqrt", "rcp", "rsqrt")) and m not in ("movhps", "movhpd")
        if x[0] == x[1] and (m in simd.SAME0 or m in simd.SAME1):
            return {}, {x[0]: 16}
        for n, r in enumerate(x):
            if r and (n or not first):
                reads(r, 16)
        wr = {x[0]: 16} if x[0] else {}
    return rd, wr


def _code(img, va):
    memo = img.__dict__.setdefault("_xmm_code", {})
    if va not in memo:
        try:
            code, whole = callregs.body(img, va)
        except Exception:
            code, whole = {}, False
        rows, calls = {}, False
        for a, (i, nx, far) in code.items():
            t = far
            if i.mnemonic == "call":
                calls = True
                t = i.operands[0].imm & 0xFFFFFFFF if i.operands[0].type == 2 else None
            elif i.mnemonic == "jmp" and not nx and far is None:
                whole = False                                 # (through a pointer, or a table)
            rd, wr = access(i)
            rows[a] = (i.mnemonic, rd, wr, nx, t)
        plain = whole and not calls and not any(r[1] or r[2] or r[4] for r in rows.values())
        got = {} if plain else rows, whole                    # (most functions touch none)
        callregs.bounded(img, "_xmm_code", 1500)[va] = got
        return got
    return memo[va]


def takes(img, va, deep=4):
    memo = img.__dict__.setdefault("_xmm_takes", {})
    if va in memo:
        return memo[va]
    memo[va] = {}                                             # (a recursive call adds nothing)
    rows, _whole = _code(img, va)
    gen, kill, cut = {}, {}, False
    for a, (m, rd, wr, _nx, t) in rows.items():
        rd = dict(rd)
        if t is not None:
            cut |= not deep
            rd = dict(takes(img, t, deep - 1)) if deep else {}
        gen[a] = rd
        kill[a] = set(NAMES) if m == "call" else set(wr)
    live, change, order = dict(gen), True, sorted(rows, reverse=True)
    while change and any(gen.values()):
        change = False
        for a in order:
            new = dict(gen[a])
            for n in rows[a][3]:
                for r, z in live.get(n, {}).items():
                    if r not in kill[a] and r not in new:
                        new[r] = z
            if new != live[a]:
                live[a], change = new, True
    got = dict(sorted(live.get(va, {}).items()))
    if cut and not got:
        del memo[va]                                          # (asked from nearer it may say more)
        return got
    memo[va] = got
    return got


def changes(img, va, deep=6):
    memo = img.__dict__.setdefault("_xmm_changes", {})
    if va in memo:
        return memo[va]
    memo[va] = frozenset()
    rows, whole = _code(img, va)
    got = set() if whole else None
    for m, _rd, wr, _nx, t in rows.values() if whole else ():
        if m == "call" and t is None:
            sub = None
        else:
            sub = set(wr) if t is None else changes(img, t, deep - 1) if deep else None
        if sub is None:
            got = None
            break
        got |= sub
    memo[va] = frozenset(got) if got is not None else None
    return memo[va]


def _leaves(img, va, deep=4):
    """the bytes of the float every path to a ret leaves in xmm0, else 0"""
    memo = img.__dict__.setdefault("_xmm_leaves", {})
    if va in memo:
        return memo[va]
    memo[va] = None                                           # (its own recursion: whatever the other paths say)
    rows, whole = _code(img, va)
    state, todo, ends = {va: 0}, [va], []
    while todo and whole and rows:
        a = todo.pop()
        if a not in rows:
            ends.append(0)
            break
        m, _rd, wr, nx, t = rows[a]
        s = state[a]
        if t is not None:
            sub = _leaves(img, t, deep - 1) if deep else 0
            if m == "jmp":
                ends.append(sub)
                continue
            if m == "call":
                s = sub if sub or sub is None else s if "xmm0" not in (changes(img, t) or {"xmm0"}) else 0
        elif m == "call":
            s = 0
        elif "xmm0" in wr:
            s = wr["xmm0"]
        if m == "ret":
            ends.append(s)
        for n in nx:
            new = s if n not in state or state[n] is None else state[n] if s is None else min(s, state[n])
            if n not in state or new != state[n]:
                state[n] = new
                todo.append(n)
    ends = [e for e in ends if e is not None]
    memo[va] = min(ends) if ends and len(set(ends)) == 1 else 0
    return memo[va]


def _wanted(img, va, deep=3, most=24):
    """Does a caller read the xmm0 it comes back with, or return with it to a caller that does?"""
    import callers
    for a in callregs.sites(img, va)[:most]:
        ways, seen, n = [a + 5], set(), 0                       # (past a conditional jump, both ways: Spore 009d49b0)
        while ways and n < 60:
            p = ways.pop()
            if p in seen:
                continue
            seen.add(p)
            for i in img.insns(p, 0x60) or ():
                n += 1
                m = i.mnemonic
                if m == "ret":
                    f = callers.owner(img, a) if deep else None
                    if f is not None and f != va and _leaves(img, f) and _wanted(img, f, deep - 1):
                        return True
                    break
                if m in ("call", "int3") or m[0] == "j":
                    if m[0] == "j" and i.operands[0].type == 2:
                        ways += [i.operands[0].imm & 0xFFFFFFFF] + [i.address + i.size] * (m != "jmp")
                    break
                rd, wr = access(i)
                if "xmm0" in rd:
                    return True
                if "xmm0" in wr:
                    break
    return False


def gives(img, va):
    memo = img.__dict__.setdefault("_xmm_gives", {})
    if va not in memo:
        z = _leaves(img, va)
        memo[va] = z if z in (4, 8) and _wanted(img, va) else 0
    return memo[va]
