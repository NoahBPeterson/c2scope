"""The judge's last resort for two expressions that differ in form only: are they the same 32-bit value for every input?

judge.eq compares structure after a fixed set of rewrites, so `(x >> 10) & 1` against `(x & 0x400) != 0` fails. Here both
sides are split into arithmetic (sums, masks, shifts, compares) over leaves (entry values, loads, call results, everything
the arithmetic does not look into). The leaves are paired by the judge itself, with the same rules and the same trail as
everywhere else; a leaf without a partner ends it (not proven),
except a byte of a wider load, which is an independent unknown. Then:
  1. both are evaluated on fixed and random inputs: one difference ends it (almost every call ends here);
  2. z3 is asked for an input on which they differ. Only `unsat` is a proof; timeout, `unknown`, no z3: not proven.
A side that is constant on every sample is refused: a compare whose operands the model reads too wide would look like one.
Signed compares, sar and s/ns carry their operand width in the expression (sext) or are left as leaves.
"""
import os, random, shutil, subprocess

M32 = 0xffffffff
Z3 = shutil.which("z3") if os.environ.get("JUDGE_SMT", "1") != "0" else None
MAX_QUERIES = int(os.environ.get("JUDGE_SMT_MAX", "200"))
ARITH = {"and", "or", "xor", "mul", "shl", "shr", "sar", "trunc", "zext", "sext", "merge", "bool", "sel"}
PLAIN = {"trunc", "zext"}                                   # alone they say nothing a structural compare does not
CCS = {"e", "ne", "b", "ae", "a", "be", "l", "ge", "g", "le"}
stats = {"tried": 0, "sampled": 0, "asked": 0, "proved": 0}


def is_arith(e):
    if e[0] == "sum":
        return True
    if e[0] == "cond":
        return e[2] in ("cmp", "test") and e[1] in CCS
    return e[0] == "op" and e[1] in ARITH and not (e[1] == "merge" and e[3] not in ("lo", "hi"))


def interesting(e, depth=0):
    """Does e hold an operation other than sums and plain compares of leaves?"""
    if e[0] == "sum":
        return any(interesting(t, depth + 1) for _, t in e[2])
    if e[0] == "cond":
        return is_arith(e) and (interesting(e[3], depth + 1) or interesting(e[4], depth + 1))
    if e[0] == "op" and e[1] in ARITH:
        return e[1] not in PLAIN or interesting(e[3], depth + 1)
    return False


def leaves(e, out, need=32):
    """{leaf: how many of its low bits the arithmetic reads}"""
    if e[0] == "c":
        return out
    if e[0] == "sum":
        for _, t in e[2]:
            leaves(t, out, need)
        return out
    if not is_arith(e):
        out[e] = max(out.get(e, 0), need)
        return out
    if e[0] == "cond":
        leaves(e[3], out), leaves(e[4], out)
        return out
    n = e[1]
    if n in ("trunc", "zext", "sext"):
        return leaves(e[3], out, e[2] if n == "sext" else min(need, e[2]))
    if n == "merge":
        leaves(e[4], out, need)
        return leaves(e[5], out, e[2])
    if n == "bool":
        if is_arith(e[2]):
            return leaves(e[2], out)
        out[e] = max(out.get(e, 0), need)
        return out
    if n == "sel":
        if not is_arith(e[2]):
            out[e] = 32
            return out
        leaves(e[2], out)
        leaves(e[3], out, need)
        return leaves(e[4], out, need)
    if n == "and":
        ks = [a[1].bit_length() for a in e[2:] if a[0] == "c"]
        need = min([need] + ks)
    elif n in ("shl", "shr", "sar"):
        leaves(e[3], out, 32)
        need = need if n == "shl" else 32
        return leaves(e[2], out, need)
    for a in e[2:]:
        leaves(a, out, need)
    return out


def sx(v, b):
    v &= (1 << b) - 1
    return v - (1 << b) if v >> (b - 1) else v


def holds(cc, a, b):
    if cc in ("l", "ge", "g", "le"):
        a, b = sx(a, 32), sx(b, 32)
    return {"e": a == b, "ne": a != b, "b": a < b, "ae": a >= b, "a": a > b, "be": a <= b,
            "l": a < b, "ge": a >= b, "g": a > b, "le": a <= b}[cc]


def ev(e, env):
    if e[0] == "c":
        return e[1] & M32
    if e in env:
        return env[e]
    if e[0] == "sum":
        return (e[1] + sum(c * ev(t, env) for c, t in e[2])) & M32
    if e[0] == "cond":
        a, b = ev(e[3], env), ev(e[4], env)
        return int(holds(e[1], a & b, 0) if e[2] == "test" else holds(e[1], a, b))
    n = e[1]
    if n in ("trunc", "zext"):
        return ev(e[3], env) & ((1 << e[2]) - 1)
    if n == "sext":
        return sx(ev(e[3], env), e[2]) & M32
    if n == "merge":
        sh = 0 if e[3] == "lo" else 8
        m = ((1 << e[2]) - 1) << sh
        return ev(e[4], env) & ~m & M32 | (ev(e[5], env) << sh) & m
    if n == "bool":
        return ev(e[2], env)
    if n == "sel":
        return ev(e[3], env) if ev(e[2], env) else ev(e[4], env)
    v = [ev(a, env) for a in e[2:]]
    if n in ("shl", "shr", "sar"):
        k = v[1] & 31
        return (v[0] << k if n == "shl" else v[0] >> k if n == "shr" else sx(v[0], 32) >> k) & M32
    r = v[0]
    for a in v[1:]:
        r = r & a if n == "and" else r | a if n == "or" else r ^ a if n == "xor" else r * a
    return r & M32


BV = {"b": "bvult", "ae": "bvuge", "a": "bvugt", "be": "bvule", "l": "bvslt", "ge": "bvsge", "g": "bvsgt", "le": "bvsle"}


def k32(v):
    return "#x%08x" % (v & M32)


def smt(e, env):
    if e[0] == "c":
        return k32(e[1])
    if e in env:
        return env[e]
    if e[0] == "sum":
        return "(bvadd %s %s)" % (k32(e[1]), " ".join("(bvmul %s %s)" % (k32(c), smt(t, env)) for c, t in e[2]))
    if e[0] == "cond":                                      # a Bool
        a, b = smt(e[3], env), smt(e[4], env)
        if e[2] == "test":
            a, b = "(bvand %s %s)" % (a, b), k32(0)
        return "(= %s %s)" % (a, b) if e[1] == "e" else "(not (= %s %s))" % (a, b) if e[1] == "ne" else \
            "(%s %s %s)" % (BV[e[1]], a, b)
    n = e[1]
    if n in ("trunc", "zext"):
        return "(bvand %s %s)" % (smt(e[3], env), k32((1 << e[2]) - 1))
    if n == "sext":
        s = k32(32 - e[2])
        return "(bvashr (bvshl %s %s) %s)" % (smt(e[3], env), s, s)
    if n == "merge":
        sh = 0 if e[3] == "lo" else 8
        m = ((1 << e[2]) - 1) << sh
        return "(bvor (bvand %s %s) (bvand (bvshl %s %s) %s))" % (smt(e[4], env), k32(~m), smt(e[5], env), k32(sh), k32(m))
    if n == "bool":
        return "(ite %s %s %s)" % (smt(e[2], env), k32(1), k32(0))
    if n == "sel":
        return "(ite %s %s %s)" % (smt(e[2], env), smt(e[3], env), smt(e[4], env))
    v = [smt(a, env) for a in e[2:]]
    if n in ("shl", "shr", "sar"):
        return "(%s %s (bvand %s #x0000001f))" % ({"shl": "bvshl", "shr": "bvlshr", "sar": "bvashr"}[n], v[0], v[1])
    return "(%s %s)" % ({"and": "bvand", "or": "bvor", "xor": "bvxor", "mul": "bvmul"}[n], " ".join(v))


SPECIAL = [0, 1, 2, 3, 4, 7, 8, 0x1f, 0x20, 0x7f, 0x80, 0xff, 0x100, 0x400, 0x7fff, 0x8000, 0xffff, 0x10000, 0x80000,
           0x7fffffff, 0x80000000, 0xfffffffe, M32]
_ASKED = {}


def constants(e, out):
    """Constants in e, their neighbours: where compares change."""
    if e[0] == "c":
        out.update(((e[1] + d) & M32) for d in (-1, 0, 1))
    for q in e:
        if isinstance(q, tuple) and q:
            if isinstance(q[0], str):
                if is_arith(q) or q[0] == "c":
                    constants(q, out)
            elif e[0] == "sum":
                for _, t in q:
                    constants(t, out)
    return out


def same(x, y, names, widths):
    """x and y over the leaves' names ({leaf: variable} for both sides together): equal for every input?"""
    vs = sorted(set(names.values()))
    rnd = random.Random(1)
    pool = SPECIAL + sorted(constants(x, set()) | constants(y, set()))[:60]
    pool += [(-v) & M32 for v in pool[len(SPECIAL):]]
    seen = set()
    for i in range(160):
        val = {v: (rnd.choice(pool) if rnd.random() < 0.6 else rnd.getrandbits(32)) & ((1 << widths[v]) - 1) for v in vs}
        env = {l: val[v] for l, v in names.items()}
        a = ev(x, env)
        if a != ev(y, env):
            return False
        seen.add(a)
    if len(seen) < 2:
        return False
    stats["sampled"] += 1
    env = dict(names)
    sort = "Bool" if x[0] == "cond" else None
    q = "".join("(declare-const %s (_ BitVec 32))\n" % v for v in vs)
    q += "".join("(assert (bvule %s %s))\n" % (v, k32((1 << widths[v]) - 1)) for v in vs if widths[v] < 32)
    q += "(assert (not (= %s %s)))\n(check-sat)\n" % (smt(x, env), smt(y, env))
    if q in _ASKED:
        return _ASKED[q]
    if not Z3 or stats["asked"] >= MAX_QUERIES:
        return False
    stats["asked"] += 1
    try:
        r = subprocess.run([Z3, "-in", "-T:5"], input=q, capture_output=True, text=True, timeout=10).stdout.strip() == "unsat"
    except (subprocess.TimeoutExpired, OSError):
        r = False
    stats["proved"] += r
    _ASKED[q] = r
    return r


def split_loads(e, add, C):
    """e with every wider load as its bytes: a byte test of a field against a dword test of it."""
    if e[0] == "ld" and e[1] in (16, 32):
        bs = [("ld", 8, add(e[2], C(i))) + e[3:] for i in range(e[1] // 8)]
        return ("op", "or", bs[0]) + tuple(("op", "shl", b, C(8 * i)) for i, b in enumerate(bs) if i)
    if not is_arith(e):
        return e
    if e[0] == "sum":
        return ("sum", e[1], tuple((c, split_loads(t, add, C)) for c, t in e[2]))
    return tuple(split_loads(q, add, C) if isinstance(q, tuple) else q for q in e)


def loads(e, out):
    for l in leaves(e, {}):
        if l[0] == "ld":
            out.add(l[1])
    return out


def prove(x, y, P, eq, add, C):
    """Our x and the original's y, after a structural compare failed. Pairs leaves in P (the caller undoes on False)."""
    if (x[0] == "cond") != (y[0] == "cond") or not (
            interesting(x) or interesting(y) or len(loads(x, set()) | loads(y, set())) > 1):
        return False
    if not (is_arith(x) or is_arith(y)):
        return False
    stats["tried"] += 1
    if _prove(x, y, P, eq):
        return True
    if len(loads(x, set()) | loads(y, set())) > 1:
        return _prove(split_loads(x, add, C), split_loads(y, add, C), P, eq, True)
    return False


def _prove(x, y, P, eq, alone=False):
    lx, ly = leaves(x, {}), leaves(y, {})
    if len(lx) > 12 or len(ly) > 12 or not lx or not ly:
        return False
    m0, names, widths, free, lone = P.mark(), {}, {}, list(ly), []
    up = P.ctx
    for a in lx:
        for b in free:
            if a[0] != b[0] and "a" not in (a[0], b[0]):
                continue
            m = P.mark()
            P.ctx = max(lx[a], ly[b])
            ok = eq(a, b, P)
            P.ctx = up
            if ok:
                v = "v%d" % len(widths)
                names[("o", a)] = names[("r", b)] = v
                widths[v] = a[1] if a[0] == "ld" else 32
                free.remove(b)
                break
            P.undo(m)
        else:                                              # every leaf of ours has a partner, or it is no such case;
            if not alone or a[0] != "ld":                  # only a byte a wider load also reads may stand alone (an
                P.undo(m0)                                 # independent unknown: the proof then holds whatever it is)
                return False
            lone.append(("o", a))
    if free and not (alone and names and all(b[0] == "ld" for b in free)):
        P.undo(m0)
        return False
    for k in lone + [("r", b) for b in free]:
        v = "v%d" % len(widths)
        names[k], widths[v] = v, k[1][1]
    if same(tag(x, "o", names), tag(y, "r", names), {("leaf", v): v for v in widths}, widths):
        return True
    P.undo(m0)
    return False


def tag(e, side, names):
    """e with its leaves replaced by their shared variables: one leaf term may stand for different values on the two sides."""
    v = names.get((side, e))
    if v is not None:
        return ("leaf", v)
    if e[0] == "c" or not is_arith(e):
        return e
    if e[0] == "sum":
        return ("sum", e[1], tuple((c, tag(t, side, names)) for c, t in e[2]))
    return tuple(tag(q, side, names) if isinstance(q, tuple) else q for q in e)
