"""uv run python tests/judgesmt_test.py: judgesmt proves equal forms, refuses different ones, and its evaluator agrees with z3."""
import os, random, subprocess, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools"))
import judge as J, judgesmt as S
C, a, b = J.C, ("a", "init", "ecx"), ("a", "init", "edx")
op = lambda n, *x: ("op", n) + x
ld = lambda n, k=0: ("ld", n, J.add(a, C(k)), ("mem", ("a", "init", "mem"), ("chain",)))
cmp_ = lambda cc, x, y: ("cond", cc, "cmp", x, y)
YES = [("bit 10", op("and", op("shr", a, C(10)), C(1)), op("bool", cmp_("ne", op("and", C(0x400), a), C(0)))),
       ("-bool == -1", cmp_("e", J.neg(op("bool", cmp_("e", a, C(5)))), C(J.M32)), cmp_("e", a, C(5))),
       ("byte test", cmp_("ne", op("and", C(0x10000), ld(32)), C(0)), cmp_("ne", op("and", C(1), ld(8, 2)), C(0))),
       ("sign extension", op("sar", J.scale(a, 1 << 16), C(24)), op("sext", 8, op("shr", a, C(8)))),
       ("range", cmp_("be", op("and", a, C(0xff)), C(4)), cmp_("b", op("trunc", 8, a), C(5)))]
NO = [("another bit", op("and", op("shr", a, C(11)), C(1)), op("bool", cmp_("ne", op("and", C(0x400), a), C(0)))),
      ("signed / unsigned", cmp_("l", op("and", a, C(J.M32 - 1)), C(5)), cmp_("b", op("and", a, C(J.M32 - 1)), C(5))),
      ("another byte", cmp_("ne", op("and", C(0x10000), ld(32)), C(0)), cmp_("ne", op("and", C(1), ld(8, 1)), C(0))),
      ("shr / sar", op("shr", op("xor", a, b), C(3)), op("sar", op("xor", a, b), C(3))),
      ("swapped operands", J.add(op("xor", a, C(1)), J.neg(b)), J.add(op("xor", b, C(1)), J.neg(a))),
      ("rare value", cmp_("e", op("and", a, C(0xfffffff)), C(0x1234567)), cmp_("e", op("and", a, C(0xfffffff)), C(0x1234566))),
      ("always false", cmp_("e", op("and", a, C(1)), C(7)), cmp_("e", op("and", a, C(3)), C(9)))]
bad = 0
for want, rows in ((True, YES), (False, NO)):
    for name, x, y in rows:
        for p, q in ((x, y), (y, x)):
            got = J.eq(p, q, J.Pairing())
            bad += got != want
            print("ok " if got == want else "BAD", name, got)
rnd = random.Random(7)
def gen(d):
    if d == 0: return rnd.choice([("leaf", "x"), ("leaf", "y"), C(rnd.choice(S.SPECIAL))])
    n = rnd.choice(sorted(S.ARITH) + ["sum"])
    g = lambda: gen(d - 1)
    if n == "sum": return ("sum", rnd.choice(S.SPECIAL), ((rnd.choice([2, 3, J.M32]), g()), (1, g())))
    if n in ("trunc", "zext", "sext"): return op(n, rnd.choice([8, 16]), g())
    if n == "merge": return op(n, *rnd.choice([(8, "lo"), (8, "hi"), (16, "lo")]), g(), g())
    c = ("cond", rnd.choice(sorted(S.CCS)), rnd.choice(["cmp", "test"]), g(), g())
    if n == "bool": return op(n, c)
    if n == "sel": return op(n, c, g(), g())
    return op(n, g(), g())
if S.Z3:
    q = []
    for _ in range(600):
        e = gen(3); v = {"x": rnd.choice(S.SPECIAL), "y": rnd.getrandbits(32)}
        r = S.ev(e, {("leaf", k): w for k, w in v.items()})
        q.append("(= %s %s)" % (S.smt(e, {("leaf", k): S.k32(w) for k, w in v.items()}), S.k32(r)))
    t = "\n".join("(push)(assert (not %s))(check-sat)(pop)" % e for e in q)
    out = subprocess.run([S.Z3, "-in"], input=t, capture_output=True, text=True).stdout.split()
    bad += out.count("sat") + (len(out) != 600)
    print("evaluator against z3:", out.count("unsat"), "of", len(out), "agree")
sys.exit(bad != 0)
