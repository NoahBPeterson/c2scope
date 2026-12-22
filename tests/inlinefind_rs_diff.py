#!/usr/bin/env python3
"""The Rust engine of tools/inlinefind.py (tools/c2rs/crates/inlinefind) against the Python: the same expressions.
usage: inlinefind_rs_diff.py algebra [--seeds N] [--first N]     random constructor calls: judge.py's normal forms"""
import argparse, json, os, random, subprocess, sys, tempfile
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import judge as J
BIN = os.path.join(ROOT, "tools", "c2rs", "target", "release", "c2scope")
KS = (0, 1, 2, 3, 4, 5, 7, 8, 15, 16, 24, 31, 32, 0x7f, 0x80, 0xff, 0x100, 0x7fff, 0x8000, 0xffff, 0x10000, 0xff00, 0xffffff,
      0x7fffffff, 0x80000000, 0xfffffffe, 0xffffffff, 0xfffffff8, 0x12345678)
CCS = ("e", "ne", "l", "ge", "g", "le", "b", "ae", "a", "be", "s", "ns", "p", "np", "o", "no")


def program(r, n):
    """n random constructor calls; a call's operands are earlier results, the last ones preferred."""
    st = [["c", 0], ["c", 1], ["a", "init", "esp"], ["a", "init", "eax"], ["a", "init", "ecx"], ["a", "phi", "eax"], ["k", "0.5"]]
    e = lambda: r.randrange(len(st)) if r.random() < .4 else r.randrange(max(0, len(st) - 12), len(st))
    while len(st) < n:
        k, w = r.random(), r.choice((8, 8, 16))
        if k < .12:
            st.append(["c", r.choice(KS) if r.random() < .8 else r.getrandbits(32)])
        elif k < .16:
            st.append(r.choice((["a", "init", "e%sx" % r.choice("abcd")], ["slot", "init", 4 * r.randrange(-3, 6)], ["a", "ret", "x"],
                                ["a", "sym", "?f@@Y'\\\"A\u00e9"], ["k", "1.5"])))
        elif k < .24:
            st.append(["ld", r.choice((8, 16, 32, 32, 64)), e()])
        elif k < .36:
            st.append(["add", e(), e()])
        elif k < .40:
            st.append(["scale", e(), r.choice(KS)])
        elif k < .43:
            st.append(r.choice((["neg", e()], ["low", e(), r.randrange(1, 33)], ["narrow", e(), w])))
        elif k < .53:
            st.append(["cond", r.choice(CCS), e(), e()])
            if r.random() < .6:
                st.append(["op", "bool", [[len(st) - 1]]])
            elif r.random() < .5:
                st.append(["negate", len(st) - 1])
        elif k < .68:
            st.append(["op", r.choice(("zext", "sext", "trunc", "trunc")), [w, [e()]]])
        elif k < .74:
            st.append(["op", "merge", [w, r.choice(("lo", "lo", "lo", "hi")), [e()], [e()]]])
        elif k < .92:
            st.append(["op", r.choice(("and", "and", "or", "xor", "xor", "mul", "fadd", "fmul", "fsub")), [[e()] for _ in range(r.choice((2, 2, 2, 3)))]])
        else:
            st.append(["op", r.choice(("shl", "shr", "sar")), [[e()], [e()]]])
    return st


def python(steps):
    """The lines `c2scope inlinefind-dump algebra` prints, and the number of steps done (sizes are kept bounded)."""
    es, out = [], []
    size = lambda e: sum(size(x) for x in e if isinstance(x, tuple)) + 1
    for s in steps:
        k = s[0]
        x = lambda n: es[s[n]]
        e = (J.C(s[1]) if k == "c" else ("k", s[1]) if k == "k" else ("a", s[1], s[2]) if k == "a" else ("a", s[1], ("s", s[2])) if k == "slot"
             else ("ld", s[1], x(2)) if k == "ld" else J.add(x(1), x(2)) if k == "add" else J.scale(x(1), s[2]) if k == "scale"
             else J.neg(x(1)) if k == "neg" else J.low(x(1), s[2]) if k == "low" else J.narrow(x(1), s[2]) if k == "narrow"
             else J.canon_cond(s[1], x(2), x(3)) if k == "cond" else (J.negate(x(1)) if x(1)[0] == "cond" else x(1)) if k == "negate"
             else J.op(s[1], *(es[a[0]] if isinstance(a, list) else a for a in s[2])))
        if size(e) > 400:                                  # too large to go on with: the step becomes a constant
            s[:] = ["c", len(es)]
            e = J.C(len(es))
        p, q = J.shape(e), J.shape(es[-1] if es else e)
        try:
            o = (p > q) - (p < q)
        except TypeError:                                  # (no such pair of operands in real code)
            o = None
        out.append((json.dumps(e, separators=(",", ":")), repr(e), J.width(e), o))
        es.append(e)
    return out


def rust(*args):
    return subprocess.run([BIN, "inlinefind-dump"] + list(args), capture_output=True, text=True)


def algebra(first, seeds, n=400):
    """(expressions compared, [difference])"""
    done, bad = 0, []
    for seed in range(first, first + seeds):
        steps = program(random.Random(seed), n)
        want = python(steps)
        with tempfile.NamedTemporaryFile("w", suffix=".json") as f:
            json.dump(steps, f)
            f.flush()
            r = rust("algebra", f.name)
        got = [x.split("\t") for x in r.stdout.splitlines()]
        if len(got) != len(want):
            bad.append("seed %d: %d lines, not %d %s" % (seed, len(got), len(want), r.stderr[:300]))
            continue
        for k, (w, g) in enumerate(zip(want, got)):
            done += 1
            if (w[0], w[1], str(w[2])) != tuple(g[:3]) or w[3] is not None and str(w[3]) != g[3]:
                bad.append("seed %d step %d %s:\n  python %s\n  rust   %s" % (seed, k, steps[k], w, g))
                break
    return done, bad


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("what", choices=("algebra",))
    ap.add_argument("--seeds", type=int, default=50)
    ap.add_argument("--first", type=int, default=1)
    a = ap.parse_args()
    done, bad = algebra(a.first, a.seeds)
    print("%d expressions the same, %d programs differ" % (done, len(bad)))
    for b in bad[:5]:
        print(b[:3000])
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
