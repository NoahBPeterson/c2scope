# c2trace.py il --folded: the branches that exist when the block order is made and are folded before Lower
# (docs/c2/layout.md 3.3). One traced compile of two functions that differ in the value z is compared with.
import contextlib as _ctx
import io as _io

IL_FOLDED = """void h(int); int q(int);
void gone(int k) { int z = 0; switch (k) { case 1: do { h(40); } while (q(41)); break;
case 2: if (q(1)) { h(21); if (z) goto one; } else h(22); h(23); break; default: break; } return;
one: h(50); }
void kept(int k, int z) { switch (k) { case 1: do { h(40); } while (q(41)); break;
case 2: if (q(1)) { h(21); if (z) goto one; } else h(22); h(23); break; default: break; } return;
one: h(50); }
"""


def il_folded_tests():
    import c2il
    def run(src, func):
        o = _io.StringIO()
        with _ctx.redirect_stdout(o):
            c2il.main([src, "--func", func, "--folded", "--", "/O2", "/TP", "/c"])
        return o.getvalue()
    with tempfile.TemporaryDirectory() as d:
        src = os.path.join(d, "folded.cpp")
        with open(src, "w") as f:
            f.write(IL_FOLDED)
        gone, kept = run(src, "?gone@"), run(src, "?kept@")
    check("il --folded: `if (z) goto` with z = 0 is the one folded branch, and the lost path's call is named",
          (": 1 of " in gone.splitlines()[0], gone.count("gone: "), "h@@YAXH@Z" in gone.split("gone: ", 1)[-1]), (True, 1, True))
    check("il --folded: nothing with an unknown z", ": 0 of " in kept.splitlines()[0], True)


if RKEY.startswith("13.10") or RKEY in ("14.00", "15.00"):
    il_folded_tests()
else:
    skip("il --folded", "checked on 13.10, 14.00 and 15.00 only")
