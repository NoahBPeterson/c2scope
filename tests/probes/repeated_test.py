# an ordered compare repeated behind another branch is dropped, unless the first one has its constant on the left
# (docs/c2/loadcse.md 10.1, found by the Mount & Blade project). Untraced compiles, one file.
import re as _re

REPEATED = """struct K { int a[20]; unsigned fl; int nm; }; extern K* tab; extern int legs; struct H { int item; int b; };
void use(int, int);
inline int nm(const H& h) { if (h.item >= 0) return tab[h.item].nm; return 7; }
inline int ne(const H& h) { if (h.item != 3) return tab[h.item].nm; return 7; }
void r_right(H* p) { H h = *p; if (h.item >= 0) { if (tab[h.item].fl & 1) legs = 1; use(nm(h), h.b); } }
void r_left(H* p) { H h = *p; if (0 <= h.item) { if (tab[h.item].fl & 1) legs = 1; use(nm(h), h.b); } }
void r_near(H* p) { H h = *p; if (0 <= h.item) { legs = 1; use(nm(h), h.b); } }
void r_ne(H* p) { H h = *p; if (3 != h.item) { if (tab[h.item].fl & 1) legs = 1; use(ne(h), h.b); } }
"""


def repeated_test_tests():
    with tempfile.TemporaryDirectory() as d:
        src = os.path.join(d, "repeated.cpp")
        with open(src, "w") as f:
            f.write(REPEATED)
        count = {}
        out = os.path.join(d, "r.asm")
        r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "msvc.py"), "/nologo", "/c", "/O2", "/TP", "/FAs", "/Fa" + out,
                            "/Fo" + os.path.join(d, "r.obj"), src], capture_output=True, text=True, cwd=HERE)
        if not os.path.isfile(out):
            check("repeated test: the file compiles", (r.stdout + r.stderr)[-300:], True)
            return
        with open(out, errors="replace") as f:
            asm = f.read()
    for f in ("r_right", "r_left", "r_near", "r_ne"):
        body = asm.split("?%s@@" % f + "YAXPAUH@@@Z PROC", 1)[1].split("ENDP", 1)[0]
        count[f] = len(_re.findall(r"^\s+j(?!mp)\w+\s", body, _re.M))
    check("repeated test: kept behind a branch when the first has its constant on the left; dropped otherwise, without a "
          "branch between, and for !=", count, dict(r_right=2, r_left=3, r_near=1, r_ne=2))


if RKEY.startswith("13.10") or RKEY in ("14.00", "15.00"):
    repeated_test_tests()
else:
    skip("repeated test", "measured on 13.10, 14.00 and 15.00 only")
