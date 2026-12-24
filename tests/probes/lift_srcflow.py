# the lift writes the source's control flow in its first answer (docs/c2/lift2il.md "Source control flow"; tools/srcflow.py)
# tests/data/lift/lift_srcflow.cpp compiled, lifted from its own bytes; only the first text of each function is scored
_r = subprocess.run([sys.executable, "-c", """
import sys, json
sys.path.insert(0, 'tools')
import il2c_od, il2c_lift
unit, texts = il2c_lift.unit, []
def first(*a, **k):
    t, lf = unit(*a, **k)
    lf.alt_variants = None
    lf.goto_variants = [('first', t)] if getattr(lf, 'goto_variants', None) else []
    texts.append(t)
    return t, lf
il2c_lift.unit = first
got = il2c_od.selfcheck('tests/data/lift/lift_srcflow.cpp', '/O2 /MD /Gy /TP /arch:SSE /fp:fast /GS-')
print(json.dumps([got, texts]))
"""], capture_output=True, text=True, cwd=HERE, env=dict(os.environ, C2_BUILD="15.00"))
try:
    _got, _texts = json.loads(_r.stdout.strip().splitlines()[-1])
except Exception:
    _got, _texts = {"?": _r.stderr[-300:]}, []
_names = [k for k in sorted(_got) if k.startswith("?")]
check("source control flow: the first lift of each function matches", _got if not _texts else
      {k.split("@")[0][1:]: _got[k] for k in _names},
      {"sf_grow": "MATCH", "sf_return": "MATCH", "sf_return2": "MATCH", "sf_thread": "MATCH"})
_t = next((t for k, t in zip(_names, _texts) if k.startswith("?sf_thread@")), "")
check("source control flow: `if (x || a) ..; if (x || b) ..`, no comma expression",
      [bool(re.match(r"    if \([^,]* \|\| [^,]*\) \{$", l)) for l in _t.split("\n") if l.startswith("    if ")], [True, True])

sys.path.insert(0, os.path.join(HERE, "tools"))
import degoto as _dg, srcflow as _sf

# `cmp x, 1000; jg R; je A; dec x; cmp x, 2; ja D; jmp [x*4]; R: cmp x, 5000; je B`: one switch, the table's cases too
_il = ["I 1 OPCMP 0 0 | t9:9000 <- t1:1004 1000:1004", "I 1 OPBRANCH 0 0 |  <- s0:0 t9:9000 -> ; cc=g s0=L20",
       "L 2", "I 2 OPCMP 0 0 | t10:9000 <- t1:1004 1000:1004", "I 2 OPBRANCH 0 0 |  <- s0:0 t10:9000 -> ; cc=e s0=L30",
       "L 3", "I 3 sub 0 0 | t2:1004 <- t1:1004 1:1004",
       "I 3 OPCMP 0 0 | t11:9000 <- t2:1004 2:1004", "I 3 OPBRANCH 0 0 |  <- s0:0 t11:9000 -> ; cc=a s0=L99",
       "L 4", "I 4 OPSWITCH 0 0 |  <- t2:1004 ; sw=0:L31,1:L32,2:L33 def=L99",
       "L 20", "I 20 OPCMP 0 0 | t12:9000 <- t1:1004 5000:1004", "I 20 OPBRANCH 0 0 |  <- s0:0 t12:9000 -> ; cc=ne s0=L99"]
for _k in (34, 30, 31, 32, 33, 99):
    _il += ["L %d" % _k, "I %d OPRET 0 0 |  <- %d:1004" % (_k, _k)]
_o = _sf.trees(list(_il))
check("srcflow.trees: a jump table and compares of one value are one switch",
      ([sorted(l.split("sw=")[1].split()[0].split(",")) for l in _o if " OPSWITCH " in l], sum(" OPCMP " in l for l in _o)),
      ([["1000:L30", "1:L31", "2:L32", "3:L33", "5000:L34"]], 0))

# a jump back to a short return is that return written again; a jump past a test whose answer it knows stands before it
_v = _dg.variants("int f(int* p, int n)\n{\n    int r;\n    if (p[0] != (int)0) {\n        L1:;\n        r = (int)((int)(-1));\n"
                  "        return (int)(r);\n    }\n    g(n);\n    if (p[1] != (int)0) goto L1;\n    p[2] = n;\n    return (int)(n);\n}")
check("srcflow.back_return", (_v[0][0].startswith("src-"), _v[0][1].count("return (int)(r);")), (True, 2))
_v = _dg.variants("int f(int x, int n)\n{\n    if (x <= (int)0) goto L1;\n    n = (int)(x + x);\n    if (n == (int)0) goto L3;\n"
                  "    L2:;\n    x = h(n);\n    goto L4;\n    L1:;\n    n = (int)((int)1);\n    goto L2;\n    L3:;\n    x = (int)((int)0);\n"
                  "    L4:;\n    g(x);\n    return (int)(n);\n}")
check("srcflow.retest: no flag, one call", ("il2c_f" in _v[0][1], "while (0)" in _v[0][1], _v[0][1].count("h(n)")), (False, False, 1))
check("srcflow._implies: known answers only", [bool(_sf._implies(("x", "==", "", "1"), ("x", "!=", "", "0"))),
                                               _sf._implies(("x", ">", "", "3"), ("x", "==", "", "5"))], [True, None])
# a case that goes to one of the tests: that test stays for it (random trees run before and after found this)
_il = ["I 1 OPCMP 0 0 | t9:9000 <- t1:1004 39:1004", "I 1 OPBRANCH 0 0 |  <- s0:0 t9:9000 -> ; cc=ne s0=L3",
       "I 1 OPGOTO 0 0 |  <- s0:0 -> ; s0=L4", "L 3", "I 3 OPSWITCH 0 0 |  <- t1:1004 ; sw=0:L21,1:L20,2:L4 def=L4",
       "L 4", "I 4 OPSWITCH 0 0 |  <- t1:1004 ; sw=0:L25,1:L21,2:L24 def=L22"]
for _k in range(20, 27):
    _il += ["L %d" % _k, "I %d OPRET 0 0 |  <- %d:1004" % (_k, _k)]
_o = _sf.trees(list(_il))
check("srcflow.trees: a case that goes to a test keeps the test",
      [l.split("sw=")[1].split()[0] for l in _o if " OPSWITCH " in l], ["0:L21,1:L20,2:L4", "0:L25,1:L21,2:L24"])
# `if (a && (s, b)) x = 1; else x = 0;`: no wrapper loop
_v = _dg.variants("int f(int a, int b)\n{\n    int t1;\n    int t2;\n    if (a == b) {\n        t2 = (int)(h(a));\n        if (t2 > (int)5) {\n"
                  "            t1 = (int)((int)1);\n            goto L1;\n        }\n    }\n    t1 = (int)((int)0);\n    L1:;\n    g(t1);\n    return (int)(t1);\n}")
check("srcflow.and_else", ("while (0)" in _v[0][1], "if (a == b && (t2 = (int)(h(a)), t2 > (int)5)) {" in _v[0][1]), (False, True))
# arms that store and return the stored value: one store, one return
_t = _sf.one_store("int f(int a4)\n{\n    int t1;\n    int t2;\n    int t3;\n    int t4;\n    if ((int)*(int*)((char*)(a4)) == (int)0) {\n"
                   "        t1 = (int)((int)5);\n        if (a4 != (int)3) {\n            t2 = (int)(h(a4));\n"
                   "            *(int*)((char*)(a4)) = (int)(t2);\n            t3 = (int)(t2);\n            return (int)(t3);\n        }\n"
                   "        *(int*)((char*)(a4)) = (int)(t1);\n    }\n    t4 = (int)(*(int*)((char*)(a4)));\n    return (int)(t4);\n}")
check("srcflow.one_store", (_t.count("return"), _t.count("*(int*)((char*)(a4)) = "), "t1 = t2;" in _t) if _t else None, (1, 1, True))
# `while (n < k) ..; if (n == k) ..`, the loop turned round and the second test copied: one loop, one test
_v = _dg.variants("int f(int n, int k)\n{\n    if (n >= k) {\n        if (n != k) goto L9;\n        goto L2;\n    }\n    L1:;\n    n = (int)(h(n));\n"
                  "    if (n < k) goto L1;\n    if (n != k) goto L9;\n    L2:;\n    g(n);\n    L9:;\n    return (int)(n);\n}")
check("srcflow.same_test", (len(re.findall("n [=!]= k", _v[0][1])), _v[0][1].count("h(n)"), "while (0)" in _v[0][1]), (1, 1, False))

# rejoin.py: jumps sent past tests whose answer c2 knew, back to where the paths met
_v = _dg.variants("int f(int x)\n{\n    int r;\n    r = (int)(x >> 16);\n    if (r < (int)(-255)) {\n        r = (int)((int)(-255));\n    } else {\n"
                  "        if (r >= (int)0) goto L1;\n    }\n    g(r);\n    return (int)(r);\n    L1:;\n    h(r);\n    return (int)(r);\n}")
check("rejoin.hoist: `if (r < -255) r = -255; if (r < 0) ..`", "        r = (int)((int)(-255));\n    }\n    if (r < (int)0) {" in _v[0][1], True)
_v = _dg.variants("int f(int n)\n{\n    int t1;\n    int t2;\n    t1 = (int)(*(int*)((char*)(g_100)));\n    if (n < (int)5) {\n        t2 = (int)(t1);\n"
                  "        t1 = (int)(t1 + 4);\n        *(int*)((char*)(g_100)) = (int)(t1);\n        if (t2 == (int)0) goto L1;\n"
                  "        *(int*)((char*)(t2)) = (int)(n);\n    } else {\n        g(n);\n    }\n    t1 = (int)(*(int*)((char*)(g_100)));\n    L1:;\n"
                  "    h(t1);\n    return (int)(t1);\n}")
check("rejoin.rejoin: past a load of what was just stored, no wrapper", (_v[0][0].startswith("src-met-"), "while (0)" in _v[0][1]), (True, False))
import rejoin as _rj
def _st(*lines, own=()):
    s = _rj.State(set(own))
    for l in lines:
        s.assume(l[3:], True) if l.startswith("if ") else s.run(l)
    return s
check("rejoin.State: what is known and what is not", [
    _st("if x <= 0").test("x > 0"), _st("if x <= 0").test("(unsigned int)x > (unsigned int)0"),
    _st("n = 1;", "n = f();").test("n > 0"), _st("*(int*)(p) = 9;").test("*(int*)(p) == 9"),
    _st("*(int*)(p) = 9;", "f();").test("*(int*)(p) == 9"), _st("*(int*)(p) = 9;", "*(int*)(q) = 8;").test("*(int*)(p) == 9"),
    _st("v_l4 = 1;", "*(int*)(p) = 9;", own=["v_l4"]).test("v_l4 == 1"), _st("a[0] = 5;", "t = a[0];", "if t == 5", "a[0] = 6;").test("a[0] == 5"),
    _st("if (float)(x) > (float)(1.0f)").test("!((float)(x) <= (float)(1.0f))")], [False, None, None, True, None, None, None, None, None])
