# tools/c2count.py (docs/c2/c2count.md): block / branch / table counts inside c2.dll 17.00.61030 (x86-hosted, x64 code).
# A plan of three c2 functions (dop2_Codegen and dop2_PreLowerGlobalOpts, each entered once per compiled function, and
# SchSelectInstrs), one counted compile of a C file with 5 functions next to a stock one: the object bytes are the same,
# dop2_Codegen's and dop2_PreLowerGlobalOpts's entry counts are 5, flow is conserved in every block, and taken +
# not-taken is the block's hits at every jcc.
import json as _json, subprocess as _sp, sys as _sys, tempfile as _tf


def c2count_tests():
    tc = os.path.join(HERE, "work", "toolchain", "c2-17.00.61030-x64", "VC", "Bin", "c2.dll")
    if not os.path.isfile(tc):
        skip("c2count", "no work/toolchain/c2-17.00.61030-x64 (tools/c2build.py setup --c2 17.00)")
        return
    env = dict(os.environ, C2_BUILD="17.00.61030-x64", C2TRACE_REMOTE="0")
    def run(*a):
        return _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2count.py")] + list(a), capture_output=True,
                       text=True, cwd=HERE, env=env)
    r = run("setup")
    check("c2count setup", (r.returncode, "counting compiler" in r.stdout), (0, True))
    k = _tf.mkdtemp(prefix="c2count_")
    src = os.path.join(k, "five.c")
    open(src, "w").write(
        "int sq(int x) { return x * x; }\n"
        "int sum(const int *a, int n) { int s = 0, i; for (i = 0; i < n; i++) s += a[i]; return s; }\n"
        "int pick(int k) { switch (k) { case 0: return 3; case 1: return 7; case 2: return 9; case 3: return 1;\n"
        "  case 4: return 8; case 5: return 2; default: return -1; } }\n"
        "int maxof(const int *a, int n) { int m = a[0], i; for (i = 1; i < n; i++) if (a[i] > m) m = a[i]; return m; }\n"
        "int fib(int n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); }\n")
    plan = os.path.join(k, "plan")
    r = run("plan", "100971a0:768+102a935b:234", "1004ef00:762+102a9a93:222", "100e5600:842", "--out", plan)
    check("c2count plan: three functions", (r.returncode, "3 functions" in r.stdout), (0, True))
    out = os.path.join(k, "out")
    r = run("run", "--plan", plan, "--out", out, "--verify", "--", "/O2", src)
    check("c2count run: counted object identical to the stock one", "output identical" in r.stdout, True)
    js = os.path.join(k, "r.json")
    r = run("report", "--plan", plan, out, "--check", "--json", js)
    check("c2count report: flow conserved", "flow conserved in every block" in r.stdout, True)
    d = _json.load(open(js)) if os.path.isfile(js) else {}
    def entries(va):
        f = next((v["all"] for v in d.values() if v["all"]["va"] == va), None)
        return next((b["hits"] for b in f["blocks"] if b["va"] == f["va"]), None) if f else None
    check("c2count: dop2_Codegen / dop2_PreLowerGlobalOpts once per function (5)",
          (entries(0x100971a0), entries(0x1004ef00)), (5, 5))
    f = next((v["all"] for v in d.values() if v["all"]["va"] == 0x100e5600), {"blocks": []})
    check("c2count: SchSelectInstrs ran, taken + not-taken = hits at every jcc",
          (f["blocks"][0]["hits"] > 0 if f["blocks"] else False,
           all(b["taken"] + b["not_taken"] == b["hits"] for b in f["blocks"] if "taken" in b)), (True, True))


c2count_tests()
