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


def c2count_converter_tests():
    # tools/c2count.py counts: three of MSVC-2012-Decomp's functions, each with its counts (tests/data/c2count: a plan
    # of these functions, one count file), the listing of a `countsmap FUNC` + `speed FUNC off` compile that is
    # byte-exact with the original, and that compile's countslog lines (counter rows, countscode, countsjump). The
    # converter reads the original's code from the x64 toolchain's c2.dll.
    tc = os.path.join(HERE, "work", "toolchain", "c2-17.00.61030-x64", "VC", "Bin", "c2.dll")
    if not os.path.isfile(tc):
        skip("c2count counts", "no work/toolchain/c2-17.00.61030-x64 (tools/c2build.py setup --c2 17.00)")
        return
    d = os.path.join(HERE, "tests", "data", "c2count")
    def conv(va, mode):
        fn = open(os.path.join(d, va + ".asm")).readline().split()[0]
        r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2count.py"), "counts", "--plan",
                     os.path.join(d, "plan"), os.path.join(d, "counts", "all"), "--va", va, "--func", fn, "--asm",
                     os.path.join(d, va + ".asm"), "--log", os.path.join(d, va + ".log"), "--map", mode],
                    capture_output=True, text=True, cwd=HERE, env=dict(os.environ, C2_BUILD="17.00.61030-x64"))
        return next((ln.split(" ", 2)[2] for ln in r.stdout.splitlines() if ln.startswith("counts ")), None)
    # BtIsSunflower: two copies of one source line's test; the line method cannot tell them apart (it mapped none)
    check("c2count counts: by the counters' places, two copies of one line (BtIsSunflower)",
          conv("100425d0", "auto"), "entry=34 fill L2#1=30/4 L2#2=0/4")
    # ExternalQueryInterface: three counters on one line, a loop; the line method gave `fill` alone
    check("c2count counts: by the counters' places, a loop of three copies (ExternalQueryInterface)",
          conv("10119740", "auto"), "entry=68 fill L2#1=0/68 L2#2=0/68 L2#3=0/0")
    # IsPointerToPointerToVoid: c2 placed L4's target label right after another jcc too: the condition codes decide
    # the orientation, then the label (the label-after-the-jcc rule first gave L4=56/0)
    check("c2count counts: orientation by label and condition code (IsPointerToPointerToVoid)",
          conv("101a0e90", "auto"), "entry=97 fill L2=41/56 L4=0/56 L5=56/0 L7=56/0")
    # --map approx on the same build: the alignment finds every block, so the same line
    check("c2count counts: --map approx on a byte-exact build gives the exact line (ExternalQueryInterface)",
          conv("10119740", "approx"), "entry=68 fill L2#1=0/68 L2#2=0/68 L2#3=0/0")


def c2count_offline_tests():
    import c2count as C
    class Img:                                       # .text at 0x10010000, `code` {offset: bytes}, int3 elsewhere
        def __init__(self, code):
            self.b = bytearray(b"\xcc" * 0x200)
            for o, x in code.items():
                self.b[o:o + len(x)] = x
        def sec(self, va):
            return ".text" if 0 <= va - 0x10010000 < len(self.b) else None
        def read(self, va, n):
            return bytes(self.b[va - 0x10010000:][:n]).ljust(n, b"\0")
        def u32(self, va):
            return int.from_bytes(self.read(va, 4), "little")
    # cmp eax, 1 / ja c0 / jmp [eax*4 + T]; case 0 ends in a call that does not return, and T is right behind it: its
    # first entry (e1 00 01 10) reads as `loope`. The first descent stops there, the next one knows the table
    code = {0: b"\x83\xf8\x01\x0f\x87\xb7\0\0\0\xff\x24\x85\x35\0\x01\x10", 0x30: b"\xe8\0\x01\0\0\xe1\0\x01\x10\x30\0\x01\x10",
            0xc0: b"\xc3", 0xe1: b"\xc3"}
    f = C.Func(Img(code), 0x10010000, 0x100)
    check("c2count decode: a table behind a call that does not return",
          (sorted(b - 0x10010000 for b in f.blocks), [t[1] for t in f.tables.values()]),
          ([0, 9, 0x30, 0xc0, 0xe1], [[0x100100e1, 0x10010030]]))
    try:
        C.Func(Img({0: b"\x90\xe1\xfd\xc3"}), 0x10010000, 0x10)
        r = "decoded"
    except ValueError as e:
        r = str(e)
    check("c2count decode: a real loope is still refused, not cut off", "loope at 10010001 is not supported" in r, True)
    # countsjump's owner: an inlined helper's counter is not the function's (both number from 0)
    p = os.path.join(_tf.mkdtemp(prefix="c2count_"), "log")
    open(p, "w").write("# c2force countscode _f l1 2 2 2\n# c2force countsjump _f i0 cc 4 to 1 @5 sub 0 own _h ctx 33f078 c2\n"
                       "# c2force countsjump _f i1 cc 4 to 1 @5 sub 0 own _f ctx 32b290\n# c2force countsjump _f i2 cc 4 to 1 @3 sub 1\n")
    j = C.read_rows(p, "f")[2][2]
    check("c2count: a jump with an inlined helper's counter", [(j[i]["c"], j[i]["sub"], j[i]["own"]) for i in range(3)],
          [(None, None, "_h"), (5, 0, None), (3, 1, None)])


c2count_offline_tests()
c2count_tests()
c2count_converter_tests()
