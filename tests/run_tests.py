#!/usr/bin/env python3
"""Regression tests for the tracer, the reports and rasim. usage: uv run python tests/run_tests.py
[-j N] [--only PAT ..] [--changed [REF]] [--serial] [--list] [-v] (tests/suite.py: the units, run in parallel)

Each test compiles tests/data/*.cpp with the traced c2 (game flags /TP /MT /GS /EHsc /Gy /O2) and compares a
number the tools report with the value measured when the tools were validated. A failure means the setup is
wrong (another c2.dll, a wine problem) or a tool regressed.
"""
import io
import json, os, re, subprocess, sys, tempfile
os.environ["C2SCOPE_NO_UPDATE_CHECK"] = "1"         # its note on stderr would be in outputs the tests compare
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(HERE, "tests", "data", "eh_helpers.cpp")
FLAGS = ["--", "/TP", "/MT", "/GS", "/EHsc", "/Gy"]
VERBOSE = "-v" in sys.argv
results = []
sys.path.insert(0, os.path.join(HERE, "tools"))
import c2build as _c2b
# what a build cannot run (table key `lacks`: feature -> reason; 13.00.9044, the VC6 front end: docs/c2/port-1300.md);
# a test that needs one prints a skip line instead (not counted)
LACKS = dict((_c2b.get("lacks") or {}) if _c2b.table() is not None else {})
ARCH = _c2b.get("arch") if _c2b.table() is not None else None
X64 = ARCH == "x64"
X64_TESTS = re.compile(r"17|x64|ncol|alias_il")    # test functions that run on an x64 build (cl 17.00)
if ARCH == "ppc":                                   # the Xbox 360 cross c2 (port-x360.md): its own test group only
    X64_TESTS = re.compile(r"x360")
# a build whose register-allocator hooks are not ported (table `lacks` "regs", 13.00.9466: port-1300-9466.md) runs the
# test groups that need no regs / scratch / rasim trace, through the same filter (the x86 top-level checks need them)
REGLESS = "regs" in LACKS and ARCH is None
if REGLESS:     # the scheduler groups need only the sched hooks (and @Encode@4 for schedwant's listing offsets)
    X64_TESTS = re.compile(r"^(relocmask_tests|sched_verify_tests|schedwant_tests|schedwant_break_tests)$")
if __name__ == "__main__":     # _SUITE_MAIN: tests/suite.py runs the checks below, split into independent units
    _keep, _what = None, ""
    if ARCH in ("x64", "ppc") or REGLESS:    # the inline checks and the probes are x86 (Color, RegAssign, x87, 32-bit)
        def _keep(funcs, txt):
            if any(X64_TESTS.search(f) for f in funcs) and "if " not in txt[:3]:
                return True
            return ('get("arch") == "x64"' in txt and X64) or ('"symkeys" in (c2build.get("hooks")' in txt and REGLESS)
        _what = ", %s build: its own and the build-independent test functions" % (ARCH or "regs-less")
    sys.path.insert(0, os.path.join(HERE, "tests"))
    import suite
    sys.exit(suite.main(globals(), _keep, _what, X64))


def lacking(*feats):
    """The first of feats this build lacks (its reason), or None."""
    return next((LACKS[f] for f in feats if f in LACKS), None)


def skip(name, why):
    print("  %-58s skipped (%s)" % (name, why), flush=True)


def tool(*args):
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "c2trace.py")] + list(args),
                       capture_output=True, text=True, cwd=HERE)
    if VERBOSE:
        print(r.stdout[-3000:], r.stderr[-2000:])
    return r.stdout + r.stderr


def check(name, got, want):
    good = got == want
    results.append(good)
    print("  %-58s %s%s" % (name, "ok" if good else "FAIL", "" if good else "  (got %r, want %r)" % (got, want)), flush=True)


def globregs(out, func):
    m = re.search(r"^\?%s@@\S*\s+\((\d+) globregs" % func, out, re.M)
    return int(m.group(1)) if m else None


print("regression tests (each line is one traced compile or one rasim run)")
out = tool("regs", DATA, *FLAGS)
check("regs: EH function, plain helper: 6 values", globregs(out, "eA"), 6)
check("regs: EH function, reference-binding helper: 7 values", globregs(out, "eB"), 7)
check("regs: no EH frame, plain helper: 4 values", globregs(out, "nA"), 4)
check("regs: no EH frame, reference-binding helper: 4 values", globregs(out, "nB"), 4)

out = tool("scratch", DATA, "--func", "?eA@@", *FLAGS)
seq = " ".join(m.group(2) + ("" if m.group(1) == "ROT" else "*")
               for m in re.finditer(r"^\s+\d+\s+\S+\s+\S+\s+(ROT|pref|fit)\s+(\S+)", out, re.M))
check("scratch: eA picks (rotation order, * = copy hint/first fit)", seq, "ecx edx eax* ecx edx eax ecx")
out = tool("scratch", DATA, "--func", "?eB@@", *FLAGS)
seq = " ".join(m.group(2) + ("" if m.group(1) == "ROT" else "*")
               for m in re.finditer(r"^\s+\d+\s+\S+\s+\S+\s+(ROT|pref|fit)\s+(\S+)", out, re.M))
check("scratch: eB picks (the binding is pick-neutral)", seq, "ecx edx ecx edx eax ecx")

snap = os.path.join(tempfile.mkdtemp(), "eA.json")
tool("regs", DATA, "--func", "?eA@@", "--export", snap, *FLAGS)
rasim = os.path.join(HERE, "tools", "c2rs", "target", "release", "rasim") + (".exe" if os.name == "nt" else "")
r = subprocess.run([rasim, "check", snap], capture_output=True, text=True).stdout
m = re.search(r"(\d+) mismatches; colouring order: (\d+) of (\d+)", r)
check("rasim check: 0 mismatches", int(m.group(1)) if m else None, 0)
check("rasim check: whole colouring order predicted", (m.group(2) == m.group(3)) if m else None, True)
m = re.search(r"registers: (\d+) of (\d+) int colourings predicted from the simulated state .*; (\d+) state divergences", r)
check("rasim check: every register predicted (ChoosePhysReg model)", m.groups() if m else None, ("6", "6", "0"))
r = subprocess.run([rasim, "need", snap, "reg:k=esi"], capture_output=True, text=True).stdout
check("rasim need reg:k=esi: colouring k before h, or no h-k interference", (
    bool(re.search(r"^  before:k:h\s+gap 24\b", r, re.M)), bool(re.search(r"^  nointerf:h:k\s+no other register changes", r, re.M))),
    (True, True))

out = tool("il", DATA, "--func", "?eA@@", "--at", "@GrgIdentifyCandidates@4", "--count", "OPCALL", *FLAGS)
m = re.search(r"@GrgIdentifyCandidates@4\s+(\d+)", out)
check("il: 7 calls (3 use, take, InterlockedIncrement, D ctor and dtor)", int(m.group(1)) if m else None, 7)

ssnap = os.path.join(tempfile.mkdtemp(), "eA_scratch.json")
out = tool("scratch", DATA, "--func", "?eA@@", "--why", "--export", ssnap, *FLAGS)
# (12.00.8966: RegAssignSrcs 107384c2 clears _RegMap[reg] at every use of a coloured value, not only its last, so eax is
# not busy there: RegBuildGlobalConflict's set refuses it)
_eax = "eax conflict" if _c2b.name() == "12.00.8966" else "eax busy phys"
m = re.search(r"^\s+1\s+eax>edx\s+-\s+ROT\s+ecx\s+ecx,edx\s+\S+\s+\[%s\]" % _eax, out, re.M)
check("scratch --why: pick 1 skips eax (held by a coloured value), cursor -> edx", bool(m), True)
r = subprocess.run([rasim, "scratch", ssnap], capture_output=True, text=True).stdout
m = re.search(r"scratch: (\d+) of (\d+) integer picks predicted .*cursor right at (\d+) of \d+; (\d+) not modelled", r)
check("rasim scratch: every pick and cursor predicted from the pick rule", m.groups() if m else None, ("7", "7", "7", "0"))
r = subprocess.run([rasim, "scratch", ssnap, "drop:1"], capture_output=True, text=True).stdout
check("rasim scratch drop:1: only pick 2 moves (edx -> eax), then the rotation is back in step", (
    bool(re.search(r"^\s+2\s+\S+\s+edx -> eax\b", r, re.M)), bool(re.search(r"what-if: 1 of 7 integer picks change", r))), (True, True))

# scratch --phase (tracer.md): our picks against an "original" listing, per switch case, and the re-alignment scan.
# The original is a variant with one more temporary in case 3 (h[1] = g[2]); every case before it must agree, the
# first difference must come after it, and the scan's best single edit must sit in case 3 or the case after it.
PH = os.path.join(HERE, "tests", "data", "scratchphase.c")
phd = tempfile.mkdtemp()
phv = os.path.join(phd, "scratchphase_v.c")
open(phv, "w").write(open(PH).read().replace("case 3: g[a + 12] = p[b + 19] + h[2];", "case 3: g[a + 12] = p[b + 19] + h[2]; h[1] = g[2];"))
tool("scratch", phv, "--func", "big", "--keep", os.path.join(phd, "v"), *FLAGS)
out = tool("scratch", PH, "--func", "big", "--keep", os.path.join(phd, "s"), "--phase", os.path.join(phd, "s", "scratchphase.asm"),
           "--asm-func", "big", "--no-scan", *FLAGS)
m = re.search(r"^# (\d+) groups with readable picks: (\d+) exact, (\d+) differ", out, re.M)
check("scratch --phase against our own listing: every case exact", (m.group(2) == m.group(1), int(m.group(1)) >= 30) if m else None, (True, True))
out = tool("scratch", PH, "--func", "big", "--phase", os.path.join(phd, "v", "scratchphase_v.asm"), "--asm-func", "big", "--top", "3", *FLAGS)
rows = re.findall(r"^case\[(\d+)\]\s+(exact|DIFF)", out, re.M)
first = next((int(c) for c, st in rows if st == "DIFF"), None)
check("scratch --phase: cases 0-3 agree, the first difference comes after case 3",
      (all(st == "exact" for c, st in rows if int(c) <= 3), first is not None and first > 3), (True, True))
m = re.search(r"^edit (?:ins|drop):\d+ group case\[(\d+)\] \S+\s+net \+(\d+)", out, re.M)
check("scratch --phase scan: the best single pick edit is at case 3 / the first differing case and re-aligns cases",
      (m is not None and int(m.group(1)) in (3, first), m is not None and int(m.group(2)) >= 1), (True, True))

# scheduler, FP/XMM classes and LTCG: the same checks on every c2 build (C2_BUILD), docs/c2/port-1310.md section 10
def script(name, *args):
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", name)] + list(args), capture_output=True, text=True, cwd=HERE)
    if VERBOSE:
        print(r.stdout[-3000:], r.stderr[-2000:])
    return r.stdout + r.stderr


def sched_verify_tests():
    out = script("c2sched.py", DATA, "--func", "?nA@@", "--verify", *FLAGS)
    got = tuple(m.group(1) == m.group(2) for m in re.finditer(r"^rule \d.*: (\d+) of (\d+) (?:nodes|picks) match", out, re.M))
    check("sched --verify: height, static priority and selection rules all match", got[-3:] if len(got) >= 3 else got,
          (True, True, True))


sched_verify_tests()


def sched_model_tests():
    """c2sched --verify's state machine (docs/c2/sched.md 7): every pick and every cycle's end of each region, on the
    sources that once had a miss: a node made ready within the cycle and two imuls in one cycle (bdiff, splitnum,
    icount), a successor added or taken off after the priorities (loadcse), a split lea edge (realize2), a broken edge
    that ties its producer to the branch (x87stack), rdtsc's cost (schedtsc; the 15.00 table)."""
    from concurrent.futures import ThreadPoolExecutor
    names = ["bdiff.c", "splitnum.c", "icount.cpp", "loadcse.cpp", "realize2.cpp", "x87stack.cpp", "schedtsc.c"]

    def one(n):
        return script("c2sched.py", os.path.join(HERE, "tests", "data", n), "--func", "", "--verify", "-v", "--",
                      "/nologo", "/O2", "/TP" if n.endswith("cpp") else "/TC")
    with ThreadPoolExecutor(4) as ex:
        for n, out in zip(names, ex.map(one, names)):
            got = re.findall(r"^(rule [56] |rule 7 with|        \(cycles).*: (\d+) of (\d+)", out, re.M)
            if not got and re.search(r"error C\d+|not supported", out):
                skip("sched --verify %s" % n, "this compiler does not take the source")
                continue
            check("sched --verify %s: heights, priorities, picks and cycle ends all as traced" % n,
                  (len(got) >= 3, [g for g in got if g[1] != g[2]]), (True, []))


sched_model_tests()

FP = os.path.join(HERE, "tests", "data", "fpclasses.c")
if lacking("sse2"):
    skip("regs --all-classes: XMM and x87 values (fpclasses.c)", lacking("sse2"))
else:
    out = tool("regs", FP, "--all-classes", "--", "/arch:SSE2")
    fx, _, hx = out.partition("\n_h ")
    check("regs --all-classes: XMM values coloured in class 6 (4 pops)", len(re.findall(r"\bxmm\d\s.*\[class 6\]", fx)), 4)
    check("regs --all-classes: x87 values reported (Color's x87 class, FPColor on 13.10)", len(re.findall(r"\[x87", hx)) >= 5, True)

if lacking("ltcg"):
    skip('ltcg: Color in link.exe, kill sets, custom convention, regmap (7 checks)', lacking("ltcg"))
else:
    out = script("c2ltcg.py", "regs", os.path.join(HERE, "tests", "data", "ltcg_a.c"), "--with", os.path.join(HERE, "tests", "data", "ltcg_b.c"))
    m = re.search(r"^_helper\s+\((\d+) globregs", out, re.M)
    check("ltcg: Color traced inside link.exe (/GL + /LTCG), helper has 7 values", int(m.group(1)) if m else None, 7)

    # LTCG rules (docs/c2/ltcg.md): kill sets and the custom convention, in a two-object probe; listing from the image
    KA, KB = (os.path.join(HERE, "tests", "data", f) for f in ("ltcg_kill_a.c", "ltcg_kill_b.c"))
    kdir = tempfile.mkdtemp()
    out = script("c2ltcg.py", "asm", KA, "--with", KB, "--out", kdir)


    def lproc(name):
        m = re.search(r"^%s\tPROC NEAR\n(.*?)^%s\tENDP" % (re.escape(name), re.escape(name)), out, re.M | re.S)
        rows = [re.sub(r"\t; .*$", "", l).split("\t") for l in m.group(1).splitlines()] if m else []
        return [(r[-2].strip() + " " + r[-1].strip()).strip() for r in rows if len(r) >= 4]


    check("ltcg asm: k_eax, reached only from /GL code, takes its argument in eax (custom convention)",
          lproc("_k_eax")[:1], ["lea eax, [eax + eax*4]"])
    check("ltcg asm: k_std, exported, keeps the standard convention (argument on the stack)",
          lproc("_k_std")[:1], ["mov eax, dword ptr [esp + 4]"])
    check("ltcg kill set: a stays in edx across k_eax / k_std (they write only eax), in esi across k_ext",
          tuple(any(l == "mov dword ptr [ecx + 8], %s" % r for l in lproc(f)) for f, r in
                (("_c_eax", "edx"), ("_c_std", "edx"), ("_c_ext", "esi"))), (True, True, True))
    out = script("c2ltcg.py", "regs", KA, "--with", KB, "--func", "_c_")
    cands = {}
    for blk in out.split("\n\n"):
        m = re.search(r"^\s+\d+\s+a\s+param\s+(?:-?\d+\s+){4}\S+\s+(.*)$", blk, re.M)
        n = re.search(r"^(_c_\w+)\s+\(", blk, re.M)
        if m and n:
            cands[n.group(1)] = m.group(1)
    check("ltcg regs: edx is a candidate for a in c_eax (kill set {eax}), not in c_ext (no body: all killed)",
          ("edx:" in cands.get("_c_eax", ""), "edx:" in cands.get("_c_ext", "x edx:")), (True, False))
    out = script("c2ltcg.py", "regmap", KA, "--with", KB, "--func", "_c_std", "--asm-vs", os.path.join(kdir, "_c_std.s"),
                 "--asm-func", "_c_std")
    m = re.search(r"# (\d+) variables checked, (\d+) agree", out)
    check("ltcg regmap: the image listing aligns with our own build's disassembly (all variables agree)",
          bool(m) and m.group(1) == m.group(2) and int(m.group(1)) >= 3, True)

# combined what-ifs (tracer.md "Combined what-ifs"): a source-level edit carried through priority, order and register
r = subprocess.run([rasim, "check", snap], capture_output=True, text=True).stdout
check("rasim check: the order recomputed from the priorities is the traced one (edits can be simulated)",
      "edits: the colouring order recomputed from the priorities is the traced one" in r, True)
r = subprocess.run([rasim, "need", snap, "reg:k=esi"], capture_output=True, text=True).stdout
check("rasim need reg:k=esi: no single source edit; the pair search finds three more references to k",
      bool(re.search(r"^  ref:k:1  \+  ref:k:1:4\s+also moves: h esi->edi", r, re.M)), True)
wantf = os.path.join(os.path.dirname(snap), "want.txt")
open(wantf, "w").write("k=esi\n")
r = subprocess.run([rasim, "want", snap, wantf], capture_output=True, text=True).stdout
check("rasim want (targets from a file): the same answer",
      bool(re.search(r"^  ref:k:1  \+  ref:k:1:4\s+also moves: h esi->edi", r, re.M)), True)
r = subprocess.run([rasim, "regs", snap, "ref:k:1:6"], capture_output=True, text=True).stdout
pred = dict(re.findall(r"^\s+\d+\s+(\S+)\s+(e[a-ds][xip])\s+(?:e[a-ds][xip]|-)\s", r, re.M))
var = os.path.join(os.path.dirname(snap), "eh_var.cpp")
open(var, "w").write(open(DATA).read().replace("void eA(H* h, int k) { BODY(incA) }",
                                               "void eA(H* h, int k) { use(k, k, k); BODY(incA) }"))
out = tool("regs", var, "--func", "?eA@@", *FLAGS)
rrows = re.findall(r"^\s+\d+\s+(\S+)\s+\S+\s+-?\d+\s+-?\d+\s+\d+\s+\d+\s+(e[a-ds][xip])\s", out, re.M)
real = dict(rrows)
# two globregs of one temp (13.00.9044: t162 twice) are one dict key; rasim names them t162@p2 / t162@p4
samerows = sorted((re.sub(r"@p\d+$", "", k), v) for k, v in pred.items()) == sorted(rrows)
check("combined what-if vs a real compile: ref:k:1:6 gives the 6 registers of eA with use(k, k, k) added (k esi, h edi)",
      (pred == real or samerows, pred.get("k"), pred.get("h"), len(rrows)), (True, "esi", "edi", 6))
# need/want's fast path (differences from the unedited run, Model::run_diff; single source edits from Uni::quick;
# tracer.md "Speed of `need reg:`") prints exactly what the reference path prints (RASIM_REF=1: a full state copy and
# run per candidate). RASIM_QCHECK=1 also checks every quick edit against the overlay path (it aborts on a difference).
same = []
for args in (["need", snap, "reg:k=esi"], ["need", snap, "reg:k=esi", "reg:h=edi", "--depth", "3"],
             ["want", snap, wantf], ["need", snap, "reg:k=esi", "pref:h:edi"]):
    a = subprocess.run([rasim] + args, capture_output=True, text=True)
    b = subprocess.run([rasim] + args, capture_output=True, text=True, env=dict(os.environ, RASIM_REF="1"))
    c = subprocess.run([rasim] + args, capture_output=True, text=True, env=dict(os.environ, RASIM_QCHECK="1"))
    same.append((a.stdout == b.stdout == c.stdout, a.returncode == b.returncode == c.returncode == 0, len(a.stdout) > 100))
check("rasim need/want: the fast path's output is the reference path's (4 searches on eA, quick edits self-checked)",
      same, [(True, True, True)] * 4)

# spill / defer / split decisions predicted (regalloc.md 3.6, tracer.md "rasim check --predict"), on every c2 build
# (13.10 and 15.00: the decision hooks of their build tables, port-1310.md section 15, port-1500.md section 12)
sys.path.insert(0, os.path.join(HERE, "tools"))
import c2build
BUILD = c2build.name()
if "decisions" in json.load(open(snap)):
    r = subprocess.run([rasim, "check", snap], capture_output=True, text=True).stdout
    m = re.search(r"^decisions: (\d+) of (\d+) predicted .*; (\d+) state differences", r, re.M)
    check("rasim check: fourth line, every decision of eA predicted", m.groups() if m else None, ("24", "24", "0"))
    psrc = os.path.join(os.path.dirname(snap), "predict_f3.c")
    open(psrc, "w").write("""extern unsigned char g[4096]; extern int gi[4096]; int h(int, int);
int f3(unsigned char *p, int n, int k) { unsigned char a=p[0],b=p[1],c=p[2],d=p[3]; int x=p[4],y=p[5],z=p[6],w=p[7],i,j;
  for(i=0;i<n;i++){ for(j=0;j<k;j++){ a+=g[i+j]; b^=(unsigned char)(x>>j); c+=(unsigned char)h(y,z); d^=c; x+=a*b; y^=d; z+=w/(j+1); w+=z<<(j&3);} gi[i]=x+y; } return a+b+c+d+x+y+z+w; }
""")
    psnap = os.path.join(os.path.dirname(snap), "predict_f3.json")
    tool("regs", psrc, "--func", "_f3", "--export", psnap)
    r = subprocess.run([rasim, "check", psnap, "--predict"], capture_output=True, text=True).stdout
    m = re.search(r"^\s+all\s+\d+\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)", r, re.M)
    check("rasim check --predict: 9 rounds of byte-register code: list head, branch, spill/defer, register, no-reg sets, "
          "cut sets, split rounds, SpillObvious", m.groups() if m else None,
          ("34/34", "34/34", "24/24", "10/10", "2/2", "3/3", "5/5", "46/46") if BUILD == "13.00.9044" else
          # every column n/n: rasim's decision is the traced one each time (12.00 makes other candidates, so n differs)
          ("39/39", "39/39", "28/28", "11/11", "1/1", "4/4", "5/5", "53/53") if BUILD == "12.00.8966" else
          ("34/34", "34/34", "24/24", "10/10", "4/4", "4/4", "8/8", "44/44" if c2build.v13(BUILD) else "45/45"))
    m = re.search(r"state: (\d+) places", r)
    check("rasim check --predict: the model's records never differ from c2's", m.group(1) if m else None, "0")
    m = re.search(r"record numbers .*?: (\d+) of (\d+) records .*\n.*ascending number: (\S+); enterloads at one place in "
                  r"ascending piece number: (\S+)", r)
    check("rasim check --predict: every piece's record number (LIFO free list), parent order, reload order (f3)",
          m.groups() if m else None, ("26", "26", "1/1", "2/2") if BUILD == "13.00.9044" else
          ("31", "31", "1/1", "2/2") if BUILD == "12.00.8966" else ("28", "28", "3/3", "4/4"))
    # the reload order after a loop follows the record numbers, which a dead mention of y moves (regalloc.md 3.6.9)
    SN = os.path.join(HERE, "tests", "data", "splitnum.c")
    order = {}
    for fn_ in ("_f4", "_f6"):
        ns = os.path.join(os.path.dirname(snap), "sn%s.json" % fn_)
        tool("regs", SN, "--func", fn_, "--export", ns)
        dec = json.load(open(ns)).get("decisions", [])
        name = {d["num"]: d.get("name") for d in dec if d["t"] == "so" and d["npass"] == 1}
        parent = {d["gr"]: d["pnum"] for d in dec if d["t"] == "piece"}
        order[fn_] = "".join(name.get(parent.get(d["gr"]), "") for d in dec if d["t"] == "reload" and
                             name.get(parent.get(d["gr"])) in ("x", "y"))
        r = subprocess.run([rasim, "check", ns, "--predict"], capture_output=True, text=True).stdout
        m = re.search(r"record numbers .*?: (\d+) of (\d+) records .*\n.*enterloads at one place in ascending piece "
                      r"number: (\S+)", r)
        order[fn_ + "rasim"] = m.groups() if m else None
    check("splitnum.c: reloads after the loop x, y (f4) and y, x (f6); rasim predicts both",
          (order["_f4"], order["_f6"], order["_f4rasim"], order["_f6rasim"]),
          ("xy", "yx", ("9", "9", "1/1"), ("9", "9", "1/1")))
    # split pieces modelled from the round's IL (regalloc.md 3.6.11, tracer.md "rasim pieces"): f4's two rounds
    if lacking("pieces"):
        skip("rasim pieces (f4) and --chain / --predict --pieces", lacking("pieces"))
    else:
        ps = os.path.join(os.path.dirname(snap), "pieces_f4.json")
        out = tool("regs", SN, "--func", "_f4", "--pieces", "--export", ps)
        r = subprocess.run([rasim, "pieces", ps], capture_output=True, text=True).stdout
        m = re.search(r"piece sequence (\S+); blocks walked (\S+); per-block terms (\S+); .*pieces exact (\S+)", r)
        check("rasim pieces (f4): records, blocks, terms of every piece, from the round's IL",
              m.groups() if m else None, ("2/2", "2/2", "8/9", "8/9") if BUILD.startswith("13.10") else
              ("2/2", "2/2", "7/9", "7/9") if BUILD == "13.00.9466" else ("2/2", "2/2", "9/9", "9/9"))
        # (13.10, VC7.0: the misses are the two-address dst accept rule of CmdCanDirectSubstitute, regalloc.md 3.6.11
        # item 9, not read to the end; on VC7.0 it hits piece f as well as 14)
        r = subprocess.run([rasim, "pieces", ps, "--chain"], capture_output=True, text=True).stdout
        m2 = re.search(r"piece sequence (\S+); .*pieces exact (\S+)", r)
        r = subprocess.run([rasim, "check", ps, "--predict", "--pieces"], capture_output=True, text=True).stdout
        m3 = re.search(r"pieces: (\d+) of the (\d+) records", r)
        check("rasim pieces --chain and check --predict --pieces (f4): the same from the first round, 8 of 8 records",
              (m2.groups() if m2 else None, m3.groups() if m3 else None),
              (("2/2", "8/9" if BUILD.startswith("13.10") else "6/9" if BUILD == "13.00.9466" else "9/9"), ("8", "8")))

# immediate candidates (docs/c2/immcand.md) and the --func forms (tracer.md)
IMM = os.path.join(HERE, "tests", "data", "immcand.c")
out = tool("regs", IMM, "--func", "k1", "--block", "1")
if lacking("regs_imm"):
    skip("regs: an immediate candidate shows its constant", lacking("regs_imm"))
else:
    check("regs: an immediate candidate shows its constant", len(re.findall(r"imm0 .*= -1 \(const, 1 bytes\)", out)) >= 2, True)
m1 = re.search(r"^\s+\d+\s+x\s+\S+\s+(-?\d+)", out, re.M)
out = tool("regs", IMM, "--func", "k2", "--block", "1")
m2 = re.search(r"^\s+\d+\s+x\s+\S+\s+(-?\d+)", out, re.M)
check("immcand: char -1 shares the pushed -1's candidate (x 24), unsigned char 255 does not (x 16)",
      (m1 and m1.group(1), m2 and m2.group(1), "imm0" in out), ("24", "16", False))
out = tool("regs", DATA, "--func", "::eA", *FLAGS)
check("--func ::name selects the C++ global function", globregs(out, "eA"), 6)

# tie order, every register class in regmap, and rasim's default pass (regalloc.md 3.4, tracer.md `regmap`, `rasim`)
TIE = os.path.join(HERE, "tests", "data", "tieorder.c")
ties = []
for extra in ([], ["--", "/arch:SSE2"]):
    rows = re.findall(r"^\s+\d+\s+\S+\s+\S+\s+(-?\d+)\s+-?\d+\s+\d+\s+(\d+)\s.*\[(int|x87|class 6)", tool("regs", TIE, "--all-classes", *extra), re.M)
    ties += [int(a[1]) > int(b[1]) for a, b in zip(rows, rows[1:]) if a[0] == b[0] and a[2] == b[2]]
check("regs: equal priorities pop the larger def first in the int, x87 and XMM classes (tieorder.c)",
      (all(ties), len(ties) >= 10), (True, True))

kd = tempfile.mkdtemp()
if not lacking("sse2"):
    tool("regs", FP, "--keep", kd, "--", "/arch:SSE2")
got = {}


def orig_from_listing(asm, func, path):
    """Our own code as the "original": capstone of the listing's code bytes in orig.s's 'VA mnemonic operands' form
    (what an image's disassembly gives; the listing's own text has MASM's operand order)."""
    import tsweep
    lst = tsweep.listing_instrs(asm, func)
    open(path, "w").write("".join("%08x %s %s\n" % (o, d[0], d[1]) for o, d in zip(lst.addrs, lst.decoded)))
    return path


if lacking("sse2"):
    skip("regmap: XMM rows (f) and x87 stack-position rows (h)", lacking("sse2"))
else:
    for fn_ in ("_f", "_h"):
        orig = orig_from_listing(os.path.join(kd, "fpclasses.asm"), fn_, os.path.join(kd, fn_ + ".s"))   # every row agrees
        out = tool("regmap", FP, "--func", fn_, "--asm-vs", orig, "--asm-func", fn_, "--all", "--", "/arch:SSE2")
        m = re.search(r"^# by class: (.*)$", out, re.M)
        got[fn_] = dict((c, (int(a), int(b))) for c, a, b in re.findall(r"(\w+) (\d+) of (\d+)", m.group(1))) if m else {}
    xm, st = got["_f"].get("xmm", (0, -1)), got["_h"].get("x87", (0, -1))
    check("regmap: XMM rows (f) and x87 stack-position rows (h), all agreeing with the same code",
          (xm[0] == xm[1] and xm[1] >= 4, st[0] == st[1] and st[1] >= 4), (True, True))


def testorder_tests():
    """`test al, bl` in the listing is `test bl, al` in capstone (84 c3): regmap compares capstone of our bytes with
    orig.s, so our own code as the original gives no WANTS and no swap (it gave a false WANTS pair and a swap)."""
    import tsweep
    src, d = os.path.join(HERE, "tests", "data", "testorder.c"), tempfile.mkdtemp()
    tool("scratch", src, "--func", "both", "--keep", d)
    asm = os.path.join(d, "testorder.asm")
    orig = orig_from_listing(asm, "_both", os.path.join(d, "both.s"))
    txt = list(tsweep.listing_instrs(asm, "_both"))
    out = tool("regmap", src, "--func", "both", "--asm-vs", orig, "--asm-func", "_both")
    check("regmap: listing `test r8, r8` vs capstone order: no false WANTS / swap (testorder.c)",
          (("test", "al, bl") in txt, "WANTS" in out, "swap:" in out,
           bool(re.search(r"^# (\d+) variables checked, \1 agree", out, re.M))),
          (True, False, False, True))
    check("tsweep regdiff / canon_listing: the listing's test and xchg operand order is capstone's",
          (tsweep.regdiff(tsweep.listing_instrs(asm, "_both"), tsweep.orig_instrs(orig)),
           tsweep.canon_listing("test", "al, bl"), tsweep.canon_listing("xchg", "ecx, DWORD PTR _g"),
           tsweep.canon_listing("test", "eax, 5"), tsweep.canon_listing("fcomip", "ST(1)")),
          (0, ("test", "bl, al"), ("xchg", "DWORD PTR _g, ecx"), ("test", "eax, 5"), ("fcompi", "ST(1)")))


testorder_tests()

if lacking("sse2"):
    skip("rasim need 's>t' / 's>n' in the XMM pass (fpclasses.c)", lacking("sse2"))
else:
    fsnap = os.path.join(kd, "f.json")
    tool("regs", FP, "--func", "_f", "--export", fsnap, "--", "/arch:SSE2")
    r = subprocess.run([rasim, "need", fsnap, "s>t"], capture_output=True, text=True)
    check("rasim need 's>t' without --pass answers in the XMM pass the two are costed in",
          ("(XMM class) chosen" in r.stdout, bool(re.search(r"^s \(\d+, def \d+\) before t \(", r.stdout, re.M))), (True, True))
    r = subprocess.run([rasim, "need", fsnap, "s>n"], capture_output=True, text=True)
    check("rasim need 's>n' (XMM against int) says the classes differ instead of answering",
          "different register classes" in r.stdout + r.stderr, True)

# symbol keys (docs/c2/symkeys.md, tools/symkeys.py), on every c2 build: the assignment rules, the exact replay of the
# allocator and a what-if prediction checked against a real compile
def symkeys(*args):
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "symkeys.py")] + list(args),
                       capture_output=True, text=True, cwd=HERE)
    if VERBOSE:
        print(r.stdout[-3000:], r.stderr[-2000:])
    return r.stdout + r.stderr


def symkeys_tests():
    SK = os.path.join(HERE, "tests", "data", "symkeys.cpp")
    out = symkeys("keys", SK, "--brief", *FLAGS)
    row = dict((m.group(1), m.group(2)) for m in re.finditer(r"^\?(k\w+)@\S*\s+(.*?)\s+\[", out, re.M))
    check("symkeys: parameters in reverse, locals by first reference (q declared first)",
          " ".join(row.get("kparams", "").split()[1:6]), "_c:1 _b:2 _a:3 _r:4 _q:5")
    check("symkeys: an unused local takes no key, an initialised dead one does",
          " ".join(row.get("kdead", "").split()[1:5]), "_b:1 _a:2 _d:3 _r:4")
    check("symkeys: inlinee this/params take keys 4-6 (freed), its local 7",
          [w for w in row.get("kthis", "").split() if w.startswith("_r@")], ["_r@S::meth#1:7"])
    check("symkeys: the 2nd expansion reuses the freed parameter keys, its local is next",
          [w for w in row.get("kinl", "").split() if w.startswith("_t@")], ["_t@dot#1:8", "_t@dot#2:9"])
    ka = dict(w.split("@")[0].split(":")[0:1] + [w.rsplit(":", 1)[1]] for w in row.get("kargs", "").split() if w.startswith("_t"))
    check("symkeys: call arguments are inlined right to left (dB's local before dA's)",
          int(ka.get("_tB", 99)) < int(ka.get("_tA", 0)), True)
    out = symkeys("keys", SK, *FLAGS)
    rep = re.findall(r"replay: (\d+)/(\d+) keys reproduced", out)
    # (13.00.9044, 12.00.8966: VC6's front end emits no body for the unreferenced inline functions, so 6 functions, not 10)
    check("symkeys: the allocator replay reproduces every traced key (all functions)",
          (len(rep) >= (6 if BUILD in ("13.00.9044", "12.00.8966") else 8), all(a == b for a, b in rep)), (True, True))
    out = symkeys("sites", SK, "--func", "kx87", "--pass", "2", *FLAGS)
    check("symkeys sites: [p+0] (p key 3: hash 0x6000+d) is loaded before s (key 1)",
          bool(re.search(r"1st .*h60[0-9a-f]{2}\n\s+2nd .*_s \(?key 1", out)), True)
    skd = tempfile.mkdtemp()
    var = os.path.join(skd, "symkeys_v.cpp")
    open(var, "w").write(open(SK).read().replace("float d = 0; float r = a * b;", "float d = 0; float e = 1; float r = a * b;")
                         .replace("{ float t = a.x * b.x; return", "{ float e = 2; float t = a.x * b.x; return"))
    for src, js in ((SK, "a.json"), (var, "b.json")):
        symkeys("export", src, "--func", "k", "--out", os.path.join(skd, js), *FLAGS)
    out = symkeys("compare", "--from", os.path.join(skd, "a.json"), "--func", "kdead", "add:frame@_r:1",
                  "--vs", os.path.join(skd, "b.json"))
    m = re.search(r"keys: (\d+) symbols in both; predicted = traced for (\d+)", out)
    check("symkeys compare: a dead local before r predicted exactly (add:frame@_r:1)", m and m.group(1) == m.group(2), True)
    out = symkeys("compare", "--from", os.path.join(skd, "a.json"), "--func", "kinl", "add:frame@_t@dot#1:1",
                  "add:frame@_t@dot#2:1", "--vs", os.path.join(skd, "b.json"))
    m = re.search(r"keys: (\d+) symbols in both; predicted = traced for (\d+)", out)
    check("symkeys compare: a dead local in an inline helper (one per expansion) predicted exactly",
          bool(m) and m.group(1) == m.group(2) and int(m.group(1)) >= 6, True)


def symkeys_export_tests():
    """symkeys on a big unit (Mount & Blade 0x44eb00, agent_logic.cpp: `export` ran into a 900 s timeout with no
    output): progress lines on stderr; only the --func functions are parsed (the same Func as from a full parse);
    --trim traces the unit without the definitions --func does not reach, the same export but for raw pointers."""
    SK = os.path.join(HERE, "tests", "data", "symkeys.cpp")
    d = tempfile.mkdtemp(prefix="skx_")
    outs = {}
    for tag, extra in (("all", ["--func", ""]), ("one", ["--func", "kinl"]), ("trim", ["--func", "kinl", "--trim"])):
        outs[tag] = symkeys("export", SK, "--out", os.path.join(d, tag + ".json"), *(extra + FLAGS))

    def norm(fs, name=None):
        out = []
        for f in fs:
            if name and name not in f["name"]:
                continue
            ren = {}         # 13.10 / VC7.0 number front-end temps across the file: trimming renumbers $T<n>
            tn = lambda v: ren.setdefault(v, "$T#%d" % len(ren)) if re.fullmatch(r"\$T\d+", str(v)) else v
            f = dict(f, syms=[{k: (tn(v) if k == "name" else v) for k, v in s.items() if k not in ("ptr", "ssr")}
                              for s in f["syms"]],
                     events=[e[:3] if e[0] == "free" else e for e in f["events"]])
            out.append(f)
        return out
    js = {t: json.load(open(os.path.join(d, t + ".json"))) for t in outs}
    check("symkeys export: progress on stderr (tracing, parsed); --func parses only its functions, the same as from a "
          "full parse; --trim (7 of 9 definitions removed here) gives the same export but for symbol pointers and temp numbers",
          (bool(re.search(r"^symkeys: \[\d+ s\] tracing symkeys\.cpp", outs["one"], re.M)),
           bool(re.search(r"^symkeys: \[\d+ s\] parsed 1 function \(those matching --func", outs["one"], re.M)),
           len(js["all"]) > 3, norm(js["all"], "kinl") == norm(js["one"]),
           bool(re.search(r"tracing symkeys\.cpp \(trimmed: \d+ of \d+ file-scope definitions removed\)", outs["trim"])),
           norm(js["trim"]) == norm(js["one"])),
          (True, True, True, True, True, True))
    # the DLL's own filter (`begin` / `named` / `bfunc`): the log of --func's trace holds that function alone
    code = ("import sys, json; sys.path.insert(0, 'tools'); import c2trace, symkeys as S\n"
            "sys.argv = ['x']; src, out = %r, {}\n"
            "roles = [r for r in S.HOOKS if r not in S.IMM_ROLES]; S.ROLE.update(enumerate(roles))\n"
            "for tag, bf in (('all', None), ('one', S.byfunc('kinl', roles)), ('none', S.byfunc('no_such_fn', roles))):\n"
            "    img, hk, rc, o, log = c2trace.run_trace(src, [S.HOOKS[r] for r in roles], %r, quiet=True, func=False, byfunc=bf)\n"
            "    fs, cur = [], []\n"
            "    for ln in log.splitlines():\n"                    # one list per function: its lines after its SymInit
            "        if ln[:2] == 'E ' and ln.split()[3] == str(roles.index('init')): cur = []; fs.append(cur)\n"
            "        elif ln[:2] in ('E ', 'X '): cur.append(ln)\n"
            "    opt = lambda f: next((x for x in f if x[:2] == 'E ' and x.split()[3] == str(roles.index('opt'))), '')\n"
            "    ev = [ln.split('|')[0].split()[3] for ln in log.splitlines() if ln[:2] == 'E ']\n"
            "    out[tag] = dict(named=[f.name for f in S.parse(log, hk, img) if f.name], events=len(ev),\n"
            "                    marker='\\n# byfunc 1\\n' in log, other=[ln[8:] for ln in log.splitlines() if ln.startswith('# other ')],\n"
            "                    lines=[ln for f in fs if 'kinl' in opt(f) for ln in f])\n"
            "print(json.dumps(out))\n" % (SK, FLAGS[1:]))
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, cwd=HERE,
                       env=dict(os.environ, C2TRACE_REMOTE="0"))
    o = json.loads(r.stdout.splitlines()[-1]) if r.returncode == 0 else {}
    names = o["all"]["named"] if o else []
    kinl = [n for n in names if "kinl" in n]
    check("symkeys: --func's trace logs that function alone from its SymInit on, every other one as `# other NAME`; with no "
          "match, none",
          o and (o["all"]["marker"], o["one"]["marker"], o["one"]["named"] == kinl and len(kinl) == 1,
                 sorted(o["one"]["other"]) == sorted(n for n in names if n not in kinl), o["none"]["named"],
                 sorted(o["none"]["other"]) == sorted(names), o["one"]["events"] < o["all"]["events"] / 2),
          (False, True, True, True, [], True, True))
    if "17.00" not in BUILD:         # (17.00 compiles on several threads: other line numbers and pointers each run)
        seq = lambda ls: [ln.split()[:4] for ln in ls]
        check("symkeys: its lines there are the full log's lines, sequence numbers included",
              o and (len(o["all"]["lines"]) > 50, seq(o["one"]["lines"]) == seq(o["all"]["lines"])), (True, True))
    out = symkeys("keys", SK, "--func", "no_such_fn", *FLAGS)
    check("symkeys: --func that matches nothing still lists the functions compiled",
          "no function matching no_such_fn" in out and all(n in out for n in names), True)
    begins = _c2b.table() is None or bool(_c2b.get("reader_name"))       # (a table without it never asks for `begin`)
    # (a compile client of the test's own stands for a c2trace.dll that knows `begin`, and one that does not)
    with tempfile.TemporaryDirectory() as d:
        client = os.path.join(d, "client.py")
        with open(client, "w") as f:
            f.write("import os\nopen(os.environ['MB_RC_TRACE_LOG'], 'w').write('# fename 1\\n# fpdump 1\\n# gdump 1\\n'\n"
                    "    '# c2trace base 1 hooks 2\\n' + os.environ['SAYS'] + '# end seq 0\\n')\n")
        code = ("import sys; sys.path.insert(0, 'tools'); import c2trace as c\n"
                "for by in (None, ('f', 0, 1), ('f', 0, 1)):\n"
                "    r = c.run_trace('tests/data/eh_helpers.cpp', ['@Lower@4', '@Encode@4'], ['/TP'], quiet=True, func=False, byfunc=by)\n"
                "    print(r[2], '# c2trace base' in r[4])\n    sys.stderr.write('|')\n")
        got = []
        for says in ("# byfunc 1\n", ""):
            r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, cwd=HERE,
                               env=dict(os.environ, C2TRACE_REMOTE=client, SAYS=says, CCACHE="0"))
            got.append((r.stdout.split(), ["reinstall it" in t for t in r.stderr.split("|")]))
    check("c2trace: a c2trace.dll without `begin` is named once on stderr (its full log is read as before)", got,
          [(["0", "True"] * 3, [False] * 4), (["0", "True"] * 3, [False, begins, False, False])])


def symkeys_more_tests():
    """n-ary sorts, optimiser temporaries, whatif --batch, levers --site (symkeys.md sections 3, 5, 7)."""
    NA = os.path.join(HERE, "tests", "data", "symkeys_nary.cpp")
    skd = tempfile.mkdtemp()
    var = os.path.join(skd, "symkeys_nary_v.cpp")
    open(var, "w").write(open(NA).read().replace("int a = f1(); int b = f2(); int c = f3();", "int c = f3(); int a = f1(); int b = f2();"))
    ja, jb = os.path.join(skd, "a.json"), os.path.join(skd, "b.json")
    symkeys("export", NA, "--func", "k", "--out", ja, *FLAGS)
    symkeys("export", var, "--func", "k", "--out", jb, *FLAGS)
    out = symkeys("sites", "--from", ja, "--func", "kn4", "--pass", "2")
    check("symkeys sites: a + b + c + d is one sort of four operands (a, b, c, d by key)",
          re.findall(r"(?:1st|2nd|3rd|4th) (_\w)", out), ["_a", "_b", "_c", "_d"])
    out = symkeys("compare", "--from", ja, "--func", "kcall3", "swap:_c,_a", "--vs", jb)
    m = re.search(r"(\d+) really changed order, (\d+) of them predicted", out)
    check("symkeys compare: c referenced first reorders the 3-operand add, predicted (swap:_c,_a)",
          m.groups() if m else None, ("1", "1"))
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "symkeys.py"), "whatif", "--from", ja, "--func", "kcall3",
                        "--batch", "-", "--compact"], input="swap:_c,_a\n# comment\nadd:frame@_a:1\n", capture_output=True, text=True)
    check("symkeys whatif --batch: one answer per edit set from one load (the swap flips the 3-operand add)",
          re.findall(r"^set \d+: .*?(\d+) orders flip", r.stdout, re.M), ["1", "0"])
    out = symkeys("keys", "--from", ja, "--func", "kcse", "--phase", "opt", "--all")
    names = re.findall(r"^\s+\d+ \w+\s+\d+\s+(\$o\d+)\b.*\(optimiser", out, re.M)
    check("symkeys keys --phase opt: optimiser temporaries listed by their `$o<n>` names", len(names) >= 3, True)
    hs = re.findall(r"^\s+(\d+) hash\s+\d+\s+(\$o\d+)\b", out, re.M)
    out2 = symkeys("whatif", "--from", ja, "--func", "kcse", "add:hash@%s:2" % (hs[0][1] if hs else "?"), "--show", r"\$o")
    m = re.search(r"^\s+%s\s+(\d+) ->\s+(\d+)" % re.escape(hs[0][1]) if hs else "^$x", out2, re.M)
    check("symkeys whatif add:hash@$o..: two more value-numbering temps move that one by 2",
          (int(m.group(2)) - int(m.group(1))) if m else None, 2)
    out = symkeys("levers", "--from", ja, "--func", "kcse", "--var", names[0] if names else "?", "--above", "0")
    check("symkeys levers --var on an optimiser temporary", "want key > 0" in out, True)
    out = symkeys("levers", "--from", ja, "--func", "kcall3", "--site", "*:_b>_c", "--site", "*:_a>_c", "--top", "3")
    check("symkeys levers --site: edit sets giving two wanted orders of the n-ary add at once",
          bool(re.search(r"^2/2 sites\s+0 other flips", out, re.M)), True)
    if BUILD.startswith("13.10"):
        # what a global costs in keys on 13.10 (M&B measurements): extra glob / frame allocations against g0
        out = symkeys("keys", os.path.join(HERE, "tests", "data", "symkeys_glob.cpp"), "--brief", *FLAGS)
        cnt = {}
        for m in re.finditer(r"^\?(g\w+)@\S*\s+.*\[(.*)\]\s*$", out, re.M):
            d = dict((k, int(v)) for k, v in re.findall(r"(\w+) (\d+)", m.group(2)))
            cnt[m.group(1)] = (d.get("glob", 0), d.get("frame", 0))
        b = cnt.get("g0", (0, 0))
        got = {k: (v[0] - b[0], v[1] - b[1]) for k, v in cnt.items() if k != "g0"}
        check("symkeys 13.10: global keys (glob, frame) per construct, against a function without globals",
              [got.get(k) for k in ("gbase", "gref", "gfield0", "gfield4", "gfield44", "gcall", "garr", "garrc", "gvoid", "gint")],
              [(1, 1), (1, 1), (2, 0), (3, 0), (3, 0), (2, 0), (2, 0), (3, 0), (1, 0), (1, 0)])


def symkeys_levers_tests():
    """Papercuts of the M&B wave S1 (13.10): levers says up front what keys cannot do, key selectors for repeated
    names, a label for unnamed subtrees, where an optimiser temp comes from, inline-level edits, and the SU
    catalogue of sulever (symkeys.md sections 3 and 5)."""
    skd = tempfile.mkdtemp()
    NA = os.path.join(HERE, "tests", "data", "symkeys_nary.cpp")
    LV = os.path.join(HERE, "tests", "data", "symkeys_lev.cpp")
    ja, jl = os.path.join(skd, "a.json"), os.path.join(skd, "l.json")
    symkeys("export", NA, "--func", "k", "--out", ja, *FLAGS)
    symkeys("export", LV, "--func", "k", "--out", jl, *FLAGS)
    out = symkeys("sites", "--from", ja, "--func", "kcse", "--pass", "2")
    check("symkeys sites: an unnamed subtree prints as `(?hXXXX ..)`, its subtree hash",
          bool(re.search(r"1st \(\?h([0-9a-f]{4}) \.\.\)\s+SU1 n3 h\1\b", out)), True)
    check("symkeys sites: an optimiser temporary says which c2 step made it and for which line",
          bool(re.search(r"^\s+\^ \$o\d+: made by \w+ at line \d+", out + symkeys("sites", "--from", jl, "--func", "kv", "--pass", "2"), re.M)), True)
    out = symkeys("levers", "--from", ja, "--func", "kcse", "--site", "*:_a>(?h", "--top", "3")
    check("symkeys levers --site: an order decided by SU is said up front (no keys can give it), no key search",
          ("cannot be given by symbol keys" in out and "decided by SU" in out and "no key search" in out
           and "0 edit sets" not in out), True)
    # key selectors: two field views of dir share the name `_dir+4`
    out = symkeys("keys", "--from", jl, "--func", "kv")
    ks = [int(m.group(1)) for m in re.finditer(r"^\s+(\d+) frame\s+\d+\s+_dir\+4\s", out, re.M)]
    if not c2build.v13(BUILD):
        ks = []          # 14.00 / 15.00 name the two views `_dir+4.b0` / `_dir+4.f4`: no shared name
    check("symkeys keys: a struct local has two field views with one name (_dir+4; 13.10)", len(ks) >= 2 or not c2build.v13(BUILD), True)
    if len(ks) >= 2:
        out = symkeys("whatif", "--from", jl, "--func", "kv", "add:frame@_dir+4@%d:1" % ks[1])
        rows = re.findall(r"^\s+_dir\+4\s+(\d+) ->\s+(\d+)", out, re.M)
        check("symkeys whatif: NAME@KEY edits the second field view (the first keeps its key)",
              (str(ks[0]) not in [a for a, _ in rows], (str(ks[1]), str(ks[1] + 1)) in rows), (True, True))
        out = symkeys("sites", "--from", jl, "--func", "kv", "--pass", "2")
        sel = re.search(r"\(?_d2\+\d+ \(?key (\d+)", out)
        out = symkeys("levers", "--from", jl, "--func", "kv", "--site", "*:#%s>#%d" % (sel.group(1) if sel else "0", ks[1]), "--depth", "1")
        check("symkeys levers --site: #KEY selects an operand by the key of its symbol",
              bool(sel) and bool(re.search(r"line \d+ OP\w+: \S+ \(key %s\) before \S+ \(key %d\)" % (sel.group(1), ks[1]), out)), True)
    # an edit in an inline helper's body is made in every expansion
    out = symkeys("keys", "--from", jl, "--func", "kh")
    k2 = re.search(r"^\s+(\d+) frame\s+\d+\s+_s\s+sq2#2\b", out, re.M)
    out = symkeys("levers", "--from", jl, "--func", "kh", "--var", "_s@sq2#2", "--above", k2.group(1) if k2 else "0", "--classes", "frame", "--top", "40")
    hits = re.findall(r"^(add:frame@\S+)$", out, re.M)
    check("symkeys levers: an edit inside the helper's body is one edit at all three expansions (level: inline x3)",
          (any(h.count("|") == 2 for h in hits), "level: inline x3" in out, not any("|" not in h and "@_s@sq2" in h for h in hits)), (True, True, True))
    out = symkeys("levers", "--from", jl, "--func", "kh", "--var", "_s@sq2#2", "--above", k2.group(1) if k2 else "0", "--classes", "frame", "--top", "40", "--per-expansion")
    check("symkeys levers --per-expansion keeps the one-expansion edits (no source construct gives them)",
          any("|" not in h and "@_s@sq2#2" in h for h in re.findall(r"^(add:frame@\S+)$", out, re.M)), True)
    # sulever catalogue: weights of the spellings of one operand
    fam = os.path.join(skd, "fam.json")
    symkeys("export", os.path.join(HERE, "tests", "data", "sulever_fam.cpp"), "--out", fam, "--", "/TP", "/O2")
    out = symkeys("sites", "--from", fam, "--pass", "2")
    w = {}
    for blk in out.split("#### ")[1:]:
        m = re.match(r"\?(\w+)@@", blk)
        if m:
            w[m.group(1)] = [re.sub(r"\s+", " ", re.sub(r"key \d+|\$o\d+", "K", re.sub(r"^K +\d+ ", "", ln))).strip()
                             for ln in blk.splitlines()[2:] if ln.strip() and "^" not in ln]   # K: the sort ordinal
    bad = [k for k in ("n02", "n03", "n06", "n07", "n08", "n09", "n10", "n13", "n16", "n19") if w.get(k) != w.get("n00")]
    bad += [k for k in w if k[0] == "p" and w[k] != w.get("p00")]
    bad += [k for k in ("q01", "q02", "q03", "q04") if w.get(k) != w.get("q00")] + [k for k in ("q06", "q07") if w.get(k) != w.get("q05")]
    bad += [k for k in ("m01", "m02", "m03") if w.get(k) != w.get("m00")] + [k for k in ("m05",) if w.get(k) != w.get("m04")]
    check("sulever catalogue: identity / local-copy / access spellings leave every sort weight alone (%d functions)" % len(w),
          (len(w) >= 36, bad), (True, []))
    def su(k):          # the 1st operand of the function's OPADD (the narrow variable's side)
        m = re.search(r"OPADD 1st .*?SU(\d) n\d", " ".join(w.get(k, [])))
        return m.group(1) if m else None
    check("sulever catalogue: the view-mask and the wide mask make the narrow variable's sort SU1; spelled plainly SU0",
          (su("n04"), su("n05"), su("n00")), ("1", "1", "0"))


def fpcolor_tests():
    """13.10: FPColor (x87 values outside Color's class loop), docs/c2/port-1310.md section 12."""
    out = tool("regs", FP, "--func", "_h", "--all-classes", "--why", "*", "--", "/arch:SSE2")
    sums = re.findall(r"^  why \S+ \(pop \d+\): prio (-?\d+) = (-?\d+)(.*)$", out, re.M)
    check("FPColor: --why terms of every x87 row of h add up to its prio",
          (len(sums), all(a == b and not c for a, b, c in sums)), (5, True))
    check("FPColor: float uses cost 0, defs 2, loads -1 (h: x, y, z worthless; u, v kept at 2)",
          re.findall(r"^\s+\d+\s+(\w)\s+\w+\s+(-?\d+)\s+-?\d+\s+\d+\s+\d+\s+(x87 stack|spill \(worthless\))", out, re.M),
          [("x", "-1", "spill (worthless)"), ("y", "-1", "spill (worthless)"), ("z", "-1", "spill (worthless)"),
           ("u", "2", "x87 stack"), ("v", "2", "x87 stack")])
    fd = tempfile.mkdtemp()
    snaps = {}
    for f in ("tf_blk", "tf_xblk"):
        snaps[f] = os.path.join(fd, f + ".json")
        out = tool("regs", TIE, "--func", f, "--all-classes", "--why", "c", "--export", snaps[f])
        if f == "tf_blk":
            check("FPColor: tf_blk's c is not colourable because b ends below it (the reason is traced)",
                  "not colourable: coloured web b ends at src +2 while c is on the x87 stack" in out, True)
    r = subprocess.run([rasim, "check", snaps["tf_blk"]], capture_output=True, text=True)
    m = re.search(r"x87 \(FPColor.*: (\d+) costing passes, (\d+) webs; terms (\d+) \((\d+) mismatches.*priorities (\d+) "
                  r"of (\d+), pops (\d+) of (\d+) in model order, worthless drops (\d+) of (\d+)", r.stdout)
    check("rasim check: FPColor terms, priorities, pops and drops of tf_blk (2 passes, a split)",
          m.groups() if m else None, ("2", "5", "11", "0", "5", "5", "3", "3", "2", "2"))
    r = subprocess.run([rasim, "need", snaps["tf_xblk"], "c>a"], capture_output=True, text=True)
    check("rasim need 'c>a' on x87 webs: the tie on prio 5 is lost on defOrd; single edits close it",
          (bool(re.search(r"^c \(5, def 8, web \d+\) before a \(5, def 11, web \d+\): slack -1  \(VIOLATED\)", r.stdout, re.M)),
           "ref:c:2:1" in r.stdout), (True, True))


def symkeys_hash_tests():
    """The optimiser's value-numbering temps (hash class, symkeys.md section 8): numbered in HshBuildTable's walk
    (one per distinct value), then the assignment tail, then later passes; keys come in blocks of 32 of their own
    class (key mod 32 = rank), freed keys go to the temp list; parentheses and casts as code-neutral levers."""
    HS = os.path.join(HERE, "tests", "data", "symkeys_hash.cpp")
    out = symkeys("keys", HS, "--phase", "opt", "--all", *FLAGS)
    cnt, hs, tm, cur = {}, {}, {}, None
    for ln in out.splitlines():
        m = re.match(r"^#### \?(\w+)@@", ln)
        if m:
            cur = m.group(1)
            cnt[cur], hs[cur], tm[cur] = {}, [], set()
            continue
        m = re.match(r"^\s*(\d+) (hash|tmp)\s+\d+\s+\$o(\d+)\s", ln)
        if m and cur:
            if m.group(2) == "hash":
                hs[cur].append((int(m.group(3)), int(m.group(1))))
                ph = re.search(r"/(walk|assign|later)\b", ln)
                ph = ph.group(1) if ph else None
                cnt[cur][ph] = cnt[cur].get(ph, 0) + 1
            else:
                tm[cur].add(int(m.group(1)))
    b = cnt.get("hb", {})
    d = {k: tuple(c.get(x, 0) - b.get(x, 0) for x in ("walk", "assign", "later")) for k, c in cnt.items()}
    check("symkeys hash: per construct (walk, assignment tail, later) against hb",
          [d.get(k) for k in ("hparen1", "hparen3", "hnoparen", "hleaf", "hcast", "hflag", "hdbl")],
          [(1, 0, 0), (3, 0, 0), (-2, 0, 0), (1 if BUILD.startswith(("13.00", "12.00")) else 0, 0, 0), (1, 0, 0),
           (1, 2, 0 if BUILD.startswith("12.00") else 1),
           (3, 0, 0) if BUILD.startswith(("13.10", "13.00", "12.00")) else (1, 0, 0)])   # 9044 / 9466: the VC6 / VC7.0 front
    check("symkeys hash: walk / assign / later counts of hb",                                # end parenthesises a load
          tuple(b.get(x, 0) for x in ("walk", "assign", "later")),
          # (12.00: fewer passes after the assignment tail number values again; every key of hb is replayed, so none is
          # missed: `keys --func hb` prints 305/305)
          (50, 4, 2) if BUILD.startswith("12.00") else (51, 4, 6) if BUILD.startswith(("13.10", "13.00")) else (65, 4, 6))
    ranks = [sorted(v) for v in hs.values() if v]
    check("symkeys hash: key mod 32 = rank among the function's hash temps (own blocks of 32, no reuse in class)",
          (len(ranks) >= 8, all(key % 32 == i % 32 for r in ranks for i, (_, key) in enumerate(r))), (True, True))
    check("symkeys hash: freed hash keys are handed out again as temporaries (temp free list)",
          all(len(tm[k] & {key for _, key in hs[k]}) > 0 for k in hs if hs[k]), True)
    dialp = os.path.join(HERE, "work", "port1300", "dial9044.cpp")
    if BUILD == "13.00.9044" and not os.path.exists(dialp):
        skip("symkeys 9044 --imm: address immediates freed in bucket order", "work/port1300/dial9044.cpp is not here")
    elif BUILD == "13.00.9044":
        # the immediate table (symkeys.md "cl 13.00.9044"): unused address immediates are freed bucket by bucket
        # (c1 symbol number & 63) and their web numbers handed out again last-freed first, so 19 typedefs in front
        # (gv3's number 301 + 19 = 320 wraps to bucket 0) swap the numbers of the tied pieces of 0 and 32
        dial = open(dialp).read()
        got = {}
        for n in (0, 19):
            p = os.path.join(tempfile.mkdtemp(), "dial.cpp")
            open(p, "w").write("".join("typedef int d%d;\n" % i for i in range(n)) + dial)
            out = symkeys("keys", p, "--func", "r2", "--imm", "--", "/TP")
            fr = re.findall(r"^&\S+\s+(\d+)\s+(\d+)\s+\d+\s+(\d+) freed", out, re.M)
            m = re.search(r"^# freed in bucket order \(webs\): ([\d ]+);", out, re.M)
            pc = dict(re.findall(r"^   piece of (\S+)\s+web\s+(\d+)", out, re.M))
            got[n] = ([w for _, _, w in sorted(fr, key=lambda x: int(x[1]))] == (m.group(1).split() if m else None),
                      int(pc.get("0", 0)) > int(pc.get("32", 0)))
        check("symkeys 9044 --imm: address immediates freed in bucket order; 19 typedefs swap the tied pieces' numbers",
              (got[0], got[19]), ((True, True), (True, False)))


def fpcheck_tests():
    """13.10: FPCheckColorability, FPInitialRegPressure and FPUpdateRegisterPressure predicted from the x87 view
    (c2trace.dll's '&' dump), docs/c2/x87.md section 11.1; tests/data/fpcheck.c has one function per rule."""
    FC = os.path.join(HERE, "tests", "data", "fpcheck.c")
    fd = tempfile.mkdtemp()
    tool("regs", FC, "--all-classes", "--export", os.path.join(fd, "%s.json"))
    got, fired = {}, {}
    for f in ("k_call", "k_end", "k_ext", "k_join", "k_depth"):
        o = subprocess.run([rasim, "check", os.path.join(fd, "_%s.json" % f), "--predict"], capture_output=True,
                           text=True).stdout
        m = re.search(r"predicted from the x87 view: (\d+) of (\d+) answers, sub-test calls (\d+) of (\d+), split points "
                      r"(\d+) of (\d+)", o)
        n = re.search(r"FPInitialRegPressure (\d+) of (\d+) \((\d+) non-empty\), FPUpdateRegisterPressure \(after a "
                      r"colouring\) (\d+) of (\d+) \((\d+) non-empty\)", o)
        got[f] = (m.groups() if m else None, n.groups() if n else None)
        w = re.search(r"sub-tests that returned 1 \(trace\): (.*)", o)
        fired[f] = w.group(1) if w else ""
    check("FPCheckColorability predicted from the view: every answer, sub-test call and split point (fpcheck.c)",
          [(f, a[0] == a[1] and a[2] == a[3] and a[4] == a[5] and a[1] != "0") if a else (f, None)
           for f, (a, _) in got.items() if f != "k_call"], [(f, True) for f in got if f != "k_call"])
    check("the split sets: FPInitialRegPressure (k_call: x at g(), its pieces never popped) and "
          "FPUpdateRegisterPressure (k_depth) predicted",
          [(got[f][1][0] == got[f][1][1], got[f][1][2], got[f][1][3] == got[f][1][4], got[f][1][5]) if got[f][1] else None
           for f in ("k_call", "k_depth")], [(True, "1", True, "0"), (True, "0", True, "1")])
    check("the rule each probe makes fire (traced): end, ext (CanExtendLifetime), join (SplitAtMismatchedFlowJoinPoints)",
          [("end" in fired["k_end"]), ("ext" in fired["k_ext"]), ("join" in fired["k_join"])], [True, True, True])
    r = subprocess.run([rasim, "need", os.path.join(fd, "_k_end.json"), "stack:c"], capture_output=True, text=True)
    check("rasim need stack:c (k_end): b ends below c; popped before b, c would stay on the stack (+2 priority)",
          (bool(re.search(r"blocker: b \(web \d+\) ends at src \+2 while c is on the stack above it", r.stdout)),
           "c would be colourable; it needs +2 priority" in r.stdout), (True, True))


def x87stack_tests():
    """14.00 / 15.00: the x87 stack after Color, docs/c2/x87.md section 12: which calls keep x87 values
    (LoAddCallScratchRegs + MscRecordInterProcRegInfo), the GFx -> ST(i) mapper (X87MapGFxToSTx), and `need stack:V`,
    predicted by rasim x87stack.rs from the snapshot key x87 (tools/c2x87.py) and checked against the trace."""
    XS = os.path.join(HERE, "tests", "data", "x87stack.cpp")
    fd = tempfile.mkdtemp()
    tool("regs", XS, "--export", os.path.join(fd, "%s.json"), *FLAGS)
    tot, keep = [0] * 8, {}
    for fn_ in sorted(os.listdir(fd)):
        o = subprocess.run([rasim, "check", os.path.join(fd, fn_), "--predict", "-v"], capture_output=True, text=True).stdout
        m = re.search(r"x87 stack .*?calls (\d+) of (\d+).*?blocks (\d+) of (\d+).*?\((\d+) of (\d+) x87.*?airlocks (\d+) of (\d+)", o)
        if m:
            tot = [a + int(b) for a, b in zip(tot, m.groups())]
        for c in re.findall(r"^  call \?(\w+)@\S*: (x87 values stay|kills GF0..GF7)", o, re.M):
            keep[c[0]] = c[1] == "x87 values stay"
    check("x87 stack: every call's kill set, block and airlock of x87stack.cpp predicted (model = trace)",
          (tot[0] == tot[1] > 0, tot[2] == tot[3] > 0, tot[4] == tot[5] > 100, tot[6] == tot[7] > 0), (True,) * 4)
    check("x87 kept across a call: x87-free same-unit bodies (no push; one push returning float) only",
          [keep.get(k) for k in ("ext", "geti", "getf", "getf2", "voidfp", "gin")], [False, True, True, False, False, False])
    o = subprocess.run([rasim, "check", os.path.join(fd, "_f_join@@YAMPBMHH@Z.json"), "--predict", "-v"],
                       capture_output=True, text=True).stdout
    check("x87 stack: f_join's uninitialised-on-one-path s gets fldz on that edge (airlock), predicted",
          "fldz" in o and "airlocks 2 of 2" in o, True)
    js = json.load(open(os.path.join(fd, "_r_float@@YAMMMM@Z.json")))["x87"]["gf"]
    jd = json.load(open(os.path.join(fd, "_r_double@@YAMMMM@Z.json")))["x87"]["gf"]
    check("rounding: a float variable is written to its home and reloaded (_s <- GF; GF <- _s), a double is not",
          (any(re.search(r"_fmov \d+ \d+ \| _s:5004 <- GF", x) for x in js), any(re.search(r"<- _s:5004", x) for x in js),
           any(" _s:" in x for x in jd)), (True, True, False))
    r = subprocess.run([rasim, "need", os.path.join(fd, "_z_tie@@YAXPAUV@@PBU1@ABUT@@H@Z.json"), "stack:__real@00000000"],
                       capture_output=True, text=True)
    check("rasim need stack:0.0 (z_tie): split when local19 took the last slot; one more reference closes the tie",
          (bool(re.search(r"pass 1: split before its pop", r.stdout)), "blocker: local19" in r.stdout,
           "ref:_real@00000000" in r.stdout), (True, True, True))


if c2build.v13(BUILD):            # FPColor (13.10, and VC7.0's 13.00.9466)
    fpcolor_tests()
    fpcheck_tests()
elif lacking("x87view"):
    skip("x87 stack after Color (x87stack.cpp: kill sets, airlocks, rounding, need stack:)", lacking("x87view"))
else:
    x87stack_tests()

if c2build.table() is None or "symkeys" in (c2build.get("hooks") or {}):
    symkeys_tests()
    symkeys_export_tests()
    symkeys_more_tests()
    if BUILD.startswith(("13.10", "14.00", "15.00")):
        symkeys_levers_tests()
    symkeys_hash_tests()
else:
    print("  symkeys: no symkeys hooks in this build table (not ported): skipped")


# realize (docs/c2/realize.md, tools/realize.py), on every c2 build: what a source change does to the allocation's
# inputs, measured from two traces (the catalogue's probes), and one abstract edit turned into a source rewrite
def realize_tests():
    RZ = os.path.join(HERE, "tests", "data", "realize.cpp")
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "realize.py"), "pairs", RZ] + FLAGS,
                       capture_output=True, text=True, cwd=HERE)
    if VERBOSE:
        print(r.stdout[-4000:], r.stderr[-2000:])
    rows, ctx = {}, None
    for ln in r.stdout.splitlines():
        m = re.match(r"## (\w+):", ln)
        if m:
            ctx = m.group(1)
            continue
        m = re.match(r"  (\w+)\s+code (\d+) \(bag (\d+), regs (\d+), ([+-]\d+) instr\)\s+(.*)$", ln)
        if m and ctx:
            rows[(ctx, m.group(1))] = (int(m.group(2)), int(m.group(3)), int(m.group(5)), m.group(6).split())
    def has(key, *edits):
        row = rows.get(key)
        return row is not None and all(e in row[3] for e in edits)
    check("realize: a copy before the next modification is +2 on n and one more candidate in ITS block, same code",
          (has(("cpl", "c2"), "ref:n:1:+2", "P:1:+1", "copy:k:n"), has(("cpl", "c3"), "ref:n:3:+2", "P:3:+1"),
           rows.get(("cpl", "c2"), (9,))[0], rows.get(("cpl", "c3"), (9,))[0]), (True, True, 0, 0))
    check("realize: the same through an inline helper that walks its by-value parameter",
          (has(("wk", "helper"), "ref:p:1:+2", "P:1:+1"), rows.get(("wk", "helper"), (9,))[0]), (True, 0))
    check("realize: a read at the head of both arms counts in the arms (merged after Color: same instructions)",
          (has(("hdup", "dup"), "drop:p:1", "ref:p:2:+2", "ref:p:3:+2"), rows.get(("hdup", "dup"), (9, 9))[1]), (True, 0))
    check("realize: a narrow -1 through the other signedness is one constant candidate fewer, same code",
          (has(("imm", "resp"), "imm-:imm=-1:1", "P:1:-1"), rows.get(("imm", "resp"), (9,))[0]), (True, 0))
    check("realize: dead uses leave nothing at Color; a store is ref:p:1:+2 and one instruction",
          (rows.get(("tch", "void"), (9, 9, 9, ["x"]))[3], has(("tch", "store"), "ref:p:1:+2"),
           rows.get(("tch", "store"), (0, 0, 0))[2]), (["(no", "allocation-input", "change)"], True, 1))
    check("realize: a callee body that only reads keeps the address-taken local one web (extend:x:1)",
          has(("ext", "body"), "extend:x:1"), True)
    check("realize: equal arms on (int)this & 1 split the block at Color (this referenced in the test and the join) "
          "and are merged away after it: no code",
          (has(("eqt", "eq"), "extend:this:n5", "extend:this:n8", "blocks:-1+4"), rows.get(("eqt", "eq"), (9,))[0]),
          (True, 0))
    check("realize: a statement after the if at the end of both arms counts in the arms (tail merge after Color)",
          (has(("tdup", "dup"), "extend:p:2", "extend:p:3", "ref:p:4:-2"), rows.get(("tdup", "dup"), (9,))[0]),
          (True, 0))
    check("realize: two independent statements exchanged: a defOrd tie flips, same instructions",
          (has(("swp", "swap"), "tie:q>p", "nointerf:n:p"), rows.get(("swp", "swap"), (9, 9))[1]), (True, 0))
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "realize.py"), "edit", RZ, "--func", "cpl__base",
                        "ref:n:3", "--keep", os.path.join(tempfile.mkdtemp(), "rz")] + FLAGS,
                       capture_output=True, text=True, cwd=HERE)
    if VERBOSE:
        print(r.stdout[-3000:], r.stderr[-2000:])
    check("realize edit ref:n:3: block 3 mapped to its source line, the copy rewrite realises it with code 0",
          (bool(re.search(r"^## ref:n:3\s+\(block 3 = source lines \+6,", r.stdout, re.M)),
           bool(re.search(r"^\s+(?:exact|yes)\s+copy\s+code 0 bag 0 regs 0\s+int rz_c = n; at line \+6", r.stdout, re.M))),
          (True, True))
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "realize.py"), "edit", RZ, "--func", "RzL::eqt__base",
                        "ref:this:5", "--constructs", "eqif", "--keep", os.path.join(tempfile.mkdtemp(), "rz")] + FLAGS,
                       capture_output=True, text=True, cwd=HERE)
    if VERBOSE:
        print(r.stdout[-3000:], r.stderr[-2000:])
    check("realize edit ref:this:5 (this is never modified): the equal-arms construct realises it with code 0",
          bool(re.search(r"^\s+yes\s+eqif\s+code 0 bag 0 regs \d+\s+`if \(\(int\)this & 1\) s \^= k;", r.stdout, re.M)), True)


if lacking("noinline"):
    skip("realize pairs/edit on realize.cpp (11 checks)", lacking("noinline"))
else:
    realize_tests()


def realize2_tests():
    """The slot, scratch-pick and key constructs of realize.py (docs/c2/realize.md 2.5, 2.6, 2.8), with the build
    differences recorded there: equal arms count twice for the packer and are merged after it; a statement at the
    end of both arms hides one scratch pick; an earlier initialised declaration moves a frame key."""
    RZ = os.path.join(HERE, "tests", "data", "realize2.cpp")
    fl = ["--", "/TP", "/MT", "/EHsc", "/Gy", "/O2"]
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "realize.py"), "pairs", RZ, "--slots", "--scratch",
                        "--keys"] + fl, capture_output=True, text=True, cwd=HERE)
    if VERBOSE:
        print(r.stdout[-4000:], r.stderr[-2000:])
    rows, ctx, cur = {}, None, None
    for ln in r.stdout.splitlines():
        m = re.match(r"## (\w+):", ln)
        if m:
            ctx = m.group(1)
            continue
        m = re.match(r"  (\w+)\s+code (\d+) \(bag (\d+)", ln)
        if m and ctx:
            cur = rows[(ctx, m.group(1))] = dict(code=int(m.group(2)), more="")
            continue
        if cur is not None:
            cur["more"] += ln.strip() + "\n"
    row = lambda k: rows.get(k, dict(code=-1, more=""))
    v13 = BUILD.startswith("13.10")
    like13 = v13 or BUILD.startswith("13.00")      # 13.00.9044 behaves as 13.10 in both (port-1300.md)
    v6 = BUILD == "12.00.8966"     # merges the equal arms but keeps their dead `test` in both (its listing), so neither is code 0
    check("realize2: a test of the stack local a in equal arms is uses:_a 2>3 for the packer (code 0 on 14.00/15.00, "
          "the memory test stays on 13.10)",
          ("slots: uses:_a:2>3" in row(("sc", "eqa"))["more"], row(("sc", "eqa"))["code"] == 0), (True, not like13 and not v6))
    check("realize2: a statement reading a in equal arms on a register value: uses:_a 2>3 (code 0 on 13.10)",
          ("slots: uses:_a:2>3" in row(("sp", "eqb"))["more"], row(("sp", "eqb"))["code"] == 0), (True, like13))
    check("realize2: the statement after an if at the end of both arms: one hidden pick (ins:3), same instructions",
          ("ins:3(gone)" in row(("pt", "dup"))["more"], row(("pt", "dup"))["code"]), (True, 0))
    if lacking("symkeys"):
        skip("realize2: named keys moved (kd early, kp h4)", lacking("symkeys"))
    else:
        check("realize2: an initialised declaration two statements earlier moves 3 named keys, same code",
              # (12.00: 3 of 10, its front end names no $T temporaries here)
              ("3 of %d named keys moved" % (10 if v6 else 12) in row(("kd", "early"))["more"], row(("kd", "early"))["code"]), (True, 0))
        check("realize2: an empty inline helper with 4 parameters is tmp+4 frame+4 keys, same code",
              # (12.00: one more temporary, the empty call's unused result, made and freed before the inlinee is read;
              # `symkeys.py events` lists it and replays every key)
              ("keys: tmp+%d frame+4" % (5 if v6 else 4) in row(("kp", "h4"))["more"], row(("kp", "h4"))["code"]), (True, 0))
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "realize.py"), "edit", RZ, "--func", "pt__base", "ins:3",
                        "--keep", os.path.join(tempfile.mkdtemp(), "rz")] + fl, capture_output=True, text=True, cwd=HERE)
    if VERBOSE:
        print(r.stdout[-3000:], r.stderr[-2000:])
    check("realize2 edit ins:3: taildup realises it, every pick as rasim scratch predicts",
          bool(re.search(r"^\s+exact\s+taildup\s+code 0 bag 0", r.stdout, re.M)) and "every pick as rasim predicts" in r.stdout, True)
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "realize.py"), "edit", RZ, "--func", "sc__base", "uses:_a$=3",
                        "--keep", os.path.join(tempfile.mkdtemp(), "rz")] + fl, capture_output=True, text=True, cwd=HERE)
    if VERBOSE:
        print(r.stdout[-3000:], r.stderr[-2000:])
    check("realize2 edit uses:_a$=3: an equal-arms construct gives the packer's count%s" % (" with code 0" if not v13 and not v6 else ""),
          bool(re.search(r"^\s+(exact|yes)\s+eqif\s+code 0 bag 0", r.stdout, re.M)) if not v13 and not v6 else "uses:_a:2>3" in r.stdout, True)

    # the load-reuse levers: loads / stores / read-modify-writes of [reg+92] in the variant realize generates
    import tsweep
    def lcount(asm, func):
        l = s = w = 0
        for mn, o in tsweep.listing_instrs(asm, func):
            ins = "%s %s" % (mn, o)
            if "+92]" not in ins:
                continue
            if re.match(r"^(add|sub|and|or|xor|shl|shr|sar|inc|dec)\s+(?:DWORD|WORD|BYTE) PTR \[", ins):
                w += 1
            elif re.match(r"^mov (?:DWORD|WORD|BYTE) PTR \[", ins):
                s += 1
            else:
                l += 1
        return (l, s, w)
    got = []
    for fn, ed in (("la__base", "alias2:p->m"), ("lp__base", "ptrlocal:p->q"), ("lw__base", "subobj:w->e")):
        d = os.path.join(tempfile.mkdtemp(), "rz")
        subprocess.run([sys.executable, os.path.join(HERE, "tools", "realize.py"), "edit", RZ, "--func", fn, ed, "--keep", d] + fl,
                       capture_output=True, text=True, cwd=HERE)
        try:
            got.append((lcount(os.path.join(d, "base", "base.asm"), fn), lcount(os.path.join(d, "e0_000", "e0_000.asm"), fn)))
        except Exception as e:
            got.append(str(e)[:60])
    check("realize2 load levers: alias2 1 -> 3 loads, ptrlocal 2 -> 1, subobj read+store -> one RMW (13.10: 2 loads)",
          got, [((1, 0, 0), (3, 0, 0)), ((1, 1, 0), (1, 1, 0)), ((1, 1, 0), (2, 1, 0))] if BUILD.startswith("13.00") else
          # (12.00: subobj changes nothing, its CSE reuses the load through the accessor; `no instruction changed`)
          [((1, 0, 0), (3, 0, 0)), ((1, 1, 0), (1, 1, 0)), ((1, 1, 0), (1, 1, 0))] if v6 else
          [((1, 0, 0), (3, 0, 0)), ((2, 1, 0), (1, 1, 0)), ((1, 1, 0), (2, 1, 0) if v13 else (1, 0, 1))])
    # (13.00.9044: ptrlocal's base already reads p->q once, so the lever has nothing to remove)


realize2_tests()


def realize_ins_tests():
    """realize.py's ins family (docs/c2/realize.md 2.5.1): a statement before an if whose then-arm returns, written at
    the head of that arm and again after the if (headret), is head-merged after RegSimpleAssignBody on 14.00 / 15.00:
    one hidden pick, the same instructions; 13.10 keeps both copies."""
    RZ = os.path.join(HERE, "tests", "data", "realize_ins.cpp")
    fl = ["--", "/TP", "/MT", "/EHsc", "/Gy", "/O2"]
    v13 = BUILD.startswith(("13.10", "13.00", "12.00"))     # 13.00.9044 and 12.00.8966 keep both copies too
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "realize.py"), "pairs", RZ, "--scratch"] + fl,
                       capture_output=True, text=True, cwd=HERE)
    if VERBOSE:
        print(r.stdout[-3000:], r.stderr[-2000:])
    m = re.search(r"^## hr:.*\n\s+dup\s+code (\d+) .*\n\s+picks: (.*)$", r.stdout, re.M)
    m3 = re.search(r"^## h3:.*\n\s+dup\s+code (\d+) ", r.stdout, re.M)
    check("realize_ins: a log call at the head of a returning arm and after the if: one hidden pick (ins:4), same "
          "instructions (13.10: not merged); with 3 picks in the arm the copies differ",
          (bool(m) and "ins:4(gone)" in m.group(2), bool(m) and m.group(1) == "0", bool(m3) and m3.group(1) != "0"),
          (not v13, not v13, True))
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "realize.py"), "edit", RZ, "--func", "hr__base", "ins:4",
                        "--keep", os.path.join(tempfile.mkdtemp(), "rz")] + fl, capture_output=True, text=True, cwd=HERE)
    if VERBOSE:
        print(r.stdout[-3000:], r.stderr[-2000:])
    check("realize_ins edit ins:4: headret realises it exactly, every pick as rasim scratch predicts (13.10: no)",
          bool(re.search(r"^\s+exact\s+headret\s+code 0 bag 0", r.stdout, re.M)), not v13)


realize_ins_tests()


def realize_scratch_swap_tests():
    """scratch --phase / realize --from scratch, offline: tests/data/scratchswap/ holds one traced compile of swap.cpp's
    Dlg::f1 (14.00: its picks and final IL as f1.json, the listing, the scratch --export snapshot) and orig.s, that
    listing with the second statement's two loads (`cur`, `list`) issued the other way round and their registers
    exchanged. Each load then aligns with the other value's load, which has the same register, so the pick's own
    instruction says both picks agree; every use has the other register (Mount & Blade 0x406e50, picks 6 / 7, where
    realize said 18 of 18 and regmap a swap). The temp's whole vote finds both; the pair scan seeded at the first
    wrong pick re-aligns them although no single edit does."""
    import argparse, shutil, c2scratch, realize
    D = os.path.join(HERE, "tests", "data", "scratchswap")
    fx = json.load(open(os.path.join(D, "f1.json")))
    pos = c2scratch.offsets(fx["final"])
    asm, orig = os.path.join(D, "swap.lst"), os.path.join(D, "orig.s")
    one, *_ = c2scratch.orig_regs(fx["picks"], pos, asm, fx["func"], orig)
    got, *_ = c2scratch.orig_regs(fx["picks"], pos, asm, fx["func"], orig, fx["final"])
    check("scratch --phase: swapped loads look right at the picks' own instructions (5 ecx, 6 edx)",
          (one[5][0], one[6][0]), ("ecx", "edx"))
    check("scratch --phase: the temps' uses say picks 5 / 6 want edx / ecx; the other 6 picks agree",
          ((got[5][0], got[6][0]), sum(1 for p in fx["picks"] if got[p["n"]][0] == p["reg"])), (("edx", "ecx"), 6))
    d = tempfile.mkdtemp()
    snap = os.path.join(d, "snap.json")
    shutil.copy(os.path.join(D, "snap.json"), snap)
    a = argparse.Namespace(asm_func=fx["func"], func=fx["func"], phase=orig, by="block", brief=True, no_scan=False, top=5)
    import contextlib, io
    with contextlib.redirect_stdout(io.StringIO()) as buf:
        c2scratch.phase(a, fx["picks"], pos, asm, snap, 0, fx["final"])
        wrong = realize.scratch_wrong(snap, os.path.join(d, "snap_target.json"))
        ans = realize.scratch_scan(snap, os.path.join(d, "snap_target.json"), pool=0)
    if VERBOSE:
        print(buf.getvalue()[-3000:])
    check("realize --from scratch: 6 of 8, wrong picks 5 and 6; a pair seeded at pick 5 re-aligns all 8",
          (bool(re.search(r"^# scratch: 6 of 8 known picks", buf.getvalue(), re.M)), [w[0] for w in wrong],
           bool(re.search(r"^#\s+8 of 8 ", buf.getvalue(), re.M)) and len(ans[0]) == 2), (True, [5, 6], True))


realize_scratch_swap_tests()


def scratch_gf_tests():
    """Class-5 (x87 GF) RegAssign picks (docs/c2/regalloc.md 6.3, tracer.md `scratch`): first fit over GF0..GF7 using
    the GF _RegMap, _BvConflicts and avail slots, cursor GF0, and the same model in rasim scratch. cl 13.10's x87
    values use FPColor, so it has no class-5 RegAssign picks."""
    if not BUILD.startswith(("14.00", "15.00")):
        skip("scratch class-5 (x87 GF) picks", "x87 temps use FPColor on this build, no RegAssign picks")
        return
    SRC = os.path.join(HERE, "tests", "data", "scratch_gf.cpp")
    fl = FLAGS + ["/O2"]
    d = tempfile.mkdtemp()
    res = {}
    for fn, tag in (("?g_f@@YAMMMM@Z", "g_f"), ("?g_d@@YANNNNNNNN@Z", "g_d"), ("?g_h@@YAMMMM@Z", "g_h")):
        snap = os.path.join(d, tag + ".json")
        out = tool("scratch", SRC, "--func", fn, "--why", "--export", snap, *fl)
        r = subprocess.run([rasim, "scratch", snap], capture_output=True, text=True).stdout
        m = re.search(r"^GF \(class 5\): (\d+) of (\d+) class-5 picks predicted \(register and how\); GF cursor right at (\d+) of \d+; (\d+) not modelled", r, re.M)
        res[tag] = (m.groups() if m else None, out.count("GF0>GF0"))
    check("scratch class-5: x87 GF picks show the GF0 cursor and GF candidates",
          all(g > 0 for _, g in res.values()), True)
    check("rasim scratch class-5: every x87 GF pick and cursor predicted on g_f, g_d, g_h",
          [v[0] for v in res.values()], [("13", "13", "13", "0"), ("18", "18", "18", "0"), ("18", "18", "18", "0")])
    out = tool("scratch", SRC, "--func", "?g_d@@YANNNNNNNN@Z", "--why", *fl)
    check("scratch class-5: g_d pick 1 skips a busy GF0 and conflicting GF1, first fit GF2",
          bool(re.search(r"^\s+1\s+GF0>GF0\s+-\s+fit\s+GF2\s+GF2,GF3,GF4,GF5,GF6,GF7\s+\S+\s+\[GF0 busy phys; GF1 conflict\]", out, re.M)), True)
    r = subprocess.run([rasim, "scratch", os.path.join(d, "g_h.json"), "drop:1"], capture_output=True, text=True).stdout
    check("rasim scratch class-5 drop:1: g_h pick 2 moves GF3 -> GF2, integer summary unchanged",
          (bool(re.search(r"^\s+2\s+\S+\s+GF3 -> GF2\b", r, re.M)),
           bool(re.search(r"what-if \(class 5\): 1 of 18 class-5 picks change register \(last: pick 2\)", r)),
           bool(re.search(r"what-if: 0 of 0 integer picks change register", r))), (True, True, True))
    w = subprocess.run([rasim, "scratch", os.path.join(d, "g_h.json"), "want:t65=GF3"], capture_output=True, text=True).stdout
    check("rasim scratch class-5 want: says the pick already has GF3",
          ("it already has GF3" in w, "cursor GF0" in w), (True, True))
    w = subprocess.run([rasim, "scratch", os.path.join(d, "g_h.json"), "want:t65=eax"], capture_output=True, text=True).stdout
    check("rasim scratch class-5 want: names the GF register set for a non-GF target",
          "x87 GF registers (GF0..GF7)" in w, True)


scratch_gf_tests()


def regdiff_norm_tests():
    """tsweep.regdiff: printing differences between the listing and capstone are not differences."""
    import tsweep
    ours = [("push", "OFFSET FLAT:??_C@_01MIFGBAGJ@?$CL?$AA@"), ("imul", "esi, 44"), ("npad", "7"), ("cmp", "edi, 3"),
            ("npad", "2"), ("mov", "eax, esi")]
    path = os.path.join(tempfile.mkdtemp(), "o.s")
    open(path, "w").write("00000000 push 0x59aa9c\n00000005 imul esi, esi, 0x2c\n00000008 jmp 0xd\n0000000a lea ecx, [ecx]\n"
                          "0000000d cmp edi, 3\n00000010 mov edi, edi\n00000012 mov eax, esi\n")
    check("tsweep regdiff: symbol names, imul r, r, imm and alignment padding count as equal",
          (tsweep.regdiff(ours, tsweep.orig_instrs(path)), tsweep.regdiff(ours[:3] + [("cmp", "esi, 3")] + ours[4:], tsweep.orig_instrs(path))),
          (0, 2))
    # capstone names DF F0+i `fcompi` (the listing: fcomip); Spore 009d3410
    open(path, "w").write("00000000 fcompi st(1)\n00000002 fucompi st(2)\n")
    check("tsweep regdiff: capstone's fcompi / fucompi are the listing's fcomip / fucomip",
          tsweep.regdiff([("fcomip", "ST(1)"), ("fucomip", "ST(2)")], tsweep.orig_instrs(path)), 0)


regdiff_norm_tests()


def realize_member_type_tests():
    """realize._member_type: a member declared after a member with a trailing comment (Spore 009d3410)."""
    import types, realize, rwsweep
    c = types.SimpleNamespace(text="struct L {\n    int mCount;              // +0x0c\n    Limb* mLimbsBegin;  // +0x10\n"
                                   "    Limb* mLimbsEnd; /* +0x14 */\n    float f;\n};\n", rw=rwsweep)
    check("realize member type: found behind // and /* */ comments",
          (realize._member_type(c, "mLimbsBegin"), realize._member_type(c, "f")), ("Limb*", "float"))


realize_member_type_tests()


def operator_def_tests():
    """helpersweep.functions / body_of: operator functions (`??4Vec@@` is Vec::operator=; Spore 00c94c30)."""
    import helpersweep
    src = ("struct V { int a; V& operator=(const V& o); bool operator == (V b) { return a == b.a; } int operator()(int x)"
           " const { return x; } };\nV& V::operator=(const V& o) { a = o.a; return *this; }\n")
    fn = helpersweep.body_of(src, "??4V@@QAEAAU0@ABU0@@Z")
    check("helpersweep: operator definitions listed, ??4 found as Class::operator=",
          ([f[0] for f in helpersweep.functions(src)], src[fn[4]:fn[2]].strip()),
          (["operator==", "operator()", "operator="], "V::operator=(const V& o)"))


operator_def_tests()


def bdiff_table_checks(d):
    """tsweep's readers on a function with a jump table and a cold part (bdiff_tests; on cl 17.00 x64 x64_table_tests)."""
    import tsweep
    # jump tables in the original's listing: their bytes left out, the code behind them kept when it is the function's
    # (a cold part, MSVC-2012-Decomp's report of 2026-12-21), left out and counted when it is the next function
    def hot(guard=True, jt=0x1080, bt=0x1088):
        look = ["401004 cmp ecx, 3", "401007 ja 0x401060"] if guard else []
        look += (["40100d movzx eax, byte ptr [ecx + 0x%x]" % (0x400000 + bt),
                  "401014 jmp dword ptr [eax*4 + 0x%x]" % (0x400000 + jt)] if not tsweep.X64 else
                 ["40100a lea r8, [rip - 0x100d]", "40100d movzx eax, byte ptr [r8 + rcx + 0x%x]" % bt,
                  "401010 mov edx, dword ptr [r8 + rax*4 + 0x%x]" % jt, "401014 add rdx, r8", "401016 jmp rdx"])
        return ["401000 push %ssi" % "er"[tsweep.X64]] + look + [
            "401018 mov eax, 1", "40101d jmp 0x401064", "401020 test edx, edx", "401022 jne 0x401090",
            "401028 mov eax, 2", "40102d jmp 0x401064", "401060 xor eax, eax", "401064 pop %ssi" % "er"[tsweep.X64],
            "401065 ret"]
    data = ["401080 sbb byte ptr [eax], dl", "401082 inc eax", "401083 add byte ptr [eax], ah", "401085 adc byte ptr [eax], al",
            "401088 add byte ptr [ecx], al", "40108a add dword ptr [eax], eax"]
    cold = ["401090 mov eax, dword ptr [edx + 4]", "401093 jmp 0x40102d"]
    nxt = ["4010a0 push ebx", "4010a1 mov ebx, ecx", "4010a3 call 0x402000", "4010a8 pop ebx", "4010a9 ret"]

    def rd(lines, name="t.s"):
        q = os.path.join(d, name)
        open(q, "w").write("\n".join(lines) + "\n")
        return tsweep._orig_instrs(q)
    h = hot()
    whole = rd(h + data + cold)
    check("orig.s: a jump table and its byte table are left out, the cold part behind them stays",
          (len(whole), whole.addrs[-2:], whole.dropped, len(whole.decoded)), (len(h) + 2, [0x401090, 0x401093], None, len(h) + 2))
    check("bdiff: another displacement in the cold part behind a table counts (it was never compared)",
          tsweep.bdiff(rd(h + data + ["401090 mov eax, dword ptr [edx + 8]"] + cold[1:]), whole), 1)
    check("orig.s: a listing that has the tables' bytes out already, the cold part far away or directly behind: all of it",
          (len(rd(h + cold)), len(rd([x.replace("0x401090", "0x702000") for x in h] + ["702000 mov eax, 2", "702005 jmp 0x40102d"]))),
          (len(h) + 2, len(h) + 2))
    a, b = rd(h + data + nxt), rd(h + data + cold + ["401098 int3", "401099 int3"] + nxt)
    check("orig.s: the next function behind the tables is left out and the rows are counted (M&B 0x4b9110)",
          (len(a), (a.dropped or "")[:30], len(b), (b.dropped or "")[:30]),
          (len(h), "5 row(s) from 0x4010a0 on, beh", len(h) + 2, "5 row(s) from 0x4010a0 on, beh"))
    a = rd(hot(False) + data)
    check("orig.s: a table without a bounds check: its rows are left out, the note says that its end is not known",
          (len(a), "end is not known" in (a.dropped or "")), (len(hot(False)), True))
    a = rd(["0 push esi", "1 movzx eax, byte ptr [ecx + 0xa]", "5 test eax, eax", "7 je 0xe", "a mov eax, 1", "f ret"])
    check("orig.s: a byte field whose offset falls into a listing from address 0 is no byte table", len(a), 6)
    if not tsweep.X64:
        import jumptables as J
        rows = lambda t: [(int(x.split()[0], 16), x.split()[1], x.split(None, 2)[2] if len(x.split()) > 2 else "") for x in t]
        u, = J.uses(rows(["401000 lea eax, [ecx - 0x64]", "401003 cmp eax, 5", "401006 ja 0x401090", "401008 jmp dword ptr [ecx*4 + 0x400f00]"]))
        v, = J.uses(rows(["401000 add eax, -4", "401003 cmp eax, 0x10", "401006 jbe 0x401010", "40100a ret", "401010 xor ecx, ecx",
                          "401012 mov cl, byte ptr [eax + 0x401080]", "401018 jmp dword ptr [ecx*4 + 0x401070]"]))
        w, = J.uses(rows(["401000 mov eax, 3", "401005 cmp edx, eax", "401007 ja 0x401040", "401009 jmp dword ptr [edx*4 + 0x401050]"]))
        check("jump tables: indexed by the unreduced value; a jbe guard and `mov cl` byte table; a bound in a register",
              [(x.n, x.first, x.bias, x.default, x.bt) for x in (u, v, w)],
              [(6, 100, 0, 0x401090, None), (17, 0, 4, 0x40100a, 0x401080), (4, 0, 0, 0x401040, None)])
    # our own listing of a split function: the cold part's offsets start again behind the hot part
    cl_ = os.path.join(d, "cold.asm")
    open(cl_, "w").write(
        "_c\tPROC\n  00000\t85 c9\t\t test\t ecx, ecx\n  00002\t0f 85 00 00 00\n\t00\t\t jne\t $LN9@c\n"
        "  00008\t33 c0\t\t xor\t eax, eax\n$LN3@c:\n  0000a\tc3\t\t ret\t 0\n  0000b\t90\t\t npad\t 1\n"
        "  0000c\t0a 00 00 00\t DD\t $LN3@c\n$LN9@c:\n"
        "  00000\t8b 42 04\t mov\t eax, DWORD PTR [edx+4]\n  00003\te9 00 00 00 00\t jmp\t $LN3@c\n_c\tENDP\n")
    o = lambda t="0x401040", back="0x40100a": rd(["401000 test ecx, ecx", "401002 jne " + t, "401008 xor eax, eax", "40100a ret",
                                                  "401040 mov eax, dword ptr [%sdx + 4]" % "er"[tsweep.X64], "401043 jmp " + back])
    L = tsweep.listing_instrs(cl_, "_c")
    check("listing: a cold part gets addresses behind the hot part and its jumps their targets",
          (L.cold, L.addrs[-2:], L.decoded[1][1], L.decoded[-1][1]), (6, [0x10, 0x13], "0x10", "0xa"))
    parts = tsweep._bparts(L, o())
    check("bdiff: jumps into and out of the cold part are compared by target",
          (parts["jumps"], tsweep._bparts(L, o("0x401043"))["jumps"], tsweep._bparts(L, o(back="0x401008"))["jumps"]), (0, 1, 1))


def bdiff_tests():
    """tsweep.bdiff: displacements and immediates count, relocations / call targets / padding do not (synthetic
    listing); a compile's listing against the linked image of its own object scores 0 (every c2 build)."""
    import tsweep, c2ltcg
    d = tempfile.mkdtemp()
    lst = os.path.join(d, "f.asm")
    open(lst, "w").write(
        "_a$ = 8\n_f\tPROC NEAR\n"
        "  00000\t8b 44 24 04\t mov\t eax, DWORD PTR _a$[esp-4]\n"
        "  00004\t8b 0d 00 00 00\n\t00\t\t mov\t ecx, DWORD PTR _g\n"
        "  0000a\td9 40 08\t fld\t DWORD PTR [eax+8]\n"
        "  0000d\te8 00 00 00 00\t call\t _ext\n"
        "  00012\t68 00 00 00 00\t push\t OFFSET $SG1\n"
        "  00017\t8d 49 00\t npad\t 3\n"
        "  0001a\t68 00 00 00 00\t push\t __ehhandler$_f\n"
        "  0001f\tc3\t\t ret\t 0\n_f\tENDP\n")
    orig = ["00401000 mov eax, dword ptr [esp + 4]", "00401004 mov ecx, dword ptr [0x5e2930]",
            "0040100a fld dword ptr [eax + 8]", "0040100d call 0x478f30", "00401012 push 0x5a0010",
            "00401017 lea ecx, [ecx]", "0040101a push 0x5a1000", "0040101f ret"]

    def score(lines):
        p = os.path.join(d, "o.s")
        open(p, "w").write("\n".join(lines) + "\n")
        o = tsweep.orig_instrs(p)
        ours = tsweep.listing_instrs(lst, "_f")
        return tsweep.bdiff(ours, o), tsweep.regdiff(ours, o)
    check("bdiff: relocations, call, OFFSET, bare symbol, frame var, npad",
          score(orig), (0, 0))
    check("bdiff: a displacement counts (regdiff blind to it)",
          score(orig[:2] + ["0040100a fld dword ptr [eax + 0xc]"] + orig[3:]), (1, 0))
    check("bdiff: another immediate counts", score(orig[:4] + ["00401012 push 5"] + orig[5:]), (1, 0))
    jl = os.path.join(d, "j.asm")       # a jump to another (aligned) instruction than the original's
    open(jl, "w").write("_j\tPROC NEAR\n  00000\t85 c0\t\t test\t eax, eax\n  00002\t74 03\t\t je\t SHORT $LN1@j\n"
                        "  00004\t33 c0\t\t xor\t eax, eax\n  00006\t40\t\t inc\t eax\n$LN1@j:\n  00007\tc3\t\t ret\t 0\n_j\tENDP\n")
    jo = os.path.join(d, "j.s")
    got = []
    for t in ("0x401007", "0x401006"):
        open(jo, "w").write("00401000 test eax, eax\n00401002 je %s\n00401004 xor eax, eax\n00401006 inc eax\n"
                            "00401007 ret\n" % t)
        got.append(tsweep.bdiff(tsweep.listing_instrs(jl, "_j"), tsweep.orig_instrs(jo)))
    check("bdiff: a jump's target counts (same target, another one)", got, [0, 1])
    pl = os.path.join(d, "p.asm")       # npad 14 against the image's two-jump form of it
    open(pl, "w").write("_p\tPROC NEAR\n  00000\t57\t\t push\t edi\n  00001\teb 0c 8d a4 24\n\t00 00 00 00 eb 03\n"
                        "\t8d 49 00\t\t npad\t 14\n$LN2@p:\n  0000f\t5f\t\t pop\t edi\n  00010\tc3\t\t ret\t 0\n_p\tENDP\n")
    po = os.path.join(d, "p.s")
    open(po, "w").write("00401000 push edi\n00401001 jmp 0x40100f\n00401003 lea esp, [esp]\n0040100a jmp 0x40100f\n"
                        "0040100c lea ecx, [ecx]\n0040100f pop edi\n00401010 ret\n")
    check("bdiff: a pad in several jumps (npad 14) is one pad",
          (tsweep.bdiff(tsweep.listing_instrs(pl, "_p"), tsweep.orig_instrs(po)),
           tsweep.regdiff(tsweep.listing_instrs(pl, "_p"), tsweep.orig_instrs(po))), (0, 0))
    bdiff_table_checks(d)
    # the real thing: cl's listing (relocations unresolved) against the image link makes of the same object
    src = os.path.join(HERE, "tests", "data", "bdiff.c")
    ms = [sys.executable, os.path.join(HERE, "tools", "msvc.py")]
    subprocess.run(ms + ["cl", "/nologo", "/c", "/O2", "/Gy", "/FAsc", "/Fa" + os.path.join(d, "b.asm"),
                         "/Fo" + os.path.join(d, "b.obj"), src], capture_output=True, text=True, cwd=HERE)
    subprocess.run(ms + ["link", "/nologo", "/DLL", "/NOENTRY", "/NODEFAULTLIB", "/FORCE:UNRESOLVED", "/OPT:NOREF",
                         "/OPT:NOICF", "/MAP:" + os.path.join(d, "b.map"), "/OUT:" + os.path.join(d, "b.dll"),
                         os.path.join(d, "b.obj")], capture_output=True, text=True, cwd=HERE)
    got = []
    try:
        c2ltcg.write_listing(os.path.join(d, "b.dll"), os.path.join(d, "b.map"), os.path.join(d, "img.asm"),
                             os.path.join(d, "s"))
        for f in ("_sw", "_fsum", "_big"):
            got.append(tsweep.bdiff(tsweep.listing_instrs(os.path.join(d, "b.asm"), f),
                                    tsweep.orig_instrs(os.path.join(d, "s", f + ".s"))))
    except Exception as e:
        got = "%s: %s" % (type(e).__name__, e)
    if lacking("link"):
        skip("bdiff: listing vs its linked image (3 functions)", lacking("link"))
    else:
        check("bdiff: listing vs its linked image: 0 (3 functions)", got, [0, 0, 0])


def rdiff_tests():
    """tsweep.rdiff: register renaming, frame-slot renaming and scheduling moves are not distance; a read through
    the wrong register, a moved incoming argument, another displacement and a swapped base/index are."""
    import tsweep

    def sc(ours, orig):
        k = lambda xs: tsweep.bkeys([tuple(x.split(" ", 1)) if " " in x else (x, "") for x in xs])
        r = tsweep._rscore(k(ours), k(orig))
        return r["n"], r["renamed"]
    body = ["mov eax, dword ptr [esp + 4]", "mov ecx, dword ptr [eax]", "push ecx", "push eax", "call 0x401000",
            "ret"]
    ren = [x.replace("ecx", "edx").replace("eax", "ecx") for x in body]
    check("rdiff: the same code with other registers is 0 (two values renamed)", sc(body, ren), (0, 2))
    check("rdiff: a read through the register that holds the other value counts",
          sc(["mov eax, dword ptr [esp + 4]", "mov ecx, dword ptr [esp + 8]", "push eax", "ret"],
             ["mov eax, dword ptr [esp + 4]", "mov ecx, dword ptr [esp + 8]", "push ecx", "ret"])[0], 1)
    fr = ["push ebp", "mov ebp, esp", "mov dword ptr [ebp - 8], eax", "mov dword ptr [ebp - 4], ecx",
          "mov edx, dword ptr [ebp - 8]", "push edx", "mov edx, dword ptr [ebp - 4]", "push edx", "pop ebp", "ret"]
    check("rdiff: a frame laid out at other offsets is 0 (two slots renamed)",
          sc(fr, [x.replace("ebp - 8", "ebp - 12").replace("ebp - 4", "ebp - 8") for x in fr]), (0, 2))
    check("rdiff: another incoming argument counts (arguments are not renamed)",
          sc(["mov eax, dword ptr [esp + 4]", "ret"], ["mov eax, dword ptr [esp + 8]", "ret"])[0], 1)
    check("rdiff: a moved instruction counts 1, not 2",
          sc(["mov ecx, 5", "mov edx, 6", "mov eax, 7", "ret"], ["mov edx, 6", "mov eax, 7", "mov ecx, 5", "ret"])[0], 1)
    check("rdiff: base and index swapped count 1 (the IL's operand order), not a register cascade",
          sc(["mov eax, dword ptr [esp + 4]", "mov ecx, dword ptr [esp + 8]", "mov edx, dword ptr [eax + ecx + 8]",
              "push edx", "ret"],
             ["mov eax, dword ptr [esp + 4]", "mov ecx, dword ptr [esp + 8]", "mov edx, dword ptr [ecx + eax + 8]",
              "push edx", "ret"])[0], 1)
    check("rdiff: a callee-saved register saved in another order is one move, not a wrong read",
          sc(["push esi", "push edi", "mov esi, ecx", "pop edi", "pop esi", "ret"],
             ["push edi", "push esi", "mov esi, ecx", "pop esi", "pop edi", "ret"])[0], 1)



def ncolsim_tests():
    """tools/ncolsim.py on NColor traces of cl 17.00 x64 (tests/data/ncol/*.json: `c2ncol.py --export` of the .c /
    .cpp beside them): the priority formula and the register choice of the order walk, against the trace."""
    import glob, io, contextlib, ncolsim as N
    fns = N.load(sorted(glob.glob(os.path.join(HERE, "tests", "data", "ncol", "*.json"))))
    ok = n = 0
    for f in fns:
        for c in f["cands"]:
            p = N.prio(c, f["state"])
            if p is not None:
                n += 1
                ok += p == (c["prio"] - (1 << 32) if c["prio"] & 0x80000000 else c["prio"])
    check("ncolsim: NColor priorities (x64) of the fixtures as traced", (ok, n), (293, 294))
    b = io.StringIO()
    with contextlib.redirect_stdout(b):
        N.cmd_replay(fns, 0)
    lines = b.getvalue().splitlines()
    check("ncolsim: order walk register = traced register, single-region integer candidates",
          lines[0].split(":")[1].split("single")[0].strip(), "128 of 131")
    check("ncolsim: the same for xmm candidates (banks fxmm l / s, masters ymm)",
          lines[1].split(":")[1].split("single")[0].strip(), "159 of 160")


def ncolspill_tests():
    """tools/ncolspill.py offline (docs/c2/ncolor.md 13): an export's whole / split / unallocated counts and the
    frame-access proxy for one or two listings. No compile."""
    import io, contextlib, ncolspill as S
    d = tempfile.mkdtemp()
    exp = os.path.join(d, "x.json")
    json.dump(dict(c2="17.00", src="t.cpp", functions=[dict(
        func="?f@@YAXXZ", given=["rbx"], state=dict(maxlive=12, speed=1),
        cands=[dict(name="a", prio=100, first=1, last=9,
                    regions=[dict(reg="eax", first=1, last=9, benefit="1")]),
               dict(name="b", prio=90, first=2, last=8,
                    regions=[dict(reg="rcx", first=2, last=6, benefit="1"),
                             dict(reg="rsi", first=7, last=8, benefit="1")]),
               dict(name="c", prio=0, first=3, last=4, regions=[])])]), open(exp, "w"))
    one = os.path.join(d, "one.s")
    open(one, "w").write("00000000 mov dword ptr [rbp + 0x10], eax\n"
                         "00000004 mov eax, dword ptr [rbp + 0x10]\n"
                         "00000008 lea rcx, [rbp + 0x18]\n"
                         "0000000c add qword ptr [rsp - 0x8], 1\n")
    two = os.path.join(d, "two.s")
    open(two, "w").write("00000000 push rbp\n"
                         "00000001 mov qword ptr [rsp + 0x20], rcx\n"
                         "00000005 mov rcx, qword ptr [rsp + 0x20]\n"
                         "00000009 ret\n")
    b = io.StringIO()
    with contextlib.redirect_stdout(b):
        S.main([exp, "--asm", one, "--asm", two, "--top", "4"])
    out = b.getvalue()
    check("ncolspill: an export's whole / split / unallocated candidates and the given-back registers",
          ("candidates 3: 1 whole, 1 split, 1 unallocated; 3 regions" in out,
           "given back by NColPostspill: rbx" in out), (True, True))
    check("ncolspill: a split candidate's main region and its must-save part",
          ("rcx 2..6*" in out, "rsi 7..8 stolen" in out), (True, True))
    check("ncolspill: frame slots (lea is no access; a read-modify-write is a load and a store)",
          "one.s: 4 insns, 0 push/pop, 2 frame slots, 2 loads / 2 stores" in out, True)
    tail = out.split("## frame side by side")[-1] if "## frame side by side" in out else ""
    check("ncolspill: two listings side by side (the deltas of insns, pushes, loads, stores)",
          ("insns" in tail, "loads" in tail, "stores" in tail), (True, True, True))
    b = io.StringIO()
    with contextlib.redirect_stdout(b):
        S.main([os.path.join(HERE, "tests", "data", "ncol", "c1.json")])
    check("ncolspill: the c1 fixture (8 candidates, none split, none unallocated)",
          b.getvalue().splitlines()[1] if len(b.getvalue().splitlines()) > 1 else "",
          "candidates 8: 8 whole, 0 split, 0 unallocated; 8 regions")


def lift64_flags_tests():
    """lift2il64 without a compiler: the flags at a label are those of the jumps to it, two different compares that
    meet at one jcc are refused, and bsr_select moves a scan only when nothing between changes its argument."""
    import capstone
    import lift2il64 as L

    class Img:
        base = 0x180000000

        def __init__(self, raw):
            self.raw, self.md = raw, capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
            self.md.detail = True

        def insns(self, va, size):
            return list(self.md.disasm(self.raw[:size], va))

        def read(self, va, n):
            return b"\0" * n

    def unit(h):
        raw = bytes.fromhex(h)
        try:
            return L.unit(Img(raw), 0x180001000, len(raw))[0]
        except L.Unsupported as e:
            return "refused: %s" % e
    # test ecx, ecx; jle L; lea eax, [rcx+1]; ret; L: jns M; mov eax, 5; ret; M: xor eax, eax; ret
    c = unit("85c9 7e04 8d4101 c3 7906 b805000000 c3 33c0 c3")
    check("lift x64: a jcc at a label reads the compare of the jump that came there", c.count("a0"), 4)
    # test ecx, ecx; je A; test edx, edx; jmp L; A: test r8d, r8d; L: jne M; ..
    check("lift x64: two compares that meet at one jcc are refused, not read as the last one",
          unit("85c9 7404 85d2 eb03 4585c0 7506 b805000000 c3 33c0 c3"), "refused: jne with unknown flags")
    t = "    v1 = _c2_bsr32(%s, v2);\n%s    v3 = (%s != 0 ? v1 : v2);"
    moved = [L.bsr_select(t % x) != t % x for x in (
        ("v5", "", "v5"), ("v5", "    v6 = v7;\n", "v5"), ("v5", "", "v55"), ("v5", "    v5 = v7;\n", "v5"),
        ("v5", "    v5 += 1;\n", "v5"), ("v5", "    f(&v5);\n", "v5"), ("v5", "    L10:;\n", "v5"),
        ("*(int*)(a0)", "    *(int*)(a1) = 0;\n", "*(int*)(a0)"), ("*(int*)(a0)", "    v6 = f(1);\n", "*(int*)(a0)"))]
    check("lift x64 bsr_select: only for the same value, unchanged on the way", moved, [True, True] + [False] * 7)


def lift1938_x64_tests():
    """tools/lift2il64.py on cl 19.38 x64 (docs/c2/lift2il64.md "cl 19.38 x64"):
    tests/data/lift1938/*.dll.gz are small 19.38-built PE32+ probes (source + make_fixture.py beside them).
    Offline: every probes/avx/tls function lifts; unit text checks the 19.38 fixes (cdq/cqo, bsr/bsf default,
    __mulh order, scalar min/max, TLS definition, VEX scalar-on-vector), FH4 ehinfo64 decode + try wrapper, and
    /GS cookie/checker name resolution. With the 19.38 toolchain staged, lift2il64 check is byte-exact MATCH on
    the fixture functions (integer, loops, calls, floats, bit ops, struct returns, 128/256-bit VEX, TLS)."""
    import gzip, shutil
    from concurrent.futures import ThreadPoolExecutor
    fix = os.path.join(HERE, "tests", "data", "lift1938")
    idxp = os.path.join(fix, "index.json")
    if not os.path.exists(idxp):
        skip("lift 19.38 x64 (fixtures)", "tests/data/lift1938/index.json missing")
        return
    tmp = tempfile.mkdtemp(prefix="lift1938")
    idx = json.load(open(idxp, encoding="utf-8"))
    for key, meta in idx["images"].items():
        path = os.path.join(tmp, key + ".dll")
        with gzip.open(os.path.join(fix, meta["file"]), "rb") as src, open(path, "wb") as dst:
            shutil.copyfileobj(src, dst)
        meta["path"] = path
    old_c2 = os.environ.get("C2_BUILD")
    try:
        import lift2il64 as L
        import ehinfo64
        imgs = {k: L.Image(m["path"]) for k, m in idx["images"].items()}

        def fn(key, name):
            return next(f for f in idx["images"][key]["functions"] if f["name"] == name)

        def unit(key, name, opts=None):
            f = fn(key, name)
            return L.unit(imgs[key], int(f["address"], 16), f["size"], opts)[0]

        errs = []
        for key in ("probes", "avx", "tls"):
            for f in idx["images"][key]["functions"]:
                try:
                    L.unit(imgs[key], int(f["address"], 16), f["size"])
                except Exception as e:
                    errs.append((key, f["name"], str(e)[:60]))
        check("lift 19.38 x64: every probes/avx/tls fixture function lifts without Unsupported", errs, [])
        g = unit("probes", "gcd")
        check("lift 19.38 x64: cdq does not shadow the idiv dividend (gcd uses the copied a0)",
              "(int)(v1002) % (int)(v1001)" in g and "a0 = (unsigned int)(v1001);" in g, True)
        c = unit("probes", "clz32")
        cb = c[c.index("int FUN_"):]
        check("lift 19.38 x64: bsr zero-default selects the cmov arm as the helper's old value",
              re.search(r"_c2_bsr32\(\(unsigned int\)\(a0\), v\d+\)", c) is not None and "?" not in cb, True)
        b = unit("probes", "bitscanf")
        bb = b[b.index("int FUN_"):]
        check("lift 19.38 x64: bsf zero-default selects the cmov arm as the helper's old value",
              re.search(r"_c2_bsf32\(\(unsigned int\)\(a0\), v\d+\)", b) is not None and "?" not in bb, True)
        mh = unit("probes", "mulhi")
        check("lift 19.38 x64: __mulh arguments in cl's lowering order (a0 first, a1 second)",
              "__mulh((__int64)(a0), v" in mh, True)
        dm, fmx = unit("probes", "fmin_"), unit("probes", "fmaxf_")
        check("lift 19.38 x64: scalar minsd/maxsd/minss/maxss as the source ternary",
              (" < (double)(a1)) ? (double)(a0) : (double)(a1)" in dm and
               " > (float)(a1)) ? (float)(a0) : (float)(a1)" in fmx), True)
        va, v8 = unit("probes", "vaddssm"), unit("avx", "vaddssm")
        check("lift 19.38 x64: VEX/SSE scalar add on a vector web -> _mm_add_ss (not a scalar float)",
              "_mm_add_ss(" in va and "_mm_add_ss(" in v8, True)
        tls, tls2 = unit("tls", "tlsget", {"tlsdef": 1}), unit("tls", "tlsset", {"tlsdef": 1})
        tls_ext = unit("tls", "tlsget")
        tm = idx["images"]["tls"]["tls"]
        check("lift 19.38 x64: TLS tlsdef variant defines the variable (no 19.38 extern TLS init guard); "
              "default keeps extern",
              ("__declspec(thread) unsigned char g_" in tls and "[1] = {0};" in tls and
               "extern __declspec(thread)" not in tls and
               "__declspec(thread) unsigned char g_" in tls2 and
               "extern __declspec(thread)" in tls_ext and
               imgs["tls"].tls_start() == int(tm["tls_start"], 16)), True)
        ef = fn("eh", "f")
        eva = int(ef["address"], 16)
        info = ehinfo64.eh_info(imgs["eh"], eva)
        try_text = unit("eh", "f", {"eh": "try"})
        cleans = [s.get("cleanup", {}).get("calls", [{}])[0] for s in (info or {}).get("states", [])
                  if s.get("cleanup")]
        check("lift 19.38 x64: FH4 FuncInfo4 decodes (states, fh4-dtor cleanup, try map); try wrapper offered",
              bool(info and info["fh"] == 4 and info["max_state"] == 3 and len(info["tries"]) == 1 and
                   L.Lifter(imgs["eh"], eva, ef["size"]).is_eh() and cleans and
                   cleans[0].get("via") == "fh4-dtor" and "try {" in try_text and "catch (...)" in try_text),
              True)
        gf = fn("gs", "gsum")
        gva = int(gf["address"], 16)
        glf = L.Lifter(imgs["gs"], gva, gf["size"])
        glf.run()
        gsm = idx["images"]["gs"]["gs"]
        check("lift 19.38 x64: /GS prologue/epilogue verified; cookie and checker VAs passed to x64check",
              (glf.gs_cookie_fo is not None and bool(glf.gs_insns) and
               glf.gs_names.get("__security_cookie") == int(gsm["cookie"], 16) and
               glf.gs_names.get("__security_check_cookie") == int(gsm["checker"], 16)), True)
    finally:
        if old_c2 is None:
            os.environ.pop("C2_BUILD", None)
        else:
            os.environ["C2_BUILD"] = old_c2
    cl = os.path.join(HERE, "work", "toolchain", "c2-19.38.33145-x64", "VC", "Bin", "cl.exe")
    if not os.path.exists(cl):
        skip("lift 19.38 x64: live lift2il64 check MATCH (probes/avx/tls)",
             "19.38 toolchain not set up under work/toolchain")
        return
    env = dict(os.environ, C2SCOPE_NO_UPDATE_CHECK="1", C2TRACE_REMOTE="0", MSVC_REMOTE="0")
    env.pop("C2_CL64", None)
    env.setdefault("C2_TOOLCHAIN_DIR", os.path.join(HERE, "work", "toolchain"))
    picks = {"probes": ["add3", "branchy", "clamp", "calls2", "gcd", "popcnt32", "clz32", "bitscanf", "mulhi",
                        "fmin_", "fmaxf_", "div64", "vaddssm", "vcall"],
             "avx": ["vadd4", "vadd8", "vaddssm", "vbcast", "vfma8", "vstore"],
             "tls": ["tlsget", "tlsset"]}
    jobs = []
    for key, names in picks.items():
        meta = idx["images"][key]
        fls = ",".join(meta["flags"])
        for name in names:
            f = next(x for x in meta["functions"] if x["name"] == name)
            jobs.append((key, name, f["address"], f["size"], fls, meta["path"]))

    def run(job):
        key, name, addr, size, fls, dll = job
        r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "lift2il64.py"), "check", addr,
                            "--binary", dll, "--size", str(size), "--flags", fls, "--work",
                            os.path.join(tmp, "w_%s_%s" % (key, name)), "--c2", "19.38"],
                           capture_output=True, text=True, cwd=HERE, env=env)
        first = (r.stdout.splitlines() or [""])[0]
        return name, r.returncode, first

    with ThreadPoolExecutor(4) as ex:
        got = list(ex.map(run, jobs))
    bad = [(name, rc, first) for name, rc, first in got if rc != 0 or not first.startswith("MATCH")]
    check("lift 19.38 x64: byte-exact MATCH on %d fixture functions "
          "(integer/loops/calls/floats/bit ops/AVX2/TLS)" % len(jobs), bad, [])


def xdata_tests():
    """tools/xdata.py offline (docs in the tool docstring): .pdata parsing, the fragment tiling walk,
    CHAININFO payload decoding and the ICF twin census on synthetic bytes. No image, no compile."""
    import xdata as X
    ents = [(0x100, 0x110, 0x500), (0x110, 0x112, 0x520), (0x112, 0x130, 0x540), (0x200, 0x210, 0x560)]
    check("xdata: .pdata entries parse (begin, end, unwind)", X.entries(b"".join(
        X.RT.pack(*e) for e in ents)), ents)
    frags = X.body_fragments(ents, 0x100)
    check("xdata: a /GL+LTCG body's fragments tile begin->end (one entry per function is the plain layout)",
          (len(frags), [f[0] for f in frags], X.body_fragments(ents, 0x200)[0][0]),
          (3, [0x100, 0x110, 0x112], 0x200))
    mm = bytearray(0x1000)
    u = 0x400
    mm[u] = 0x20                       # version 0, flags CHAININFO (0x4 in the high 5 bits), no codes
    mm[u + 4:u + 16] = X.RT.pack(0x300, 0x310, 0x600)
    check("xdata: a CHAININFO unwind's payload names the body it chains to",
          X.chain_target(mm, u), 0x300)
    mm[u] = 0x00                       # same bytes, flags 0
    check("xdata: a plain unwind has no chain", X.chain_target(mm, u), None)
    mm[u] = 0x21                       # version 1 + CHAININFO: the version bits do not disturb the flags
    check("xdata: the version bits do not make a chain (or break one)",
          X.chain_target(mm, u), 0x300)
    mm[u] = 0x20                       # count 3 unwind codes: the payload sits behind them, aligned
    mm[u + 2] = 3
    mm[u + 12:u + 24] = X.RT.pack(0x300, 0x310, 0x600)
    check("xdata: CountOfUnwindCodes (byte 2) moves the payload",
          X.chain_target(mm, u), 0x300)
    # ICF: two bodies with an identical 64-byte prefix are one twin; the other two are distinct
    body = bytes(range(0x40)) + b"\xcc" * 0x40
    mm2 = bytearray(0x200)
    mm2[0x000:0x080] = body
    mm2[0x080:0x100] = body                        # entry 1 = entry 0's bytes: one twin
    mm2[0x100:0x180] = bytes(0x80)
    mm2[0x180:0x200] = bytes(range(0x40, 0x80)) + bytes(0x40)
    ic = [(0, 0x80, 0), (0x80, 0x100, 0), (0x100, 0x180, 0), (0x180, 0x200, 0)]
    n, twins = X.icf_twins(mm2, ic, 4)
    check("xdata: the ICF twin census counts bodies sharing an earlier body's 64-byte prefix",
          (n, twins), (4, 1))


def callform_tests():
    """tools/callform.py (docs/c2/callform.md): the call-dispatch-form census of two listings, the
    structure-vs-registers discriminator. Offline, no compile."""
    import io, contextlib, callform as C
    d = tempfile.mkdtemp()

    def listing(name, lines):
        p = os.path.join(d, name)
        open(p, "w").write("\n".join(lines) + "\n")
        return p

    def run(a, b=None, *opts):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            C.main([a] + ([b] if b else []) + list(opts))
        return buf.getvalue()

    orig = listing("orig.s", [
        "00000000 call qword ptr [rax]",                 # slot 0: the teardown pair
        "00000005 call qword ptr [rax]",
        "0000000a call qword ptr [r8 + 0x18]",           # slot 3
        "0000000f call qword ptr [rax + 0x20]",          # slot 4
        "00000014 call qword ptr [rip -> __imp_TlsGetValue]",
        "00000019 call ?f@@YAHXZ",
        "0000001e mov eax, 1",                           # no call: not counted
    ])
    # the 7231 draft: the two teardown calls absent, everything else at the same counts
    missing = listing("missing.s", [
        "0000000a call qword ptr [rax + 0x18]",
        "0000000f call qword ptr [rax + 0x20]",
        "00000014 call qword ptr [rip]",                 # unresolved thunk name
        "00000019 call FUN_1804d7200",                   # unresolved direct name
    ])
    out = run(orig, missing)
    check("callform: a missing teardown block is one slot-0 form delta, not scattered replacements",
          ("call [reg] (slot 0)" in out, "2     0    -2" in out,
           "missing virtual-dtor element teardown" in out, "structural lead" in out),
          (True, True, True, True))
    # the same calls through other registers, with both names unresolved on the second side
    equal = listing("equal.s", [
        "00000000 call qword ptr [r8]",
        "00000005 call qword ptr [rax]",
        "0000000a call qword ptr [rax + 0x18]",
        "0000000f call qword ptr [rax + 0x20]",
        "00000014 call qword ptr [rip]",
        "00000019 call FUN_1804d7200",
    ])
    check("callform: register spelling (rax vs r8) is not a finding",
          "allocator spelling, not a finding" in run(orig, equal, "--targets"), True)
    check("callform: an equal census says the byte gap is the allocator, not structure",
          "the call census is identical in every dispatch form" in run(orig, equal), True)
    # devirtualisation: the same slot-0 calls, but two extra direct dtor calls on the second side
    dev = listing("dev.s", open(equal).read().splitlines() +
                  ["0000001e call ??1Foo@@UEAA@XZ", "00000023 call ??1Foo@@UEAA@XZ"])
    devout = run(orig, dev)
    check("callform: a devirtualised destructor shows as a direct delta naming ??1...",
          ("devirtualised destructor(s): ??1Foo@@UEAA@XZ" in devout,
           "structural lead" in devout), (True, True))
    check("callform: unresolved FUN_ vs mangled names are paired as a listing artifact",
          "pairs with FUN_1804d7200 by count: symbol-resolution artifact" in
          run(orig, dev, "--targets"), True)
    reg = os.path.join(d, "reg.json")
    json.dump({"symbols": {"?callee@@YAXXZ": "0x180507190"}}, open(reg, "w"))
    sa = listing("sa.s", ["00000000 call FUN_180507190", "00000005 call FUN_180507190",
                          "0000000a call ?z@@YAXXZ"])
    sb = listing("sb.s", ["00000000 call FUN_180507190", "00000005 call ?z@@YAXXZ"])
    check("callform: --syms resolves a FUN_ placeholder on both sides to one callee",
          "(both sides resolve to ?callee@@YAXXZ)" in run(sa, sb, "--targets", "--syms", reg), True)
    sc = listing("sc.s", ["00000000 call FUN_180507190", "00000005 call ?other@@YAXXZ"])
    se = listing("se.s", ["00000000 call ?callee@@YAXXZ", "00000005 call ?other@@YAXXZ",
                          "0000000a call ?other@@YAXXZ"])
    check("callform: --syms binds a cross-spelling pair as confirmed, not an artifact",
          "resolves to ?callee@@YAXXZ: the same callee" in run(sc, se, "--targets", "--syms", reg), True)
    dt = run(orig, dev, "--targets", "--syms", reg)
    dtor = [l for l in dt.splitlines() if "??1Foo" in l]
    check("callform: a mangled destructor is a finding, never an artifact partner",
          bool(dtor) and all("pairs with" not in l for l in dtor), True)
    plus = listing("plus.s", ["+0x0000 call qword ptr [rax]", "+0x0005 call [rip -> __imp_TlsGetValue]"])
    check("callform: +0xN listings and a census of one listing",
          ("2 calls, 2 forms" in run(plus), "call [reg] (slot 0)" in run(plus)), (True, True))


def neartriage_split_checks(d, emit):
    """neartriage on a split function: an object's cold part, --by-case (neartriage_tests, x64_table_tests)."""
    import io, contextlib, struct, coff, neartriage as N

    def name(r):
        return r["class"] + ("/" + r["sub"] if r.get("sub") else "")
    # -- MSVC-2012-Decomp's report (2026-12-21) --
    # an object's cold part: .text$zy, a COMDAT associated with the function's section; no symbol names it
    def split_obj(path, shared=False, stray=False):
        """f: test ecx,ecx; jne COLD; xor eax,eax; BACK: ret   COLD: mov eax,1; jmp BACK   (g, h: with shared, two more
        functions; their cold parts in the same section, not associated). stray: nothing jumps to the cold part."""
        x64 = N.X64
        hot = bytes.fromhex("85c9" "0f8500000000" "33c0" "c3")
        cold = bytes.fromhex("b801000000" "e900000000")
        if stray:
            hot = bytes.fromhex("85c9" "7502" "33c0" "c3" "90909090")
        n = 2 if shared else 1
        secs = [(b".text", hot, [(4, 2 * k + n + 1, 4 if x64 else 0x14)][:not stray]) for k in range(n)]
        cb = cold * n
        secs.append((b".text$zy", cb, [(10 * k + 6, 2 * k + n + 2, 4 if x64 else 0x14) for k in range(n)]))
        S = lambda name, v, sec, typ, cls_, aux=0: struct.pack("<8sIhHBB", name, v, sec, typ, cls_, aux)
        syms = b"".join(S(b"f%d" % k, 0, k + 1, 0x20, 2) for k in range(n))
        syms += S(b"$pad", 0, 1, 0, 3)
        for k in range(n):
            syms += S(b"$C%d" % k, 10 * k, n + 1, 0, 6) + S(b"$B%d" % k, 10, k + 1, 0, 6)
        if not shared:
            syms += S(b".text$zy", 0, n + 1, 0, 3, 1) + struct.pack("<IHHIHBxxx", len(cb), 1, 0, 0, 1, 5)
        nsym = len(syms) // 18
        at = 20 + 40 * len(secs)
        head, body = b"", b""
        for name, code, rel in secs:
            head += struct.pack("<8sIIIIIIHHI", name, 0, 0, len(code), at + len(body), at + len(body) + len(code), 0, len(rel), 0,
                                0x60001020)
            body += code + b"".join(struct.pack("<IIH", *r) for r in rel)
        with open(path, "wb") as f:
            f.write(struct.pack("<HHIIIHH", 0x8664 if x64 else 0x14c, len(secs), 0, at + len(body), nsym, 0, 0) + head + body +
                    syms + struct.pack("<I", 4))
    so = os.path.join(d, "split.obj")
    split_obj(so)
    lo = N.read_draft(so, "f0")[0]
    check("neartriage: an object's cold part (.text$zy, associated) follows the hot part, the jumps between them resolved",
          ([x[:2] for x in lo.decoded], lo.cold),
          ([("test", "ecx, ecx"), ("jne", "0x10"), ("xor", "eax, eax"), ("ret", ""), ("mov", "eax, 1"), ("jmp", "0xa")], 4))
    split_obj(so, shared=True)
    ob = coff.Object(so)
    check("neartriage: two functions' cold parts in one section are told apart by the jumps",
          (ob.cold("f0"), ob.cold("f1")), (([(2, 0, 10)], []), ([(2, 10, 20)], [])))
    split_obj(so, stray=True)
    r = N.triage(N.read_draft(so, "f0")[0], N.read_draft(so, "f0")[0])
    check("neartriage: a section of the function nothing leads to is reported, not left out silently",
          (len(r["notes"]), "10 bytes) belongs to f0" in r["notes"][0]), (2, True))
    # which test makes a row `structure`
    blk = lambda k: ["mov eax, dword ptr [esi + 0x%x]" % (16 * k + 16), "add eax, 0x%x" % (k + 16), "mov dword ptr [edi + 0x%x], eax"
                     % (16 * k + 16), "test al, 0x%x" % (k + 1)]
    many = [x for k in range(12) for x in blk(k)]
    turned = [x for k in reversed(range(12)) for x in blk(k)]
    asm = lambda t: "".join("%08x  %s\n" % (0x401000 + 4 * k, x) for k, x in enumerate(t))

    def texts(x, y):
        got = []
        for t in (x, y):
            q = os.path.join(d, "st.s")
            open(q, "w").write(asm(t))
            got.append(N.read_draft(q)[0])
        r = N.triage(*got)
        return r["class"], r["detail"][0]
    a, b = texts(many + ["ret"], turned + ["ret"]), texts(many + ["ret"], many[:16] + ["ret"])
    check("neartriage: `structure` names the test that made it: too few pairs in order, or too much on one side",
          (a[0], a[1].startswith("only ") and "under half" in a[1] and " 0 are on one side only" in a[1], b[0],
           b[1].startswith("32 instructions on one side only, 65%")), ("structure", True, "structure", True))
    if not N.X64:
        q = os.path.join(d, "nt.s")
        open(q, "w").write(asm(many))
        run = lambda *w: subprocess.run([sys.executable] + list(w), capture_output=True, text=True,
                                        env=dict(os.environ, C2_BUILD="17.00-x86"))
        tl = os.path.dirname(N.__file__)
        x = run(os.path.join(tl, "neartriage.py"), q, q)
        y = run("-c", "import sys; sys.path.insert(0, %r); import neartriage" % tl)
        check("neartriage: no note about events a build has no hooks for; a tool that imports it keeps them",
              ("match" in x.stdout, x.stderr, "events are not ported" in y.stderr), (True, "", True))
    # --by-case: the cases of a switch, placed in another order in the draft
    def sw(order, body, inv=False, table=True, name="sw.s", n=5, lo_=3):
        """switch (x) { case 3: case 4: case 5: case 6: case 7: default } with a byte table; 4 and 6 share a case"""
        r = "er"[N.X64]
        b = [(None, "push", r + "si"), (None, "mov", r + "si, " + r + "cx"), (None, "mov", "eax, dword ptr [%ssi]" % r),
             (None, "sub", "eax, %d" % lo_), (None, "cmp", "eax, %d" % (n - 1)), (None, "ja", "@D")]
        b += [(None, "movzx", "ecx, byte ptr [eax + 0x402010]"), (None, "jmp", "dword ptr [ecx*4 + 0x402000]")] if not N.X64 else [
            (None, "lea", "rdx, [rip - 0x101c]"), (None, "movzx", "ecx, byte ptr [rdx + rax + 0x2010]"),
            (None, "mov", "eax, dword ptr [rdx + rcx*4 + 0x2000]"), (None, "add", "rax, rdx"), (None, "jmp", "rax")]
        for k in order:
            b += [(l,) + tuple((t + " ").split(" ", 1)) for l, t in body[k]]
        b += [("J", "mov", "dword ptr [%ssi + 8], eax" % r), (None, "pop", r + "si"), (None, "ret", "")]
        if inv:                                 # case B's branch the other way round, its arms exchanged
            k = next(k for k, x in enumerate(b) if x[0] == "B")
            b[k + 1:k + 6] = [(None, "je", "@B2"), (None, "mov", "eax, 0x15"), (None, "jmp", "@J"), ("B2", "mov", "eax, 0x14"),
                              (None, "jmp", "@J")]
        lab = {l: 0x401000 + 4 * k for k, (l, _m, _o) in enumerate(b) if l}
        q = os.path.join(d, name)
        open(q, "w").write(emit(b) + ("#table 00402000 %08x %08x %08x %08x\n#btable 00402010 0 1 2 1 3\n" % tuple(
            lab[x] for x in "ABCE") if table else ""))
        return q
    r_ = "er"[N.X64]
    body = {"A": [("A", "mov eax, dword ptr [%ssi + 0x10]" % r_), (None, "add eax, 7"), (None, "jmp @J")],
            "B": [("B", "test byte ptr [%ssi + 4], 1" % r_), (None, "jne @B2"), (None, "mov eax, 0x14"), (None, "jmp @J"),
                  ("B2", "mov eax, 0x15"), (None, "jmp @J")],
            "C": [("C", "mov ecx, dword ptr [%ssi + 0x14]" % r_), (None, "lea eax, [%scx + 2]" % r_), (None, "jmp @J")],
            "E": [("E", "mov eax, dword ptr [%ssi + 0x18]" % r_), (None, "shl eax, 2"), (None, "ret")],
            "D": [("D", "xor eax, eax"), (None, "jmp @J")]}
    other = dict(body, C=[(l, t.replace("ecx", "edx").replace("rcx", "rdx")) for l, t in body["C"]],
                 A=[(l, t.replace("7", "9")) for l, t in body["A"]])
    import neartriage_cases as NC
    o1, o2 = sw("ABCED", body, name="s1.s"), sw("DECBA", other, inv=True, name="s2.s")
    rs, notes, n = NC.run(N.read_orig(o1), N.read_draft(o2)[0], {})
    check("neartriage --by-case: rows by case value, shared cases together, whatever the order and the jcc's polarity",
          ({r["name"]: name(r) for r in rs}, [x for x in notes if "another order" not in x], n),
          ({"outside": "match", "case 3": "values", "case 4,6": "match", "case 5": "registers/scratch", "case 7": "match",
            "default": "match"}, [], 1))
    # the bodies' order: the original's A B C E D (cases 3, 4+6, 5, 7, default) against the draft's D E C B A
    od = [x for x in notes if "another order" in x]
    check("neartriage --by-case: case bodies laid out in another order: one note, first, the original's order beside the "
          "draft's and the advice to reorder the `case` labels",
          (len(od), notes[:1] == od, [l.strip() for l in od[0].split("\n")[1:3]] if od else None,
           "reorder the `case` labels" in od[0] if od else None, "3: 1. in the original, 5. in the draft" in od[0] if od else None),
          (1, True, ["original: 3, 4,6, 5, 7, default", "draft:    default, 7, 5, 4,6, 3"], True, True))
    rs2, notes2, _n = NC.run(N.read_orig(o1), N.read_draft(sw("ABCED", other, inv=True, name="s5.s"))[0], {})
    check("neartriage --by-case: the same order on both sides (other registers, a branch inverted): no order note",
          [x for x in notes2 if "another order" in x], [])
    rs2, notes2, _n = NC.run(N.read_orig(o1), N.read_draft(sw("ACBED", body, name="s6.s"))[0], {})
    check("neartriage --by-case: two neighbouring bodies exchanged and nothing else: every row a match, the order note names "
          "the two",
          ({name(r) for r in rs2}, [x.split("moved:")[1].strip() for x in notes2 if "another order" in x]),
          ({"match"}, ["4,6: 2. in the original, 3. in the draft; 5: 3. in the original, 2. in the draft"]))
    st = dict(N.triage(N.read_orig(o1), N.read_draft(o2)[0], {}), **{"class": "structure"})
    nx = NC.structure_next(N.next_step(st, {}), {})
    check("neartriage --by-case: a `structure` row's next step names lift, callset and the variant search (rwsweep, tsweep)",
          [w in nx for w in ("lift.py", "callset.py", "rwsweep.py", "tsweep.py")] + [nx.count("callset.py")], [True] * 4 + [1])
    buf, js = io.StringIO(), os.path.join(d, "bc.json")
    with contextlib.redirect_stdout(buf):
        N.main([o1, o2, "--by-case", "--json", js])
    check("neartriage --by-case: the table and the batch summary, the same in --json",
          ("case 4,6" in buf.getvalue(), "6 near misses: match 4, " in buf.getvalue(), len(json.load(open(js))["rows"])), (True, True, 6))
    rs, notes, n = NC.run(N.read_orig(sw("ABCED", body, table=False, name="s3.s")), N.read_draft(o2)[0], {})
    check("neartriage --by-case: an original without its table's contents asks for them", (n, "--image" in notes[0]), (0, True))
    moved = dict(body, A=body["A"][:2] + [(None, "jmp @C")])
    rs, notes, n = NC.run(N.read_orig(o1), N.read_draft(sw("ABCED", moved, name="s4.s"))[0], {})
    got = {r["name"]: r for r in rs}
    check("neartriage --by-case: a case that goes on into another case is no match", got["case 3"]["class"] != "match", True)


def x64_table_tests():
    """The two groups above with x64 code: tables of image-relative entries, an AMD64 object."""
    if not X64:
        return
    def emit(body):
        lab = {l: 0x401000 + 4 * k for k, (l, _m, _o) in enumerate(body) if l}
        return "".join("%08x  %s  %s\n" % (0x401000 + 4 * k, mn, re.sub(r"@(\w+)", lambda m: "0x%x" % lab[m.group(1)], ops))
                       for k, (_l, mn, ops) in enumerate(body))
    d = tempfile.mkdtemp()
    bdiff_table_checks(d)
    neartriage_split_checks(d, emit)


def neartriage_tests():
    """tools/neartriage.py (docs/c2/neartriage.md): the listing-only near-miss triage. A synthetic function (no game
    bytes) against hand-made drafts, one per class, plus the perturbations of the synthetic-validation set, a /FAsc
    listing and a batch manifest. Offline, no compile."""
    import io, contextlib, random, neartriage as N, c2build
    d = tempfile.mkdtemp()

    def emit(body, base=0x401000):
        """orig.s text of [(label or None, mnemonic, operands)] with `@L` jump targets resolved."""
        va, lab = {}, {}
        for k, (l, mn, ops) in enumerate(body):
            va[k] = base + 4 * k
            if l:
                lab[l] = va[k]
        return "".join("%08x  %s  %s\n" % (va[k], mn, re.sub(r"@(\w+)", lambda m: "0x%x" % lab[m.group(1)], ops))
                       for k, (l, mn, ops) in enumerate(body))

    F = [(None, "push", "ebx"), (None, "push", "esi"), (None, "push", "edi"), (None, "sub", "esp, 0x10"),
         (None, "mov", "esi, ecx"), (None, "mov", "edi, dword ptr [esp + 0x20]"), (None, "xor", "ebx, ebx"),
         (None, "mov", "dword ptr [esp + 4], ebx"), (None, "mov", "dword ptr [esp + 8], edi"),
         (None, "cmp", "esi, edi"), (None, "jl", "@ELSE"),
         (None, "mov", "eax, dword ptr [esi + 8]"), (None, "add", "eax, dword ptr [esi + 0xc]"),
         (None, "mov", "ecx, dword ptr [edi + 4]"), (None, "mov", "edx, dword ptr [esi + ecx]"),
         (None, "push", "edx"), (None, "push", "eax"), (None, "call", "0x402000"), (None, "add", "esp, 8"),
         (None, "jmp", "@JOIN"),
         ("ELSE", "fld", "dword ptr [esi + 0x10]"), (None, "fmul", "dword ptr [esi + 0x14]"),
         (None, "fsub", "dword ptr [esp + 4]"), (None, "fstp", "dword ptr [esp + 0xc]"),
         (None, "mov", "ecx, dword ptr [esp + 0xc]"), (None, "mov", "dword ptr [edi], ecx"),
         ("JOIN", "mov", "eax, dword ptr [esp + 8]"), (None, "inc", "ebx"), (None, "test", "eax, ecx"),
         (None, "cmp", "ebx, 0x10"), (None, "jl", "@JOIN"),
         (None, "mov", "eax, ebx"), (None, "add", "esp, 0x10"), (None, "pop", "edi"), (None, "pop", "esi"),
         (None, "pop", "ebx"), (None, "ret", "4")]
    orig = os.path.join(d, "orig.s")
    open(orig, "w").write(emit(F))
    O = N.read_orig(orig)

    def types(orig_body, draft_body):
        """The facts `value types:` names, without counts and places."""
        q = [os.path.join(d, x) for x in ("ty_o.s", "ty_d.s")]
        for path, b in zip(q, (orig_body, draft_body)):
            open(path, "w").write(emit(b))
        r = N.triage(N.read_orig(q[0]), N.read_draft(q[1])[0], {})
        return [re.sub(r" \(.*| \d+/\d+", "", t) for t in r["types"]]
    I = lambda *x: [(None,) + tuple(y.split(" ", 1)) for y in x]
    head, tail = I("sub esp, 0x10", "mov esi, ecx"), I("add esp, 0x10", "ret 4")
    narrow = head + I("mov dword ptr [esp + 4], eax", "call 0x402000", "cmp byte ptr [esp + 4], al", "sar edx, 4") + tail
    wide = head + I("mov dword ptr [esp + 4], eax", "call 0x402000", "cmp dword ptr [esp + 4], eax", "shr edx, 4") + tail
    more = head + I("mov dword ptr [esp + 4], eax", "call 0x402000", "cmp byte ptr [esp + 4], al", "cmp byte ptr [esp + 4], cl",
                    "cmp edx, eax", "sar edx, 4", "sar ecx, 4") + tail
    check("neartriage value types: narrow against wide compares, a dword local read as a byte, sar against shr, whatever the "
          "class; more code of both kinds, and a function against itself, say nothing",
          (types(narrow, wide), types(narrow, more), types(F, F)),
          (["8-bit compare, 32-bit compare", "sar, shr", "dword local read as a byte"], [], []))

    def cls(body, text=None):
        p = os.path.join(d, "draft.s")
        open(p, "w").write(text if text is not None else emit(body))
        r = N.triage(O, N.read_draft(p)[0], dict(orig=orig))
        return r["class"] + ("/" + r["sub"] if r.get("sub") else "")

    def edit(*changes, swap=None, drop=None, insert=None):
        b = [list(x) for x in F]
        for k, mn, ops in changes:
            b[k][1:] = [mn or b[k][1], ops if ops is not None else b[k][2]]
        if swap is not None:
            b[swap], b[swap + 1] = b[swap + 1], b[swap]
        if drop is not None:
            del b[drop]
        if insert is not None:
            b.insert(insert[0], [None] + list(insert[1:]))
        return [tuple(x) for x in b]

    def rename(body, a, b, lo=0, hi=None, keep_pushpop=True):
        m = {a: b, b: a}
        out = []
        for k, (l, mn, ops) in enumerate(body):
            if lo <= k < (hi if hi is not None else len(body)) and not (keep_pushpop and mn in ("push", "pop")):
                ops = re.sub(r"\b(e[a-d]x|esi|edi)\b", lambda q: m.get(q.group(1), q.group(1)), ops)
            out.append((l, mn, ops))
        return out

    check("neartriage: identical listings are a match", cls(F), "match")
    check("neartriage: esi and edi trade values: callee-saved registers, `cmp edi, esi` a rename",
          cls(rename(F, "esi", "edi")), "registers/callee-saved")
    check("neartriage: eax and edx trade places between two calls: scratch registers",
          cls(rename(F, "eax", "edx", 11, 17, keep_pushpop=False)), "registers/scratch")
    check("neartriage: `cmp edi, esi` + jg for `cmp esi, edi` + jl: operand order (compare)",
          cls(edit((9, None, "edi, esi"), (10, "jg", None))), "operand-order/compare")
    check("neartriage: [ecx + esi] for [esi + ecx]: operand order (sib, addrwhy)",
          cls(edit((14, None, "edx, dword ptr [ecx + esi]"))), "operand-order/sib")
    check("neartriage: the two loads of an add exchanged: operand order",
          cls(edit((11, None, "eax, dword ptr [esi + 0xc]"), (12, None, "eax, dword ptr [esi + 8]"))),
          "operand-order/commutative")
    check("neartriage: fsubr for fsub: operand order (x87)", cls(edit((22, "fsubr", None))), "operand-order/x87")
    check("neartriage: two stores of one shape issued the other way round: issue order", cls(edit(swap=7)),
          "issue-order")
    check("neartriage: a load moved past an inc in its block: issue order", cls(edit(swap=26)), "issue-order")
    b = [list(x) for x in F]
    b.insert(9, [None] + b.pop(11)[1:])
    check("neartriage: a load hoisted above the compare into the block before: motion",
          cls([tuple(x) for x in b]), "motion")
    sl = [(l, mn, ops.replace("[esp + 4]", "[esp + X]").replace("[esp + 8]", "[esp + 4]")
           .replace("[esp + X]", "[esp + 8]")) for l, mn, ops in F]
    check("neartriage: two frame slots exchanged: slots", cls(sl), "slots")
    check("neartriage: sub esp, 0x14: frame size",
          cls(edit((3, None, "esp, 0x14"), (32, None, "esp, 0x14"), (5, None, "edi, dword ptr [esp + 0x24]"))),
          "frame-size")
    inv = F[:10] + [(None, "jge", "@THEN")] + F[20:26] + [(None, "jmp", "@JOIN")] + \
        [("THEN",) + F[11][1:]] + F[12:19] + F[26:]
    check("neartriage: the branch inverted and its arms exchanged: block order", cls(inv), "block-order")
    check("neartriage: one mov missing: instruction count", cls(edit(drop=31)), "count")
    check("neartriage: one call missing: calls", cls(edit(drop=17)), "calls")
    check("neartriage: a member displacement differs: values",
          cls(edit((21, None, "dword ptr [esi + 0x18]"))), "values")
    check("neartriage: an fxch more: x87-fxch", cls(edit(insert=(21, "fxch", "st(1)"))), "x87-fxch")
    pp = [(None, "push", "ebp")] + F[:35] + [(None, "pop", "ebp")] + F[35:]
    check("neartriage: one more saved register pushed and popped: saved-set", cls(pp), "saved-set")
    check("neartriage: an alignment pad before the loop: pad", cls(edit(insert=(26, "lea", "ecx, [ecx]"))), "pad")
    st = [(None, "mov", "eax, %d" % k) for k in range(30)] + [(None, "ret", "")]
    check("neartriage: another function altogether: structure", cls(st), "structure")
    T = [(None, "push", "esi"), (None, "cmp", "ecx, 0"), (None, "je", "@Z"), (None, "mov", "eax, 1"),
         (None, "jmp", "@X"), ("Z", "xor", "eax, eax"), ("X", "pop", "esi"), (None, "ret", "")]
    T2 = T[:4] + [(None, "pop", "esi"), (None, "ret", "")] + T[5:]
    tp = os.path.join(d, "t.s")
    open(tp, "w").write(emit(T))
    p2 = os.path.join(d, "t2.s")
    open(p2, "w").write(emit(T2))
    check("neartriage: a tail copied where the original jumps to it: tail-merge",
          N.triage(N.read_orig(tp), N.read_draft(p2)[0])["class"], "tail-merge")
    # the perturbations the synthetic validation uses: class known by construction
    rows = N.parse_s(orig)
    got = {}
    for kind in ("saved", "cmp", "sib", "fsub", "order", "slot", "frame", "invert", "delete", "call", "value",
                 "fxch", "pad", "headorder"):
        text = N.perturb(rows, kind, random.Random(1))
        c = cls(None, text) if text else "no site"
        got[kind] = (N.EXPECT[kind] in (c, c.split("/")[0]), c)
    check("neartriage: every perturbation of the fixture is classified as made",
          sorted((k, c) for k, (ok, c) in got.items() if not ok), [])
    # a /FAsc listing (code bytes) as the draft: the PROC picked by the original's address
    lst = os.path.join(d, "f.asm")
    open(lst, "w").write("_TEXT\tSEGMENT\n?g@@YAHXZ PROC\t\t\t\t\t; g\n  00000\t33 c0\t\t xor\t eax, eax\n"
                         "  00002\tc3\t\t ret\t 0\n?g@@YAHXZ ENDP\n"
                         "?f_00401000@@YAHPAH@Z PROC\t\t\t\t\t; f, COMDAT\n"
                         "  00000\t8b 41 04\t mov\t eax, DWORD PTR [ecx+4]\n  00003\t2b 01\t\t sub\t eax, DWORD PTR [ecx]\n"
                         "  00005\tc3\t\t ret\t 0\n?f_00401000@@YAHPAH@Z ENDP\n_TEXT\tENDS\nEND\n")
    o2 = os.path.join(d, "o2.s")
    open(o2, "w").write("00401000  mov  eax, dword ptr [ecx + 4]\n00401003  sub  eax, dword ptr [ecx]\n"
                        "00401005  ret  \n")
    o3 = os.path.join(d, "o3.s")
    open(o3, "w").write("00401000  mov  edx, dword ptr [ecx + 4]\n00401003  sub  edx, dword ptr [ecx]\n"
                        "00401005  ret  \n")
    a2, a3 = N.read_orig(o2), N.read_orig(o3)
    lst2, f2 = N.read_draft(lst, None, a2.va0)
    ncolor = c2build.table() is not None and c2build.name().startswith("17.00")     # its x86 build has no `scratch`
    if not N.X64:           # x86 code bytes
        check("neartriage: /FAsc listing: the PROC named after the address, a match against its orig.s",
              (f2, N.triage(a2, lst2)["class"]), ("?f_00401000@@YAHPAH@Z", "match"))
        r3 = N.triage(a3, lst2, dict(src="f.cpp", func="f", orig=o3, flags="/O2"))
        check("neartriage: /FAsc listing: eax for edx is a scratch register, next step `c2trace.py scratch`",
              (r3["class"], r3["sub"], re.sub(r" --c2 \S+", "", r3["next"]).startswith(
                  "uv run tools/%s f.cpp --func f --why -- /O2" % ("c2ncol.py" if ncolor else "c2trace.py scratch"))),
              ("registers", "scratch", True))
    # batch: a manifest with truth, the summary and the JSON (deterministic)
    man = os.path.join(d, "m.jsonl")
    with open(man, "w") as f:
        for name, body, truth in (("a", F, "match"), ("b", edit(drop=17), "calls"),
                                  ("c", rename(F, "esi", "edi"), "registers/callee-saved"),
                                  ("e", edit(swap=26), "slots")):
            p = os.path.join(d, name + ".draft.s")
            open(p, "w").write(emit(body))
            f.write(json.dumps(dict(name=name, orig=orig, draft=p, truth=truth)) + "\n")
    outs = []
    for k in range(2):
        buf = io.StringIO()
        js = os.path.join(d, "out%d.json" % k)
        with contextlib.redirect_stdout(buf):
            N.main(["batch", man, "--json", js])
        outs.append((buf.getvalue(), open(js).read()))
    check("neartriage: batch summary scores the truth column (3 of 4, the wrong truth named)",
          ("truth: 3 of 4" in outs[0][0], "issue-order 1" in outs[0][0]), (True, True))
    check("neartriage: batch output is deterministic", outs[0] == outs[1], True)
    dd = os.path.join(d, "dir")
    os.makedirs(dd)
    open(os.path.join(dd, "x.orig.s"), "w").write(emit(F))
    open(os.path.join(dd, "x.draft.s"), "w").write(emit(edit(drop=17)))
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        N.main(["batch", dd])
    check("neartriage: a directory of NAME.orig.s / NAME.draft.s pairs is a batch too",
          "1 near misses: calls 1" in buf.getvalue(), True)

    # -- the Mount & Blade decomp's report (2026-12-21) --
    def tri(o, m):
        po, pm = os.path.join(d, "ro.s"), os.path.join(d, "rm.s")
        open(po, "w").write(emit(o))
        open(pm, "w").write(emit(m))
        return N.triage(N.read_orig(po), N.read_draft(pm)[0], dict(src="f.cpp", func="f", orig=po))

    def name(r):
        return r["class"] + ("/" + r["sub"] if r.get("sub") else "")
    # 1. jump targets are places in the aligned code, not the instruction that comes first there
    J = [(None, "push", "esi"), (None, "mov", "esi, ecx"), (None, "mov", "al, byte ptr [esi + 4]"),
         (None, "test", "al, al"), (None, "je", "@A"), (None, "mov", "dword ptr [esi + 8], 1"),
         ("A", "mov", "ecx, dword ptr [esi + 0x10]"), (None, "mov", "edx, dword ptr [esi + 0x14]"),
         (None, "mov", "dword ptr [esi + 0x18], ecx"), (None, "test", "edx, edx"), (None, "mov", "ecx, esi"),
         (None, "jne", "@B"), (None, "mov", "edx, dword ptr [0x5e2934]"), ("B", "call", "0x428e80"),
         (None, "mov", "dword ptr [esi + 0x1c], eax"), (None, "pop", "esi"), (None, "ret", "")]
    J1 = J[:6] + [("A",) + J[7][1:], (None,) + J[6][1:]] + J[8:]
    r = tri(J, J1)
    check("neartriage: the first two instructions of a je's target block reordered: issue order, the je goes to the "
          "same place", (name(r), r["components"].get("block-order")), ("issue-order", None))
    J2 = J1[:10] + J1[11:13] + [("B",) + J[10][1:], (None,) + J[13][1:]] + J[14:]
    r = tri(J, J2)
    check("neartriage: a mov sunk across a jne into its target block (M&B 0049b4f0): motion, next `il --diff`",
          (name(r), r["components"].get("block-order"), "c2trace.py il" in r["next"] and "--diff" in r["next"]),
          ("motion", None, True))
    J3 = J[:10] + [J[11], J[10]] + J[12:]
    check("neartriage: `mov ecx, esi; jne` against `jne; mov ecx, esi`: the mov moved, not the jne",
          name(tri(J, J3)), "motion")
    J4 = [(l, mn, "@B" if mn == "je" else o) for l, mn, o in J]
    check("neartriage: a je to another block stays block order", name(tri(J, J4)), "block-order")
    # 2. a loop pointer that starts 8 bytes further along
    L = [(None, "push", "ebx"), (None, "push", "ebp"), (None, "push", "esi"), (None, "mov", "esi, ecx"),
         (None, "xor", "ebx, ebx"), (None, "lea", "ebp, [esi + 0x20]"), ("H", "mov", "eax, dword ptr [ebp + 4]"),
         (None, "add", "ebx, eax"), (None, "test", "byte ptr [ebp + 8], 1"), (None, "mov", "ecx, dword ptr [ebp]"),
         (None, "je", "@N"), (None, "add", "ebx, ecx"), ("N", "add", "ebp, 0x20"), (None, "dec", "esi"),
         (None, "jne", "@H"), (None, "mov", "eax, ebx"), (None, "pop", "esi"), (None, "pop", "ebp"),
         (None, "pop", "ebx"), (None, "ret", "")]

    def shift(body, start, reg=None, step="0x20", uses=(4, 8, 0)):
        b = [list(x) for x in body]
        b[5][2] = "ebp, [esi + 0x%x]" % start
        for k, v in zip((6, 8, 9), uses):
            b[k][2] = re.sub(r"\[ebp[^\]]*\]", "[ebp%s]" % (" %s %d" % ("-" if v < 0 else "+", abs(v)) if v else ""),
                             b[k][2])
        b[12][2] = "ebp, " + step
        if reg:             # ebp and ebx trade places, as in the reported row
            b = [[l, mn, o if mn in ("push", "pop") else re.sub(
                r"\beb[px]\b", lambda m: {"ebp": "ebx", "ebx": "ebp"}[m.group(0)], o)] for l, mn, o in b]
        return [tuple(x) for x in b]
    r = tri(L, shift(L, 0x28, "ebx", uses=(-4, 0, -8)))
    check("neartriage: every displacement off a renamed loop pointer 8 less, its start 8 more (M&B 004b5c30): "
          "values/biased-pointer, next the loop passes' IL",
          (name(r), r["components"]["values"], "@LoptStrengthReduce@12" in r["next"],
           "4/-4, 8/0, 0/-8" in r["detail"][0] and "step 32" in r["detail"][0]),
          ("values/biased-pointer", 3, True, True))
    check("neartriage: the same displacements 8 more with the pointer started at the same place: a member offset, values",
          name(tri(L, shift(L, 0x20, uses=(12, 16, 8)))), "values")
    check("neartriage: one displacement off a biased pointer that does not shift with it: values",
          name(tri(L, shift(L, 0x28, uses=(-4, 4, -8)))), "values")
    check("neartriage: a biased pointer with another step (the element size): values",
          name(tri(L, shift(L, 0x28, step="0x24", uses=(-4, 0, -8)))), "values")
    b2 = shift(L, 0x28, uses=(-4, 0, -8))
    b2[15] = (None, "mov", "eax, 7")
    L2 = L[:15] + [(None, "mov", "eax, 9")] + L[16:]
    r = tri(L2, b2)
    check("neartriage: a biased pointer beside a real constant: plain values, both in the detail",
          (name(r), "biased pointer" in r["detail"][0] and "0x9/0x7" in r["detail"][0]), ("values", True))
    # a global above tsweep's address range (M&B's .bss reaches 0x8f00000), masked by a relocation on our side
    if not N.X64:
        H = J[:12] + [(None, "mov", "ecx, 0x8ee3c48")] + J[13:]
        check("neartriage: an address above 0x4000000 against a relocated one is no difference",
              name(tri(H, J[:12] + [(None, "mov", "ecx, 0x5a0000")] + J[13:])), "match")
    # 3. COFF objects: one section with two functions, a call, a global, a tail jump and a jump table
    import struct, coff

    def obj(path, machine, code, funcs, labels, externs, relocs):
        names = [(n, v, 1, 0x20, 2) for n, v in funcs] + [(n, v, 1, 0, 6) for n, v in labels] + \
            [(n, 0, 0, 0x20, 2) for n in externs]
        idx, strs, syms = {}, b"", b""
        for k, (n, v, sec, typ, cls_) in enumerate(names):
            idx[n] = k
            syms += struct.pack("<IIIhHBB", 0, 4 + len(strs), v, sec, typ, cls_, 0)
            strs += n.encode() + b"\0"
        rel = b"".join(struct.pack("<IIH", o, idx[n], t) for o, n, t in relocs)
        h = 20 + 40
        with open(path, "wb") as f:
            f.write(struct.pack("<HHIIIHH", machine, 1, 0, h + len(code) + len(rel), len(names), 0, 0) +
                    struct.pack("<8sIIIIIIHHI", b".text", 0, 0, len(code), h, h + len(code), 0, len(relocs), 0,
                                0x60000020) + code + rel + syms + struct.pack("<I", 4 + len(strs)) + strs)
    if not N.X64:           # an x86 object
        # f: mov eax,[esp+4]; cmp eax,1; ja D; jmp [eax*4+TAB]; C0: mov ecx,[glob]; call g; ret; C1: mov eax,[ecx+8]; ret;
        #    D: jmp g (tail); TAB: dd C0, C1; then int3 fill and h: xor eax,eax; ret
        code = bytes.fromhex("8b442404" "83f801" "7717" "ff248500000000" "8b0d00000000" "e800000000" "c3" "8b4108" "c3"
                             "e900000000" "00000000" "00000000" "cccccc" "33c0c3")
        ox = os.path.join(d, "f.obj")
        obj(ox, 0x14c, code, [("?f@C@@QAEHH@Z", 0), ("?h@@YAHXZ", 0x30)],
            [("$C0", 0x10), ("$C1", 0x1c), ("$TAB", 0x25)], ["?g@@YAHXZ", "?glob@@3PAHA"],
            [(0xc, "$TAB", 6), (0x12, "?glob@@3PAHA", 6), (0x17, "?g@@YAHXZ", 0x14), (0x21, "?g@@YAHXZ", 0x14),
             (0x25, "$C0", 6), (0x29, "$C1", 6)])
        X = ["mov eax, dword ptr [esp + 4]", "cmp eax, 1", "ja 0x401020", "jmp dword ptr [eax*4 + 0x401025]",
             "mov ecx, dword ptr [0x5e2934]", "call 0x428e80", "ret ", "mov eax, dword ptr [ecx + 8]", "ret ", "jmp 0x43b160"]
        at = [0, 4, 7, 9, 0x10, 0x16, 0x1b, 0x1c, 0x1f, 0x20]

        def xs(ins):
            p = os.path.join(d, "x.s")
            open(p, "w").write("".join("%08x %s\n" % (0x401000 + a, i) for a, i in zip(at, ins)))
            return N.read_orig(p)
        lo, sym = N.read_draft(ox, "C::f")
        check("neartriage: a COFF object as the draft: --func picks the symbol, relocated fields masked, the jump table and "
              "the fill left out", (sym, len(lo), name(N.triage(xs(X), lo))), ("?f@C@@QAEHH@Z", 10, "match"))
        check("neartriage: an object's member displacement and scratch register are compared",
              (name(N.triage(xs(X[:7] + ["mov eax, dword ptr [ecx + 0xc]"] + X[8:]), lo)),
               name(N.triage(xs(X[:4] + ["mov edx, dword ptr [0x5e2934]"] + X[5:]), lo))), ("values", "registers/scratch"))
        check("neartriage: without --func the largest function of the object, sizes up to the next symbol",
              (N.read_draft(ox)[1], [f[3] for f in coff.Object(ox).functions]), ("?f@C@@QAEHH@Z", [0x30, 3]))
        check("neartriage: the original may be an object too", name(N.triage(N.read_orig(ox, func="h"),
                                                                           N.read_draft(ox, "h")[0])), "match")
        dd = os.path.join(d, "dir2")
        os.makedirs(dd)
        xs(X)
        os.rename(os.path.join(d, "x.s"), os.path.join(dd, "y.orig.s"))
        os.rename(ox, os.path.join(dd, "y.draft.obj"))
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            N.main(["batch", dd])
        check("neartriage: batch takes NAME.draft.obj", "1 near misses: match 1" in buf.getvalue(), True)
    # x64 (its own process: --c2 17.00 sets the tools' registers): mov rax,[rip+glob]; call g; mov ecx,[rax+8]; ret
    env = {k: v for k, v in os.environ.items() if k != "C2_BUILD"}
    o64, s64 = os.path.join(d, "g64.obj"), os.path.join(d, "g64.s")
    obj(o64, 0x8664, bytes.fromhex("488b0500000000" "e800000000" "8b4808" "c3"), [("?k@@YAHXZ", 0)], [],
        ["?g@@YAHXZ", "?glob@@3PAHA"], [(3, "?glob@@3PAHA", 4), (8, "?g@@YAHXZ", 4)])
    open(s64, "w").write("140001000 mov rax, qword ptr [rip + 0x1234]\n140001007 call 0x140002000\n"
                         "14000100c mov ecx, dword ptr [rax + 0x10]\n14000100f ret \n")
    p = subprocess.run([sys.executable, os.path.join(os.path.dirname(N.__file__), "neartriage.py"), "--c2", "17.00", s64,
                        o64, "--func", "k"], capture_output=True, text=True, env=env)
    check("neartriage: an x64 object: the rip-relative global and the call masked, the member offset compared",
          re.findall(r"^g64\.obj +(\S+)|(values: .*)$", p.stdout, re.M), [("values", ""), ("", "values: mov 16/8")])
    p = subprocess.run([sys.executable, os.path.join(os.path.dirname(N.__file__), "neartriage.py"), orig, o64],
                       capture_output=True, text=True, env=env)
    check("neartriage: an x64 object under an x86 build says so", "is an x64 object" in p.stderr, True)

    neartriage_split_checks(d, emit)

    # conditions, on what cl 17.00 made of odd C++ (tests/oddsyntax/): cmovcc and setcc follow the jcc rules, an
    # inverted condition with the same blocks is a wrong condition, arms exchanged are a block order whichever side is read
    def two(x, y):
        def one(lines):
            q = os.path.join(d, "c.s")
            open(q, "w").write("".join("%08x  %s\n" % (0x401000 + 4 * k, t) for k, t in enumerate(lines)))
            return N.read_draft(q)[0]
        r = N.triage(one(x), one(y))
        return r["class"] + ("/" + r["sub"] if r.get("sub") else ""), " ".join(r["detail"])
    tail = ["add eax, edx", "mov dword ptr [esi + 8], eax", "mov dword ptr [esi + 0xc], ecx", "ret"]
    cm = lambda c, x="ecx, edx", form="cmov%s eax, ebx": ["mov eax, 1", "cmp " + x, form % c] + tail
    st = lambda c: cm(c, form="set%s al")
    got = [two(cm("ae"), cm("be", "edx, ecx"))[0], two(st("l"), cm("g", "edx, ecx", "set%s al"))[0], two(cm("a"), cm("ae"))[0],
           two(st("e"), st("ne"))[0], two(cm("l"), cm("b"))[0]]
    check("neartriage: cmovcc / setcc: a reversed compare is operand order, another condition a value, neither a count",
          got, ["operand-order/compare"] * 2 + ["values"] * 3)
    jc = lambda c: ["cmp ecx, edx", "%s 0x401014" % c, "mov eax, 1", "mov dword ptr [esi], eax", "jmp 0x401018",
                    "mov eax, dword ptr [esi + 4]"] + tail
    ex = lambda c: ["cmp ecx, edx", "%s 0x401010" % c, "mov eax, dword ptr [esi + 4]", "jmp 0x401018", "mov eax, 1",
                    "mov dword ptr [esi], eax"] + tail
    c1, c2 = two(jc("je"), jc("jne")), two(jc("jl"), jc("jle"))
    check("neartriage: je / jne with the same blocks is the opposite condition, jl / jle is < against <= (not a type); "
          "with the arms exchanged an inverted branch is block order, read either way",
          (c1[0], "opposite condition" in c1[1], c2[0], "< against <=" in c2[1], "type" in c2[1],
           two(jc("je"), ex("jne"))[0], two(ex("jne"), jc("je"))[0]),
          ("values", True, "values", True, False, "block-order", "block-order"))

    al = lambda c, f, g: ["cmp ecx, edx", "%s 0x401014" % c, "push eax", "call " + f, "jmp 0x40101c", "push eax", "call " + g,
                          "add esp, 4", "ret"]
    check("neartriage: an inverted branch over two arms of one shape (push; call) may have exchanged them: block order",
          two(al("je", "0x402000", "0x403000"), al("jne", "0x403000", "0x402000"))[0], "block-order")

    # a constant among the image's addresses (100 << 19 = 0x3200000) is no address where our side knows its relocations
    def ours(v, relocs=True):
        t = N.tsweep.Instrs([("mov", "eax, " + v), ("ret", "")])
        t.decoded, t.addrs, t.relocs = [("mov", "eax, " + v, False, False), ("ret", "", False, False)], [0, 5], relocs
        return t
    check("bdiff / neartriage: two different constants in the image's address range are a difference, equal ones none; "
          "without relocation data they stay masked",
          (N.tsweep.bdiff(ours("0x3200000"), ours("0x3280000")), N.tsweep.bdiff(ours("0x3200000"), ours("0x3200000")),
           N.triage(ours("0x3200000"), ours("0x3280000"))["class"], N.tsweep.bdiff(ours("0x3200000", False), ours("0x3280000", False))),
          (1, 0, "values", 0))

def swdiff_tests():
    """tools/swdiff.py: the per-case convergence driver — the case attribution walk, the fix
    classifiers (register / shape / spill / call-shape / vtable), the shared-tail map, the vtable
    table and the region counts, on a synthetic aligned full-diff fixture. No compile."""
    import io, contextlib, swdiff as S
    # the fixture rendered with the diff's row format ('%s %-8s %-40s | %s'), so the test also
    # validates the real column widths; ours rows carry a dummy offset (the real ours column prints
    # mnem+ops only, '%s %s' % y[1:] of a (off, mnem, ops) row)
    rows = [
        ("!", ("+0x0000", "mov", "rax, rsp"), ("", "mov", "rbp, rsp")),
        ("!", ("+0x0003", "mov", "qword ptr [rsp + 8], rcx"), ("", "mov", "qword ptr [rbp + 8], rcx")),
        ("!", ("+0x0007", "mov", "rax, qword ptr [rcx + 8]"), ("", "mov", "qword ptr [rbp - 8], rax")),
        ("!", ("+0x0020", "mov", "rbx, rax"), ("", "mov", "r12, rax")),
        ("!", ("+0x0023", "mov", "rdx, r8"), ("", "mov", "rdx, r9")),
        (" ", ("+0x0026", "call", "FUN_1801549f0"), ("", "call", "FUN_1801549f0")),
        ("!", ("+0x002b", "je", "+0x60"), ("", "je", "+0x80")),
        ("!", ("+0x0030", "mov", "eax, dword ptr [rbx]"), ("", "mov", "eax, dword ptr [r12]")),
        (" ", ("+0x0034", "mov", "qword ptr [rsp + 0x20], rax"), ("", "mov", "qword ptr [rsp + 0x20], rax")),
        ("!", ("+0x003c", "call", "qword ptr [rax + 0x198]"), ("", "call", "qword ptr [rcx + 0x198]")),
        ("!", ("+0x0042", "jmp", "+0x90"), ("", "jmp", "+0x90")),
        (" ", ("+0x0050", "test", "rax, rax"), ("", "test", "rax, rax")),
        ("!", ("+0x0053", "je", "+0x60"), ("", "je", "+0x80")),
        (" ", ("+0x0059", "call", "FUN_1801549f0"), ("", "call", "FUN_1801549f0")),
        ("!", ("+0x005e", "jmp", "+0x60"), ("", "jmp", "+0x80")),
        ("!", ("+0x0060", "mov", "rcx, qword ptr [rsp + 0x20]"), None),
        ("!", ("+0x0065", "call", "?Release@NiRefObject@@QEAAXXZ"), None),
        ("!", ("+0x006b", "jmp", "+0x90"), None),
        ("!", None, ("", "mov", "rcx, qword ptr [rsp + 0x20]")),
        ("!", None, ("", "call", "?Release@NiRefObject@@QEAAXXZ")),
        (" ", ("+0x0090", "xor", "eax, eax"), ("", "xor", "eax, eax")),
        (" ", ("+0x0095", "ret", ""), ("", "ret", "")),
    ]
    diff = "\n".join("%s %-8s %-40s | %s" % (
        mark,
        o[0] if o else "",
        ("%s %s" % o[1:]) if o else "",
        ("%s %s" % y[1:]) if y else "") for mark, o, y in rows) + "\n"
    df = os.path.join(tempfile.mkdtemp(), "diff.txt")
    open(df, "w").write(diff)
    cf = os.path.join(os.path.dirname(df), "cases.txt")
    open(cf, "w").write("=== case +0x20\n=== case +0x50\n")
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        S.main(["--diff", df, "--cases", cf])
    out = buf.getvalue()
    check("swdiff: the header names the cases, the diffs and the modal common exit",
          ("2 cases" in out, "common exit +0x90" in out), (True, True))
    check("swdiff: the case rows group by ownership with the class mix",
          ("== case +0x20:" in out, "== case +0x50:" in out, "[register]" in out), (True, True, True))
    check("swdiff: a call-through-[reg+imm] diff is a vtable-call, a stack-frame mismatch a spill",
          ("[vtable-call]" in out, "[spill]" in out), (True, True))
    check("swdiff: the shared-tail map separates the original's shared block from ours' inlined copy",
          ("+0x60..+0x6b  cases +0x20, +0x50" in out,
           "ours: NOT shared" in out), (True, True))
    check("swdiff: the vtable table groups by slot with the owning cases",
          ("[rax+0x198]" in out, "cases +0x20" in out), (True, True))
    check("swdiff: the region table counts exact instructions per 0x100 block",
          ("R0 " in out, "exact" in out), (True, True))
def odslots_tests():
    """tools/odslots.py (the /Od frame report): the allotemp log's parse on synthetic text, the
    orig side-by-side, and one live-trace compile under 15.00 (the hook fires only there)."""
    import io, contextlib, odslots as O
    # the raw line shape is c2trace.py's own printf: `E seq depth id eax ecx edx ebx ebp esi edi esp |`
    # regs in hex, spec args after `|`. allotemp on 15.00: entry eax=align, ecx=size; X eax=offset.
    log = ("# fename 1\n"
           "E 0 0 0 4 4 7b258408 1 26ebc8 1079070 4 26eb94 | 4 7b258408\n"
           "X 1 0 0 fffffffc fffffffc | fffffffc\n"
           "E 2 0 0 8 f0 7b258408 1 26ebc8 10790e4 f0 26eb94 | 8 7b258408\n"
           "X 3 0 0 ffffff08 ffffff0c | ffffff08\n"
           "E 4 0 0 1 1 7b258408 1 26ebc8 1079158 1 26eb94 | 1 7b258408\n"
           "X 5 0 0 fffffff7 fffffff7 | fffffff7\n"
           "E 6 0 0 4 4 7b258408 1 26ebc8 10791cc 4 26eb94 | 4 7b258408\n"
           "X 7 0 0 fffffff8 fffffff8 | fffffff8\n")
    a = O.parse_log(log)
    check("odslots: every E/X pair parses (entry align=eax, size=ecx; X's eax is the offset)",
          [(x["seq"], x["size"], x["align"], x["offset"]) for x in a[:2]],
          [(0, 4, 4, -4), (2, 240, 8, -248)])
    check("odslots: an entry without its exit survives (--max cut it)",
          (len(a), a[1]["offset"] is None, a[-1]["offset"]), (4, False, -8))
    d = tempfile.mkdtemp()
    omap = os.path.join(d, "orig.txt")
    open(omap, "w").write("  -424   15 refs\n  -420    4 refs\n   -8    3 refs\n")
    lp = os.path.join(d, "log.txt")
    open(lp, "w").write(log)
    b = io.StringIO()
    with contextlib.redirect_stdout(b):
        try:
            O.main(["--parse", lp, "--orig", omap])
        except SystemExit:
            pass
    out = b.getvalue()
    check("odslots: the walk-order report prints size x align per allocation",
          ("240 x 8" in out, "4 x 4" in out), (True, True))
    check("odslots: --orig matches retail offsets against ours (a shared offset is a =, "
          "a retail-only slot a <)",
          ("-424" in out and "<  (no ours)" in out, "= refs" in out), (True, True))
    if os.environ.get("C2TRACE_REMOTE") != "0":
        check("odslots live: skipped (traced compiles run local only)", True, True)
        return
    src = os.path.join(d, "odprobe.c")
    open(src, "w").write("int Sink(void*, int);\nint Probe(int n) {\n    int a = n + 1;\n"
                         "    char b = 1;\n    return a + b + Sink(&a, n);\n}\n")
    env = dict(os.environ, C2_BUILD="15.00", C2TRACE_REMOTE="0")
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "odslots.py"), src,
                        "--func", "Probe"], capture_output=True, text=True, env=env, timeout=600)
    check("odslots live: the traced compile prints both automatics in walk order",
          ("2 automatics" in r.stdout, r.stdout.count("x 4") >= 1), (True, True))


def ncolsim_splitwhatif_tests():
    """ncolsim.py's `split:` whatif lever (docs/c2/ncolor.md 9): a candidate's lifetime cut into pieces
    that each get their own order-walk choice. Offline, on the fixtures."""
    import glob, io, contextlib, ncolsim as N
    fns = N.load(sorted(glob.glob(os.path.join(HERE, "tests", "data", "ncol", "c2.json"))))
    f = next(x for x in fns if x['func'] == '?f2@@YAHPEAHHINPEAUS@@@Z')
    c = next(c for c in f["cands"] if c["name"] == "x$1")
    mid = c["ranges"][0][1]
    sp = N.split_edits(f, ["split:x$1=%d" % (mid + 1)])
    check("ncolsim split whatif: the edit parses into one cut inside the lifetime",
          list(sp.keys()), ["x$1"])
    pieces = N._split_ranges(c["ranges"], [mid + 1])
    check("ncolsim split whatif: the cut ends a piece at the tuple before the cut",
          (pieces[0][1] < mid + 1 <= pieces[1][0], len(pieces)), (True, len(c["ranges"])))
    f2, np2 = N.apply_splits(f, sp, {})
    names = [x["name"] for x in f2["cands"] if x["name"].startswith("x$1#")]
    check("ncolsim split whatif: the pieces replace the candidate, pinned at the parent's priority",
          (len(names), np2.get(names[0]), all(x.get("_split") for x in f2["cands"] if x["name"] in names)),
          (len(pieces), c["prio"] - (1 << 32) if c["prio"] & 0x80000000 else c["prio"], True))
    got = N.simulate(f2, np2)
    check("ncolsim split whatif: every piece gets its own register from the model's walk",
          [got.get(k) for k in names], ["xmm7", "xmm6", "xmm0"])
    b = io.StringIO()
    with contextlib.redirect_stdout(b):
        N.cmd_whatif(fns, f["func"], ["split:x$1=%d" % (mid + 1)])
    out = b.getvalue()
    check("ncolsim split whatif: whatif prints the pieces with their chosen registers",
          ("#0" in out, "#1" in out, "#2" in out), (True, True, True))
    try:
        N.split_edits(f, ["split:x$1=1"])
        check("ncolsim split whatif: a cut outside the lifetime is refused", False, True)
    except SystemExit:
        check("ncolsim split whatif: a cut outside the lifetime is refused", True, True)
    sp2 = N.split_edits(f, ["split:x$1@blocks"])
    f3, np3 = N.apply_splits(f, sp2, {})
    nblocks = len({N.blockof(f["state"], lo) for lo, hi in c["ranges"]})
    check("ncolsim split whatif: @blocks cuts at every block boundary the candidate is live across",
          len([x for x in f3["cands"] if x["name"].startswith("x$1#")]) >= nblocks, True)


def sched17_tests():
    """tools/c2sched_x64.py's replay of the x64 scheduler (cl 17.00, K8 model) on traced regions
    (tests/data/sched17/*.json: `c2sched_x64.py --export` of tests/data/ncol's sources)."""
    import glob, json
    os.environ.setdefault("C2_BUILD", "14.00")
    import c2sched_x64 as S
    fns = []
    for p in sorted(glob.glob(os.path.join(HERE, "tests", "data", "sched17", "*.json"))):
        for f in json.load(open(p))["functions"]:
            for r in f["regions"]:
                for x in r["sel"]:
                    x["succ"] = [tuple(e) for e in x["succ"]]
            fns.append(f)
    import io, contextlib
    with contextlib.redirect_stdout(io.StringIO()):
        got = S.check(fns, 0)
    check("sched17: x64 regions issued in the replay model's order (static + dynamic priority, units, fusion)",
          got, (60, 61))
    # SchmdShouldDelayForMacroFusion's operand / condition tests (sched17.md 1.8): cmp [m], imm never fuses (zlib's
    # get_byte: the cmp issues first, not held for its jcc); cmp r, imm with je; inc r with jb (cc 7) does not;
    # test r, r with js (cc 11) does; add [m], r writes memory... src1 kind 6: no
    f = lambda op, k, cc: S.fusible(dict(op=op, srck=k), cc)     # noqa: E731
    check("sched17: macro-fusion operand forms and condition codes (SchmdShouldDelayForMacroFusion)",
          [f("cmp", [6, 7, 1], 1), f("cmp", [1, 7], 1), f("inc", [1], 7), f("dec", [1], 6), f("test", [1, 1], 11),
           f("cmp", [1, 1], 11), f("add", [6, 1, 1], 1), f("and", [1, 7], 16), f("cmp", [], 3)],
          [False, True, False, True, True, False, False, True, True])


def ncol_levers_tests():
    """The x64 source levers (realize / rwsweep / helpersweep on NColor, docs/c2/ncolor.md 10) from exports, no compile:
    tests/data/ncol_levers/levers.json holds the traced base run of each function of levers.cpp and its variants
    (`rz_keep(V);` stores, one appearance each: work of the measurement in ncolor.md 10). What each variant moved is read
    as whatif edits (ncolsim.run_delta), and ncolsim's registers for them are compared with the traced ones; for the
    variants that realised the requested edit exactly, the registers predicted for the request itself."""
    import json, ncolsim as N
    d = json.load(open(os.path.join(HERE, "tests", "data", "ncol_levers", "levers.json")))
    fx = {f["func"]: f for f in d["functions"]}
    same = lambda p, g: all(p[k] == g.get(k, p[k]) for k in p if N.named(k))
    ok = n = rq = rqn = moved = 0
    for f in d["functions"]:
        for v in f["variants"]:
            dl = N.run_delta(f["base"], v["run"])
            if dl["blocks"]:
                continue
            got = N.regs_of(v["run"])
            n += 1
            ok += same(N.predict(f["base"], dl["edits"]), got)
            if v["verdict"] == "exact":
                rqn += 1
                rq += same(N.predict(f["base"], [v["request"]]), got)
                moved += any(got[k] != N.regs_of(f["base"]).get(k) for k in got if N.named(k))
    check("ncol levers: registers predicted from each variant's measured edits = traced", (ok, n), NCOL_LEVERS[0])
    check("ncol levers: exact realisations, registers predicted for the request = traced (of them with a register "
          "change)", (rq, rqn, moved), NCOL_LEVERS[1])
    b1, b2 = fx["swap1"]["base"], fx["swap2"]["base"]
    check("ncol levers: swap1 is a priority tie broken by the lifetime index (p before s)",
          (N.traced_prio(b1, "p") == N.traced_prio(b1, "s"), N.gap(b1, "p", "s"), N.gap(b1, "s", "p")), (True, 0, 1))
    check("ncol levers: need s=rdi in swap1 answers with the order edit before:s:p among the singles",
          ["before:s:p"] in [e for e, _g, _s in N.need(b1, {"s": "rdi"}, limit=20)], True)
    ans = N.need(b2, {"s": "rbx"})
    check("ncol levers: need s=rbx in swap2 (the T16 swap): one appearance more in block 2 first, p gives rbx up",
          (ans[0][0], ans[0][1]["s"], ans[0][1]["p"]), (["+app:s:2:1"], "rbx", "rdi"))
    check("ncol levers: in block 1 (live 11 of 11) s needs two appearances, one is not enough",
          (N.predict(b2, ["+app:s:1:1"])["s"], N.predict(b2, ["+app:s:1:2"])["s"]), ("rdi", "rbx"))
    b4 = fx["four"]["base"]
    check("ncol levers: before:A:B and index:V=K reorder a tie; live:B:+K moves every global's priority (four: 8 more "
          "live in block 1 make u's block-2 and -3 appearances count more than x's in block 1)",
          (N.predict(b1, ["before:s:p"])["s"], N.predict(b1, ["index:s=1"])["s"], N.predict(b4, [])["u"],
           N.predict(b4, ["live:1:+8"])["u"]), ("rdi", "rdi", "rbp", "rsi"))


NCOL_LEVERS = ((36, 36), (25, 25, 11))


def ncol_temp_tests():
    """A want on a compiler temporary (docs/c2/ncolor.md 10.5): the vtable temporary of a virtual call in
    tests/data/ncol_temp/late.cpp takes rdx because obj's preference window on rax heads rax's window list; early.cpp
    (the two declarations exchanged) gives hit the lower lifetime index, hides the window, and the temporary takes rax.
    Offline from tests/data/ncol_temp/pick.json (both exports); under an x64 build also `realize --from-ncol
    --want-regs tN=rax` on late.cpp against early.cpp's compile (FOUND: the declaration swap, bdiff 0)."""
    import json, ncolsim as N
    d = json.load(open(os.path.join(HERE, "tests", "data", "ncol_temp", "pick.json")))
    late, early = d["functions"]
    sig = lambda f: next((k for k, s in N.temp_sigs(f).items() if s.startswith("mov %:1008 <- [obj:")), None)
    t = sig(late)
    ex = "\n".join(N.explain(late, t, "rax"))
    check("ncol temp: the vtable temporary found by its defining tuple in both runs; rdx in late, rax in early; "
          "regs_as maps early's onto late's name",
          (t is not None, N.regs_of(late).get(t), N.regs_of(early).get(sig(early)), N.regs_as(late, early).get(t)),
          (True, "rdx", "rax", "rax"))
    check("ncol temp: explain names obj's preference window on rax and the lever before:hit:obj",
          (bool(re.search(r"rax\s+inside the preference window 0x[0-9a-f]+\.\.0x[0-9a-f]+ of obj", ex)),
           "before:hit:obj" in ex), (True, True))
    ans = [e for e, _g, _s in N.need(late, {t: "rax"})]
    pr = N.predict(late, ["before:hit:obj"])
    check("ncol temp: need answers before:hit:obj (the index orders rax's window list), and its prediction is early's "
          "traced registers",
          (["before:hit:obj"] in ans, pr[t], {k: v for k, v in pr.items() if N.named(k)} ==
           {k: v for k, v in N.regs_of(early).items() if N.named(k)}), (True, "rax", True))
    if not X64:
        skip("realize --from-ncol on a temporary (1 check)", "x64 only")
        return
    import ncolsim, tsweep, c2trace
    dd = tempfile.mkdtemp(prefix="rztemp_")
    src = os.path.join(HERE, "tests", "data", "ncol_temp")
    run = ncolsim.NRun(os.path.join(src, "early.cpp"), c2trace.func_decl("pick"), ["/O2", "/GS-"], os.path.join(dd, "o"))
    lst = tsweep.listing_instrs(run.asm, run.func)
    orig = os.path.join(dd, "pick.s")
    with open(orig, "w") as fo:
        for a_, (mn, ops) in zip(lst.addrs, tsweep.cs_text(lst)):
            fo.write("+0x%x  %s  %s\n" % (a_, mn, ops))
    base = ncolsim.NRun(os.path.join(src, "late.cpp"), c2trace.func_decl("pick"), ["/O2", "/GS-"], os.path.join(dd, "b"))
    tb = sig(base.f)
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "realize.py"), os.path.join(src, "late.cpp"),
                        "--func", "pick", "--from-ncol", "--want-regs", "%s=rax" % tb, "--asm-vs", orig,
                        "--max-compiles", "12", "--keep", os.path.join(dd, "k"), "--", "/O2", "/GS-"],
                       capture_output=True, text=True, cwd=HERE)
    if VERBOSE:
        print(r.stdout[-3000:], r.stderr[-2000:])
    check("realize --from-ncol x64, a temporary's want: explained (obj's window), answered before:hit:obj, realised by "
          "the declaration swap with bdiff 0",
          (bool(re.search(r"inside the preference window \S+ of obj", r.stdout)),
           bool(re.search(r"^  answer: before:hit:obj\s+predicted %s=rax" % tb, r.stdout, re.M)),
           bool(re.search(r"rdiff 0 bdiff 0 .*%s:rdx->rax.*\| swap " % tb, r.stdout)),
           "FOUND (while realising answer 0, before:hit:obj): swap" in r.stdout), (True, True, True, True))


def ncolsim_il_tests():
    """tools/ncolsim.py's trace-free inputs (docs/c2/ncolor.md 11): NColor's tuple numbering, blocks, appearances,
    ranges and zone depth computed from the IL of `c2ncol.py --export --il` (tests/data/ncol/il/*.json: c1, c2, sum)
    against the traced ones, and the priorities / register choices on them. No compile."""
    import glob, io, contextlib, ncolsim as N
    fns = N.load(sorted(glob.glob(os.path.join(HERE, "tests", "data", "ncol", "il", "*.json"))))
    with contextlib.redirect_stdout(io.StringIO()):
        c = N.cmd_ilin(fns, 0)
        pr = N.cmd_ilprio(fns)
    check("ncolsim il: tuple numbering / block of every tuple as NColDoLiveness", (c["ntup same"], c["blk same"],
          c["functions"]), (4, 4, 4))
    check("ncolsim il: appearances / ranges from the IL (of 65 candidates)", (c["apps same"], c["ranges same"]),
          (63, 62))
    check("ncolsim il: zone depth per block / live count per block (of 65; the live count is not reproduced)",
          (c["depth same"], c["live same"], c["blocks"]), (62, 50, 65))
    check("ncolsim il: priorities on the IL's inputs (live as traced) / on the traced inputs", pr, (62, 64, 65))
    b = io.StringIO()
    with contextlib.redirect_stdout(b):
        N.cmd_ilsim(fns, 0)
    out = b.getvalue()
    check("ncolsim il: replay and sim on the IL's inputs (availability as traced)",
          [ln.split(":")[1].split("single")[0].strip() for ln in out.splitlines()[1:]], ["53 of 54", "9 of 9", "61 of 63"])
    t = N.il_parse(["B 10", "I 20 mov 1 0 | k$1:1004 <- r8d=t130:1004", "R 20 0 0 13b 1010c 1004 0 0 0 1 0 0",
                    "R 21 0 0 4fb 10001 1004 0 0 40 0 30 0", "S 30 0 0 3 30 0 0 0 0 0 4 0",
                    "R 22 0 0 4fb 10001 1004 0 0 40 0 31 0", "S 31 0 0 3 31 0 0 0 0 0 4 0"])
    check("ncolsim il: a tuple's number, leaf kinds and roots; a preassigned register is not a candidate",
          (t[1]["n"], t[1]["dstk"], t[1]["srck"], t[1]["dstr"], N._regleaf("r8d=t130:1004"), N._regleaf("k$1:1004")),
          (2, [1], [1], [0x30], (None, "r8d"), ("k$1", None)))


def ncolsim_ilmodel_tests():
    """ncolsim's remaining NColor inputs from the IL (docs/c2/ncolor.md 12): live counts, availability and lifetime
    index from the IL before NColSubsumption (tests/data/ncol/ilpre: `c2ncol.py --export --il` of c1, c2, sum), the
    tied register / window, preferences, useable / anti-preference sets and the lists; the list lever `bucket:` on
    tests/data/ncol/bucket/scope.cpp; registers from a variant's own IL after equal-arms ifs and value copies
    (tests/data/ncol/eqif, copies: levers.cpp variants, gzipped exports). No compile."""
    import glob, gzip, io, json, contextlib, ncolsim as N
    fs = N.load(sorted(glob.glob(os.path.join(HERE, "tests", "data", "ncol", "ilpre", "*.json"))))
    lv = ix = av = nb = nc = na = 0
    for f in fs:
        tp, st = N.il_parse(f["il_pre"]), f["state"]
        L, I, A = N.il_live(tp), N.il_index(tp), N.il_avail(tp, st["ntup"])
        lv += sum(L[b] == st["live"][b] for b in range(len(L)))
        nb += len(L)
        ix += sum(I.get(c["sym"]) == c.get("index") for c in f["cands"])
        nc += len(f["cands"])
        av += sum([tuple(x) for x in st["avail"][str(r)]] == v for r, v in A.items())
        na += len(A)
    check("ncolsim il_pre: live counts per block / lifetime indices / integer availability lists as traced",
          (lv, nb, ix, nc, av, na), (65, 65, 65, 65, 60, 60))
    with contextlib.redirect_stdout(io.StringIO()):
        c = N.cmd_ilmodel(fs, 0)
    check("ncolsim ilmodel: order, tied register, window, preferences, useable, anti-preference (of 65 candidates)",
          tuple(c[k] for k in ("order same", "tied same", "window same", "prefs same", "useable same", "anti same")),
          (4, 65, 64, 63, 65, 64))
    b = io.StringIO()
    with contextlib.redirect_stdout(b):
        N.cmd_ilfull(fs, 0)
    check("ncolsim ilfull: replay (int, xmm) and sim with every input from the IL",
          [ln.split(":")[1].split("single")[0].strip() for ln in b.getvalue().splitlines()[1:]],
          ["52 of 54", "9 of 9", "60 of 63"])
    bf = {f["func"].split("@")[0][1:]: f for f in N.load([os.path.join(HERE, "tests", "data", "ncol", "bucket",
                                                                     "scope.json")])}
    lists = lambda f: {N.short(k): v for k, v in N.lists_of(f).items() if N.named(N.short(k))}
    check("ncolsim lists: a value held in a one-member struct or a scope object is class 6: list 1 (non-int "
          "global), the plain int is list 3", (lists(bf["boxed"])["s"], lists(bf["scoped"])["s"],
                                               lists(bf["plain"])["saved"]), (1, 1, 3))
    pr, bx = N.predict(bf["plain"], ["bucket:saved=aggr"]), N.regs_of(bf["boxed"])
    check("ncolsim whatif bucket:saved=aggr on plain = the registers of boxed (saved first: rbx, p rdi, r rsi)",
          (pr["saved"], pr["p"], pr["r"], bx["s"], bx["p"], bx["r"], N.regs_of(bf["plain"])["saved"]),
          ("rbx", "rdi", "rsi", "rbx", "rdi", "rsi", "rbp"))
    for tag, want in (("eqif", (20, 20, 0)), ("copies", (12, 12, 2))):
        d = json.loads(gzip.open(os.path.join(HERE, "tests", "data", "ncol", tag, tag + ".json.gz")).read())
        fx = {f["func"].split("@")[0][1:]: f for f in d["functions"]}
        ok = n = edits = 0
        for name, base, _v, _line in d["variants"]:
            fv, fb = fx[name], fx[base]
            got = N.regs_of(fv)
            names = [k for k in got if N.named(k) and "/" not in got[k]]
            p = N.il_predict(fv)
            n += 1
            ok += all(p.get(k) == got[k] for k in names if k in p)
            dl = N.run_delta(fb, fv)
            if not dl["blocks"]:
                pe = N.predict(fb, dl["edits"])
                edits += all(pe.get(k) == got[k] for k in names if k in pe)
        check("ncolsim il_predict: %s variants of levers.cpp with a register change, registers from the variant's "
              "IL / from the base run's measured edits" % tag, (ok, n, edits), want)


def ncolsim_ilread_tests():
    """ncolsim's NColor inputs as read since ncolor.md 12 (IL_READ, docs/c2/ncolor.md 12.4), offline: the xmm
    availability banks and each call's clobber set (c2ncol's REGSET probe) from the IL before NColSubsumption, the
    preference lists, anti-preference sets, the float flag that stops NColMdAdjustPriority, the rbp reservation and the
    load folds; fixtures `c2ncol.py --export --il` of tests/data/ncol/xmm (xmm.c, fp.cpp; xmm.json with
    C2TRACE_ILRAW=16), calls (calls.c: static callees of the same unit), flags (flags.cpp, /O2 /EHsc), gzipped."""
    import gzip, json, io, contextlib, ncolsim as N
    gz = lambda *p: json.loads(gzip.open(os.path.join(HERE, "tests", "data", "ncol", *p)).read())["functions"]
    xm, fp = gz("xmm", "xmm.json.gz"), gz("xmm", "fp.json.gz")
    ca, fl = gz("calls", "calls.json.gz"), gz("flags", "flags.json.gz")

    def lists(fs, probe=True):
        xa = na = ia = ni = 0
        for f in fs:
            tp, st = N.il_parse(f["il_pre"]), f["state"]
            r = N.il_regsets(f) if probe else None
            X = N.il_xavail(tp, st["ntup"], r)
            A = N.il_avail(tp, st["ntup"], regsets=r) if r is not None else N.il_avail(tp, st["ntup"])
            xa += sum([tuple(q) for q in st["avail"][str(k)]] == v for k, v in X.items())
            na += len(X)
            ia += sum([tuple(q) for q in st["avail"][str(k)]] == v for k, v in A.items())
            ni += len(A)
        return xa, na, ia, ni
    check("ncolsim il_xavail / il_avail with the REGSET probe: xmm banks and integer lists as traced (xmm+fp, calls)",
          [lists(xm + fp), lists(ca)], [(800, 800, 375, 375), (384, 384, 180, 180)])
    check("ncolsim the same with the Win64 volatiles for every call (no probe): same-unit callees clobber less",
          [lists(xm + fp, False), lists(ca, False)], [(772, 800, 358, 375), (192, 384, 146, 180)])
    for tag, fs, want, full, fit in (
            ("xmm+fp", xm + fp, (25, 24, 316, 315, 316, 316), ["99 of 101", "212 of 214", "309 of 315"],
             ["97 of 101", "210 of 214", "273 of 315"]),
            ("calls", ca, (12, 12, 75, 75, 75, 75), ["70 of 74", "61 of 74"], ["54 of 74", "47 of 74"]),
            ("flags", fl, (5, 5, 74, 74, 74, 74), ["67 of 70", "4 of 4", "71 of 74"],
             ["67 of 70", "4 of 4", "71 of 74"])):
        with contextlib.redirect_stdout(io.StringIO()):
            c = N.cmd_ilmodel(fs, 0, N.IL_READ)
        check("ncolsim ilmodel (IL_READ) %s: functions, order, candidates, preferences, useable, anti-preference" % tag,
              tuple(c[k] for k in ("functions", "order same", "cands", "prefs same", "useable same", "anti same")), want)
        got = []
        for use in (N.IL_USE + N.IL_MODEL + N.IL_READ, N.IL_USE + N.IL_MODEL):
            b = io.StringIO()
            with contextlib.redirect_stdout(b):
                N.cmd_ilfull(fs, 0, use)
            got.append([ln.split(":")[1].split("single")[0].strip() for ln in b.getvalue().splitlines()[1:]])
        check("ncolsim ilfull %s: replay (int, xmm) and sim, IL_READ / the fitted IL_MODEL" % tag, got, [full, fit])
    sp = lambda p: p - (1 << 32) if p & 0x80000000 else p
    out = []
    for f in fl:
        g = N.il_model_state(f, ("order", "fpflag"))
        pr, I = [sp(c["prio"]) for c in f["cands"]], list(range(len(f["cands"])))
        tp = N.il_parse(f["il"])
        moved = N.order_of(dict(f, no_adjust=False), pr, g["lists"]) != N.order_of(dict(f, no_adjust=True), pr,
                                                                                  g["lists"])
        out.append((f["func"].split("@")[0][1:], moved and N.order_of(dict(f, no_adjust=False), pr, g["lists"]) == I,
                    N.il_uses_float(tp), N.il_has_try(tp)))
    check("ncolsim NColMdAdjustPriority moves a global unless the function uses floating point (FUNC+0xe4 & 0x80), a "
          "try block or not: (function, moved as traced, float, try)", sorted(out),
          [("dtor_int", True, False, False), ("float_int", False, True, False), ("plain_int", True, False, False),
           ("try_float", False, True, True), ("try_int", True, False, True)])


def ncolsim_fold_tests():
    """ncolsim's NColor inputs read since ncolor.md 12.4 (IL_FOLD, docs/c2/ncolor.md 12.5), offline: the frame score
    and FUNC+0xe4 from c2ncol's probes (`perfunc`, `fflags`), NColFoldTooCheap's folds (il_fold_too_cheap), the
    processing-time folds by NColMdNoFoldBenefit's cost test in processing order (il_proc_folds, il_apply_folds), the
    preference-window lists as linked (il_prefwin_lists); fixtures `c2ncol.py --export --il` (C2TRACE_ILRAW=16) of
    tests/data/ncol/fold: fold.c, tests/data/tls17/fp.cpp, tests/data/ncol/flags/flags.cpp (/EHsc), tests/data/ncol/fp.cpp,
    gzipped."""
    import gzip, json, io, contextlib, ncolsim as N
    gz = lambda n: json.loads(gzip.open(os.path.join(HERE, "tests", "data", "ncol", "fold", n)).read())["functions"]
    fs = [f for n in ("fold.json.gz", "tlsfp.json.gz", "flags.json.gz", "fp.json.gz") for f in gz(n)]
    short = lambda f: f["func"].split("@")[0].lstrip("?")
    score = sum(N.il_rbp_score(N.il_parse(f["il_pre"]), "local") == f["perfunc"]["rbpscore"] for f in fs)
    hidden = sorted(short(f) for f in fs if f["fflags"] & 0x80 and not N.il_uses_float(N.il_parse(f["il_pre"])))
    check("ncolsim the frame score (unknown SYMs: OPLOCALSCALED leaves only) as read at NColMdPerFuncInit; the float "
          "flag set by a float leaf NColor's IL no longer has", (score, len(fs), hidden), (26, 26, ["addr_fp", "init_c"]))
    ft = fn = 0
    for f in fs:
        pre, post = N.il_parse(f["il_pre"]), N.il_parse(f["il"])
        truth = {a["n"] for a, b in zip(pre, post) if a["kind"] == "I" and a["op"] == "lea" and b["op"] == "op577"}
        k = 0 if f["fflags"] & 0x80 else 1
        pred = {n for _T, d, _s in N.il_fold_too_cheap(pre, N.il_inputs(f, "il_pre"), k) for n in d}
        ft += len(truth & pred)
        fn += len(truth ^ pred)
    check("ncolsim il_fold_too_cheap: the leas NColFoldTooCheap removes (found, wrong)", (ft, fn), (67, 0))
    pw = sum(
        {int(r): [tuple(w) for w in v] for r, v in f["state"]["prefwin"].items() if v} ==
        {r: v for r, v in N.il_model_state(f, N.IL_USE + N.IL_MODEL + N.IL_READ + N.IL_FOLD)["state"]["prefwin"].items()
         if v}
        for f in fs)
    check("ncolsim il_prefwin_lists: the preference-window lists as the state probe reads them", (pw, len(fs)),
          (26, 26))
    got = {}
    for tag, use in (("read", N.IL_READ), ("fold", N.IL_READ + N.IL_FOLD)):
        with contextlib.redirect_stdout(io.StringIO()):
            c = N.cmd_ilmodel(fs, 0, use)
        b = io.StringIO()
        with contextlib.redirect_stdout(b):
            N.cmd_ilfull(fs, 0, N.IL_USE + N.IL_MODEL + use)
        got[tag] = (tuple(c[k] for k in ("tied same", "window same", "prefs same", "anti same")),
                    [ln.split(":")[1].split("single")[0].strip() for ln in b.getvalue().splitlines()[1:]])
    check("ncolsim ilmodel / ilfull on the fold fixtures (381 candidates): tied, window, preferences, anti; replay "
          "(int, xmm) and sim, IL_READ / IL_READ + IL_FOLD", (got["read"], got["fold"]),
          (((381, 380, 380, 379), ["209 of 219", "154 of 156", "360 of 375"]),
           ((381, 381, 381, 381), ["212 of 219", "155 of 156", "363 of 375"])))
    ap = rg = n = 0
    for f in gz("fold.json.gz"):
        g = N.il_model_state(f, N.IL_USE + N.IL_MODEL + N.IL_READ + N.IL_FOLD)
        for c0, c1 in zip(f["cands"], g["cands"]):
            if c0.get("ranges"):
                n += 1
                ap += sorted(c0["apps"]) == sorted(c1["apps"])
                rg += [list(v) for v in c0["ranges"]] == [list(v) for v in c1["ranges"]]
    check("ncolsim il_apply_folds: fold.c's lists as NColor holds them at processing (apps, ranges of 55)", (ap, rg, n),
          (55, 54, 55))


def ncolsim_walk_tests():
    """ncolsim's order walk as read (WALK_READ, docs/c2/ncolor.md 4), offline: NColIdentifyExtraPhysAvail's joined
    windows, NColUpdatePhysregAvail's piece boundaries, NColInsertUse's extensions, the used callee-saved registers in
    NColMdGetPrefRegOrder, the strict window overlap, the preference windows as linked lists, NColDetermineCovered's
    boundary tests and NColBestCoverage, against the earlier walk; fixtures tests/data/ncol/walk (walk.c: `c2ncol.py
    --export --il --cov --dpa`, gzipped: BestCoverage's per-register scores) and the fold / xmm / calls / flags ones."""
    import gzip, json, io, contextlib, ncolsim as N
    d = os.path.join(HERE, "tests", "data", "ncol")
    gz = lambda *p: json.loads(gzip.open(os.path.join(d, *p)).read())["functions"]
    sets = (("walk", lambda: gz("walk", "walk.json.gz")),
            ("fold", lambda: [f for n in ("fold.json.gz", "tlsfp.json.gz", "flags.json.gz", "fp.json.gz")
                              for f in gz("fold", n)]),
            ("xmm", lambda: gz("xmm", "xmm.json.gz") + gz("xmm", "fp.json.gz")), ("calls", lambda: gz("calls", "calls.json.gz")),
            ("flags", lambda: gz("flags", "flags.json.gz")))
    lines = lambda b: [ln.split(":")[1].split("single")[0].strip() for ln in b.getvalue().splitlines() if " of " in ln]
    saved = N.WALK
    got = {}
    try:
        for walk in ((), N.WALK_READ):
            N.WALK = walk
            for tag, fs in sets:
                b = io.StringIO()
                with contextlib.redirect_stdout(b):
                    N.cmd_replay(fs(), 0)
                    N.cmd_sim(fs(), 0)
                    N.cmd_ilfull(fs(), 0, N.IL_USE + N.IL_MODEL + N.IL_READ + N.IL_FOLD)
                got[(tag, bool(walk))] = lines(b)
        N.WALK = N.WALK_READ
        n = ok = 0
        sx = lambda v: None if v is None or v == 0x80000000 else (v - (1 << 32) if v & 0x80000000 else v)
        for f in gz("walk", "walk.json.gz"):        # BestCoverage's first call per candidate: every register's score
            st = f["state"]
            av, pw, done = N.avail_of(st), N.pw_init(f, st), {}
            for c in f["cands"]:
                regs = c["regions"]
                if not c.get("ranges") or not regs:
                    continue
                extra = N.extra_avail(N.il_tupmap(f), c, av)
                if c.get("cov") and len(c["cov"]) >= 15:
                    wa = N.walk_args(c, st, pw)
                    a_ = wa.get("avoid") or ()
                    order = N.used_order(f)
                    order = [x for x in order if x not in a_] + [x for x in order if x in a_]
                    sc = []
                    N.best_coverage(f, c, av, c["ranges"], order, N.useable(c), sc, done=done)
                    mine = {x[0]: x[1] for x in sc}
                    for e in c["cov"][:15]:
                        n += 1
                        ok += mine.get(N.regname(e["reg"])) == sx(e["score"])
                if c.get("prefwin"):
                    N.pw_drop(pw, tuple(c["prefwin"]))
                for r in regs:
                    g = N.ALIAS.get(r["reg"])
                    if g in N.NUM and N.NUM[g] in av:
                        rr = N.region_ranges(c, r)
                        av[N.NUM[g]] = N.cut_of(f, c, av[N.NUM[g]], rr)
                        done.setdefault(c.get("sym"), []).append([g, list(rr)])
                N.restore_extra(av, extra)
    finally:
        N.WALK = saved
    check("ncolsim walk: walk.c replay, sim, ilfull (replay, sim): the earlier walk / WALK_READ",
          (got[("walk", False)], got[("walk", True)]),
          (["42 of 44", "42 of 44", "42 of 44", "42 of 44"], ["44 of 44", "44 of 44", "44 of 44", "44 of 44"]))
    check("ncolsim walk: fold fixtures (replay int / xmm, sim, ilfull) the earlier walk / WALK_READ",
          (got[("fold", False)], got[("fold", True)]),
          (["212 of 219", "155 of 156", "363 of 375", "212 of 219", "155 of 156", "363 of 375"],
           ["219 of 219", "156 of 156", "374 of 375", "219 of 219", "156 of 156", "374 of 375"]))
    check("ncolsim walk: xmm + fp.cpp, calls, flags with WALK_READ (replay, sim, ilfull)",
          (got[("xmm", True)], got[("calls", True)], got[("flags", True)]),
          (["101 of 101", "214 of 214", "314 of 315", "101 of 101", "214 of 214", "314 of 315"],
           ["74 of 74", "72 of 74", "74 of 74", "74 of 74"],
           ["70 of 70", "4 of 4", "74 of 74", "70 of 70", "4 of 4", "74 of 74"]))
    check("ncolsim best_coverage: walk.c's NColBestCoverage scores per register as c2ncol --cov read them", (ok, n),
          (59, 60))


def ncolsim_foldcopy_tests():
    """docs/c2/ncolor.md 12.8, offline (tests/data/ncol/foldcopy, exports of 17.00 and 19.38): a load folded into a
    register copy keeps its address alive; a value c2 can make again skips the improvement step; a function with more
    than 80 free ranges per register is exported whole. Each fix switched off must lose picks."""
    import gzip, json, ncolsim as N
    d = os.path.join(HERE, "tests", "data", "ncol", "foldcopy")

    def run(fs):
        ok = n = 0
        for f in fs:
            f.pop("_folds", None)
            f["walk"] = N.WALK_FULL
            g = N.simulate(f, watch={"name": ""})
            for c in f["cands"]:
                if len(c["regions"]) == 1 and g.get(c["name"]) and N.klass(c) == "int":
                    n += 1
                    ok += N.ALIAS.get(c["regions"][0]["reg"]) == g[c["name"]]
        return ok, n
    for b, want in WANT_FOLDCOPY:
        fs = json.loads(gzip.open(os.path.join(d, "foldcopy.%s.json.gz" % b)).read())["functions"]
        got = [run(fs)]
        rec = N._recomputable
        try:
            N.MOV_FOLD = False
            got.append(run(fs))
            N.MOV_FOLD, N._recomputable = True, lambda f, c: False
            got.append(run(fs))
        finally:
            N.MOV_FOLD, N._recomputable = True, rec
        check("ncolsim foldcopy %s: sim (right, all); without the copy fold; without the recomputable test" % b, got, want)
        big = [f for f in fs if "manycalls" in f["func"]][0]
        av = big["state"]["avail"]["1"]
        check("c2ncol --export %s: rax's free ranges reach the end of a function with 95 calls" % b,
              (len(av) > 80, av[-1][1]), (True, big["state"]["ntup"]))


WANT_FOLDCOPY = (("17.00", [(146, 146), (145, 146), (144, 146)]), ("19.38", [(146, 147), (145, 147), (145, 147)]))


def ncolsim_improve_tests():
    """docs/c2/ncolor.md 12.8, offline (tests/data/ncol/improve: ten generated functions, exports of 17.00 and 19.38
    without --cov): the improvement step (NColIsLousyCoverage on the range bounds, the victim search and the window
    as read), a region of the rest improved too, a recalculable constant's region folded away after it was separated
    (`regfold`), a single-tuple region put on its memory home (`single`), a victim that can be recalculated at cost 0.
    The whole run and the replay are right; each rule switched off loses picks."""
    import gzip, json, io, contextlib, ncolsim as N
    d = os.path.join(HERE, "tests", "data", "ncol", "improve")

    def run(fs, walk):
        ok = n = 0
        for f in fs:
            for k in ("_folds", "_bc", "_bc_sw"):
                f.pop(k, None)
            f["walk"] = walk
            g = N.simulate(f, watch={"name": ""})
            for c in f["cands"]:
                if len(c["regions"]) == 1 and c["name"] in g:
                    n += 1
                    ok += N.ALIAS.get(c["regions"][0]["reg"]) == g[c["name"]]
        return ok, n
    for b, want, wrep in WANT_IMPROVE:
        raw = gzip.open(os.path.join(d, "improve.%s.json.gz" % b)).read()
        check("ncolsim improve %s: the export names no local path" % b,
              any(x in raw for x in (b"/" + b"Users/", b"/home/", b"/private/", b":\\\\")), False)
        fs = json.loads(raw)["functions"]
        for f in fs:
            N._uniq_names(f)
        got = [run(fs, N.WALK_FULL)]
        for k in ("regfold", "single", "improve"):
            got.append(run(fs, tuple(x for x in N.WALK_FULL if x != k)))
        try:
            N.GAP_RECALC0 = False
            got.append(run(fs, N.WALK_FULL))
        finally:
            N.GAP_RECALC0 = True
        check("ncolsim improve %s: sim (right, all); without regfold; without single; without improve; without the "
              "cost-0 victim" % b, got, want)
        fs = json.loads(raw)["functions"]
        for f in fs:
            f["walk"] = N.WALK_FULL
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            N.cmd_replay(fs, show=0)
        check("ncolsim improve %s: replay without `separate` records (the model's pieces, confirmed by the trace)" % b,
              buf.getvalue().splitlines()[0].split(":")[1].split("single")[0].strip(), wrep)


WANT_IMPROVE = (("17.00", [(269, 269), (264, 269), (268, 269), (264, 269), (269, 269)], "269 of 269"),
                ("19.38", [(275, 275), (271, 275), (274, 275), (270, 275), (274, 275)], "275 of 275"))


def ncolsim_split_tests():
    """ncolsim's split regions and the rest of IL_SIM (docs/c2/ncolor.md 4.9, 12.6), offline, on our own sources
    tests/data/ncol/split (vm.c, tok.c, sortx.c, lz.c, fmt.c, hmap.c: switch loops, two switches in one loop, recursion,
    parameters copied from memory, macro-local values; `c2ncol.py --export --il --cov`, gzipped, with the kept / rest
    probes of NColSeparateProcessedRegion): NColRangesToMinTupleRegions / NColMinimizeRangeLiveness against the probes,
    the zone depth at a switch, and replay / sim / ilfull with WALK_READ + IL_FOLD against WALK_FULL + IL_SIM."""
    import gzip, json, io, contextlib, ncolsim as N
    d = os.path.join(HERE, "tests", "data", "ncol", "split")
    fs = lambda: [f for n in ("vm", "tok", "sortx", "lz", "fmt", "hmap")
                  for f in json.loads(gzip.open(os.path.join(d, n + ".json.gz")).read())["functions"]]
    lines = lambda b: [ln.split(":")[1].split("single")[0].strip() for ln in b.getvalue().splitlines() if " of " in ln]
    saved = N.WALK
    got = {}
    try:
        for tag, walk, use in (("before", N.WALK_READ, N.IL_FOLD), ("after", N.WALK_FULL, N.IL_FOLD + N.IL_SIM)):
            N.WALK = walk
            b = io.StringIO()
            with contextlib.redirect_stdout(b):
                N.cmd_replay(fs(), 0)
                N.cmd_sim(fs(), 0)
                N.cmd_ilfull(fs(), 0, N.IL_USE + N.IL_MODEL + N.IL_READ + use)
            got[tag] = lines(b)
        N.WALK = N.WALK_FULL
        nk = ok = okr = 0
        for f in fs():
            for c in f["cands"]:
                cur = [tuple(x) for x in c.get("ranges") or []]
                for s in c.get("separate") or []:
                    if "kept" in s and len(s["ranges"]) >= s["n"]:
                        N._drop_loaded_mem(f, c)
                        kept, rest = N.separate(f, c, cur, [list(w[:6]) for w in s["ranges"]])
                        nk += 1
                        ok += kept == [tuple(x) for x in s["kept"]]
                        okr += (rest or None) == ([tuple(x) for x in s.get("rest") or []] or None)
                    cur = [tuple(x) for x in s.get("rest") or []]
        zn = z0 = z1 = 0
        for f in fs():
            x0, x1 = N.il_inputs(f), N.il_inputs(dict(f, zoneswitch=True, swlive=True))
            for b in range(len(x0["depth"]) - 1):
                zn += 1
                z0 += x0["depth"][b] == N.depth(f["state"], b)
                z1 += x1["depth"][b] == N.depth(f["state"], b)
    finally:
        N.WALK = saved
    check("ncolsim split: replay, sim, ilfull (replay, sim) of tests/data/ncol/split, WALK_READ + IL_FOLD / WALK_FULL + "
          "IL_SIM", (got["before"], got["after"]),
          (["634 of 635", "620 of 635", "630 of 635", "596 of 635"], ["635 of 635", "631 of 635", "635 of 635", "635 of 635"]))
    check("ncolsim split: NColSeparateProcessedRegion's kept pieces and rest (min_regions) as probed; zone depth per "
          "block (the size bound / the switch dominance)", (ok, okr, nk, z0, z1, zn), (48, 48, 48, 641, 724, 724))


def sched17_predict_tests():
    """tools/c2sched_x64.py --predict offline: each region's DAG, latencies, units and static priorities built from
    its IL (tests/data/sched17/il/*.json: `c2sched_x64.py --il --export` of tests/data/ncol's c1 / c2 / sum and zlib's
    adler32 compress uncompr zutil inftrees; docs/c2/sched17.md 6.x) against the traced DAG, and the schedule."""
    import glob
    os.environ.setdefault("C2_BUILD", "14.00")
    import c2sched_x64 as S
    if not S.have_c2_1700():
        print("  sched17 predict: skipped (reads OpSchedInfoK8 from the 17.00 c2.dll, which is not set up here)")
        return
    fns = []
    for p in sorted(glob.glob(os.path.join(HERE, "tests", "data", "sched17", "il", "*.json"))):
        fns += S.load_export(p)
    c, _ = S.compare_dag(fns)
    check("sched17 predict: traced edges reproduced from the IL (+ alias facts)",
          (c["edges both"], c["edges traced"], c["edges predicted"]), (1242, 1242, 1242))
    check("sched17 predict: node latency, unit, height, static priority from the IL and OpSchedInfoK8",
          (c["lat"], c["unit"], c["height"], c["static"], c["nodes"]), (565, 565, 565, 565, 565))
    check("sched17 predict: DAG exact / issue order with the predicted DAG / with the traced DAG",
          (c["dag exact"], c["order predicted dag"], c["order traced dag"], c["regions"]), (92, 92, 92, 92))
    c, _ = S.compare_dag(fns, alias=False)
    check("sched17 predict, IL only (PAS guess): edges, static priorities, issue order",
          (c["edges both"], c["static"], c["order predicted dag"]), (1236, 557, 91))
    # the IL leaf parser: register families, a memory leaf with base / index / PAS
    r = S._c2_1700()["regs"]
    check("sched17 predict: register families (eax in rax, ah at 8, cc_zf in cc)",
          (S.reginfo(r["eax"]), S.reginfo(r["ah"]), S.reginfo(r["cc_zf"])), ((1, 32, 0), (1, 8, 8), (353, 1, 3)))
    lf = S._leaf("[rsi=a$1:1008+rdi=n$1:1008*4+-8]@22:1004", 6, 0)
    check("sched17 predict: memory leaf text", (lf["base"], lf["index"], lf["scale"], lf["pas"], lf["disp"]),
          (r["rsi"], r["rdi"], 2, 0x22, "-8"))


def sched17_atom_tests():
    """tools/c2sched_x64.py's Atom model (/favor:ATOM, docs/c2/sched17.md 7) offline: tests/data/sched17/atom/*.json are
    `c2sched_x64.py --il --export` of tests/data/ncol's c1 / c2 / sum and zlib's adler32 compress uncompr zutil
    inftrees inffast under /O2 /favor:ATOM. The replay from the traced DAG needs no DLL (ports and throughputs are in
    the export); the prediction from the IL reads OpSchedInfoAtom from the 17.00 c2.dll."""
    import glob, io, contextlib
    os.environ.setdefault("C2_BUILD", "14.00")
    import c2sched_x64 as S
    fns = []
    for p in sorted(glob.glob(os.path.join(HERE, "tests", "data", "sched17", "atom", "*.json"))):
        fns += S.load_export(p)
    check("sched17 atom: every exported function traced with the Atom model (MOD+0x398 bit 6)",
          sorted({f.get("model") for f in fns}), ["atom"])
    with contextlib.redirect_stdout(io.StringIO()):
        got = S.check(fns, 0)
    regs = [r for f in fns for r in f["regions"] if len(r["sel"]) >= 2]
    order = lambda r, **kw: S.simulate(r, **kw) == [s["lex"] for s in r["sel"]]
    check("sched17 atom: regions in the traced order (Atom replay / with breakable edges / K8 rules)",
          (got, sum(order(r, model="atom", breaks=True) for r in regs), sum(order(r) for r in regs)),
          ((127, 132), 132, 82))
    if not S.have_c2_1700():
        print("  sched17 atom predict: skipped (reads OpSchedInfoAtom from the 17.00 c2.dll, which is not set up here)")
        return
    c, _ = S.compare_dag(fns)
    check("sched17 atom predict: traced edges reproduced from the IL (+ alias facts)",
          (c["edges both"], c["edges traced"], c["edges predicted"]), (1840, 1840, 1840))
    check("sched17 atom predict: node latency, unit, height, static priority from the IL and OpSchedInfoAtom",
          (c["lat"], c["unit"], c["height"], c["static"], c["nodes"]), (877, 877, 877, 877, 877))
    check("sched17 atom predict: DAG exact / issue order with the predicted DAG / with the traced DAG",
          (c["dag exact"], c["order predicted dag"], c["order traced dag"], c["regions"]), (132, 132, 127, 132))
    # a 32-bit _imul3 (callbacks): port 0, throughput 1, latency 5, the multiply unit
    v = S.sel_tuple(dict(opc=0xf6, ttype=0x1004, srck=[1, 7], dstk=[1], srcw=[[0x1004, 0, 0, 0], [0x1004, 5, 0, 0]],
                         dstw=[[0x1004, 0]]))
    check("sched17 atom: _imul3 r32, r32, imm port / throughput / latency / unit",
          (S.atom_port(v), S.atom_throughput(v), S.atom_latency(v), S.atom_unit(v)), (0x10, 1, 5, 1))
    sched17_atom_break_tests()


def sched17_atom_break_tests():
    """SchmdDepIsBreakable's address-form tests (docs/c2/sched17.md 1.6) on tests/data/sched17/atom/breaks/trees.json:
    zlib's gen_codes and gen_bitlen (`c2sched_x64.py --il --export`, /O2 /favor:ATOM; the IL probe logs each memory
    leaf's +0x2c / +8). gen_codes region 1: `lea rax, [r8 + r10*2]` feeds `add r9w, [rax*1 + 0]`, an address with a
    symbol part (form 0x500, +0x2c = the local array next_code, not in the IL dump): not breakable; taken as
    [rax*1 + 0] without it, it would be a kind-5 fold. gen_bitlen region 18: the lea -> movzx edge split (kind 6)."""
    import c2sched_x64 as S
    fns = S.load_export(os.path.join(HERE, "tests", "data", "sched17", "atom", "breaks", "trees.json"))
    c, _ = S.compare_dag(fns)
    check("sched17 atom breaks: gen_codes + gen_bitlen: regions, DAG exact, order with the predicted / traced DAG",
          (c["regions"], c["dag exact"], c["order predicted dag"], c["order traced dag"]), (28, 28, 28, 28))
    fn = {f["func"]: f for f in fns}
    r = fn["gen_codes"]["regions"][1]

    def kinds(r, lex):
        return [(e["to"], e["type"], e.get("brk")) for e in S.predict_dag(r, True, "atom")[lex]["succ"]]
    plain = kinds(r, 1)
    for nd in r["nodes"]:
        nd.pop("src3", None)
        nd.pop("dst3", None)
    for s in r["sel"]:
        s.pop("srcw", None)
    check("sched17 atom breaks: gen_codes lea -> add [S + rax*1]: not breakable; without +0x2c a kind-5 fold",
          (plain, kinds(r, 1)), ([(2, 1, None), (5, 2, None)], [(2, 1, 5), (5, 2, None)]))
    check("sched17 atom breaks: gen_bitlen region 18 lea -> movzx [r10 + 2]: split, kind 6 + a plain anti edge",
          kinds(fn["gen_bitlen"]["regions"][18], 1), [(2, 1, 6), (2, 2, None)])


def sched17_alias_il_tests():
    """c2sched_x64's alias facts from the IL (ILAlias, docs/c2/sched17.md 6.2) offline on tests/data/sched17/il and
    atom: the compiler's logged answers (ItfPasInterf / ItfIsMemberOfPas) reproduced, and --predict with them in
    place of the logged ones (the logged-facts and PAS-guess numbers of sched17_predict_tests stay as they are)."""
    import glob
    os.environ.setdefault("C2_BUILD", "14.00")
    import c2sched_x64 as S
    if not S.have_c2_1700():
        print("  sched17 alias il: skipped (reads OpSchedInfoK8 from the 17.00 c2.dll, which is not set up here)")
        return
    got = []
    for d in ("il", "atom"):
        fns = []
        for p in sorted(glob.glob(os.path.join(HERE, "tests", "data", "sched17", d, "*.json"))):
            fns += S.load_export(p)
        right = [0, 0, 0, 0]
        for f in fns:
            info = S.fn_alias_info(f)
            for r in f["regions"]:
                if not r.get("nodes") or not r.get("alias"):
                    continue
                x = S.ILAlias([S.il_tuple(n) for n in sorted(r["nodes"], key=lambda n: n["lex"])], info)
                for a, b, t in r["alias"]["pas"]:
                    right[bool(S.pas_interf(a, b, x.pas)) != bool(t)] += 1
                for a, b, t in r["alias"]["memb"]:
                    right[2 + (bool(S.memb_interf(a, b, x.memb)) != bool(t))] += 1
        c, _ = S.compare_dag(fns, alias="il")
        got.append((tuple(right), (c["edges both"], c["static"], c["order predicted dag"], c["dag exact"])))
    check("sched17 alias il: answers right / wrong (pas, member) and predict (edges, static, order, DAG exact), K8",
          got[0], ((43, 6, 40, 1), (1242, 563, 92, 89)))
    check("sched17 alias il: the same on the Atom exports",
          got[1], ((84, 6, 43, 1), (1840, 875, 132, 129)))
    # the rules on a hand-made region: s->a / s->b through one pointer, q[0] through another argument, a local
    # array t[] whose address is never taken
    t = [S.il_tuple(dict(opc=0, kind=0, tflags=1, cc=0, type=0, lex=k + 1, src=[], dst=[], il=il)) for k, il in
         enumerate(["I 1 mov 1 0 | [rcx=s$1:1008+0]@20:1004 <- r8d=x$1:1004 rcx=s$1:1008",
                    "I 2 mov 1 0 | [rcx=s$1:1008+4]@21:1004 <- r8d=x$1:1004 rcx=s$1:1008",
                    "I 3 mov 1 0 | [rdx=q$1:1008+0]@22:1004 <- r9d=y$1:1004 rdx=q$1:1008",
                    "I 4 mov 1 0 | [rcx=s$1:1008+2]@23:1004 <- r8d=x$1:1004 rcx=s$1:1008"])]
    x = S.ILAlias(t, dict(esc=set(), params={"s$1", "q$1"}, pnames=set(), stored=set()))
    check("sched17 alias il: disjoint fields of one pointer / two pointer arguments / overlapping fields",
          (x.pas.get((0x20, 0x21)), x.pas.get((0x20, 0x22)), x.pas.get((0x21, 0x23)), x.pas.get((0x20, 7))),
          (False, True, True, None))


def sched17_1938_tests():
    """tools/c2sched_x64.py on cl 19.38 x64 (docs/c2/port-1938.md): tests/data/sched17/1938/*.json.gz are
    `c2sched_x64.py --il --export` of tests/data/ncol's c1, sum, xmm/xmm.c, split/sortx.c and x87stack.cpp (/O2
    and /O1) under --c2 19.38 (Atom default). Offline: the 19.38 facts are in the export (fusion on every region,
    speed flag, prologue counters / limit 23, raw_opc/widen per node, kill sets translated to the 17.00 model's
    register families, inlined membership answers from ItfPartialInterf, opcode remap); the replay holds
    macro-fusion on Atom and the prediction from the IL reproduces the traced DAG (opcode remap fallback, kill
    translation, partial-vector anti-edge root widening, SchmdBreakDep edges)."""
    import gzip, io, contextlib, tempfile
    os.environ.setdefault("C2_BUILD", "14.00")
    import c2sched_x64 as S
    check("sched17 19.38: register-set kill ids -> the 17.00 model families",
          [S._kill_reg_1938(r) for r in (1, 120, 126, 135, 136, 151, 152, 183, 184, 199, 200, 231,
                                         104, 111, 424, 427, 439)],
          [1, 112, 118, 127, 616, 631, 112, 631, 112, 127, 112, 631, 500, 507, 520, 523, 439])
    check("sched17 19.38: AVX-512 / mask / bounds register names -> model register families",
          [S._leaf(x, 1, 0)["reg"] for x in ("zmm0=t:40", "zmm1=t:40", "zmm20=t:40", "xmm20=t:40", "k3=t:40",
                                             "bnd2=t:40", "tmm7=t:40")], [112, 113, 620, 620, 503, 522, 567])
    d = tempfile.mkdtemp()
    paths = {}
    names = ("c1", "sum", "xmm", "avx512")
    for n in names:
        p = os.path.join(d, n + ".json")
        with open(p, "wb") as f:
            f.write(gzip.open(os.path.join(HERE, "tests", "data", "sched17", "1938", n + ".json.gz")).read())
        paths[n] = p
    fns = []
    for n in names:
        fns += S.load_export(paths[n])
    xm = {f["func"]: f for f in S.load_export(paths["xmm"])}
    k = xm["f_keep"]["regions"][0]["kill"]
    remapped = {(n.get("raw_opc"), n["opc"]) for f in fns for r in f["regions"] for n in r["nodes"]}
    widen = {(n.get("raw_opc"), bool(n.get("widen"))) for f in fns for r in f["regions"] for n in r["nodes"]}
    check("sched17 19.38: fixtures are Atom regions with fusion, remapped opcodes, widen flags and translated kills",
          (len(fns), sum(len(f["regions"]) for f in fns), sorted({f.get("model") for f in fns}),
           all(r.get("fusion") for f in fns for r in f["regions"]),
           (256, 255) in remapped, (360, 359) in remapped, (2201, 0) in remapped,
           any(w for _, w in widen), any(not w for _, w in widen), (360, False) in widen, (276, True) in widen,
           all(x in k["13"] for x in (500, 507, 113, 117, 520, 523)),
           not any(x in k["13"] for x in list(range(104, 112)) + list(range(424, 428)))),
          (14, 70, ["atom"], True, True, True, True, True, True, True, True, True, True))
    syn = [(n.get("raw_opc"), n["opc"]) for f in S.load_export(paths["avx512"]) for r in f["regions"]
           for n in r["nodes"] if n.get("opc", 0) >= S.SYN_BASE]
    check("sched17 19.38: 19.38-only AVX-512 opcodes mapped to synthetic model ids with their 19.38 rows",
          (sorted(set(syn)), sorted(set(S.load_export(paths["avx512"])[0]["regions"][0].keys()) &
                                    {"fusion"})), (sorted({(1457, 5553), (1458, 5554), (1500, 5596), (1626, 5722)}),
                                                  ["fusion"]))
    with contextlib.redirect_stdout(io.StringIO()):
        got = S.check(fns, 0)
    check("sched17 19.38: every region issued in the model's order (Atom replay with the macro-fusion hold)", got,
          (70, 70))
    extra_paths = {}
    for n in ("sortx", "prolog", "size_o1"):
        p = os.path.join(d, n + ".json")
        with open(p, "wb") as f:
            f.write(gzip.open(os.path.join(HERE, "tests", "data", "sched17", "1938", n + ".json.gz")).read())
        extra_paths[n] = p
    ps = extra_paths["sortx"]
    sfns = S.load_export(ps)
    pfns = S.load_export(extra_paths["prolog"])
    ofns = S.load_export(extra_paths["size_o1"])
    with contextlib.redirect_stdout(io.StringIO()):
        sgot = S.check(sfns, 0)
    check("sched17 19.38: sortx regions issued in the model's order (Atom replay with the macro-fusion hold)",
          sgot, (96, 96))
    pall = [(f, r) for f in pfns for r in f["regions"]]
    oall = [(f, r) for f in ofns for r in f["regions"]]
    check("sched17 19.38: Atom regions with hold; prologue counters, limit 23 and /O1 speed flag",
          (len(pall), {f.get("model") for f, _ in pall + oall}, {r["fusion"] for _, r in pall + oall},
           sum("prolog" in r for _, r in pall) > 0, {r.get("prolog_max") for _, r in pall if "prolog" in r},
           {r.get("speed") for _, r in pall}, {r.get("speed") for _, r in oall}),
          (29, {"atom"}, {True}, True, {23}, {None}, {False}))
    long = [r for f in pfns for r in f["regions"] if "prolog" in r and len(r["sel"]) > S.PROLOG_MAX]
    lex = lambda r: [s["lex"] for s in r["sel"]]                                       # noqa: E731
    run = lambda r, **k: S.simulate(dict(r, **k), breaks=True, model="atom", hold=True)   # noqa: E731
    check("sched17 19.38: the prologue limit (23) decides the order of the long first regions",
          (len(long), [run(r) == lex(r) for r in long], [run(r, prolog=None) == lex(r) for r in long],
           [run(r, prolog_max=25) == lex(r) for r in long]),
          (3, [True, True, True], [True, False, False], [True, False, False]))
    rb = S.rust_engine()
    if rb:
        same = True
        for n in names:
            r = subprocess.run([rb, "sched17", "check", paths[n]], capture_output=True, text=True)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                S.check(S.load_export(paths[n]), 0)
            same = same and r.returncode == 0 and r.stdout == buf.getvalue()
        check("sched17 19.38: the Rust engine prints the Python replay result (fusion hold)", same, True)
        same = []
        for n in ("sortx", "prolog", "size_o1"):
            r = subprocess.run([rb, "sched17", "check", extra_paths[n]], capture_output=True, text=True)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                S.check(S.load_export(extra_paths[n]), 0)
            same.append(r.returncode == 0 and r.stdout == buf.getvalue())
        check("sched17 19.38: the Rust engine prints the Python replay result (sortx, prolog, /O1)", same,
              [True, True, True])
        import schedwant as SW, types
        f = next(f for f in fns if any(r.get("fusion") and len(r["sel"]) >= 8 for r in f["regions"]))
        r = next(r for r in f["regions"] if r.get("fusion") and len(r["sel"]) >= 8)
        reg = SW.Region17(S, r, f.get("model", "atom"), S.fn_alias_info(f))
        req = SW.rust_request(reg, reg.order, types.SimpleNamespace(depth=1, top=1, edges=False))
        check("sched17 19.38: the Rust sched want request carries the fusion hold", req.get("fusion"), True)
        fl = next(f for f in pfns if any(r is long[0] for r in f["regions"]))
        regp = SW.Region17(S, long[0], "atom", S.fn_alias_info(fl))
        reqp = SW.rust_request(regp, regp.order, types.SimpleNamespace(depth=1, top=1, edges=False))
        check("sched17 19.38: the Rust sched want request carries the prologue limit",
              (reqp.get("prolog"), reqp.get("prolog_max")), (list(long[0]["prolog"]), 23))
    if not S.have_c2_1700():
        print("  sched17 19.38 predict: skipped (reads OpSchedInfoAtom from the 17.00 c2.dll, which is not set up here)")
        return
    c, bad = S.compare_dag(fns)
    check("sched17 19.38 predict: traced edges, DAG exact, node fields and issue order from the IL (Atom)",
          (c["regions"], c["edges both"], c["edges traced"], c["edges predicted"], c["edges same type+lat"],
           c["dag exact"], c["nodes"], c["lat"], c["unit"], c["height"], c["static"],
           c["order predicted dag"], c["order traced dag"]),
          (70, 806, 806, 806, 806, 70, 470, 470, 470, 470, 470, 70, 70))
    check("sched17 19.38 predict: no differing region", [(x[0], x[1]) for x in bad], [])
    sc, sbad = S.compare_dag(sfns)
    check("sched17 19.38 predict: sortx traced edges, DAG exact, node fields and issue order from the IL (Atom)",
          (sc["regions"], sc["edges both"], sc["edges traced"], sc["edges predicted"], sc["edges same type+lat"],
           sc["dag exact"], sc["nodes"], sc["lat"], sc["unit"], sc["height"], sc["static"],
           sc["order predicted dag"], sc["order traced dag"]),
          (96, 712, 712, 712, 712, 96, 494, 494, 494, 494, 494, 96, 96))
    check("sched17 19.38 predict: sortx no differing region", [(x[0], x[1]) for x in sbad], [])
    # the two edges added while scheduling (SchmdBreakDep -> DagMakeForwardControlDep): sift region 8 and
    # heapsort_recs region 9 fold the kind-5 lea edge 5 -> 6 when 6 issues first; 5 is left without successors and
    # gets a control edge to the next control point (the jcc, lex 8); trace logs the DAG at each node's issue.
    added = []
    for fn, k in (("sift", 8), ("heapsort_recs", 9)):
        f = next(f for f in sfns if f["func"] == fn)
        r = f["regions"][k]
        m = f.get("model", "k8")
        nodes = S.predict_dag(r, True, m, S.fn_alias_info(f))
        elog = {}
        S.simulate(dict(sel=S.predicted_sel(r, nodes, m), prolog=r.get("prolog")), breaks=True, model=m,
                   hold=r.get("fusion"), edge_log=elog)
        added.append((fn, elog["removed"], elog["added"]))
    check("sched17 19.38 predict: SchmdBreakDep removes lea -> mov kind-5 and adds the forward control edge to jcc",
          added, [("sift", [(5, 6)], [(5, 8)]), ("heapsort_recs", [(5, 6)], [(5, 8)])])
    for label, pf, want in (
            ("x87stack /O2 (prologue limit 23, inlined membership answers)", pfns,
             (29, 873, 873, 873, 873, 29, 349, 349, 349, 349, 349, 29, 29)),
            ("x87stack /O1 (speed flag)", ofns,
             (24, 623, 623, 623, 623, 24, 265, 265, 265, 265, 265, 24, 24))):
        pc, pbad = S.compare_dag(pf)
        check("sched17 19.38 predict: %s: edges, DAG exact, node fields and issue order from the IL (Atom)" % label,
              (pc["regions"], pc["edges both"], pc["edges traced"], pc["edges predicted"], pc["edges same type+lat"],
               pc["dag exact"], pc["nodes"], pc["lat"], pc["unit"], pc["height"], pc["static"],
               pc["order predicted dag"], pc["order traced dag"]), want)
        check("sched17 19.38 predict: %s: no differing region" % label, [(x[0], x[1]) for x in pbad], [])


def sched17_1929_tests():
    """tools/c2sched_x64.py on cl 19.29 x64 (docs/c2/port-1929.md 5.4): tests/data/sched17/1929/*.json.gz are
    `c2sched_x64.py --il --export` under --c2 19.29 of ncol's c1, sum and xmm/xmm.c (/O2), newops1929.c (/O2
    /arch:AVX512), c2f17/cn.c (/O1) and c2f17/x87stack.cpp (/O2). Offline: the replay with the macro-fusion hold,
    the prologue limit (PROLOG_MAX) and, under /O1, the speed flag; without either fact regions come out wrong."""
    import gzip, io, contextlib, tempfile
    os.environ.setdefault("C2_BUILD", "14.00")
    import c2sched_x64 as S
    m = S._MODERN["19.29.30159-x64"]
    check("sched17 19.29: register-set kill ids -> the 17.00 model families (bnd0 is 616, not 424)",
          [S._kill_reg_1938(r, m["bnd"]) for r in (120, 152, 184, 200, 104, 616, 619, 424)],
          [112, 112, 112, 112, 500, 520, 523, 424])
    tab = json.load(open(os.path.join(HERE, "tools", "c2builds", "19.29.30159-x64.json")))["regnames"]
    check("sched17 19.29: a part of a register in a kill set (xmm0h, xmm5h, xmm0l, xmm3s) goes by its name",
          [S.reginfo(S._kill_reg_1938(r, m["bnd"], tab)) for r in (296, 301, 392, 491)],
          [(112, 64, 64), (117, 64, 64), (112, 64, 0), (115, 32, 0)])
    d = tempfile.mkdtemp()
    fns, paths = {}, {}
    for n in ("c1", "sum", "xmm", "newops", "size_o1", "prolog"):
        paths[n] = os.path.join(d, n + ".json")
        with open(paths[n], "wb") as f:
            f.write(gzip.open(os.path.join(HERE, "tests", "data", "sched17", "1929", n + ".json.gz")).read())
        fns[n] = S.load_export(paths[n])
    allr = [(f, r) for n in fns for f in fns[n] for r in f["regions"]]
    check("sched17 19.29: Atom regions with the hold; prologue counters, /O1 mark and no partial-vector widening",
          (len(allr), {f.get("model") for f, _ in allr}, {r["fusion"] for _, r in allr},
           sum("prolog" in r for f in fns["prolog"] for r in f["regions"]) > 0,
           {r.get("speed") for f in fns["size_o1"] for r in f["regions"]},
           any(n.get("widen") for _, r in allr for n in r["nodes"])),
          (169, {"atom"}, {True}, True, {False}, False))
    long = [r for f in fns["prolog"] for r in f["regions"] if "prolog" in r and len(r["sel"]) > S.PROLOG_MAX]
    lex = lambda r: [s["lex"] for s in r["sel"]]                                       # noqa: E731
    run = lambda r, **k: S.simulate(dict(r, **k), breaks=True, model="atom", hold=True)   # noqa: E731
    check("sched17 19.29: the prologue limit decides the order of the long first regions",
          (len(long), [run(r) == lex(r) for r in long], [run(r, prolog=None) == lex(r) for r in long]),
          (3, [True, True, True], [True, False, False]))
    for n in ("c1", "sum", "xmm", "newops", "size_o1"):
        with contextlib.redirect_stdout(io.StringIO()):
            got = S.check(fns[n], 0)
        want = {"c1": 11, "sum": 13, "xmm": 33, "newops": 5, "size_o1": 78}[n]
        check("sched17 19.29: %s: every region issued in the model's order" % n, got, (want, want))
    rb = S.rust_engine()
    if rb:
        same = []
        for n in fns:
            r = subprocess.run([rb, "sched17", "check", paths[n]], capture_output=True, text=True)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                S.check(S.load_export(paths[n]))
            same.append(r.returncode == 0 and r.stdout == buf.getvalue())
        check("sched17 19.29: the Rust engine prints the Python replay result (hold, prologue limit)", same, [True] * 6)
        import schedwant as SW, types
        reg = SW.Region17(S, long[0], "atom", None)
        req = SW.rust_request(reg, reg.order, types.SimpleNamespace(depth=1, top=1, edges=False))
        check("sched17 19.29: the Rust sched want request carries the prologue limit",
              (req.get("prolog"), sum(bool(x.get("pro")) for x in req["sel"])),
              (list(long[0]["prolog"]), long[0]["prolog"][0]))
    if not S.have_c2_1700():
        print("  sched17 19.29 predict: skipped (reads OpSchedInfoAtom from the 17.00 c2.dll, which is not set up here)")
        return
    for n, want in (("c1", (11, 32, 32, 32, 11, 11)), ("sum", (13, 91, 91, 91, 13, 13)), ("xmm", None),
                    ("size_o1", (78, 514, 514, 514, 78, 78)), ("prolog", (29, 883, 883, 883, 29, 29)),
                    # vzeroupper reads a register set, whose members no probe logs: 5 edges lack their true bit
                    ("newops", (5, 71, 71, 66, 4, 5))):
        c, _ = S.compare_dag(fns[n])
        got = (c["regions"], c["edges both"], c["edges traced"], c["edges same type+lat"], c["dag exact"],
               c["order predicted dag"])
        if want is None:
            want = (33, c["edges traced"], c["edges traced"], c["edges traced"], 33, 33)
        check("sched17 19.29 predict: %s: edges, DAG and issue order from the IL" % n,
              got + (c["edges predicted"] == c["edges traced"],
                     c["nodes"] == c["lat"] == c["unit"] == c["height"] == c["static"]), want + (True, True))
    sched17_1929_ltcg_tests(S, d)


def sched17_1929_ltcg_tests(S, d):
    """c2sched_x64 on a /GL + /LTCG build of cl 19.29 (port-1929.md 5.4): tests/data/sched17/1929/ltcg.json.gz is
    `c2ltcg.py --c2 19.29 sched --il --snap` (/O2) of ltcg_sched_a.cpp + ltcg_sched_b.cpp and of one function each of
    icount_ipa.cpp, rules/R1250_tag_temps.cpp, flow.cpp and c2f17/al.cpp. Each rule is also switched off once."""
    import copy, gzip, json
    p = os.path.join(d, "ltcg.json")
    with open(p, "wb") as f:
        f.write(gzip.open(os.path.join(HERE, "tests", "data", "sched17", "1929", "ltcg.json.gz")).read())
    fns = S.load_export(p)
    keys = ("regions", "order predicted dag", "edges traced", "edges both", "edges predicted")
    c, _ = S.compare_dag(fns)
    check("sched17 19.29 /LTCG: every edge and every issue order from the IL (two modules, private conventions)",
          tuple(c[k] for k in keys), (36, 36, 490, 490, 490))
    by = {re.sub(r"^\?|@.*$", "", f["func"]): f for f in fns}

    def exact(name, change):
        f = copy.deepcopy(by[name])
        for r in f["regions"]:
            change(r)
        c, _ = S.compare_dag([f])
        return c["order predicted dag"] == c["regions"], c["edges both"] == c["edges traced"]
    keep = lambda r: None                                                              # noqa: E731

    def raw_kills(r):       # xmm0h..xmm5h as cl 19.29 numbers them (296..301), not translated by name
        r["kill"] = {k: [x + 104 if 192 <= x <= 197 else x for x in v] for k, v in r["kill"].items()}

    def eight(r):           # the call's destinations after the eighth dropped (its register set is the 13th)
        for n in r["nodes"]:
            if (n.get("il") or "").count("ymm") > 8:
                n["il"] = n["il"].replace(" regset:0 ", " ")
    check("sched17 19.29 /LTCG: a call kills the callee's own set: xmm0h by name, the register set after eight others",
          [exact("ipa_read_ours", x) for x in (keep, raw_kills, eight)], [(True, True), (False, False), (False, False)])
    check("sched17 19.29 /LTCG: a temporary on the stack slot of an address-taken variable is memory",
          [exact("cat", x) for x in (keep, lambda r: r.pop("slot", None))], [(True, True), (False, False)])

    def marker(r):
        for n in r["nodes"]:
            if n["opc"] == 0x59e:
                n["opc"] = 0
    check("sched17 19.29 /LTCG: marker tuple 0x7f7 (17.00's 0x59e) is no control point",
          [exact("cleanup", x) for x in (keep, marker)], [(True, True), (False, False)])


def sched17_schedwant_tests():
    """schedwant.py on the x64 scheduler (C2_BUILD=17.00 K8/Atom, 19.29 / 19.38 Atom; docs/c2/sched.md, sched17.md 6.3): our own compile of
    tests/data/sched17/schedwant17b.c is the original, schedwant17.c the same function with q[0] = y above the
    store to s->b. Auto mode finds the region through our listing, the replay is the traced order, and the one
    perturbation that gives the original's order is that statement moved back (move:2>6); with the K8 and the
    Atom model. Against its own listing every region is in the original's order."""
    if _c2b.get("arch") != "x64" or _c2b.name() not in ("17.00.61030-x64", "19.29.30159-x64",
                                                             "19.38.33145-x64"):
        skip("schedwant x64: a moved store found again (K8, Atom)",
             "17.00/19.29/19.38 x64 only (19.16 probes are not ported)")
        return
    if not os.path.exists(_c2b.orig_c2()):
        skip("schedwant x64: a moved store found again (K8, Atom)",
             "the %s toolchain is not set up here" % _c2b.name())
        return
    d = tempfile.mkdtemp()
    a = os.path.join(HERE, "tests", "data", "sched17", "schedwant17.c")
    b = os.path.join(HERE, "tests", "data", "sched17", "schedwant17b.c")
    sw = [sys.executable, os.path.join(HERE, "tools", "schedwant.py")]
    models = (("atom", ["/O2"]),) if _c2b.name().startswith(("19.29", "19.38")) else \
             (("k8", ["/O2"]), ("atom", ["/O2", "/favor:ATOM"]))
    for model, flags in models:
        kb, ka = os.path.join(d, "b" + model), os.path.join(d, "a" + model)
        subprocess.run(sw + [b, "--func", "swmove", "--region", "0", "--want-lex", "1", "--keep", kb, "--"] + flags,
                       capture_output=True, text=True, cwd=HERE)
        orig = orig_from_listing(os.path.join(kb, "schedwant17b.asm"), "swmove", os.path.join(d, model + ".s"))
        r = subprocess.run(sw + [a, "--func", "swmove", "--asm-vs", orig, "--keep", ka, "--"] + flags,
                           capture_output=True, text=True, cwd=HERE).stdout
        if VERBOSE:
            print(r[-3000:])
        m = re.search(r"^\s+wanted\s+: (.*)$", r, re.M)
        check("schedwant x64 (%s): region through our listing, replay = traced, wanted, the move that gives it" % model,
              ("(x64, %s model)" % model in r, "matched through our listing" in r, "(= traced)" in r,
               m.group(1).split() if m else None, re.findall(r"^\s+WANTED\s+(\S+)", r, re.M)),
              (True, True, True, "3 1 4 5 6 2 7".split(), ["move:2>6"]))
        own = orig_from_listing(os.path.join(ka, "schedwant17.asm"), "swmove", os.path.join(d, model + "_own.s"))
        r = subprocess.run(sw + [a, "--func", "swmove", "--asm-vs", own, "--from-keep", ka],
                           capture_output=True, text=True, cwd=HERE).stdout
        check("schedwant x64 (%s): against our own listing every region is in the original's order" % model,
              bool(re.search(r"^# (\d+) regions with 2\+ instructions: \1 in the original's order, 0 differ", r, re.M)),
              True)


def symkeys17_tests():
    """symkeys on cl 17.00 x64 from an export (tests/data/symkeys17/symkeys.json: `symkeys.py export` of
    tests/data/symkeys.cpp under --c2 17.00, docs/c2/symkeys.md 10): replay without a compile, x64 spellings."""
    js = os.path.join(HERE, "tests", "data", "symkeys17", "symkeys.json")
    env = dict(os.environ, C2_BUILD="17.00")
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "symkeys.py"), "keys", "--from", js, "--func", ""],
                       capture_output=True, text=True, cwd=HERE, env=env)
    rep = re.findall(r"replay: (\d+)/(\d+) keys reproduced", r.stdout)
    check("symkeys17: every traced key of the 10 functions reproduced by the replay",
          (len(rep), all(a == b for a, b in rep)), (10, True))
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "symkeys.py"), "keys", "--from", js, "--func",
                        "kparams", "--brief"], capture_output=True, text=True, cwd=HERE, env=env)
    m = re.search(r"^\?kparams@\S*\s+(.*?)\s+\[", r.stdout, re.M)
    check("symkeys17: parameters in reverse, locals by first reference; two dummy globals",
          " ".join(m.group(1).split()[1:8]) if m else "", "c:1 b:2 a:3 r:4 q:5 DummyGlobal:32 DummySafeGlobal:33")


def slots17_frames_tests():
    """x64 frame kinds (docs/c2/slots.md 6.1) from exports, no compile: tests/data/slots17/snap/*.json are `c2trace.py
    slots --all --export` of tests/data/slots17/{frames,frames2,tr}.cpp under --c2 17.00 /TP /O2 /GS. Dynamic
    alignment (locals from the aligned rbp), alloca (rbp = rsp + B, B = min(A, 0xf0)), the argument area removed by
    TryRemoveArgumentAreaFromStackFrame (homes - F): the model's decisions and the final offsets against the listing."""
    import glob, c2slots as C
    n = ok = agree = named = 0
    kinds = dict(alloca=0, dyn=0, removed=0, b_below_a=0)
    for p in sorted(glob.glob(os.path.join(HERE, "tests", "data", "slots17", "snap", "*.json"))):
        s = C.load(p)
        res = C.model_of(s).run(C.base_order(s), record=True)
        a, b, _miss = C.listing_agree(s, C.final_offsets(s, res))
        fr = s["fn"]["frame"]
        kinds["alloca"] += bool(fr.get("alloca"))
        kinds["dyn"] += bool(fr.get("dyn"))
        kinds["removed"] += fr.get("Fend") == 0 and fr["F"] != 0
        kinds["b_below_a"] += fr["B"] < fr["A"]
        n, ok, agree, named = n + 1, ok + (not C.check(s, res)), agree + a, named + b
    check("slots17: model exact on the 15 frame fixtures; listing offsets reproduced", (n, ok, agree, named),
          (15, 15, 56, 56))
    check("slots17: fixture frame kinds (alloca, dynamic alignment, argument area removed, B < A)",
          tuple(kinds.values()), (7, 6, 2, 3))
    fr = dict(A=32, F=64, pushed=8, B=32)
    check("slots17: frame_deltas: rsp frame / alloca (rbp = rsp + B) / dynamic alignment / argument area removed",
          (C.frame_deltas(fr), C.frame_deltas(dict(fr, lrsp=False, prsp=False)), C.frame_deltas(dict(fr, lrsp=False)),
           C.frame_deltas(dict(A=32, F=40, pushed=0, B=32, Fend=0))), ((32, 72), (0, 40), (0, 72), (32, 0)))


slots17_frames_tests()


def slots17_orig_tests():
    """The x64 original-side frame walk (docs/c2/slots.md 6.2), no compile: our own 17.00 compile as "the original"
    (tests/data/slots17orig/NAME.s: capstone of its listing's bytes), the perturbed source's snapshot and listing
    (NAME.json, NAME.lst) as ours. `c2slots.py search` runs under C2_BUILD=17.00 (the listing's bytes decode as x64)
    whatever the build of this run. Plus orig_slots64 on hand-written prologues."""
    import c2slots as C
    D = os.path.join(HERE, "tests", "data", "slots17orig")
    env = dict(os.environ, C2_BUILD="17.00")

    def search(n, *extra):
        r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "c2slots.py"), "search", os.path.join(D, n + ".json"),
                            "--asm", os.path.join(D, n + ".lst"), "--orig", os.path.join(D, n + ".s")] + list(extra),
                           capture_output=True, text=True, cwd=HERE, env=env)
        if VERBOSE:
            print(r.stdout[-3000:], r.stderr[-2000:])
        m = re.search(r"^# (\d+) of (\d+) elements seen in both", r.stdout, re.M)
        cols = dict((a, int(b)) for a, b in re.findall(r"^(\S+)\s+\d+\s+\d+\s+-?\d+\s+(-?\d+) \d+/\d+", r.stdout, re.M))
        top = re.search(r"^\s+\+(\d+)\s+(\d+)\s+(\S+)", r.stdout, re.M)
        return (m.groups() if m else None), cols, (top.groups() if top else None), r.stdout
    # gen.py seed 1 f46, a second read of v7 (`ext(0); g += v7;`): 8 of 16 elements moved; one edit puts all back
    m, _, top, _ = search("gen_use_f46")
    check("slots17 --search: one more use of v7 (gen.py f46): uses:v7=2 puts 16 of 16 back", (m, top),
          (("8", "16"), ("8", "16", "uses:#5=2")))
    # zlib inflate_table with a `volatile char` in front: 7 of 12 moved; the original's offsets (its own trace)
    _, cols, _, out = search("inftrees_pad")
    want = {"this$": 0, "low$1$": 4, "sym$2$": 8, "used$1$": 12, "base$1$": 16, "type$1$": 24, "bits$": 40,
            "extra$1$": 32, "work$": 48, "mask$1$": 40, "count$": 80, "offs$": 112,
            # the /GS parameter copies (capital letters: found since the lower-case fix from DovaSinS's fork), the
            # four qwords below count$ (ours 88..112 against count$ 120)
            "table$GSCopy$1$": 48, "work$GSCopy$1$": 56, "bits$GSCopy$1$": 64, "lens$GSCopy$1$": 72}
    check("slots17 --orig: zlib inflate_table padded, the original's offset of all 16 elements", cols, want)
    # genframes seed 1 f76 (alloca + dynamic alignment: rbp aligned, r13, B < A) padded; gzprintf (__chkstk, va_start)
    m1, _, _, out1 = search("gf_padarr_f76")
    m2, _, _, out2 = search("gzprintf_id")
    check("slots17 --orig: alloca + dynamic alignment (r13, aligned rbp) 6/6; gzprintf (__chkstk 0x1030) 2/2",
          (m1, "frame registers r13 rbp" in out1, m2, "sub rsp 4144" in out2), (("6", "6"), True, ("2", "2"), True))

    def ins(lines):
        return [(4 * k, l.split(" ", 1)[0], l.split(" ", 1)[1] if " " in l else "") for k, l in enumerate(lines)]
    a = C.orig_slots64(ins(["mov qword ptr [rsp + 8], rbx", "push rdi", "sub rsp, 0x30", "mov dword ptr [rsp + 0x20], eax",
                            "mov dword ptr [rsp + 0x50], ecx", "add rsp, 0x30", "pop rdi", "ret"]))
    b = C.orig_slots64(ins(["push rbp", "mov eax, 0x1010", "call 0x100", "sub rsp, rax", "lea rbp, [rsp + 0x20]",
                            "mov dword ptr [rbp + 0x10], eax", "lea rsp, [rbp + 0xff0]", "pop rbp", "ret"]))
    c = C.orig_slots64(ins(["push rbp", "sub rsp, 0x80", "lea rbp, [rsp + 0x5f]", "and rbp, 0xffffffffffffffc0",
                            "mov dword ptr [rbp + 4], eax", "mov dword ptr [rsp + 0x98], ecx", "add rsp, 0x80", "pop rbp", "ret"]))
    check("slots17 orig_slots64: home save / push + sub; __chkstk + rbp = rsp + 0x20; aligned rbp",
          ([k for _, k in a[0]], a[1]["body"], dict(b[0]).get(5), b[1]["body"], dict(c[0]).get(4), dict(c[0]).get(5)),
          ([[8], [-24], [24]], 56, [-4072], 4120, [C.ALIGNED + 4], [16]))


slots17_orig_tests()


def x64_refusal_tests():
    """Tools without an x64 version refuse under --c2 17.00 with one line naming the replacement (docs/c2/port-1700.md,
    tool status); no compile runs (each exits before it)."""
    env = dict(os.environ, C2_BUILD="17.00")
    src = os.path.join(HERE, "tests", "data", "tailmerge.c")
    runs = {"regs": ["c2trace.py", "regs", src, "--func", "c1"], "scratch": ["c2trace.py", "scratch", src, "--func", "c1"],
            "regmap": ["c2trace.py", "regmap", src, "--func", "c1", "--asm-vs", "x", "--asm-func", "y"],
            "x87": ["c2x87.py", src, "--func", "c1"],
            "judge": ["judge.py", src, "--func", "c1", "--asm-vs", "x"]}
    # merges is ported to 17.00 (c2merges.py; x64_merges_tests) and no longer refuses
    # ltcgstub is ported to x64 images (ltcgstub17_tests) and no longer refuses
    want = {"regs": "c2ncol.py", "scratch": "c2ncol.py", "regmap": "c2ncol.py",
            "x87": "uses SSE", "judge": "x86-only"}
    got = {}
    for k, argv in runs.items():
        r = subprocess.run([sys.executable, os.path.join(HERE, "tools", argv[0])] + argv[1:], capture_output=True,
                           text=True, cwd=HERE, env=env)
        last = (r.stderr.strip().splitlines() or [""])[-1]
        got[k] = r.returncode != 0 and want[k] in last
    check("x64 refusals: regs, scratch, regmap, c2x87, judge name their replacement",
          sorted(k for k, v in got.items() if not v), [])


x64_refusal_tests()


def judge_tests():
    """tools/judge.py on synthetic code: what instruction selection, allocation, scheduling and layout change is
    EQUIVALENT; a changed store, branch or loop body is a MISMATCH."""
    import collections, judge as J

    def ins(lines, base):           # `call ?name`: our side's callee by name (the listing's), as a relocation
        out = []
        for k, l in enumerate(lines):
            l, _, text = l.partition(" ;; ")           # `capstone ;; listing text` (a frame variable's name)
            mn, _, ops = l.partition(" ")
            sym = None
            if mn == "call" and ops.startswith("?"):
                sym, ops = (ops.strip(), False, False), hex(base + 4 * k + 5)
            out.append(J.Ins(base + 4 * k, mn, ops.strip(), sym=sym, text=text or l))
        return out

    def addr(lines, base):          # jump targets written as L<k>: the k-th instruction
        return [re.sub(r"\bL(\d+)", lambda m: hex(base + 4 * int(m.group(1))), l) for l in lines]

    def v(a, b, func="?f@@YAHPAH@Z"):
        return J.judge_pair(ins(addr(a, 0), 0), ins(addr(b, 0x401000), 0x401000), func,
                       image=(0x400000, 0x4000000), listing=False)["verdict"]
    vj = v
    p = ["mov eax, dword ptr [esp + 4]"]
    check("judge: other registers, lea against add, inc against add 1: EQUIVALENT",
          v(p + ["lea ecx, [eax + 8]", "inc dword ptr [ecx]", "mov eax, ecx", "ret"],
            ["mov edx, dword ptr [esp + 4]", "add edx, 8", "add dword ptr [edx], 1", "mov eax, edx", "ret"]),
          "EQUIVALENT")
    check("judge: a split read-modify-write against one instruction: EQUIVALENT",
          v(p + ["mov ecx, dword ptr [eax + 0x184]", "or ecx, 1", "mov dword ptr [eax + 0x184], ecx", "ret"],
            p + ["or dword ptr [eax + 0x184], 1", "ret"]), "EQUIVALENT")
    check("judge: `= 1` against `|= 1`: MISMATCH",
          v(p + ["mov dword ptr [eax + 0x184], 1", "ret"], p + ["or dword ptr [eax + 0x184], 1", "ret"]),
          "MISMATCH")
    check("judge: two independent stores in either order: EQUIVALENT",
          v(p + ["mov dword ptr [eax + 4], 1", "mov dword ptr [eax + 8], 2", "ret"],
            p + ["mov dword ptr [eax + 8], 2", "mov dword ptr [eax + 4], 1", "ret"]), "EQUIVALENT")
    check("judge: a store moved across a load of the same field: MISMATCH",
          v(p + ["mov ecx, dword ptr [eax + 4]", "mov dword ptr [eax + 4], 1", "mov eax, ecx", "ret"],
            p + ["mov dword ptr [eax + 4], 1", "mov ecx, dword ptr [eax + 4]", "mov eax, ecx", "ret"]), "MISMATCH")
    br = ["mov eax, dword ptr [esp + 4]", "test eax, eax", "je L5", "mov eax, 1", "ret", "mov eax, 2", "ret"]
    inv = ["mov ecx, dword ptr [esp + 4]", "cmp ecx, 0", "jne L5", "mov eax, 2", "ret", "mov eax, 1", "ret"]
    check("judge: test r, r against cmp r, 0 with the branch inverted and the blocks swapped: EQUIVALENT",
          vj(br, inv), "EQUIVALENT")
    check("judge: the same with the returned values exchanged: MISMATCH",
          vj(br, [x.replace("eax, 2", "eax, 9").replace("eax, 1", "eax, 2").replace("eax, 9", "eax, 1") for x in inv]),
          "MISMATCH")
    loop = ["mov ecx, dword ptr [esp + 4]", "xor eax, eax", "add eax, dword ptr [ecx]", "add ecx, 4",
            "cmp ecx, dword ptr [esp + 8]", "jb L2", "ret"]
    loop2 = ["mov edx, dword ptr [esp + 4]", "xor eax, eax", "mov ecx, dword ptr [edx]", "add eax, ecx",
             "add edx, 4", "cmp edx, dword ptr [esp + 8]", "jb L2", "ret"]
    check("judge: a loop in other registers, the load folded or not: EQUIVALENT", vj(loop, loop2), "EQUIVALENT")
    hl = J.judge_pair(ins(addr(loop, 0), 0), ins(addr(loop2, 0x401000), 0x401000), "?f@@YAHPAH@Z",
                 image=(0x400000, 0x4000000), listing=False)["hints"]
    check("judge hints: at the loop head our ecx is the original's edx, eax is eax",
          (hl["regs"].get("ours:ecx"), hl["regs"].get("ours:eax"), list(hl["at"])), ("orig:edx", "orig:eax", ["0x401008"]))
    check("judge: the loop stepping 8 instead of 4: MISMATCH",
          vj(loop, [x.replace("edx, 4", "edx, 8") for x in loop2]), "MISMATCH")
    check("judge: a call's arguments and its result",
          (v(["push 5", "push dword ptr [esp + 8]", "call ?g@@YAHHH@Z", "add esp, 8", "ret"],
             ["push 5", "push dword ptr [esp + 8]", "call 0x478f30", "add esp, 8", "ret"]),
           v(["push 5", "push dword ptr [esp + 8]", "call ?g@@YAHHH@Z", "add esp, 8", "ret"],
             ["push 6", "push dword ptr [esp + 8]", "call 0x478f30", "add esp, 8", "ret"])),
          ("EQUIVALENT", "MISMATCH"))
    fx = ["mov eax, dword ptr [esp + 4]", "fld dword ptr [eax]", "fld dword ptr [eax + 4]", "fmul dword ptr [eax + 8]",
          "faddp st(1)", "fstp dword ptr [eax + 12]", "ret"]
    check("judge: faddp st(1) is st(1) + st(0), popped: a changed operand of the lost half is a MISMATCH",
          (v(fx, fx), v(fx, [x.replace("[eax + 8]", "[eax + 0xc]") for x in fx])), ("EQUIVALENT", "MISMATCH"))
    fm = ["mov eax, dword ptr [esp + 4]", "fld dword ptr [eax]", "fld dword ptr [eax + 4]", "fmul st(1)",
          "fstp dword ptr [eax + 12]", "fstp st(0)", "ret"]
    check("judge: fmul st(1) (no pop) is st(0) = st(0) * st(1): the other factor changed is a MISMATCH",
          (v(fm, fm), v(fm, [x.replace("fld dword ptr [eax]", "fld dword ptr [eax + 8]") for x in fm])),
          ("EQUIVALENT", "MISMATCH"))
    two = ["mov ecx, dword ptr [esp + 4]", "test ecx, ecx", "je L5", "call ?a@@YAXXZ", "ret", "call ?b@@YAXXZ", "ret"]
    two_r = ["mov ecx, dword ptr [esp + 4]", "test ecx, ecx", "jne L5", "call 0x478f30", "ret", "call 0x478f80", "ret"]
    def vk(a, b, known):
        return J.judge_pair(ins(addr(a, 0), 0), ins(addr(b, 0x401000), 0x401000), "?f@@YAXPAH@Z",
                       image=(0x400000, 0x4000000), known=known, listing=False)["verdict"]
    check("judge: two callees swapped between the paths: EQUIVALENT under a free pairing, MISMATCH once the "
          "project's symbol map anchors it",
          (vk(two, two_r, {}), vk(two, two_r, {"?a@@YAXXZ": 0x478f30, "?b@@YAXXZ": 0x478f80})),
          ("EQUIVALENT", "MISMATCH"))
    keep = ["push esi", "mov esi, ecx", "sub esp, 4", "lea eax, [esp] ;; lea eax, _v$[esp+8]", "push eax",
            "call ?g@@YAXPAH@Z", "add esp, 4", "mov eax, esi", "add esp, 4", "pop esi", "ret"]
    spill = ["sub esp, 8", "mov dword ptr [esp + 4], ecx", "lea eax, [esp]", "push eax", "call 0x478f30",
             "add esp, 4", "mov eax, dword ptr [esp + 4]", "add esp, 8", "ret"]
    def vf(a, b, frame):
        return J.judge_pair(ins(addr(a, 0), 0), ins(addr(b, 0x401000), 0x401000), "?f@@YAHXZ",
                       image=(0x400000, 0x4000000), frame=frame, frame_objects=True, listing=False)["verdict"]
    check("judge (--frame-objects, experimental): a local's address escapes and the original spills a value we keep "
          "in a register: MISMATCH with every local as memory, EQUIVALENT with the listing's frame objects",
          (vf(keep, spill, None), vf(keep, spill, [("_v$", -8, 4, True)]),
           vf(keep, [x.replace("ecx", "edx") if "esp + 4], ecx" in x else x for x in spill], [("_v$", -8, 4, True)])),
          ("MISMATCH", "EQUIVALENT", "MISMATCH"))
    job = dict(id="t", func="?f@@YAHPAH@Z", image=[0x400000, 0x4000000],
               ours=[[i.addr, i.mn, i.ops, None] for i in ins(addr(loop, 0), 0)],
               orig=[[i.addr, i.mn, i.ops] for i in ins(addr(loop2, 0x401000), 0x401000)])
    ms = J.mutants(job, per_kind=4)
    got = collections.Counter(J.judge_job(m)["verdict"] for m in ms)
    check("judge: no mutant of the loop's original is EQUIVALENT (%d mutants)" % len(ms), got["EQUIVALENT"], 0)


bdiff_tests()
rdiff_tests()
judge_tests()
ncolsim_tests()
ncolspill_tests()
callform_tests()
neartriage_tests()
x64_table_tests()
lift64_flags_tests()
lift1938_x64_tests()
xdata_tests()
odslots_tests()
swdiff_tests()
ncolsim_splitwhatif_tests()
ncol_levers_tests()
ncol_temp_tests()
sched17_tests()
sched17_predict_tests()
sched17_atom_tests()
sched17_alias_il_tests()
sched17_1938_tests()
sched17_1929_tests()
sched17_schedwant_tests()
ncolsim_il_tests()
ncolsim_ilmodel_tests()
ncolsim_ilread_tests()
ncolsim_fold_tests()
ncolsim_walk_tests()
ncolsim_foldcopy_tests()
ncolsim_improve_tests()
ncolsim_split_tests()
symkeys17_tests()



def blocknum_tests():
    """regs: block numbers are per Spillcosts pass; --why marks the pass-1 number, --blocks --pass N maps back."""
    SN = os.path.join(HERE, "tests", "data", "splitnum.c")
    out = tool("regs", SN, "--func", "_f4", "--why", "x")
    m = re.search(r"\(block numbers of Spillcosts pass (\d+).*\n(?:.*\n)*?\s+block\s+(\d+) .*\[p1 block (\d+)\]", out)
    if not m:
        check("regs --why: a pass-2 web's block carries its pass-1 number", None, "found")
        return
    p, b, b1 = m.groups()
    o1 = tool("regs", SN, "--func", "_f4", "--blocks", "%s" % b, "--pass", p)
    o2 = tool("regs", SN, "--func", "_f4", "--blocks", "%s" % b1)
    check("regs --blocks --pass: a --why block number maps to the same BB as its pass-1 number",
          (bool(re.search(r"^  block %s of pass %s .*\(BB (\w+); pass 1: block %s\)" % (b, p, b1), o1, re.M)),
           bool(re.search(r"^  block %s .*pass %s: block %s\b" % (b1, p, b), o2, re.M))), (True, True))


def relocmask_tests():
    """The checker trap (tracer.md): an original without .reloc, ours an .obj with relocations, a switch whose jump
    table entries are relocated in ours. Unit test, no compile."""
    import struct
    sys.path.insert(0, os.path.join(HERE, "tools"))
    from image import Image
    try:
        import chk                                   # the cl.exe decompilation's checker: not in the c2scope release
    except ImportError:
        print("  relocmask: skipped (tools/chk.py is not in this checkout)")
        return
    import ltcgstub, types
    BASE, VA = 0x400000, 0x401000

    def build(addr):
        d = lambda a: struct.pack("<I", addr(a))
        c = bytearray(b"\x83\xf8\x02\x77\x00\xff\x24\x85") + d(0)
        rel, cases = [8], []
        for k in range(3):                                   # case k: mov ecx, offset g_k; jmp join
            cases.append(len(c)); c += b"\xb9" + d(0x405000 + 4 * k); rel.append(len(c) - 4); c += b"\xe9\0\0\0\0"
        join = len(c); c += b"\xc3"
        for k in range(3):
            o = cases[k] + 5; c[o + 1:o + 5] = struct.pack("<i", join - (o + 5))
        c[4] = join - 5
        while (VA + len(c)) % 4:
            c += b"\xcc"
        c[8:12] = d(VA + len(c))
        for k in range(3):
            c += d(VA + cases[k]); rel.append(len(c) - 4)
        c += b"\xff\xff\x00\x01"                           # a byte index table after it
        return bytes(c), {r + j for r in rel for j in range(4)}
    theirs, _ = build(lambda a: a)
    mine, rmask = build(lambda a: 0)
    img = Image.__new__(Image)
    img.base, img.size, img.relocs = BASE, 0x10000, set()
    img.data = bytes(VA - BASE) + theirs + bytes(0x10000 - (VA - BASE) - len(theirs))
    before = chk.align(theirs, img.reloc_mask(VA, len(theirs)), mine, rmask)[0]
    after = chk.align(theirs, img.paired_mask(VA, len(theirs), mine, rmask), mine, rmask)[0]
    check("checker trap: jump table masked on our side only differs; paired_mask fixes it", (before > 0, after), (True, 0))
    img.relocs = {VA + 9}                                   # a real .reloc table: the plain mask, nothing guessed
    check("checker trap: with a .reloc table paired_mask is reloc_mask",
          img.paired_mask(VA, len(theirs), mine, rmask) == img.reloc_mask(VA, len(theirs)), True)
    ex = types.SimpleNamespace(read=img.read, in_image=img.in_image)
    _, m = ltcgstub.masked(types.SimpleNamespace(exe=ex), VA, len(theirs))
    tab = len(theirs) - 16
    check("ltcgstub cmp: jump-table entries (image addresses) are masked", all(tab + k in m for k in range(12)), True)


blocknum_tests()
relocmask_tests()


def fold_tests():
    """A reload folds into the named variable only when its stretch holds one reference (regalloc.md 3.6.10)."""
    src = os.path.join(HERE, "tests", "data", "fold.cpp")
    rasim_ = os.path.join(HERE, "tools", "c2rs", "target", "release", "rasim") + (".exe" if os.name == "nt" else "")
    d = tempfile.mkdtemp()
    got = {}
    for fn_ in ("fa", "fb"):
        sn = os.path.join(d, "fold_%s.json" % fn_)
        out = tool("regs", src, "--func", "?%s@@" % fn_, "--export", sn, *FLAGS)
        got[fn_] = (globregs(out, fn_), subprocess.run([rasim_, "fold", sn, "t"], capture_output=True, text=True).stdout)
    fa, fb = got["fa"][1], got["fb"][1]
    check("fold.cpp: fa has the dword's reload web, fb does not (2 and 1 globregs)", (got["fa"][0], got["fb"][0]), (2, 1))
    check("rasim fold: fa's reload has 2 references in its stretch, one edit folds it",
          ("stretch: 2 references" in fa, "not folded: one reference too many" in fa), (True, True))
    check("rasim fold: fa's exact tie goes to the reload (defOrd one above the copy), not a fold lever",
          bool(re.search(r"tie: local5 and t both prio \d+; local5 pops first \(defOrd (\d+) vs \d+: the reload is", fa)), True)
    check("rasim fold: fb's copy reads memory (no reload web)", "folded, t is loaded from memory" in fb, True)


fold_tests()


def merges_tests():
    """Tail merging compares call targets by symbol and registers by number (il_fg.md 7.5); call-target names in the
    plain IL dump (13.10, 15.00: `set fename`); c2trace options anywhere before `--`, relative --keep (tracer.md)."""
    src = os.path.join(HERE, "tests", "data", "tailmerge.c")
    got = {}
    for fn_ in ("c1", "c2", "c3", "r1", "r2"):
        out = tool("merges", src, "--func", fn_, "--", "/O2")
        m = re.search(r"^tail \S+: (\d+) pair\(s\)(?:, (\d+) merged)?", out, re.M)
        got[fn_] = (int(m.group(2) or 0) if m else None, out)
    if lacking("merges"):
        skip("merges: tail-merge walks (c1, c2, c3, r1, r2: 4 checks)", lacking("merges"))
    else:
        check("merges: twins f1/f2 stop the walk at the call (call target _f2 / _f1)",
              "stop: call target _f2 / _f1" in got["c2"][1], True)
        check("merges: a forwarder to f1 merges like one callee (c3 = c1)", got["c3"][0], got["c1"][0])
        check("merges: one scratch pick per arm: every pair stops at a register, none merged",
              (got["r1"][0], len(re.findall(r"stop: register", got["r1"][1].split("-- iteration 2")[0])) >= 3), (0, True))
        if BUILD == "13.00.9466":     # the walk passes the lea (5 matched) but the tail is 20 bytes: not above 20
            check("merges: three picks per arm: the walk passes the lea; VC7.0 counts the tail 20 bytes, so none merged",
                  (got["r2"][0], len(re.findall(r"5 matched: stop: operand \S+ / \S+; size 20 <= 20", got["r2"][1])) >= 2),
                  (0, True))
        else:
            check("merges: three picks per arm: the same lea register, both pairs merged", got["r2"][0], 2)
    if lacking("noinline"):
        skip("il: every call target printed by its own name (callnames.cpp)", lacking("noinline"))
    else:
        out = tool("il", os.path.join(HERE, "tests", "data", "callnames.cpp"), "--func", "call_names", "--at",
                   "@Encode@4", "--grep", "call",
                   "--", "/TP", "/O2")
        names = [n for n in ("?g1@@YAXH@Z", "?m@A@@QAEXH@Z", "?g2@@YAHHH@Z", "?s@A@@SAHH@Z", "?loc@@YAHH@Z") if n in out]
        check("il: every call target printed by its own name", len(names), 5)
    d = tempfile.mkdtemp()
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "c2trace.py"), src, "--keep", "kk", "--max", "3",
                        "-H", "@Color@4", "--", "/O2"],
                       capture_output=True, text=True, cwd=d)
    check("c2trace: --keep/--max after the source, relative --keep from the caller's cwd",
          (r.returncode, os.path.exists(os.path.join(d, "kk", "c2trace.log"))), (0, True))


merges_tests()


def loopheads_tests():
    """T36: `c2trace.py loopheads` (tools/c2loops.py, layout.md 6a): where a label's loop-head flag is set, moved and
    lost on every x86 build, AlignmentWins' answer, the offset-or-flag verdict against an original, the spelling
    search. tests/data/loopheads.cpp."""
    if lacking("loopheads"):
        skip("loopheads (7 checks)", lacking("loopheads"))
        return
    src = os.path.join(HERE, "tests", "data", "loopheads.cpp")
    d = tempfile.mkdtemp()
    out = tool("loopheads", src, "--keep", os.path.join(d, "k"), "--", "/TP", "/O2")
    asm = os.path.join(d, "k", "loopheads.asm")

    def rows(fn):
        part = out.split("== ")
        blk = next((x for x in part if x.startswith("?%s@@" % fn)), "")
        return blk
    pad = rows("lh_pad")
    check("loopheads: lh_pad's head flagged by LgFindLoops, o=15 -> npad 1 (AlignmentWins = 1)",
          (bool(re.search(r"back-edge tgt\s+flag\s+pad 1\s+o=15 need 1 -> pad  AlignmentWins\(o=15\) = 1", pad)),
           "set by LgFindLoops (loop recognition, called from LgBuildLoopGraph) in dop2_InitialOptsAndSetup" in pad),
          (True, True))
    x87 = rows("lh_x87")
    if BUILD.startswith("13.10"):
        check("loopheads: x87 loop (13.10): both heads flagged (LgFindLoops, LurUnrollModuloDoLoop), the rolled one "
              "padded", ("set by LurUnrollModuloDoLoop" in x87, bool(re.search(r"flag\s+pad 9\s+o=7", x87)),
                         "without the flag" in x87), (True, True, False))
    elif BUILD == "13.00.9466":
        check("loopheads: x87 loop (13.00.9466): LgFindLoops flags the kept head (padded); VC7.0 has no "
              "LurUnrollModuloDoLoop, so the rolled copy's head is never flagged",
              ("set by LgFindLoops" in x87, bool(re.search(r"flag\s+pad 4\s+o=12", x87)),
               "without the flag: $L" in x87, "LurUnrollModuloDoLoop" in x87), (True, True, True, False))
    else:
        check("loopheads: x87 loop (14.00/15.00): the flag moves to an airlock label that FgDoLateFlowOpts removes",
              (x87.count("moved to label"), x87.count("from InsertConstraintAirLockBlockBetween"),
               x87.count("removed by TupRemoveLabel (from FgRemoveLabelIfUnused) while flagged: the flag is lost in "
                         "dop2_PostCodegenFlowOpts"), "back-edge targets without the flag" in x87), (2, 2, 2, True))
    call = rows("lh_call")
    check("loopheads: lh_call's head at o=6 with F=2 < A=5 is padded 10", bool(re.search(
        r"flag\s+pad 10\s+o=6 need 10 F=2 A=5 -> pad  AlignmentWins\(o=6\) = 1", call)), True)
    if not os.path.exists(asm):
        check("loopheads: listing kept", False, True)
        return
    # the original of the OFFSET case: lh_off (the same loop after a 7-byte store: head at o=6, no pad)
    o_off = orig_from_listing(asm, "lh_off", os.path.join(d, "lh_off.s"))
    r = tool("loopheads", src, "--func", "lh_pad", "--orig", o_off, "--", "/TP", "/O2")
    check("loopheads --orig: ours padded, the original's head at o=6 where the rule does not pad: OFFSET",
          bool(re.search(r"OFFSET: the original's head at 0000001[0-9a-f]: o=6 need 10 F=4 A=4", r)), True)

    def nopad(func, path):
        """our listing of func without its npad (the later addresses moved back): an original with no pad there."""
        import tsweep
        lst = tsweep.listing_instrs(asm, func)
        out_, shift = [], 0
        for k, (o, dd) in enumerate(zip(lst.addrs, lst.decoded)):
            if dd[0] == "npad":
                shift += lst.addrs[k + 1] - o
                continue
            out_.append("%08x %s %s\n" % (o - shift, dd[0], dd[1]))
        open(path, "w").write("".join(out_))
        return path
    o_flag = nopad("lh_pad", os.path.join(d, "lh_pad_nopad.s"))
    r = tool("loopheads", src, "--func", "lh_pad", "--orig", o_flag, "--", "/TP", "/O2")
    check("loopheads --orig: the same code without the pad: the rule pads it, so the original's label had no flag",
          bool(re.search(r"FLAG: with the flag the rule pads the original's head too \(the original's head at "
                         r"0000000f: o=15 need 1\)", r)), True)
    o_call = nopad("lh_call", os.path.join(d, "lh_call_nopad.s"))
    r = tool("loopheads", src, "--func", "lh_call", "--orig", o_call, "--search", "--jobs", "4",
             "--keep", os.path.join(d, "s"), "--", "/TP", "/O2")
    vs = re.findall(r"^  v\d\d (helper lh_fill|copy of lh_fill for this call): (.+?)\s+pads (\S+)", r, re.M)
    check("loopheads --search: 7 spellings of the helper's loop and 7 of a copy for this call compile, every one "
          "keeps the pad (all loop shapes are flagged by LgFindLoops)",
          (len(vs), sum(1 for v in vs if v[2] != "none"), "does not compile" in r, "NOT FOUND" in r), (14, 14, False, True))


loopheads_tests()


def realize_keep_tests():
    """T37: realize.py's keep:STORE edit (realize.md 2.11, opt.md 6): the removing pass named from the IL, and the
    catalogue rows that bring the store back. tests/data/keepstore.cpp."""
    src = os.path.join(HERE, "tests", "data", "keepstore.cpp")

    def run(func, edit):
        r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "realize.py"), "edit", src, "--func", func,
                            edit, "--jobs", "4", "--keep", os.path.join(tempfile.mkdtemp(), "rz"), "--", "/TP"],
                           capture_output=True, text=True, cwd=HERE)
        if VERBOSE:
            print(r.stdout[-3000:], r.stderr[-2000:])
        return r.stdout
    out = run("ks_addr", "keep:x")
    check("realize keep:x: removed by GdfRemoveDeadStores; a call after the store brings it back (opt.md 6.7)",
          ("removed by GdfRemoveDeadStores (1 store(s) to x at its entry" in out,
           bool(re.search(r"^  yes\s+keep-addrcall .*\n(?:\s+registers:.*\n)?\s+1 store\(s\) to x more: "
                          r"mov DWORD PTR _x\$", out, re.M)),
           bool(re.search(r"^  no\s+keep-addr ", out, re.M))), (True, True, True))
    out = run("ks_ptr", "keep:p->m@9")
    check("realize keep:p->m@9: the first of two stores through p is kept in a block of its own (opt.md 6.6)",
          bool(re.search(r"^  yes\s+keep-block code 5 .*\n(?:.*\n)?\s+1 store\(s\) to p->m more", out, re.M)), True)
    out = run("ks_x87", "keep:b")
    check("realize keep:b (x87): removed by GdfRemoveDeadStores, then the first by GoptSingleUseCopyProp; volatile "
          "keeps both", ("removed by GdfRemoveDeadStores (2 store(s) to b at its entry, 1 at the entry of "
                         "GoptSingleUseCopyProp), then by GoptSingleUseCopyProp (1 -> 0)" in out,
                         bool(re.search(r"^  yes\s+keep-volatile .*\n\s+2 store\(s\) to b more", out, re.M))),
          (True, True))


if lacking("noinline"):
    skip("realize keep: (3 checks)", lacking("noinline"))
else:
    realize_keep_tests()


def slots_tests():
    """Stack-slot packing (docs/c2/slots.md): the replay model reproduces every traced decision and offset; creation
    order below 128 bytes; the sort and the param-home undo above; what-if; the 13.10 /GS param-home rule; the
    original's slot map against our own listing."""
    src = os.path.join(HERE, "tests", "data", "slots.c")
    d = tempfile.mkdtemp()
    out = tool("slots", src, "--func", "_", "--all", "--quiet", "--keep", d, "--export", os.path.join(d, "s.json"), "--", "/GS")
    rows = dict(re.findall(r"^# (_\w+): .*; model: (\S+)", out, re.M))
    check("slots: the model reproduces all 6 functions of slots.c exactly", (len(rows), set(rows.values())), (6, {"exact"}))
    snap = lambda f: json.load(open(os.path.join(d, "s.%s.json" % f)))
    offs = lambda s_: {(s_["elems"][str(i)]["name"] or "") : o for c in s_["obs"]["cols"] for i, o in c["members"]}
    sm = offs(snap("small"))
    check("slots: T <= 128 keeps creation order (a, x, b, c at -16 .. -4)",
          (sm.get("_a"), sm.get("_x"), sm.get("_b"), sm.get("_c")), (-16, -12, -8, -4))
    bg = snap("big")
    check("slots: T > 128 sorts by key (char, int, double, struct) and drops the param home (undo)",
          ([sorted(i for i, _ in c["members"]) for c in sorted(bg["obs"]["cols"], key=lambda c: c["c"])], bg["obs"]["undo"]),
          ([[0], [1], [3], [4]], True))
    sh = snap("share")
    check("slots: char, short and two ints of disjoint blocks share one slot (growth by 2x)", len(sh["obs"]["cols"]), 1)
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "c2slots.py"), "what", os.path.join(d, "s.share.json"),
                        "conf+:_a,_b"], capture_output=True, text=True, cwd=HERE).stdout
    m = re.search(r"1 colours -> (\d+) \(sorted False\); (\d+) elements moved", r)
    check("slots what-if: a conflict between a and b: b opens a 2nd slot at the top, c, s, a move down (3 moved)",
          m.groups() if m else None, ("2", "3"))
    w = lambda *e: subprocess.run([sys.executable, os.path.join(HERE, "tools", "c2slots.py"), "what",
                                   os.path.join(d, "s.small.json")] + list(e), capture_output=True, text=True, cwd=HERE).stdout
    srt = lambda t: (re.search(r"colours -> \d+( \(sorted [^)]*\))?;", t) or re.search("", "")).group(1)
    check("slots what-if add:: the sort state always (stays unsorted at T 16 -> 20; flips past 128 like size:)",
          (srt(w("add:zz,4,1")), srt(w("add:zz,200,3")), srt(w("size:_a=200"))),
          (" (sorted False)", " (sorted False -> True)", " (sorted False -> True)"))
    gh = offs(snap("gshome"))
    want = 8 if BUILD.startswith(("13.10", "13.00", "12.00")) else -24       # VC6 (9044, 8966): no /GS at all (cl ignores it)
    check("slots /GS: x in p's home on 13.10, a new slot on 14.00/15.00 (x at %d)" % want, gh.get("_x"), want)
    # the original's slot map, with our own listing as the original: every element agrees
    import c2slots, tsweep
    asm = os.path.join(d, "slots.asm")
    syms = c2slots.listing_slots(asm, "_big")
    lst = tsweep.listing_offsets(asm, "_big")
    fake = os.path.join(d, "big_orig.s")
    def num(m):
        v = syms[m.group(1)]["off"] + (int(m.group(3) or 0))
        return "[%s %s 0x%x]" % (m.group(2), "+" if v >= 0 else "-", abs(v))
    with open(fake, "w") as f:
        for o in sorted(lst):
            f.write("%08x %s\n" % (0x401000 + o, re.sub(r"([_$A-Za-z0-9?@]+)\[(esp|ebp)([+-]\d+)?\]", num, lst[o])))
    out = tool("slots", src, "--func", "_big", "--orig", fake, "--", "/GS")
    m = re.search(r"^# (\d+) of (\d+) elements seen in both are at the original's offset", out, re.M)
    check("slots --orig: our own listing as the original, every element at its offset",
          (m.group(1) == m.group(2), int(m.group(2)) >= 4) if m else None, (True, True))
    srch = lambda *x: subprocess.run([sys.executable, os.path.join(HERE, "tools", "c2slots.py"), "search",
                                      os.path.join(d, "s.big.json")] + list(x), capture_output=True, text=True, cwd=HERE)
    r0, r1, rh, rk = srch("--orig", fake), srch("--asm", asm + ".no", "--orig", fake), srch("--help"), \
        srch("--asm", asm, "--orig", fake)
    check("c2slots search: no --asm / a missing one stops with where the listing comes from (--keep DIR); --help too",
          (r0.returncode, "--asm OUR.asm is missing" in r0.stderr and "--keep DIR" in r0.stderr,
           r1.returncode, "no such file" in r1.stderr, "--keep DIR" in rh.stdout, "## search:" in rk.stdout),
          (1, True, 1, True, True, True))
    # /I with a wine drive path (/IZ:\...), the header in a directory of its own: the compile server's client gets it
    # as written (it was Z:\cwd\Z:\..., "Cannot open include file" there); a recording client that declines (76)
    # stands in for the server, and the local compile then runs
    z = os.path.realpath(tempfile.mkdtemp())
    os.makedirs(os.path.join(z, "inc"))
    os.makedirs(os.path.join(z, "src"))
    open(os.path.join(z, "inc", "izhdr.h"), "w").write("typedef struct { int a[40]; } BIG;\n")
    open(os.path.join(z, "src", "iz.c"), "w").write(
        '#include "izhdr.h"\nint g(int *);\nint f(int n) { BIG b; int x; b.a[n] = n; x = g(b.a); return x + g(&x); }\n')
    fake = os.path.join(z, "client.py")
    open(fake, "w").write("import sys\nopen(sys.argv[0] + '.args', 'w').write('\\n'.join(sys.argv[1:]))\nsys.exit(76)\n")
    zi = "/IZ:" + os.path.join(z, "inc").replace("/", "\\")
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "c2trace.py"), "slots", os.path.join(z, "src", "iz.c"),
                        "--func", "_f", "--quiet", "--", zi], capture_output=True, text=True, cwd=HERE,
                       env=dict(os.environ, C2TRACE_REMOTE=fake, CCACHE="0"))
    sent = open(fake + ".args").read().split("\n") if os.path.exists(fake + ".args") else []
    check("slots /IZ:\\ include: passed to the compile server as written; the local compile finds the header",
          ([a for a in sent if a.startswith("/I")], "model: exact" in r.stdout), ([zi], True))


slots_tests()

def loadcse_tests():
    """Load reuse and read-modify-write (docs/c2/loadcse.md): the rule loadcse.py names for each probe of
    tests/data/loadcse.cpp, the PAS-index dump it needs (C2TRACE_ILPAS) and the rwsweep `unalias` family."""
    src = os.path.join(HERE, "tests", "data", "loadcse.cpp")
    d = tempfile.mkdtemp()

    def rep(fn_):
        js = os.path.join(d, re.sub(r"\W", "_", fn_) + ".json")
        r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "loadcse.py"), src, "--func", fn_, "--json", js,
                            "--", "/TP", "/MT", "/GS", "/EHsc", "/Gy", "/O2"], capture_output=True, text=True, cwd=HERE)
        if VERBOSE:
            print(r.stdout[-3000:], r.stderr[-2000:])
        return json.load(open(js)) if os.path.exists(js) else {"locations": [], "rmw": []}

    def statuses(j):
        return [ld["status"] for loc in j["locations"] for ld in loc["loads"]]

    old13 = c2build.v13(BUILD)          # Riscify splits the RMW again (13.10, VC7.0)
    j = rep("drain0")
    check("loadcse: one end pointer for read and decrement: no RMW (M2 shared result)",
          [("M2" in r["status"], r["status"].startswith("NOT FORMED")) for r in j["rmw"]], [(True, True)])
    j = rep("drain1")
    check("loadcse: through an inline accessor on the sub-object: RMW formed%s" % (", split again on 13.10" if old13 else ""),
          [r["status"] for r in j["rmw"]], ["FORMED, SPLIT after allocation" if old13 else "FORMED"])
    j = rep("::twolevel")
    if BUILD == "13.00.9466":    # VC7.0 keeps the arm's reads in the first one's class: p->q is loaded once
        check("loadcse: store through p->q in the arm: VC7.0 reuses its reads (one class, no reload)",
              (any(s_.startswith("RELOADED") for s_ in statuses(j)), statuses(j).count("REUSED") >= 3), (False, True))
    else:
        check("loadcse: store through p->q in the arm: its reads get another alias class (R2)",
              any(s_.startswith("RELOADED R2") for s_ in statuses(j)), True)
    j = rep("::twolevel_local")
    check("loadcse: the same with Q* q = p->q: nothing reloaded", any(s_.startswith("RELOADED") for s_ in statuses(j)), False)
    j = rep("::refmember")
    check("loadcse: a reference to the member, used twice, is another base (R3 through _re)",
          any(ld["status"].startswith("RELOADED R3") and "_re" in ld["why"] for loc in j["locations"] for ld in loc["loads"]),
          True)
    j = rep("::killcall")
    check("loadcse: a call between: R5 kill", any(s_.startswith("RELOADED R5") for s_ in statuses(j)), True)
    j = rep("::samechain")
    check("loadcse: (m | a) | 2 is one operator chain: `or [m]`%s" % (", split again on 13.10" if old13 else ""),
          [r["status"] for r in j["rmw"]], ["FORMED, SPLIT after allocation" if old13 else "FORMED"])
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "rwsweep.py"), src, "--func", "::refmember",
                        "--families", "unalias", "--list", "--", "/TP", "/O2"], capture_output=True, text=True, cwd=HERE)
    check("rwsweep unalias: the reference `re` is offered for removal (2 uses)",
          "unalias ref &re = x.e removed" in r.stdout and "(2 uses)" in r.stdout, True)


def loadcse17_tests():
    """loadcse.py on cl 17.00 x64 (docs/c2/loadcse.md 8): every verdict checked against the /FAsc listing. The pass
    entries (V = the last GdfInsertArtificialAssigns entry before sweep 2, S2 = the GoptLocalCopyPropagation entry
    after it), the x64 memory leaf's hash symbol, sweep 1 rejoining the alias classes (no R2 in twolevel),
    OpeqBitAssigns, and the kills a call at an arm's head, a memcpy intrinsic and a moved pointer make."""
    d = tempfile.mkdtemp()

    def rep(src, fn_):
        js = os.path.join(d, re.sub(r"\W", "_", fn_) + ".json")
        r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "loadcse.py"), os.path.join(HERE, "tests", "data", src),
                            "--func", fn_, "--json", js, "--", "/TP", "/MT", "/GS", "/EHsc", "/Gy", "/O2"],
                           capture_output=True, text=True, cwd=HERE)
        if VERBOSE:
            print(r.stdout[-3000:], r.stderr[-2000:])
        return json.load(open(js)) if os.path.exists(js) else {"locations": [], "rmw": []}

    def loads(j):
        return [(ld["status"], ld["why"]) for loc in j["locations"] for ld in loc["loads"]]

    # cl 19.x's code differs here, and loadcse says so (each verdict read against its /FAsc listing, 19.38): no
    # `add [m], -8` in drain1 (load, lea, store), one load in twolevel and refmember, load / and / or / store in
    # bit_and_or
    new = BUILD.startswith("19.")
    j = rep("loadcse.cpp", "drain0")
    check("loadcse17: drain0: one end pointer for read and decrement: no RMW (M2), as 14.00",
          [("M2" in r["status"], r["status"].startswith("NOT FORMED")) for r in j["rmw"]], [(True, True)])
    j = rep("loadcse.cpp", "drain1")
    check("loadcse17: drain1: RMW formed through the sub-object accessor (`add [rbx+360], -8`)",
          [r["status"] for r in j["rmw"]], ["NOT FORMED M5 other-location"] if new else ["FORMED"])
    j = rep("loadcse.cpp", "::twolevel")
    check("loadcse17: twolevel: one load each (sweep 1 rejoins the arm's alias class; 14.00: R2)",
          (any(s_.startswith("RELOADED") for s_, _ in loads(j)), sum("sweep 1 rejoined" in w for _, w in loads(j)),
           [loc["final"] for loc in j["locations"]]), (False, 0, []) if new else (False, 3, [1, 1]))
    j = rep("loadcse.cpp", "::twolevel_local")
    check("loadcse17: twolevel_local: nothing reloaded", any(s_.startswith("RELOADED") for s_, _ in loads(j)), False)
    j = rep("loadcse.cpp", "::refmember")
    check("loadcse17: refmember: x.e read through `re` in both arms (R3), 3 loads in the code",
          (sum(s_.startswith("RELOADED R3") and "through re" in w for s_, w in loads(j)),
           [loc["final"] for loc in j["locations"] if loc["location"] == "[x+8]"]), (0, []) if new else (2, [3]))
    j = rep("loadcse.cpp", "::killcall")
    check("loadcse17: killcall: reloaded after the call (R5), 2 loads in the code",
          ([s_ for s_, _ in loads(j)], [loc["final"] for loc in j["locations"]]), (["FIRST", "RELOADED R5 kill"], [2]))
    j = rep("loadcse.cpp", "::samechain")
    check("loadcse17: samechain: `or [m], ..`", [r["status"] for r in j["rmw"]], ["FORMED"])
    j = rep("loadcse17.cpp", "::bit_and_or")
    check("loadcse17: (m & ~1) | 2 is two RMWs (OpeqBitAssigns)",
          [(r["status"], "bit-assign" in r.get("code", "")) for r in j["rmw"]],
          [("NOT FORMED M6 mixed-chain", False)] if new else [("FORMED", True)])
    j = rep("loadcse17.cpp", "::bit_loaded_ptr")
    check("loadcse17: the same through a loaded pointer is load / op / store (M6)",
          [r["status"] for r in j["rmw"]], ["NOT FORMED M6 mixed-chain"])
    j = rep("loadcse17.cpp", "::call_arm")
    check("loadcse17: reads after a call at the arm's head: R5 (the call), both locations",
          sum(s_.startswith("RELOADED R5") and "call ?h@" in w for s_, w in loads(j)), 2)
    j = rep("loadcse17.cpp", "::intrin_kill")
    check("loadcse17: a memcpy intrinsic between the reads: R5",
          [s_ for s_, w in loads(j) if "intrinsic" in w], ["RELOADED R5 kill"])
    j = rep("loadcse17.cpp", "::moved")
    check("loadcse17: `*++s` twice: the address moved (R5, not a missed CSE)",
          sorted(w.split(" (")[0] for s_, w in loads(j) if s_.startswith("RELOADED")),
          ["assignment to m", "assignment to s"])


if lacking("loadcse"):
    skip("loadcse: load reuse / RMW rules on loadcse.cpp (8 checks)", lacking("loadcse"))
elif c2build.get("arch") == "x64":
    loadcse17_tests()                   # the x86 verdicts (R2 in twolevel, `_re`) are not 17.00's
else:
    loadcse_tests()


def ltcgstub17_tests():
    """ltcgstub.py on an x64 /LTCG image (docs/c2/ltcg.md 12, cl 17.00): the facts of the callees in
    tests/data/ltcg17_b.cpp (Win64 kill sets, entry registers, a dead parameter), stubs generated from them, and the
    callers rebuilt with the stubs instead of the bodies: byte-exact, every stub's facts the original's."""
    import c2ltcg
    d = tempfile.mkdtemp()
    new = BUILD.startswith("19.")       # (the facts are read off the image: what this cl made of the callees)
    A, B = (os.path.join(HERE, "tests", "data", f) for f in ("ltcg17_a.cpp", "ltcg17_b.cpp"))
    script("c2ltcg.py", "asm", A, "--with", B, "--out", d)
    dll = os.path.join(d, "ltcg.dll")
    va = {re.sub(r"^\?|@@.*$", "", n): v for n, v, _ in c2ltcg.read_map(os.path.join(d, "ltcg.map"))}
    if "fdiv" not in va:
        check("ltcgstub17: the LTCG image builds", sorted(va), ["..."])
        return
    out = script("ltcgstub.py", "facts", dll, *("%x" % va[n] for n in ("fdiv", "fshl", "fx", "fxmm", "f12")))
    got = [(m.group(1), m.group(2)) for m in re.finditer(r"entry regs (\S+)\s+kill (\S+)", out)]
    check("ltcgstub17 facts: Win64 kill sets and entry registers (f12's dead parameter not read)", got,
          [("rcx,rdx", "rax,rdx,r8"), ("rcx,rdx", "rax,rcx"),
           ("rcx", ("xmm0,xmm1,xmm2,xmm3,xmm4," if new else "") + "rax,rcx,rdx,r8,r9,r10,r11"),   # (19.x vectorises fx)
           ("rcx,rdx", "xmm0,rax,rdx,r8,r9"), ("rdx", "rax" if new else "rax,rdx")])
    protos = os.path.join(d, "protos")
    with open(protos, "w") as f:
        for n, decl in (("f12", "int f12(int unused, int b)"), ("kc", "int kc(int a, int k)"), ("kv", "int kv(int a, int k)"),
                        ("fdiv", "int fdiv(int a, int b)"), ("fshl", "int fshl(int a, int b)"), ("fx", "int fx(int a)"),
                        ("fxmm", "int fxmm(double *p, int n)")):
            f.write("%x  %s\n" % (va[n], decl))
    stubs = os.path.join(d, "stubs.cpp")
    script("ltcgstub.py", "stubs", dll, "--protos", protos, "--out", stubs, "--vary")
    res, okn = [], None
    for fn_ in ("cdiv", "cx", "cxm", "ck1"):
        out = script("ltcgstub.py", "cmp", dll, "%x" % va[fn_], A, "--with", stubs, "--func", fn_, "--quiet",
                     *(["--check-stubs", protos] if fn_ == "cdiv" else []), "--", "/TP")
        res.append("BYTE-EXACT" in out)
        if fn_ == "cdiv":
            okn = (len(re.findall(r"^  stub .*  ok$", out, re.M)), len(re.findall(r"^  stub ", out, re.M)))
    check("ltcgstub17 cmp: cdiv, cx, cxm, ck1 rebuilt against stubs are byte-exact", res, [True] * 4)
    check("ltcgstub17 cmp --check-stubs: stubs with the original's kill set, entry registers (f12, fxmm differ)",
          okn, (6, 7) if new else (5, 7))


if c2build.get("arch") == "x64":
    ltcgstub17_tests()


def sulever_tests():
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "sulever.py"),
                        os.path.join(HERE, "tests", "data", "sulever.cpp"), "--func", "kind3", "--site", "*:_lo>+0]",
                        "--spell", "(unsigned int)lo", "--jobs", "3", "--", "/TP", "/O2"],
                       capture_output=True, text=True, cwd=HERE)
    if VERBOSE:
        print(r.stdout[-3000:], r.stderr[-2000:])
    check("sulever: 3-operand OR, lo after the mask term: decided by SU", "A>B is not satisfied; decided by SU" in r.stdout,
          True)
    m = re.search(r"^view-mask\s.*order: \S+ \S+ SU\d n\d h\w+ \| \((\S+)", r.stdout, re.M)
    check("sulever: the view-mask spelling puts lo second", bool(m and m.group(1).startswith("_lo+0")), True)


if lacking("symkeys"):
    skip("sulever: SU-order decisions (2 checks)", lacking("symkeys"))
else:
    sulever_tests()


def toolgap_tests():
    """Tool gaps of the second benchmark round (work/bench/spore/RESULTS2.md "Tool bugs" 8-12, mb item 5, the stray
    b/ directory): realize alias2 with two reads and --asm-func, rwsweep byval / wrap / touch / combinations, the
    case-safe output names, the original's prologue in c2slots, c2trace's keep directory."""
    import types, hashlib, rwsweep, tsweep, c2slots, c2trace, realize
    TG = os.path.join(HERE, "tests", "data", "toolgaps.cpp")
    fl = ["--", "/TP", "/MT", "/EHsc", "/Gy", "/O2"]
    # realize alias2 on a pointer member read only twice: one later read through the reference, reloaded
    d = os.path.join(tempfile.mkdtemp(), "rz")
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "realize.py"), "edit", TG, "--func", "lt__base",
                        "alias2:p->m", "--asm-func", "lt__base", "--keep", d] + fl, capture_output=True, text=True, cwd=HERE)
    if VERBOSE:
        print(r.stdout[-3000:], r.stderr[-2000:])

    def loads(asm, func):
        try:
            return sum("+92]" in o for _, o in tsweep.listing_instrs(asm, func))
        except Exception as e:
            return str(e)[:40]
    v13 = c2trace.c2build.name().startswith(("13.10", "13.00", "12.00"))      # 13.00.9044, 12.00.8966 as 13.10: one load
    check("realize alias2:p->m with two reads: a construct, 1 -> %d loads" % (1 if v13 else 2),
          ("read 2 of 2 through it (one use)" in r.stdout, loads(os.path.join(d, "base", "base.asm"), "lt__base"),
           loads(os.path.join(d, "e0_000", "e0_000.asm"), "lt__base")), (True, 1, 1 if v13 else 2))
    # --asm-func: the score reads that function of our listing
    asm = os.path.join(d, "base", "base.asm")
    f = types.SimpleNamespace(instrs=[("nop", "")], asm_path=asm)
    ctx = types.SimpleNamespace(a=types.SimpleNamespace(func="lt__base", asm_func="lt__other"))
    got = realize.Ctx.scored(ctx, f) if os.path.exists(asm) else None
    check("realize --asm-func: the scored instructions are that function's",
          got == tsweep.listing_instrs(asm, "lt__other") if got is not None else None, True)

    text = open(TG).read()
    fn = rwsweep.body_of(text, "?get@BvUser@@QAEPAXH@Z")
    B = rwsweep.Body(text, fn, "BvUser")
    call = text.index("touch_ref(k, any)") - B.b
    check("rwsweep wrap: an argument to a `bool&` parameter only through hs_bind (C2664 otherwise)",
          sorted(v[1].split("(")[0] for v in rwsweep.gen_wrap(B) if "(any) @%d" % (call + 13) in v[1]), ["hs_bind"])
    tw = ("struct Q { float x; void set(); }; struct R { Q q; Q* p; float v[4]; }; void h(float& f);\n"
          "void f(R& r, float* a, float k) { r.q.x *= k; r.q.set(); h(r.q.x); r.p->x = k; r.v[1] = k; k += r.q.x; a[2] = k; }\n"
          "void g(R r, float k) { r.q.x *= k; h(r.q.x); }\nvoid e(R r, float k) { k = r.q.x; h(k); }")
    bw = rwsweep.Body(tw, rwsweep.body_of(tw, "f"), None)
    out = [rwsweep.apply(tw, v[2]) for v in rwsweep.gen_wrap(bw)]
    check("rwsweep wrap: no copy of an object that is then written (a member, a method, a `float&`, an array member); "
          "a read, a write through its pointer and through a pointer variable stay",
          [any(s in o for o in out) for s in ("hs_id(r).q.x *=", "hs_cp(r).q.x *=", "hs_id(r).q.set", "hs_id(r.q).set",
                                              "h(hs_id(r).q.x)", "hs_id(r).v[1] =", "hs_bind(r).q.x *=", "+= hs_id(r).q.x",
                                              "hs_id(r).p->x =", "hs_id(a)[2] =")], [False] * 6 + [True] * 4)
    vals = [[v[1].split()[:2] for v in rwsweep.gen_alias(rwsweep.Body(tw, rwsweep.body_of(tw, f), None))] for f in "ge"]
    check("rwsweep alias: no value copy of an object whose member is written after it",
          [["val", "r"] in v for v in vals], [False, True])
    t2 = "struct S { int a; }; void f(const int c, S s) { int x = c; x++; (void)x; }"
    forms = {tuple(v[1].split()[:2]) for v in rwsweep.gen_touch(rwsweep.Body(t2, rwsweep.body_of(t2, "f"), None))}
    check("rwsweep touch: no `c = c` for a const c, no if/__assume on a struct",
          (("self", "c") in forms, ("if", "s") in forms, ("assume", "s") in forms, ("self", "x") in forms,
           ("if", "c") in forms), (False, False, False, True, True))
    t3 = ("int f(float a, float b, int* p) { if (a < b) return 1; if (p[0] >= (int)b && a) return 2; "
          "while (p[1] > 4) p++; return 0; }")
    B3 = rwsweep.Body(t3, rwsweep.body_of(t3, "f"), None)
    check("rwsweep cmp: `a < b` and `p[1] > 4` mirrored and negated; a condition with && left alone",
          [v[2][0][2] for v in rwsweep.gen_cmp(B3)], ["b > a", "!(a >= b)", "4 < p[1]", "!(p[1] <= 4)"])
    bv = list(rwsweep.gen_byval(B))
    check("rwsweep byval: map.find(&k) through `typename M::It rz_bv_find1(M&, const A0&)` before the definition",
          (len(bv), bv[0][2][1][2] if bv else None, bv[0][2][0][2].strip() if bv else None,
           text[bv[0][2][0][0]:].startswith("void* BvUser::get") if bv else None),
          (1, "rz_bv_find1(map, &k)", "template <class M, class A0> inline typename M::It rz_bv_find1(M& m, const A0& a0) "
           "{ return m.find(a0); }", True))
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "rwsweep.py"), TG, "--func", "?get@BvUser@@QAEPAXH@Z",
                        "--families", "byval,wrap", "--vars", "any,map"] + fl, capture_output=True, text=True, cwd=HERE)
    if VERBOSE:
        print(r.stdout[-3000:], r.stderr[-2000:])
    m = re.search(r"(\d+) measured, (\d+) failed to compile", r.stdout)
    check("rwsweep byval and wrap: every variant compiles", (int(m.group(2)), int(m.group(1)) > 2) if m else None, (0, True))
    # combinations: with --asm-vs, code-changing singles that lower the bdiff are combined (Spore 0099f110)
    rows = [dict(i=0, shape=0, bd=9, rv=5, dgap=None), dict(i=1, shape=4, bd=8, rv=5, dgap=None),
            dict(i=2, shape=2, bd=7, rv=5, dgap=None), dict(i=3, shape=3, bd=12, rv=5, dgap=None)]
    var = [("x", "", [(k * 10, k * 10 + 1, "")]) for k in range(4)]
    good, better, combos = rwsweep.plan_combos(rows, var, (5, 10), None, 2)
    check("rwsweep combinations: improving code-changing singles are combined too, best gain first",
          ([x["i"] for x in good], [x["i"] for x in better], [c[2] for c in combos]), ([0], [2, 1], [[2, 1], [0, 2], [0, 1]]))
    rows[3]["rv"] = 3       # a higher bdiff with a lower rdiff (a register-renaming ripple): better, and first
    check("rwsweep combinations: rdiff ranks before bdiff",
          [x["i"] for x in rwsweep.plan_combos(rows, var, (5, 10), None, 2)[1]], [3, 2, 1])
    check("rwsweep combinations: without --asm-vs only code-neutral ones (none here)",
          rwsweep.plan_combos(rows, var, None, None, 2)[2], [])
    # output names that differ only in case (macOS: one directory)
    dd = tempfile.mkdtemp()
    names = [tsweep.out_name(os.path.join(dd, n)) for n in ("r2_D.cpp", "r2_d.cpp", "R2_d.cpp")]
    okey = os.path.abspath(dd) + ("\0" + tsweep.c2trace.c2build.name() if tsweep.c2trace.c2build.table() else "")
    check("out_name: r2_D / r2_d / R2_d differ ignoring case; lowercase keeps <stem>-<dirhash> (+ the build if not 14.00)",
          (len({n.lower() for n in names}), names[1] == "r2_d-" + hashlib.md5(okey.encode()).hexdigest()[:6]),
          (3, True))
    # c2slots: an instruction scheduled into the prologue (M&B 004362e0) does not end it
    ins = [(0, "mov", "eax, dword ptr [esp + 0x18]"), (4, "sub", "esp, 8"), (7, "push", "ebx"),
           (8, "mov", "ebx, dword ptr [esp + 0x20]"), (12, "push", "ebp"), (13, "push", "esi"), (14, "push", "edi"),
           (15, "push", "ecx"), (16, "lea", "edx, [esp + 0x14]"), (20, "push", "edx"), (21, "mov", "ecx, esi"),
           (23, "call", "0x432790"), (28, "mov", "ecx, dword ptr [esp + 0x20]"), (32, "ret", "0x18")]
    keys = dict(c2slots.orig_slots(ins)[0])
    check("c2slots orig_slots: prologue pushes after a scheduled load are not call arguments",
          (keys.get(0), keys.get(3), keys.get(8), keys.get(12)), ([24], [20], [-8], [8]))
    # c2trace keep directories: from the repository root a relative --keep outside work/ goes under work/keep/
    cwd = os.getcwd()
    try:
        os.chdir(HERE)
        absk = os.path.join(os.path.abspath(os.sep), "tmp", "k")      # /tmp/k; on Windows D:\\tmp\\k
        got = (c2trace.keep_path("b/k_x"), c2trace.keep_path("work/scratch/k"), c2trace.keep_path(absk))
    finally:
        os.chdir(cwd)
    check("c2trace keep_path: root-relative b/k_x -> work/keep/b/k_x; work/.. and absolute unchanged", got,
          (os.path.join(HERE, "work", "keep", "b", "k_x"), os.path.join(HERE, "work", "scratch", "k"), absk))
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "c2trace.py"), "no_such_file.cpp", "--keep",
                        os.path.join(dd, "k")], capture_output=True, text=True, cwd=dd)
    check("c2trace: a missing source stops before the keep directory is made",
          (r.returncode != 0, os.path.exists(os.path.join(dd, "k"))), (True, False))


toolgap_tests()


def schedwant_tests():
    src = os.path.join(HERE, "tests", "data", "schedwant.cpp")
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "c2sched.py"), src, "--func", "?kcopy@", "--all",
                        "--", "/TP", "/O2"], capture_output=True, text=True, cwd=HERE).stdout
    reg, lex, region, issued = None, {}, None, []
    for ln in r.splitlines():
        m = re.match(r"-- region (\d+)", ln)
        if m:
            reg = int(m.group(1))
            lex, issued = {}, []
            continue
        m = re.match(r"\s+(\d+)\s+\d+\s+\d+\s+\S+\s+[0-9a-f]+\s+\d+\s+\d+\s+(.*)$", ln)
        if m:
            lex[int(m.group(1))] = m.group(2)
        m = re.match(r"\s+cyc\s+\d+ .? lex\s+(\d+)", ln)
        if m:
            issued.append(int(m.group(1)))
        sv = {k: int(m_.group(1)) for k, t in lex.items() for m_ in [re.search(r"^mov .*<- s(\d+):\d+\s*$", t)] if m_}
        ld = sorted(sv, key=lambda k: -sv[k])[:1] if len(sv) >= 2 else []     # key.b: the field view made later
        st = [k for k, t in lex.items() if "*8+0]" in t.split("<-")[0]]
        if ld and st and issued and len(issued) == len(lex):
            region, L, S, order = reg, ld[0], st[0], list(issued)
    ok = region is not None and order.index(S) < order.index(L)
    check("schedwant: key.b's load waits for the first element store", ok, True)
    if not ok:
        return
    order.remove(L)
    order.insert(order.index(S), L)
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "schedwant.py"), src, "--func", "?kcopy@",
                        "--region", str(region), "--want-lex", ",".join(map(str, order)), "--", "/TP", "/O2"],
                       capture_output=True, text=True, cwd=HERE).stdout
    if VERBOSE:
        print(r[-3000:])
    if lacking("schedwant"):
        skip("schedwant: replay = traced order; unalias gives the wanted order", lacking("schedwant"))
        return
    check("schedwant: the replay reproduces the traced order", "(= traced)" in r, True)
    check("schedwant: unalias of that load gives the wanted order",
          bool(re.search(r"^\s+WANTED\s+unalias:%d\s*$" % L, r, re.M)), True)


schedwant_tests()


def schedwant_break_tests():
    """schedwant auto mode and its replay on a breakable dependence (sched.md rule 8), every build: Table::take2's
    `mov esi, [eax]` issues before the `lea eax, [ecx+edx*8+4]` that feeds it. Mount & Blade 0x4ea030 (13.10): the
    replay ignored the break ("model differs from the trace"), and auto mode matched pre-schedule IL keys to the
    original (`_jcc`, the load before its break, a load folded into a cmp) and printed nothing for any function.
    Against our own listing every region is in the original's order; against it with the element store moved
    above `push eax` the region is placed through our listing and the wanted order moves that store."""
    if lacking("schedwant"):
        skip("schedwant: breakable dependence replayed, auto mode through our listing", lacking("schedwant"))
        return
    src = os.path.join(HERE, "tests", "data", "schedbreak.cpp")
    d = tempfile.mkdtemp()
    kd = os.path.join(d, "k")
    sw = [sys.executable, os.path.join(HERE, "tools", "schedwant.py"), src, "--func", "?take2@Table@"]
    r = subprocess.run(sw + ["--region", "0", "--want-lex", "1", "--keep", kd, "--", "/TP", "/O2"],
                       capture_output=True, text=True, cwd=HERE).stdout
    if VERBOSE:
        print(r[-3000:])
    m = re.search(r"^\s+traced order : (.*)$", r, re.M)
    tr = m.group(1).split() if m else []
    check("schedwant: take2's load issues before its lea (a broken dependence); the replay = traced",
          (bool(tr) and tr.index("5") < tr.index("4"), "(= traced)" in r), (True, True))
    orig = orig_from_listing(os.path.join(kd, "schedbreak.asm"), "?take2@Table@", os.path.join(d, "same.s"))
    r = subprocess.run(sw + ["--asm-vs", orig, "--from-keep", kd], capture_output=True, text=True, cwd=HERE).stdout
    check("schedwant auto: against our own code every region is in the original's order (and it says so)",
          bool(re.search(r"^# (\d+) regions with 2\+ instructions: \1 in the original's order, 0 differ", r, re.M)), True)
    ls = open(orig).read().splitlines()
    i = next(k for k, l in enumerate(ls) if l.split(None, 1)[1] == "push eax")
    j = next(k for k, l in enumerate(ls) if l.split(None, 1)[1] == "mov dword ptr [ecx + edx*8], edi")
    ls[i], ls[j] = ls[i].split()[0] + " " + ls[j].split(None, 1)[1], ls[j].split()[0] + " " + ls[i].split(None, 1)[1]
    open(os.path.join(d, "moved.s"), "w").write("\n".join(ls) + "\n")
    r = subprocess.run(sw + ["--asm-vs", os.path.join(d, "moved.s"), "--from-keep", kd], capture_output=True, text=True,
                       cwd=HERE).stdout
    if VERBOSE:
        print(r[-3000:])
    m = re.search(r"^\s+wanted\s+: (.*)$", r, re.M)
    w = m.group(1).split() if m else []
    check("schedwant auto: the moved store is found through our listing; wanted: the store (7) before push eax (9)",
          ("matched through our listing" in r, bool(w) and w.index("7") < w.index("9"), "(= traced)" in r),
          (True, True, True))
    # --dagdiff: no edge blocks the wanted order, so no DAG perturbation is needed: it says so and prints the order
    # chain as the directive (`order FUNC R:...`) instead of leaving "0 of N perturbations" as the last word
    r = subprocess.run(sw + ["--asm-vs", os.path.join(d, "moved.s"), "--from-keep", kd, "--dagdiff"],
                       capture_output=True, text=True, cwd=HERE).stdout
    check("schedwant --dagdiff: no edge blocks it (priority only), the order chain printed as a directive",
          (bool(re.search(r"no edge of ours blocks", r)),
           bool(re.search(r"^\s+order \?take2@Table@@QAEXHH@Z 0 (\d+ < )+\d+$", r, re.M))), (True, True))


schedwant_break_tests()


def schedwant_exact_tests():
    """schedwant's replay is the scheduler c2sched.py --verify checks (P6): on every region of these units it gives the
    traced order and priorities, and the Rust engine prints what the Python code does for made-up wanted orders."""
    if lacking("schedwant"):
        skip("schedwant: exact replay, Python = Rust", lacking("schedwant"))
        return
    d = tempfile.mkdtemp()
    for f in ("schedbreak.cpp", "bdiff.c", "schedtsc.c", "x87stack.cpp"):
        subprocess.run([sys.executable, os.path.join(HERE, "tools", "c2sched.py"), os.path.join(HERE, "tests", "data", f),
                        "--func", "", "--verify", "--keep", os.path.join(d, f), "--", "/TP", "/O2"], capture_output=True, cwd=HERE)
    r = subprocess.run([sys.executable, os.path.join(HERE, "tests", "sched_rs_diff.py"), "--logs", d, "--smoke", "-v"],
                       capture_output=True, text=True, cwd=HERE)
    if VERBOSE or r.returncode:
        print((r.stdout + r.stderr)[-3000:])
    m = re.search(r"^  replay +(\d+)/(\d+) ", r.stdout, re.M)
    check("schedwant: the replay gives every traced region's order and priorities (4 units)",
          bool(m) and int(m[2]) > 10 and m[1] == m[2], True)
    if os.path.exists(os.path.join(HERE, "tools", "c2rs", "target", "release", "c2scope")):
        m = re.search(r"^  x86 want +(\d+)/(\d+) ", r.stdout, re.M)
        check("schedwant: the Rust engine prints what the Python code does (P6 and Pentium replays)",
              bool(m) and int(m[2]) > 10 and m[1] == m[2], True)


schedwant_exact_tests()


def framefields_tests():
    d = os.path.join(HERE, "tests", "data", "framefields")
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "framefields.py"), os.path.join(d, "a.cpp"),
                        "--func", "ins16", "--orig-src", os.path.join(d, "b.cpp"), "--", "/TP", "/O2"],
                       capture_output=True, text=True, cwd=HERE).stdout
    if VERBOSE:
        print(r[-3000:])
    check("framefields: a 16-byte local whose original is larger (pair<key, value>)",
          bool(re.search(r"_value\$: \d+ of its references touch another field .* the original's type is larger", r)), True)


framefields_tests()


# effectmine (docs/c2/effectmine.md, tools/effectmine.py), on every c2 build: mutations generated, compiled traced,
# their effects read in each model's vocabulary and stored; a scratch database (EFFECTMINE_DIR), not work/effectmine
def effectmine_tests():
    EM = os.path.join(HERE, "tests", "data", "effectmine.cpp")
    tool_ = os.path.join(HERE, "tools", "effectmine.py")
    env = dict(os.environ, EFFECTMINE_DIR=tempfile.mkdtemp(prefix="emtest_"), EFFECTMINE_ALLOW_LOCAL="1")
    r = subprocess.run([sys.executable, tool_, "mine", EM, "--func", "em__base", "--list"] + FLAGS,
                       capture_output=True, text=True, cwd=HERE, env=env)
    classes = set(re.findall(r"^\s+\d+ (\S+)", r.stdout, re.M))
    check("effectmine --list: rwsweep, realize and its own classes generated",
          {"copy", "wrap.var.hs_id", "pad.init.top", "decl.extvar.before", "commute", "move.end"} <= classes, True)
    r = subprocess.run([sys.executable, tool_, "mine", EM, "--func", "em__base", "--features", "regs,keys", "--eager-feats", "keys",
                        "--classes", r"^(copy|pad\.init\.top|decl\.extvar\.before)$", "--max-compiles", "60",
                        "--jobs", "8"] + FLAGS, capture_output=True, text=True, cwd=HERE, env=env)
    if VERBOSE:
        print(r.stdout[-3000:], r.stderr[-2000:])
    db = [json.loads(l) for l in open(os.path.join(env["EFFECTMINE_DIR"], "effects.jsonl"))] \
        if os.path.exists(os.path.join(env["EFFECTMINE_DIR"], "effects.jsonl")) else []
    cp = [x for x in db if x["cls"] == "copy" and x["ok"]]
    check("effectmine: a copy of n is +2 on n and one more candidate in the copy's block, instructions unchanged",
          any(any(re.match(r"ref:n:\d+:\+2$", e) for e in x["eff"]["R"]) and any(e.startswith("P:") for e in x["eff"]["R"])
              and x["code"]["code"] == 0 for x in cp), True)
    pad = [x for x in db if x["cls"] == "pad.init.top" and x["meta"].get("n") == 1 and x["ok"]]
    if lacking("symkeys"):
        skip("effectmine: one unused initialised local is one frame key", lacking("symkeys"))
    else:
        check("effectmine: one unused initialised local is one frame key, code identical",
              [("keys:frame:+1" in x["eff"].get("K", []), x["code"]["ident"]) for x in pad], [(True, 0)])
    dec = [x for x in db if x["cls"] == "decl.extvar.before" and x["ok"]]
    check("effectmine: dummy extern declarations before the function: compiled, effects recorded",
          bool(dec) and all("types" in x for x in dec), True)
    r = subprocess.run([sys.executable, tool_, "table", "--min-n", "1"], capture_output=True, text=True, cwd=HERE, env=env)
    check("effectmine table: the copy class shows R.ref+ with the instructions unchanged",
          bool(re.search(r"^copy\s+\d+\s+1\s.*\d+\(\s*\d+\)", r.stdout, re.M)) and "R.ref+" in r.stdout, True)


effectmine_tests()


def incsnap_tests():
    """tools/incsnap.py: rwsweep and effectmine compile every variant against a snapshot of the unit's include
    closure taken at the start, so an edit of the tree during a run does not reach them (Mount & Blade: stream.h
    edited during a 22-minute rwsweep run broke every later variant). tests/data/incsnap: unit.cpp includes
    "inc/a.h", which includes "../inc/b.h" and <c.h> from the /I dir sys/. The tree is copied to a temp dir; its
    headers are broken (#error) once the snapshot exists: rwsweep when it prints its variant count (before any
    compile), effectmine once its base source is written, the direct compile after the snapshot was made."""
    import incsnap, shutil
    d = tempfile.mkdtemp(prefix="incsnap_t_")
    live = os.path.join(d, "live")
    shutil.copytree(os.path.join(HERE, "tests", "data", "incsnap"), live)
    tu, sysd = os.path.join(live, "unit.cpp"), os.path.join(live, "sys")
    cl = ["/TP", "/O2", "/I" + sysd]
    far = os.path.join(HERE, "tests", "data", "incsnap", "inc")   # headers in the checkout, the unit in the temp dir:
    ftu = os.path.join(d, "far.c")                                 # the common root is "/" (each header must still be
    open(ftu, "w").write('#include "a.h"\nint f(void) { return A; }\n')   # copied, not mapped to itself)
    fs = incsnap.Snapshot(ftu, ["/I" + far], os.path.join(d, "farsnap"))
    check("incsnap: headers on another root than the unit (common root /) are copied into the snapshot",
          (len(fs.map) >= 1, all(v.startswith(os.path.join(d, "farsnap") + os.sep) for v in fs.map.values())),
          (True, True))

    def breakit():
        for h in ("inc/a.h", "inc/b.h", "sys/c.h"):
            open(os.path.join(live, h), "w").write("#error the live tree was edited during the run\n")

    def restore():
        for h in ("inc/a.h", "inc/b.h", "sys/c.h"):
            shutil.copy(os.path.join(HERE, "tests", "data", "incsnap", h), os.path.join(live, h))
    text = open(tu).read().replace('"inc/a.h"', '"%s"' % os.path.join(live, "inc", "a.h"))     # as rwsweep writes it
    sn = incsnap.Snapshot(tu, cl, os.path.join(d, "snap"), text=text)
    st = sn.text(text)
    check("incsnap: the closure (quoted, ../ relative, <> from /I), the /I dir and the unit's include point at copies",
          (sorted(os.path.relpath(f, live).replace(os.sep, "/") for f in sn.files), sn.cl[:2], sn.cl[2] == "/I" + sn.path(sysd),
           os.path.join(d, "snap") in st and live + os.sep + "inc" not in st),
          (["inc/a.h", "inc/b.h", "sys/c.h"], ["/TP", "/O2"], True, True))
    breakit()
    p = os.path.join(d, "v.cpp")
    open(p, "w").write(st)
    out = tool("regs", p, "--func", "sum_pair", "--", *sn.cl)
    open(p, "w").write(text)
    bad = tool("regs", p, "--func", "sum_pair", "--", *cl)
    check("incsnap: with the live headers broken, the snapshot compiles and the live tree does not",
          (bool(re.search(r"^\?sum_pair@@\S*\s+\(\d+ globregs", out, re.M)), "the live tree was edited" in bad),
          (True, True))
    restore()
    r = subprocess.Popen([sys.executable, os.path.join(HERE, "tools", "rwsweep.py"), tu, "--func", "sum_pair",
                          "--families", "split,const", "--jobs", "2", "--verify", "0", "--"] + cl,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, cwd=HERE)
    lines = []
    for ln in r.stdout:
        lines.append(ln)
        if re.match(r"\d+ variables, \d+ statements", ln):        # printed before any compile
            breakit()
    r.wait()
    o = "".join(lines)
    if VERBOSE:
        print(o[-3000:])
    m = re.search(r"^(\d+) measured, (\d+) failed to compile", o, re.M)
    check("rwsweep: the tree broken right after the snapshot: baseline and every variant still compile",
          (bool(re.search(r"^baseline: \d+ instructions", o, re.M)), m and int(m.group(1)) >= 2, m and m.group(2)),
          (True, True, "0"))
    restore()
    env = dict(os.environ, EFFECTMINE_DIR=os.path.join(d, "em"), EFFECTMINE_ALLOW_LOCAL="1")   # wine is fine for a test
    em = subprocess.Popen([sys.executable, os.path.join(HERE, "tools", "effectmine.py"), "mine", tu, "--func", "sum_pair",
                           "--features", "regs", "--classes", r"^copy$", "--max-compiles", "3", "--depth", "1", "--jobs", "1", "--"] + cl,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, cwd=HERE, env=env)
    import time
    t0 = time.time()
    while time.time() - t0 < 600 and em.poll() is None and not glob_any(os.path.join(d, "em", "runs", "*", "*", "base", "base.cpp")):
        time.sleep(0.2)
    breakit()                        # the snapshot is made before the base source is written
    o = em.communicate()[0]
    if VERBOSE:
        print(o[-3000:])
    db = [json.loads(l) for l in open(os.path.join(d, "em", "effects.jsonl"))] \
        if os.path.exists(os.path.join(d, "em", "effects.jsonl")) else []
    check("effectmine: the tree broken after the snapshot: the copies compile; the database keeps the live paths",
          (bool(db) and all(x["ok"] for x in db), [x.get("err") for x in db if "edited" in (x.get("err") or "")],
           bool(db) and all(x.get("src") == tu for x in db)), (True, [], True))


def glob_any(pat):
    import glob
    return bool(glob.glob(pat))


incsnap_tests()


def prove_layout_orders_tests():
    """prove_layout.orders: a block without a place between two cold blocks (the `ret` of a __try's filter) is tried in the
    cold part first, one between hot blocks stays hot (MSVC-2012-Decomp 0x100f7350)."""
    import types, prove_layout as P
    f = types.SimpleNamespace(va=0x100, size=0x50, cold=[(0x900, 0x40)])
    first = lambda at: next(P.orders(f, at))
    check("prove_layout orders: a placeless block between two cold ones goes to the cold part, else to the hot one",
          (first([0x100, 0x130, 0x110, 0x900, None, 0x920, 0x120]), first([0x100, 0x130, None, 0x900, 0x910, 0x920, 0x120]),
           "0,2,4,6,1/3,5" in list(P.orders(f, [0x100, 0x130, 0x110, 0x900, None, 0x920, 0x120]))),
          ("0,2,6,1/3,4,5", "0,6,1,2/3,4,5", True))


prove_layout_orders_tests()


def prove_layout_lineup_tests():
    """prove_layout lines our blocks up with code that holds a jump table with a hole, a `jmp` over a long pad, or a copy
    of a small block that jumps on (MSVC-2012-Decomp 0x10100610, 0x10148220, 0x1005bb60). The project's own compare
    module is not here: a stand-in with the few names prove_layout takes from it."""
    import types, capstone, c2force17, prove_layout as P
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)

    class Mine:
        def __init__(self, code, _names):
            self.c, self.b, self.start = code, code.bytes, 0

        def inside(self, a):
            return 0 <= a < len(self.b)

        def insn(self, a):
            i = next(md.disasm(self.b[a:a + 16], a), None)
            return i and (i.address, i.size, bytes(i.bytes), i.mnemonic, i.op_str)

        def rels(self, a, n):
            return {o - a: self.c.rel[o] for o in range(a, a + n) if o in self.c.rel}

        def local(self, _t, _sym, addend):
            return addend
    old = {k: getattr(P, k, None) for k in ("compare", "c2force17")}
    P.compare = types.SimpleNamespace(Mine=Mine, Names=lambda _i: None, NOPS=(b"\x90",), DIR32=6)
    P.c2force17 = c2force17
    code = lambda h, *rel: types.SimpleNamespace(bytes=bytes.fromhex(h), rel={a: (6, types.SimpleNamespace(name="$L")) for a in rel})
    try:
        # jmp [eax*4+16]; xor eax, eax; ret; mov eax, 1; ret; the table: 7, a hole (`default: __assume(0)`), 10
        sw = code("ff248510000000" "33c0c3" "b801000000c3" "07000000" "00000000" "0a000000", 3, 16, 24)
        got = [[x[:2] for x in P.code_rows(sw)], P.whole_table(Mine(sw, None), 16),
               P.lineups(sw, [(1, "jmp"), (2, "ends"), (2, "ends")]),
               P.code_rows(code("eb059090909090c3"))]
        # block 1's `jmp` to block 3 came out as a copy of block 3 (`mov byte [ecx], 0; jmp 17`)
        cp = P.lineups_by_jumps(code("85c97406" "40c60100eb07" "48" "c60100eb01" "42" "c3"),
                                [(2, "jcc"), (2, "jmp"), (1, "falls"), (2, "jmp"), (1, "falls"), (1, "ends")], {0: 2, 1: 3, 3: 5})
    finally:
        for k, v in old.items():
            setattr(P, k, v)
    check("prove_layout: a jump table is no code, a hole in it does not end it, a jmp over padding is no block's",
          got, [[(0, "jmp"), (7, "xor"), (9, "ret"), (10, "mov"), (15, "ret")], [7, 0, 10], [[0, 7, 10]], [(7, "ret", None)]])
    check("prove_layout: a jmp that came out as a copy of the block it goes to, which jumps on",
          [0, 4, 10, 11, 16, 17] in cp, True)


prove_layout_lineup_tests()


def pemem_tests():
    """tools/pemem.py: a PE image in memory with pefile's bytes at pefile's offsets, slices, items, unpack and pickle alike; a
    section lying over another as pefile has it; a big uninitialised section is not written out."""
    import pefile, pickle, pemem, struct
    path = _c2b.orig_c2() if _c2b.table() is not None else os.path.join(HERE, "Bin", "c2.dll")
    pe = pefile.PE(path, fast_load=True)
    m, old = pemem.mapped(pe), pe.get_memory_mapped_image()
    again = pickle.loads(pickle.dumps(m))
    check("pemem: pefile's image, sliced, indexed, unpacked, searched and pickled",
          (bytes(m) == old, m[4096], struct.unpack_from("<I", m, 4096), m.find(old[5000:5032]), bytes(again) == old),
          (True, old[4096], struct.unpack_from("<I", old, 4096), old.find(old[5000:5032]), True))
    for s in pe.sections[1:2]:                      # overlapping, then a hole of 200 MB without bytes in the file
        s.VirtualAddress = pe.sections[0].VirtualAddress + 0x1000
    check("pemem: overlapping sections as pefile lays them", bytes(pemem.mapped(pe)) == pe.get_memory_mapped_image(), True)
    pe.sections[-1].VirtualAddress = 0xc800000
    code = ("import sys, resource; sys.path.insert(0, 'tools'); import pefile, pemem; pe = pefile.PE(sys.argv[1], fast_load=True); "
            "pe.sections[-1].VirtualAddress = 0xc800000; r = lambda: resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / (1 if sys.platform == 'darwin' else 1 / 1024); "
            "a = r(); m = pemem.mapped(pe); m[0x1000:0x9000]; print(len(m) > 0xc800000, r() - a < 60e6)")
    if os.name != "nt":
        check("pemem: a 200 MB hole costs no memory", subprocess.run([sys.executable, "-c", code, path], capture_output=True, text=True,
              cwd=HERE).stdout.split(), ["True", "True"])


pemem_tests()


def derive17_tls_tests():
    """derive17.rows_of: an unlinked draft's `[__tls_index]` is the original's `[tls_index]` (MSVC-2012-Decomp)."""
    import derive17
    row = lambda o: derive17.rows_of(["mov edx, dword ptr %s" % o])[0][1]
    check("derive17 rows: __tls_index = tls_index, fs:[tls_array] = fs:[0x2c], another symbol stays apart",
          (row("[__tls_index]") == row("[tls_index]"), row("fs:[tls_array]") == row("fs:[0x2c]"),
           row("[__tls_other]") == row("[tls_index]")), (True, True, False))


derive17_tls_tests()


def symkeys_helper_spelling_tests():
    """levers' `source:` line for an edit inside an inline helper says how many locals it has and needs."""
    if ARCH in ("ppc", "x64"):
        skip("symkeys levers: locals a helper has and needs", "an x86 case")
        return
    x, out = os.path.join(tempfile.mkdtemp(), "k.json"), []
    sk = lambda *a, **e: subprocess.run([sys.executable, os.path.join(HERE, "tools", "symkeys.py")] + list(a), capture_output=True, text=True,
                                        cwd=HERE, env=dict(os.environ, **e)).stdout
    sk("export", os.path.join(HERE, "tests", "data", "symkeys.cpp"), "--func", "?kinl@@", "--out", x, "--", "/O2", "/TP")
    for k in re.findall(r"^K +(\d+) pass 2", sk("sites", "--from", x, "--func", "?kinl@@", "--pass", "2"), re.M):
        a = ["levers", "--from", x, "--func", "?kinl@@", "--site", "K%s:2nd>1st" % k, "--classes", "frame", "--max", "400", "--top", "30"]
        r = sk(*a)
        if "in total (parameters" in r:
            out = [bool(re.search(r"source: `dot` with \d+ initialised locals? more: it has 1 now, \d+ in total", r))]
            break
    check("symkeys levers: `dot` has 1 local and needs N in total", out, [True])
    # nothing reachable by frame / tmp / glob keys: a second search with hash, by itself; not when --classes is given
    two = []
    for k in re.findall(r"^K +(\d+) pass 2", sk("sites", "--from", x, "--func", "?kinl@@", "--pass", "2"), re.M):
        a = ["levers", "--from", x, "--func", "?kinl@@", "--site", "K%s:2nd>1st" % k, "--keep-rest", "--max", "2", "--top", "4"]
        r = sk(*a)
        if "once more with hash" in r:
            two = [r.count("edit sets satisfy"), "once more" in sk(*(a + ["--classes", "frame"]))]
            break
    check("symkeys levers: no answer, so once more with hash; an explicit --classes is kept to", two, [2, False])


symkeys_helper_spelling_tests()


def symkeys_member_tests():
    """symkeys.md 8.2: a call's result through a local instead of a member read back: fewer optimiser temporaries, one frame
    key more, the same code (Mount & Blade 0x4e7b30)."""
    if ARCH in ("ppc", "x64"):
        skip("symkeys: a member read back against a local", "measured on the x86 builds")
        return
    import coff
    d, src = tempfile.mkdtemp(), os.path.join(HERE, "tests", "data", "symkeys_member.cpp")
    for a in (["symkeys.py", "export", src, "--func", "", "--out", d + "/x.json", "--", "/O2"], ["msvc.py", "cl", "/nologo", "/c", "/O2", "/Gy", "/Fo" + d + "/x.obj", src]):
        subprocess.run([sys.executable, os.path.join(HERE, "tools", a[0])] + a[1:], capture_output=True, cwd=HERE)
    ob = coff.Object(d + "/x.obj")
    code = {n.split("@")[0][1:]: bytes(ob.sections[s]["data"][o:o + z]) for n, s, o, z in ob.functions}
    fs = {f["name"].split("@")[0][1:]: f["syms"] for f in json.load(open(d + "/x.json"))}
    n = lambda f, c, ph=None: sum(y["cls"] == c and (ph is None or y["phase"] == ph) for y in fs[f])
    check("symkeys 8.2: a member read back against a local: hash temporaries fewer, one frame key more, the same code",
          [(n(b, "hash", "opt") < n(a, "hash", "opt"), n(b, "frame") - n(a, "frame"), code[a] == code[b])
           for a, b in (("member", "local"), ("twice", "twiceloc"))], [(True, 1, True)] * 2)


symkeys_member_tests()


def altspots_trim_tests():
    """Offline: where a template's `{{a<|>b}}` ends when more `}` follow (tools/altspots.py), and what cheapunit's trim may
    not remove (a namespace's closing brace, a function reached through a macro or from code that stays, #if branches)."""
    import altspots, cheapunit
    alts = lambda t: [altspots.sub(lambda m: m.group(1).split("<|>")[k], t) for k in (0, 1)]
    check("altspots: a brace after `}}` goes to the enclosing block or to the last alternative, whichever balances",
          (alts("f() { {{a;<|>b;}}}"), alts("f() { {{a;<|>b;}}};"), alts("{{a;<|>{ b; }}}"), alts("f() { {{a;<|>{ b; }}}}"),
           alts("{{if (x) {<|>{}} y; }")),
          (["f() { a;}", "f() { b;}"], ["f() { a;};", "f() { b;};"], ["a;", "{ b; }"], ["f() { a;}", "f() { { b; }}"],
           ["if (x) { y; }", "{ y; }"]))
    src = """int g(int);
namespace n { int decl(int);
}

int first(int a) { return a; }
#define VIA(x) by_macro(x)
int by_macro(int a) { return g(a); }
#ifdef A
int split(int a) {
#else
int split(int a, int b) {
#endif
    return a; }
int unused1(int a) { return a; }
int from_ns(int a) { return a; }
namespace n { inline int stays(int a) { return from_ns(a); } }
int unused2(int a) { return a; }
int init(int a) { return a; }
int table = init(3);
int target(int a) { return VIA(a); }
"""
    st = "int far_one(int a) { return a; }\nstatic int hidden(int a) { return a; }\nstatic int mid(int a) { return hidden(a); }\nint user(int a) { return mid(a); }\nint spare(int a) { return a; }\n"
    p0, p1 = st.index("static int hidden"), st.index("static int mid")
    check("cheapunit trim: a static target keeps a caller, up to one that is not static (cl drops it otherwise)",
          [re.search(r"int (\w+)\(", st[a:b]).group(1) for a, b in cheapunit.trim_plan(st, p0, p1)], ["far_one", "spare"])
    lo = src.index("int target")
    cut = [src[a:b] for a, b in cheapunit.trim_plan(src, lo, len(src))]
    names = [n for n in ("first", "by_macro", "unused1", "from_ns", "unused2", "init") if any("int %s(" % n in c for c in cut)]
    check("cheapunit trim: cuts what nothing reaches; keeps a macro's callee, what a namespace's code or an initialiser "
          "names, and every namespace brace", (names, any("namespace" in c or c.lstrip().startswith("}") for c in cut)),
          (["first", "unused1", "unused2"], False))


altspots_trim_tests()


def cheapunit_tests():
    """tools/cheapunit.py: rwsweep / converge compile each variant through a cheaper unit (a precompiled header of
    the unchanged text before the target, the definitions the target does not reach removed), only after the cheap
    unit reproduced the full unit's bytes for the unmodified target; a body the unit does not define (a template
    member instantiated from a header: Mount & Blade 0x4d92c0, hash_map::operator[]) is reported up front.
    tests/data/cheapunit: target() calls helper(); unrelated(), after_unused() and uses_box() are not reached."""
    import cheapunit, rwsweep, types, converge, incsnap
    nd = incsnap.new_dest("t_inc_")
    check("incsnap: snapshots go under work/incsnap, not $TMPDIR (65k entries there: 133 s against 5 s per compile)",
          (os.path.dirname(nd) == incsnap.SNAPDIR, os.path.isdir(nd)), (True, True))
    os.rmdir(nd)
    tu = os.path.join(HERE, "tests", "data", "cheapunit", "unit.cpp")
    text = open(tu).read()
    fn = rwsweep.body_of(text, "target")
    lo = max(p for p in cheapunit.file_scope_points(text) if p <= fn[4])
    us = {u.kind: u for u in cheapunit.candidates(text, "", lo, fn[3], fn[4])}
    names = lambda u: sorted(re.search(r"(\w+)\s*\(", text[s:e]).group(1) for s, e in u.cut)
    check("cheapunit: candidates pch+trim, pch, trim; trim drops the unreached definitions, keeps helper()",
          (sorted(us), names(us["trim"]), "helper" in us["trim"].make(text)),
          (["pch", "pch+trim", "trim"], ["after_unused", "unrelated", "uses_box"], True))
    v = text.replace("int z = helper(x) + y;", "int z; z = helper(x) + y;")
    pu = us["pch"]
    check("cheapunit: a variant inside the span keeps its edit; `#pragma hdrstop` just before the target; an edit "
          "outside the span gives no cheap unit",
          ("int z; z = helper(x) + y;" in pu.make(v), pu.make(v).index("#pragma hdrstop") < pu.make(v).index("int target"),
           pu.make(text.replace("k * 7", "k * 8"))), (True, True, None))

    # the baseline check: a cheap unit is used only when it reproduces the full unit's bytes (stub compiles)
    def run(code, secs):
        return types.SimpleNamespace(code=code, keys=[c[2] for c in code], secs=secs, gap=lambda *x: None)
    full = run([(0, "8b44", "mov"), (4, "c3", "ret")], 10.0)
    outs = {"unit_pch_trim": run([(0, "8b44", "mov"), (4, "c2", "ret")], 1.0),     # cheaper, but other bytes
            "unit_pch": run(list(full.code), 2.0), "unit_trim": run(list(full.code), 9.0)}
    a = types.SimpleNamespace(cheap="auto", jobs=1, k=2)
    variants = [("split", "x", [(fn[2] + 3, fn[2] + 4, " ")])] * 5
    U = [None]
    saved = rwsweep.build_pch
    rwsweep.build_pch = lambda u, d, cl: setattr(u, "pch", os.path.join(d, "unit.pch"))
    try:
        import io, contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rwsweep.pick_unit(a, text, fn, variants, full, None, None, None,
                              lambda tag, t, keep=False, unit=False: outs[tag], [], tempfile.mkdtemp(), U)
        o = buf.getvalue()
        U2 = [None]
        outs["unit_pch"] = run(list(full.code), 9.5)          # same bytes, not clearly faster than the full unit
        with contextlib.redirect_stdout(io.StringIO()):
            rwsweep.pick_unit(a, text, fn, variants, full, None, None, None,
                              lambda tag, t, keep=False, unit=False: outs[tag], [], tempfile.mkdtemp(), U2)
    finally:
        rwsweep.build_pch = saved
    check("cheapunit: the baseline check refuses a unit whose bytes differ, takes the fastest that reproduces them, "
          "and keeps the full unit when none is clearly faster",
          (U[0] and U[0].kind, bool(re.search(r"unit trial: pch\+trim DIFFERENT code .* first change at 4", o)), U2[0]),
          ("pch", True, None))

    # template member: reported without a compile, by rwsweep and by converge
    sym = "?get@?$Box@H@@QBEHXZ"
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "rwsweep.py"), tu, "--func", sym, "--families",
                        "alias", "--", "/TP"], capture_output=True, text=True, cwd=HERE)
    why = converge.not_rewritable(dict(src=tu, sym=sym, flags="/O2 /TP"))
    check("cheapunit: a template member from a header: `not rewritable here: body in tmpl.h`, before any compile",
          (bool(re.search(r"not rewritable here: body in \S*tests/data/cheapunit/tmpl\.h \(template class Box",
                          r.stdout + r.stderr)), "include snapshot" in r.stdout, why and why.startswith(
                              "not rewritable here: body in ") and why.split()[5].endswith("tmpl.h")),
          (True, False, True))
    # a real compile: the cheap units reproduce the full unit's bytes and every variant compiles through the chosen one
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "rwsweep.py"), tu, "--func", "target",
                        "--families", "split,swap", "--jobs", "2", "--verify", "0", "--cheap", "pch+trim", "--", "/TP"],
                       capture_output=True, text=True, cwd=HERE)
    o = r.stdout + r.stderr
    if VERBOSE:
        print(o[-3000:])
    m = re.search(r"^(\d+) measured, (\d+) failed to compile", o, re.M)
    check("cheapunit: rwsweep --cheap pch+trim: the precompiled header builds, the baseline is reproduced, every variant "
          "compiles", (bool(re.search(r"^unit: pch\+trim .*reproduces the full unit's \d+ instructions", o, re.M)),
                       m and int(m.group(1)) >= 4, m and m.group(2)), (True, True, "0"))
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "rwsweep.py"), tu, "--func", "target",
                        "--families", "split,swap", "--jobs", "1", "--verify", "0", "--cheap", "full", "--budget", "0.01",
                        "--", "/TP"], capture_output=True, text=True, cwd=HERE)
    o = r.stdout + r.stderr
    check("rwsweep --budget: past the deadline no variant starts; the cut-off is reported with how far it got",
          (bool(re.search(r"^CUT OFF: the deadline passed after 0 of \d+ variants", o, re.M)),
           bool(re.search(r"^0 measured, 0 failed to compile", o, re.M))), (True, True))


cheapunit_tests()


def cheapunit_more_tests():
    """cheapunit 2026-12-01 (Mount & Blade papercuts): the pch falls back when the text before the target does not
    compile alone (0x4e6a70: vector<ArrSet>::size instantiated at the head's end, ArrSet completed after the target),
    #line keeps the full unit's line numbers (and the source's name), unit_for() takes a plain source span, and
    rwsweep --stage keeps each converge stage's vNNNN apart (mb4a: v0266 in the log was another stage's on disk)."""
    import cheapunit, rwsweep, converge, msvc, types, io, contextlib
    D = os.path.join(HERE, "tests", "data", "cheapunit")
    tu = os.path.join(D, "unit.cpp")
    text = open(tu).read()

    # #line: every line of a cheap unit carries its full-unit number (base and a variant that adds lines)
    def numbered_ok(unit_text, full_text):
        full, n, bad = full_text.split("\n"), 1, []
        for ln in unit_text.split("\n"):
            m = re.match(r"#line (\d+)", ln)
            if m:
                n = int(m.group(1))
                continue
            if ln.strip() and ln != "#pragma hdrstop" and (n > len(full) or ln not in full[n - 1]):
                bad.append(n)
            n += 1
        return bad
    us = cheapunit.unit_for(text, "target", path=tu)
    v = text.replace("int z = helper(x) + y;", "int z;\n\n    z = helper(x) + y;")
    check("cheapunit #line: unit_for(text, name, path) gives pch+trim, pch, trim; each line keeps its number (base, and "
          "a variant with 2 more lines); the first line names the source; cl_extra() is /I<its directory>",
          ([u.kind for u in us], [numbered_ok(u.make(t), t) for u in us for t in (text, v)],
           us[0].make(text).split("\n")[0], us[0].cl_extra()),
          (["pch+trim", "pch", "trim"], [[]] * 6, '#line 1 "%s"' % tu.replace("\\", "/"), ["/I" + D]))
    lo = text.index("int target")
    check("cheapunit unit_for: a span, a position before the definition (a `// @ 0x..` marker) and the name give the "
          "same unit", len({cheapunit.unit_for(text, w, path=tu)[1].make(text) for w in
                            ("target", lo - 1, cheapunit.span_of(text, "target"))}), 1)

    # __LINE__ in the code: the cheap unit reproduces the full unit's bytes with #line, not without (plain cl)
    ln_src = os.path.join(D, "lineno.cpp")
    lt = open(ln_src).read()
    d = tempfile.mkdtemp(prefix="cu_line_")

    def cbytes(name, src_text, extra=()):
        p = os.path.join(d, name + ".cpp")
        open(p, "w").write(src_text)
        rc, out = msvc.run("cl", ["/nologo", "/c", "/O2", "/TP", "/FAsc", "/Fa" + os.path.join(d, name + ".asm"),
                                  "/Fo" + os.path.join(d, name + ".obj")] + list(extra) + [p], capture=True)
        return cheapunit.code_bytes(os.path.join(d, name + ".asm"), "?target@@YAHH@Z") if rc == 0 else out[-300:]
    full = cbytes("full", lt)
    tl = cheapunit.unit_for(lt, "target", path=ln_src, kinds=("trim",))[0]
    t0 = cheapunit.unit_for(lt, "target", lines=False, kinds=("trim",))[0]
    check("cheapunit #line: target() returns __LINE__ after a removed definition: the trim unit is the full unit's "
          "bytes with #line (the source named, /FAsc compiles), other bytes without",
          (cbytes("trim_line", tl.make(lt)) == full, cbytes("trim_noline", t0.make(lt)) == full, bool(full)),
          (True, False, True))

    # the pch fallback without a compile: the order of the attempts, what is kept, the failure when none builds
    late = os.path.join(D, "pchlate.cpp")
    lt2 = open(late).read()
    u = cheapunit.unit_for(lt2, "target", kinds=("pch",))[0]
    seen = []

    def fake(u, source):
        seen.append((u.pch_at, "#pragma hdrstop" in source and "struct Late {" in source))
        if "struct Late {" not in source:
            raise RuntimeError("pch.cpp(13) : error C2027: use of undefined type 'Late'")
    p0 = u.pch_at
    cheapunit.build_pch(u, fake)
    att = cheapunit.pch_attempts(cheapunit.unit_for(lt2, "target", kinds=("pch",))[0])
    u2 = cheapunit.unit_for(lt2, "target", kinds=("pch",))[0]
    try:
        cheapunit.build_pch(u2, lambda u, s: (_ for _ in ()).throw(RuntimeError("error C1076: limit")), tries=3)
        err = None
    except RuntimeError as e:
        err = str(e)
    check("cheapunit build_pch: the head alone fails, /Yc over the whole unit at the same point builds (reported); "
          "the attempts go back over earlier points; when none builds: every reason, pch_at restored",
          (seen, u.pch_at == p0, u.pch_whole, [f[2] for f in u.pch_failed], "C2027" in u.describe(),
           [w for _p, w in att[:2]], all(a[0] < p0 for a in att[2:]), len(att) <= cheapunit.PCH_TRIES,
           err and err.count("error C1076"), u2.pch_at == p0),
          ([(p0, False), (p0, True)], True, True, ["head"], True, [False, True], True, True, 3, True))

    # a real compile: rwsweep --cheap pch on pchlate.cpp: the head fails, the whole-unit pch reproduces the bytes;
    # --stage puts the variants (and variants.jsonl: family, rewrite, line per id) under <dir>/<stage>
    def rw(stage, *extra):
        r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "rwsweep.py"), late, "--func", "target",
                            "--families", "split,swap", "--jobs", "2", "--verify", "0", "--stage", stage] + list(extra) +
                           ["--", "/TP"], capture_output=True, text=True, cwd=HERE)
        if VERBOSE:
            print(r.stdout[-3000:], r.stderr[-1500:])
        return r.stdout + r.stderr
    o = rw("s1", "--cheap", "pch")
    m = re.search(r"^(\d+) measured, (\d+) failed to compile", o, re.M)
    vd = re.search(r"^variants: (\S+)/v<id>/v<id>\.cpp", o, re.M)
    vj = [json.loads(l) for l in open(os.path.join(vd.group(1), "variants.jsonl"))] if vd else []
    check("cheapunit: rwsweep --cheap pch on a head that does not compile alone: `pch at line 19 (head) did not build`, "
          "the unit is the whole-unit pch and reproduces the full unit's bytes; every variant compiles",
          (bool(re.search(r"^unit trial: pch +pch at line 19 \(head\) did not build: pch\.cpp\(13\) : error C20(27|36)", o, re.M)),
           # (13.00.9044 compiles this file to other code through a pch, 30 instructions against 25: rwsweep must say so
           # and keep the full unit)
           bool(re.search(r"^unit trial: pch +DIFFERENT code .*\nunit: full", o, re.M)) if BUILD == "13.00.9044" else
           # (15.00 compiles the bodies before the stop even in the whole unit, so that fails too: an earlier point, line 15)
           bool(re.search(r"^unit: pch \(pch of \d+ of \d+ bytes, to line " +
                          (r"15, 3 pch attempts before failed: line 19 head: .*; line 19 whole unit: .*; line 17 head: "
                           if BUILD.startswith("15.00") else
                           r"19, /Yc over the whole unit, 1 pch attempt before failed: line 19 head: ") +
                          r".*reproduces the full unit's \d+ instructions", o, re.M)),
           m and int(m.group(1)) >= 2, m and m.group(2)),
          (True, True, True, "0"))
    o2 = rw("s2", "--cheap", "full", "--budget", "1")
    vd2 = re.search(r"^variants: (\S+)/v<id>/v<id>\.cpp", o2, re.M)
    check("rwsweep --stage: stage directories side by side under the unit's (s1 kept when s2 runs); variants.jsonl "
          "names each id's family, rewrite and source line",
          (vd and os.path.basename(vd.group(1)), vd2 and os.path.dirname(vd2.group(1)) == os.path.dirname(vd.group(1)),
           vd and os.path.isdir(os.path.join(vd.group(1), "v0000")),
           bool(vj) and vj[0]["id"] == "v0000" and vj[0]["family"] in ("split", "swap") and vj[0]["rewrite"] and
           22 <= vj[0]["line"] <= 26), ("s1", True, True, True))

    # converge: rwsweep --stage per stage; a .verify line and the result name the stage, the file and the rewrite
    seen_argv = []
    vdir = os.path.join(tempfile.mkdtemp(prefix="cv_stage_"), "unit@b", "s2")
    os.makedirs(os.path.join(vdir, "v0003"))
    open(os.path.join(vdir, "v0003", "v0003.cpp"), "w").write(text)
    open(os.path.join(vdir, "variants.jsonl"), "w").write(json.dumps(dict(id="v0003", family="swap",
                                                                         rewrite="swap 2 at body line 4", line=19)) + "\n")
    log = ("   id   family shape regs rdiff bdiff regdiff  rewrite\n"
           "  v0003 swap       0    1     0      0     0  swap 2 at body line 4\n"
           "ci: v0003        MATCH    bdiff 0 osz 40 of 40: %s\nvariants: %s/v<id>/v<id>.cpp\n" % (
               os.path.join(vdir, "v0003", "v0003.cpp"), vdir))
    saved = converge.run_streaming
    converge.run_streaming = lambda argv, *x: (seen_argv.append(argv), (log, False))[1]
    try:
        lg, table, cis, vd3, base, improved = converge.sweep(
            types.SimpleNamespace(jobs=1), dict(src=tu, sym="target", flags="/TP", va="00401000", c2="14.00"), HERE,
            "x.s", "swap", 60, stage="s2")
    finally:
        converge.run_streaming = saved
    od = tempfile.mkdtemp(prefix="cv_out_")
    hit = converge.verify(dict(va="00401000", src=tu), od, table, cis, 2, vd3)
    vline = open(os.path.join(od, "00401000.verify")).read()
    check("converge: each stage runs rwsweep --stage s<k>; the match is named by stage, id, family, rewrite, line and "
          "file; the .verify line says the stage and the rewrite",
          (seen_argv[0][seen_argv[0].index("--stage") + 1], vd3 == vdir, hit and (hit["stage"], hit["variant"],
           hit["family"], hit["line"], hit["path"]), vline.startswith("stage 2 v0003 MATCH") and "swap 2 at body line 4"
           in vline),
          ("s2", True, (2, "v0003", "swap", 19, os.path.join(vdir, "v0003", "v0003.cpp")), True))


cheapunit_more_tests()


def civerify_tests():
    """converge / rwsweep --ci: a variant at bdiff 0 is scored under the CI rule with the row's own compiler build.
    2026-12-01, Mount & Blade 0x43f6d0 (cl 13.10.3052): rwsweep printed 7 variants at bdiff 0 and converge scored them
    DIFF bdiff 268, 646 bytes of 658, because converge compiled them in its own process with cl 14.00 (msvc.py picks
    its toolchain at import). Here the "original" is tests/data/civerify/unit.cpp's scan() by 13.10.3052 in a DLL:
    64 bytes, where 14.00 makes 68. Also: the cheap unit's baseline check compares relocated offsets; a stage without a
    variant compiles nothing and does not stop the row; gen_cflow survives a statement without `;` (M&B 0x513b40)."""
    import types, io, contextlib, rwsweep, converge, lbench, msvc, w8_score
    import corpus as corpusmod
    # the cheap unit's baseline check: same bytes but other relocated offsets is another unit (no compile)
    src_cu = os.path.join(HERE, "tests", "data", "cheapunit", "unit.cpp")
    text = open(src_cu).read()
    fn = rwsweep.body_of(text, "target")
    mk = lambda rel, secs: types.SimpleNamespace(code=[(0, "e800000000", "call")], keys=["call"], relocs=rel, secs=secs,
                                                 gap=lambda *x: None)
    full = mk([1, 2, 3, 4], 10.0)
    outs = {"unit_pch_trim": mk([], 1.0), "unit_pch": mk([1, 2, 3, 4], 2.0), "unit_trim": mk([1, 2, 3, 4], 9.0)}
    U, buf, saved = [None], io.StringIO(), rwsweep.build_pch
    rwsweep.build_pch = lambda u, d, cl: setattr(u, "pch", os.path.join(d, "unit.pch"))
    try:
        with contextlib.redirect_stdout(buf):
            rwsweep.pick_unit(types.SimpleNamespace(cheap="auto", jobs=1, k=2), text, fn,
                              [("split", "x", [(fn[2] + 3, fn[2] + 4, " ")])] * 5, full, None, None, None,
                              lambda tag, t, keep=False, unit=False: outs[tag], [], tempfile.mkdtemp(), U)
    finally:
        rwsweep.build_pch = saved
    check("civerify: the cheap unit's baseline check refuses a unit with the same bytes but other relocated offsets",
          (U[0] and U[0].kind, "unit trial: pch+trim DIFFERENT relocations" in buf.getvalue()), ("pch", True))
    t2 = "void g();\nvoid f(int a)\n{\n    if (a) g();\n    lbl: { }\n}\n"
    B = rwsweep.Body(t2, rwsweep.body_of(t2, "f"), None)
    check("civerify: cflow's `statement after if` skips a statement without `;` (M&B 0x513b40 died: IndexError)",
          len(list(rwsweep.gen_cflow(B))) >= 1, True)

    tc = os.path.join(HERE, "work", "toolchain")
    if _c2b.name() != _c2b.DEFAULT or not all(os.path.isdir(os.path.join(tc, "c2-13.10.3052" + s)) for s in ("", "-trace")):
        print("  skip civerify compiles: needs the default build and the 13.10.3052 toolchains")
        return
    src = os.path.join(HERE, "tests", "data", "civerify", "unit.cpp")
    sym, flags = "?scan@@YAHPBHHH@Z", "/O2 /MT /Gy /TP"
    d = tempfile.mkdtemp(prefix="civ_")
    # the process's toolchain is 14.00: a 13.10.3052 row, or C2_BUILD changed since the import, is refused
    try:
        lbench.ci_verify(src, flags, dict(va="00000000", c2="13.10.3052"), None, sym=sym)
        refused = False
    except RuntimeError as e:
        refused = "needs 13.10.3052" in str(e)
    old = os.environ.get("C2_BUILD")
    os.environ["C2_BUILD"] = "3052"
    try:
        w8_score.compile_one((src, flags, "civ_refused"))
        refused2 = False
    except RuntimeError:
        refused2 = True
    finally:
        os.environ.pop("C2_BUILD") if old is None else os.environ.__setitem__("C2_BUILD", old)
    check("civerify: a row of another build, or C2_BUILD set after msvc's import, is refused before any compile",
          (refused, refused2), (True, True))
    # the original: the unit by 13.10.3052 (a child process), linked into a DLL (a .reloc table, as corpus.Image reads)
    code = ("import sys; sys.path.insert(0, %r); import w8_score; o, l = w8_score.compile_one((%r, %r, 'civ_orig')); "
            "print(o or 'FAIL ' + l[-300:].replace(chr(10), ' '))" % (os.path.join(HERE, "tools"), src, flags))
    p = subprocess.run([sys.executable, "-c", code], env=dict(os.environ, C2_BUILD="3052"), capture_output=True, text=True)
    obj = (p.stdout.strip().splitlines() or ["FAIL " + p.stderr[-300:]])[-1]
    dll = os.path.join(d, "civ.dll")
    rc, lout = msvc.run("link", ["/nologo", "/DLL", "/NOENTRY", "/NODEFAULTLIB", "/INCREMENTAL:NO", "/EXPORT:" + sym,
                                 "/OUT:" + dll, obj], capture=True)
    if obj.startswith("FAIL") or rc or not os.path.exists(dll):
        check("civerify: the 13.10.3052 image builds", (obj[:300], rc, lout[-300:]), "built")
        return
    import pefile
    pe = pefile.PE(dll)
    va = pe.OPTIONAL_HEADER.ImageBase + pe.DIRECTORY_ENTRY_EXPORT.symbols[0].address
    size = len(bytes(lbench.obj_function(obj, sym)[0]).rstrip(b"\xcc"))
    img = corpusmod.Image(dll)
    cp = os.path.join(d, "civ.jsonl")
    with open(cp, "w") as f:
        f.write(json.dumps(dict(corpus="civerify", image=dll, arch="x86", c2="13.10.3052", flags=flags)) + "\n")
        f.write(json.dumps(dict(va="%08x" % va, size=size, status="nonmatching", src=src, sym=sym,
                                mask=corpusmod.pack(img.mask(va, size)), fixups=img.fixups(va, size))) + "\n")
    corp = corpusmod.Corpus(cp)
    x = dict(va="%08x" % va, size=size, cls="schedule", sym=sym, src=src, flags=flags, c2="13.10.3052")
    a = types.SimpleNamespace(families="cmp", jobs=2, timeout=900, cheap="full", all_stages=False)
    with contextlib.redirect_stdout(io.StringIO()):
        res = converge.run_one(a, corp, x, d)
    vf = os.path.join(d, x["va"] + ".verify")
    ver = open(vf).read() if os.path.exists(vf) else ""
    log = open(os.path.join(d, x["va"] + ".log")).read()
    if VERBOSE:
        print(log[-3000:], ver)
    check("civerify: converge verifies a 13.10.3052 row with 13.10.3052 (rwsweep --ci): MATCH at 64 bytes (14.00: 68)",
          (size, res.get("status"), bool(re.search(r"^stage 1 v\d+ MATCH bdiff 0 osz 64 of 64 \| cmp line \d+: ", ver,
                                                   re.M)),
           "bdiff 0 against the listing" in log, "MATCH candidate" in log), (64, "MATCH", True, True, False))
    a.families = "guard"                        # no `delete` in scan(): no variant, nothing compiled
    with contextlib.redirect_stdout(io.StringIO()):
        res = converge.run_one(a, corp, x, d)
    log = open(os.path.join(d, x["va"] + ".log")).read()
    check("civerify: a stage without a variant compiles nothing and is not `no improvement`",
          (res.get("status"), res.get("stop"), "baseline:" in log), ("NONE", "no variant in any stage", False))


civerify_tests()


def converge_share_tests():
    """converge papercuts from Mount & Blade 0x4556d0 (Agent::update_controls, 8 KB, class structure; 2026-12-02):
    the default --classes selected 0 rows without a word; stage 1 (alias) measured 424 of 951 variants in the whole
    2 h and no later family ran; the measured table was lost when the run was killed after its cut-off; the unit
    trials (why pch, not pch+trim) were not in the summary. No compile: rwsweep is stubbed."""
    import types, io, contextlib, rwsweep, converge
    import corpus as corpusmod
    # rwsweep's spread order: families take turns, sites spread over the body, every id once
    vs = [("alias", "a%d" % i, [(i * 10, i * 10, "x")]) for i in range(8)] + \
         [("alias", "a%db" % i, [(i * 10 + 1, i * 10 + 1, "x")]) for i in range(8)] + \
         [("swap", "s%d" % i, [(i * 10, i * 10, "x")]) for i in range(4)]
    text = "".join("line %04d\n" % i for i in range(100))         # 10 characters a line: offset 10 * i is line i
    o = rwsweep.spread_order(vs, text)
    check("rwsweep spread_order: a permutation; families alternate; alias's first 4 sites are lines 0, 4, 2, 6 of 0-7 "
          "(van der Corput), one variant per site before the second at any",
          (sorted(o) == list(range(len(vs))), [vs[i][0] for i in o[:4]], [vs[i][1] for i in o if vs[i][0] == "alias"][:8],
           [vs[i][1] for i in o if vs[i][0] == "swap"]),
          (True, ["alias", "swap", "alias", "swap"], ["a0", "a4", "a2", "a6", "a1", "a5", "a3", "a7"],
           ["s0", "s2", "s1", "s3"]))

    # the pick_unit lines: a refused unit's time and first difference (both instructions); why the others were not taken
    src_cu = os.path.join(HERE, "tests", "data", "cheapunit", "unit.cpp")
    t = open(src_cu).read()
    fn = rwsweep.body_of(t, "target")
    run = lambda code, secs: types.SimpleNamespace(code=code, keys=[c[2] for c in code], secs=secs, gap=lambda *x: None)
    full = run([(0, "8b44", "mov"), (4, "c3", "ret")], 10.0)
    outs = {"unit_pch_trim": run([(0, "8b44", "mov"), (4, "c2", "ret")], 1.0), "unit_pch": run(list(full.code), 2.0),
            "unit_trim": run(list(full.code), 9.0)}
    U, buf, saved = [None], io.StringIO(), rwsweep.build_pch
    rwsweep.build_pch = lambda u, d, cl: setattr(u, "pch", os.path.join(d, "unit.pch"))
    try:
        with contextlib.redirect_stdout(buf):
            rwsweep.pick_unit(types.SimpleNamespace(cheap="auto", jobs=1, k=2), t, fn,
                              [("split", "x", [(fn[2] + 3, fn[2] + 4, " ")])] * 5, full, None, None, None,
                              lambda tag, tx, keep=False, unit=False: outs[tag], [], tempfile.mkdtemp(), U)
    finally:
        rwsweep.build_pch = saved
    o = buf.getvalue()
    tr = converge.unit_trials(o)
    check("rwsweep pick_unit: a refused unit says its first difference (ours against the full unit's) and its time; "
          "the unit line says why the others were not taken; converge reads every trial",
          ("first change at 4: ret c2 against ret c3; 1.0 s per compile)" in o,
           bool(re.search(r"^unit: pch .*; not taken: (pch\+trim refused: DIFFERENT code, trim slower, 9\.0 s|"
                          r"trim slower, 9\.0 s, pch\+trim refused: DIFFERENT code)$", o, re.M)),
           sorted((x["kind"], x["ok"], x["secs"]) for x in tr)),
          (True, True, [("pch", True, 2.0), ("pch+trim", False, 1.0), ("trim", True, 9.0)]))

    # stage shares: even splits the time left over the stages left; none gives stage 1 everything
    A = lambda share, timeout=7200: types.SimpleNamespace(stage_share=share, timeout=timeout)
    check("converge stage_budget: even = time left / stages left (unused time passes on); none = all of it",
          (converge.stage_budget(A("even"), 0, 3), converge.stage_budget(A("even"), 1000, 2),
           converge.stage_budget(A("even"), 5000, 1), converge.stage_budget(A("none"), 0, 3)),
          (2400.0, 3100.0, 2200.0, 7200))

    # run_one with rwsweep stubbed: stage 1 cut at its share hands on to stages 2 and 3, each with the time left
    def stage_log(k, fams, cut):
        return ("1 variables, 3 statements, 951 variants (%s 951)\n"
                "baseline: 2090 instructions, rdiff 6, bdiff 13, regdiff 26\n" % fams.split(",")[0] +
                ("unit trial: pch+trim same bytes, 24.6 s per compile\nunit trial: pch      same bytes, 21.7 s per "
                 "compile\nunit trial: trim     DIFFERENT code (2090 instructions against 2090; first change at 1a: "
                 "mov 8b45 against mov 8b4d; 42.0 s per compile)\n" if k == 1 else
                 "unit trial: pch      same bytes, 21.5 s per compile\n") +
                "unit: pch (pch of 1 of 2 bytes): reproduces the full unit's 2090 instructions byte for byte, 21.7 s "
                "per compile against 43.8 s for the full unit\n"
                "estimate: 951 variants x 21.7 s / 3 jobs = ~6877 s\n" +
                ("CUT OFF: the deadline passed after 300 of 951 variants (2300 s measuring, 2400 s in all); 651 not "
                 "measured (measured in spread order: a sample over the families and the body; skipped: %s 651)\n"
                 % fams.split(",")[0] if cut else "") +
                "300 measured, 0 failed to compile, 299 changed nothing\n   id   family shape regs rdiff bdiff regdiff  "
                "rewrite\n  v0007 %s       0    1     6     12     25  r%d\nvariants: /nowhere/s%d/v<id>/v<id>.cpp\n"
                % (fams.split(",")[0], k, k))
    calls, clock = [], [0.0]

    def fake_sweep(a, x, root, lst, fams, budget, unit="auto", ci=None, stage=None):
        calls.append((stage, round(budget), unit))
        clock[0] += budget if stage != "s3" else 10
        lg = stage_log(int(stage[1:]), fams, stage != "s3")
        tb = {"v0007": dict(family=fams.split(",")[0], rdiff=6, bdiff=12, rewrite="r")}
        return lg, tb, {}, os.path.join(vroot, stage), (6, 13), False
    vroot = tempfile.mkdtemp(prefix="cv_vroot_")
    saved = (converge.sweep, converge.not_rewritable, converge.write_listing, converge.time.time)
    converge.sweep, converge.not_rewritable = fake_sweep, lambda x: None
    converge.write_listing = lambda img, row, path: None
    converge.time.time = lambda: clock[0]
    x = dict(va="004556d0", size=8252, cls="structure", sym="?update_controls@Agent@@QAEXM@Z", src=src_cu, flags="/TP",
             c2="13.10.3052")
    corp = types.SimpleNamespace(rows=[dict(x)], image=lambda: None, path="mb.jsonl")
    od = tempfile.mkdtemp(prefix="cv_share_")
    try:
        a = types.SimpleNamespace(families=None, jobs=3, timeout=7200, cheap="auto", all_stages=False,
                                  stage_share="even")
        res = converge.run_one(a, corp, x, od)
        calls_even = list(calls)
        del calls[:]
        clock[0] = 0.0
        a.stage_share = "none"
        res_none = converge.run_one(a, corp, x, od)
    finally:
        converge.sweep, converge.not_rewritable, converge.write_listing, converge.time.time = saved
    check("converge --stage-share even: stage 1 (2400 s of 7200) is cut and the next stages run on the time left "
          "(2400, 2400), the cheap unit passed on; results.jsonl has budgets, cuts with skipped per family, unit "
          "trials (trim's first difference); --stage-share none: stage 1 takes 7200 s and its cut ends the row",
          (calls_even, res["budgets"], [(c["stage"], c["measured"], c["of"], c["skipped"]) for c in res["cuts"]],
           res["stages"], [(u["stage"], u["kind"], u["ok"]) for u in res["unit_trials"]],
           "first change at 1a: mov 8b45 against mov 8b4d" in res["unit_trials"][2]["result"],
           res["unit"], res["best"]["stage"], calls[:], res_none["stages"], res_none["stop"]),
          ([("s1", 2400, "auto"), ("s2", 2400, "pch"), ("s3", 2400, "pch")], [2400, 2400, 2400],
           [(1, 300, 951, {"alias": 651}), (2, 300, 951, {"split": 651})], 3,
           [(1, "pch+trim", True), (1, "pch", True), (1, "trim", False), (2, "pch", True), (3, "pch", True)], True,
           "pch", 1, [("s1", 7200, "auto")], 1, "cut off: stage 1: 300 of 951 variants measured"))

    # cmd_run: 0 rows of the chosen classes are counted per class (and how to include them); --from defaults to the
    # newest src run with DIFF rows, refused when two are equally new
    d = tempfile.mkdtemp(prefix="cv_from_")
    cp = os.path.join(d, "corpus", "cvt.jsonl")
    os.makedirs(os.path.dirname(cp))
    with open(cp, "w") as f:
        f.write(json.dumps(dict(corpus="cvt", image="none.exe", arch="x86", c2="13.10.3052", flags="/O2")) + "\n")
        f.write(json.dumps(dict(va="004556d0", size=8252, status="nonmatching")) + "\n")

    def lrun(tag, when, rows):
        p = os.path.join(d, "lbench", "cvt", tag)
        os.makedirs(p)
        json.dump(dict(task="src", corpus="cvt", when=when), open(os.path.join(p, "summary.json"), "w"))
        open(os.path.join(p, "results.jsonl"), "w").write("".join(json.dumps(r) + "\n" for r in rows))
    row = dict(va="004556d0", size=8252, status="DIFF", cls="structure", sym="?update_controls@Agent@@QAEXM@Z")
    lrun("old", "2026-11-30 20:59", [row, dict(row, va="00401000", cls="structure")])
    lrun("matched", "2026-12-01 09:53", [dict(row, status="MATCH")])
    saved = (converge.LBENCH, converge.CORPORA)
    converge.LBENCH, converge.CORPORA = os.path.join(d, "lbench"), os.path.join(d, "corpus")
    args = lambda **kw: types.SimpleNamespace(**dict(dict(corpus=cp, from_=None, classes="schedule,copies", vas=None,
                                                          max_size=None, limit=None, tag="t"), **kw))

    def cmd(**kw):
        buf = io.StringIO()
        try:
            with contextlib.redirect_stdout(buf):
                converge.cmd_run(args(**kw))
            return buf.getvalue(), 0
        except SystemExit as e:
            return buf.getvalue() + (e.code if isinstance(e.code, str) else ""), e.code
    try:
        o1, rc1 = cmd(vas="0x4556d0")
        o2, rc2 = cmd()
        help_text = converge.where_help()
        lrun("new_a", "2026-12-02 10:00", [row])
        lrun("new_b", "2026-12-02 10:00", [row])
        o3, rc3 = cmd()
    finally:
        converge.LBENCH, converge.CORPORA = saved
    check("converge run: 0 rows of --classes: the left-out rows are counted per class and how to include them is said "
          "(exit 1, nothing run); --from defaults to the newest src run with DIFF rows (a run of matched rows is "
          "passed over) and says so; two equally new runs are refused; --help lists the corpus and its runs",
          (bool(re.search(r"^--from \S*old \(the newest lbench --task src run of cvt with --vas", o1, re.M)),
           "0 rows selected (class structure not in --classes schedule,copies: structure 1); --classes "
           "schedule,copies,structure includes them" in o1, rc1,
           "structure 2" in o2, rc2, "2 src runs of cvt are equally new" in o3, rc3 != 0,
           bool(re.search(r"^  cvt: matched 2026-12-01 1/0, old 2026-11-30 2/2$", help_text, re.M))),
          (True, True, 1, True, 1, True, True, True))


converge_share_tests()



def untraced_tests():
    """Temps with no Color pop and no RegAssign pick (Mount & Blade 0x529c30 t437, 0x43c9c0 t385/t386, 0x524420 t814),
    commutative two-address votes in regmap (0x524420 t728), and a closed stdout (rasim / c2trace | head)."""
    import tsweep
    d = tempfile.mkdtemp()
    # 1. cl 13.10's Riscify: `add eax, [m]` split into a load to a new temp, given its register by GetReg (riscify.c)
    rsnap = os.path.join(d, "r.json")
    out = tool("scratch", os.path.join(HERE, "tests", "data", "riscify.c"), "--func", "pick2", "--export", rsnap)
    rrows = re.findall(r"^\s+R\s+(\d+) blk \S+\s+\S+\s+(\S+)\s+(\S+)\s+busy \S+\s+made (t\d+)", out, re.M)
    rs = subprocess.run([rasim, "scratch", rsnap], capture_output=True, text=True).stdout
    m = re.search(r"riscify: (\d+) of (\d+) GetReg calls predicted \(register\); cursor right at (\d+) of", rs)
    unm = re.findall(r"^\s+\?\s+(t\d+)\s+\S+\s+\S+\s+.*\[(.+)\]$", out, re.M)
    if c2build.v13(BUILD):               # Riscify: 13.10 and VC7.0
        check("scratch: Riscify's GetReg call makes the load temp (edx), offset known; rasim replays every call",
              (len(rrows), rrows[0][1] if rrows else None, rrows[0][2] != "gone" if rrows else None,
               m and m.group(1) == m.group(2) == m.group(3)), (1, "edx", True, True))
        t = rrows[0][3] if rrows else "t0"
        w = subprocess.run([rasim, "scratch", rsnap, "want:%s=eax" % t], capture_output=True, text=True).stdout
        check("rasim scratch want: on a Riscify temp names the GetReg call and scans rdrop/rins", 
              ("made by Riscify (GetReg call R%s" % rrows[0][0] if rrows else "?") in w, True)
    else:
        check("scratch: no Riscify on this build; the temps without a pick are named with their phase",
              (len(rrows), m is None, bool(unm) and all(ph for _, ph in unm)), (0, True, True))
    if unm:
        w = subprocess.run([rasim, "scratch", rsnap, "want:%s=edi" % unm[0][0]], capture_output=True, text=True).stdout
        check("rasim scratch want: on a temp no modelled phase assigned says which phase did", "rasim does not model that phase" in w, True)
    # 2. a pick whose IL name at pick time is not its final-code name (0x524420 t814 was pick 25 as t728)
    src = os.path.join(HERE, "tests", "data", "twoaddr.c")
    k = os.path.join(d, "k")
    out = tool("scratch", src, "--func", "addsum", "--keep", k)
    check("scratch: a pick under another IL name shows the temp the final code calls it",
          bool(re.search(r"^\s+\d+\s.*\[temp t\d+ in the final code\]$", out, re.M)), True)
    # 3. regmap: `add eax, esi` against an original `add esi, eax` (the same operands, the sum in the other register)
    asm = os.path.join(k, "twoaddr.asm")
    lst = tsweep.listing_instrs(asm, "_addsum")
    rows = [list(x) for x in zip(lst.addrs, (dd[0] for dd in lst.decoded), (dd[1] for dd in lst.decoded))]
    # 9044 and 8966 set the cdecl cleanup `add esp, 4` between the call and the sum; 14.00 / 13.10 / 15.00 have the sum
    # right after the call (or a mov). The sum is the same commutative two-address op either way: `add eax, esi`.
    prev = ("call", "mov", "add") if BUILD in ("13.00.9044", "12.00.8966") else ("call", "mov")
    for i, (o, mn, ops) in enumerate(rows):
        mm = re.fullmatch(r"(e\w\w), (e\w\w)", ops)
        if mn == "add" and mm and i and rows[i - 1][1] in prev:
            a, b = mm.groups()
            rows[i][2] = "%s, %s" % (b, a)
            for r in rows[i + 1:]:
                if r[1] == "mov" and r[2].endswith(", " + a) and "0x9c" in r[2]:
                    r[2] = r[2][:-len(a)] + b
                    break
            break
    orig = os.path.join(d, "addsum.s")
    open(orig, "w").write("".join("%08x %s %s\n" % tuple(r) for r in rows))
    out = tool("regmap", src, "--func", "addsum", "--asm-vs", orig, "--asm-func", "_addsum")
    wants = re.findall(r"^(\S+)\s+\S+\s+\S+\s+\S+\s+(WANTS \S+|mixed.*)$", out, re.M)
    if lacking("codeshape"):
        skip("regmap: commutative two-address op in the other order", lacking("codeshape"))
    else:
        check("regmap: commutative two-address op in the other order: only the sum WANTS, noted as operand order",
              (len(wants), all(w[1].startswith("WANTS") for w in wants), "commutative two-address op" in out,
               "      from: scratch pick" in out), (1, True, True, True))
    # base/index order inside an address and two nearby instructions issued the other way round are not register votes
    sys.path.insert(0, os.path.join(HERE, "tools"))
    import c2regs
    rb, fl = c2regs.rust("addr_order", ours="dword ptr [edi + edx + 0x30], eax", orig="dword ptr [edx + edi + 0x30], eax",
                         regs=["edx", "edi", "eax"])
    ours = [("mov", "ebx, dword ptr [esp + 0x58]"), ("fmul", "dword ptr [esp + 0x30]"), ("mov", "eax, dword ptr [esp + 0x24]")]
    orig = [ours[2], ours[1], ours[0]]
    check("regmap: base/index order counted as agreeing; a load pair issued the other way round paired crosswise",
          (rb, sorted(fl), c2regs.rust("reorder", pairs=[(0, 0), (1, 1), (2, 2)], ours=ours, orig=orig, window=4)),
          (["edi", "edx", "eax"], ["edi", "edx"], [[[0, 2], [1, 1], [2, 0]], [0]]))
    # 4. a reader that goes away: no panic, no traceback (status 141 / SIGPIPE)
    bad = []
    for cmd in ([rasim, "scratch", rsnap, "-v"], [rasim, "need", snap, "reg:k=esi"],
                [sys.executable, os.path.join(HERE, "tools", "c2trace.py"), "--help"],
                [sys.executable, os.path.join(HERE, "tools", "regmap.py"), "--help"]):
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        p.stdout.close()
        err = p.stderr.read().decode(errors="replace")
        rc = p.wait()
        if "panicked" in err or "Traceback" in err or "BrokenPipeError" in err or rc not in (0, 2, 141, -13):
            bad.append((os.path.basename(cmd[0]), cmd[1], rc, err[-200:]))
    check("closed stdout: rasim and c2trace/regmap end quietly (EPIPE)", bad, [])


untraced_tests()


def mbrequest_tests():
    """Mount & Blade session requests: several scratch wants answered jointly (0x4b1930: one ins for five picks), the
    terms behind `need`'s weights (0x4ea290: ebx:400), the locals and parameters with no `regs` row and why
    (0x4bd4d0: line), and why Riscify split an instruction or not (0x43c9c0: R14, R15)."""
    d = tempfile.mkdtemp()
    # 1. joint wants: the last three rotation picks of eA each want the next register: one ins:K before them
    js = json.load(open(ssnap))
    run = max(js["runs"], key=lambda r: len(r["picks"]))
    rot = [p for p in run["picks"] if p["how"] == "ROT" and p["cls"] == "int"][-3:]
    nxt = {"eax": "ecx", "ecx": "edx", "edx": "eax"}
    r = subprocess.run([rasim, "scratch", ssnap] + ["want:%s=%s" % (p["tmp"], nxt[p["reg"]]) for p in rot],
                       capture_output=True, text=True).stdout
    m = re.search(r"best: (\d+) of (\d+) with (\d+) edit", r)
    first = re.search(r"^  (\S+)\s+\d+ of \d+;", r, re.M)
    check("rasim scratch: three wants, one joint edit (ins:K / drop:K), before the per-want answers",
          (m.groups() if m else None, bool(first and first.group(1).startswith(("ins:", "drop:"))),
           "per want:" in r and r.index("joint:") < r.index("per want:")), (("3", "3", "1"), True, True))
    # 2. need: each nonzero weight with its terms (here the value's own preference)
    r = subprocess.run([rasim, "need", snap, "pref:k:edi", "reg:k=esi"], capture_output=True, text=True).stdout
    check("rasim need: a weight is explained term by term (own PREF -1)",
          bool(re.search(r"^  k weights \(wanted esi\):\n    edi:-1 = -1 its own preference for edi", r, re.M)), True)
    # 3. regs: the locals and parameters with no row, and the phase that dropped each
    src = os.path.join(HERE, "tests", "data", "regmissing.c")
    msnap = os.path.join(d, "m.json")
    out = tool("regs", src, "--func", "f", "--export", msnap)
    why = dict(re.findall(r"^    (\w+)\s+(?:local|param|\?)\s+(\S+)", out, re.M))
    check("regs: volatile, address-taken and propagated-away locals listed with their reason",
          (why.get("v"), why.get("x"), why.get("copy")), ("volatile", "address-taken:", "every"))
    r = subprocess.run([rasim, "need", msnap, "reg:v=esi"], capture_output=True, text=True)
    check("rasim need on a variable with no row prints its reason", "has no row in the regs table: volatile" in r.stdout + r.stderr, True)
    # 4. Riscify (cl 13.10, VC7.0): split and kept (the scheduler separated load and store), split and undone, not split
    if c2build.v13(BUILD):
        src = os.path.join(HERE, "tests", "data", "riscify2.c")
        res = []
        for fn in ("rmw", "rmw0"):
            out = tool("scratch", src, "--func", fn)
            res.append(re.findall(r"^\s+R\s+\d+ .*\n\s+(split, kept|split, undone after Schedule|not split: no memory operand)", out, re.M))
        check("scratch: Riscify split reasons (rmw kept, rmw0 undone after Schedule, register forms not split)",
              (res[0][:1], "not split: no memory operand" in res[0], res[1][:1]),
              (["split, kept"], True, ["split, undone after Schedule"]))


mbrequest_tests()


def icount_tests():
    """tools/icount.py (docs/c2/icount.md): the verdict class of each probe pair of tests/data/icount.cpp (X_ours
    against X_orig of the same compile), and the tracer's function filter (C2TRACE_FUNC / `func`)."""
    src = os.path.join(HERE, "tests", "data", "icount.cpp")
    d = tempfile.mkdtemp()

    def classes(p):
        js = os.path.join(d, p + ".json")
        r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "icount.py"), src, "--func", "::%s_ours" % p,
                            "--vs-func", "::%s_orig" % p, "--json", js, "--", "/TP", "/O2"],
                           capture_output=True, text=True, cwd=HERE)
        if VERBOSE:
            print(r.stdout[-3000:], r.stderr[-2000:])
        j = json.load(open(js)) if os.path.exists(js) else {}
        hints[p] = j.get("hints", [])
        return j.get("ours", 0) - j.get("orig", 0), sorted(j.get("classes", {}))
    hints = {}

    old13 = BUILD.startswith(("13.10", "13.00", "12.00"))      # VC6 (9044, 8966): no /fp option either
    g17 = bool(_c2b.get("gen17"))                     # 17.00 x86 (VS2012): x64's pipeline (icount.md 3.1)
    alias_cls = "kept:alias"
    if lacking("gopt"):
        skip("icount: pass attribution (cse, alias, kill, range, dead, tail: 6 checks)", lacking("gopt"))
    else:
        if g17:     # one load on both sides (as on x64); the counts differ by an add / lea and a copy only
            skip("icount: cse and alias probes (2 checks)", "17.00 loads p->q once in both variants")
        else:
            check("icount: one load where the original reloads: removed-by:GlobalOptimize/CSE", classes("cse"),
                  (-1, ["removed-by:GlobalOptimize/CSE"]))
            dl, cl = classes("alias")
            check("icount: a reference used twice keeps a reload: %s" % alias_cls, (dl, cl == [alias_cls]), (1, True))
        dl, cl = classes("kill")
        check("icount: a store through a loaded pointer between two reads: kept:kill", (dl, "kept:kill" in cl), (2, True))
        dl, cl = classes("range")
        if g17:
            check("icount: the struct copy's field tested twice: folded:range-check (17.00 x86: the jl)",
                  (dl, "folded:range-check" in cl), (-1, True))
        else:
            check("icount: the struct copy's field tested twice: %s" % ("folded:range-check (13.10)" if old13 else
                  "folded in both variants (14.00, 15.00)"), (dl, "folded:range-check" in cl) if old13 else (dl, cl),
                  (-5, True) if old13 else (0, []))
        check("icount: the first of two stores is dead: removed-by:GlobalOptimize/DeadStores", classes("dead"),
              (-1, ["removed-by:GlobalOptimize/DeadStores"]))
        dl, cl = classes("tail")
        check("icount: equal tails merged (twins from the merge events): merged:FgDoLateFlowOpts",
              (dl, "merged:FgDoLateFlowOpts" in cl), (-8, True))
    check("icount: a statement the original has: structure", classes("stmt"), (-1, ["structure"]))
    classes("fp")
    check("icount: a float rounded through its home where the original keeps it: %s" % (
          "no /fp hint (13.10)" if old13 else "no hint (17.00: SSE2 floats)" if g17 else "flags hint /fp:fast"),
          [("/fp:fast" in h) for h in hints.get("fp", [])], [] if old13 or g17 else [True])
    # the function filter: with C2TRACE_FUNC the DLL logs only while that function is compiled
    env = dict(os.environ, C2TRACE_FUNC="?dead_ours@@")
    kd = os.path.join(d, "ff")
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "c2trace.py"), "--keep", kd, src, "--", "/TP"],
                       capture_output=True, text=True, cwd=HERE, env=env)
    log = open(os.path.join(kd, "c2trace.log"), errors="replace").read() if os.path.exists(os.path.join(kd, "c2trace.log")) else ""
    ev = [l for l in log.splitlines() if l.startswith("E ")]
    check("tracer func filter: `func` logged, only the named function's Color/Spillcosts events",
          ("# func 1" in log, len(ev) > 0 and all("dead_ours" in l for l in ev if "@Color@" in l or '"' in l)),
          (True, True))


def ccache_ice_tests():
    """tools/ccache.py never stores, nor replays, a compile that died with C1001: a traced c2's crash depends on
    things outside the key (the compile server's tracer), and one cached crash failed icount `stmt` on 13.10."""
    import ccache
    old = ccache.DIR
    ccache.DIR = tempfile.mkdtemp()
    try:
        ice = {"rc": 2, "out": "x.cpp\nfatal error C1001: INTERNAL COMPILER ERROR\n"}
        stored = ccache.put("k_ice", {}, ice)
        os.makedirs(os.path.join(ccache.DIR, "k_old"))
        json.dump(ice, open(os.path.join(ccache.DIR, "k_old", "meta.json"), "w"))       # an entry from before
        ok = ccache.put("k_ok", {}, {"rc": 0, "out": "x.cpp\n"})
        check("ccache: a C1001 compile is not stored, an old C1001 entry is a miss, a good one is a hit",
              (stored, ccache.get("k_ice"), ccache.get("k_old"), ccache.get("k_ok") == ok and ok is not None),
              (None, None, None, ccache.mode() not in ("0", "refresh")))
    finally:
        ccache.DIR = old


ccache_ice_tests()
icount_tests()


# External compiler rules (docs/c2/rules_xref.md, "how to add a rule probe"): each probe is
# tests/data/rules/R<id>_<name>.cpp, compiled on the current C2_BUILD; expectations are dicts keyed by RKEY.
RKEY = BUILD[:5] if BUILD.startswith(("14.00", "15.00")) else BUILD      # 14.00, 15.00, 13.10.3077, 13.10.3052
RULES = os.path.join(HERE, "tests", "data", "rules")


def rule_compile(name, *flags):
    """Untraced /O2 /TP /Gy /FAsc compile of tests/data/rules/<name> (+ cl flags, e.g. /DVARIANT); the listing text."""
    d = tempfile.mkdtemp()
    subprocess.run([sys.executable, os.path.join(HERE, "tools", "msvc.py"), "cl", "/nologo", "/c", "/O2", "/TP", "/Gy",
                    "/FAsc", "/Fa" + os.path.join(d, "x.asm"), "/Fo" + os.path.join(d, "x.obj")] + list(flags)
                   + [os.path.join(RULES, name)], capture_output=True, text=True, cwd=HERE)
    p = os.path.join(d, "x.asm")
    return open(p, errors="replace").read() if os.path.exists(p) else ""


def rule_proc(asm, prefix):
    """The listing of the function whose decorated name starts with `prefix` ('' if absent)."""
    m = re.search(r"^(%s\S*)\s+PROC\b(.*?)^\1\s+ENDP" % re.escape(prefix), asm, re.M | re.S)
    return m.group(2) if m else ""


def rule_trace(name, func, hook, *flags):
    """Traced compile (compile server) of a rule probe, logging only while `func` is compiled: the logged events."""
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "c2trace.py"), "-H", hook, os.path.join(RULES, name),
                        "--", "/TP"] + list(flags), capture_output=True, text=True, cwd=HERE,
                       env=dict(os.environ, C2TRACE_FUNC=func))
    if VERBOSE:
        print(r.stdout[-3000:], r.stderr[-2000:])
    return re.findall(r"^\s+\d+ > (.*)$", r.stdout, re.M)


def rules_calls_tests():
    """T02-T04: R850 (_FHasMustAlign), R860 (struct parameter), R865 (entry enter-loads), R1050 (null test after a copy)."""
    regp = lambda proc: dict(re.findall(r"^; _(\w+)\$ = (\w+)$", proc, re.M))
    # R850: does m (loaded into ebx at helper's entry) arrive in ebx?  14.00/15.00: module-wide _FHasMustAlign (any
    # compiled function with an aligned local, or /arch:SSE2); 13.10: only callers with an aligned local (CGNODE 0x1000);
    # 13.00.9044: without LTCG (0x107b110c == 0) SSR+0x14 bit 0x2000 is set on every function, disabling MdmFlexParams
    hp = "?helper@@YAHPAHHHH@Z"
    got = tuple(regp(rule_proc(rule_compile("R850_mustalign.cpp", *f), hp)).get("m")
                for f in ([], ["/DBEFORE"], ["/DAFTER"], ["/DCALLER"], ["/arch:SSE2"]))
    want = {"14.00": ("ebx", None, None, None, None), "15.00": ("ebx", None, None, None, None),
            "13.10.3077": ("ebx", "ebx", "ebx", None, "ebx"), "13.10.3052": ("ebx", "ebx", "ebx", None, "ebx"),
            "13.00.9044": (None,) * 5, "13.00.9466": ("ebx", "ebx", "ebx", None, "ebx")}
    check("R850: ebx register parameter: declared / before / after / caller / SSE2", got, want[RKEY])
    hook = {"14.00": "@MdmFlexParams@4=g10d08fe0>0", "15.00": "512306d0=g512470d8>0",        # _FHasMustAlign
            "13.10.3077": "1074b268=eax>0x99>0x50", "13.10.3052": "1074c0c7=eax>0x99>0x50",  # CGNODE+0x50
            "13.00.9044": "@MdmFlexParams@4=ecx>0>0x14",                                     # SSR+0x14 (0x2000 = no flex)
            "13.00.9466": "1075ca9d=eax>0x8c>0x4c"}                                          # CGNODE+0x4c (13.10 +0x50)
    ev = [rule_trace("R850_mustalign.cpp", "?helper@@", hook[RKEY], f) for f in ("/DAFTER", "/DCALLER")]
    val = [int(e[0].rsplit("=", 1)[1], 16) if e else None for e in ev]
    if c2build.v13(RKEY):
        got = [v & 0x1000 if v is not None else None for v in val]
        check("R850 trace: CGNODE+0x50 bit 0x1000 (caller has must-align): after 0, caller set", got, [0, 0x1000])
    elif RKEY == "13.00.9044":
        got = [v & 0x2000 if v is not None else None for v in val]
        check("R850 trace: SSR+0x14 bit 0x2000 at MdmFlexParams (no private convention without LTCG)", got, [0x2000, 0x2000])
    else:
        check("R850 trace: _FHasMustAlign at MdmFlexParams: after 1, caller 1", val, [1, 1])
    # R860: a one-pointer struct parameter stays on the stack (all builds); the scalar arrives in ebx (9044: stack)
    got = tuple(regp(rule_proc(rule_compile("R860_structparam.cpp", *f), p)).get("n")
                for f, p in (([], "?find@@YAHUNameArg@@H@Z"), (["/DSCALAR"], "?find@@YAHPBDH@Z"),
                             (["/DENTRY"], "?find@@YAHUNameArg@@H@Z")))
    check("R860: struct n on the stack (loop use, entry use), scalar n in ebx", got,
          (None, None, None) if RKEY == "13.00.9044" else (None, "ebx", None))
    # R860/R865: ReachingOccurGenKill calls CmdInsertEnter (the entry enter-load) for each register-typed parameter
    # of a may-be-flexible function (SSR+0xb4); probe on that call (9044: 0 without LTCG)
    site = {"14.00": "10b56fb0", "15.00": "510a55ae", "13.10.3077": "1077e8e7", "13.10.3052": "10782217",
            "13.00.9044": "1077b8df", "13.00.9466": "1071e4f5"}[RKEY]
    got = (len(rule_trace("R860_structparam.cpp", "?find@@", site)),
           len(rule_trace("R860_structparam.cpp", "?find@@", site, "/DSCALAR")),
           len(rule_trace("R865_enterload.cpp", "?late@@", site)),
           len(rule_trace("R865_enterload.cpp", "?late@@", site, "/DSTATIC")))
    check("R860/R865 trace: entry enter-loads: struct 1, scalar 2, extern 0, static 2", got,
          (0, 0, 0, 0) if RKEY == "13.00.9044" else (1, 2, 0, 2))
    # R865: info's load in the entry block (static, becomes a register parameter) or in the loop's preheader (extern)
    ext = rule_proc(rule_compile("R865_enterload.cpp"), "?late@@")
    st = rule_proc(rule_compile("R865_enterload.cpp", "/DSTATIC"), "?late@@")
    early = re.findall(r"^\s+0000[0-9a-f]\s.*\smov\s+(\w+), DWORD PTR _info\$", st, re.M)   # in the first 16 bytes
    got = (bool(re.search(r"mov\s+\w+, DWORD PTR _info\$", ext)), regp(st).get("info") or "load " + "".join(early))
    want = {"14.00": (True, "ebx"), "13.10.3077": (True, "ebx"), "13.10.3052": (True, "ebx"),
            "15.00": (True, "load ebp"),    # 15.00 unrolls the loop: ebp at the top, never a register parameter
            "13.00.9044": (True, "load "), "13.00.9466": (True, "ebx")}  # 9044: static is like extern without LTCG (loaded in the preheader)
    check("R865: extern loads info at its use; static: ebx parameter (15.00: early ebp load)", got, want[RKEY])
    # R1050: which copy forms delete `if (c)` (no test left in the function)
    asm = rule_compile("R1050_nonnull_copy.cpp")
    forms = ("assign", "memcpy", "copy", "copyk", "readf", "writer", "memcopy", "memcopyf", "memset", "memsetw",
             "memcpy4", "memset4", "memcpyv")
    got = " ".join(f for f in forms if re.search(r"\stest\s", rule_proc(asm, "?x_%s@@" % f)))
    same = "memcopy memcopyf memset memsetw memset4 memcpyv"
    want = {"14.00": same, "15.00": same, "13.10.3077": same, "13.10.3052": same, "13.00.9044": same, "13.00.9466": same}
    check("R1050: null test kept after (inline size-parameter memcpy, memset, call)", got, want[RKEY])


if lacking("rules"):
    skip("rules_calls_tests: rule probes (tests/data/rules)", lacking("rules"))
else:
    rules_calls_tests()


def rules_question_tests():
    """T10 (rules_xref.md, questionable items): R871 (both-arm expression), R1100 (unrolling), R900 (float locals),
    R460 (ebp base -> index), R200/R450 (memory-leaf hash), on the current C2_BUILD. Listings come from a traced
    compile on the compile server (`c2trace.py --keep`, logging only a function that does not exist)."""
    def listing(name, *flags):
        d = tempfile.mkdtemp()
        subprocess.run([sys.executable, os.path.join(HERE, "tools", "c2trace.py"), "--keep", d,
                        os.path.join(RULES, name), "--", "/TP", "/O2"] + list(flags), capture_output=True, text=True,
                       cwd=HERE, env=dict(os.environ, C2TRACE_FUNC="?no_such_function@@"))
        p = os.path.join(d, os.path.splitext(name)[0] + ".asm")
        return open(p, errors="replace").read() if os.path.exists(p) else ""

    def looped(proc):
        """True when the function's listing has a backward jump (a loop that stayed)."""
        lab, cur, jumps = {}, None, []
        for ln in proc.splitlines():
            m = re.match(r"^(\$\w+(?:@\w+)?):", ln)
            if m:
                cur = m.group(1)
                continue
            m = re.match(r"\s+([0-9a-f]{5})\t", ln)
            if m and cur:
                lab.setdefault(cur, int(m.group(1), 16))
            m = re.match(r"\s+([0-9a-f]{5})\t.*\sj\w+\s+(?:SHORT )?(\$\w+(?:@\w+)?)", ln)
            if m:
                jumps.append((int(m.group(1), 16), m.group(2)))
        return any(t in lab and lab[t] <= o for o, t in jumps)

    # R871: i's split head piece is coloured only when the row expression is written in both arms (two uses at Color)
    kd = tempfile.mkdtemp()
    out = tool("regs", os.path.join(RULES, "R871_branchrow.cpp"), "--func", "row_", "--keep", kd, "--", "/TP", "/O2")
    parts = re.split(r"^(?=\?row_)", out, flags=re.M)
    pieces = lambda f: [(int(p), r) for blk in parts if blk.startswith("?" + f)
                        for p, r in re.findall(r"^\s+\d+\s+i\s+local\s+(-?\d+)\s+\S+\s+\S+\s+\S+\s+(\S+)", blk, re.M)]
    pc = ([(40, "eax"), (15, "spill/defer")], [(40, "eax"), (25, "ecx")])
    want = {"14.00": pc, "15.00": pc, "13.10.3077": pc, "13.10.3052": pc, "13.00.9044": pc, "13.00.9466": pc}
    check("R871: i's pieces (prio, reg): shared 40 eax / 15 spill, arms 40 eax / 25 ecx",
          (pieces("row_shared")[:2], pieces("row_arms")[:2]), want[RKEY])
    asm = open(os.path.join(kd, "R871_branchrow.asm"), errors="replace").read() if \
        os.path.exists(os.path.join(kd, "R871_branchrow.asm")) else ""
    sh, ar = rule_proc(asm, "?row_shared@@"), rule_proc(asm, "?row_arms@@")
    got = (bool(re.search(r"imul\s+eax, DWORD PTR _i\$", sh)), bool(re.search(r"xor\s+ecx, ecx", ar)),
           len(re.findall(r"imul\s+eax, ecx", ar)))
    want = {"14.00": (True, True, 1), "15.00": (True, True, 1),       # FgTryHeadMerge merges the arms after Color
            "13.10.3077": (True, True, 2), "13.10.3052": (True, True, 2),  # the scheduled arms differ at the imul
            "13.00.9044": (True, True, 2), "13.00.9466": (True, True, 2)}
    check("R871 listing: shared imul [i]; arms xor ecx,ecx, imul eax,ecx (13.10: in both arms)", got, want[RKEY])
    out = tool("il", os.path.join(RULES, "R871_branchrow.cpp"), "--func", "row_arms", "--at", "@Color@4",
               "--count", "imul", "--", "/TP", "/O2")
    m = re.search(r"@Color@4\s+(\d+)", out)
    want = {"14.00": 2, "15.00": 2, "13.10.3077": 2, "13.10.3052": 2, "13.00.9044": 2, "13.00.9466": 2}
    check("R871 il: two imuls of i in row_arms at Color (no CSE across the arms)", int(m.group(1)) if m else None,
          want[RKEY])
    # R1100: completely unrolled unless a call, do-while, `!=` exit test or no integer counter (9044: none unrolled)
    asm = listing("R1100_unroll3.cpp")
    fs = ("u_glob", "u_param", "scale@V3", "u_dbl", "u_call", "u_sink", "u_do", "u_ptr", "u_ne", "u_end", "u_copy")
    got = " ".join(f for f in fs if looped(rule_proc(asm, "?" + f + "@")))
    kept = "u_call u_sink u_do u_ne u_end"
    want = {"14.00": kept, "15.00": kept, "13.10.3077": kept, "13.10.3052": kept, "13.00.9044": " ".join(fs),
            "13.00.9466": "u_call u_sink u_do u_ptr u_ne u_end"}   # VC7.0 keeps u_ptr's 3-trip pointer loop
    check("R1100: loops kept: call, call use, do-while, `!=` test, pointer end test", got, want[RKEY])
    # R900: a float local's home round trip (fstp/fld or a store across a call)
    asm = listing("R900_floatlocal.cpp")
    fs = ("fx_expr", "dx_expr", "fx_load", "dx_load", "fx_member", "fx_loadcall", "dx_loadcall", "fx_param")
    got = " ".join(f for f in fs if re.search(r"(?:fstp|mov)\s+[DQ]WORD PTR _[ks]\$", rule_proc(asm, "?" + f + "@")))
    new, old = "fx_expr fx_load fx_member fx_loadcall dx_loadcall", "fx_loadcall dx_loadcall"
    want = {"14.00": new, "15.00": new, "13.10.3077": old, "13.10.3052": old, "13.00.9044": old, "13.00.9466": old}
    check("R900: locals stored to their home (float: expression or load; 13.10 and double: only across a call)",
          got, want[RKEY])
    # R460: an ebp base with scale 1 becomes the SIB index (LoRewriteEBPOpindexed); scale 4 keeps ebp as the base
    asm = listing("R460_ebpindex.cpp")
    got = tuple((re.findall(r"DWORD PTR (\[[^\]]*ebp[^\]]*\])", rule_proc(asm, "?" + f + "@")) or [None])[0]
                for f in ("ebp_idx", "ebp_idx0", "ebp_idx4"))
    sib = ("[esi+ebp+12]", "[esi+ebp]", "[ebp+esi*4+12]")
    want = {"14.00": sib, "15.00": sib, "13.10.3077": sib, "13.10.3052": sib, "13.00.9044": sib, "13.00.9466": sib}
    check("R460: [esi+ebp+12], [esi+ebp], [ebp+esi*4+12]", got, want[RKEY])
    # R200/R450: memory leaf [p+0] hashes d + (OPLOAD - OPILLEGAL) + (h(p) << 8); a member at d != 0 is OPADD(p, d)
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "symkeys.py"), "sites",
                        os.path.join(RULES, "R200_memhash.cpp"), "--func", "mh_", "--", "/TP", "/O2"],
                       capture_output=True, text=True, cwd=HERE)
    hs = re.findall(r"^(?:K +\d+ )?pass 2 line\s+\d+ OPMUL\s+1st .*\bh([0-9a-f]{4})\n\s+2nd .*\bh([0-9a-f]{4})", r.stdout, re.M)
    new, old = [("4008", "2008"), ("0081", "0059")], [("4008", "2008"), ("007e", "0056")]
    want = {"14.00": new, "15.00": new, "13.10.3077": old, "13.10.3052": old,
            "13.00.9044": [("4007", "2007"), ("0077", "004f")], "13.00.9466": old}
    check("R200/R450: OPMUL sort hashes [p+0]/[q+0] 4008/2008; p->c, q->b 81/59 (13.10: 7e/56)", hs, want[RKEY])


if lacking("rules"):
    skip("rules_question_tests: rule probes (tests/data/rules)", lacking("rules"))
else:
    rules_question_tests()


def rules_misc_tests():
    """T05-T09 (rules_xref.md, layout / x87 narrowing / scheduling / flow): R1300 (loop-head npad, AlignmentWins), R420
    (float compare narrowing, OptDoubleConstMakeSingle), R1270/R1275 (stores pinned by an unplaceable store; schedwant
    alias:X), R1276/R1280 (guard copy propagation, jump threading; icount), R310, R470, R480, R1150, R1250, R1320,
    R1310. Listings from the compile server (`c2trace.py --keep`, logging only a function that does not exist)."""
    def listing(name, *flags):
        d = tempfile.mkdtemp()
        subprocess.run([sys.executable, os.path.join(HERE, "tools", "c2trace.py"), "--keep", d,
                        os.path.join(RULES, name), "--", "/TP", "/O2"] + list(flags), capture_output=True, text=True,
                       cwd=HERE, env=dict(os.environ, C2TRACE_FUNC="?no_such_function@@"))
        p = os.path.join(d, os.path.splitext(name)[0] + ".asm")
        return open(p, errors="replace").read() if os.path.exists(p) else ""

    def instrs(proc):
        """[(offset, length, mnemonic, text)] and labels [(index, name)] of one function's listing."""
        out, labels, lines = [], [], proc.splitlines()
        for i, l in enumerate(lines):
            m = re.match(r"^(\$\w+(?:@\w+)?):", l)
            if m:
                labels.append((len(out), m.group(1)))
            m = re.match(r"^  ([0-9a-f]{5})\t((?:[0-9a-f]{2} ?)+)(?:\t\s*(.*))?$", l)
            if m:
                n, txt, k = len(m.group(2).split()), m.group(3) or "", i + 1
                while k < len(lines) and re.match(r"^\t(?:[0-9a-f]{2} ?)+(\t.*)?$", lines[k]):
                    mm = re.match(r"^\t((?:[0-9a-f]{2} ?)+)(\t\s*(.*))?$", lines[k])
                    n += len(mm.group(1).split())
                    txt = mm.group(3) or txt
                    k += 1
                txt = re.sub(r"\s+", " ", txt.split(";")[0]).strip()
                out.append((int(m.group(1), 16), n, txt.split(" ")[0] if txt else "", txt))
        return out, labels

    def procs(asm):
        return {m.group(1): m.group(2) for m in re.finditer(r"^(\S+)\s+PROC\b[^\n]*\n(.*?)^\1\s+ENDP", asm, re.M | re.S)}

    # R1300: AlignmentWins (encode.obj; the same code in all four builds). A candidate loop head (14.00/15.00: the
    # listing's $LL/$LC labels, i.e. label symbol flag +0x43 bit 2; 13.10: every backward-jump target) at offset o
    # (mod 16) is padded iff o >= 9, or else fewer than 3 of its first instructions fit in the 16-o bytes left in the
    # line and fewer than fit in 16 bytes from an aligned head (walk stops after a branch / call / ret)
    def pad_wins(o16, lens):
        if o16 > 8:
            return True
        cum = a = f = 0
        for ln, mn in lens:
            cum += ln
            if cum > 16:
                break
            a += 1
            f += o16 + cum <= 16
            if mn.startswith("j") or mn in ("call", "ret") or cum >= 16:
                break
        return f < 3 and f < a
    rows = []
    for name, proc in procs(listing("R1300_loop_pad.cpp")).items():
        ins, labels = instrs(proc)
        for k, lab in labels:
            back = any(t.startswith("j") and x.split()[-1] == lab for _, _, t, x in ins[k:])
            cand = lab.startswith(("$LL", "$LC")) if not RKEY.startswith(("13.10", "13.00")) else back
            if not back or not cand or k == 0 or k >= len(ins):
                continue
            pad = int(ins[k - 1][3].split()[1]) if ins[k - 1][2] == "npad" else 0
            o = ins[k][0] - pad
            pred = False if RKEY == "13.00.9044" else (bool(o & 15) and pad_wins(o & 15, [(x[1], x[2]) for x in ins[k:]]))
            rows.append((bool(pad), pred, (-o) & 15))
    check("R1300: AlignmentWins model = every candidate loop head's npad (>= 150 heads)",
          (len(rows) >= 150, sum(p != q for p, q, _ in rows)), (True, 0))
    check("R1300: needs of 9 to 15 are padded too (not only <= 7 / 8)", len({n for p, _, n in rows if p and n >= 9}) >= 3,
          False if RKEY == "13.00.9044" else True)

    # R420: OPCMP narrowing (OptPeeps -> OptDoubleConstMakeSingle) reads the 80-bit constant's significand as a double
    # in its +-FLT_MAX check: on 14.00/15.00 a float constant on the right narrows iff its significand < 1+0x47f/2048
    import struct
    asm = listing("R420_float_cmp_narrow.cpp")
    vals = dict(re.findall(r"^int (c\d+)\(\) \{ return get\(\) > \S+; \} // (\S+)$",
                           open(os.path.join(RULES, "R420_float_cmp_narrow.cpp")).read(), re.M))
    bad = []
    for fn, proc in procs(asm).items():
        m = re.match(r"\?(c\d+)@@", fn)
        w = re.search(r"fcomp\s+(DWORD|QWORD) PTR __real@", proc)
        if not m or m.group(1) not in vals or not w:
            continue
        bits = struct.unpack("<I", struct.pack("<f", float(vals[m.group(1)])))[0]
        narrow = RKEY.startswith(("13.10", "13.00")) or (bits & 0x7fffff) >> 12 <= 0x47e
        if (w.group(1) == "DWORD") != narrow:
            bad.append(vals[m.group(1)])
    check("R420: every right-hand constant's width follows the significand rule (13.10: all DWORD)",
          (len(vals) >= 40, bad), (True, []))
    p = procs(asm)
    width = lambda f: (re.findall(r"(?:fld|fcomp|fmul)\s+(DWORD|QWORD) PTR __real@", p.get(f, "")) or ["-"])[0]
    got = tuple(width(f) for f in ("?l99@@YAHXZ", "?m99@@YAHPAUP@@@Z", "?m100@@YAHPAUP@@@Z", "?mul6@@YAMPAUP@@@Z"))
    want = {"14.00": ("QWORD", "DWORD", "QWORD", "QWORD"), "15.00": ("QWORD", "DWORD", "QWORD", "QWORD"),
            "13.10.3077": ("DWORD",) * 4, "13.10.3052": ("DWORD",) * 4, "13.00.9044": ("DWORD",) * 4, "13.00.9466": ("DWORD",) * 4}
    check("R420: constant on the left / member 99 / member 100 / multiply", got, want[RKEY])

    # R1270: is the res store (+24) issued right before the call (sunk) or before the size store (pinned)?
    # On 13.00.9044 `push -1` issues before `mov [esi+24], 15`, so +24 precedes +20 (not after +20).
    p = procs(listing("R1270_store_index.cpp"))
    def pinned(f):
        ins = [x[3] for x in instrs(next((v for k, v in p.items() if k.startswith("?%s@@" % f)), ""))[0]]
        k = next((i for i, t in enumerate(ins) if "+24], 15" in t), None)
        s = next((i for i, t in enumerate(ins) if "+20]" in t), None)
        if RKEY == "13.00.9044":
            return k is not None and s is not None and k + 1 == s
        return k is not None and k > 0 and "+20]" in ins[k - 1]
    fs = ("a_plain", "a_rev", "a_const", "a_eos", "b_inplace", "b_var", "b_reread", "b_ptr")
    got = " ".join(f for f in fs if pinned(f))
    new, old = "b_inplace b_var b_reread b_ptr", "b_var b_reread b_ptr"
    check("R1270: res store pinned after the size store by a non-literal index / pointer copy",
          got, {"14.00": new, "15.00": new, "13.10.3077": old, "13.10.3052": old, "13.00.9044": old, "13.00.9466": old}[RKEY])
    # R1275: the vtable store issues before the EH state store when a member has its own inlined constructor
    # (9044's P5 scheduler pairs the member store +12/+16 with the state store, so vtable issues after on all five)
    p = procs(listing("R1275_member_ctor.cpp", "/EHsc"))
    def early(cls):
        ins = [x[3] for x in instrs(p.get("??0%s@@QAE@PAX@Z" % cls, ""))[0]]
        v = next((i for i, t in enumerate(ins) if "OFFSET" in t and "??_7" in t), 99)
        s = next((i for i, t in enumerate(ins) if "__$EHRec$" in t and t.startswith("mov DWORD PTR __$EHRec$")), -1)
        return v < s
    check("R1275: vtable store above the state store: WithH, WithH2 yes; Plain, WithZ (Zero(int&)), WithC (Clear()) no",
          [early(c) for c in ("WithH", "WithH2", "Plain", "WithZ", "WithC")],
          [False] * 5 if RKEY == "13.00.9044" else [True, True, False, False, False])

    # schedwant alias:X (sched.md rule 4a): the order of the pinned variant, asked of the plain one, is one alias edit
    def sched_order(src, func, *flags):
        r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "c2sched.py"), os.path.join(RULES, src), "--func",
                            func, "--all", "--", "/TP", "/O2"] + list(flags), capture_output=True, text=True, cwd=HERE).stdout
        regs = re.split(r"^-- region ", r, flags=re.M)[1:]
        best = max(regs, key=len) if regs else ""
        k = int(best.split()[0]) if best else -1
        return k, [int(x) for x in re.findall(r"^\s+cyc\s+\d+ .? lex\s+(\d+)", best, re.M)]

    def alias_wanted(src, plain, pinned_, *flags):
        k, want = sched_order(src, pinned_, *flags)
        k0, have = sched_order(src, plain, *flags)
        if k < 0 or len(want) != len(have):
            return "regions differ: %d/%d instrs" % (len(want), len(have))
        r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "schedwant.py"), os.path.join(RULES, src),
                            "--func", plain, "--region", str(k0), "--want-lex", ",".join(map(str, want)), "--", "/TP",
                            "/O2"] + list(flags), capture_output=True, text=True, cwd=HERE).stdout
        if VERBOSE:
            print(r[-3000:])
        return bool(re.search(r"^\s+WANTED\s+alias:\d+\s*$", r, re.M)) if want != have else "same order"
    if lacking("schedwant"):
        skip("schedwant: alias:X alone gives the pinned order", lacking("schedwant"))
    else:
        got = (alias_wanted("R1270_store_index.cpp", "a_plain", "b_var"),
               alias_wanted("R1275_member_ctor.cpp", "??0Plain@@", "??0WithH@@", "/EHsc"))
        check("schedwant: alias:X alone gives the pinned order (R1270 b_var from a_plain, R1275 WithH from Plain)",
              got, (True, True) if RKEY != "13.00.9044" else
              # 9044: the P5 scheduler pairs the member store +12/+16 with the state store (the R1275
              # vtable check above is [False]*5 here too), so the pinned-order question for WithH is
              # not an alias edit yet — R1270's store-index alias answers. The rules lane enabled this
              # check by removing "rules" from the build's lacks; schedwant's P5 model is next.
              (True, False))

    # R1276: the zero-trip guard tests the head's register (f_hlive: test edi; mov esi, edi), the lever swaps the copy
    p = procs(listing("R1276_guard_copyprop.cpp"))
    def guard(f):
        ins = [x[3] for x in instrs(p.get("?%s@@YAXH@Z" % f, ""))[0]]
        t = next((x for x in ins if x.startswith("test ")), "")
        loopvar = next((x.split()[-1] for i, x in enumerate(ins) if i > 3 and x.startswith("push ")
                        and x.split()[-1] in ("esi", "edi", "ebx")), None)     # the argument of use(p)
        return t.split()[-1] == loopvar
    check("R1276: the guard tests the loop variable: f_hlive no (head), l1_rev yes (lever)",
          (guard("f_hlive"), guard("l1_rev")), (False, True))

    # R1280: the copy keeps the join (one more instruction) on every build; icount names it structure, not flow
    p = procs(listing("R1280_jump_thread.cpp"))
    n = lambda f: len(instrs(p.get("?%s@@YAXPAUMap@@@Z" % f, ""))[0])
    check("R1280: copy forms keep the `xor; test; je` join: +1 instruction against the direct forms",
          (n("copy_ours") - n("direct_orig"), n("copy2_ours") - n("sep_orig"), n("one_orig") - n("direct_orig")), (1, 1, 0))
    js = os.path.join(tempfile.mkdtemp(), "ic.json")
    subprocess.run([sys.executable, os.path.join(HERE, "tools", "icount.py"), os.path.join(RULES, "R1280_jump_thread.cpp"),
                    "--func", "::copy_ours", "--vs-func", "::direct_orig", "--json", js, "--", "/TP", "/O2"],
                   capture_output=True, text=True, cwd=HERE)
    j = json.load(open(js)) if os.path.exists(js) else {}
    check("R1280 icount: +1, classes structure (+ structure:inline / regalloc:callee-saved)",
          (j.get("ours", 0) - j.get("orig", 0), any(c.startswith("structure") for c in j.get("classes", {}))), (1, True))

    # R310: the copy's +0 field view is made in the first operator= expansion; +12/+24 by the optimiser (13.10: all
    # elements get reader-time views first; 9044: each operator= expansion makes its element's view)
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "symkeys.py"), "keys", os.path.join(RULES, "R310_copy_elem0.cpp"),
                        "--func", "?g@@", "--", "/TP", "/O2"], capture_output=True, text=True, cwd=HERE).stdout
    first = {}
    for m in re.finditer(r"^\s+(\d+) frame \d+\s+_m\+(0|12|24)(?:\.\w+)?\s+(\S*)", r, re.M):
        first.setdefault(m.group(2), (int(m.group(1)), m.group(3)))
    got = (first.get("0", (0, ""))[1].startswith("V::operator=#1"), first.get("0", (99,))[0] < first.get("12", (0,))[0])
    want = {"14.00": (True, True), "15.00": (True, True), "13.10.3077": (False, True), "13.10.3052": (False, True),
            "13.00.9044": (False, True), "13.00.9466": (False, True)}
    check("R310: element 0's view made in operator=#1 with a lower key than element 1's", got, want[RKEY])
    # R470: the double accumulator's first add sorts the accumulator first by count
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "symkeys.py"), "sites", os.path.join(RULES, "R470_double_acc.cpp"),
                        "--func", "?dacc@@", "--pass", "2", "--", "/TP", "/O2"], capture_output=True, text=True, cwd=HERE).stdout
    m = re.search(r"OPADD\s+1st .*SU1 n(\d+) .*\n\s+2nd .*SU1 n(\d+)", r)
    check("R470: dacc's first SU1 add: the accumulator's count is one more", (int(m.group(1)) - int(m.group(2))) if m else None, 1)
    # R480: js / jl, and the bit test's extra keys
    p = procs(listing("R480_js_jl.cpp"))
    got = tuple(next((x[2] for x in instrs(p.get("?%s@@YAHH@Z" % f, ""))[0] if x[2].startswith("j")), None)
                for f in ("sgn", "bit", "sgnl", "bitl"))
    check("R480: x >= 0 jl, bit test js, x < 0 jge, bit set jns", got, ("jl", "js", "jge", "jns"))
    keys = []
    for f in ("sgn", "bit"):
        r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "symkeys.py"), "keys", os.path.join(RULES, "R480_js_jl.cpp"),
                            "--func", "?%s@@" % f, "--all", "--", "/TP", "/O2"], capture_output=True, text=True, cwd=HERE).stdout
        m = re.search(r"\((\d+) symbols allocated before OptFuncExpr, \d+ events; replay: (\d+)/", r)
        keys.append(tuple(map(int, m.groups())) if m else None)
    check("R480: the bit test: +1 symbol before OptFuncExpr, +7 keys", (keys[1][0] - keys[0][0], keys[1][1] - keys[0][1])
          if None not in keys else keys, (1, 7))
    # R1150: bswap / rol (VC6 has no _byteswap_ulong / _byteswap_ushort intrinsic)
    p = procs(listing("R1150_bswap_rot.cpp"))
    has = lambda f, mn: any(x[2] == mn for x in instrs(next((v for k, v in p.items() if k.startswith("?%s@@" % f)), ""))[0])
    got = (has("shiftswap", "bswap"), has("maskswap", "bswap"), has("bsw", "bswap"), has("rotl8", "rol"),
           has("rotsh", "rol"), has("rotr", "ror"))
    new, old = (False, False, True, True, True, True), (False, False, True, True, False, False)
    check("R1150: shift swaps no bswap; intrinsic bswap; _rotl rol; shift rotates rol/ror (13.10: no)", got,
          {"14.00": new, "15.00": new, "13.10.3077": old, "13.10.3052": old,
           "13.00.9044": (False, False, False, True, False, False), "13.00.9466": old}[RKEY])
    # R1250: two tag temporaries are two loads, one tag twice one load
    p = procs(listing("R1250_tag_temps.cpp", "/EHsc"))
    loads = lambda f: sum(1 for x in instrs(next((v for k, v in p.items() if k.startswith("?%s@@" % f)), ""))[0]
                          if re.match(r"mov e\wx, DWORD PTR (\$T|_t\$)", x[3]))
    check("R1250: tag loads: two 2, twotmp 2, twosame 2, once 1", tuple(loads(f) for f in ("two", "twotmp", "twosame", "once")),
          (2, 2, 2, 1))
    # R1320: EH state 1 after a member-calling inlined constructor, 0 (eax) without a call
    asm = listing("R1320_eh_member_states.cpp", "/EHsc")
    p = procs(asm)
    st = lambda f: re.findall(r"mov\s+DWORD PTR __\$EHRec\$\[esp\+\d+\], (\w+)", p.get("?%s@@YAXXZ" % f, ""))[:1]
    check("R1320: f1 (Arr with a folded Grow call) state 1, f2 (no call) eax (0)", (st("f1"), st("f2")), (["1"], ["eax"]))
    check("R1320: byte state stores between states that share the upper bytes (f3)",
          bool(re.search(r"mov\s+BYTE PTR __\$EHRec\$", p.get("?f3@@YAXXZ", ""))), True)
    # R1310: the catch block follows the parent's ret inside the same function
    p = procs(listing("R1310_catch_after_ret.cpp", "/EHsc"))
    body = p.get("?f@@YAXPAUV@@H@Z", "")
    k_ret, k_catch = body.find("ret\t 0"), body.find("Tidy@V@@")
    check("R1310: f's catch block (Tidy, rethrow) after its ret, in the same function", 0 < k_ret < k_catch, True)


if lacking("rules"):
    skip("rules_misc_tests: rule probes (tests/data/rules)", lacking("rules"))
else:
    rules_misc_tests()


def r1280_x64_tests():
    """R1280 on cl 17.00 x64 (rules_xref.md, opt.md 8.1 item 6): tests/data/rules/R1280_x64_join.cpp. The first null
    test's `je` lands on the second test (the join kept) only in the *_orig forms; the *_ours forms go straight to the
    exit. GoptRedirectConstantCompareJump (GlobalOptimize, called from GoptConstantFoldCompareBlk) does it: once in
    direct_ours, never in the *_orig forms. Plain source keeps the join in two ways (no barrier): an inline accessor
    as an arm of the `?:` (accessor_orig: the listing is barrier_orig's), and a smart pointer whose member is swapped
    in only when it differs (swap_orig: the `new` result's null test lands on the constructor's test)."""
    asm = rule_compile("R1280_x64_join.cpp", "/GS-")
    if not asm:        # (the 19.38 toolchain copy has no C runtime headers: <intrin.h> wants malloc.h)
        skip("R1280 x64: jump threading at a null-check join (5 checks)", "R1280_x64_join.cpp does not compile with this toolchain copy")
        return

    def parse(f):
        """(instructions as (mnemonic, operands), label -> index) of function f's listing."""
        ins, labels = [], {}
        for l in rule_proc(asm, "?%s@@" % f).splitlines():
            m = re.match(r"^(\$\w+@\w+):", l)
            if m:
                labels[m.group(1)] = len(ins)
            m = re.match(r"^(?:  [0-9a-f]{5})?\t(?:[0-9a-f]{2} ?)+\t\s*(\w+)\t?\s*(.*)$", l)
            if m:
                ins.append((m.group(1), re.sub(r"\s+", " ", m.group(2).split(";")[0]).strip()))
        return ins, labels

    def first_je(f):
        """(the instruction the first conditional jump after the +136 load lands on, the instruction count)."""
        ins, labels = parse(f)
        k = next((j for j, x in enumerate(ins) if x[1].endswith("+136]")), None)
        if k is None:
            return None, len(ins)
        je = next((x for x in ins[k:] if x[0] in ("je", "jne")), ("", ""))
        t = labels.get(je[1].replace("SHORT ", ""))
        return (ins[t][0] if t is not None and t < len(ins) else None), len(ins)

    def kept_joins(f):
        """The number of `test R, R; je L` whose L is the same `test R, R` again (a null-check join kept)."""
        ins, labels = parse(f)
        n = 0
        for k in range(len(ins) - 1):
            a, b = ins[k], ins[k + 1]
            ops = a[1].split(", ")
            t = labels.get(b[1].replace("SHORT ", "")) if a[0] == "test" and b[0] in ("je", "jne") else None
            n += t is not None and len(ops) == 2 and ops[0] == ops[1] and t < len(ins) and ins[t] == a
        return n, len(ins)

    got = {f: first_je(f) for f in ("direct_ours", "if_ours", "copy_ours", "pred_barrier_ours", "barrier_orig",
                                    "accessor_orig", "accessor_if_ours")}
    check("R1280 x64: the first `je` lands on the join's test only with the barrier in the join (barrier_orig) or "
          "an inline accessor as the `?:` arm (accessor_orig)",
          [(f, got[f][0] == "test") for f in sorted(got)],
          [("accessor_if_ours", False), ("accessor_orig", True), ("barrier_orig", True), ("copy_ours", False),
           ("direct_ours", False), ("if_ours", False), ("pred_barrier_ours", False)])
    check("R1280 x64: barrier_orig and accessor_orig have direct_ours' instruction count (24)",
          (got["barrier_orig"][1], got["accessor_orig"][1], got["direct_ours"][1]), (24, 24, 24))
    def code(f):
        """f's instructions with jump labels replaced by the index of the instruction they mark."""
        ins, labels = parse(f)
        return [(m, re.sub(r"\$\w+@\w+", lambda x: "#%s" % labels.get(x.group(0)), o)) for m, o in ins]
    check("R1280 x64: accessor_orig's code is barrier_orig's", code("accessor_orig") == code("barrier_orig") != [], True)
    got = {f: kept_joins(f) for f in ("swap_orig", "swap_plain_ours", "swap_always_ours")}
    check("R1280 x64: smart pointer swapped in only when it differs keeps the new-expression's join (swap_orig); one "
          "variable (swap_plain_ours, same count) or an unconditional swap thread it",
          [(f, got[f]) for f in sorted(got)],
          [("swap_always_ours", (0, 25)), ("swap_orig", (1, 31)), ("swap_plain_ours", (0, 31))])
    redirect = "10162520"               # GoptRedirectConstantCompareJump in c2.dll 17.00.61030 (rebased with c2)
    n = [sum("GoptRedirectConstantCompareJump" in e for e in
             rule_trace("R1280_x64_join.cpp", "?%s@@" % f, redirect, "/O2", "/GS-"))
         for f in ("direct_ours", "barrier_orig", "accessor_orig", "swap_orig", "swap_plain_ours")]
    check("R1280 x64: GoptRedirectConstantCompareJump threads direct_ours and swap_plain_ours (1 call each), not "
          "barrier_orig, accessor_orig or swap_orig (0)", n, [1, 0, 0, 0, 1])


if lacking("rules"):
    skip("r1280_x64_tests: rule probe R1280_x64_join.cpp", lacking("rules"))
elif c2build.get("arch") == "x64":
    r1280_x64_tests()                   # x86 builds: R1280_jump_thread.cpp in rules_misc_tests


def tool_portability_tests():
    """T11: --func expansion (`Class::method` matches any enclosing namespace) and the case-insensitive toolchain
    lookup (c2build.tcpath) for a lower-case unpack on a case-sensitive filesystem. Pure Python, no compile."""
    import c2trace, helpersweep
    got = [c2trace.func_pat(p) for p in ("C::m", "N::C::m", "C::C", "C::~C", "::f", "m@C")]
    check("func_pat: ?m@C@, ?m@C@N@, ??0C@, ??1C@, ?f@@, unchanged", got,
          ["?m@C@", "?m@C@N@", "??0C@", "??1C@", "?f@@", "m@C"])
    got = [c2trace.func_match("C::m", n) for n in ("?m@C@@QAEXXZ", "?m@C@N@@QAEXXZ", "?m@C@O@N@@QAEXXZ", "?m@CC@@QAEXXZ",
                                                   "?m@D@C@@QAEXXZ")]
    check("func_match C::m: C, N::C, N::O::C yes; CC, C::D no", got, [True, True, True, False, False])
    src = "namespace N { struct C { int m(); }; }\nint N::C::m() { return 1; }\nint g() { return 2; }\n"
    fn = helpersweep.body_of(src, c2trace.func_decl("C::m"))
    check("helpersweep.body_of(func_decl('C::m')) finds N::C::m's definition", (fn[0], src[fn[2]:fn[3] + 1].strip()),
          ("m", "{ return 1; }"))
    d = tempfile.mkdtemp()
    for p in ("vc/bin", "vc/include", "sdk/lib"):
        os.makedirs(os.path.join(d, p))
    open(os.path.join(d, "vc", "bin", "c2.dll"), "w").close()
    real_exists = os.path.exists

    def cs_exists(p):                 # a case-sensitive filesystem: every component must match exactly
        p = os.path.abspath(p)
        if not p.startswith(d):
            return real_exists(p)
        cur = d
        for part in os.path.relpath(p, d).split(os.sep):
            if part == "." or part not in os.listdir(cur):
                return part == "."
            cur = os.path.join(cur, part)
        return True
    os.path.exists = cs_exists
    try:
        got = [os.path.relpath(c2build.tcpath(d, *a), d).replace(os.sep, "/") for a in (("VC/Bin/c2.dll",), ("VC", "INCLUDE"),
                                                                     ("SDK/Lib",), ("SDK/Include",))]
    finally:
        os.path.exists = real_exists
    check("tcpath on a case-sensitive lower-case unpack: vc/bin/c2.dll, vc/include, sdk/lib, missing kept as written",
          got, ["vc/bin/c2.dll", "vc/include", "sdk/lib", "sdk/Include"])
    got = os.path.relpath(c2build.tcpath(d, "VC/Bin/c2.dll"), d)      # this filesystem (macOS: case-insensitive)
    check("tcpath on this filesystem finds c2.dll", os.path.isfile(os.path.join(d, got)), True)


tool_portability_tests()


def build_table_names_tests():
    """Every build table carries every c2 function the tools hook (c2build.check_names; no compile). A fresh
    `c2build.py setup` has no work/index/<build>/c2.dll.csv (2026-12: a c2scope 13.10.3052 setup failed regmap and
    icount with "no c2 function @RewriteAsReal@4"); where this checkout has that index, nothing it resolves may be
    missing from the table and no absent_functions entry may be in it."""
    import c2build
    builds = sorted(f[:-5] for f in os.listdir(os.path.join(HERE, "tools", "c2builds")) if f.endswith(".json"))
    bad = [ln for b in builds for ln in c2build.names_report(b)]
    check("build tables: every hooked c2 function is in the table, no index read (%d tables)" % len(builds), bad, [])
    full = [b for b in builds if os.path.exists(c2build.index_path(b))]
    if not full:
        skip("build tables against the full index", "no work/index/<build>/c2.dll.csv here")
        return
    bad = [ln for b in full for ln in c2build.names_report(b, full=True)]
    check("build tables against the full index: none missing, no absent one indexed (%d)" % len(full), bad, [])
    t = {b: c2build.by_symbol(c2build.index_rows(b, full=False)) for b in ("13.10.3052", "15.00.30729.1")}
    check("build tables: 3052 @RewriteAsReal@4 / @FgDoLateFlowOpts@8, 15.00 by its PDB name, without the index",
          [c2build.lookup(t["13.10.3052"], "@RewriteAsReal@4") is not None,
           c2build.lookup(t["13.10.3052"], "@FgDoLateFlowOpts@8") is not None,
           c2build.lookup(t["15.00.30729.1"], "?FgDoLateFlowOpts@@YIXPAUtagFUNC@@W4FG_MERGE_ENUM@@@Z") is not None],
          [True, True, True])


build_table_names_tests()


def unittest_files_tests():
    """tests/test_*.py: unittest files (contributors' tests, c2scope PRs #15-#17, #26), each run as one check, each in a
    process of its own: a file may set C2_BUILD or import the tools for another build (test_realize_ppc_fixes.py sets
    6251 at import), which in this process would make every later x86 check compile with the Xbox cl."""
    import glob
    for f in sorted(glob.glob(os.path.join(HERE, "tests", "test_*.py"))):
        r = subprocess.run([sys.executable, "-B", "-m", "unittest", "discover", "-s", os.path.dirname(f), "-p",
                            os.path.basename(f), "-t", os.path.dirname(f)], cwd=HERE, capture_output=True, text=True)
        m = re.search(r"^Ran (\d+) tests?", r.stderr, re.M)
        bad = [] if r.returncode == 0 else re.findall(r"^(?:FAIL|ERROR): .*$", r.stderr, re.M) or [r.stderr[-300:]]
        check("%s: all %s unittest cases pass" % (os.path.basename(f), m.group(1) if m else "?"), bad, [])


unittest_files_tests()


def unit_tests():
    """T14: composed units (tools/unitcompose.py, tracer.md "Composed units") on a tiny fake f3decomp pack
    (tests/data/unit/pack) and a JSON spec: the composed text, the argv rewrite, the line map, one traced compile."""
    import unitcompose
    U = os.path.join(HERE, "tests", "data", "unit")
    cand, pack = os.path.join(U, "cand.cpp"), os.path.join(U, "pack")
    text, m = unitcompose.compose(unitcompose.load_spec("f3pack:" + pack), cand)
    ls = text.splitlines()
    want = ["#include <windows.h>", "#include <string.h>", '#include "%s"' % os.path.join(pack, "h_types.h"),
            '#include "%s"' % os.path.join(pack, "h_ext.h"), "", "int g_unit_total;", '#pragma optimize("", on)']
    check("f3pack: windows.h, hoisted <string.h>, pack headers in order, unit source, pragma, candidate",
          (ls[:7], ls[7].startswith("// candidate"), "#define UNIT_UNUSED" in text), (want, True, False))
    check("f3pack: candidate line 8 (Ext(&a)) is unit line 12; 12 maps back; a dropped line has none",
          (unitcompose.unit_line(8, m), unitcompose.cand_line(12, m), unitcompose.unit_line(3, m),
           unitcompose.label(12, m), unitcompose.label(3, m)), (12, 8, None, "8", "tu:3"))
    text2, m2 = unitcompose.compose(unitcompose.load_spec(os.path.join(U, "spec.json")), cand)
    check("spec: an inlined header maps to its own lines (h_types.h:4), the candidate after it",
          (unitcompose.label(5, m2), text2.count("#include"), unitcompose.offsets(m2)["delta"]),
          ("h_types.h:4", 2, 5))
    d = tempfile.mkdtemp()
    argv = ["tool.py", "slots", cand, "--f3pack", pack, "--unit-out", os.path.join(d, "u.cpp"), "--", "/W3"]
    env, act = os.environ.pop("C2TRACE_FUNC", None), unitcompose.ACTIVE
    try:
        unitcompose.take_argv(argv, quiet=True)
        got = (argv, os.environ.get("C2TRACE_FUNC"), os.path.isfile(os.path.join(d, "u.json")))
    finally:
        os.environ.pop("C2TRACE_FUNC", None)
        if env is not None:
            os.environ["C2TRACE_FUNC"] = env
        unitcompose.ACTIVE = act
    check("--f3pack: SRC -> the unit, --func and C2TRACE_FUNC from the symbol, pack flags before the user's",
          got, (["tool.py", "slots", os.path.join(d, "u.cpp"), "--func", "Unit_Sum", "--", "/MT", "/O2", "/GS",
                 "/EHsc", "/Gy", "/W3"], "Unit_Sum", True))
    # traced: slots prints the candidate's lines (a: first referenced on candidate line 8, q on 11), the composed
    # unit is kept next to the outputs
    out = tool("slots", cand, "--f3pack", pack, "--keep", os.path.join(d, "k"))
    got = sorted(re.findall(r"^\s+\d+\s+\d+\s+\d+\s+\d+\s+\d+\s+(_[aq]\$) (L\d+)", out, re.M))
    check("slots --f3pack: candidate lines (_a$ L8, _q$ L11), unit kept with --keep", (got, os.path.isfile(
        os.path.join(d, "k", "cand.unit.cpp"))), ([("_a$", "L8"), ("_q$", "L11")], True))


unit_tests()


def x64_mine_pairs_tests():
    """cl 17.00 x64 (NColor): effectmine mine / query read every variant through ncolsim (docs/c2/effectmine.md 8) and
    realize pairs / the x64 pair search (docs/c2/realize.md, "cl 17.00 x64"). On every build: the x64 effect types
    (offline). Under an x64 build table: effectmine on tests/data/effectmine.cpp (a copy is one candidate more live,
    an unused local one frame key, both code-neutral), the recovery of tests/data/effectmine17/pert_alias.cpp against
    effectmine.cpp's own compile (unalias: bdiff 0; query finds it in the database), `realize pairs` on
    tests/data/realize17/probes.cpp and the pair search of `realize edit` on realize17/pert.cpp against orig.cpp."""
    em = [sys.executable, os.path.join(HERE, "tools", "effectmine.py")]
    r = subprocess.run([sys.executable, "-c", "import sys; sys.path.insert(0, %r); import effectmine as E; print(' '.join("
                        "E.etype('R', s) for s in sys.argv[1:]))" % os.path.join(HERE, "tools"), "+app:n:1:2", "-app:s:3:1",
                        "live:3:-1", "live:1:+2", "index:p=5", "bucket:v=0", "blocks:9>12", "range:a", "new:rz_c",
                        "reg:n:rbx>rsi", "before:s:a"], capture_output=True, text=True, cwd=HERE)
    check("effectmine: the x64 effect strings' types (ncolsim's vocabulary)", r.stdout.split(),
          ["R.app+", "R.app-", "R.live-", "R.live+", "R.index", "R.bucket", "R.blocks", "R.range", "R.new", "R.reg",
           "R.before"])
    if _c2b.get("arch") != "x64":
        skip("effectmine / realize pairs on NColor (5 checks)", "x64 only")
        return
    import ncolsim, tsweep, c2trace

    def orig_of(src, func, flags, d):          # our own compile as the original: capstone of the listing's bytes
        run = ncolsim.NRun(src, c2trace.func_decl(func), flags, d)
        lst = tsweep.listing_instrs(run.asm, run.func)
        p = os.path.join(d, func + ".s")
        with open(p, "w") as f:
            for a_, (mn, ops) in zip(lst.addrs, tsweep.cs_text(lst)):
                f.write("+0x%x  %s  %s\n" % (a_, mn, ops))
        return p
    # the compile server has no x64 traced toolchain: effectmine refuses wine when a server is configured, so these
    # checks (of effectmine's logic, not of the server) compile here (as b54c133 does for the incsnap check)
    env = dict(os.environ, EFFECTMINE_DIR=tempfile.mkdtemp(prefix="em17test_"), EFFECTMINE_ALLOW_LOCAL="1")
    EMS = os.path.join(HERE, "tests", "data", "effectmine.cpp")
    r = subprocess.run(em + ["mine", EMS, "--func", "em__base", "--features", "regs,keys", "--eager-feats", "keys",
                             "--classes", r"^(copy|pad\.init\.top|decl\.extvar\.before)$", "--max-compiles", "40",
                             "--depth", "1", "--pairs", "0", "--jobs", "1"] + FLAGS,
                       capture_output=True, text=True, cwd=HERE, env=env)
    if VERBOSE:
        print(r.stdout[-3000:], r.stderr[-2000:])
    dbp = os.path.join(env["EFFECTMINE_DIR"], "effects.jsonl")
    db = [json.loads(l) for l in open(dbp)] if os.path.exists(dbp) else []
    cp = [x for x in db if x["cls"] == "copy" and x["ok"]]
    pad = [x for x in db if x["cls"] == "pad.init.top" and x["meta"].get("n") == 1 and x["ok"]]
    dec = [x for x in db if x["cls"] == "decl.extvar.before" and x["ok"]]
    check("effectmine x64: a copy is a new candidate kept live (live:B:+1), code 0; 1 unused local = 1 frame key; "
          "declarations before the function: null",
          (any("new:rz_c" in x["eff"]["R"] and any(re.match(r"live:\d+:\+1$", e) for e in x["eff"]["R"])
               and x["code"]["code"] == 0 for x in cp),
           [("keys:frame:+1" in x["eff"].get("K", []), x["code"]["ident"]) for x in pad],
           bool(dec) and all(x["null"] for x in dec)), (True, [(True, 0)], True))
    d = tempfile.mkdtemp(prefix="em17orig_")
    orig = orig_of(EMS, "em__base", FLAGS[1:], d)
    PA = os.path.join(HERE, "tests", "data", "effectmine17", "pert_alias.cpp")
    r = subprocess.run(em + ["mine", PA, "--func", "em__base", "--asm-vs", orig, "--want", "bdiff", "--features", "regs",
                             "--classes", r"^unalias$", "--max-compiles", "10", "--depth", "1", "--pairs", "0",
                             "--jobs", "1"] + FLAGS, capture_output=True, text=True, cwd=HERE, env=env)
    if VERBOSE:
        print(r.stdout[-3000:], r.stderr[-2000:])
    db = [json.loads(l) for l in open(dbp)] if os.path.exists(dbp) else []
    un = [x for x in db if x["cls"] == "unalias" and x["ok"] and x["src"] == PA]
    m = re.search(r"base rdiff (\d+), bdiff (\d+)\)", r.stdout)
    check("effectmine x64: the alias perturbation recovered against our own compile (unalias, bdiff 0)",
          (m and int(m.group(2)) > 0, any(x["code"].get("bdo") == 0 and "C.match" in x["types"] for x in un)),
          (not BUILD.startswith("19."), True))     # (cl 19.38 compiles the reference alias to the base's own code: bdiff 0)
    r = subprocess.run(em + ["query", PA, "--func", "em__base", "--asm-vs", orig, "--want", "bdiff", "--features",
                             "regs"] + FLAGS, capture_output=True, text=True, cwd=HERE, env=env)
    if BUILD.startswith("19."):
        skip("effectmine x64 query: the database's unalias record answers --want bdiff",
             "nothing to recover on cl 19.x: the perturbed source already compiles to the original's code")
    else:
        check("effectmine x64 query: the database's unalias record answers --want bdiff",
              bool(re.search(r"^\s+unalias\s+code\s+\d+ bag\s+\d+ rdiff 0 bdiff 0", r.stdout, re.M)), True)
    RZ = os.path.join(HERE, "tests", "data", "realize17")
    rz = [sys.executable, os.path.join(HERE, "tools", "realize.py")]
    r = subprocess.run(rz + ["pairs", os.path.join(RZ, "probes.cpp"), "--", "/O2", "/EHsc"], capture_output=True,
                       text=True, cwd=HERE)
    if VERBOSE:
        print(r.stdout[-3000:], r.stderr[-2000:])
    rows = dict(re.findall(r"^  (\w+)\s+code \d+ .*?inputs ((?:index:\S+ ?)+)\s+\[", r.stdout, re.M))
    check("realize pairs x64: declaration swaps are lifetime-index edits; ncolsim's registers = traced (3 of 3)",
          (rows.get("ps", "").split(), bool(re.search(r"traced on 3 of 3$", r.stdout, re.M))),
          (["index:s=4", "index:p=6"], True))
    d = tempfile.mkdtemp(prefix="rz17_")
    orig = orig_of(os.path.join(RZ, "orig.cpp"), "pr2", ["/O2", "/EHsc"], d)
    r = subprocess.run(rz + ["edit", os.path.join(RZ, "pert.cpp"), "--func", "pr2", "before:p:s", "before:q:t",
                             "--constructs", "swap,split", "--want-regs", "p=rdi,s=rsi,q=r14,t=r15", "--asm-vs", orig,
                             "--keep", os.path.join(d, "k"), "--", "/O2", "/EHsc"], capture_output=True, text=True, cwd=HERE)
    if VERBOSE:
        print(r.stdout[-3000:], r.stderr[-2000:])
    check("realize edit x64, two order edits: the pair search combines both swaps, predicted, bdiff 0 (pert -> orig)",
          (bool(re.search(r"^  pr\d+\s+code \d+ regs \d+  rdiff 0 bdiff 0  pred ok ", r.stdout, re.M)),
           "FOUND (pair search)" in r.stdout), (True, True))

    # realize --from-c2force (realize.md "--from-c2force"): the reg lines of a c2force file as the wanted registers
    r = subprocess.run(rz + ["edit", os.path.join(RZ, "pert.cpp"), "--func", "pr2", "--from-c2force",
                             os.path.join(RZ, "pert.c2force"), "--constructs", "swap,split", "--asm-vs", orig,
                             "--keep", os.path.join(d, "k2"), "--", "/O2", "/EHsc"], capture_output=True, text=True,
                       cwd=HERE)
    if VERBOSE:
        print(r.stdout[-3000:], r.stderr[-2000:])
    check("realize --from-c2force x64: the directive file's reg lines are the wants; the pair search finds bdiff 0",
          ("wants p=rdi,s=rsi,q=r14,t=r15" in r.stdout, "FOUND (pair search)" in r.stdout), (True, True))


x64_mine_pairs_tests()


def x64_merges_tests():
    """c2merges.py on cl 17.00 x64 from a kept log (tests/data/merges17/tailmerge.log: `C2TRACE_FUNC= c2trace.py merges
    tests/data/tailmerge.c --func c1 --keep DIR -- /O2` under --c2 17.00; the worker threads' events interleave and are
    demuxed by `# thread N`); docs/c2/il_fg.md 7.5, port-1700.md 6."""
    env = dict(os.environ, C2_BUILD="17.00")
    log = os.path.join(HERE, "tests", "data", "merges17", "tailmerge.log")
    got = {}
    for fn_ in ("c1", "c2", "c3", "r1", "r2"):
        r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "c2trace.py"), "merges", "--from", log,
                            "--func", fn_], capture_output=True, text=True, cwd=HERE, env=env)
        m = re.search(r"^tail \S+: (\d+) pair\(s\)(?:, (\d+) merged)?", r.stdout, re.M)
        got[fn_] = (int(m.group(2) or 0) if m else None, r.stdout)
    check("merges x64: merged pairs per function (c1 c2 c3 r1 r2; r1: `lea rcx` is fixed by the convention)",
          [got[k][0] for k in ("c1", "c2", "c3", "r1", "r2")], [2, 1, 2, 2, 2])
    check("merges x64: twins f1/f2 stop the walk at the call; the size rule's total read at its probe",
          ("1 matched: stop: call target f2 / f1; size 12 <= 20" in got["c2"][1],
           "5 matched: merged; size 24 > 20" in got["c1"][1]), (True, True))


x64_merges_tests()


def c2force_x64_1938_tests():
    """c2force's core kinds on cl 19.38 x64 (docs/c2/port-1938.md): each applied on tests/data/c2force/f1938.cpp."""
    if not BUILD.startswith("19.38"):
        return
    src = os.path.join(HERE, "tests", "data", "c2force", "f1938.cpp")
    got = []
    for fn_, d in (("?f@@YAHPEAHHH@Z", "reg:x=r14"), ("?g@@YANPEANH@Z", "reg:x=xmm8"), ("?f@@YAHPEAHHH@Z", "prio:x=first"),
                   ("?f@@YAHPEAHHH@Z", "spill:x"), ("?f@@YAHPEAHHH@Z", "swap:0"), ("?f@@YAHPEAHHH@Z", "speed:off")):
        r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "c2force.py"), src, "--func", fn_, "--force", d,
                            "--", "/O2"], capture_output=True, text=True, cwd=HERE)
        got.append((d, bool(re.search(r"^# (SUMMARY: )?1 applied", r.stdout, re.M)), "refused" in r.stdout.lower()))
    check("c2force 19.38: reg (integer, xmm), prio, spill, swap, speed each applied",
          got, [(d, True, False) for d in ("reg:x=r14", "reg:x=xmm8", "prio:x=first", "spill:x", "swap:0", "speed:off")])


c2force_x64_1938_tests()


def calleevis_tests():
    """tools/calleevis.py (docs/c2/calleevis.md): tests/data/calleevis/base.cpp against orig.cpp's own compile, where
    S::get has a body: the stand-in for get gives the original's code, the one for peek changes nothing."""
    if X64 or ARCH:
        return
    d = tempfile.mkdtemp(prefix="calleevis_")
    D = os.path.join(HERE, "tests", "data", "calleevis")
    asm = os.path.join(d, "orig.asm")
    subprocess.run([sys.executable, os.path.join(HERE, "tools", "msvc.py"), "cl", "/nologo", "/c", "/O2", "/TP", "/FAsc",
                    "/Fa" + asm, "/Fo" + os.path.join(d, "orig.obj"), os.path.join(D, "orig.cpp")], capture_output=True, cwd=HERE)
    import tsweep
    lst = tsweep.listing_instrs(asm, "?f@@YAHPAUS@@H@Z")
    with open(os.path.join(d, "orig.s"), "w") as f:
        f.writelines("+0x%x  %s  %s\n" % (a_, mn, ops) for a_, (mn, ops) in zip(lst.addrs, tsweep.cs_text(lst)))
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "calleevis.py"), os.path.join(D, "base.cpp"), "--func",
                        "?f@@YAHPAUS@@H@Z", "--asm-vs", os.path.join(d, "orig.s"), "--", "/TP"], capture_output=True,
                       text=True, cwd=HERE)
    if VERBOSE:
        print(r.stdout[-2000:], r.stderr[-1000:])
    rows = {m.group(3).strip(): (int(m.group(1)), int(m.group(2))) for m in re.finditer(
        r"^ +(\d+) +(\d+) +\d+  (.*?)(?:  <- (?:BETTER|worse))?$", r.stdout, re.M)}
    base = re.search(r"rdiff (\d+), bdiff (\d+) against the original; 2 direct C\+\+ callees, 0 with a body", r.stdout)
    check("calleevis: a stand-in body for S::get gives the original's code, one for S::peek nothing, both at once the same",
          (bool(base) and int(base.group(2)) > 0, rows.get("S::get(int)"), rows.get("S::peek(void) const") == (
              int(base.group(1)), int(base.group(2))) if base else None, rows.get("all 2 at once"),
           "callee bodies matter here" in r.stdout), (True, (0, 0), True, (0, 0), True))
    outs = []
    for sub in ("real_ok", "real_end", "real_drop", "real_decl", "real_hdr"):
        q = subprocess.run([sys.executable, os.path.join(HERE, "tools", "calleevis.py"), os.path.join(D, "base.cpp"), "--func",
                            "?f@@YAHPAUS@@H@Z", "--asm-vs", os.path.join(d, "orig.s"), "--real", os.path.join(D, sub), "--",
                            "/TP"], capture_output=True, text=True, cwd=HERE)
        outs.append(q.stdout[q.stdout.find("real bodies (--real)"):])
        if VERBOSE:
            print(outs[-1][:1500], q.stderr[-500:])
    check("calleevis --real: S::get's body is found in another source and so is the undeclared free function it calls; "
          "a body that calls a function without one is reported as the end of the chain",
          (bool(re.search(r"^ +\d+ +\d+ +\d+  S::get\(int\): 2 real bodies", outs[0], re.M)),
           "twice()  [" in outs[0] and "twice.cpp:3]" in outs[0], "stays declared" in outs[0],
           bool(re.search(r"S::get\(int\): 1 real body  <- the stand-in's 0 / 0 is NOT reached", outs[1])),
           "stays declared: ext(int) (no body in --real's sources)" in outs[1]), (True, True, False, True, True))
    check("calleevis --real: a pulled body that does not compile in this unit is left declared and the row still has a "
          "result; of two definitions the one that is not inline is taken; a global the body names is declared from its file",
          (bool(re.search(r"^ +\d+ +\d+ +\d+  S::get\(int\): 1 real body", outs[2], re.M)), "t.cpp:2, first of 2 definitions]" in outs[2],
           bool(re.search(r"stays declared: S::peek\(void\) const \(its body does not compile in this unit: C2065", outs[2])),
           bool(re.search(r"S::get\(int\): 2 real bodies", outs[3])),
           "declared for them (from the body's file): extern int g_tab[4];" in outs[3], "stays declared" in outs[3]),
          (True, True, True, True, True, False))
    check("calleevis --real: a global of a type the unit lacks: the body's file's header that has it is included; a "
          "missing declaration that cannot be found is said with what was searched",
          (bool(re.search(r"S::get\(int\): 2 real bodies", outs[4])), 'declared for them (from the body\'s file): #include "tab.h"' in outs[4],
           "no declaration of hidden_ in s.cpp or the 0 headers" in outs[2]), (True, True, True))


calleevis_tests()


def schedwant_cuts_tests():
    """schedwant.py --cuts (docs/c2/sched.md rule 2): tests/data/schedcut.cpp is one straight block of more than 162
    tuples: two regions end at the 81-tuple limit; on 13.10 the parentheses of line 5 are OPPAREN tuples without code."""
    if X64 or ARCH:
        return
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "schedwant.py"), os.path.join(HERE, "tests", "data",
                        "schedcut.cpp"), "--cuts", "--", "/O2", "/TP"], capture_output=True, text=True, cwd=HERE)
    if VERBOSE:
        print(r.stdout[-1500:], r.stderr[-500:])
    par = re.search(r"region 0: cut after 81 tuples\n   tuples that emit no code: (.*)", r.stdout)
    check("schedwant --cuts: the regions the 81-tuple limit ended, the code-less tuples with their source line",
          ("2 region(s) cut by the 81-tuple limit in 1 function(s)" in r.stdout, r.stdout.count("after the cut: f"),
           par.group(1) if par and BUILD.startswith("13.10") else None),
          (True, 2, "lex 3 OPPAREN (source line 5), lex 5 OPPAREN (source line 5)" if BUILD.startswith("13.10") else None))


schedwant_cuts_tests()


def schedwant_local_store_tests():
    """schedwant on a store to a local pinned before pointer loads (sched.md "How to move an instruction"): the points-at
    sets count scopes. tests/data/schedlocal: angle in the function's scope beside an escaped local, against angle in a
    block of its own (cl 13.10: the store's edge to the first load is gone)."""
    if X64 or ARCH or not BUILD.startswith("13.10"):
        return
    D = os.path.join(HERE, "tests", "data", "schedlocal")
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "schedwant.py"), os.path.join(D, "same_scope.cpp"),
                        "--func", "?f@@YAXH@Z", "--want-src", os.path.join(D, "own_block.cpp"), "--", "/O2", "/TP"],
                       capture_output=True, text=True, cwd=HERE)
    if VERBOSE:
        print(r.stdout[-1500:], r.stderr[-500:])
    check("schedwant: unalias of a load that a local's store pins names the store and the scope rule",
          (bool(re.search(r"WANTED unalias:11\s*$", r.stdout, re.M)), "node 8 is a store to a local" in r.stdout,
           "inline wrapper" in r.stdout), (True, True, True))


schedwant_local_store_tests()


def neartriage_hint_tests():
    """neartriage.py count class: two shapes that are a declaration, not an edit of the body (tests/data/neartriage_hints)."""
    D = os.path.join(HERE, "tests", "data", "neartriage_hints")
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "neartriage.py"), os.path.join(D, "orig.s"),
                        os.path.join(D, "draft.s")], capture_output=True, text=True, cwd=HERE)
    check("neartriage count: `mov ecx, X` before a call on one side = a thiscall callee; `xor edx, edx` + `or eax, edx` "
          "after a mask = a 64-bit field", ("only the original loads ecx (`mov ecx, esi`) right before the direct call at 0x1015" in r.stdout,
                                            "a test of a 64-bit value" in r.stdout), (True, True))


neartriage_hint_tests()


def neartriage_saved_tests():
    """c2scope neartriage (tools/c2rs/crates/neartriage) against saved answers, no compile."""
    r = subprocess.run([sys.executable, os.path.join(HERE, "tests", "neartriage_saved.py")], capture_output=True, text=True, cwd=HERE)
    m = re.search(r"^neartriage_saved: (\d+) of (\d+) the same", r.stdout, re.M)
    check("neartriage: the saved answers (tests/neartriage_saved.py: verdicts, regions, by-case, batch, listing on "
          "synthetic listings and compiles of the fixtures)", bool(m) and m.group(1) == m.group(2), True)


neartriage_saved_tests()


def sumorder_tests():
    """tools/sumorder.py on tests/data/sumorder/sum.cpp (own source): the original is the same function with one helper
    call's parameters reversed. The search finds that edit (bdiff 0) and leaves nothing but the best source behind."""
    if ARCH or not BUILD.startswith(("13.10", "14.00")):
        return
    src, fn = os.path.join(HERE, "tests", "data", "sumorder", "sum.cpp"), "?turn_all@Shape@@QAEXABUM@@H@Z"
    with tempfile.TemporaryDirectory(prefix="sumorder_") as d:
        s = open(src).read()
        h = s[s.index("inline V turn("):s.index("struct Shape")]
        s = s.replace("struct Shape", h.replace("turn(const M& m, const V& p)", "turn_r(const V& p, const M& m)") +
                      "struct Shape").replace("recs[i].p = turn(m, recs[i].p)", "recs[i].p = turn_r(recs[i].p, m)")
        o_src, o, out = (os.path.join(d, x) for x in ("orig.cpp", "orig.s", "out"))
        open(o_src, "w").write(s)
        run = lambda t, *a: subprocess.run([sys.executable, os.path.join(HERE, "tools", t)] + list(a) + ["--", "/O2"],
                                           capture_output=True, text=True, cwd=HERE)
        run("opsites.py", "orig", o_src, "--func", fn, "--out", o)
        r = run("sumorder.py", src, "--func", fn, "--asm-vs", o, "--out", out, "--classes", "helper-params,op-swap",
                "--depth", "1")
        if VERBOSE:
            print(r.stdout[-2000:], r.stderr[-800:])
        check("sumorder: the reversed-parameter copy is found (bdiff 0), only the best source is left",
              (r.returncode, bool(re.search(r"# best: bdiff \d+ -> 0, WRONG \d+ -> 0: helper-params at line 24", r.stdout)),
               sorted(os.listdir(out)) if os.path.isdir(out) else None), (0, True, ["best_sum.cpp"]))


sumorder_tests()


def opsites_sse_nary_tests():
    """opsites.nary on a sum whose steps are SSE instructions (no linear result to follow): a status, not a KeyError
    (Spore 0x00d6b020, reported by the spore-decomp session). tests/data/opsites/sse_nary.cpp against the listing of
    the same sum written in another order."""
    if X64 or ARCH or BUILD.startswith("13."):
        return
    d = tempfile.mkdtemp(prefix="opsse_")
    D = os.path.join(HERE, "tests", "data", "opsites")
    fl = ["/O2", "/TP", "/arch:SSE2", "/fp:fast"]
    asm = os.path.join(d, "o.asm")
    subprocess.run([sys.executable, os.path.join(HERE, "tools", "msvc.py"), "cl", "/nologo", "/c"] + fl + [
        "/FAsc", "/Fa" + asm, "/Fo" + os.path.join(d, "o.obj"), os.path.join(D, "sse_nary_orig.cpp")], capture_output=True, cwd=HERE)
    o = orig_from_listing(asm, "?f@@YAMPBMMM@Z", os.path.join(d, "orig.s"))
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "symkeys.py"), "sites", os.path.join(D, "sse_nary.cpp"),
                        "--func", "?f@@YAMPBMMM@Z", "--asm-vs", o, "--"] + fl, capture_output=True, text=True, cwd=HERE)
    if VERBOSE:
        print(r.stdout[-1200:], r.stderr[-600:])
    check("opsites: an n-ary sum with an SSE step is reported, not a KeyError",
          ("Traceback" in r.stderr, bool(re.search(r"OPADD\s+n-ary", r.stdout)),
           "has no result we can follow" in r.stdout), (False, True, True))


opsites_sse_nary_tests()


def callset_tests():
    """tools/callset.py (docs/c2/callset.md): tests/data/callset/orig.cpp calls Q::mul three times and expands Q::dot;
    draft.cpp the reverse. The original's listing gets addresses for its call targets, as a game's has."""
    if X64 or ARCH:
        return
    d = tempfile.mkdtemp(prefix="callset_")
    D = os.path.join(HERE, "tests", "data", "callset")
    for v in ("orig", "draft"):
        subprocess.run([sys.executable, os.path.join(HERE, "tools", "msvc.py"), "cl", "/nologo", "/c", "/O2", "/TP", "/FAsc",
                        "/Fa" + os.path.join(d, v + ".asm"), "/Fo" + os.path.join(d, v + ".obj"), os.path.join(D, v + ".cpp")],
                       capture_output=True, cwd=HERE)
    import tsweep
    lst = tsweep.listing_instrs(os.path.join(d, "orig.asm"), "?f@@YAMPBUQ@@0H@Z")
    names, rows = {}, []
    for a_, (mn, ops), raw in zip(lst.addrs, tsweep.cs_text(lst), lst):
        if mn == "call":
            ops = "0x%x" % (0x500000 + 0x1000 * names.setdefault(raw[1], len(names)))
        rows.append("%08x %s %s\n" % (0x401000 + a_, mn, ops))
    with open(os.path.join(d, "orig.s"), "w") as f:
        f.writelines(rows)
    got = []
    for dr in ("draft.asm", "draft.obj"):
        r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "callset.py"), os.path.join(d, "orig.s"),
                            os.path.join(d, dr), "--func", "?f@@YAMPBUQ@@0H@Z"], capture_output=True, text=True, cwd=HERE)
        if VERBOSE:
            print(r.stdout[-900:], r.stderr[-400:])
        # (cl 13.10 keeps one of the three mul calls in the draft: `?mul.. = 0x500000  3  1`)
        got.append((bool(re.search(r"0x500000(?: \(never aligned with a draft call\))?\s+3\s+[01]\s", r.stdout)),
                    bool(re.search(r"\?dot@Q@@QBEMABU1@@Z \(never aligned\)\s+0\s+2", r.stdout)),
                    bool(re.search(r"\?ext@@YAHH@Z = 0x501000\s+1\s+1", r.stdout))))
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "callset.py"), os.path.join(D, "pad_orig.s"),
                        os.path.join(D, "pad_draft.s")], capture_output=True, text=True, cwd=HERE)
    check("callset: a pad run before the calls (one row for the aligner, two in the listing) does not shift the pairing "
          "(reported with this repro by the spore-decomp session)",
          ("0 callee(s) with another count" in r.stdout, "0x500200 = 0x500200" in r.stdout), (True, True))
    check("callset: per callee the calls of the original and of the draft, names paired through the aligned calls "
          "(listing and object)", got, [(True, True, True)] * 2)


callset_tests()


def addrwhy17_tests():
    """addrwhy.py on cl 17.00 x64 (docs/c2/symkeys.md 14): tests/data/addr17/scaled.cpp (`[rax+rcx*8]`: NColor's local
    priority gives the loaded base rax first) and unscaled.cpp (`[rdi+rdx+0x10]`: the folded OPADD's sort, K25), each
    against our own listing with base and index exchanged (verdict swap)."""
    if not X64:
        skip("addrwhy x64: base / index decisions", "x64 builds only (C2_BUILD=17.00)")
        return
    D = os.path.join(HERE, "tests", "data", "addr17")
    new = BUILD.startswith("19.")
    aw = [sys.executable, os.path.join(HERE, "tools", "addrwhy.py")]
    d = tempfile.mkdtemp(prefix="aw17_")
    out = {}
    for name, a_, b_ in (("scaled", "[rax + rdx*8]" if new else "[rax + rcx*8]", "[rdx + rax*8]" if new else "[rcx + rax*8]"),
                         ("unscaled", "[rdi + rdx + 0x10]",
                                                                        "[rdx + rdi + 0x10]")):
        k = os.path.join(d, name)
        r = subprocess.run(aw + [os.path.join(D, name + ".cpp"), "--func", "f1", "--keep", k, "--no-sorts", "--",
                                 "/O2", "/GS-", "/MD", "/GR"], capture_output=True, text=True, cwd=HERE)
        txt = open(os.path.join(k, "ours.s")).read()
        sw = os.path.join(d, name + "_orig.s")
        open(sw, "w").write(txt.replace(a_, b_))
        r = subprocess.run(aw + [os.path.join(D, name + ".cpp"), "--func", "f1", "--asm-vs", sw, "--keep", k, "--",
                                 "/O2", "/GS-", "/MD", "/GR"], capture_output=True, text=True, cwd=HERE)
        if VERBOSE:
            print(r.stdout[-3000:], r.stderr[-2000:])
        out[name] = r.stdout
    s_ = out["scaled"]
    check("addrwhy x64 scaled: NColor decides; the base (shorter range) is processed first and takes rax",
          (bool(re.search(r"\[swap\]", s_)), "decision: NColor" in s_,
           bool(re.search(r"^  base  \S+\s+local, .*-> rax$", s_, re.M)),
           bool(re.search(r"^  index \S+\s+local, .*-> %s$" % ("rdx" if new else "rcx"), s_, re.M))), (True, True, True, True))
    u = out["unscaled"]
    check("addrwhy x64 unscaled: the folded OPADD's sort K25 decides (swap line), the load operand's address is codegen's",
          (bool(re.search(r"cmp dword ptr \[rdi \+ rdx \+ 0x10\], 0\n.*\[swap\]", u)),
           bool(re.search(r"^    c2force \(oracle, not a match\): `swap \S+ 25`", u, re.M)),
           bool(re.search(r"^  K 20 line %d OPADD memory" % (9 if new else 7), u, re.M))),
          (True, not new, True))                   # (19.38: no c2force, so no oracle line; its index register is rdx)


addrwhy17_tests()


def addrwhy86_tests():
    """addrwhy.py on the x86 builds (docs/c2/symkeys.md 14.3): tests/data/addr86/addr86.cpp f1 against our own listing
    with the scaled address's and the folded add's base and index exchanged. Scaled `[eax + edx*4]`: codegen puts the
    scaled value in the index, the registers are RegAssign's picks (`scratch` lines); `[edi + eax]`: the folded OPADD's
    sort K13 (made by the optimiser on line 0, its tuple reused: paired by its named operand `_k`), and `swap F 13`
    gives the original's instruction (the oracle compile)."""
    if X64 or ARCH == "ppc" or lacking("regs", "scratch", "symkeys"):
        skip("addrwhy x86: base / index decisions", "x86 builds with regs, scratch and symkeys")
        return
    src = os.path.join(HERE, "tests", "data", "addr86", "addr86.cpp")
    aw = [sys.executable, os.path.join(HERE, "tools", "addrwhy.py")]
    cl = ["--", "/O2", "/GS-", "/MD"]
    d = tempfile.mkdtemp(prefix="aw86_")
    k = os.path.join(d, "k")
    subprocess.run(aw + [src, "--func", "f1", "--keep", k, "--no-sorts"] + cl, capture_output=True, text=True, cwd=HERE)
    txt = open(os.path.join(k, "ours.s")).read() if os.path.exists(os.path.join(k, "ours.s")) else ""
    sw = re.sub(r"\[(e\w\w) \+ (e\w\w)\*4\]", r"[\2 + \1*4]", txt, count=1)
    sw = re.sub(r"(movsx \w+, byte ptr )\[(e\w\w) \+ (e\w\w)\]", r"\1[\3 + \2]", sw, count=1)
    orig = os.path.join(d, "orig.s")
    open(orig, "w").write(sw)
    r = subprocess.run(aw + [src, "--func", "f1", "--asm-vs", orig, "--keep", os.path.join(d, "k2")] + cl,
                       capture_output=True, text=True, cwd=HERE)
    o = r.stdout
    if VERBOSE:
        print(o[-4000:], r.stderr[-2000:])
    can = lambda kind: _c2b.table() is None or bool((_c2b.get("force") or {}).get(kind))     # (13.00.9044 has no c2force)
    check("addrwhy x86 scaled: codegen fixes the roles, RegAssign's picks the registers (two scratch lines)",
          (bool(re.search(r"\*4\]\n\s+orig .*\[swap\]", o)), "decision: codegen puts the scaled value in the index" in o,
           len(re.findall(r"`scratch \S+ t\d+ e\wx`", o)) >= 2), (True, True, can("scratch")))
    check("addrwhy x86 unscaled: the folded add's sort K13 (line 0, paired by `_k`) WRONG, and the lea's K12 right",
          (bool(re.search(r"^  K 13 line \d+ OPADD WRONG: \$o\d+ \(key \d+\), _k", o, re.M)),
           bool(re.search(r"^    c2force \(oracle, not a match\): `swap \S+ 13`", o, re.M)),
           bool(re.search(r"^  K 12 line 4 OPADD right: _p", o, re.M))), (True, can("swap"), True))
    if _c2b.table() is not None and not (_c2b.get("force") or {}).get("swap"):
        skip("addrwhy x86: the oracle `swap F 13`", "no swap decision point in this build's table (force.swap)")
        return
    fk = os.path.join(d, "f")
    subprocess.run([sys.executable, os.path.join(HERE, "tools", "c2force.py"), src, "--func", "f1", "--force", "swap:13",
                    "--keep", fk] + cl, capture_output=True, text=True, cwd=HERE)
    fa = os.path.join(fk, "forced", "addr86.asm")
    fl = open(fa, errors="replace").read() if os.path.exists(fa) else ""
    want = re.search(r"movsx \w+, byte ptr (\[\w+ \+ \w+\])", sw)
    check("addrwhy x86: the oracle `swap F 13` gives the original's folded address",
          bool(want and re.search(r"movsx\s+\w+, BYTE PTR \[%s\+%s\]" % tuple(re.findall(r"e\w\w", want.group(1))), fl)),
          True)


addrwhy86_tests()


def addrwhy_x360_tests():
    """addrwhy.py on both Xbox 360 builds (docs/c2/symkeys.md 14.4): tests/data/addrppc/addrppc.cpp. Every X-form
    address of f1 and g is tied to the pass-2 sort of its folded add (rA its first operand), f3's to a 3-operand
    chain, and g against our own words with rA and rB exchanged in two of them gives two `swap` verdicts."""
    if ARCH != "ppc":
        skip("addrwhy Xbox 360: rA / rB of indexed addresses", "Xbox 360 builds only (C2_BUILD=6251 / xbox360)")
        return
    src = os.path.join(HERE, "tests", "data", "addrppc", "addrppc.cpp")
    aw = [sys.executable, os.path.join(HERE, "tools", "addrwhy.py")]
    d = tempfile.mkdtemp(prefix="awppc_")
    outs = {}
    for fn in ("f1", "f3", "?g@"):
        k = os.path.join(d, fn.strip("?@"))
        r = subprocess.run(aw + [src, "--func", fn, "--keep", k, "--", "/O2"], capture_output=True, text=True, cwd=HERE)
        outs[fn] = r.stdout
        if VERBOSE:
            print(r.stdout[-3000:], r.stderr[-1500:])
    sites = sum(len(re.findall(r"^\+0x", o, re.M)) for o in outs.values())
    zero = sum(o.count("decision: codegen (rA = 0") for o in outs.values())
    paired = sum(len(re.findall(r"^  K \d+ pass 2", o, re.M)) for o in outs.values())
    check("addrwhy x360: every two-register X-form address paired with its folded add's sort; f3 a 3-operand chain",
          (sites >= 12, paired == sites - zero, "a chain of 3 operands" in outs["f3"]), (True, True, True))
    rows = [l.split(None, 2) for l in open(os.path.join(d, "g", "ours.s"))] if os.path.exists(os.path.join(d, "g", "ours.s")) else []
    xs = [int(a_, 16) for a_, _w, t in rows if re.match(r"(lvx128|lhzx) ", t)][:2]
    with open(os.path.join(d, "g_sw.txt"), "w") as fh:
        for a_, w_, _t in rows:
            x = int(w_, 16)
            if int(a_, 16) in xs:
                ra, rb = (x >> 16) & 31, (x >> 11) & 31
                x = (x & ~(0x1f << 16) & ~(0x1f << 11)) | (rb << 16) | (ra << 11)
            fh.write("%s %08x\n" % (a_, x))
    r = subprocess.run(aw + [src, "--func", "?g@", "--asm-vs", os.path.join(d, "g_sw.txt"), "--keep",
                             os.path.join(d, "g2"), "--", "/O2"], capture_output=True, text=True, cwd=HERE)
    # the first (`base + i`, equal SU) gets a levers site; the second (`i*16 + v`) is SU's: no key edit flips it
    check("addrwhy x360: our words with rA / rB exchanged in two X-forms: two swap verdicts, a levers site for the "
          "key-decided one, `SU decides` for the other",
          (r.stdout.count("[swap]"), len(re.findall(r"^    wanted: .* --site '\d+:", r.stdout, re.M)),
           len(re.findall(r"^    wanted: .* SU decides", r.stdout, re.M))), (2, 1, 1))


addrwhy_x360_tests()


def symkeys_x360_hash_tests():
    """OptLeftWeightTree's operand hashes on 14.00.6251 (docs/c2/symkeys.md 14.5), tests/data/addrppc/hash6251.cpp:
    a virtual call's result hashes (hn << 8) + 8 + 2*hn + 0x8B mod 2^16 (object key 254 wraps below key 250's), a
    memory leaf fold(d) + 8 + (hash(base) << 8) (a value-numbering temporary's base: key & 3; a named one: h16)."""
    if ARCH != "ppc" or _c2b.name() != "14.00.6251-xbox360":
        skip("symkeys x360: call-result and memory-leaf hashes", "the Xbox 360 build 6251 only (C2_BUILD=6251)")
        return
    src = os.path.join(HERE, "tests", "data", "addrppc", "hash6251.cpp")
    keys = symkeys("keys", src, "--func", "callwrap", "--", "/O2")
    ka = re.search(r"^\s*(\d+) frame \d+\s+a\s", keys, re.M)
    kb = re.search(r"^\s*(\d+) frame \d+\s+b\s", keys, re.M)
    ka, kb = (int(ka.group(1)) if ka else None), (int(kb.group(1)) if kb else None)

    def hcall(k):
        hn = ((k & 0x7ff) << 5) ^ (k >> 11)
        return ((hn << 8) + 8 + 2 * hn + 0x8B) & 0xffff
    out = symkeys("sites", src, "--pass", "2", "--", "/O2")
    blk = out.split("####")
    cw = next((b for b in blk if "callwrap" in b), "")
    hs = re.findall(r"SU8 n\d+ h([0-9a-f]{4})", cw)
    check("symkeys x360: slot-0 call results hash hcall(key); key 254 wraps to h0013, below key 250 (sorted first)",
          (ka, kb, hs), (254, 250, ["%04x" % hcall(250), "%04x" % hcall(254)]))
    il = next((b for b in blk if "i_loop" in b), "")
    fn = next((b for b in blk if "f_named" in b), "")
    check("symkeys x360: memory leaves fold(d) + 8 + (hash(base) << 8): temp base key 165 -> h4008, named p / q -> "
          "h4008 / h2008", (bool(re.search(r"2nd mem\s+SU0 n1 h4008", il)),
                            bool(re.search(r"1st mem\s+SU0 n1 h4008\s+2nd mem\s+SU0 n1 h2008", fn))), (True, True))


symkeys_x360_hash_tests()


def symkeys_x360_order_tests():
    """Predicted operand and call orders on 14.00.6251 (docs/c2/symkeys.md 14.5 to 14.7), our own functions
    tests/data/addrppc/order6251.cpp and hash6251.cpp: the weight trees re-weigh a call result under an edit, the
    evaluation order of nodes no sort touches, move: / name:, an export's own build, and FIX / BREAK against an
    original (order6251.cpp's `two` compiled with /DFIXED stands in for it)."""
    if ARCH != "ppc" or _c2b.name() != "14.00.6251-xbox360":
        skip("symkeys x360: predicted call and operand orders (10 checks)", "the Xbox 360 build 6251 only (C2_BUILD=6251)")
        return
    D = os.path.join(HERE, "tests", "data", "addrppc")
    src, h6 = os.path.join(D, "order6251.cpp"), os.path.join(D, "hash6251.cpp")
    d = tempfile.mkdtemp(prefix="ord6251_")
    call = lambda out: re.findall(r"flip pass 2 line \d+ (\S+): was 1st (?:t\d+ = )?(\w+\(\w)", out)

    def sk(args, **env):
        e = {k: v for k, v in dict(os.environ, **env).items() if v is not None}
        r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "symkeys.py")] + list(args), capture_output=True,
                           text=True, cwd=HERE, env=e)
        if VERBOSE:
            print(r.stdout[-3000:], r.stderr[-2000:])
        return r.stdout, r.stderr
    js = os.path.join(d, "h.json")
    sk(["export", h6, "--func", "callwrap", "--out", js, "--", "/O2"])
    w = ["whatif", "--from", js, "--func", "callwrap", "add:frame@b:4"]
    rs = sk(w)[0]
    check("symkeys x360 whatif: 4 keys before b flip the call order (b first at 250 / 254, a at 254 / 258)",
          call(rs), [("OPADD", "call(b")])
    out, err = sk(["whatif", "--from", js, "--func", "callwrap", "add:hash@b:4"], C2_BUILD="14.00")
    check("symkeys --from: an export is replayed under its own build whatever C2_BUILD says; add:hash moves no frame key",
          ("was traced with c2 14.00.6251-xbox360" in err, bool(re.search(r"^# 0 user-visible symbols", out, re.M))), (True, True))
    out = sk(["levers", "--from", js, "--func", "callwrap", "--site", "6:t71>t75", "--classes", "frame", "--n", "4"])[0]
    m = re.search(r"^# (\d+) edit sets satisfy all 1 sorts", out, re.M)
    check("symkeys x360 levers --site: edit sets for a call order", bool(m) and int(m.group(1)) > 0, True)

    oj = os.path.join(d, "o.json")
    sk(["export", src, "--out", oj, "--", "/O2"])
    out = sk(["sites", "--from", oj, "--func", "", "--pass", "2"])[0]
    blk = {m.group(1): b for b in out.split("####") for m in [re.match(r" \?(\w+)@@", b)] if m}
    ev = lambda f: re.findall(r"^K +- pass 2 line +\d+ (\S+) +1st \w+\((\w) key", blk.get(f, ""), re.M)
    check("symkeys x360 sites: a subtraction's call order (OP/eval) and one settled in pass 1 (OP/p1/eval), no K",
          (ev("minus"), ev("split")), ([("OPSUB/eval", "b")], [("OPDIV/p1/eval", "b")]))
    hn = lambda k: ((k & 0x7ff) << 5) ^ (k >> 11)
    want = ["%04x" % (((hn(2198) << 8) + 8 + 2 * hn(2198) + 0xa1 - 0x16) & 0xffff),
            "%04x" % (((hn(2097) << 8) + 8 + 2 * hn(2097) + 0xa1 + 8) & 0xffff)]
    check("symkeys x360: call hashes of object keys above 2048 (a 2198 slot 0, b 2097 slot 1)",
          re.findall(r"call\(\w key (\d+)\) +SU8 n6 h(\w+)", blk.get("big", "")), [("2198", want[0]), ("2097", want[1])])

    # move: and name: against the compile with the statement moved / the load named
    text = open(src).read()
    mv = os.path.join(d, "mv.cpp")
    decl = "    A* d = GetA(3);\n"
    open(mv, "w").write(text.replace(decl, "", 1).replace("    A* c = GetA(2);\n", decl + "    A* c = GetA(2);\n", 1))
    keys = lambda out: {m.group(2): int(m.group(1)) for m in re.finditer(r"^\s*(\d+) frame \d+\s+([a-dmr])\s", out, re.M)}
    real = keys(sk(["keys", mv, "--func", "two", "--all", "--", "/O2"])[0])
    out = sk(["whatif", "--from", oj, "--func", "two", "move:d,c", "--show", "a", "--show", "b"])[0]
    pred = {m.group(1): int(m.group(2)) for m in re.finditer(r"^  ([a-d]) +\d+ -> +(\d+)", out, re.M)}
    check("symkeys move:V,W: the keys of the compile with the declaration moved",
          (pred.get("c"), pred.get("d")), (real.get("c"), real.get("d")))
    real = keys(sk(["keys", src, "--func", "named", "--all", "--", "/O2", "/DFIXED"])[0])
    out = sk(["sites", "--from", oj, "--func", "named", "--pass", "2"])[0]
    t = re.search(r"1st (\$o\d+) \(key 130\)", out)
    out = sk(["whatif", "--from", oj, "--func", "named", "name:%s@b" % (t.group(1) if t else "$o0")])[0]
    pred = {m.group(1): int(m.group(2)) for m in re.finditer(r"^  (\S+) +\d+ -> +(\d+)", out, re.M)}
    check("symkeys name:$oN@W: the load kept in a local with two definitions takes the local's key, b and r one more",
          (pred.get(t.group(1)) if t else None, pred.get("b"), pred.get("r")), (real.get("m"), real.get("b"), real.get("r")))

    # verdicts: the words of `two` with four more locals before b are the original
    sys.path[:0] = [os.path.join(HERE, "tools"), os.path.join(HERE, "tools", "x360")]
    import opsites, ppcalign
    k = os.path.join(d, "fixed")
    os.makedirs(k)
    opsites.trace_bundle(src, ["/O2", "/DFIXED"], keep=k, func="two")
    words, _rel = ppcalign.coff(os.path.join(k, "order6251.obj"), "?two@@YAHXZ")
    orig = os.path.join(d, "two.txt")
    with open(orig, "w") as fh:
        fh.write("".join("%08x %08x\n" % (4 * i, x) for i, x in enumerate(words)))
    vs = [src, "--func", "two", "--asm-vs", orig]
    batch = os.path.join(d, "edits.txt")
    open(batch, "w").write("add:frame@b:4\nadd:frame@c:4\nadd:frame@a:1\n")
    out = sk(["whatif"] + vs + ["--batch", batch, "--compact", "--", "/O2"])[0]
    check("symkeys x360 --asm-vs: the call order of b and a is WRONG, that of c and d right",
          re.findall(r"original: (\d+) right, (\d+) WRONG, (\d+) unread", out), [("1", "1", "0")])
    check("symkeys x360 whatif --asm-vs: 4 keys before b fix it; before c they fix it and break the right one; 1 before a: no",
          re.findall(r"\| (\d) fixed, (\d) BROKEN, \d unread flip, (\d) still wrong", out),
          [("1", "0", "0"), ("1", "1", "0"), ("0", "0", "1")])
    out = sk(["levers"] + vs + ["--classes", "frame", "--n", "4", "--depth", "1", "--top", "1", "--", "/O2"])[0]
    m = re.search(r"^(\S+)\n +1 of 1 fixed, 0 BROKEN", out, re.M)
    check("symkeys x360 levers --asm-vs: the top edit fixes the wrong order and breaks none", bool(m), True)


symkeys_x360_order_tests()


# cl 17.00 x64 runs these probe files (c2force on NColor, ticket T32 M3); the x86 builds run every probe
X64_PROBES = ["c2force64.py", "c2force_pairs.py", "c2force17.py"]


def symkeys17_levers_tests():
    """symkeys levers on cl 17.00 x64, checked against compiles (docs/c2/symkeys.md 10.3): tests/data/symkeys17_levers/
    *.cpp are tests/data/symkeys.cpp with the top lever applied as a source change, *.json their exports; the base is
    tests/data/symkeys17/symkeys.json. No compile."""
    env = dict(os.environ, C2_BUILD="17.00")
    base = os.path.join(HERE, "tests", "data", "symkeys17", "symkeys.json")
    L = os.path.join(HERE, "tests", "data", "symkeys17_levers")

    def sk(*args):
        r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "symkeys.py")] + list(args), capture_output=True,
                           text=True, cwd=HERE, env=env)
        return r.stdout + r.stderr
    rates = []
    for fn_, edits in (("kparams", ["add:frame@r:28"]), ("kx87", ["add:frame@s:1", "add:frame@q:4"]),
                       ("kdead", ["sub:frame@r:1"])):
        out = sk("compare", "--from", base, "--func", fn_, *edits, "--vs", os.path.join(L, fn_ + ".json"))
        k = re.search(r"keys: (\d+) symbols in both; predicted = traced for (\d+)", out)
        s_ = re.search(r"sorts .*?: (\d+); predicted order = traced for (\d+)", out)
        rates.append(bool(k and s_ and k.group(1) == k.group(2) and s_.group(1) == s_.group(2)))
    check("symkeys17 levers: every key and pass-2 order of the 3 applied levers predicted (kparams, kx87, kdead)",
          rates, [True, True, True])
    out = sk("levers", "--from", base, "--func", "kparams", "--var", "r", "--above", "40", "--max", "30")
    traced = sk("keys", "--from", os.path.join(L, "kparams.json"), "--func", "kparams", "--brief")
    check("symkeys17 levers --var: 28 dead locals before r move it to the next frame block (128), as compiled",
          (bool(re.search(r"^add:frame@r:28\n    -> r key 128 ", out, re.M)), " r:128 " in traced), (True, True))
    out = sk("levers", "--from", base, "--func", "kdead", "--var", "r", "--below", "4", "--max", "3")
    check("symkeys17 levers: a sub edit names the local it removes (kdead: the dead `float d = 0;`)",
          bool(re.search(r"^sub:frame@r:1\n(?:.*\n){2,3}    removes: d ", out, re.M)), True)
    out = sk("levers", "--from", base, "--func", "kx87", "--site", "1:s>[p", "--max", "4", "--top", "3")
    check("symkeys17 levers --site: no edit set removes a symbol the code reads (kx87: s, p, q are operands)",
          (bool(re.search(r"^# \d+ sub edits dropped", out, re.M)), bool(re.search(r"^1/1 sites", out, re.M)),
           "removes:" in out), (True, True, False))


symkeys17_levers_tests()


def symkeys17_intrin_tests():
    """Commutative SSE intrinsics on cl 17.00 x64 (docs/c2/symkeys.md 10.1, c2scope issue #2): their operands are
    OPARG temporaries; `sites` names the symbol behind each (the def tree the sort hook logs), op_weight hashes the
    tree (OPARG h(x) + 0x17, an intrinsic Σ h(arg_i) << i + 0x5d, a sorted inner intrinsic in its sorted order).
    Exports of tests/data/symkeys17_intrin/*.cpp (base / FLIP_KEYS, order / M_FIRST), no compile."""
    env = dict(os.environ, C2_BUILD="17.00")
    I = os.path.join(HERE, "tests", "data", "symkeys17_intrin")

    def sk(*args):
        r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "symkeys.py")] + list(args), capture_output=True,
                           text=True, cwd=HERE, env=env)
        return r.stdout + r.stderr
    out = sk("sites", "--from", os.path.join(I, "base.json"), "--func", "sse_sort_probe", "--pass", "2")
    rows = re.findall(r"^(?:K +\d+ )?pass 2 line +(\d+) OPINTRINSIC 1st (.*?) {t\d+} +SU.*\n +2nd (.*?) {t\d+} ", out, re.M)
    check("symkeys17 intrin: sites names the leaf behind each OPARG temp (9 a/b, x/y sites, the nested select)",
          [(int(l), a.strip(), b.strip()) for l, a, b in rows],
          [(16, "b (key 6)", "a (key 5)"), (17, "b (key 6)", "a (key 5)"), (18, "b (key 6)", "a (key 5)"),
           (19, "b (key 6)", "a (key 5)"), (22, "m (key 9)", "a (key 5)"), (22, "(m key 9, b key 6)", "(m key 9, a key 5)")]
          + [(l, "y (key 8)", "x (key 7)") for l in range(25, 30)])
    out = sk("whatif", "--from", os.path.join(I, "base.json"), "--func", "sse_sort_probe", "swap:b,a", "swap:y,x")
    fl = re.findall(r"^    flip pass 2 line (\d+) OPINTRINSIC: was 1st (\S+)", out, re.M)
    check("symkeys17 intrin: whatif swap:b,a swap:y,x flips the 9 sites and the outer select, not and(m, a)",
          fl, [(str(l), "b") for l in range(16, 20)] + [("22", "(m")] + [(str(l), "y") for l in range(25, 30)])
    for ex, ref, edits, want in (("base", "flip", ["swap:b,a", "swap:y,x"], (25, 25, 10, 10)),
                                 ("order", "order_mfirst", ["swap:m,a"], (7, 7, 1, 1))):
        out = sk("compare", "--from", os.path.join(I, ex + ".json"), "--func", "sse_", *edits, "--vs",
                 os.path.join(I, ref + ".json"))
        m = re.search(r"sorts .*?: (\d+); predicted order = traced for (\d+) .*?; (\d+) really changed order, (\d+) of them", out)
        check("symkeys17 intrin: compare %s %s --vs %s.json: every pass-2 order and every real flip predicted" % (
              ex, " ".join(edits), ref), tuple(int(x) for x in m.groups()) if m else None, want)
    # the nested hash takes the inner intrinsic's sorted order: every OPINTRINSIC operand weight of both passes of the
    # M_FIRST compile predicted from the base (pass 1 has the nested arms, pass 2 a value-numbered and(a, m))
    code = ("import sys, json; sys.argv = ['x', '--c2', '17.00']; sys.path.insert(0, 'tools'); import symkeys as S\n"
            "L = lambda n: S.from_json(json.load(open('tests/data/symkeys17_intrin/%s.json' % n)))[0]\n"
            "fa, fb = L('order'), L('order_mfirst'); nk = S.keys_after(fa, S.apply_edits(fa, ['swap:m,a']))\n"
            "A = [e for e in fa.events if e[0] == 'sort' and e[2] == 'OPINTRINSIC']\n"
            "B = [e for e in fb.events if e[0] == 'sort' and e[2] == 'OPINTRINSIC']\n"
            "ok = sum(sorted((S.op_weight(o, nk) for o in a[4]), reverse=True) == [o['w'] for o in b[4]] for a, b in zip(A, B))\n"
            "print(ok, len(A), len(B))")
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, cwd=HERE, env=env)
    check("symkeys17 intrin: swap:m,a predicts every intrinsic operand weight of the M_FIRST compile (nested sorted)",
          r.stdout.split(), ["9", "9", "9"])


symkeys17_intrin_tests()


def opsites17_tests():
    """Wanted operand orders read off the original's code (tools/opsites.py, `symkeys.py levers/sites --asm-vs`;
    docs/c2/symkeys.md section 13; after DovaSinS's c2scope-predictor). Saved bundles (our traced compile: export,
    sort pointers, codegen / final IL, listing) of tests/data/symkeys17_intrin (base), tests/data/opsites/
    opsites_probe.cpp (base, cl 17.00 and 14.00) and zlib 1.2.1 inflate_fast (x64), each against the listing of a
    variant with known orders as ORIG.s (FLIP_KEYS, SWAP, `dmask = 0;` before `state = ...`); the variant's export
    is the truth. No compile."""
    O = os.path.join("tests", "data", "opsites")

    def sk(build, *args):
        r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "symkeys.py")] + list(args),
                           capture_output=True, text=True, cwd=HERE, env=dict(os.environ, C2_BUILD=build))
        return r.stdout + r.stderr

    def truth(build, bundle, orig, var, fn):
        code = ("import sys, json; sys.path.insert(0, 'tools'); import c2trace, symkeys as S, opsites as O, tsweep\n"
                "b = O.load_json(%r); f = [x for x in S.from_json(b['export']) if c2trace.func_match(%r, x.name)][0]\n"
                "g = [x for x in S.from_json(O.load_json(%r)) if c2trace.func_match(%r, x.name)][0]\n"
                "recs = O.analyse(f, b['funcs'][f.name], tsweep.orig_instrs(%r), S)\n"
                "print(' '.join('%%s=%%d' %% kv for kv in sorted(O.truth(f, recs, g, S).items())))") % (
            os.path.join(O, bundle), fn, var, fn, os.path.join(O, orig))
        r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, cwd=HERE,
                           env=dict(os.environ, C2_BUILD=build))
        c = dict(x.split("=") for x in r.stdout.split())
        return (sum(int(v) for k, v in c.items() if k in ("same/same", "swap/swap")),
                sum(int(v) for k, v in c.items() if k in ("same/swap", "swap/same")),
                sum(int(v) for k, v in c.items() if k.endswith("/swap")))
    # x64 SSE intrinsics: the 10 FLIP_KEYS flips and the kept inner and(m, a) read off pand/por/andps/addps...
    out = sk("17.00", "sites", "--asm-ours", os.path.join(O, "intrin17.bundle.json.gz"), "--func", "sse_sort_probe",
             "--asm-vs", os.path.join(O, "intrin17_flip.s"))
    check("opsites17: intrinsic sorts read off the FLIP_KEYS listing (10 swap, 1 same; the rest constants)",
          re.findall(r"^#### \S*sse_sort_probe\S*: \d+ operand orders: (\d+) right, (\d+) WRONG, 0 not compared", out, re.M),
          [("1", "10")])
    check("opsites17: every read verdict right against flip.json, every real flip read",
          truth("17.00", "intrin17.bundle.json.gz", "intrin17_flip.s",
                os.path.join("tests", "data", "symkeys17_intrin", "flip.json"), "sse_sort_probe"), (11, 0, 10))
    out = sk("17.00", "levers", "--asm-ours", os.path.join(O, "intrin17.bundle.json.gz"), "--func", "sse_sort_probe",
             "--asm-vs", os.path.join(O, "intrin17_flip.s"), "--top", "6")
    check("opsites17: levers from the listing alone finds swap:b,a swap:y,x (all sites)",
          bool(re.search(r"^10/10 sites .*swap:b,a swap:y,x", out, re.M)), True)
    # the SWAP probe: x64 (SSE registers) and 14.00 (x87; operands held on the stack are reported, not read)
    # (17.00: since e0e6ca3 compare pairs a subtree by its weight tree, so one more verdict of acc3 and iacc is paired)
    # (17.00, 2026-12-20: 4 more each in acc2 / acc3, all right: x64 folded addresses are paired by the instruction's
    # codegen tuple since NColor renumbers the temps, symkeys.md 14.2)
    for build, tag, cases in (("17.00", "probe17", (("acc2", (5, 0), "1/1", "swap:t,s"),
                                                     ("acc3", (13, 0), "2/2", "swap:t,s"),
                                                     # (4: the final IL's `_imul2` is an imul of the listing)
                                                     ("iacc", (4, 0), "2/2", "swap:v,u"))),
                              # 14.00: one more verdict each since an OPADD folded into an address is read off its
                              # SIB pair (c2force.md "Address-folded adds")
                              ("14.00", "probe14", (("acc2", (12, 0), "1/1", "swap:_t,_s"),
                                                     # (1/1: the flip is named by its K, not together with
                                                     # the unread product of the same names on that line)
                                                     ("acc3", (13, 0), "1/1", "swap:_t,_s"),
                                                     ("iacc", (2, 0), "2/2", "swap:_v,_u")))):
        got, want = [], []
        for fn, tr, sat, edit in cases:
            t = truth(build, tag + ".bundle.json.gz", "%s_%s.s" % (tag, fn), os.path.join(O, tag + "_swap.json.gz"), fn)
            out = sk(build, "levers", "--asm-ours", os.path.join(O, tag + ".bundle.json.gz"), "--func", fn, "--asm-vs",
                     os.path.join(O, "%s_%s.s" % (tag, fn)), "--top", "3")
            m = re.search(r"^(\d+/\d+) sites +\d+ other flips +(.*)$", out, re.M)
            got.append((fn, t[:2], m.groups() if m else None))
            want.append((fn, tr[:2], (sat, edit)))
        check("opsites17 %s: SWAP verdicts right (read, wrong), levers' first edit set is the swap" % tag, got, want)
    # zlib inflate_fast (x64): the one flip `dmask = 0;` before `state = ...` makes, and levers' known lever first
    check("opsites17: inflate_fast, 12 verdicts right of 12 read, the one real flip among them",
          truth("17.00", "inffast17.bundle.json.gz", "inffast17_dmask.s", os.path.join(O, "inffast17_dmask.json.gz"),
                "inflate_fast"), (12, 0, 1))
    out = sk("17.00", "levers", "--asm-ours", os.path.join(O, "inffast17.bundle.json.gz"), "--func", "inflate_fast",
             "--asm-vs", os.path.join(O, "inffast17_dmask.s"), "--top", "3")
    check("opsites17: inflate_fast levers from the listing alone: dmask declared above an earlier local first (as "
          "`dmask = 0;` before `state = ..` does), the 11 right orders kept, none broken",
          bool(re.search(r"^1/1 sites +0 other flips  swap:dmask,\w+$", out, re.M)), True)

    # every function of a bundle against a variant's listings (NAME_var.json.gz: export, listing per function):
    # (right, wrong, real flips read, hidden, memory) over all functions, sorts paired by `compare`'s truth
    def vs_var(name, drop=None):
        code = ("import sys, os, re, tempfile, collections; sys.path.insert(0, 'tools'); import symkeys as S, opsites as O, tsweep\n"
                "b = O.load_json(%r); v = O.load_json(%r)\n"
                "stem = lambda n: n.split('@')[0]\n"
                "gs = {stem(g.name): g for g in S.from_json(v['export']) if g.name}\n"
                "ls = {stem(n): l for n, l in v['listings'].items()}\n"
                "c = collections.Counter()\n"
                "for f in S.from_json(b['export']):\n"
                "    bf = b['funcs'].get(f.name) if f.name else None\n"
                "    if not bf or not bf.get('listing') or stem(f.name) not in gs: continue\n"
                "    bf = dict(bf); bf.pop(%r, None)\n"
                "    fd, tmp = tempfile.mkstemp(suffix='.s'); os.close(fd); O.write_orig(ls[stem(f.name)], tmp, f.name)\n"
                "    recs = O.analyse(f, bf, tsweep.orig_instrs(tmp), S); os.unlink(tmp)\n"
                "    c.update(O.truth(f, recs, gs[stem(f.name)], S))\n"
                "print(' '.join('%%s=%%d' %% kv for kv in sorted(c.items())))") % (
            os.path.join(O, name + ".bundle.json.gz"), os.path.join(O, name + "_var.json.gz"), drop)
        r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, cwd=HERE,
                           env=dict(os.environ, C2_BUILD="17.00"))
        c = dict((k, int(n)) for k, n in (x.split("=") for x in r.stdout.split()))
        return (c.get("same/same", 0) + c.get("swap/swap", 0), c.get("same/swap", 0) + c.get("swap/same", 0),
                c.get("swap/swap", 0), c.get("hidden/swap", 0) + c.get("hidden/same", 0),
                c.get("memory/swap", 0) + c.get("memory/same", 0))
    # c2scope issue #3 (DovaSinS): chained intrinsics, the base against /DPAD (579 more keys: 2 outer sorts flip).
    # An intrinsic's instruction is found in the lowered IL; the source-definition fallback (x87 `fmul m`) no longer
    # follows an OPARG, whose tuple's memory held another intrinsic's instruction (before: 15 read, 2 wrong, 0 flips)
    check("opsites17 #3: chained intrinsics vs 579 more keys: all 23 read right, both real flips among them",
          vs_var("chain17"), (23, 0, 2, 0, 0))
    check("opsites17 #3: the same without the lowered IL (older bundles): only 3 read, none wrong",
          vs_var("chain17", drop="lowered"), (3, 0, 0, 0, 0))
    # c2scope issue #5 (DovaSinS): `x = y OP x` in a loop, base vs SWAP (every sort flips): addps / mulps / addpd /
    # mulpd / andps / orps / xorps keep x in the destination (hidden: 7 wrong `same` without the rule); the other 17
    # loops (cmpeqps among them) and the 3 z_ controls follow the sort
    check("opsites17 #5: write-back x = y OP x: 20 flips read right, the 7 that keep x in the destination hidden",
          vs_var("writeback17"), (20, 0, 20, 7, 0))
    # p + *q against 7 unused parameters (every OPADD (p, *q) flips, the code is the same): the 4 adds whose
    # operand is the load are `memory` (before: 4 wrong `same`); the address sums are folded (gone)
    check("opsites17 #5: p + *q, the adds with a load operand are not read (4 memory, 0 wrong)",
          vs_var("addr17"), (0, 0, 0, 0, 4))
    # the P.S. of #3: a byte field at +0x10 in an offset-form listing was taken for a byte index table (tsweep cut
    # the addresses there) and the report raised IndexError on the sites after it
    out = sk("17.00", "sites", "--asm-ours", os.path.join(O, "bytefield17.bundle.json.gz"), "--func", "bytefield",
             "--asm-vs", os.path.join(O, "bytefield17.s"))
    check("opsites17 #3 P.S.: a byte field at +0x10 of an offset-form listing: all 7 read, no IndexError",
          (re.findall(r"^#### .*operand orders: (\d+) right", out, re.M), "Traceback" in out), (["7"], False))      # (7: the imul and the sum of four)


opsites17_tests()


def opsites_nary_tests():
    """Sums of three and more terms read against the original's code, and levers that keep the rest (symkeys.md section
    13, the Mount & Blade light_mesh report). tests/data/opsites/nary.cpp (x86, this build): the base against compiles
    of the same source with other keys (/DSWAP: first references the other way round, /DPAD=n: n dead locals), whose
    traced sorts are the truth."""
    if ARCH or not BUILD.startswith(("13.10", "14.00", "15.00.3")):
        skip("opsites n-ary (6 checks)", "13.10, 14.00 and 15.00 x86")
        return
    src = os.path.join(HERE, "tests", "data", "opsites", "nary.cpp")
    kd = tempfile.mkdtemp()
    code = """if 1:
        import sys, json, os, collections
        sys.path.insert(0, 'tools')
        import c2trace, symkeys as S, opsites as O, tsweep
        src, kd = sys.argv[1:3]
        B = {}
        for v in ('', '/DSWAP', '/DPAD=3', '/DPAD=7'):
            B[v] = O.trace_bundle(src, ['/c', '/O2', '/TP'] + v.split())[1]
        json.dump(B[''], open(os.path.join(kd, 'base.json'), 'w'))
        json.dump(B['']['export'], open(os.path.join(kd, 'export.json'), 'w'))
        c = collections.Counter()
        for v, fns in (('/DSWAP', 'held order isum addr'), ('/DPAD=3', 'rot held order isum addr'), ('/DPAD=7', 'rot order isum')):
            fs, gs = S.from_json(B['']['export']), {g.name: g for g in S.from_json(B[v]['export'])}
            for fn in fns.split():
                f = [x for x in fs if x.name and c2trace.func_match(fn, x.name)][0]
                t = os.path.join(kd, fn + v[2:].replace('=', '') + '.s')
                O.write_orig(B[v]['funcs'][f.name]['listing'], t, f.name)
                recs = O.analyse(f, B['']['funcs'][f.name], tsweep.orig_instrs(t), S)
                c.update({'all ' + k: n for k, n in O.truth(f, recs, gs[f.name], S).items()})
                na = [r for r in recs if len(O.nonconst(r['e'])) > 2]
                c.update({'nary ' + k: n for k, n in O.truth(f, na, gs[f.name], S).items()})
        print(json.dumps(c))
        """
    r = subprocess.run([sys.executable, "-c", code, src, kd], capture_output=True, text=True, cwd=HERE)
    try:
        c = json.loads(r.stdout.splitlines()[-1])
    except (ValueError, IndexError):
        c = {"no output": r.stderr[-300:]}

    def count(pre, *ks):
        return sum(c.get(pre + " " + k, 0) for k in ks)
    wrong = ("same/swap", "swap/same", "swap/other")
    check("opsites n-ary: no verdict of any sort is wrong against four traced compiles (over 100 read, 10 flips among them)",
          (count("all", *wrong), count("all", "same/same", "swap/swap") > 100, count("all", "swap/swap") >= 10), (0, True, True))
    check("opsites n-ary: sums of 3 and 4 terms are read (x87, integer, xor, or, and, imul, addresses), the flips with the "
          "order found; none is left to `n-ary`",
          (count("nary", *wrong), count("nary", "same/same") >= 5, count("nary", "swap/swap") >= 5,
           sum(v for k, v in c.items() if k.startswith("nary n-ary/"))), (0, True, True, 0))

    def sk(*args, **env):
        r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "symkeys.py")] + list(args), capture_output=True,
                           text=True, cwd=HERE, env=dict(os.environ, **env))
        return r.stdout + r.stderr
    b = ["--asm-ours", os.path.join(kd, "base.json"), "--func", "rot", "--asm-vs", os.path.join(kd, "rotPAD3.s")]
    out = sk("sites", *b[:3], "order", "--asm-vs", os.path.join(kd, "orderPAD3.s"))
    m = re.match(r"#### \S+: (\d+) operand orders: (\d+) right, (\d+) WRONG, (\d+) NOT COMPARED \((.*?)\)", out)
    check("symkeys sites --asm-vs: the first line counts right, WRONG and NOT COMPARED (by kind), and they add up",
          bool(m) and int(m.group(1)) - sum(int(m.group(k)) for k in (2, 3, 4)) - int((re.search(
              r"(\d+) that change no code", out.split("\n")[0]) or [0, 0])[1]) == 0 and
          int(m.group(4)) == sum(int(x) for x in re.findall(r"(\d+) [\w-]+ OP", m.group(5))), True)
    out = sk("levers", *b, "--top", "4", "--n", "1,2,3")
    top = re.search(r"^(\d+)/\1 sites +0 other flips  (.*(?:\n    .*)*)", out, re.M)
    check("symkeys levers --asm-vs: right orders are kept by default (printed), the 3 dead locals of the original are "
          "an answer that breaks nothing, and the result repeats what was compared",
          (bool(top) and bool(re.search(r"add:frame@_\w+:[23]\b", top.group(2))),
           bool(re.search(r"^# \d+ constraints added: the orders read as right are kept", out, re.M)),
           "not compared" in out.strip().split("\n")[-1].lower()), (True, True, True))
    ex = ["--from", os.path.join(kd, "export.json"), "--func", "isum"]
    ks = re.findall(r"^K +(\d+) pass 2 line +\d+ OPADD +1st _\w+ .*\n +2nd _\w+ .*\n +3rd _\w+ ", sk("sites", *ex, "--pass", "2"), re.M)
    a = [ex + ["--site", "K%s:2nd>1st" % ks[0], "--keep-rest", "--classes", "frame,tmp,move", "--top", "5"]] if ks else []
    out = [sk("levers", *x) for x in a]
    check("symkeys levers --site K..:2nd>1st --keep-rest: one order wanted, every other kept, a solution that moves one "
          "says which (BREAKS)", len(out) == 1 and "other sorts keep their present order (--keep-rest)" in out[0] and
          ("kept BROKEN" in out[0]) == ("BREAKS (kept orders):" in out[0]) and "BREAKS" in out[0], True)


opsites_nary_tests()


def symkeys17_subtree_tests():
    """Weights through subtrees on cl 17.00 x64 (docs/c2/symkeys.md 10.5; rules after DovaSinS's c2scope-predictor):
    the sortx hook's OptLeftWeightTree records give every pass-2 operand a weight tree (single-definition temps as
    their definition, [t + d] as t's definition, subtrees by their sources) that reproduces the recorded hash at every
    node. Exports of tests/data/symkeys.cpp and tests/data/symkeys17_subtree/sub.cpp (base / PAD = 30 dead locals
    before v, `add:frame@v:30`), no compile."""
    env = dict(os.environ, C2_BUILD="17.00")
    T = os.path.join("tests", "data", "symkeys17_subtree")
    code = ("import sys, json, collections; sys.path.insert(0, 'tools'); import symkeys as S\n"
            "def F(p): return S.from_json(json.load(open(p)))\n"
            "n = u = c = 0\n"
            "for p in ('tests/data/symkeys17/symkeys.json', '%s/base.json'):\n"
            "    for f in F(p):\n"
            "        for e in f.events:\n"
            "            if e[0] == 'sort' and e[1] == 2:\n"
            "                for o in e[4]:\n"
            "                    n += 1; u += S.wt_used(o) is not None; c += o['kind'] == 7 or (o.get('wt') or {}).get('ok') and not o['wt']['kd']\n"
            "ok = tot = 0\n"
            "pad = {f.name: f for f in F('%s/pad.json')}\n"
            "for f in F('%s/base.json'):\n"
            "    nk = S.keys_after(f, S.apply_edits(f, ['add:frame@v:30']))\n"
            "    t = lambda e, ws: (e[2], tuple(sorted(ws, reverse=True)))\n"
            "    A = collections.Counter(t(e, [S.op_weight(o, nk) for o in e[4]]) for e in f.events if e[0] == 'sort' and e[1] == 2)\n"
            "    B = collections.Counter(t(e, [o['w'] for o in e[4]]) for e in pad[f.name].events if e[0] == 'sort' and e[1] == 2)\n"
            "    ok += sum((A & B).values()); tot += sum(B.values())\n"
            "print(n, u, c, ok, tot)") % (T, T, T)
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, cwd=HERE, env=env)
    check("symkeys17 subtree: every pass-2 operand of symkeys.cpp and sub.cpp modelled (a weight tree) or key-free",
          r.stdout.split()[:3], ["171", "145", "26"])
    check("symkeys17 subtree: add:frame@v:30 predicts every pass-2 sort weight of the PAD compile (26 sorts)",
          r.stdout.split()[3:], ["26", "26"])
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "symkeys.py"), "compare", "--from",
                        os.path.join(T, "base.json"), "--func", "s_arr", "add:frame@v:30", "--vs", os.path.join(T, "pad.json")],
                       capture_output=True, text=True, cwd=HERE, env=env)
    m = re.search(r"sorts .*?: (\d+); predicted order = traced for (\d+)", r.stdout)
    check("symkeys17 subtree: compare s_arr ([t+d] operands whose base temps hash by a moved local): 7/7 orders",
          m.groups() if m else None, ("7", "7"))
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "symkeys.py"), "compare", "--from",
                        os.path.join(T, "pair.json"), "--func", "f", "swap:c,a", "swap:b,a", "--vs",
                        os.path.join(T, "pair_var.json")], capture_output=True, text=True, cwd=HERE, env=env)
    m = re.search(r"sorts .*?: (\d+); predicted order = traced for (\d+) .*?; (\d+) really changed order, (\d+) of them", r.stdout)
    check("symkeys17 subtree: compare pairs subtrees whose inner sort flips (pair.cpp, swap:c,a swap:b,a): 17/17, 7 flips",
          m.groups() if m else None, ("17", "17", "7", "7"))
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "symkeys.py"), "levers", "--from",
                        os.path.join("tests", "data", "symkeys17", "symkeys.json"), "--func", "kthis", "--var", "b",
                        "--above", "40", "--max", "2", "--match", os.path.join(T, "shape_ref.json")],
                       capture_output=True, text=True, cwd=HERE, env=env)
    check("symkeys17 levers --match: a wanted order that (SU, count) contradicts is a shape mismatch, not searched",
          (bool(re.search(r"^# 1 of them are shape mismatches", r.stdout, re.M)),
           bool(re.search(r"wanted b~1 \(SU0 n1 h0020\) before \(a~1,s~1 d091\) \(SU1 n4 h60e1\)", r.stdout)),
           "no key search" in r.stdout), (True, True, True))


symkeys17_subtree_tests()


def symkeys_subtree_x86_tests():
    """Weights through subtrees on x86 (docs/c2/symkeys.md 7.2): exports of tests/data/symkeys17_subtree/sub.cpp under
    14.00, 15.00, 13.10.3077, 13.10.3052, 13.00.9466 and 13.00.9044 (tests/data/symkeys_subtree_x86, base / PAD): every
    pass-2 weight tree reproduces
    its recorded weights, and `add:frame@_v:30` predicts every pass-2 sort weight of the PAD compile. No compile."""
    D = os.path.join("tests", "data", "symkeys_subtree_x86")
    code = ("import sys, json, collections; sys.path.insert(0, 'tools'); import symkeys as S\n"
            "def F(p): return S.from_json(json.load(open(p)))\n"
            "b = sys.argv[1]; n = ok_t = 0; ok = tot = 0\n"
            "pad = {f.name: f for f in F('%s/pad.%%s.json' %% b)}\n"
            "for f in F('%s/base.%%s.json' %% b):\n"
            "    nk = S.keys_after(f, S.apply_edits(f, ['add:frame@_v:30']))\n"
            "    t = lambda e, ws: (e[2], tuple(sorted(ws, reverse=True)))\n"
            "    E = [e for e in f.events if e[0] == 'sort' and e[1] == 2]\n"
            "    n += sum(len(e[4]) for e in E); ok_t += sum(1 for e in E for o in e[4] if o.get('wt') and o['wt']['ok'])\n"
            "    A = collections.Counter(t(e, [S.op_weight(o, nk) for o in e[4]]) for e in E)\n"
            "    B = collections.Counter(t(e, [o['w'] for o in e[4]]) for e in pad[f.name].events if e[0] == 'sort' and e[1] == 2)\n"
            "    ok += sum((A & B).values()); tot += sum(B.values())\n"
            "print(n == ok_t, ok, tot)") % (D, D)
    got = []
    for b in ("14.00", "15.00", "13.10.3077", "13.10.3052", "13.00.9466", "13.00.9044"):
        r = subprocess.run([sys.executable, "-c", code, b], capture_output=True, text=True, cwd=HERE,
                           env=dict(os.environ, C2_BUILD=b))
        got.append(r.stdout.split())
    check("symkeys x86 subtree: every pass-2 weight tree ok; add:frame@_v:30 predicts every PAD sort weight "
          "(14.00, 15.00, 13.10.3077, 13.10.3052, 13.00.9466, 13.00.9044)", got,
          [["True", "26", "26"], ["True", "26", "26"]] + [["True", "25", "25"]] * 4)


symkeys_subtree_x86_tests()


def symkeys17_rs_tests():
    """The Rust engines (tools/c2rs, docs/c2/symkeys.md 12) against saved answers, no compile: symkeys, opsites, the trace
    readers, c2force; and `c2scope rasim`."""
    rs = os.path.join(HERE, "tools", "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else "")
    if not os.path.exists(rs):
        skip("symkeys, opsites, trace, toolchain, c2force: saved answers; rasim (6 checks)", "tools/c2rs not built")
        return
    r = subprocess.run([sys.executable, os.path.join(HERE, "tests", "symkeys_saved.py")], capture_output=True, text=True, cwd=HERE)
    m = re.search(r"^symkeys_saved: (\d+) of (\d+) the same", r.stdout, re.M)
    check("symkeys: the saved answers of every command (tests/symkeys_saved.py: exports of 17.00 x64 and six x86 builds)",
          (m.group(1) == m.group(2) and int(m.group(2)) > 1000) if m else r.stderr[-300:], True)
    r = subprocess.run([sys.executable, os.path.join(HERE, "tests", "opsites_saved.py")], capture_output=True, text=True, cwd=HERE)
    m = re.search(r"^opsites_saved: (\d+) of (\d+) the same", r.stdout, re.M)
    check("opsites: the saved records, specs, tally and report (tests/opsites_saved.py: bundles of 13.10, 14.00, "
          "15.00 x86, 17.00 x64)", (m.group(1) == m.group(2) and int(m.group(2)) > 150) if m else None, True)
    r = subprocess.run([sys.executable, os.path.join(HERE, "tests", "trace_saved.py")], capture_output=True, text=True, cwd=HERE)
    m = re.search(r"^trace_saved: (\d+) of (\d+) the same", r.stdout, re.M)
    if VERBOSE or not m or m.group(1) != m.group(2):
        print(r.stdout[-3000:], r.stderr[-2000:])
    check("trace logs: the saved values, regs snapshots and symkeys exports (tests/trace_saved.py; every build's logs)",
          (m.group(1) == m.group(2) and int(m.group(2)) >= 10) if m else None, True)
    r = subprocess.run([sys.executable, os.path.join(HERE, "tests", "il_saved.py")], capture_output=True, text=True, cwd=HERE)
    m = re.search(r"^il_saved: (\d+) of (\d+) the same", r.stdout, re.M)
    if VERBOSE or not m or m.group(1) != m.group(2):
        print(r.stdout[-3000:], r.stderr[-2000:])
    check("il, merges, loopheads: the saved reports on every build's logs (tests/il_saved.py)",
          (m.group(1) == m.group(2) and int(m.group(2)) > 200) if m else None, True)
    r = subprocess.run([sys.executable, os.path.join(HERE, "tests", "regs_saved.py")], capture_output=True, text=True, cwd=HERE)
    m = re.search(r"^regs_saved: (\d+) of (\d+) the same", r.stdout, re.M)
    if VERBOSE or not m or m.group(1) != m.group(2):
        print(r.stdout[-3000:], r.stderr[-2000:])
    check("regs, scratch, regmap: the saved reports, snapshots and records (tests/regs_saved.py; nine builds)",
          (m.group(1) == m.group(2) and int(m.group(2)) > 600) if m else r.stderr[-300:], True)
    r = subprocess.run([sys.executable, os.path.join(HERE, "tests", "toolchain_saved.py")], capture_output=True, text=True, cwd=HERE)
    m = re.search(r"^toolchain_saved: (\d+) of (\d+) the same", r.stdout, re.M)
    if VERBOSE or not m or m.group(1) != m.group(2):
        print(r.stdout[-3000:], r.stderr[-2000:])
    check("the traced-compile runner: the saved trace configs, hooks, cache keys, units and paths (tests/toolchain_saved.py; "
          "every build set up here)", (m.group(1) == m.group(2) and int(m.group(2)) > 100) if m else None, True)
    r = subprocess.run([sys.executable, os.path.join(HERE, "tests", "c2force_saved.py")], capture_output=True, text=True,
                       cwd=HERE)
    m = re.search(r"^c2force_saved: (\d+) of (\d+) the same", r.stdout, re.M)
    check("c2force: the Rust engine gives the saved answers (tests/c2force_saved.py)",
          (m.group(1) == m.group(2) and int(m.group(2)) > 100) if m else r.stderr[-300:], True)
    r = subprocess.run([os.path.join(os.path.dirname(rs), "rasim" + (".exe" if os.name == "nt" else ""))],
                       capture_output=True, text=True)
    r2 = subprocess.run([rs, "rasim"], capture_output=True, text=True)
    check("rasim: the alias and `c2scope rasim` are one program (same usage text)",
          (r.stderr == r2.stderr and "rasim: what-if simulator" in r.stderr), True)


symkeys17_rs_tests()


def slots_sched_rs_tests():
    """The slots and scheduler engines (tools/c2rs/crates/slots, crates/sched) against the Python code they replace,
    no compile: tests/slots_rs_diff.py --smoke (c2slots what / search, slotwant.search on snapshots and kept slots
    traces) and tests/sched_rs_diff.py --smoke (c2sched_x64.py EXPORT.json, c2sched.py --log, schedwant.analyse on an
    x86 log and on x64 exports): every output equal."""
    rs = os.path.join(HERE, "tools", "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else "")
    if not os.path.exists(rs):
        skip("slots / sched: Rust engine = Python (2 checks)", "tools/c2rs not built")
        return
    for t, what in (("slots_rs_diff.py", "slots: c2scope slots prints what c2slots.py / slotwant.py print"),
                    ("sched_rs_diff.py", "sched: c2scope sched / sched17 print what c2sched*.py / schedwant.py print")):
        r = subprocess.run([sys.executable, os.path.join(HERE, "tests", t), "--smoke"], capture_output=True, text=True,
                           cwd=HERE)
        m = re.search(r"^(\d+)/(\d+) cases agree", r.stdout, re.M)
        if VERBOSE or not m or m.group(1) != m.group(2):
            print(r.stdout[-3000:], r.stderr[-2000:])
        check(what, (m.group(1) == m.group(2) and int(m.group(2)) > 20) if m else None, True)


slots_sched_rs_tests()


def ncolsim_rs_tests():
    """The Rust NColor model (tools/c2rs crate ncolsim; ncolor.md 14) against the Python code, no compile:
    tests/ncolsim_rs_diff.py --quick (prio / replay / sim / ilin on every ncol export: the same output)."""
    rs = os.path.join(HERE, "tools", "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else "")
    if not os.path.exists(rs):
        skip("ncolsim: Rust engine = Python", "tools/c2rs not built")
        return
    r = subprocess.run([sys.executable, os.path.join(HERE, "tests", "ncolsim_rs_diff.py"), "--quick"], capture_output=True,
                       text=True, cwd=HERE)
    m = re.search(r"^(\d+)/(\d+) cases agree", r.stdout, re.M)
    if VERBOSE or not m or m.group(1) != m.group(2):
        print(r.stdout[-3000:], r.stderr[-2000:])
    check("ncolsim: c2scope ncolsim prints what ncolsim.py prints (prio / replay / sim / ilin, every ncol export)",
          (m.group(1) == m.group(2) and int(m.group(2)) >= 100) if m else None, True)


ncolsim_rs_tests()


def inlinefind_saved_tests():
    """tools/inlinefind.py (c2scope inlinefind) against saved answers: tests/inlinefind_saved.py. A build without saved
    answers (--record) runs the checks that need no compile."""
    saved = json.load(open(os.path.join(HERE, "tests", "data", "inlinefind", "saved.json")))
    args = [] if BUILD in saved else ["--no-compile"]
    r = subprocess.run([sys.executable, os.path.join(HERE, "tests", "inlinefind_saved.py")] + args, capture_output=True,
                       text=True, cwd=HERE)
    if VERBOSE or r.returncode:
        print(r.stdout[-3000:], r.stderr[-2000:])
    check("inlinefind: the saved answers" + " (no compile)" * bool(args), r.returncode, 0)


inlinefind_saved_tests()


def x64_compile_tests():
    """cl 17.00 x64 tools that need a traced compile (local wine or the compile server): c2ltcg regs routed to
    c2ncol inside link.exe (docs/c2/ltcg.md), icount's pass attribution (docs/c2/icount.md 17.00)."""
    if _c2b.get("arch") != "x64":
        skip("ltcg regs / icount on cl 17.00 x64 (4 checks)", "x64 builds only (C2_BUILD=17.00)")
        return
    env = dict(os.environ, C2_BUILD="17.00")

    def run17(*args):
        r = subprocess.run([sys.executable] + [os.path.join(HERE, "tools", args[0])] + list(args[1:]),
                           capture_output=True, text=True, cwd=HERE, env=env)
        if VERBOSE:
            print(r.stdout[-3000:], r.stderr[-2000:])
        return r.stdout + r.stderr
    KA, KB = (os.path.join(HERE, "tests", "data", f) for f in ("ltcg_kill_a.c", "ltcg_kill_b.c"))
    reg = {}
    for fn_ in ("c_eax", "c_ext"):
        out = run17("c2ltcg.py", "regs", KA, "--with", KB, "--func", fn_)
        m = re.search(r"^\s+\d+\s+a\$1\s+prio \d+\s+\S+\s+-> (\w+)", out, re.M)
        reg[fn_] = m.group(1) if m else None
    check("ltcg regs x64 (NColor in link.exe): a in a volatile register across k_eax (uses only eax), esi across k_ext",
          (reg["c_eax"] in ("ecx", "edx", "r8d", "r9d", "r10d", "r11d"), reg["c_ext"]), (True, "esi"))
    d = tempfile.mkdtemp()

    def classes(src, p):
        js = os.path.join(d, p + ".json")
        run17("icount.py", os.path.join(HERE, "tests", "data", src), "--func", "::%s_ours" % p, "--vs-func",
              "::%s_orig" % p, "--allow-local", "--json", js, "--", "/TP", "/O2")
        j = json.load(open(js)) if os.path.exists(js) else {}
        return j.get("ours", 0) - j.get("orig", 0), sorted(j.get("classes", {}))
    dl, cl = classes("icount17.cpp", "kill")
    check("icount x64: a reload after a store through another pointer: kept:kill (the load SizeOpt re-made)",
          (dl, "kept:kill" in cl), (2, True))
    dl, cl = classes("icount.cpp", "tail")
    check("icount x64: equal tails merged (the 17.00 merge events): merged:FgDoLateFlowOpts",
          "merged:FgDoLateFlowOpts" in cl, True)
    dl, cl = classes("icount.cpp", "dead")
    check("icount x64: the first of two stores is dead: removed-by:GlobalOptimize/DeadStores",
          (dl, cl), (-1, ["removed-by:GlobalOptimize/DeadStores"]))


x64_compile_tests()


def x360_schedwant_swap(tag, src, d):
    """schedwant --asm-vs on the Xbox 360 builds (the PowerPC aligner, tools/x360/ppcalign.py, by alliebyte): our own
    words as the original (`ADDRESS WORD` rows) are every region's order; with two independent neighbouring words of
    one region swapped, that region and that pair are found and the swapped order is replayed and searched."""
    sys.path.insert(0, os.path.join(HERE, "tools", "x360"))
    import ppcalign as A, ppcalign_bench as B
    case, _log, _name = B.traced_case(src, "w", ["/O2"])
    places = A.place(case.regions, case.code)
    pick = None
    for r in case.regions:
        lines = sorted((places[r.index].lines or {}).values())
        for i in lines[:-1]:
            if i + 1 in lines and i not in case.relocs and i + 1 not in case.relocs and case.words[i] != case.words[i + 1]:
                v = A.compare(r, places[r.index], case.words, case.relocs, B.swapped(case.words, i, i + 1), 0x82000000)
                if v.status == "reordered" and len(v.pairs) == 1:
                    pick = pick or (r.index, i, v.pairs[0])
    sw = [sys.executable, os.path.join(HERE, "tools", "schedwant.py"), src, "--func", "w"]
    outs = []
    for k, words in enumerate((case.words, B.swapped(case.words, pick[1], pick[1] + 1) if pick else case.words)):
        f = os.path.join(d, "orig%d.txt" % k)
        open(f, "w").write("".join("%08x %08x\n" % (0x82000000 + 4 * j, x) for j, x in enumerate(words)))
        outs.append(subprocess.run(sw + ["--asm-vs", f, "--", "/O2"], capture_output=True, text=True, cwd=HERE).stdout)
    a, b = pick[2] if pick else (0, 0)
    check("%s schedwant --asm-vs: our own words = every region in order; two swapped words: the region, the pair, "
          "the wanted order replayed and searched" % tag,
          (bool(pick), bool(re.search(r"in the original's order, 0 differ, 0 abstained", outs[0])),
           "-- region %d (" % (pick[0] if pick else -1) in outs[1],
           "lex pairs the other way round: %d<%d" % (b, a) in outs[1],
           "(= traced)" in outs[1], bool(re.search(r"of \d+ perturbations give the wanted order", outs[1]))),
          (True, True, True, True, True, True))


def _x360_predict(tag, srcs):
    """`rasim check` and `rasim check --predict` on every function of the sources (regs --export), per register class
    (the float class's block after `class 1 (float registers):`, the vector class's after `class 5 (vector
    registers):`, run by rasim128): (functions, {int, float, vector: colourings predicted / total, decisions
    predicted / total, state differences})."""
    import glob
    d = tempfile.mkdtemp()
    for src in srcs:
        tool("regs", src, "--export", os.path.join(d, os.path.basename(src) + "-%s.json"), "--", "/O2")
    rasim = os.path.join(HERE, "tools", "c2rs", "target", "release", "rasim") + (".exe" if os.name == "nt" else "")
    tot = {c: [0, 0, 0, 0, 0] for c in ("int", "float", "vector")}  # colourings ok / all, decisions ok / all, state
    nf = 0
    for f in sorted(glob.glob(os.path.join(d, "*.json"))):
        nf += 1
        for args in (["check", f], ["check", f, "--predict"]):
            out = subprocess.run([rasim] + args, capture_output=True, text=True).stdout
            parts = re.split(r"^class \d+ \((\w+) registers\):\n", out, flags=re.M)
            for cls, txt in [("int", parts[0])] + list(zip(parts[1::2], parts[2::2])):
                t = tot[cls]
                for m in re.finditer(r"registers: (\d+) of (\d+) \w+ colourings predicted", txt):
                    t[0] += int(m.group(1))
                    t[1] += int(m.group(2))
                m = re.search(r"^\s+all\s+(.*)$", txt, re.M)
                if m:
                    for x in m.group(1).split()[1:]:
                        if "/" in x:
                            a, b = x.split("/")
                            t[2] += int(a)
                            t[3] += int(re.sub(r"\D.*", "", b))
                t[4] += sum(int(x) for x in re.findall(r"state: (\d+) places", txt))
    return nf, tot


def _x360_vec(tag, build):
    """The vector registers (VMX / VMX128, vr0 .. vr127) on an Xbox 360 build, tests/data/x360_vec.cpp: every vector
    row of the /FAsc listing decodes to the listing's text (tools/ppcvmx.py); x360check names the words capstone
    misreads; no vector opcode of the IL is unnamed; rasim check / --predict predicts the vector class (class 5, the
    wide build rasim128) and c2sched --verify replays every vector region."""
    import struct
    sys.path.insert(0, os.path.join(HERE, "tools"))
    import ppcvmx, x360check, msvc
    src = os.path.join(HERE, "tests", "data", "x360_vec.cpp")
    d = tempfile.mkdtemp()
    asm = os.path.join(d, "v.asm")
    rc, _o = msvc.run("cl", ["/nologo", "/c", "/O2", "/FAsc", "/Fa" + asm, "/Fo" + os.path.join(d, "v.obj"), src],
                      capture=True)
    row = re.compile(r"^\s+[0-9a-f]{5}\t([0-9a-f]{8})\t\s*(\S+)\s*(.*)$")
    ok, bad, forms, top = 0, [], set(), 0
    for ln in open(asm, errors="replace") if rc == 0 else ():
        m = row.match(ln.rstrip("\r\n"))
        if not m or not (m.group(2).startswith(("v", "lv", "stv")) or int(m.group(1), 16) >> 26 in (4, 5, 6)):
            continue
        want = (m.group(2) + " " + m.group(3).split("\t")[0].strip().rstrip(";").strip()).strip()
        got = ppcvmx.listing(int(m.group(1), 16), "8153" if build == "8153" else "6251")
        if got == want or (m.group(2) == "vmr" and got and got.startswith("vor ")):
            ok += 1
            forms.add(m.group(2))
            top = max([top] + [int(r) for r in re.findall(r"\bvr(\d+)", want)])
        else:
            bad.append((m.group(1), want, got))
    check("%s vector decode: every vector row of x360_vec.cpp's listing is ppcvmx's text (VMX128 fields, the "
          "listing's operand order), up to vr127" % tag,
          (rc, ok > 300, len(forms) >= 45, top, bad[:3]), (0, True, True, 127, []))
    dis = [x360check.dis_word(struct.pack(">I", w), 0x82000000) for w in (0x13e058c7, 0x100c1d07, 0x119f5cb0)]
    check("%s x360check: VMX128 words capstone reads as vcmpequd / vcmpnezb. / maddhd are named" % tag, dis,
          ["lvx128 vr63, r0, r11", "stvlx128 vr32, r12, r3", "vsldoi128 vr12, vr127, vr11, 2"])
    out = tool("il", src, "--func", "v_", "--at", "@EncEmitFunc@4", "--", "/O2")
    check("%s il: no vector opcode of x360_vec.cpp is unnamed at EncEmitFunc" % tag,
          (len(re.findall(r"\bv\w+ \d", out)) > 100, sorted(set(re.findall(r" (op[0-9a-f]{2,3}) \d", out)))), (True, []))
    nf, tot = _x360_predict(tag, [src])
    check("%s rasim check --predict: every vector colouring and decision of x360_vec.cpp predicted (class 5, "
          "vr0 .. vr127, rasim128), no state difference" % tag,
          (tot["vector"][1] >= 80, tot["vector"][0] == tot["vector"][1], tot["vector"][2] == tot["vector"][3],
           tot["int"][0] == tot["int"][1], sum(t[4] for t in tot.values())), (True, True, True, True, 0))
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "c2sched.py"), src, "--func", "v_", "--verify",
                        "--", "/O2"], capture_output=True, text=True, cwd=HERE)
    m6 = re.search(r"rule 6 \(static priority\): (\d+) of (\d+)", r.stdout)
    ms = re.search(r"rule 7 with the unit/busy model \(simulate\): (\d+) of (\d+)", r.stdout)
    check("%s c2sched --verify on vector code: static priority on every node, the Xenon model predicts every pick "
          "(8153: a node added twice in one select is one ready-list entry)" % tag,
          (bool(m6) and m6.group(1) == m6.group(2) and int(m6.group(2)) > 1000,
           bool(ms) and ms.group(1) == ms.group(2)), (True, True))


def x360_tests():
    """The Xbox 360 cross c2 (15.00.8153, PowerPC; docs/c2/port-x360.md): IL names, the regs report against the
    listing, rasim check, the scheduler's rules, x360check's word compare. tests/data/x360_ops.cpp; no game image."""
    if ARCH != "ppc" or _c2b.name() != "15.00.8153-xbox360":
        skip("Xbox 360 c2 15.00.8153 (14 checks)", "the Xbox 360 build 8153 only (C2_BUILD=xbox360)")
        return
    src = os.path.join(HERE, "tests", "data", "x360_ops.cpp")
    out = tool("il", src, "--func", "o_loop", "--at", "@dop2_Codegen@4,@EncEmitFunc@4", "--", "/O2")
    check("x360 il: shared opcodes named at dop2_Codegen, machine opcodes and registers at EncEmitFunc",
          ("OPADD" in out, "OPCMP" in out, bool(re.search(r"lwzu? .*r\d", out)), "bdnz" in out), (True, True, True, True))
    d = tempfile.mkdtemp()
    snap = os.path.join(d, "loop.json")
    out = tool("regs", src, "--func", "o_loop", "--export", snap, "--", "/O2")
    got = dict(re.findall(r"^\s+\d+\s+(\S+)\s+\S+\s+-?\d+\s+-?\d+\s+\d+\s+\d+\s+(r\d+)\s", out, re.M))
    check("x360 regs: o_loop's registers are the listing's (p r3, n r4, s r5, i r6, the pointer t213 r11)",
          {k: got.get(k) for k in ("p", "n", "s", "i", "t213")}, dict(p="r3", n="r4", s="r5", i="r6", t213="r11"))
    rasim = os.path.join(HERE, "tools", "c2rs", "target", "release", "rasim") + (".exe" if os.name == "nt" else "")
    r = subprocess.run([rasim, "check", snap], capture_output=True, text=True).stdout if os.path.exists(snap) else ""
    m = re.search(r"(\d+) pop totals checked; (\d+) mismatches; colouring order: (\d+) of (\d+)", r)
    check("x360 rasim check: x86's priority formula, 0 mismatches, every pop predicted",
          (m.group(2), m.group(3) == m.group(4)) if m else None, ("0", True))
    m = re.search(r"registers: (\d+) of (\d+) int colourings predicted from the simulated state .*; (\d+) state div", r)
    check("x360 rasim check: ChoosePhysReg's register model (regs events 13..24) predicts every register pick",
          (m.group(1) == m.group(2), int(m.group(2)) >= 5, m.group(3)) if m else None, (True, True, "0"))
    w = subprocess.run([sys.executable, os.path.join(HERE, "tools", "c2trace.py"), "regs", src, "--func", "o_loop",
                        "--why", "n", "--", "/O2"], capture_output=True, text=True, cwd=HERE).stdout
    nd = subprocess.run([rasim, "need", snap, "reg:n=r5"], capture_output=True, text=True).stdout
    check("x360 regs --why names n's register and its terms; rasim need finds edits with PowerPC registers",
          (bool(re.search(r"register r4: weight -1, the lowest of \d+ registers", w)),
           "its own preference" in w, bool(re.search(r"[1-9]\d* give every target its register", nd))),
          (True, True, True))
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "c2sched.py"), src, "--func", "o_", "--verify",
                        "--", "/O2"], capture_output=True, text=True, cwd=HERE)
    m6 = re.search(r"rule 6 \(static priority\): (\d+) of (\d+)", r.stdout)
    m7 = re.search(r"rule 7, simplified .*: (\d+) of (\d+)", r.stdout)
    check("x360 sched: static priority with this build's row on every node; simple selection on >= 95% of picks",
          (m6 and m6.group(1) == m6.group(2), m7 and int(m7.group(1)) >= 0.95 * int(m7.group(2))), (True, True))
    m5 = re.search(r"rule 5 .*: (\d+) of (\d+) nodes", r.stdout)
    ms = re.search(r"rule 7 with the unit/busy model \(simulate\): (\d+) of (\d+)", r.stdout)
    check("x360 sched: the DAG-edge probe's edges give every node's height (rule 5); the Xenon issue model "
          "(sched_model xenon) predicts >= 99% of picks (1,139 of 1,140: one slot-1 pick in o_loop's first cycle missed)",
          (m5 and m5.group(1) == m5.group(2) and int(m5.group(2)) > 100,
           ms and int(ms.group(1)) >= 0.99 * int(ms.group(2))), (True, True))
    w = os.path.join(d, "w.cpp")             # a stack object filled field by field, then passed to two calls
    open(w, "w").write("struct Big { void* f0; int f4; void* f8; int fc; int f10; char buf[64]; };\n"
                       "void use(void*);\nvoid use2(void*, void*);\nextern char g_tab[];\n"
                       "void w(void* m) { Big b; b.f4 = 4; b.fc = 0; b.f10 = 0; b.f8 = &b.fc; b.f0 = g_tab; "
                       "use2(b.buf, m); use(&b); }\n")
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "schedwant.py"), w, "--func", "w", "--region", "0",
                        "--want-lex", "5,1,2,3,4,6,7,12,8,9,10,11,13,14,15", "--", "/O2"],
                       capture_output=True, text=True, cwd=HERE)
    check("x360 schedwant: the last Schedule run's region replayed by the Xenon model as traced; the Xbox "
          "perturbations (dep, barrier, slot) tried",
          ("(= traced)" in r.stdout, "(the last of" in r.stdout, bool(re.search(r"of (\d{3,}) perturbations", r.stdout))),
          (True, True, True))
    lb = os.path.join(d, "lbl.cpp")
    open(lb, "w").write("struct O { int a, b, c; };\nextern void g(O*, int);\n"
                        "void f(O* o, int x, int y) { o->a = x; unused: o->b = y; o->c = x + y; g(o, y); }\n")
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "c2sched.py"), lb, "--func", "?f@@", "--all", "--",
                        "/O2", "/TP"], capture_output=True, text=True, cwd=HERE)
    r2 = subprocess.run([sys.executable, os.path.join(HERE, "tools", "schedwant.py"), lb, "--func", "?f@@", "--asm-vs",
                         lb, "--", "/O2", "/TP"], capture_output=True, text=True, cwd=HERE)
    check("x360 c2sched: an unused C label is a code-less OPUSERLABEL node (an issue slot, no code; LSC4 829F9A40 / "
          "82696690); schedwant --asm-vs with no words of the original in the file says so",
          ("OPUSERLABEL" in r.stdout, r2.returncode != 0 and "the original's words" in r2.stderr), (True, True))
    x360_schedwant_swap('x360', w, d)
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "symkeys.py"), "keys", src, "--func", "o_loop",
                        "--", "/O2"], capture_output=True, text=True, cwd=HERE)
    m = re.search(r"replay: (\d+)/(\d+) keys reproduced", r.stdout)
    check("x360 symkeys: the allocator model (two allocators, five pools, SymInit's frame key) replays every key",
          m and m.group(1) == m.group(2) and int(m.group(2)) > 100, True)
    nf, tot = _x360_predict("x360", [src, os.path.join(HERE, "tests", "data", "x360_float.cpp")])
    check("x360 rasim check --predict: every colouring and decision of x360_ops.cpp and x360_float.cpp, the integer "
          "class and the float class (fp0 .. fp31, a class view), predicted; no state difference",
          (nf >= 30, tot["int"][0] == tot["int"][1], tot["int"][2] == tot["int"][3], tot["float"][1] >= 10,
           tot["float"][0] == tot["float"][1], tot["float"][2] == tot["float"][3], tot["int"][4] + tot["float"][4]),
          (True, True, True, True, True, True, 0))
    sys.path.insert(0, os.path.join(HERE, "tools"))
    import x360check, msvc
    f = os.path.join(d, "f.cpp")
    open(f, "w").write('extern "C" char g_82001234[];\nstruct S { char pad[0x17f]; bool b; };\n'
                       'extern "C" char* FUN_82000000(S* s) { s->b = false; return g_82001234; }\n')
    obj = os.path.join(d, "f.obj")
    rc, _o = msvc.run("cl", ["/nologo", "/c", "/O2", "/Fo" + obj, f], capture=True)
    nm, code, rel = x360check.Obj(obj).function(0x82000000)
    import struct
    orig = bytearray(code)                   # the "original": our own words, with the relocated fields resolved
    for o, (t, sym, _ro) in rel.items():
        w = struct.unpack_from(">I", orig, o)[0]
        if t == x360check.REFHI:
            w = (w & 0xFFFF0000) | (((0x82001234 + 0x8000) >> 16) & 0xffff)
        elif t == x360check.REFLO:
            w = (w & 0xFFFF0000) | 0x1234
        struct.pack_into(">I", orig, o, w)
    same = x360check.compare(code, rel, bytes(orig), 0x82000000)
    bad = bytearray(orig)
    struct.pack_into(">I", bad, 4, struct.unpack_from(">I", bad, 4)[0] ^ 1)
    kinds = [k for _o2, k, _a, _b in x360check.compare(code, rel, bytes(bad), 0x82000000)]
    check("x360check: our own words with g_82001234's halves match; one changed field is reported",
          (rc, same, len(kinds) == 1), (0, [], True))
    _x360_vec("x360", "8153")


x360_tests()


def x360_6251_tests():
    """The XDK 6274 Xbox 360 c2 (14.00.6251, PowerPC; docs/c2/port-x360-6251.md): IL names, the regs report against
    the listing, rasim check, the scheduler's rules, symkeys, x360check with this compiler. tests/data/x360_ops.cpp."""
    if ARCH != "ppc" or _c2b.name() != "14.00.6251-xbox360":
        skip("Xbox 360 c2 14.00.6251 (15 checks)", "the Xbox 360 build 6251 only (C2_BUILD=6251)")
        return
    src = os.path.join(HERE, "tests", "data", "x360_ops.cpp")
    out = tool("il", src, "--func", "o_loop", "--at", "@dop2_Codegen@4,@EncEmitFunc@4", "--", "/O2")
    # 14.00.6251 makes no counted-loop branch here (8153: bdnz): addi / cmplwi / bne, the opcode bc
    check("x360-6251 il: shared opcodes named at dop2_Codegen, machine opcodes and registers at EncEmitFunc",
          ("OPADD" in out, "OPCMP" in out, bool(re.search(r"lwz .*r\d", out)), "cmplwi" in out, " bc " in out),
          (True, True, True, True, True))
    d = tempfile.mkdtemp()
    snap = os.path.join(d, "loop.json")
    out = tool("regs", src, "--func", "o_loop", "--export", snap, "--", "/O2")
    got = dict(re.findall(r"^\s+\d+\s+(\S+)\s+\S+\s+-?\d+\s+-?\d+\s+\d+\s+\d+\s+(r\d+)\s", out, re.M))
    check("x360-6251 regs: o_loop's registers are the listing's (p r10, n r11, s r3, the pointer t154 r10)",
          {k: got.get(k) for k in ("p", "n", "s", "t154")}, dict(p="r10", n="r11", s="r3", t154="r10"))
    rasim = os.path.join(HERE, "tools", "c2rs", "target", "release", "rasim") + (".exe" if os.name == "nt" else "")
    r = subprocess.run([rasim, "check", snap], capture_output=True, text=True).stdout if os.path.exists(snap) else ""
    m = re.search(r"(\d+) pop totals checked; (\d+) mismatches; colouring order: (\d+) of (\d+)", r)
    check("x360-6251 rasim check: x86's priority formula, 0 mismatches, every pop predicted",
          (m.group(2), m.group(3) == m.group(4)) if m else None, ("0", True))
    m = re.search(r"registers: (\d+) of (\d+) int colourings predicted from the simulated state .*; (\d+) state div", r)
    check("x360-6251 rasim check: ChoosePhysReg's register model (regs events 13..24) predicts every register pick",
          (m.group(1) == m.group(2), int(m.group(2)) >= 5, m.group(3)) if m else None, (True, True, "0"))
    w = subprocess.run([sys.executable, os.path.join(HERE, "tools", "c2trace.py"), "regs", src, "--func", "o_loop",
                        "--why", "n", "--", "/O2"], capture_output=True, text=True, cwd=HERE).stdout
    nd = subprocess.run([rasim, "need", snap, "reg:n=r10"], capture_output=True, text=True).stdout
    check("x360-6251 regs --why names n's register and its terms; rasim need finds edits with PowerPC registers",
          (bool(re.search(r"register r11: weight -1, the lowest of \d+ registers", w)),
           "its own preference" in w, bool(re.search(r"[1-9]\d* give every target its register", nd))),
          (True, True, True))
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "c2sched.py"), src, "--func", "o_", "--verify",
                        "--", "/O2"], capture_output=True, text=True, cwd=HERE)
    m6 = re.search(r"rule 6 \(static priority\): (\d+) of (\d+)", r.stdout)
    m7 = re.search(r"rule 7, simplified .*: (\d+) of (\d+)", r.stdout)
    check("x360-6251 sched: static priority on every node; simple selection on >= 95% of picks",
          (m6 and m6.group(1) == m6.group(2), m7 and int(m7.group(1)) >= 0.95 * int(m7.group(2))), (True, True))
    m5 = re.search(r"rule 5 .*: (\d+) of (\d+) nodes", r.stdout)
    ms = re.search(r"rule 7 with the unit/busy model \(simulate\): (\d+) of (\d+)", r.stdout)
    check("x360-6251 sched: the DAG-edge probe's edges give every node's height (rule 5); the Xenon issue model "
          "(sched_model xenon) predicts every pick",
          (m5 and m5.group(1) == m5.group(2) and int(m5.group(2)) > 100,
           ms and int(ms.group(1)) >= 1 * int(ms.group(2))), (True, True))
    w = os.path.join(d, "w.cpp")             # a stack object filled field by field, then passed to two calls
    open(w, "w").write("struct Big { void* f0; int f4; void* f8; int fc; int f10; char buf[64]; };\n"
                       "void use(void*);\nvoid use2(void*, void*);\nextern char g_tab[];\n"
                       "void w(void* m) { Big b; b.f4 = 4; b.fc = 0; b.f10 = 0; b.f8 = &b.fc; b.f0 = g_tab; "
                       "use2(b.buf, m); use(&b); }\n")
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "schedwant.py"), w, "--func", "w", "--region", "0",
                        "--want-lex", "5,1,2,3,4,6,7,12,8,9,10,11,13,14,15", "--", "/O2"],
                       capture_output=True, text=True, cwd=HERE)
    check("x360-6251 schedwant: the last Schedule run's region replayed by the Xenon model as traced; the Xbox "
          "perturbations (dep, barrier, slot) tried",
          ("(= traced)" in r.stdout, "(the last of" in r.stdout, bool(re.search(r"of (\d{3,}) perturbations", r.stdout))),
          (True, True, True))
    lb = os.path.join(d, "lbl.cpp")
    open(lb, "w").write("struct O { int a, b, c; };\nextern void g(O*, int);\n"
                        "void f(O* o, int x, int y) { o->a = x; unused: o->b = y; o->c = x + y; g(o, y); }\n")
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "c2sched.py"), lb, "--func", "?f@@", "--all", "--",
                        "/O2", "/TP"], capture_output=True, text=True, cwd=HERE)
    r2 = subprocess.run([sys.executable, os.path.join(HERE, "tools", "schedwant.py"), lb, "--func", "?f@@", "--asm-vs",
                         lb, "--", "/O2", "/TP"], capture_output=True, text=True, cwd=HERE)
    check("x360-6251 c2sched: an unused C label is a code-less OPUSERLABEL node (an issue slot, no code; LSC4 829F9A40 / "
          "82696690); schedwant --asm-vs with no words of the original in the file says so",
          ("OPUSERLABEL" in r.stdout, r2.returncode != 0 and "the original's words" in r2.stderr), (True, True))
    x360_schedwant_swap('x360-6251', w, d)
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "symkeys.py"), "keys", src, "--func", "o_loop",
                        "--", "/O2"], capture_output=True, text=True, cwd=HERE)
    m = re.search(r"replay: (\d+)/(\d+) keys reproduced", r.stdout)
    check("x360-6251 symkeys: 8153's allocator model replays every key",
          m and m.group(1) == m.group(2) and int(m.group(2)) > 100, True)
    nf, tot = _x360_predict("x360-6251", [src, os.path.join(HERE, "tests", "data", "x360_float.cpp")])
    check("x360-6251 rasim check --predict: every colouring and decision of x360_ops.cpp and x360_float.cpp, the "
          "integer class and the float class (fp0 .. fp31, a class view), predicted; no state difference",
          (nf >= 30, tot["int"][0] == tot["int"][1], tot["int"][2] == tot["int"][3], tot["float"][1] >= 10,
           tot["float"][0] == tot["float"][1], tot["float"][2] == tot["float"][3], tot["int"][4] + tot["float"][4]),
          (True, True, True, True, True, True, 0))
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "realize_ppc.py"), "--c2", "6251", "edit",
                        os.path.join(HERE, "tests", "data", "x360_float.cpp"), "--func", "f_mix", "ref:n:4",
                        "--jobs", "2", "--keep", os.path.join(d, "rz"), "--", "/O2"], capture_output=True, text=True, cwd=HERE)
    check("x360-6251 realize_ppc: block 4 maps to f_mix's loop-body lines through the PowerPC IL; the catalogue's "
          "constructs compiled with the Xbox cl realise ref:n:4 and name the registers that moved",
          ("block 4 = source lines +4,5" in r.stdout, bool(re.search(r"^\s+yes\s+(eqif|store)\s+code \d+", r.stdout, re.M)),
           bool(re.search(r"registers: .*r3\d", r.stdout))), (True, True, True))
    sys.path.insert(0, os.path.join(HERE, "tools"))
    import x360check, msvc
    f = os.path.join(d, "f.cpp")
    open(f, "w").write('extern "C" char g_82001234[];\nstruct S { char pad[0x17f]; bool b; };\n'
                       'extern "C" char* FUN_82000000(S* s) { s->b = false; return g_82001234; }\n')
    obj = os.path.join(d, "f.obj")
    rc, _o = msvc.run("cl", ["/nologo", "/c", "/O2", "/Fo" + obj, f], capture=True)
    nm, code, rel = x360check.Obj(obj).function(0x82000000)
    import struct
    orig = bytearray(code)
    for o, (t, sym, _ro) in rel.items():
        w = struct.unpack_from(">I", orig, o)[0]
        if t == x360check.REFHI:
            w = (w & 0xFFFF0000) | (((0x82001234 + 0x8000) >> 16) & 0xffff)
        elif t == x360check.REFLO:
            w = (w & 0xFFFF0000) | 0x1234
        struct.pack_into(">I", orig, o, w)
    same = x360check.compare(code, rel, bytes(orig), 0x82000000)
    bad = bytearray(orig)
    struct.pack_into(">I", bad, 4, struct.unpack_from(">I", bad, 4)[0] ^ 1)
    kinds = [k for _o2, k, _a, _b in x360check.compare(code, rel, bytes(bad), 0x82000000)]
    check("x360check (6251): our own words with g_82001234's halves match; one changed field is reported",
          (rc, os.path.basename(str(msvc.TC)), same, len(kinds) == 1),
          (0, "c2-14.00.6251-xbox360", [], True))
    _x360_vec("x360-6251", "6251")


x360_6251_tests()


def x360_ppcalign_tests():
    """The PowerPC aligner (tools/x360/ppcalign.py: by alliebyte (LSC4), adapted from alliebyte/c2scope
    research/6251/alignment, test_alignment.py's synthetic cases): two instructions around a code-less marker, the
    original reversed; a dependence, repeated code, a damaged issue order, a damaged listing, an unrelated original;
    their benchmark's controls and the emission stream reader. No compiler: every build."""
    sys.path.insert(0, os.path.join(HERE, "tools", "x360"))
    import random
    import ppcalign as A, ppcalign_bench as B
    lst = "demo PROC\n  00000\t7c642a14\tadd r3,r4,r5\n  00004\t7ce64278\txor r6,r7,r8\ndemo ENDP"
    nodes = {1: A.Node(1, None, "add | r3:1004 <- r4:1004 r5:1004"), 2: A.Node(2, 0x314, None),
             3: A.Node(3, None, "xor | r6:1004 <- r7:1004 r8:1004")}
    region = A.Region(0, nodes, [1, 2, 3], [])
    code = A.listing(lst, "demo")
    words = tuple(i.word for i in code)
    ex = lambda r=region, orig=words[::-1]: A.align(A.Case("demo", [r], code, words, {}, orig, 0))[0]
    p, v = ex()
    check("ppcalign: two words reversed around a code-less marker: placed, the marker keeps its slot",
          (p.lines, v.status, v.wanted, v.pairs), ({1: 0, 3: 1}, "reordered", [3, 2, 1], [(1, 3)]))
    check("ppcalign: the original's order = ours: same", ex(orig=words)[1].status, "same")
    check("ppcalign abstains: a node of unknown kind; a dependence turned round",
          (ex(region._replace(nodes={**nodes, 2: A.Node(2, None, None)}))[0].lines,
           ex(region._replace(edges=[(1, 3, 1)]))[1].status), (None, "abstain"))
    check("ppcalign abstains: repeated code; an issue order missing or repeating a node",
          (A.place([region], code + code)[0].lines,
           [ex(region._replace(order=o))[0].lines for o in ([1, 2], [1, 2, 4], [1, 1, 3])]), (None, [None] * 3))
    try:
        A.listing(lst.replace("00004", "00008"), "demo")
        bad = False
    except ValueError:
        bad = True
    check("ppcalign: a listing whose rows are not consecutive words is an error; an unrelated original abstains",
          (bad, [ex(orig=w)[1].status for w in (words[:1], (words[0], 0))]), (True, ["abstain"] * 2))
    case = A.Case("demo", [region], code, words, {}, words[::-1], 0)
    spots = {0: {1: 0, 2: None, 3: 1}}
    rows = [(True, "add", "xor"), (True, "xor", "add")]
    pl, order, _ = B.evaluate([region], spots, rows, case)
    counts = B.controls(case, spots, random.Random(6251))
    check("ppcalign_bench: scored right; controls: neighbours exchanged found, doubled code abstains, nothing WRONG",
          (pl["correct, unique"], order["reordered: correct"], counts["neighbours exchanged: correct"],
           counts["code doubled: abstain"], any("WRONG" in k for k in counts)), (1, 1, 1, 1, False))
    st = B.check_stream("E 0 0 6\nT I a add\nT I c xor", words, {})
    check("ppcalign_bench: the emission stream (EncEmitFunc): one tuple per word, P lines emit nothing",
          (st["tuples"] == st["words"], B.reversed_pairs({1: 0, 2: None, 3: 1}, rows),
           B.emission("E 0 0 6\nT I a add\nT P b marker\nT I c xor")[0]), (True, {(1, 3)}, ["a", "c"]))


x360_ppcalign_tests()


def x360_image_tests():
    """x360check's image reader and x360img's Rich names, on a synthetic image (no compiler, no game). A XEX's PE
    (x360img.py pe) is the loaded image: bytes sit at their RVA even where a section's PointerToRawData says otherwise
    (GTA IV: .text raw 0x118c00, RVA 0x120000); pefile's mapping moved such code by the difference."""
    import struct
    sys.path.insert(0, os.path.join(HERE, "tools"))
    old_b = os.environ.get("C2_BUILD")
    import x360check, x360img          # x360check sets C2_BUILD to an Xbox build when imported: put it back, or every
    if old_b is None:                  # later test of an x86 run (the probes) compiles with the Xbox cl
        os.environ.pop("C2_BUILD", None)
    else:
        os.environ["C2_BUILD"] = old_b
    size = 0x3000
    img = bytearray(size)
    img[0:2] = b"MZ"
    struct.pack_into("<I", img, 0x3c, 0x80)
    img[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", img, 0x84, 0x1F2, 1, 0, 0, 0, 0xE0, 0x102)       # one section, PE32 header
    struct.pack_into("<H", img, 0x98, 0x10B)
    struct.pack_into("<I", img, 0x98 + 28, 0x82000000)                           # ImageBase
    struct.pack_into("<II", img, 0x98 + 32, 0x1000, 0x200)                       # section / file alignment
    struct.pack_into("<I", img, 0x98 + 56, size + 0x4000)                        # SizeOfImage: past the file's end (GTA IV)
    struct.pack_into("<I", img, 0x98 + 60, 0x1000)                               # SizeOfHeaders
    struct.pack_into("<I", img, 0x98 + 92, 16)
    sh = 0x98 + 0xE0
    img[sh:sh + 8] = b".text\0\0\0"
    struct.pack_into("<IIII", img, sh + 8, 0x1000, 0x2000, 0x1000, 0x1800)       # raw 0x1800 != RVA 0x2000
    struct.pack_into("<I", img, sh + 36, 0x60000020)
    struct.pack_into(">I", img, 0x2000, 0x4E800020)                              # blr at its RVA
    d = tempfile.mkdtemp()
    p = os.path.join(d, "flat.pe")
    open(p, "wb").write(img)
    base, mem = x360check.image(p)
    check("x360check image: a XEX's flat PE is read by RVA (blr at 0x82002000)",
          (hex(base), bytes(mem[0x2000:0x2004]).hex()), ("0x82000000", "4e800020"))
    check("x360img info: LTCG C++ objects (prodid 0x72) named, and they name the --c2 build",
          (x360img.RICH_TOOLS.get(0x72), 0x72 in x360img.CL_PRODS), ("C++ 14.00 /GL", True))


x360_image_tests()


def x360_icount_tests():
    """icount on the Xbox 360 builds (PowerPC listings, pass hooks from the table's icount_passes; docs/c2/icount.md
    3.2): the probes of tests/data/icount.cpp, the PowerPC listing reader, and a Grand Theft Auto IV near miss when
    its image and source are on hand (6251)."""
    if ARCH != "ppc":
        skip("icount on the Xbox 360 builds (9 checks)", "Xbox 360 builds only (C2_BUILD=xbox360 / 6251)")
        return
    b8153 = _c2b.name() == "15.00.8153-xbox360"
    d = tempfile.mkdtemp()

    def ic(src, *args):
        js = os.path.join(d, "r.json")
        if os.path.exists(js):
            os.remove(js)
        r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "icount.py"), src] + list(args[:-1]) +
                           ["--json", js, "--"] + args[-1], capture_output=True, text=True, cwd=HERE)
        if VERBOSE:
            print(r.stdout[-3000:], r.stderr[-2000:])
        j = json.load(open(js)) if os.path.exists(js) else {}
        return j.get("ours", 0) - j.get("orig", 0), sorted(j.get("classes", {}))
    src = os.path.join(HERE, "tests", "data", "icount.cpp")

    def classes(p):
        return ic(src, "--func", "::%s_ours" % p, "--vs-func", "::%s_orig" % p, ["/TP", "/O2"])
    if b8153:
        check("icount x360: one load where the original reloads: removed-by:GlobalOptimize/CSE", classes("cse"),
              (-1, ["removed-by:GlobalOptimize/CSE"]))
        check("icount x360: a reference used twice keeps a reload: kept:path (plain IL dump: no branch targets)",
              classes("alias"), (1, ["kept:path"]))
    else:       # 6251 loads p->q once in both variants
        check("icount x360-6251: cse and alias probes: the same code on both sides", (classes("cse"), classes("alias")),
              ((0, []), (0, [])))
    dl, cl = classes("kill")
    check("icount x360: a reload after a store through another pointer: kept:kill (the load Lower splits off)",
          (dl, "kept:kill" in cl), (2 if b8153 else 1, True))
    dl, cl = classes("range")
    check("icount x360: the struct copy's field tested twice: folded:range-check", (dl, "folded:range-check" in cl),
          (-3, True))
    dl, cl = classes("dead")
    check("icount x360: the first of two stores is dead (li + stw): removed-by:GlobalOptimize/DeadStores",
          (dl, "removed-by:GlobalOptimize/DeadStores" in cl), (-2, True))
    dl, cl = classes("tail")
    check("icount x360: equal arm tails merged: merged:FgDoLateFlowOpts", (dl, "merged:FgDoLateFlowOpts" in cl),
          (-3, True))
    check("icount x360: a statement the original has (li + stw): structure", classes("stmt"), (-2, ["structure"]))
    sys.path.insert(0, os.path.join(HERE, "tools"))
    import icount
    k = icount.ppc_key(("lwz", "r10, 0xc(r31)", False, False)), icount.ppc_key(("bl", "0x82001000", False, False)), \
        icount.ppc_kind("stwu", "r1, -0x60(r1)"), icount.ppc_kind("lfs", "f0, 8(r3)")
    check("icount x360: PowerPC keys and kinds (d(rN) as [rN+d], a call target T, stwu r1 the frame)",
          k, (("lwz", "r10", "[r31+12]"), ("bl", "T"), "stack", "load"))
    gta = os.path.join(HERE, "work", "xdk", "gta4", "gta4_tu8.pe")
    nm = os.path.join(HERE, "work", "xdk", "gta4", "lsc4cpp", "near-misses", "82A23E10.cpp")
    if b8153 or not (os.path.exists(gta) and os.path.exists(nm)):
        skip("icount x360-6251: GTA IV 0x82A23E10 (1 check)", "6251 with work/xdk/gta4 (image and near misses)")
        return
    check("icount x360-6251: GTA IV 0x82A23E10 near miss: one instruction fewer, the bool's OPQUESTION lowered "
          "(lower:LoFinalLower)", ic(nm, "--func", "Sub_82A23E10", "--image", gta, "--va", "0x82A23E10", "--size",
                                     "240", ["/O1"]), (-1, ["lower:LoFinalLower"]))


x360_icount_tests()


def inline_order_tests():
    """c2inline --order and the body column (docs/c2/inline.md "Compile order"): the callee-first bottom-up order,
    a cycle's back edge (the callee is not compiled yet: body no), a virtual call (no edge: caller first), and
    /Od (source order). 13.10 only: the probes are 13.10's."""
    if not c2build.v13(BUILD):
        skip("c2inline order/body (18 checks)", "13.10 and 13.00.9466 builds only (C2_BUILD=13.10.3052 / 13.10.3077 / 13.00.9466)")
        return
    src = os.path.join(HERE, "tests", "data", "inline_order.cpp")

    def run(*cl):
        r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "c2inline.py"), src, "--order", "--"] +
                           ["/TP", "/MT", "/GS", "/EHsc", "/Gy"] + list(cl), capture_output=True, text=True, cwd=HERE)
        out = r.stdout + r.stderr
        order = [m.group(1) for m in re.finditer(r"^\s+\d+\s+\?+(\w+)@", out, re.M)]
        rows = {}
        for m in re.finditer(r"^\?(\w+)@@\S+\s+\?(\w+)@@\S+\s+1\s.*?\s(yes|no|extern)\s+(INLINE|call)\b", out, re.M):
            rows[(m.group(1), m.group(2))] = (m.group(3), m.group(4))
        return out, order, rows

    out, order, rows = run()
    check("c2inline --order: callee-first bottom-up (late before its caller), a cycle in source order, "
          "virtual caller first", order, ["late", "cyc_a", "cyc_b", "u", "vf", "caller_late"])
    check("c2inline body: a callee defined later but compiled first: body yes, inlined",
          rows.get(("caller_late", "late")), ("yes", "INLINE"))
    check("c2inline body: the cycle's first-compiled member sees the other uncompiled: body no, a call",
          rows.get(("cyc_a", "cyc_b")), ("no", "call"))
    check("c2inline body: the second member sees the first compiled: body yes, inlined",
          rows.get(("cyc_b", "cyc_a")), ("yes", "INLINE"))
    out, order, rows = run("/Od")
    check("c2inline --order /Od: no call-graph order, source order", order,
          ["caller_late", "late", "cyc_a", "cyc_b", "u", "vf"])
    gen = os.path.join(HERE, "tests", "data", "inline_gen.cpp")
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "c2inline.py"), gen, "--order", "--func", "copy", "--",
                        "/TP", "/MT", "/EHsc", "/GS"], capture_output=True, text=True, cwd=HERE)
    check("c2inline --func: a site nested in an inlinee (depth 2) shows for the outer function",
          bool(re.search(r"^in \?\?0W@@\S+\s+\?\?0B@@\S+\s+2\s", r.stdout, re.M)), True)
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "c2inline.py"), gen, "--order", "--",
                        "/TP", "/MT", "/EHsc", "/GS"], capture_output=True, text=True, cwd=HERE)
    order = re.findall(r"^\s+\d+\s+\?+(\w+)@", r.stdout, re.M)
    check("c2inline --order /O2: a virtual vector-deleting-dtor call has no edge: vdel before ??_EDer, but a direct "
          "??_ET before build", (order.index("vdel") < order.index("_EDer"), order.index("_ET") < order.index("build")),
          (True, True))
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "c2inline.py"), gen, "--order", "--",
                        "/TP", "/MT", "/EHsc", "/GS", "/Og-"], capture_output=True, text=True, cwd=HERE)
    order = re.findall(r"^\s+\d+\s+\?+(\w+)@", r.stdout, re.M)
    check("c2inline /Og-: no call graph: build before its generated ??_E; an expanded static callee is body never",
          (order.index("build") < order.index("_ET"), bool(re.search(r"\?sh@@\S+\s+1\s.*\snever\s+INLINE", r.stdout))),
          (True, True))

    # /GL + link /LTCG (c2ltcg.py's build, traced inside link.exe): the compile order is still callee-first and a
    # helper in the other module is inlined, but the image layout follows the IL order: caller first
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "c2inline.py"),
                        os.path.join(HERE, "tests", "data", "inline_ltcg_a.cpp"), "--order", "--with",
                        os.path.join(HERE, "tests", "data", "inline_ltcg_b.cpp"), "--", "/TP", "/MT", "/EHsc", "/GS", "/Gy"],
                       capture_output=True, text=True, cwd=HERE)
    comp, _, lay = r.stdout.partition("image layout")
    comp = re.findall(r"^\s+\d+\s+\?+(\w+)@", comp, re.M)
    lay = re.findall(r"^\s+\d+\s+\?+(\w+)@", lay.split("caller ")[0], re.M)
    check("c2inline --with (LTCG): compile order callee-first (late_helper before a_late, _ET before a_vec)",
          (comp.index("late_helper") < comp.index("a_late"), comp.index("_ET") < comp.index("a_vec")), (True, True))
    check("c2inline --with (LTCG): image layout is the IL order: a_late before late_helper, _ET right after a_vec",
          (lay.index("a_late") < lay.index("late_helper"), lay.index("_ET") == lay.index("a_vec") + 1), (True, True))
    check("c2inline --with (LTCG): a helper in the other module is inlined (a_far / far_helper body yes INLINE)",
          bool(re.search(r"\?a_far@@\S+\s+\?far_helper@@\S+\s+1\s.*\syes\s+INLINE", r.stdout)), True)

    # one TU, no /GL: static functions (address not taken) take register arguments, everything else the stack
    import tempfile
    kd = tempfile.mkdtemp()
    subprocess.run([sys.executable, os.path.join(HERE, "tools", "c2inline.py"),
                    os.path.join(HERE, "tests", "data", "inline_static_cc.cpp"), "--keep", kd, "--", "/TP", "/MT", "/EHsc",
                    "/GS", "/Ob0"], capture_output=True, text=True, cwd=HERE)
    lst = open(os.path.join(kd, "inline_static_cc.asm")).read().replace("\r", "")
    regs = {m.group(1).split("@")[0].lstrip("?"): bool(m.group(2))
            for m in re.finditer(r"^(\?\S+) PROC[^\n]*\n((?:; _\w+\$ = [a-z]+\n)*)", lst, re.M)}
    check("static-function register arguments (13.10, one TU): static, stdcall static, recursive static yes; "
          "address-taken, anonymous namespace, extern, static member no",
          [regs.get(n) for n in ("f_static", "f_std", "f_rec", "f_addr", "f_anon", "f_extern", "sm")],
          [True, True, True, False, False, False, False])

    # per-caller / per-site reasons (inline.md "Why one caller calls a helper its sibling inlines")
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "c2inline.py"),
                        os.path.join(HERE, "tests", "data", "inline_site.cpp"), "--", "/TP", "/MT", "/EHsc", "/GS"],
                       capture_output=True, text=True, cwd=HERE)
    site = {}
    for m in re.finditer(r"^(?:in )?\?(\w+)@@\S+\s+\?(\w+)@@\S+\s+(\d+)\s.*?\s(INLINE|call)\b", r.stdout, re.M):
        site.setdefault((m.group(1), m.group(2)), []).append((int(m.group(3)), m.group(4)))
    v = lambda a, b: [x[1] for x in site.get((a, b), []) if x[0] == 1]
    check("site: a callee with unwind state is a candidate only for a caller with EH state (e_none no site, e_local inlined)",
          (v("e_none", "k_dtor"), v("e_local", "k_dtor")), ([], ["INLINE"]))
    check("site: weight: h (c 42) inlined at 0 and 2 if-arms, a call at 3 (v 84)",
          (v("w0", "h"), v("w2", "h"), v("w3", "h")), (["INLINE"], ["INLINE"], ["call"]))
    check("site: in a catch handler h stays a call, the tiny t is inlined (early accept); in the try body h is inlined",
          (v("c_hand", "h"), v("c_hand_t", "t"), v("c_body", "h")), (["call"], ["INLINE"], ["INLINE"]))
    check("site: in a __try body only a callee of size <= 10 is inlined", (v("s_try_h", "h"), v("s_try_s", "s1")),
          (["call"], ["INLINE"]))
    check("site: #pragma inline_depth(2): a site at depth 3 stays a call, the top-level one is inlined",
          (v("d_top", "d3"), any(x[1] == "call" for k, vv in site.items() if k[0] in ("d1", "d2", "d3", "d_top")
                                  for x in vv if x[0] == 3)), (["INLINE"], True))
    check("site: ~NavLike (member with a dtor: unwind state) is inlined into l_nav (a local) but not into the generated "
          "??_G (no EH state: no site row)",
          (bool(re.search(r"^\?l_nav@@\S+\s+\?\?1NavLike@@\S+\s+1\s.*\sINLINE", r.stdout, re.M)),
           bool(re.search(r"^\?\?_GNavLike@@", r.stdout, re.M))), (True, False))


inline_order_tests()


def probe_modules():
    """tests/probes/*.py: probe checks kept in their own files (one per doc or topic), run in this module's namespace
    so they use check(), rule_compile(), rule_proc(), rule_trace(), RKEY and the other helpers directly."""
    import glob
    for f in sorted(glob.glob(os.path.join(HERE, "tests", "probes", "*.py"))):
        why = lacking("probe:" + os.path.basename(f))
        if why:
            skip("probes/%s" % os.path.basename(f), why)
            continue
        exec(compile(open(f).read(), f, "exec"), dict(globals(), __file__=f))


probe_modules()

print("%d of %d passed" % (sum(results), len(results)))
sys.exit(0 if all(results) else 1)
