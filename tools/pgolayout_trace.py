#!/usr/bin/env python3
"""Ground truth for tools/pgolayout.py: real profile-guided builds by cl 17.00.61030 x86 under wine, the /LTCG:PGO
link traced (docs/c2/layout.md "Profile-guided block order").

  tools/pgolayout_trace.py gen SEED NFUNCS > prog.c        a random program (if/else, loops, switch, early returns);
                                                          its main takes PROFILE ITERS and changes every branch's odds
  tools/pgolayout_trace.py run SRC.c OUTDIR [ARGS ...]     cl /O2 /GL, link /LTCG:PGI, run once per ARGS (one quoted
                                                          string each), link /LTCG:PGO traced -> OUTDIR/c2trace.log
  tools/pgolayout_trace.py pack OUT.json OUTDIR ...         the traced functions of these runs in one file
  tools/pgolayout_trace.py check OUTDIR|PACK.json ...      the model's order against c2's, per function
             --oracle   take c2's own cold-split choices (PogoOptShouldSeparateDeadTrace needs byte sizes)
             --guess    counts guessed instead of read (every successor equally likely)
  tools/pgolayout_trace.py forced REPO OUT.json [N]        c2force `blocks` listings of MSVC-2012-Decomp's `forced`
                                                          functions with their proven orders (input of pgolayout.py
                                                          search); C2TRACE_REMOTE=0 MSVC_REMOTE=0, 4 workers

The trace: a probe in PogoOptFormTracesCoreImpact's block-collection loop logs every flow-graph block (number, count,
flags, up to 10 successor arcs with counts, up to 10 predecessors in list order), and PogoOptMoveBlock's calls give
c2's order. The run needs a toolchain copy with the profile DLLs: it makes work/pgo17/tc from
work/toolchain/c2-17.00.61030-x86-trace and VS 2012's pgodb110 / pgort110 (work/vs2012premium) on first use;
pgort.lib comes from work/vs2012premium/vc/lib, kernel32.lib from work/toolchain/vs2005-trace/SDK/Lib.
Every link runs /CGTHREADS:1; c2 still compiles on two threads, and the log's `# thread N` lines keep them apart."""
import concurrent.futures as cf
import json
import os
import random
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
W = os.path.join(ROOT, "work")
TC = os.path.join(W, "pgo17", "tc")
VS12 = os.path.join(W, "vs2012premium", "t", "Program Files", "Microsoft Visual Studio 11.0", "VC", "bin")
PREFIX = os.path.join(W, "toolchain", "wineprefix")

# c2 17.00.61030 x86 (the x86-code compiler; base 50d60000): BLOCK +0 next, +4 prev, +8 preds, +0xc succs,
# +0x18 flags, +0x17c number, +0x190 count; ARC +0 next succ, +4 next pred, +8 src, +0xc dst, +0x18 count
PROBE, MOVEBLOCK, SEPDEAD, CODEMOTION = 0x50f865a2, 0x50f86a40, 0x50f88180, 0x50f85db0
NUM, CNT, FL = 0x17c, 0x190, 0x18


def toolchain():
    if os.path.exists(os.path.join(TC, "VC", "Bin", "pgodb110.dll")):
        return
    src = os.path.join(W, "toolchain", "c2-17.00.61030-x86-trace")
    os.makedirs(os.path.join(TC, "VC"), exist_ok=True)
    shutil.copytree(os.path.join(src, "VC", "Bin"), os.path.join(TC, "VC", "Bin"), dirs_exist_ok=True)
    for d in ("LIB", "INCLUDE"):
        if not os.path.exists(os.path.join(TC, "VC", d)):
            os.symlink(os.path.join(src, "VC", d), os.path.join(TC, "VC", d))
    if not os.path.exists(os.path.join(TC, "SDK")):
        os.symlink(os.path.realpath(os.path.join(src, "SDK")), os.path.join(TC, "SDK"))
    for f in ("pgodb110.dll", "pgort110.dll", "pgomgr.exe", "pgosweep.exe", "pgocvt.exe"):
        shutil.copy(os.path.join(VS12, f), os.path.join(TC, "VC", "Bin", f))
    for f in ("pgort110ui.dll", "pgoui.dll"):
        if os.path.exists(os.path.join(VS12, "1033", f)):
            shutil.copy(os.path.join(VS12, "1033", f), os.path.join(TC, "VC", "Bin", "1033", f))


def wenv():
    z = lambda p: "Z:" + p  # noqa: E731
    return dict(os.environ, WINEPREFIX=PREFIX, WINEDEBUG="-all", WINEPATH=z(os.path.join(TC, "VC", "Bin")),
                INCLUDE=";".join(z(p) for p in (os.path.join(TC, "VC", "INCLUDE"), os.path.join(TC, "SDK", "Include"))),
                LIB=";".join(z(p) for p in (os.path.join(TC, "VC", "LIB"), os.path.join(TC, "SDK", "Lib"),
                                            os.path.join(W, "vs2012premium", "vc", "lib"),
                                            os.path.join(W, "toolchain", "vs2005-trace", "SDK", "Lib"))))


def tool(name, *args, env=None):
    r = subprocess.run(["wine", os.path.join(TC, "VC", "Bin", name)] + list(args), env=env or wenv(),
                       capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=600)
    if r.returncode:
        sys.exit("%s failed (%d):\n%s" % (name, r.returncode, (r.stdout + r.stderr)[-2000:]))
    return r.stdout


# ---- gen ----


def gen(seed, nf):
    R = random.Random(seed)
    out = ["#include <stdio.h>", "#include <stdlib.h>",
           "volatile int sinkv;", "__declspec(noinline) void sink(int x) { sinkv += x; }",
           "__declspec(noinline) int ext(int x) { return x * 7 + sinkv; }", ""]

    def cond():
        v = R.choice(["a", "b", "s", "a ^ b", "i"])
        k = R.choice(["(%s & %d) == %d" % (v, m, R.randrange(m + 1)) for m in (1, 3, 7, 15)] +
                     ["%s > %d" % (v, R.randrange(-50, 200)), "%s < %d" % (v, R.randrange(0, 100)),
                      "%s %% %d == 0" % (v, R.randrange(2, 9)), "%s == %d" % (v, R.randrange(0, 40))])
        return k

    def simple(ind):
        return ind + R.choice(["s += a * %d;" % R.randrange(1, 9), "s ^= b + %d;" % R.randrange(9), "p[i & 7] += s;",
                               "sink(s + %d);" % R.randrange(9), "s = ext(s);", "b += s >> 3;", "a -= b & 15;"])

    def block(depth, inloop, ind):
        lines = []
        for _ in range(R.randrange(1, 4)):
            r = R.random()
            if depth >= 3 or r < 0.35:
                lines.append(simple(ind))
            elif r < 0.55:
                lines.append(ind + "if (%s) {" % cond())
                lines += block(depth + 1, inloop, ind + "    ")
                if R.random() < 0.5:
                    lines.append(ind + "} else {")
                    lines += block(depth + 1, inloop, ind + "    ")
                lines.append(ind + "}")
            elif r < 0.65:
                lines.append(ind + "if (%s) { sink(%d); return s + %d; }" % (cond(), R.randrange(9), R.randrange(9)))
            elif r < 0.72 and inloop:
                lines.append(ind + "if (%s) %s;" % (cond(), R.choice(["break", "continue"])))
            elif r < 0.85 and not inloop:
                lines.append(ind + "for (i = 0; i < (a & %d) + %d; i++) {" % (R.choice([3, 7, 15]), R.randrange(0, 4)))
                lines += block(depth + 1, True, ind + "    ")
                lines.append(ind + "}")
            else:
                k = R.randrange(3, 7)
                lines.append(ind + "switch ((unsigned)(%s) %% %d) {" % (R.choice(["a", "b", "a + b"]), k + R.randrange(2)))
                for c in range(k):
                    lines.append(ind + "case %d:" % c)
                    lines += block(depth + 1, inloop, ind + "    ")
                    if R.random() < 0.85:
                        lines.append(ind + "    break;")
                if R.random() < 0.5:
                    lines.append(ind + "default:")
                    lines += block(depth + 1, inloop, ind + "    ")
                lines.append(ind + "}")
        return lines

    for f in range(nf):
        out.append("__declspec(noinline) int f%d(int a, int b, int *p) {" % f)
        out.append("    int s = a, i = 0;")
        out += block(0, False, "    ")
        out.append("    return s;")
        out.append("}")
        out.append("")
    out.append("int main(int argc, char **argv) {")
    out.append("    int prof = argc > 1 ? atoi(argv[1]) : 0, it = argc > 2 ? atoi(argv[2]) : 3000, k, r = 0;")
    out.append("    int p[8] = {0};")
    out.append("    int ra = 1 + (prof * 37) % 300, rb = 1 + (prof * 53) % 120, oa = (prof * 11) % 40 - 10;")
    out.append("    srand(prof * 7919 + 1);")
    out.append("    for (k = 0; k < it; k++) {")
    out.append("        int a, b;")
    out.append("        a = rand() % ra + oa; b = rand() % rb;")
    for f in range(nf):
        out.append("        if (rand() %% %d) r += f%d(a, b, p);" % (R.randrange(2, 6), f))
    out.append("    }")
    out.append('    printf("%d\\n", r);')
    out.append("    return 0;")
    out.append("}")
    return "\n".join(out) + "\n"




# ---- run ----

def hook_texts():
    blk = ["edx>%#x" % NUM, "edx>%#x" % CNT, "edx>%#x" % (CNT + 4), "edx>%#x" % FL, "edx>0>%#x" % NUM]
    p = "edx>0xc"
    for _ in range(10):
        blk += [p + ">0xc>%#x" % NUM, p + ">0x18", p + ">0x1c"]
        p += ">0"
    p = "edx>8"
    for _ in range(10):
        blk.append(p + ">8>%#x" % NUM)
        p += ">4"
    return ["%x=%s" % (PROBE, ",".join(blk)), "%x=ecx>%#x,edx>%#x,s2" % (MOVEBLOCK, NUM, NUM),
            "%x=edx>%#x" % (SEPDEAD, NUM), "%x=ecx>0>4$" % CODEMOTION]


def run(src, out, runs):
    os.environ["C2_BUILD"] = "17.00.61030-x86"
    sys.path.insert(0, HERE)
    import c2trace
    toolchain()
    src, out = os.path.abspath(src), os.path.abspath(out)
    os.makedirs(out, exist_ok=True)
    os.chdir(out)
    stem = os.path.splitext(os.path.basename(src))[0]
    if os.path.abspath(stem + ".c") != src:
        shutil.copy(src, stem + ".c")
    for f in ("pgort110.dll", "msvcr110.dll"):
        shutil.copy(os.path.join(TC, "VC", "Bin", f), f)
    for f in os.listdir("."):
        if f.endswith((".pgc", ".pgd")) or f == "c2trace.log":
            os.remove(f)
    tool("cl.exe", "/nologo", "/c", "/O2", "/GL", stem + ".c")
    tool("link.exe", "/nologo", "/LTCG:PGI", "/CGTHREADS:1", "/OUT:i.exe", "/PGD:p.pgd", stem + ".obj")
    e = dict(os.environ, WINEPREFIX=PREFIX, WINEDEBUG="-all")
    for a in runs or [""]:
        subprocess.run(["wine", "i.exe"] + a.split(), env=e, capture_output=True, timeout=600, stdin=subprocess.DEVNULL)
    img = c2trace.Image("c2")
    hs = [c2trace.parse_hook(img, h) for h in hook_texts()]
    c2trace.write_cfg("c2trace.cfg", img, hs, func=False)
    e = dict(wenv(), C2TRACE_CFG="Z:" + out + "/c2trace.cfg", C2TRACE_LOG="Z:" + out + "/c2trace.log")
    e.pop("C2FORCE", None)
    tool("link.exe", "/nologo", "/LTCG:PGO", "/CGTHREADS:1", "/OUT:o.exe", "/PGD:p.pgd", "/MAP", stem + ".obj", env=e)
    print(out + "/c2trace.log")


# ---- check ----

def parse(path):
    """-> [{name, blocks {num: {count, flags, succ [(dst, count)], preds}}, moves [(after, b, first)], anchor}]"""
    funcs, curs, th = [], {}, 0
    for ln in open(path, errors="replace"):
        if ln.startswith("# thread "):
            th = int(ln.split()[2])
            continue
        if not ln.startswith("E "):
            continue
        head, _, rest = ln.partition("|")
        h, v, cur = int(head.split()[3]), rest.split(), curs.get(th)
        if h == 3:
            cur = curs[th] = dict(name=rest.strip().strip('"'), blocks={}, moves=[], anchor=None)
            funcs.append(cur)
        elif cur is None:
            continue
        elif h == 0:
            succ, k = [], 5
            while k < 35 and v[k] != "?":
                succ.append((int(v[k], 16), int(v[k + 1], 16) + (int(v[k + 2], 16) << 32)))
                k += 3
            cur["blocks"][int(v[0], 16)] = dict(count=int(v[1], 16) + (int(v[2], 16) << 32), flags=int(v[3], 16),
                                                succ=succ, preds=[int(x, 16) for x in v[35:45] if x != "?"])
        elif h == 1:
            cur["moves"].append((int(v[0], 16), int(v[1], 16), int(v[2], 16)))
        elif h == 2:
            cur["anchor"] = None if v[0] == "?" else int(v[0], 16)
    return [f for f in funcs if f["blocks"]]


def graph(f, guess=False):
    import pgolayout
    bl = f["blocks"]
    n = max(bl) + 1
    used = [b for b in bl if bl[b]["flags"] & 1]
    back = [b for b in bl if bl[b]["flags"] & 0x100000]
    succ = [bl[b]["succ"] for b in range(n)]
    cnt = [bl[b]["count"] for b in range(n)]
    if guess:
        P = [[0.0] * n for _ in range(n)]
        for b in range(n):
            for d, _c in succ[b]:
                P[b][d] += 1.0 / len(succ[b])
        x = pgolayout.solve([[(1.0 if i == j else 0.0) - P[j][i] for j in range(n)] for i in range(n)],
                            [10000.0] + [0.0] * (n - 1))
        if x is None:
            return None
        cnt = [int(round(v)) for v in x]
        succ = [[(d, int(round(x[b] * P[b][d]))) for d, _c in succ[b]] for b in range(n)]
        return pgolayout.Graph(n, cnt, succ, used, None)
    return pgolayout.Graph(n, cnt, succ, used, back, {b: bl[b]["preds"] for b in bl})


def c2order(f):
    order = [0] + [b for _a, b, _first in f["moves"]]
    return order + [b for b in range(max(f["blocks"]) + 1) if b not in order]


def load(d):
    if d.endswith(".json"):
        out = []
        for f in json.load(open(d)):
            f["blocks"] = {int(k): dict(v, succ=[tuple(x) for x in v["succ"]]) for k, v in f["blocks"].items()}
            out.append(f)
        return out
    return parse(os.path.join(d, "c2trace.log") if os.path.isdir(d) else d)


def pack(outp, dirs):
    allf = []
    for d in dirs:
        for f in parse(os.path.join(d, "c2trace.log")):
            f["run"] = os.path.basename(os.path.normpath(d))
            allf.append(f)
    json.dump(allf, open(outp, "w"), separators=(",", ":"))
    print("%d functions -> %s" % (len(allf), outp))


def check(dirs, oracle=False, guess=False):
    import pgolayout
    tot = ok = live_ok = 0
    for d in dirs:
        for f in load(d):
            g = graph(f, guess)
            if g is None:
                continue
            theirs = c2order(f)
            pos = {b: k for k, b in enumerate(theirs)}
            anc = f["anchor"]
            sep = (lambda t: anc is not None and pos[t[0]] >= pos[anc]) if oracle else None
            mine, _cold, traces = pgolayout.layout(g, separate=sep)
            nlive = 1 + sum(len(t) for t in traces if g.count[t[0]] != 0)
            tot += 1
            ok += mine == theirs
            live_ok += mine[:nlive] == theirs[:nlive]
            if mine != theirs:
                print("%-24s %s n=%d\n   c2    %s\n   model %s" % (f["name"], d, g.n, theirs, mine))
    print("%d of %d functions: the model's order is c2's; the live blocks' order in %d" % (ok, tot, live_ok))


# ---- forced ----

PL = None   # tools/prove_layout.py, loaded by init in each worker


def init(repo):
    global PL
    sys.path.insert(0, HERE)
    import prove_layout
    prove_layout.load(repo)
    PL = prove_layout


def one(args):
    repo, va, path, note, keep = args
    try:
        f = PL.target.Image().by_va[va]
        order, extra = PL.markers.forced_parts(note)
        _, o = PL.compile_(repo, path, [], os.path.join(keep, "base"))
        code = PL.check.pick(PL.target.Image(), o, f)
        if not code:
            return dict(va="%08x" % va, error="no function")
        lines = ["%s %s %s" % (x.split()[0], code.name, x.split(None, 1)[1] if " " in x else "") for x in extra]
        log, _ = PL.compile_(repo, path, lines + ["blocks " + code.name], os.path.join(keep, "blocks"))
        rows = [x for x in PL.c2force17.events(log)[1] if x.startswith("block ")]
        out = []
        for x in rows:
            w = x.split()
            k = w.index("instrs")
            end = w[k + 2]
            tgt = int(w[w.index("->") + 1]) if "->" in w else None
            out.append(dict(n=int(w[k + 1]), end=end, to=tgt, line=int(w[w.index("line") + 1])))
        return dict(va="%08x" % va, file=path, name=code.name, order=order, extra=extra, blocks=out)
    except (Exception, SystemExit) as e:
        return dict(va="%08x" % va, error="%s %s" % (type(e).__name__, str(e)[-200:]))




def forced(repo, outp, lim=0):
    repo = os.path.abspath(repo)
    init(repo)
    marks, _ = PL.markers.read()
    want = sorted(v for v, m in marks.items() if m[0] == "forced" and (PL.markers.forced_parts(m[1]) or ("",))[0])
    want = want[:lim] if lim else want
    keep = os.path.join(os.path.dirname(os.path.abspath(outp)), "keep12")
    res = []
    with cf.ProcessPoolExecutor(4, initializer=init, initargs=(repo,)) as ex:
        for r in ex.map(one, [(repo, v, marks[v][2], marks[v][1], os.path.join(keep, "%x" % v)) for v in want]):
            res.append(r)
            print(r["va"], r.get("error") or "%d blocks %s" % (len(r["blocks"]), r["order"]), flush=True)
    json.dump(res, open(outp, "w"), indent=0)


def main():
    a = sys.argv[1:]
    if not a:
        sys.exit(__doc__)
    sys.path.insert(0, HERE)
    if a[0] == "gen":
        sys.stdout.write(gen(int(a[1]), int(a[2])))
    elif a[0] == "run":
        run(a[1], a[2], a[3:])
    elif a[0] == "pack":
        pack(a[1], a[2:])
    elif a[0] == "check":
        check([x for x in a[1:] if not x.startswith("--")], "--oracle" in a, "--guess" in a)
    elif a[0] == "forced":
        forced(a[1], a[2], int(a[3]) if len(a) > 3 else 0)
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
