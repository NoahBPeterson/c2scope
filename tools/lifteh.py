#!/usr/bin/env python3
"""lifteh.py: does the lifter read C++ exception handling right? One small C++ function per shape cl writes (ehcases.py).

  lifteh.py run [--only REGEX] [--jobs N] [--flags "/O2 /EHsc"] [--all] [--keep DIR]
                                 compile the cases, lift them, and run each function's IL beside its code (ilcheck.py):
                                 calls return or throw, on both sides the handler is found, the objects are destroyed and
                                 the function goes on, each by its own reading of the tables
  lifteh.py run --cpp [..]       the C++ from the lifter, compiled and linked into the same program as the original
                                 functions; the program (under wine off Windows) calls both with the same arguments and
                                 the same script of what each callee throws, and compares what they log and return.
                                 --shape: the C++ that looks for the source's shape, to match (il2c_lift.unit), and not
                                 the one that keeps the behaviour (unit_runs)
  lifteh.py show NAME            one case: its source, its IL, the C++ from the lifter, the verdict
  lifteh.py list                 the cases

The compiler is C2_BUILD's (13.10, 14.00, 15.00). A case that is known to fail is in KNOWN with the reason.
Needs cl, link and a Python with unicorn (LIFTCHECK_PYTHON)."""
import argparse, collections, json, os, re, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import ehcases, liftforms

KNOWN = {}
KNOWN_CPP = {"static": "the function's static object has no name the lifted C++ could be linked to"}
SCRIPTS = 400                                             # runs of each function in the C++ test

MAIN = r"""
extern int env_log[4096]; extern int env_n; extern int env_script[64]; extern int env_at;
typedef int (__cdecl *F)(int, int);
static unsigned seed; static int rnd() { seed = seed * 1103515245 + 12345; return (seed >> 16) & 0x7fff; }
static int one(F f, int a, int b, int s, int* log, int* n) {
    int r = 0, k; seed = s;
    for (k = 0; k < 64; k++) env_script[k] = rnd() % 100 < 30 ? rnd() % 9 : rnd() % 2 * 10;
    env_n = env_at = 0; g0 = 11; g1 = 22;
    try { r = f(a, b); }
    catch (int e) { ev(70001); ev(e); } catch (D0& e) { ev(70002); ev(e.code); } catch (B0& e) { ev(70003); ev(e.code); }
    catch (const char* e) { ev(70004); } catch (P0& e) { ev(70005); ev(e.x); } catch (...) { ev(70006); }
    ev(r); ev(g0); ev(g1); *n = env_n; memcpy(log, env_log, env_n * 4); return r;
}
static int l0[4096], l1[4096];
int main(int argc, char** argv) {
    for (int c = atoi(argv[1]); c < N; c++) {
        if (!OLD[c]) continue;
        printf("start %d\n", c); fflush(stdout);
        int bad = 0, thrown = 0;
        for (int s = 0; s < RUNS && !bad; s++) {
            int a = s % 7, b = s / 7 % 6, n0, n1;
            if (s % 2) { one(NEW[c], a, b, s, l1, &n1); one(OLD[c], a, b, s, l0, &n0); }      // (a static object: one of them makes it)
            else { one(OLD[c], a, b, s, l0, &n0); one(NEW[c], a, b, s, l1, &n1); }
            for (int k = 0; k < n0; k++) if (l0[k] > 70000) thrown++;
            if (n0 != n1 || memcmp(l0, l1, n0 * 4)) {
                int k = 0; while (k < n0 && k < n1 && l0[k] == l1[k]) k++;
                printf("bad %d run %d (%d, %d): entry %d of the log is %d, in the lifted C++ %d; %d and %d entries\n", c, s, a, b, k,
                       k < n0 ? l0[k] : -1, k < n1 ? l1[k] : -1, n0, n1);
                bad = 1;
            }
        }
        if (!bad) printf("right %d %d\n", c, thrown);
        fflush(stdout);
    }
    printf("done\n");
    return 0;
}
"""


def cl(args, what):
    import msvc
    rc, txt = msvc.run("cl", ["/nologo", "/c", "/TP", "/Gy", "/GR"] + args, capture=True)
    if rc:
        sys.exit("lifteh: cl refuses %s:\n%s" % (what, "\n".join(l for l in txt.splitlines() if "error" in l)[:3000]))


def source(names):
    return ehcases.ENV + "".join("\nnamespace n%03d { // %s\n%s\n}\n" % (n, k, ehcases.CASES[k][1]) for n, k in enumerate(names))


def program(d, name, names, flags, objs, new=(), extra=()):
    """the driver linked with `objs`: -> (exe, map file)"""
    import msvc
    main = os.path.join(d, name + "_main.cpp")
    text = "#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n" + ehcases.ENV + "".join("namespace n%03d { int T(int, int); }\n" % n for n in range(len(names)))
    text += "".join('extern "C" int new%03d(int, int);\n' % n for n in new) + "#define N %d\n#define RUNS %d\n" % (len(names), SCRIPTS)
    text += MAIN.replace("static int l0[4096]", "static F OLD[] = { %s };\nstatic F NEW[] = { %s };\nstatic int l0[4096]" % (
        ", ".join("n%03d::T" % n if n in new or not new else "0" for n in range(len(names))),
        ", ".join("new%03d" % n if n in new else "0" for n in range(len(names)))))
    open(main, "w").write(text)
    cl(["/O1", "/EHsc", "/Fo" + main[:-4] + ".obj", main], "the driver")
    exe, mp = os.path.join(d, name + ".exe"), os.path.join(d, name + ".map")
    rc, txt = msvc.run("link", ["/nologo", "/MAP:" + mp, "/OUT:" + exe, "/OPT:NOICF", "/OPT:NOREF", "/FIXED"] + list(extra) +
                       [main[:-4] + ".obj"] + objs + ["libcmt.lib", "kernel32.lib"], capture=True)
    if rc:
        return None, txt
    return exe, mp


def map_names(mp):
    """{address: symbol} and {address: is it code} from a link map"""
    out = {}
    for l in open(mp, errors="replace"):
        m = re.match(r"\s*([0-9a-f]{4}):[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})\s", l)
        if m and int(m[3], 16):
            out.setdefault(int(m[3], 16), m[2])
    return out


def build(names, d, flags):
    """the cases as a program: -> (image, corpus file, {va: case}, {va: symbol}, the objects)"""
    import corpus
    objs = []
    for nm, text, fl in (("cases", source(names), flags), ("env", ehcases.ENV + ehcases.ENV_CPP, "/O2 /EHsc")):
        open(os.path.join(d, nm + ".cpp"), "w").write(text)
        objs.append(os.path.join(d, nm + ".obj"))
        cl(fl.split() + ["/Fo" + objs[-1], os.path.join(d, nm + ".cpp")], "the cases")
    exe, mp = program(d, "old", names, flags, objs)
    if not exe:
        sys.exit("lifteh: link fails:\n" + mp[:2000])
    sym, im = map_names(mp), corpus.Image(exe)
    vas, where = sorted(sym), {}
    path = os.path.join(d, "eh.jsonl")
    c2 = {"13": "13.10.3052", "15": "15.00"}.get(os.environ.get("C2_BUILD", "14")[:2], "14.00")
    with open(path, "w") as f:
        f.write(json.dumps({"corpus": "eh", "image": exe, "arch": "x86", "c2": c2, "flags": flags + " /TP"}) + "\n")
        for va, nx in zip(vas, vas[1:]):
            m = re.match(r"\?T@n(\d{3})@@", sym[va])
            if m:
                b = bytes(im.bytes_at(va, nx - va)).rstrip(b"\xcc")
                where[va] = names[int(m[1])]
                f.write(json.dumps({"va": "%08x" % va, "size": len(b), "status": "matched", "mask": corpus.pack(im.mask(va, len(b))),
                                    "fixups": [], "sym": where[va], "flags": flags, "c2": c2}) + "\n")
    return exe, path, where, sym, objs


def judged(names, jobs, d, flags):
    """-> {case: (verdict, why, export, result)}"""
    py = liftforms.check_python()
    if not py:
        sys.exit("lifteh: no Python with unicorn: `uv sync --extra liftcheck`, or set LIFTCHECK_PYTHON")
    img, corp, where, _s, _o = build(names, d, flags)
    vas, ex, res = (os.path.join(d, x) for x in ("vas.txt", "export.jsonl", "result.jsonl"))
    open(vas, "w").write("\n".join("%08x" % v for v in where))
    subprocess.run([sys.executable, os.path.join(HERE, "ilexport.py"), vas, ex, str(jobs)], check=True,
                   env=dict(os.environ, CORPUS=corp, EXPORT_TEMP="1"))
    subprocess.run([py, os.path.join(HERE, "ilcheck.py"), ex, res, str(jobs)], check=True, stdout=subprocess.DEVNULL,
                   env=dict(os.environ, ILCHECK_IMAGE=img))
    e = {json.loads(l)["va"]: json.loads(l) for l in open(ex)}
    out = {}
    for l in open(res):
        r = json.loads(l)
        o, k = e[r["va"]], where[int(r["va"], 16)]
        v, m = liftforms.why(dict(o, **r))
        v = "right" if v == "agrees" else v
        if v == "right" and (r.get("wild") or r.get("nj")):
            m = "%s of %d runs not judged %s" % (r.get("wild", 0) + sum(r.get("nj", {}).values()), r["runs"], r.get("nj") or "")
        if v == "right" and r["ins_run"] < 0.9 * r["nins"]:
            v, m = "part", "%d of %d instructions run" % (r["ins_run"], r["nins"])
        out[k] = (v, m, o, r)
    return out


# ---- the way back: IL -> C++ -> cl -> a program that runs both ---------------------------------------------------------
def _unit(job):
    """one function's C++ from the lifter: (case, text or None, why not)"""
    img, row, va, shape = job
    import corpus, ehtables, il2c_lift, ilexport, w8_emit
    sys.setrecursionlimit(20000)
    g = _unit.__dict__
    if g.get("img") != img:
        g["img"], g["im"] = img, w8_emit.Image(img)
        ilexport.own_sweep(g["im"])
    try:
        f = il2c_lift.unit if shape else il2c_lift.unit_runs
        t, _lf = f(g["im"], int(va, 16), row["size"], corpus.unpack(row["mask"]), row["flags"])
        return va, t, None
    except Exception as ex:
        if type(ex).__name__ != "Unsupported":
            import traceback
            return va, None, "%s: %s %s" % (type(ex).__name__, ex, traceback.extract_tb(ex.__traceback__)[-1][:3])
        return va, None, str(ex)


def undefined(path):
    """(names an object needs, names it defines)"""
    import struct
    d = open(path, "rb").read()
    _m, _ns, _t, sy, n, _o, _f = struct.unpack_from("<HHIIIHH", d)
    names, k, need, have = d[sy + 18 * n:], 0, [], []
    while k < n:
        nm, v, sec, _ty, c, aux = struct.unpack_from("<8sIhHBB", d, sy + 18 * k)
        nm = names[struct.unpack("<I", nm[4:])[0]:].split(b"\0")[0] if nm[:4] == b"\0" * 4 else nm.rstrip(b"\0")
        if c == 2:
            (have if sec else need).append(nm.decode("latin-1"))
        k += 1 + aux
    return need, have


def cpp(names, jobs, d, flags, shape=False):
    """-> {case: (verdict, why, C++)}: right / wrong / refused / cl error / link error"""
    from concurrent.futures import ProcessPoolExecutor
    import msvc
    img, corp, where, sym, objs = build(names, d, flags)
    rows = {r["va"]: r for r in map(json.loads, list(open(corp))[1:])}
    out, new, alias, good = {}, [], [], []
    with ProcessPoolExecutor(jobs) as ex:
        texts = list(ex.map(_unit, [(img, r, v, shape) for v, r in rows.items()]))
    num = {k: n for n, k in enumerate(names)}
    for va, text, err in texts:
        k = where[int(va, 16)]
        if text is None:
            out[k] = ("refused", err, "")
            continue
        n = num[k]
        f = os.path.join(d, "u%03d.cpp" % n)
        open(f, "w").write(text)
        rc, txt = msvc.run("cl", ["/nologo", "/c", "/TP", "/Gy"] + flags.split() + ["/Fo" + f[:-4] + ".obj", f], capture=True)
        if rc:
            out[k] = ("cl error", next((l.split(":", 1)[-1] for l in txt.splitlines() if "error" in l), txt)[-150:], text)
            continue
        need, have = undefined(f[:-4] + ".obj")
        me = next((x for x in have if "FUN_" + va in x), None)
        lost = []
        for x in need:
            m = re.search(r"(?:FUN|ga?)_([0-9a-f]{8})", x)
            to = sym.get(int(m[1], 16)) if m else None
            if m and to is None:
                lost.append(x)
            elif m:
                alias.append("/ALTERNATENAME:%s=%s" % (x, to))
        if lost or me is None:
            out[k] = ("link error", "no symbol at %s" % " ".join(lost) if lost else "the unit does not define the function", text)
            continue
        alias.append("/ALTERNATENAME:_new%03d=%s" % (n, me))
        new.append(n)
        good.append(f[:-4] + ".obj")
        out[k] = ("not run", "", text)
    if new:
        rsp = os.path.join(d, "new.rsp")
        open(rsp, "w").write("\n".join('"%s"' % a for a in sorted(set(alias))) + "\n")
        exe, txt = program(d, "new", names, flags, objs + good, new, ["/FORCE:MULTIPLE", "@" + msvc.winpath(rsp)])
        for _try in range(9):                              # (units that name what nobody defines are left out)
            bad = {} if exe else {m[1]: m[2] for m in re.finditer(r"(?m)^(u\d{3})\.obj : error (.*)$", txt)}
            if not bad:
                break
            for u, m in bad.items():
                n = int(u[1:])
                if n in new:
                    out[names[n]] = ("link error", m[-120:], out[names[n]][2])
                    new.remove(n)
                    good.remove(os.path.join(d, u + ".obj"))
            if not new:
                return out
            exe, txt = program(d, "new", names, flags, objs + good, new, ["/FORCE:MULTIPLE", "@" + msvc.winpath(rsp)])
        if not exe:
            sys.exit("lifteh: link of the lifted C++ fails:\n" + txt[:3000])
        at = 0
        while at is not None:
            t = os.path.join(d, "run.txt")
            with open(t, "w") as f:
                try:
                    subprocess.run(([] if msvc.NATIVE else ["wine"]) + [exe, str(at)], stdin=subprocess.DEVNULL, stdout=f, stderr=subprocess.DEVNULL,
                                   env=msvc.env(), timeout=60)
                except subprocess.TimeoutExpired:
                    pass
            last, at = None, None
            for l in open(t, errors="replace"):
                w = l.split(None, 2)
                if w and w[0] == "start":
                    last = int(w[1])
                    out[names[last]] = ("wrong", "the program stops here", out[names[last]][2])
                elif w and w[0] in ("bad", "right"):
                    out[names[int(w[1])]] = ("right" if w[0] == "right" else "wrong", w[2].strip() if w[0] == "bad" else "", out[names[int(w[1])]][2])
                elif w and w[0] == "done":
                    last = None
            if last is not None:
                at = last + 1
    return out


def main():
    ap = argparse.ArgumentParser(usage=__doc__)
    ap.add_argument("cmd", choices=("run", "show", "list"))
    ap.add_argument("name", nargs="?")
    ap.add_argument("--cpp", action="store_true")
    ap.add_argument("--shape", action="store_true")
    ap.add_argument("--only")
    ap.add_argument("--flags", default="/O2 /EHsc")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--keep")
    a = ap.parse_args()
    if a.cmd == "list":
        for k, (g, t) in ehcases.CASES.items():
            print("%-18s %-40s %s" % (g, k, t))
        return 0
    names = [n for n, (g, _t) in ehcases.CASES.items() if (n == a.name if a.cmd == "show" else not a.only or re.search(a.only, n) or
                                                           re.search(a.only, g))]
    if not names:
        sys.exit("lifteh: no such case")
    os.environ.setdefault("C2_BUILD", "14.00")
    with tempfile.TemporaryDirectory(prefix="lifteh-") as t:
        d = os.path.abspath(a.keep or t)
        os.makedirs(d, exist_ok=True)
        if a.cmd == "show":
            v, m, o, _r = judged(names, 1, d, a.flags)[names[0]]
            print(ehcases.CASES[names[0]][1], "\n")
            print("\n".join(o.get("il") or []), "\n\nthe IL: %s  %s\n" % (v, m))
            v, m, text = cpp(names, 1, d, a.flags, a.shape)[names[0]]
            print(text, "\nthe C++: %s  %s" % (v, m))
            return 0
        R = cpp(names, a.jobs, d, a.flags, a.shape) if a.cpp else judged(names, a.jobs, d, a.flags)
    known = KNOWN_CPP if a.cpp else KNOWN
    n, bad = collections.Counter(), 0
    for k in names:
        v, m = R[k][:2]
        if k in known and v != "right":
            v, m = "known", known[k]
        elif k in known:
            v, m = "unknown", "is right and is in KNOWN: take it out"
        n[v] += 1
        bad += v not in ("right", "known", "part")
        if a.all or v != "right" or m:
            print("%-10s %-42s %s" % (v, k, str(m)[:170]))
    print("%d cases: %s" % (len(names), ", ".join("%d %s" % (c, k) for k, c in n.most_common())))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
