#!/usr/bin/env python3
"""liftmut.py: does ilcheck.py notice a wrong IL? One line of an IL that is right is changed, and the checker judges it.

  liftmut.py run [--all] [--show NAME]          C++ functions of its own (cl compiles them): every change must be noticed
  liftmut.py sample EXPORT.jsonl --image IMG [--n 200] [--jobs N] [--checker ILCHECK.py]
                                                the functions of an ilexport.py file: how many of the changes are noticed

Only lines that a judged run executed are changed. The changes: a call left out, a copy constructor left out, a store left
out, a load 4 bytes further, a constant 1 more, a pointer argument 4 bytes further, the last argument of a call left out,
the address of the local beside, a condition with or without its `equal`. `sample` does not reach 100%: some changes make
no difference (the constant a counter starts with, where nothing but the plan's branches reads it), others none that the
made-up states show. --checker judges with another ilcheck.py, to compare two. `run` needs the 2005 toolchain; both need a
Python with unicorn (LIFTCHECK_PYTHON)."""
import argparse
import collections
import json
import os
import random
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import liftforms

CASES = [
    ("calls, stores, constants", """
NI void E(int* q, int x) { q[60] = x; }
extern "C" void __cdecl C(int* p, int a, int b) { E(p + 3, 5); p[48] = 7; E(p + b, a); p[49] = p[4]; }
"""),
    ("a method and a stdcall", """
struct V { int x, y; NI void m(int a, int b) { x = a; y = b; } };
NI int __stdcall E(int* q, int x) { return q[1] + x; }
extern "C" void __cdecl C(int* p, int a, int b) { ((V*)(p + 50))->m(a, 9); p[48] = E(p + 2, b); }
"""),
    ("the address of a local", """
NI void E(int* q, int* r) { q[0] = 1; r[0] = 2; }
extern "C" void __cdecl C(int* p, int a, int b) { int x, y; E(&x, &y); p[48] = x; p[49] = y * 3; }
"""),
    ("an object copied into the arguments", """
struct S { int x, y; NI S(const S& o) : x(o.x), y(o.y + 1) {} };
NI int E(S s) { return s.x * s.y; }
extern "C" void __cdecl C(int* p, int a, int b) { S t(*(S*)(p + 2)); p[48] = E(*(S*)p); p[49] = t.y; }
"""),
    ("a cdecl call through a pointer", """
extern "C" void __cdecl C(int* p, int a, int b) { p[49] = ((int (__cdecl*)(int, int))p[2])(b, 8); }
"""),
    ("a stdcall one", """
extern "C" void __cdecl C(int* p, int a, int b) { p[49] = ((int (__stdcall*)(int, int))p[2])(b, 8); }
"""),
    ("float compares", """
extern "C" void __cdecl C(float* p, int a, int b) { if (p[16] < p[17]) p[48] = p[18]; if (p[19] >= p[20]) p[49] = p[21]; }
"""),
    ("pointers handed on", """
NI int* E(int* q, int** r) { *r = q + 1; return q + 2; }
extern "C" void __cdecl C(int* p, int a, int b) { p[48] = (int)E(p + 5, (int**)(p + 9)); }
"""),
    ("only wild accesses", """
extern "C" void __cdecl C(int* p, int a, int b) { *(int*)16 = 5; }
"""),
]


# ---- the changes: f(il) gives (line, its new text; None: left out; a pair: that line left out too, the new text) ---------
def _sub(rx, to):
    return lambda il: [(n, to(m, l)) for n, l in enumerate(il) for m in [re.match(rx, l)] if m]


def _only_passed(il, t):
    u = [x for x in il if re.search(r"\b%s:" % t, x.split("<-")[-1])]
    return bool(u) and all(" OPARG " in x or " OPCALL " in x for x in u)


def _copies(il):
    c = {q.zfill(8) for l in il for q in re.findall(r" b[cw]\d+=\d+\.([0-9a-f]+)", l)}
    return [(n, None) for n, l in enumerate(il) if " OPCALL " in l and not re.search(r" b[cw]\d+=", l)
            and any("FUN_%s@" % q in l for q in c)]


def _last_argument(il):
    out = []
    for n, l in enumerate(il):
        if " OPCALL " in l and not re.search(r" b[cwvs]\d+=|sret", l):
            a = re.findall(r" (t\d+:\w+)(?= |$)", l.split("<-")[1].split(" ; ")[0])
            k = [q for q in range(max(0, n - 40), n) if a and " OPARG " in il[q] and "| %s <-" % a[-1] in il[q]]
            if len(k) == 1:
                out.append((n, (k[0], l.replace(" " + a[-1], "", 1))))
    return out


def _pointer(il):
    return [(n, t) for n, t in _sub(r"I \S+ add 0 0 \| (t\d+):1004 <- t\d+:1004 (\d+):1004$",
                                    lambda m, l: l.replace(" %s:1004" % m[2], " %d:1004" % (int(m[2]) + 4)))(il)
            if _only_passed(il, re.search(r"\| (t\d+):", t)[1])]


def _condition(il):
    """x < y as x <= y after a float compare"""
    fl = {m[1] for l in il for m in [re.search(r"OPCMP 0 0 \| (t\d+):\w+ <- .*:[4e5]00[48]$", l)] if m}
    return [(n, l.replace("cc=" + m[2], "cc=" + (m[2][:-1] if m[2].endswith("e") else m[2] + "e")))
            for n, l in enumerate(il) for m in [re.search(r"OPBRANCH .* (t\d+):.*cc=([gl]e?)\b", l)] if m and m[1] in fl]


CHANGES = {
    "call left out": _sub(r"I \S+ OPCALL 0 0 \|  <- (?!.*noreturn)", lambda m, l: None),
    "copy constructor left out": _copies,
    "store left out": _sub(r"I \S+ OPASSIGN 0 0 \| (\[|\?g_)", lambda m, l: None),
    "load 4 bytes on": _sub(r"I \S+ OPASSIGN 0 0 \| t\d+:1004 <- \[t\d+:1004\+\d+\]:1004$",
                            lambda m, l: re.sub(r"\+(\d+)\]", lambda q: "+%d]" % (int(q[1]) + 4), l, count=1)),
    "constant + 1": _sub(r"I \S+ (OPASSIGN|OPARG) 0 0 \| \S+ <- -?\d+:1004$",
                         lambda m, l: re.sub(r"<- (-?\d+):", lambda q: "<- %d:" % (int(q[1]) + 1), l)),
    "pointer argument + 4": _pointer,
    "last argument left out": _last_argument,
    "the local beside": _sub(r"(I \S+ OPASSIGN 0 0 \| t\d+:1004 <- _l)(\d+)(:1004 ; s0=&)$",
                             lambda m, l: m[1] + str(int(m[2]) + (4 if int(m[2]) <= 8 else -4)) + m[3]),
    "float condition": _condition,
}


def change(il, n, t):
    il = list(il)
    if t is None:
        del il[n]
    elif isinstance(t, tuple):
        il[n] = t[1]
        del il[t[0]]
    else:
        il[n] = t
    return il


def judge(rows, image, jobs, d, checker=None, hits=False):
    """[verdicts] of these exports, in their order"""
    py = liftforms.check_python() or sys.exit("liftmut: no Python with unicorn: `uv sync --extra liftcheck`, or set LIFTCHECK_PYTHON")
    a, b = os.path.join(d, "in.jsonl"), os.path.join(d, "out.jsonl")
    with open(a, "w") as f:
        f.writelines(json.dumps(r) + "\n" for r in rows)
    subprocess.run([py, checker or os.path.join(HERE, "ilcheck.py"), a, b, str(jobs)], check=True, stdout=subprocess.DEVNULL,
                   env=dict(os.environ, ILCHECK_IMAGE=os.path.abspath(image), ILCHECK_HITS="1" if hits else ""))
    return [json.loads(l) for l in open(b)]


def sites(r, v):
    """{change: [(line, new text)]} where a judged run executed the line"""
    at = [n for n, l in enumerate(r["il"]) if l.startswith("I ")]
    hit = {at[k] for k in v.get("hits", ()) if k < len(at)}
    return {k: [x for x in f(r["il"]) if x[0] in hit] for k, f in CHANGES.items()}


OK = ("agrees", "agrees, wild only")


def run(a):
    import liftcalls
    from concurrent.futures import ProcessPoolExecutor
    liftcalls.cl_cases()
    for t in (liftcalls.CL, liftcalls.CASES, liftcalls.GROUP):
        t.clear()
    for name, text in CASES:
        liftcalls.CL[name] = text.strip()
        liftcalls.CASES[name] = {r: [] for r in "cef" if re.search(r"\b%s\(" % r.upper(), text)}
    bad, total = 0, collections.Counter()
    with tempfile.TemporaryDirectory(prefix="liftmut-") as d:
        img, corp, where = liftcalls.build([k for k, _ in CASES], d)
        with ProcessPoolExecutor(1, initializer=liftcalls._init, initargs=(corp,)) as pool:
            R = [pool.submit(liftcalls._lift, "%08x" % where[k]["c"]).result() for k, _ in CASES]
        V, todo = judge(R, img, a.jobs, d, hits=True), []
        for (k, _), r, v in zip(CASES, R, V):
            if a.show == k:
                print("\n".join(r.get("il") or [str(r)]))
            want = "agrees, wild only" if "wild" in k else "agrees"
            if v["verdict"] != want:
                bad += 1
                print("%-40s unchanged: %s, not %s  %s" % (k, v["verdict"], want, v.get("msg", "")))
                continue
            todo += [(k, c, n, t, r) for c, s in sites(r, v).items() for n, t in s]
        for (k, c, n, t, r), v in zip(todo, judge([dict(r, il=change(r["il"], n, t)) for _k, _c, n, t, r in todo], img, a.jobs, d, a.checker)):
            total[c, v["verdict"] == "wrong"] += 1
            bad += v["verdict"] != "wrong"
            if a.all or v["verdict"] != "wrong":
                print("%-12s %-36s %-26s %s  %s" % ("noticed" if v["verdict"] == "wrong" else "NOT NOTICED", k, c, r["il"][n], v.get("msg", v["verdict"])))
    none = [c for c in CHANGES if not total[c, True] + total[c, False]]
    for c in none:
        print("no line to change: " + c)
    print("%d changes of %d functions: %d noticed" % (sum(total.values()), len(CASES), sum(n for (_c, y), n in total.items() if y)))
    return 1 if bad or none else 0


def sample(a):
    rows = [r for r in map(json.loads, open(a.export)) if r.get("il")]
    with tempfile.TemporaryDirectory(prefix="liftmut-") as d:
        ok = [(r, sites(r, v)) for r, v in zip(rows, judge(rows, a.image, a.jobs, d, hits=True)) if v["verdict"] in OK]
        print("%d functions, %d of them right" % (len(rows), len(ok)))
        for c in CHANGES:
            rn = random.Random(7)
            t = [(r, rn.choice(s[c])) for r, s in rn.sample(ok, len(ok)) if s[c]][:a.n]
            V = judge([dict(r, il=change(r["il"], *x)) for r, x in t], a.image, a.jobs, d, a.checker) if t else []
            print("%-28s %4d changed, %4d noticed" % (c, len(t), sum(v["verdict"] == "wrong" for v in V)), flush=True)
            if a.all:
                for (r, x), v in zip(t, V):
                    if v["verdict"] != "wrong":
                        print("    %s  %s  %s" % (r["va"], v["verdict"], r["il"][x[0]]))
    return 0


def main():
    ap = argparse.ArgumentParser(usage=__doc__)
    ap.add_argument("cmd", choices=("run", "sample"))
    ap.add_argument("export", nargs="?")
    ap.add_argument("--image")
    ap.add_argument("--checker")
    ap.add_argument("--show")
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--n", type=int, default=200)
    ap.add_argument("--jobs", type=int, default=2)
    a = ap.parse_args()
    if a.cmd == "sample" and not (a.export and a.image):
        ap.error("sample needs EXPORT.jsonl and --image")
    return run(a) if a.cmd == "run" else sample(a)


if __name__ == "__main__":
    sys.exit(main())
