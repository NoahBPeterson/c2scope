#!/usr/bin/env python3
"""roundtrip: small C++ functions compiled, linked into a DLL and lifted back from its bytes, as a game's would be.

usage: roundtrip.py SRC.cpp [MORE.cpp ..] [--out DIR] [--only NAME,NAME] [--flags "/O2 /MD .."].. [--jobs N] [--quick]

Every function of SRC.cpp is one row per --flags (default: one image each at /O2, /O1 and /Od). The lifter gets the DLL
alone: jump tables, relocations and call targets are the linker's, which an unlinked object does not have. MORE.cpp
holds what SRC calls (tests/data/roundtrip/callees.cpp by default). --quick: the lifter's first answer only.
The compiler is C2_BUILD's (default 15.00). Exit status 1 when a function could not be lifted at all.

  MATCH      the lifted C++ compiles to the same bytes, relocated fields at the same targets
  DIFF N     it compiles, N instructions differ (nothing here says whether it behaves the same: tools/liftrun.py does)
  NO LIFT    no C++, with the reason
"""
import argparse, json, os, re, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
FLAGS = ["/O2 /MD /Gy /TP /arch:SSE /fp:fast /GS-", "/O1 /MD /Gy /TP /arch:SSE /fp:fast /GS-", "/Od /MD /Gy /TP /arch:SSE /fp:fast /GS-"]


def image(src, more, flags, d):
    """(DLL, {symbol: (va, size)} of src's functions)."""
    import c2ltcg, c2trace, coff, corpus
    os.makedirs(d, exist_ok=True)
    os.environ["C2TRACE_REMOTE"] = "0"
    rc, text, dll = c2ltcg.build([src] + more, ["/nologo", "/c"] + flags.split(), d, [], c2trace.run_tool, trace=False, gl=False)
    if not dll:
        sys.exit("roundtrip: no image:\n" + text[-1500:])
    obj = os.path.join(d, "0_%s.obj" % os.path.splitext(os.path.basename(src))[0])
    secs, syms, _ = coff.parse_coff(obj, sizes=True)
    at = {}
    for l in open(dll[:-4] + ".map", errors="replace"):
        m = re.match(r"\s*[0-9a-f]{4}:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})\s+f", l)
        if m:
            at.setdefault(m.group(1), int(m.group(2), 16))
    img, out = corpus.Image(dll), {}
    for s, (si, off, size) in syms.items():
        if s in at and s.startswith(("?", "_", "@")):
            data = bytes(secs[si]["data"][off:]).rstrip(b"\xcc")       # its jump table too, as a game's function list has it
            out[s] = (at[s], len(data))
    return dll, img, out


def main():
    import c2build
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("src")
    a.add_argument("more", nargs="*")
    a.add_argument("--out", default=os.path.join(ROOT, "work", "roundtrip"))
    a.add_argument("--only", default="")
    a.add_argument("--flags", action="append")
    a.add_argument("--jobs", type=int, default=4)
    a.add_argument("--quick", action="store_true")
    a = a.parse_args()
    os.environ.setdefault("C2_BUILD", "15.00")
    if c2build.get("arch") == "x64":
        sys.exit("roundtrip: %s is an x64 build (roundtrip.py runs the 32-bit x86 lift2il pipeline; "
                 "for x64 use tools/lift2il64.py --c2 %s)" % (c2build.name(), c2build.cli_name()))
    import corpus
    build = os.environ["C2_BUILD"]
    more = [os.path.abspath(x) for x in a.more] or [os.path.join(ROOT, "tests", "data", "roundtrip", "callees.cpp")]
    got, names, bad, runs = {}, [], 0, []
    for n, fl in enumerate(a.flags or FLAGS):
        d = os.path.join(os.path.abspath(a.out), "f%d" % n)
        dll, img, fns = image(os.path.abspath(a.src), more, fl, d)
        rows = [{"va": "%08x" % va, "size": size, "status": "residual", "c2": build, "flags": fl, "mask": corpus.pack(img.mask(va, size)),
                 "fixups": img.fixups(va, size)} for s, (va, size) in fns.items()
                if not a.only or any(o in s for o in a.only.split(","))]
        c = os.path.join(d, "corpus.jsonl")
        corpus.write(c, {"corpus": "roundtrip", "image": dll, "arch": "x86", "c2": build, "flags": fl}, rows)
        env = dict(os.environ, **({"L2C_VARIANT_BUDGET": "0", "L2C_SECOND": "0"} if a.quick else {}))
        runs.append((n, d, fns, subprocess.Popen([sys.executable, os.path.join(HERE, "lbench.py"), "run", c, "--status", "residual", "--sample", "0", "--task", "lift2il",
                            "--jobs", str(max(1, a.jobs // len(a.flags or FLAGS))), "--out", os.path.join(d, "run")], stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, env=env, cwd=ROOT)))
    for n, d, fns, r in runs:
        log = r.communicate()[0]
        res = os.path.join(d, "run", "results.jsonl")
        if r.returncode or not os.path.exists(res):
            sys.exit("roundtrip: lbench failed:\n" + log[-1500:])
        by = {x["va"]: x for x in map(json.loads, open(res))}
        for s, (va, _z) in fns.items():
            x = by.get("%08x" % va)
            if x:
                got[s, n] = x
                names += [s] if s not in names else []
    fl = [f.split()[0] for f in a.flags or FLAGS]
    print("%-26s" % "function" + "".join("%-34s" % f for f in fl))

    def cell(x):
        if not x:
            return "-"
        if x["status"] == "MATCH":
            return "MATCH"
        if x.get("bdiff") is None:
            return "NO LIFT " + re.sub(r"\s+", " ", str(x.get("err") or x.get("clerr") or x["status"]))[:24]
        return "DIFF %d (%s)%s" % (x["bdiff"], x.get("cls"), " %d%%" % x["ins"] if x.get("ins") else "")
    for s in sorted(names):
        print("%-26s" % s.split("@")[0].lstrip("?")[:25] + "".join("%-34s" % cell(got.get((s, n))) for n in range(len(fl))))
    for n, f in enumerate(fl):
        xs = [x for (_s, k), x in got.items() if k == n]
        nl = sum(x["status"] != "MATCH" and x.get("bdiff") is None for x in xs)
        bad += nl
        print("%s: %d functions, %d MATCH, %d differ, %d not lifted" % (f, len(xs), sum(x["status"] == "MATCH" for x in xs),
                                                                      len(xs) - nl - sum(x["status"] == "MATCH" for x in xs), nl))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
