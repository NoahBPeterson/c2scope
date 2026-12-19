#!/usr/bin/env python3
"""Compare __usercall/__spoils code of widberg's patched cl 14.00.50727.42 with real LTCG.  Doc: docs/c2/ltcg.md 11

usage: usercall_check.py TOOLCHAIN [TOOLCHAIN ...] [--show NAME] [--nospoils]
  TOOLCHAIN   a work/toolchain directory name (e.g. rtm-after from tools/wpatch.py, rtm-p0 = the published
              msvc8.0p binaries); --nospoils drops the __spoils clauses (the published binaries predate them)

Ground truth: each group's LTCG sources (callers + callee bodies, plain prototypes) are built with the original
RTM compiler (work/toolchain/rtm) through c2ltcg.build with /GL + link /LTCG. The patched compiler builds the
`_uc` sources (the same callers, the callees declared with __usercall/__spoils; the callee bodies of b_uc.c)
without /GL. Each function's instructions are compared with call/jump targets and image addresses masked.
"""
import os, re, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
D = os.path.join(ROOT, "tests", "data", "usercall")
GROUPS = [  # (LTCG sources, patched sources, cl flags)
    (["a.c", "b.c"], ["a_uc.c"], []),
    (["a.c", "b.c"], ["b_uc.c"], []),
    (["xa.c", "xb.c"], ["xa_uc.c"], []),
    (["va.c", "vb.c"], ["va_uc.c"], []),
]


def listing(tc, srcs, flags, gl, d):
    os.environ["VS8_ROOT"] = os.path.join(ROOT, "work", "toolchain", tc)
    import c2ltcg, c2trace
    os.makedirs(d, exist_ok=True)
    rc, text, dll = c2ltcg.build(srcs, ["/nologo", "/c", "/O2"] + flags, d, [], c2trace.run_tool, trace=False, gl=gl)
    if dll is None:
        sys.exit(text)
    return open(dll[:-4] + ".asm").read()


def funcs(lst):
    out, cur = {}, None
    for line in lst.splitlines():
        m = re.match(r"^(\S+)\tPROC", line)
        if m:
            cur = re.sub(r"^[_@]|@\d+$", "", m.group(1))
            out[cur] = []
        elif "\tENDP" in line:
            cur = None
        elif cur and line.startswith("  "):
            f = line.split("\t")
            ins = (f[2].strip() + " " + f[3].strip()) if len(f) > 3 else f[2].strip()
            out[cur].append(re.sub(r"0x1000[0-9a-f]{4}", "ADDR", ins.split(";")[0]).strip())
    return out


def main(argv):
    show = argv[argv.index("--show") + 1] if "--show" in argv else None
    nospoils = "--nospoils" in argv
    tcs = [a for i, a in enumerate(argv) if not a.startswith("--") and (i == 0 or argv[i - 1] != "--show")]
    os.environ["CCACHE"] = "0"
    os.environ["C2TRACE_REMOTE"] = "0"
    tmp = tempfile.mkdtemp(prefix="usercall_")
    bad = 0
    print("%-14s %s" % ("function", "  ".join("%-12s" % t for t in tcs)))
    for k, (lt, uc, flags) in enumerate(GROUPS):
        gt = funcs(listing("rtm", [os.path.join(D, s) for s in lt], flags, True, os.path.join(tmp, "gt%d" % k)))
        res = []
        for tc in tcs:
            srcs = []
            for s in uc:
                p = os.path.join(D, s)
                if nospoils:
                    q = os.path.join(tmp, s)
                    open(q, "w").write(re.sub(r"__spoils( __e[a-z]{2})+ ", "", open(p).read()))
                    for h in os.listdir(D):
                        if h.endswith(".h"):
                            open(os.path.join(tmp, h), "w").write(open(os.path.join(D, h)).read())
                    p = q
                srcs.append(p)
            res.append(funcs(listing(tc, srcs, flags, False, os.path.join(tmp, "%s%d" % (tc, k)))))
        names = sorted(set().union(*[set(r) for r in res]) & set(gt))
        for n in names:
            row = ["same" if r.get(n) == gt[n] else "DIFFERENT" for r in res]
            bad += row.count("DIFFERENT")
            print("%-14s %s" % (n, "  ".join("%-12s" % c for c in row)))
            if show == n:
                for title, body in [("LTCG", gt[n])] + [(t, r.get(n, [])) for t, r in zip(tcs, res)]:
                    print("  -- %s\n" % title + "".join("     %s\n" % i for i in body))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
