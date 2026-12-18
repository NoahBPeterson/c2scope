#!/usr/bin/env python3
"""c2inline17: why cl 17.00 x64 (Visual C++ 2012, c2 17.00.61030, x86_amd64) inlined a call here or not, per call site,
with the inputs that decided it and how far each is from flipping the verdict.  Doc: docs/c2/inline.md section "17.00".

usage: C2_BUILD=17.00.61030-x64 c2inline17.py SRC [--func F] [--callee C] [--keep DIR] -- <cl args>

Read from the code of ShouldInlineCallTuple (0x1010bc30) and InlCallGraphDecision (0x1010af70) in that c2.dll; the
limits are logged from the compile's own INLINECONSTS (thread block +0xeadc..), not assumed. Per site weighed:

  ShouldInlineCallTuple, in order:
    __forceinline (callee SYMBOL+0x5c bit 0x2000)          -> inline, nothing else asked
    depth > depth limit (args 1, 2)                         -> call
    callee has no call-graph node yet (SYMBOL+0x58 == 0: its body is compiled later in the TU)
        caller size so far (+0xeadc) > 35000               -> call
        c1xx IL size (SYMBOL+0x60) <= max(IL limit, 40)    -> inline, else call
    caller size so far > 70000                              -> call
    else InlCallGraphDecision:
  InlCallGraphDecision:
    size   the callee's compiled size (InlExtractFuncSize); above SizeLimit the caller's growth (bloat) is added
    c      size - the savings of InlBenefit (call overhead, ..); c > 900 -> call
    d      c - weighted benefit terms (constant arguments, ..); d < SizeLimit + 5 -> inline at once
    d'     d + size*loop/254/K (the callee's loop share, FUNC node byte +0xf0)
    w      the call block's weight (1e8 = straight line; more in a loop, less in an if arm or a cold block)
    v      (d'*1e8/w + (D-1)*d') / D, D from the constants (another D when w > 1e8); v < SpeedLimit -> inline
  after a yes: GetCandidateInsertionPoint, GetInlinee, ShouldInlineInlinee, InlineInlinee, InlBadCandidate may still
  keep the call (shown as "kept by")."""
import argparse
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

# hook order is the index in the raw log
HOOKS = [
    "100969c0=ecx>0>4$",                                        # 0 Inline(FUNC): one per function, compile order
    "1010af70=ecx>4>4$,ecx>0xf0,s1>0>4$/xeax",                  # 1 InlCallGraphDecision: callee, loop byte, caller
    "1010afe5=eax,ebx>0xeae4,ebx>0xeae0,edi>0xbb",              # 2 size, SizeLimit, caller growth, callee growth
    "1010b084=edi",                                             # 3 c
    "1010b10b=edx,eax",                                         # 4 d, SizeLimit + 5
    "1010b23c=edi,edx,ebp>0xc,esi,ebx>0xeaf8,ebx>0xeaf4",       # 5 d', w (lo, hi), D, D(w<=1e8), D(w>1e8)
    "1010b270=edx,edi",                                         # 6 v, SpeedLimit
    "1011b150=ecx>0>4$",                                        # 7 dop2_EncodeAndRelated: the function is done
    "1010bc30=ecx>4>0x30>0x24>4$,edx>0>4$,s1,s2,s3,ecx>4>0x30>0x24>0x58,ecx>4>0x30>0x24>0x5c,"
    "ecx>4>0x30>0x24>0x60/xeax",                                # 8 ShouldInlineCallTuple: callee, caller, depth,
                                                                #   limit, IL limit, node, flags, IL size
    "1010bd06=edi>0xeadc",                                      # 9 the caller's size so far
    "1010b9a0=/xeax",                                           # 10 ConsiderCandidate: the final verdict
    "100600f0=/xeax", "10094f00=/xeax", "10094bc0=/xeax",       # 11-15 the stages after a yes
    "100ba7b0=/xeax", "10109450=/xeax",
    "1010b304=edi,ebx>0xeae0",                                  # 16 the hot-site rule: v := SpeedLimit - 1
]
STAGES = {11: "GetCandidateInsertionPoint", 12: "GetInlinee", 13: "ShouldInlineInlinee", 14: "InlineInlinee",
          15: "InlBadCandidate"}
REG = ("eax", "ecx", "edx", "ebx", "ebp", "esi", "edi", "esp")


def s32(x):
    return (int(x, 16) ^ 0x80000000) - 0x80000000 if x not in ("?", "") else None


def vof(dp, w, D):
    return (dp * 100000000 // w + (D - 1) * dp) // D


def flip(r):
    """What would change the verdict, in the units of the input that decided it."""
    if r.get("force"):
        return "__forceinline decides; remove it to get the cost model"
    if "depth" in r and r["depth"] > r["dlimit"]:
        return "depth %d > limit %d: only a shallower chain (inline the enclosing call out of the chain) changes it" % (
            r["depth"], r["dlimit"])
    if r.get("nonode"):
        lim = max(r["illimit"], 40)
        if r["ilsize"] <= lim:
            return "IL size %d <= %d: inlined on c1xx's size; %d more IL units would keep the call" % (
                r["ilsize"], lim, lim - r["ilsize"] + 1)
        return ("IL size %d > %d; inline if the callee's body is compiled before this caller (define it earlier, it "
                "then takes the cost model) or its IL shrinks by %d" % (r["ilsize"], lim, r["ilsize"] - lim))
    if "c" not in r:
        return ""
    if r["c"] > 900:
        return "c %d > 900: the callee must cost %d less (smaller body, more savings)" % (r["c"], r["c"] - 900)
    if "d" in r and r["d"] < r["dlim"]:
        return "d %d < %d: inlined at once; d >= %d (%d more cost) sends it to the speed test" % (
            r["d"], r["dlim"], r["dlim"], r["dlim"] - r["d"])
    if "hot" in r:
        return ("hot-site rule (block weight > 1, caller growth %d < 80, every other caller of the callee grew <= 5): "
                "a call if the block is not hotter than straight line, or the caller has grown by 80" % r["hot"])
    if "v" in r and r.get("w"):
        w, D, L, dp = r["w"], r["D"], r["vlim"], r["dp"]
        # largest d' with v < L at this w; smallest w with v < L at this d'
        lo, hi = -10 ** 6, 10 ** 6
        while lo < hi:
            m = (lo + hi + 1) // 2
            if vof(m, w, D) < L:
                lo = m
            else:
                hi = m - 1
        need = lo
        yes = r["v"] < L
        out = "v %d %s %d; %s if d' %s %d (now %d)" % (r["v"], "<" if yes else ">=", L, "a call" if yes else "inlined",
                                                       ">" if yes else "<=", need, dp)
        if dp > 0:
            Dw = lambda m: r.get("Dlo", D) if m <= 100000000 else r.get("Dhi", D)
            wl, wh = 1, 1 << 50
            while wl < wh:
                m = (wl + wh) // 2
                if vof(dp, m, Dw(m)) < L:
                    wh = m
                else:
                    wl = m + 1
            if vof(dp, wl, Dw(wl)) < L:
                out += " or the block weight %s %.3g (now %.3g)" % ("<" if yes else ">=", wl / 1e8, w / 1e8)
            else:
                out += " (no block weight is enough at this d')"
        if not yes and w > 100000000 and r.get("grow") is not None:
            out += ("; the hot-site rule (inline anyway when the block is hotter than straight line) did not apply: "
                    "the caller's growth is %d (it needs < 80; earlier inlining in this caller adds to it), or another "
                    "caller of the callee grew by more than 5, or this site is nested in an inlinee" % r["grow"])
        return out
    return "rejected after d by a flag test (no-return callee, ..)"


def main(argv):
    if "--" in argv:
        i = argv.index("--")
        argv, cl = argv[:i], argv[i + 1:]
    else:
        cl = []
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("src")
    ap.add_argument("--func", help="only sites in functions whose decorated name contains this")
    ap.add_argument("--callee", help="only sites whose callee's name contains this")
    ap.add_argument("--keep")
    ap.add_argument("--raw", action="store_true", help="print the raw trace log too")
    a = ap.parse_args(argv)
    import c2build
    import c2trace
    if not c2build.name().startswith("17.00.61030-x64"):
        sys.exit("c2inline17: C2_BUILD=17.00.61030-x64 only (the x64 compiler; addresses read from its c2.dll); "
                 "13.x: c2inline.py")
    img, hk, rc, out, log = c2trace.run_trace(a.src, HOOKS, cl, keep=a.keep, func=False)
    if rc:
        sys.stdout.write(out)
        return rc
    if a.raw:
        print(log)
    rows, stack, cur = [], [], None
    sitek = {}
    order, done = [], {}
    for line in log.splitlines():
        if line[:2] not in ("E ", "X ") or "|" not in line:
            continue
        head, tail = line.split("|", 1)
        f = head.split()
        kind, hook = f[0], int(f[3])
        v = [x.strip('"') for x in re.findall(r'"[^"]*"|\S+', tail)]
        if kind == "E" and hook == 0:
            order.append(v[0] if v else "?")
        elif kind == "E" and hook == 7:
            done.setdefault(v[0] if v else "?", len(done))
        elif kind == "E" and hook == 8:
            dp = s32(v[2])
            prow = stack[-1] if stack and stack[-1]["depth"] == dp - 1 else None
            cur = dict(callee=v[0], top=prow["top"] if prow else v[1], func=("in " + prow["callee"]) if prow else v[1],
                       depth=dp, dlimit=s32(v[3]), illimit=s32(v[4]), nonode=(v[5] in ("0", "?")),
                       force=bool(int(v[6], 16) & 0x2000) if v[6] != "?" else False,
                       ilsize=int(v[7], 16) & 0xFFFF if v[7] != "?" else 0)
            par = prow["site"] if prow else ""
            kk = (cur["top"], par, cur["callee"])
            sitek[kk] = sitek.get(kk, 0) + 1
            cur["site"] = (par + "/" if par else "") + "%s#%d" % (cur["callee"], sitek[kk])
            rows.append(cur)
            stack.append(cur)
        elif kind == "X" and hook == 8 and stack:
            stack[-1]["sict"] = int(f[4], 16) != 0
        elif cur is None:
            continue
        elif kind == "E" and hook == 9:
            cur["csize"] = s32(v[0])
        elif kind == "E" and hook == 1:
            cur["loop"] = int(v[1], 16) & 0xFF if v[1] != "?" else 0
        elif kind == "X" and hook == 1:
            cur["yes"] = int(f[4], 16) != 0
        elif hook == 2:
            cur["size"], cur["slim"], cur["grow"], cur["cgrow"] = s32(v[0]), s32(v[1]), s32(v[2]), s32(v[3])
        elif hook == 3:
            cur["c"] = s32(v[0])
        elif hook == 4:
            cur["d"], cur["dlim"] = s32(v[0]), s32(v[1])
        elif hook == 5:
            cur["dp"], cur["w"], cur["D"] = s32(v[0]), (int(v[2], 16) << 32) | int(v[1], 16), int(v[3], 16)
            cur["Dlo"], cur["Dhi"] = int(v[4], 16), int(v[5], 16)
        elif hook == 16:
            cur["hot"] = s32(v[1])
        elif hook == 6:
            cur["v"], cur["vlim"] = s32(v[0]), s32(v[1])
        elif kind == "X" and hook in STAGES and stack:
            stack[-1].setdefault("stages", []).append((hook, int(f[4], 16)))
        elif kind == "X" and hook == 10 and stack:
            site = stack.pop()
            site["final"] = int(f[4], 16) != 0
            cur = stack[-1] if stack else site
    pos = {n: i for i, n in reversed(list(enumerate(order)))}
    print("%-30s %-30s %2s %6s %5s %5s %5s %4s %5s %8s %5s  %s" % (
        "caller", "callee", "dp", "csize", "size", "c", "d", "loop", "d'", "w", "v", "verdict"))
    shown = 0
    for r in rows:
        if a.func and a.func not in r["func"] and a.func not in r["top"]:
            continue
        if a.callee and a.callee not in r["callee"]:
            continue
        if r.get("force"):
            why = "__forceinline"
        elif r["depth"] > r["dlimit"]:
            why = "depth %d > %d" % (r["depth"], r["dlimit"])
        elif r.get("nonode"):
            why = "callee compiled later: c1xx IL size %d vs %d" % (r["ilsize"], max(r["illimit"], 40))
        elif "c" not in r and r.get("csize") is not None and r["csize"] > 70000:
            why = "caller size %d > 70000" % r["csize"]
        elif "c" not in r:
            why = "decided before the cost model"
        elif r["c"] > 900:
            why = "c > 900"
        elif "v" not in r and "d" in r and r["d"] < r["dlim"]:
            why = "d < %d: at once" % r["dlim"]
        elif "hot" in r:
            why = "v %d >= %d, but the hot-site rule: w > 1, caller growth %d < 80, other callers grew <= 5" % (
                r["v"], r["vlim"], r["hot"])
        elif "v" in r:
            why = "v %s %d" % ("<" if r["v"] < r["vlim"] else ">=", r["vlim"])
        else:
            why = "rejected after d (a flag test)"
        verdict = "INLINE" if r.get("final", r.get("yes", r.get("sict"))) else "call"
        if verdict == "call" and "final" in r:
            bad = [STAGES[h] for h, x in r.get("stages", []) if (x != 0 if h == 15 else x == 0)]
            if bad and r.get("yes"):
                why += "; kept by " + bad[0]
        if "yes" in r and "final" in r and r["yes"] != r["final"]:
            why += "; the cost model said %s, then %s" % ("yes" if r["yes"] else "no",
                                                          "vetoed" if r["yes"] else "overridden")
        if r.get("size") is not None and r.get("slim") is not None and r["size"] > r["slim"] and \
                (r.get("grow") or 0) + (r.get("cgrow") or 0) > 9000:
            why += "; bloat: caller + callee growth %d > 9000 adds to c" % (r["grow"] + r["cgrow"])
        w = r.get("w")
        print("%-30s %-30s %2d %6s %5s %5s %5s %4s %5s %8s %5s  %s (%s)" % (
            r["func"][:30], r["callee"][:30], r["depth"], r.get("csize", ""), r.get("size", ""), r.get("c", ""),
            r.get("d", ""), ("%d%%" % round(r["loop"] * 100 / 254)) if r.get("loop") else "", r.get("dp", ""),
            ("%.3g" % (w / 1e8)) if w else "", r.get("v", ""), verdict, why))
        fl = flip(r)
        print("%-30s   site %s%s" % ("", r["site"], ("\n%-30s   flips if: %s" % ("", fl)) if fl else ""))
        shown += 1
    if not shown:
        print("(no call site matched)")
    else:
        print("w is the call block's weight in straight-line units (1 = no loop, no if); csize the caller's size so "
              "far; loop the callee's loop share")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
