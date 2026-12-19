#!/usr/bin/env python3
"""c2inline: why c2 inlined a call here (or not), per call site, from one traced compile.  Doc: docs/c2/inline.md

usage: c2inline.py SRC [--func F] [--callee C] [--order] [--with OTHER.cpp,..] -- <cl args>       (C2_BUILD=12.00.8966 / 13.10.3052 / 13.10.3077 / 13.00.9466)

For every call site the inliner weighs (InlCallGraphDecision, the /O2 cost model of inline.md rule 3) it prints the
function being compiled, the callee, the inlining depth, and the model's numbers:

  size   the callee's compiled size in bytes
  c      size - benefits (+ bloat once caller + callee pass 9000 instructions); c > 450 rejects
  d      c - the weighted benefit terms; d < SizeLimit + 5 (14) accepts at once
  d'     d + size*B/255 (13.10), B = the callee's loop share in 255ths (FUNC node byte +0x4e; 0 for a loop-free
         callee; shown as loop%): on 13.10 a callee that is mostly loop is less likely to be inlined
  w      the call block's static weight (1e8 straight line, x5 per loop level, x0.5 in an if arm)
  v      (d'*1e8/w + (D-1)*d') / D, D = 7 when w <= 1e8 and 3 when w > 1e8 (a hotter block takes another
         branch, with no 64-bit divide); inline iff v < SpeedLimit (74). The tool recomputes v from d', w and
         flags a site where it disagrees with the traced value (another branch of the model).

  body   whether the callee's body had been compiled when the caller's site was weighed. READ, not inferred: bit 1 of
         the dword at callee FUNC+0x69, the bit ShouldInlineCallTuple tests before it asks the cost model (set once
         the callee was compiled and its call-graph data collected). "yes": the cost model above ran on the callee's
         compiled size. "no": the callee comes later in the TU's compile order, there is no size, and c1xx's IL
         size decides instead (inline.md rule 7). "never": the callee is not compiled as a function in this TU at all
         (extern, or an inline / static / __forceinline function that is only ever expanded: it has no code of its own). The compile order (@Inline@4
         entry order) is a cross-check: a row where it disagrees with the bit is marked NOTE.
  --order  also prints the TU's compile order, one line per function, with the in-TU callees compiled after it.

and the verdict with the step that decided it. A site the model never reached (a __forceinline callee, a callee
that is not compiled yet, a veto) shows only the verdict; a call the cost model accepted shows `kept by <stage>`
(GetCandidateInsertionPoint, GetInlinee, ShouldInlineInlinee, InlineInlinee, InlBadCandidate); a callee that
InlCallTupleIsCandidate filtered out (an EH callee into a caller without EH state, ...) has no row; the verdict is ConsiderCandidate's final answer. InlCallGraphDecision's "yes" is the cost model's; the
vetoes after it (InlBadCandidate, inline.md 8a) can still keep the call.

The probes are found by byte signature in the build's c2.dll (taken from 13.10.3052, where the function is split
into chunks: the size load at +0x2a, the c > 450 test, the early-accept compare, the v compare), so both 13.10
builds work without an address table. 14.00 has its own probe set: work/scratch/inline/hooks.sh.

Built for Mount & Blade's inline questions: ??_H / ??_E called in the original but inlined in ours.
"""
import argparse, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

# (name, signature bytes, offset of the probed instruction in the signature, specs)
PROBES = [
    ("c", bytes.fromhex("81fec2010000"), 0, "esi,edi"),               # cmp esi, 0x1c2: esi = c, edi = size
    ("d", bytes.fromhex("83c0053bd8"), 3, "ebx,eax"),                  # add eax, 5; cmp ebx, eax: ebx = d
    ("B", bytes.fromhex("8a424e84c0"), 0, "edx>0x4c"),                # mov al, [edx+0x4e]: the callee's loop share
    ("v", bytes.fromhex("f7f18b4c241c3b05"), 6, "eax,ebp,ebx,esi,ecx>0"),  # div ecx; ..; cmp eax, [SpeedLimit]: v, w, d'

]


# 13.00.9466 (VC7.0; port-1300-9466.md): the same cost model at fixed addresses (its code differs from the
# signatures above), and other argument places: InlCallGraphDecision reads the callee's size at FUNC+0x78 (13.10
# +0x81) and the loop share at +0x4a (13.10 +0x4e); ShouldInlineCallTuple has the CANDIDATES in edi, the depth in its
# first stack word and the caller's FUNC in ebx, and the callee's flags at +0x64 (13.10 +0x69); ConsiderCandidate's
# candidate is eax. Read in InlCallGraphDecision 10771671, SICT 107715e6, ConsiderCandidate 10771500.
BUILD_HOOKS = {
    "13.00.9466": dict(
        probes={"c": ("10771718", "esi,ebp"), "d": ("10771792", "edx,eax"), "B": ("107717a5", "s5>0x48"),
                "v": ("1077181c", "eax,ebp,ebx,esi,s6>0")},
        icgd="s1>4>4$,s1>4>0x78", sict="edi>4>0x28>0x18>4$,edi>4>0x28>0x18>0x64,s1,ebx", cc="eax"),
}

# 12.00.8966 (VC6 SP5 Stock; docs/c2/port-1200-8966.md): no InlCallGraphDecision / ShouldInlineCallTuple /
# GetInlinee / InlineInlinee. Instead DOPass calls wrapper 107180fd (NOTE: the build table labels 10718eaf @Inline@4,
# which runs later at 1075815a), which computes budget = clamp(2 * int16[SYM+0x6d], 1000, 35000), stores initial
# int16[SYM+0x6d] in [0x1079f234], and calls recursive worker 107181a8(ecx=FUNC, edx=depth, s1=budget, s2=flag).
# 107181a8 calls candidate collector 10718a2a(ecx=FUNC, edx=&count, s1=flag) and loops over candidates at 10718676.
HOOKS_8966 = [
    # 0: real inliner wrapper 107180fd (compile order + initial budget state)
    "107180fd=ecx>0>0x18$,ecx>0>0x6d,g1079f234>0,g107ac0b4>0,g107ac058>0,g10799280>0",
    # 1: @EncEmitFunc@4 1073ebea (emission order)
    "1073ebea=ecx>0>0x18$",
    # 2: recursive worker 107181a8 (caller, depth, budget, flag, cum_size; exit eax = budget used)
    "107181a8=ecx>0>0x18$,edx,s1,s2,g1079f234>0/xeax",
    # 3: candidate pre-check 1071871e (caller, callee, depth, rem, callee_size, flags, max_depth, cum, argc_ok, flag)
    "1071871e=s7>0>0x18$,edi>0x18$,s13,s18,edi>0x6d,edi>0x73,ebx>8,g1079f234>0,ecx,s19",
    # 4: pre-read reject 10718242
    "10718242=s13,s18,edi>0x6d,edi>0x73,ebx>8,g1079f234>0,ecx",
    # 5: call to RdrReadProc 107187ae (passed pre-read checks; budget already debited)
    "107187ae=edi>0x18$,s18,g1079f234>0",
    # 6: post-read reject ___$ReturnUdt 10718416
    "10718416=edi>0x18$",
    # 7: post-read reject 10793f3e (Ob1 / EH-SEH 1077fb17 / func+0x34&0x10000 / sym+0x73&0x400)
    "10793f3e=edi>0x18$,ebp>0x34,edi>0x73,g107ac058>0,s19",
    # 8: post-read reject /Os size check 10794032 (10794a84 > 0)
    "10794032=edi>0x18$,s18,g1079f234>0",
    # 9: commit inline 107188bd (accepted & spliced)
    "107188bd=edi>0x18$,s18,g1079f234>0",
    # 10: candidate collector reject 10718bf5 (inside 10718a2a; s9 = caller FUNC, s14 = flag_arg)
    "10718bf5=s9>0>0x18$,edi>0x18$,edi>0x6d,edi>0x73,edi>0x14,g107ac0b4>0,g107ac058>0,g10799280>0,g1079f234>0,s14,g107ac380>0>0x34",
    # 11: candidate collector recursion guard reject 10718dfb (sym+0x73 & 0x10)
    "10718dfb=s9>0>0x18$,edi>0x18$,edi>0x6d,edi>0x73",
    # 12: candidate collector special-arg reject 10718d4f (op 0x16a / 0xdf)
    "10718d4f=s9>0>0x18$,edi>0x18$,edi>0x6d,edi>0x73",
]


def _reason_8966_eval(flags, sym14, csize, speed, opt, os_lim, flag_arg, curfunc_flags):
    if flag_arg and (flags & 0x100):
        return "flag veto (sym+0x73 & 0x100)"
    if (curfunc_flags & 0x18000) == 0 and (flags & 0x300):
        return "callee flag veto (sym+0x73 & 0x300)"
    if speed == 0 and csize >= os_lim:
        return "/Os size limit (callee %d >= %d)" % (csize, os_lim)
    if (flags & 0x40) == 0:
        return "no inline body (sym+0x73 & 0x40 == 0)"
    if opt == 0 and (flags & 0x2080) == 0:
        return "not marked inline (/Od)"
    if sym14 & 0x1400:
        return "callee sym+0x14 & 0x1400"
    if flags & 0x200:
        return "callee sym+0x73 & 0x200"
    if sym14 & 0x40:
        return "callee sym+0x14 & 0x40"
    return "special arg veto (op 0x15a/0x184)"


def _reason_8966_pre(dp, max_dp, rem, csize, flags, cum, argc_ok):
    if dp > max_dp:
        return "depth %d > max_depth %d" % (dp, max_dp)
    if (flags & 0x2000) == 0:
        if rem < csize and csize > 40:
            return "budget exhausted (rem %d < callee %d > 40)" % (rem, csize)
        if cum > 35000:
            return "total size limit (%d > 35000)" % cum
    if not argc_ok:
        return "argument count mismatch"
    return "pre-read reject"


def _reason_8966_post(callee_fflags, sym_flags, opt, flag):
    if opt == 0 and sym_flags == 0:
        return "post-read: /Od uninlined (func+0x18 & 0x200000)"
    if (callee_fflags & 1) and opt != 0:
        return "post-read: EH/SEH check (1077fb17)"
    if (callee_fflags & 0x10000) or (sym_flags & 0x400):
        return "post-read: SEH/try/flag (func+0x34&0x10000 or sym+0x73&0x400)"
    return "post-read reject"


def run_8966(a, cl, c2trace):
    if a.more:
        sys.exit("c2inline: --with (LTCG) is not supported on 12.00.8966")
    _img, _hk, rc, out, log = c2trace.run_trace(a.src, HOOKS_8966, cl, keep=a.keep, func=False)
    if rc:
        sys.stdout.write(out)
        return rc
    s32 = lambda x: (int(x, 16) ^ 0x80000000) - 0x80000000
    s16 = lambda x: ((int(x, 16) & 0xFFFF) ^ 0x8000) - 0x8000
    u32 = lambda x: int(x, 16) if x != "?" else 0
    order, done = [], {}
    rows = []
    sitek = {}
    wstack = []
    wrap_info = {}
    for line in log.splitlines():
        if line[:2] not in ("E ", "X ") or "|" not in line:
            continue
        head, tail = line.split("|", 1)
        f = head.split()
        kind, hook = f[0], int(f[3])
        v = re.findall(r'"[^"]*"|\S+', tail)
        if kind == "E" and hook == 0:
            name = v[0].strip('"') if v else "?"
            order.append(name)
            wrap_info[name] = dict(
                size=s16(v[1]), speed=u32(v[3]), opt=u32(v[4]), os_lim=u32(v[5]),
            )
        elif kind == "E" and hook == 1:
            done.setdefault(v[0].strip('"') if v else "?", len(done))
        elif kind == "E" and hook == 2:
            caller = v[0].strip('"') if v else "?"
            dp = u32(v[1])
            prow = wstack[-1]["cur_site"] if wstack else None
            top = wstack[0]["caller"] if wstack else caller
            wstack.append(dict(caller=caller, top=top, depth=dp, budget=s32(v[2]), flag=u32(v[3]),
                               cum=s32(v[4]), cur_site=None, prow=prow))
        elif kind == "X" and hook == 2 and wstack:
            wstack.pop()
        elif kind == "E" and hook == 3 and wstack:
            wf = wstack[-1]
            prow = wf["prow"]
            caller = ("in " + prow["callee"]) if prow else wf["caller"]
            callee = v[1].strip('"') if len(v) > 1 else "?"
            dp = u32(v[2])
            rem = s32(v[3])
            csize = s16(v[4])
            flags = u32(v[5])
            max_dp = u32(v[6]) & 0xFF
            cum = s32(v[7])
            argc_ok = u32(v[8])
            par = prow["site"] if prow else ""
            kk = (wf["top"], par, callee)
            sitek[kk] = sitek.get(kk, 0) + 1
            site = (par + "/" if par else "") + "%s#%d" % (callee, sitek[kk])
            row = dict(func=caller, top=wf["top"], callee=callee, depth=dp, max_dp=max_dp,
                       csize=csize, rem=rem, cum=cum, flags=flags, argc_ok=argc_ok,
                       force=bool(flags & 0x2000), explicit=bool(flags & 0x2080),
                       ready=bool(flags & 0x40), site=site, verdict=None, why="",
                       rem_after=None, cum_after=None, stage="cand")
            rows.append(row)
            wf["cur_site"] = row
        elif kind == "E" and hook == 4 and wstack and wstack[-1]["cur_site"] is not None:
            r = wstack[-1]["cur_site"]
            dp, rem, csize, flags, max_dp, cum, argc_ok = (
                u32(v[0]), s32(v[1]), s16(v[2]), u32(v[3]), u32(v[4]) & 0xFF, s32(v[5]), u32(v[6]))
            r["verdict"] = "call"
            r["why"] = _reason_8966_pre(dp, max_dp, rem, csize, flags, cum, argc_ok)
        elif kind == "E" and hook == 5 and wstack and wstack[-1]["cur_site"] is not None:
            r = wstack[-1]["cur_site"]
            r["rem_after"] = s32(v[1])
            r["cum_after"] = s32(v[2])
        elif kind == "E" and hook == 6 and wstack and wstack[-1]["cur_site"] is not None:
            r = wstack[-1]["cur_site"]
            r["verdict"] = "call"
            r["why"] = "post-read: ___$ReturnUdt local in callee"
        elif kind == "E" and hook == 7 and wstack and wstack[-1]["cur_site"] is not None:
            r = wstack[-1]["cur_site"]
            r["verdict"] = "call"
            r["why"] = _reason_8966_post(u32(v[1]), u32(v[2]), u32(v[3]), u32(v[4]))
        elif kind == "E" and hook == 8 and wstack and wstack[-1]["cur_site"] is not None:
            r = wstack[-1]["cur_site"]
            r["verdict"] = "call"
            r["why"] = "/Os expansion larger than call overhead (10794a84)"
        elif kind == "E" and hook == 9 and wstack and wstack[-1]["cur_site"] is not None:
            r = wstack[-1]["cur_site"]
            r["verdict"] = "INLINE"
            r["rem_after"] = s32(v[1])
            r["cum_after"] = s32(v[2])
            r["why"] = "__forceinline" if r["force"] else (
                "small callee <= 40" if r["csize"] <= 40 else "within budget")
        elif kind == "E" and hook in (10, 11, 12) and wstack:
            wf = wstack[-1]
            prow = wf["prow"]
            caller = ("in " + prow["callee"]) if prow else wf["caller"]
            callee = v[1].strip('"') if len(v) > 1 else "?"
            csize = s16(v[2])
            flags = u32(v[3])
            if hook == 10:
                why = _reason_8966_eval(flags, u32(v[4]), csize, u32(v[5]), u32(v[6]), u32(v[7]),
                                        u32(v[9]), u32(v[10]))
                cum = s32(v[8])
            elif hook == 11:
                why = "recursion guard (sym+0x73 & 0x10)"
                cum = wf["cum"]
            else:
                why = "special arg veto (op 0x16a/0xdf)"
                cum = wf["cum"]
            par = prow["site"] if prow else ""
            kk = (wf["top"], par, callee)
            sitek[kk] = sitek.get(kk, 0) + 1
            site = (par + "/" if par else "") + "%s#%d" % (callee, sitek[kk])
            rows.append(dict(func=caller, top=wf["top"], callee=callee, depth=wf["depth"], max_dp=0,
                             csize=csize, rem=wf["budget"], cum=cum, flags=flags, argc_ok=1,
                             force=bool(flags & 0x2000), explicit=bool(flags & 0x2080),
                             ready=bool(flags & 0x40), site=site, verdict="call", why=why,
                             rem_after=None, cum_after=None, stage="eval"))
    pos = dict((n, i) for i, n in reverse_first(order))
    calls = {}
    for r in rows:
        calls.setdefault(r["top"], [])
        if r["callee"] not in calls[r["top"]]:
            calls[r["top"]].append(r["callee"])
    if a.order:
        print("compile order (%d functions; 107180fd entry order; VC6 12.00.8966):" % len(order))
        for i, n in enumerate(order):
            wi = wrap_info.get(n, {})
            later = [c for c in calls.get(n, []) if c in pos and pos[c] > i]
            info = "  (sz=%d, %s, opt=%d, os_lim=%d)" % (
                wi.get("size", 0), "/Ot" if wi.get("speed") else "/Os",
                1 if wi.get("opt") else 0, wi.get("os_lim", 0))
            print("  %2d  %-36s%s%s" % (
                i + 1, n, info,
                ("  calls later-compiled: " + ", ".join(later)) if later else ""))
        print("  emission order %s the compile order" % ("=" if sorted(done, key=done.get) == order else "DIFFERS FROM"))
        print()
    shown = 0
    print("%-34s %-34s %2s %5s %6s %6s %-6s %s" % ("caller", "callee", "dp", "csize", "rem", "total", "body", "verdict"))
    for r in rows:
        if a.func and a.func not in (r["func"] or "") and a.func not in (r["top"] or ""):
            continue
        if a.callee and a.callee not in r["callee"]:
            continue
        body = "never" if r["callee"] not in pos else "yes" if r["ready"] else "no"
        verdict = r["verdict"] or "call"
        why = r["why"] or "rejected"
        if r["force"] and verdict == "call":
            why += " [C4714]"
        elif r["explicit"] and verdict == "call":
            why += " [C4710]"
        elif r["explicit"] and verdict == "INLINE":
            why += " [C4711]"
        print("%-34s %-34s %2d %5d %6d %6d %-6s %s (%s)" % (
            (r["func"] or "?")[:34], r["callee"][:34], r["depth"], r["csize"], r["rem"], r["cum"],
            body, verdict, why))
        print("%-34s   site %s" % ("", r["site"]))
        shown += 1
    if not shown:
        print("(no call site matched)")
    return 0


def reverse_first(order):
    """(index, name) for the first occurrence of each name."""
    seen = {}
    for i, n in enumerate(order):
        seen.setdefault(n, i)
    return [(i, n) for n, i in seen.items()]


def find_probes(dll):
    import pefile
    pe = pefile.PE(dll, fast_load=True)
    ib, data = pe.OPTIONAL_HEADER.ImageBase, pe.get_memory_mapped_image()
    out = {}
    for name, sig, off, spec in PROBES:
        hits = [m.start() for m in re.finditer(re.escape(sig), data)]
        if len(hits) != 1:
            sys.exit("c2inline: probe %s: %d matches of its signature in %s (want 1); this build needs a table"
                     % (name, len(hits), dll))
        out[name] = ("%x" % (ib + hits[0] + off), spec)
    return out


def main(argv):
    if "--" in argv:
        i = argv.index("--")
        argv, cl = argv[:i], argv[i + 1:]
    else:
        cl = []
    ap = argparse.ArgumentParser()
    ap.add_argument("src")
    ap.add_argument("--func", help="only sites in functions whose decorated name contains this")
    ap.add_argument("--callee", help="only sites whose callee's name contains this")
    ap.add_argument("--order", action="store_true", help="print the compile order of the TU's functions first")
    ap.add_argument("--with", dest="more", help="LTCG: compile SRC and these (comma list) with /GL, link /LTCG under the trace "
                    "(c2ltcg.py's build) and report every function of the whole program; the order is then the linker's")
    ap.add_argument("--export", default="", help="with --with: names exported from the linked DLL (comma list; the roots, "
                    "/OPT:REF); default none: /OPT:NOREF, every function internal")
    ap.add_argument("--keep")
    a = ap.parse_args(argv)
    import c2build, c2trace
    if c2build.name() == "12.00.8966":
        return run_8966(a, cl, c2trace)
    bh = BUILD_HOOKS.get(c2build.name())
    if not c2build.name().startswith("13.10") and not bh:
        sys.exit("c2inline: 12.00.8966, 13.10, and 13.00.9466 builds only (C2_BUILD=12.00.8966 / 13.10.3052 / 13.10.3077 / 13.00.9466); 14.00: "
                 "work/scratch/inline/hooks.sh; 17.00 x64: c2inline17.py)")
    cf = c2trace.curfunc_va()
    pr = bh["probes"] if bh else find_probes(os.path.join(c2trace.TBIN, "c2.dll"))
    hooks = ["@Inline@4=g%s>0>0>4$" % cf,          # hook order is the log's hook index (parsed below)
             "@InlCallGraphDecision@12=%s/xeax" % (bh["icgd"] if bh else "s1>4>4$,s1>4>0x81")] + \
            ["%s=%s" % pr[n] for n in ("c", "d", "v", "B")] + \
            ["@dop2_EncodeAndRelated@4=g%s>0>0>4$" % cf,        # hook 6: the function's code is emitted (it is done)
             # hook 7: one per call site weighed; the caller, the callee, the dword at callee FUNC+0x69 (bit 1: the callee
             # has been compiled, its call-graph data is complete), the depth. hook 8: ConsiderCandidate's final verdict
             "@ShouldInlineCallTuple@28=g%s>0>0>4$,%s/xeax" % (
                 cf, bh["sict"] if bh else "eax>4>0x28>0x18>4$,eax>4>0x28>0x18>0x69,s2,s1"),
             "@ConsiderCandidate@36=%s/xeax" % (bh["cc"] if bh else "ecx"),
             # hooks 9-13, the stages after the cost model: their exits say where a site that ICGD accepted was kept
             "@GetCandidateInsertionPoint@12=ecx/xeax", "@GetInlinee@28=ecx/xeax", "@ShouldInlineInlinee@20=ecx/xeax",
             "@InlineInlinee@20=ecx/xeax", "@InlBadCandidate@12=ecx/xeax"]
    if a.more:
        import c2ltcg
        os.environ["CCACHE"] = "0"
        os.environ["C2TRACE_REMOTE"] = "0"                    # the /GL compiles and the link run here (c2ltcg.py)
        if hasattr(c2trace, "run_remote"):
            c2trace.run_remote = lambda *x, **k: None
        more = [os.path.abspath(m) for m in a.more.split(",") if m]
        plain = c2trace.run_tool

        def ltcg_tool(args, trace=True, extra_env=None):
            src = args[-1]
            obj = next(x[3:] for x in args if x.startswith("/Fo"))
            clx = [x for x in args[:-1] if not x.startswith(("/FA", "/Fa", "/Fo"))]
            rc_, text, _dll = c2ltcg.build([src] + more, clx, os.path.dirname(obj), [e for e in a.export.split(",") if e], plain, trace, extra_env, None)
            return rc_, text
        c2trace.run_tool = ltcg_tool
    if a.more and not a.keep:
        import tempfile
        a.keep = tempfile.mkdtemp(prefix="c2inline_ltcg_")       # the map file is read from here
    img, hk, rc, out, log = c2trace.run_trace(a.src, hooks, cl, keep=a.keep, func=False)
    if rc:
        sys.stdout.write(out)
        return rc
    # raw log: `E seq nest hook eax ecx edx ebx ebp esi edi esp | specs` (entry / probe), `X seq nest hook eax .. | specs`
    # hooks: 0 Inline (one per function, in compile order; its ebx is the FUNC), 1 ICGD (ebp = the caller's FUNC),
    # 2 c, 3 d, 4 v, 5 B, 6 EncodeAndRelated (one per function, after its decisions), 7 ShouldInlineCallTuple (one per
    # site; its callee-ready bit is the "body" column), 8 ConsiderCandidate (its exit is the final verdict)
    REG = ("eax", "ecx", "edx", "ebx", "ebp", "esi", "edi", "esp")
    s32 = lambda x: (int(x, 16) ^ 0x80000000) - 0x80000000
    names, rows, cur = {}, [], None
    sitek = {}                     # (function, enclosing site, callee) -> sites so far: c2force's #k
    stack = []
    order, done = [], {}           # order: names in @Inline@4 entry order; done: name -> position in the emission order
    for line in log.splitlines():
        if not line[:2] in ("E ", "X ") or "|" not in line:
            continue
        head, tail = line.split("|", 1)
        f = head.split()
        kind, hook = f[0], int(f[3])
        regs = dict(zip(REG, f[4:]))
        v = re.findall(r'"[^"]*"|\S+', tail)
        if kind == "E" and hook == 0:
            names[regs.get("ebx")] = v[0].strip('"') if v else "?"
            order.append(names[regs.get("ebx")])
        elif kind == "E" and hook == 6:
            done.setdefault(v[0].strip('"') if v else "?", len(done))
        elif kind == "E" and hook == 7:            # ShouldInlineCallTuple: one per call site weighed
            dp = int(v[3], 16)
            prow = next((r for r in reversed(rows) if r["depth"] == dp - 1), None) if dp > 1 else None
            top = names.get(v[4].lower().lstrip("0") or "0", v[0].strip('"'))       # s1 = the caller's FUNC
            cur = dict(func=("in " + prow["callee"]) if prow else top, callee=v[1].strip('"'), depth=dp,
                       top=prow["top"] if prow else top,                         # the function being compiled
                       ready=bool(int(v[2], 16) & 2), size=0)                   # callee FUNC+0x69 bit 1
            # c2force's site name (docs/c2/c2force.md "Inline"): CALLEE#k, k counted among the sites with the same
            # enclosing chain; a nested site is its enclosing site's name, '/', its own
            par = prow["site"] if prow else ""
            kk = (cur["top"], par, cur["callee"])
            sitek[kk] = sitek.get(kk, 0) + 1
            cur["site"] = (par + "/" if par else "") + "%s#%d" % (cur["callee"], sitek[kk])
            rows.append(cur)
            stack.append(cur)
        elif kind == "X" and hook == 7 and stack:
            stack[-1]["sict"] = int(f[4], 16) != 0
        elif kind == "X" and hook in (9, 10, 11, 12, 13) and stack:
            stack[-1].setdefault("stages", []).append((hook, int(f[4], 16)))
        elif kind == "E" and hook == 1 and cur is not None:
            cur["size"] = int(v[1], 16) if len(v) > 1 and v[1] != "?" else 0
        elif kind == "X" and hook == 1 and cur is not None:
            cur["yes"] = int(f[4], 16) != 0
        elif kind == "X" and hook == 8 and stack:
            site = stack.pop()
            site["final"] = int(f[4], 16) != 0
            cur = stack[-1] if stack else site
        elif cur is not None and hook == 2:
            cur["c"] = s32(v[0])
        elif cur is not None and hook == 3:
            cur["d"], cur["dlim"] = s32(v[0]), s32(v[1])
        elif cur is not None and hook == 5:
            cur["B"] = (int(v[0], 16) >> 16) & 0xFF
        elif cur is not None and hook == 4:
            cur["v"], cur["w"], cur["dp"] = s32(v[0]), (int(v[2], 16) << 32) | int(v[1], 16), s32(v[3])
    pos = dict((n, i) for i, n in reverse_first(order))
    calls = {}
    for r in rows:
        calls.setdefault(r["top"], [])
        if r["callee"] not in calls[r["top"]]:
            calls[r["top"]].append(r["callee"])
    if a.order:
        print("compile order (%d functions; @Inline@4 entry order; each is compiled through to its code emission "
              "before the next starts):" % len(order))
        for i, n in enumerate(order):
            later = [c for c in calls.get(n, []) if c in pos and pos[c] > i]
            print("  %2d  %-36s%s" % (i + 1, n, ("  calls later-compiled (body not visible): " + ", ".join(later)) if later else ""))
        print("  emission order %s the compile order" % ("=" if sorted(done, key=done.get) == order else "DIFFERS FROM"))
        if a.more:
            import c2ltcg
            lay = [n for n, _va, _o in c2ltcg.read_map(os.path.join(c2trace.keep_path(a.keep), "ltcg.map"))
                   if not n.startswith(("$L", "__ehhandler"))]
            print("image layout (link map, address order; under /LTCG this is the IL order, not the compile order):")
            for i, n in enumerate(lay):
                print("  %2d  %s" % (i + 1, n))
        print()
    shown = 0
    print("%-34s %-34s %2s %5s %5s %5s %5s %5s %10s %4s %-6s %s" % ("caller", "callee", "dp", "size", "c", "d", "loop%",
                                                                 "d'", "w", "v", "body", "verdict"))
    for r in rows:
        if a.func and a.func not in (r["func"] or "") and a.func not in (r["top"] or ""):   # a site nested in an inlinee shows for the function it is expanded into too
            continue
        if a.callee and a.callee not in r["callee"]:
            continue
        if "c" not in r:
            why = "decided before the cost model" if r["ready"] else \
                "callee not compiled: no cost model, c1xx IL size (inline.md rule 7)"
        elif r["c"] > 450:
            why = "c > 450"
        elif "v" not in r and "d" in r and r["d"] < r["dlim"]:
            why = "d < %d: accepted at once" % r["dlim"]
        elif "v" in r:
            why = "v %s 74" % ("<" if r.get("yes") else ">=")
        else:
            why = "rejected after d (a flag test)"
        if "v" in r and r["w"]:
            D = 7 if r["w"] <= 100000000 else 3
            pv = (r["dp"] * 100000000 // r["w"] + (D - 1) * r["dp"]) // D
            if pv != r["v"]:
                why += "; model gives v=%d: another branch" % pv
        body = "never" if r["callee"] not in pos else "yes" if r["ready"] else "no"
        # the same from the order: the callee came through its code emission before the top-level caller started
        inferred = "yes" if r["callee"] in done and pos[r["callee"]] < pos.get(r["top"], -1) else "no"
        if body != "never" and body != inferred and r["callee"] != r["top"]:
            why += "; NOTE the order says body=%s" % inferred
        verdict = "INLINE" if r.get("final", r.get("yes")) else "call"
        if verdict == "call" and "final" in r:
            STG = {9: "GetCandidateInsertionPoint", 10: "GetInlinee", 11: "ShouldInlineInlinee", 12: "InlineInlinee",
                   13: "InlBadCandidate"}
            bad = [STG[h] for h, v in r.get("stages", []) if (v != 0 if h == 13 else v == 0)]
            if bad:
                why += "; kept by " + bad[0]
        if "yes" in r and r["yes"] != r.get("final", r["yes"]):
            why += "; the cost model said %s, then vetoed" % ("yes" if r["yes"] else "no")
        print("%-34s %-34s %2d %5d %5s %5s %5s %5s %10s %4s %-6s %s (%s)" % (
            (r["func"] or "?")[:34], r["callee"][:34], r["depth"], r["size"], r.get("c", ""), r.get("d", ""),
            ("%d" % round(r["B"] * 100 / 255)) if "B" in r else "",
            r.get("dp", ""), r.get("w", ""), r.get("v", ""), body, verdict, why))
        print("%-34s   site %s  (c2force: inline %s %s yes|no)" % ("", r["site"], r["top"], r["site"]))
        shown += 1
    if not shown:
        print("(no call site matched)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
