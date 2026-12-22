#!/usr/bin/env python3
"""Round-trip convergence: where does GlobalOptimize treat a known source and a lift of its own binary differently?

usage: roundtrip.py KNOWN.cpp KNOWN_FUNC LIFT.cpp LIFT_FUNC [--json OUT] -- <cl args>
       (ROUNDTRIP_KEEP=DIR keeps icount's traced compiles)

KNOWN is a source that compiles to the original's bytes; LIFT is a lift of that binary (il2c_lift / lift2il64), the
kind of draft a decompilation starts from. Where the two converge in the optimiser and where they part says which
pass a lifted draft must be steered through. Both sources are compiled under the tracer with icount's pass list (one
IL snapshot at the entry of every pass from MscRVO to Encode). For each snapshot up to the end of GlobalOptimize
(GoptTermFunc; the lowering passes such as AddrModes are cut), every ANCHOR (a call, a return, a store to memory, a
compare feeding a branch) gets a signature: its opcode plus its operands
expanded through the defining tuples of temps (t<key>), named locals alpha-renamed to L, globals and constants kept,
type words dropped. Anchors are matched as multisets.

  converged      anchors whose signature is equal on both sides at the last GO snapshot
  known_only     signatures only the known source has there; for each, the pass interval that produced it (the
                 snapshot from which it holds on to the end; its predecessor's interval did the work), 'reader' if
                 the source already had it
  lift_only      the same for the lift
  first          per function, the earliest such pass in pipeline order (one divergence per function)

The JSON also carries the anchor order per pass (multisets hide reordering) and the two final listings compared
(equal, same mnemonics, register-only rows, differing rows).
"""
import collections
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import c2trace  # noqa: E402
import icount  # noqa: E402

GLOBAL = re.compile(r"^(\?|DAT_|FUN_|__imp|_?_?[A-Z][A-Za-z0-9_]*@@)")
NUM = re.compile(r"^-?(0x[0-9a-fA-F]+|\d+(\.\d+)?)$")
STOP = ("ItfFuncInterf2", "Half", "GrgIdentifyCandidates", "AddrModes", "dop2_Codegen")
ANCHOR_OPS = ("OPCALL", "OPRET", "OPRETURN", "OPJCC", "OPCMP", "OPTEST", "OPSWITCH", "OPQUESTION")


def base(op):
    """'rcx=t68:1008' -> 't68'; '[a0:1008+24]:2004' stays a memory expression without type words."""
    op = op.strip()
    op = re.sub(r":[0-9a-fA-F]{3,5}\b", "", op)          # type words
    op = re.sub(r"^[a-z0-9]+=", "", op)                  # physical register prefix
    return op


def is_mem(op):
    return op.startswith("[")


def canon_leaf(tok):
    if NUM.match(tok):
        return tok
    if GLOBAL.match(tok):                    # ?g_origin@@3VPoint3@@B -> g_origin: the declared type
        m = re.match(r"^\??([A-Za-z_][\w$]*)", tok)  # is in the mangling and is not what we compare
        return m.group(1) if m else tok
    if re.match(r"^k\d+$", tok):
        return "K"
    return "L"


def sig_of(ins_list):
    """{position: signature} of the anchors of one snapshot (linear last-definition expansion)."""
    defs = {}
    out = []

    def expand(op, depth):
        op = base(op)
        if is_mem(op):
            inner = op[1:op.rfind("]")] if "]" in op else op[1:]
            parts = re.split(r"([+*])", inner)
            return "[" + "".join(expand(p, depth) if p not in "+*" else p for p in parts) + "]"
        if re.match(r"^t\d+$", op) and op in defs and depth < 6:
            o, srcs = defs[op]
            return "%s(%s)" % (o, ",".join(expand(s, depth + 1) for s in srcs))
        return canon_leaf(op)

    for i in ins_list:
        op = i["op"]
        dsts = [d for d in i["dsts"] if d.strip()]
        srcs = [s for s in i["srcs"] if s.strip() and not base(s).startswith(("pas", "s8192", "rsp", "regset", "cc:"))]
        anchor = op.startswith(ANCHOR_OPS) or any(is_mem(base(d)) for d in dsts)
        if anchor:
            sd = [expand(d, 0) for d in dsts if is_mem(base(d))]
            out.append("%s %s <- %s" % (op, ",".join(sd), ",".join(expand(s, 0) for s in srcs)))
        for d in dsts:
            b = base(d)
            if re.match(r"^t\d+$", b):
                defs[b] = (op, srcs)
    c = Sigs(out)
    c.order = out
    return c


class Sigs(collections.Counter):
    order = ()


def order_off(ko, lo):
    """Anchors both sides have, minus the longest run of them in the same order: how many are out of place."""
    import seqmatch
    common = collections.Counter(ko) & collections.Counter(lo)
    def keep(seq):
        left, out = collections.Counter(common), []
        for x in seq:
            if left[x] > 0:
                left[x] -= 1
                out.append(x)
        return out
    a, b = keep(ko), keep(lo)
    lcs = sum(bl.size for bl in seqmatch.SequenceMatcher(None, a, b, autojunk=False).get_matching_blocks())
    return len(a) - lcs, len(a)


def proc_name(asm, func):
    """The function's own PROC, not a local class's member whose mangled name embeds it (U_lframe::U_lframe)."""
    names = re.findall(r"^(\S+)\s+PROC\b", open(asm, errors="replace").read(), re.M)
    own = [n for n in names if n.startswith("?%s@@" % func) or n == func]
    return own[0] if own else func


REG = re.compile(r"\b(?:[re]?[a-d]x|[re]?[sd]il?|[re]?[sb]pl?|r\d+[dwb]?|xmm\d+|[a-d][lh])\b")


class Seq(list):
    asm = ()
    raw = ()
    procs = ()


def snaps_of(src, func, cl):
    passes, snaps, asm, rc, out, merges = icount.run(src, func, cl, keep=os.environ.get("ROUNDTRIP_KEEP"))
    seq = Seq()
    for s in snaps:
        if s.name in STOP:                       # GlobalOptimize ends at GoptTermFunc; lowering passes follow
            break
        seq.append((s.label, sig_of(s.ins), len(s.ins)))
    try:
        import tsweep
        raw = [(m, o) for m, o in tsweep.listing_instrs(asm, proc_name(asm, func))]
        ins = [(m, re.sub(r"\?[?\w@$]+|\$L[A-Z]*\d+@[?\w@$]+", "SYM", o)) for m, o in raw]   # names differ in mangled types only
    except Exception:                            # noqa: BLE001
        raw, ins = [], []
    seq.asm = ins
    seq.raw = raw
    try:
        seq.procs = re.findall(r"^(\S+)\s+PROC\b", open(asm, errors="replace").read(), re.M)
    except Exception:                            # noqa: BLE001
        seq.procs = []
    return seq


def creator(seq, sig):
    """The interval that produced `sig`: label of the snapshot before the first one from which it holds to the end."""
    k = len(seq) - 1
    while k > 0 and seq[k - 1][1].get(sig):
        k -= 1
    return "reader" if k == 0 else seq[k - 1][0]


def main(argv):
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return
    args, cl = c2trace.split_cl(argv)
    js = None
    if "--json" in args:
        j = args.index("--json")
        js = args[j + 1]
        del args[j:j + 2]
    ksrc, kfn, lsrc, lfn = args[:4]
    res = {"known": ksrc, "lift": lsrc}
    try:
        ks = snaps_of(ksrc, kfn, cl)
        ls = snaps_of(lsrc, lfn, cl)
    except SystemExit as e:
        res["error"] = "trace: %s" % e
        ks = ls = []
    except Exception as e:                       # noqa: BLE001
        res["error"] = "trace: %r" % e
        ks = ls = []
    if ks and ls:
        kf, lf = ks[-1][1], ls[-1][1]
        conv = sum((kf & lf).values())
        ko = kf - lf
        lo = lf - kf
        order = [lab for lab, _, _ in ks]
        kc = collections.Counter()
        for sg, n in ko.items():
            kc[creator(ks, sg)] += n
        lc = collections.Counter()
        for sg, n in lo.items():
            lc[creator(ls, sg)] += n
        cands = [p for p in list(kc) + list(lc)]
        first = min(cands, key=lambda p: (order.index(p) if p in order else (-1 if p == "reader" else 999))) \
            if cands else None
        res.update(converged=conv, known_anchors=sum(kf.values()), lift_anchors=sum(lf.values()),
                   known_only=dict(kc), lift_only=dict(lc), first=first,
                   known_only_sigs=dict(ko), lift_only_sigs=dict(lo), known_final=dict(kf), lift_final=dict(lf),
                   known_ins=ks[-1][2], lift_ins=ls[-1][2])
        lmap = {lab: sg for lab, sg, _ in ls}     # anchor ORDER per pass (multisets hide reordering)
        res["order_by_pass"] = [(lab, *order_off(sg.order, lmap[lab].order)) for lab, sg, _ in ks if lab in lmap]
        res["order_final"] = order_off(kf.order, lf.order)
        import seqmatch
        ka, la = list(ks.asm), list(ls.asm)
        sm = seqmatch.SequenceMatcher(None, ka, la, autojunk=False)
        res.update(asm_k_raw=list(ks.raw), asm_l_raw=list(ls.raw))
        res.update(procs_known=list(ks.procs), procs_lift=list(ls.procs), asm_known=len(ka), asm_lift=len(la), asm_equal=ka == la and bool(ka),
                   asm_mnem_equal=[x[0] for x in ka] == [x[0] for x in la] and bool(ka),
                   asm_mnem_diff=sum(max(i2 - i1, j2 - j1) for t, i1, i2, j1, j2 in seqmatch.SequenceMatcher(
                       None, [x[0] for x in ka], [x[0] for x in la], autojunk=False).get_opcodes() if t != "equal"),
                   asm_reg_only=sum(1 for a, b in zip(ka, la) if a[0] == b[0] and a != b and REG.sub("R", a[1]) == REG.sub("R", b[1])),
                   asm_diff=sum(max(i2 - i1, j2 - j1) for t, i1, i2, j1, j2 in sm.get_opcodes() if t != "equal"))
    text = json.dumps(res, indent=1)
    if js:
        open(js, "w", encoding="utf-8").write(text)
    else:
        print(text)


if __name__ == "__main__":
    main(sys.argv[1:])
