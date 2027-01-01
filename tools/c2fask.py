#!/usr/bin/env python3
"""c2fask.py ASK.json ANSWER.json: what a c2force derive (tools/c2rs/crates/forcerun) reads off the original with tools
that are Python here: one traced compile and its reading, as JSON.

  slots   c2slots: the function's frame elements, and the original's offset per element
  sched   schedwant: the original's issue order per scheduling region, our DAG's edges, what blocks the order
  swaps   opsites: the operand sorts the original has the other way round

ASK: {op, src, cl, func, keep, asm_vs, asm_func, model, regions}; the compile is forced with the file $C2FORCE names."""
import collections, json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)


def slots(q):
    """None: the packer never ran for the function."""
    import c2slots, slotwant
    fname = q["func"]
    info, funcs, asm, _d = c2slots.trace(q["src"], fname, q["cl"], q["keep"])
    F = next((F for F in funcs if (F["name"] or "").strip('"') in (fname, "_" + fname)), funcs[0] if funcs else None)
    if F is None:
        return None
    lst = c2slots.attach_listing(F, c2slots.listing_slots(asm, F["name"])) if os.path.exists(asm) else {}
    s = c2slots.snapshot(F, info, lst)
    out = dict(snap=dict(fn=s["fn"], elems=s["elems"], listing=s["listing"], obs=dict(cols=s["obs"]["cols"]), params=s.get("params") or []),
               om=[], offs=None, frame=None, ours=None, shift=None)
    if not q["asm_vs"]:
        return out
    ins = c2slots.read_orig(q["asm_vs"])
    om, oi = c2slots.orig_map(s, asm, ins)
    if not s["fn"].get("ebp"):
        # the original's offsets read with our push depth too: its own depth walk loses a push here and there
        try:
            om = slotwant.merge_orig(om, slotwant.orig_keys_ourdepth(s, asm, ins))
        except (KeyError, ValueError):
            pass
    try:
        out["ours"], out["frame"] = slotwant.our_frame(asm, s["func"]), slotwant.frame_alloc([(mn, ops) for _, mn, ops in ins])
    except (KeyError, ValueError):
        pass
    if q["model"]:
        out["offs"] = c2slots.model_of(s).run(c2slots.base_order(s), record=True)["offs"]
    out["om"], out["shift"] = [[i, o, n, t] for i, (o, n, t) in om.items()], oi.get("shift")
    return out


def dag_preds(reg):
    """{lex: [the lex it waits on]}: the edges that hold a node back (a breakable one does not); an x87 node also waits on
    every x87 node of lower lex (c2 issues them in IL order)."""
    N, pred = reg.N, {}
    for a, b in reg.holds():
        if a in N and b in N and a != b:
            pred.setdefault(N[b]["lex"], set()).add(N[a]["lex"])
    x87 = sorted(n["lex"] for n in N.values() if isinstance(n.get("unit"), int) and n["unit"] & 0xff == 2)
    for q, x in enumerate(x87):
        if q:
            pred.setdefault(x, set()).add(x87[q - 1])
    return {k: list(v) for k, v in pred.items()}


def sched(q):
    import c2trace, c2sched, c2scratch, schedwant, tsweep
    fname = q["func"]
    enc = [h for h in c2scratch.HOOKS if h.startswith("@Encode@")]
    _, _, rc, out, log = c2trace.run_trace(q["src"], c2sched.HOOKS + enc[:1], q["cl"], keep=q["keep"], quiet=True)
    if rc:
        sys.exit("the traced compile failed (cl rc %s)\n%s" % (rc, out[-1500:]))
    funcs = c2sched.parse(log, fname)
    if not funcs:
        return []
    ours = orig = amap = None
    offmap = {}
    if q["asm_vs"]:
        asm = os.path.join(q["keep"], os.path.splitext(os.path.basename(q["src"]))[0] + ".asm")
        ours = tsweep.listing_instrs(asm, q["asm_func"] or fname)
        ours.cs = tsweep.cs_text(ours)
        orig = tsweep.orig_instrs(q["asm_vs"])
        amap = schedwant.anchor_map(ours.cs, orig)
        offmap = schedwant.final_offsets(log, fname, len(c2sched.HOOKS)) if getattr(ours, "addrs", None) else {}
    _name, pre, _post, regions = funcs[0]
    txt = c2sched.instr_text(pre)
    rows = []
    for k, r in enumerate(regions):
        reg = schedwant.Region(r, txt)
        if len(reg.N) < 2:
            continue
        lexo = [reg.N[t]["lex"] for t in reg.order]
        row = dict(region=k, texts={n["lex"]: c2sched.short(txt.get(t, "?")) for t, n in reg.N.items()}, issued=lexo, want=None, how="", pred={}, diff=None)
        w = None
        if q["asm_vs"]:
            w = schedwant.want_from_listing(reg, offmap, ours, orig, amap) if offmap and amap else None
            row["how"] = "through our listing"
            if w is None:
                w = schedwant.want_from_orig(reg, orig, ours if amap else None, amap)
                row["how"] = "by instruction keys"
        if w is not None:
            row["want"] = [reg.N[t]["lex"] for t in w[0]]
            if row["want"] != lexo or k in q["regions"]:
                said = []
                blk = schedwant.dagdiff(reg, w[0], say=said.append) or []
                row["diff"] = dict(placed=True, lines=[y for x in said for y in x.split("\n")],
                                   blocks=["BLOCKS cut:%d>%d %s" % (reg.N[e[0]]["lex"], reg.N[e[1]]["lex"], schedwant.etype(e[3])) for e in blk[:6]])
        row["pred"] = dag_preds(reg)
        rows.append(row)
    return rows


def swaps(q):
    import c2trace, opsites, symkeys, tsweep
    fname = q["func"]
    none = lambda why: dict(swaps=[], counts=[[why, 1]])
    funcs, b = opsites.trace_bundle(q["src"], q["cl"], keep=q["keep"], func=fname)
    sel = [f for f in funcs if f.name and c2trace.func_match(fname, f.name)]
    sel = [f for f in sel if f.name in (fname, "_" + fname)] or sel
    if len(sel) != 1:
        return none("no function")
    bf = b["funcs"].get(sel[0].name)
    if not bf or not bf.get("listing"):
        return none("no listing")
    recs = opsites.analyse(sel[0], bf, tsweep.orig_instrs(q["asm_vs"]), symkeys)
    return dict(swaps=[[k, note] for k, note in recs.swaps], counts=sorted(collections.Counter(dict(recs.swap_counts)).items()))


def main(argv):
    with open(argv[0]) as f:
        q = json.load(f)
    os.makedirs(q["keep"], exist_ok=True)
    r = {"slots": slots, "sched": sched, "swaps": swaps}[q["op"]](q)
    with open(argv[1], "w") as f:
        json.dump(r, f)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
