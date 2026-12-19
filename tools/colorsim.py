"""colorsim.py SNAP.json... [-v]: c2's Color loop run forward from the IL alone, scored against the trace.

Step 2 of docs/c2/model_status.md. Inputs come from tools/colorin.py (the IL at the first int Spillcosts pass, the
`--spilldumps` export): liveness, neighbours, avail, PREFs, priority, benefit, nrefs, nEnter, defOrd. No traced
state is used after that. The loop (regalloc.md 3.4, 3.6.1-3.6.4, 3.6.7, 4, 4.3, 4.4):
SpillObvious, then pop the list head (prio desc, defOrd desc unsigned, full ties to the higher web number);
benefit <= 0 -> SpillOrDefer (pin to a PREF / defer once by benefit / spill one-block or nEnter 0 / cut);
else ChoosePhysReg (weights: +count for each uncoloured neighbour's PREF still in its avail, +100*benefit for a
neighbour's last register, -count for own PREFs; first lowest in eax ecx edx esi edi ebx ebp), clear the register
from every neighbour, add 1 to the PREF of uncoloured copy partners. A cut, a neighbour left with no register, or
(COLOR_ISP, default on) InsertSplitPoints' pressure walk (splitsim.pressure_walk, regalloc.md 3.6.5 item 1: an
instruction where the coloured webs reach K with an uncoloured int web live across it) starts a split round. The
loop then goes on with the next round's IL taken from the trace (the `--spilldumps` dump at that round's Spillcosts),
webs keyed by record. `--chain` instead makes each next round from the model alone (regalloc.md 3.6.12): the round's
split set (cut, no-register, InsertSplitPoints webs) -> splitsim's point rules -> `c2scope rasim pieces --step`
(pieces, numbers from the free list, the rewritten IL) -> the next round's inputs; spilled webs are rewritten to
memory first. Later-round PREFs (regalloc.md 4.6): Spillcosts' events only from the blocks whose present set holds
a web of the pass (COLOR_PREF_WALKED), loads through a coloured web (COLOR_PREF_LOAD), copy partners counted per
copy (PARTNER_COUNT) and on the use side only where X dies (PARTNER_USE). Byte pressure from byte webs
(COLOR_BYTE_WEBS, BW_*: InsertSplitPoints' local_34).
Round 3 (regalloc.md 3.6.12): a lea temp popped with benefit > 0 is folded into its uses when BetterToDefer would
(COLOR_FOLD); in the chain, spilled references through scratch reloads (CHAIN_SPILL_FORMS), the free list replayed
across the x87 rounds (CHAIN_FREE_REPLAY), byte webs walked as nbr8 (CHAIN_NBR8), range blocks from the present sets
(CHAIN_RANGE), InsertSplitPoints' points for the whole round (CHAIN_ISP_ROUND).

Score per function: the int pops in order, every round: same web popped, same outcome (register or spill/defer).
`exact` = every int pop of the function matched.
"""
import json, os, re, sys
from collections import Counter, defaultdict
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import colorin as C
import splitsim as SP

ORDER = [1, 2, 3, 7, 8, 4, 6]          # eax ecx edx esi edi ebx ebp
NAME = {1: "eax", 2: "ecx", 3: "edx", 4: "ebx", 6: "ebp", 7: "esi", 8: "edi"}


def spill_bencost(blocks, recs, S):
    """CmdUpdateCost at Spill (/O2): each untied def or use of S whose operand carries flag 0x80 (set by
    CmdCanDirectSubstitute / CmdSubCost in Spillcosts; read from the dump) credits the first other web among (first
    dst, first src, second src); if that web is an immediate's, its benefit += 2^loop depth. Flag-free form (default):
    every such reference except a cmp; 369 of 369 spills (h2s + pc3; only ~60 instructions involve an immediate).
    USE_FLAGS=1 reads the 0x80 flags from the dump instead."""
    out = Counter()
    for b in blocks:
        for t in b["it"]:
            if t["op"] in (0x2e0, 0x2e1):
                continue
            refs = [y for y in t["d"] if y[0] == "g" and y[1] == S and not y[3] & 0xf] + \
                   [y for y in t["s"] if y[0] == "g" and y[1] == S and y[3] & 0xf0 != 0x30]
            if not refs or (t["op"] == 0x2f if not USE_FLAGS else not any(y[4] & 0x80 for y in refs)):
                continue                  # cmp with an immediate: CmdCanDirectSubstitute returns at once, no flag
            pick = None
            for k, y in enumerate([t["d"][0] if t["d"] else None, t["s"][0] if t["s"] else None,
                                   t["s"][1] if len(t["s"]) > 1 else None]):
                if y is not None and y[0] == "g" and y[1] != S:
                    pick = y
                    break
                if k == 1 and y is None:
                    break
            if not pick:
                continue
            rec = recs.get(pick[1], (0, None))
            if C.SPEED:
                if rec[0] == 13:
                    out[pick[1]] += 1 << b["lv"]
            elif O1_UPDATECOST:
                out[pick[1]] += o1_update_cost(t, rec, pick)
    return out


def o1_update_cost(t, rec, pick):
    """CmdUpdateCost (14.00 10c242d0) at /O1 for the web picked: an immediate 0 gains 1 in a mov or cmp; another
    int constant (not -1) gains 2 in a `mov` of size 4 when it is a signed byte; a variable gains CmdLoadCost -
    CmdSubCost (2), with no loop weight"""
    if rec[0] != 13:
        return C.load_cost(rec) - C.sub_cost(t, rec, pick)
    if (rec[2] if len(rec) > 2 else 7) != 7 or rec[1] is None:
        return 0
    if rec[1] == 0:
        return 1 if t["op"] in (0x1, 0x2f) else 0
    return 2 if rec[1] != -1 and t["op"] == 0x1 and C.isize(t, pick) == 4 and -128 <= rec[1] <= 127 else 0


def live_after(blocks, lo):
    """id(tuple) -> the webs live just after it"""
    la = {}
    for b in blocks:
        live = set(lo[b["bb"]])
        for t in reversed(b["it"]):
            la[id(t)] = set(live)
            for x in t["d"]:
                if x[0] == "g" and not x[3] & 0xf:
                    live.discard(x[1])
            live |= set(C.guses(t))
    return la


def partners(blocks, x, la):
    """_UpdatePrefsBv while colouring x (4.3): Y in any `mov Y, ..X..` (X read, a load through X included); Y in
    `mov X, Y` when Y is not live after the copy"""
    out = Counter() if PARTNER_COUNT else set()
    add = (lambda y: out.update([y])) if PARTNER_COUNT else out.add
    for b in blocks:
        for t in b["it"]:
            if t["op"] not in C.COPY or len(t["d"]) != 1 or t["d"][0][0] != "g":
                continue
            a = t["d"][0]
            gs = [y for y in t["s"] if y[0] == "g"]
            if a[1] != x and any(y[1] == x for y in gs):      # use side: any mov reading X, a load through X too
                if PARTNER_USE == "lastuse" and x in la.get(id(t), ()):
                    continue                                  # (fitted, regalloc.md 4.6: only where X is not
                add(a[1])                                     # live below the copy; 4.3 reads the site as always)
            elif a[1] == x and len(t["s"]) == 1 and gs and gs[0][1] != x and \
                    (PARTNER_DEF == "always" or (gs[0][1] not in la.get(id(t), ()) if PARTNER_DEF == "live"
                                                  else gs[0][4] & 0x10)):
                add(gs[0][1])
    return out


BYTE = {1, 2, 3, 4}
UNBYTE = {6, 7, 8}


def byte_sites(blocks, lo, bytewebs=frozenset()):
    """instructions holding a scratch temp that needs a byte register (r?/x001), with the webs live there.
    BYTE_WEBS: also instructions that reference a web needing a byte register (GLOBREG +5 & 0x80; InsertSplitPoints
    sets local_34 for such a def or use, 14.00 10b13cb0 / 10b13f60), with those webs (`bw`)"""
    out = []
    for b in blocks:
        live = set(lo[b["bb"]])
        for t in reversed(b["it"]):
            after = set(live)
            for x in t["d"]:
                if x[0] == "g" and not x[3] & 0xf:
                    live.discard(x[1])
            live |= set(C.guses(t))
            tmp = any(x[0] == "r" and x[1] is None and x[2] & 0xfff == 1 for x in t["d"] + t["s"])
            side = t["s"] if BW_SIDE == "src" else t["d"] if BW_SIDE == "dst" else t["d"] + t["s"]
            bw = {x[1] for x in side if x[0] == "g" and x[1] in bytewebs} if BYTE_WEBS else set()
            if tmp or bw:
                # BYTE_CODE's operands: defs, uses at their last use (+0x15 & 0x10), byte temps / byte webs by side
                tmpd = sum(1 for x in t["d"] if x[0] == "r" and x[1] is None and x[2] & 0xfff == 1)
                tmps = sum(1 for x in t["s"] if x[0] == "r" and x[1] is None and x[2] & 0xfff == 1)
                dsts = {x[1] for x in t["d"] if x[0] == "g" and not x[3] & 0xf}
                dying = {x[1] for x in t["s"] if x[0] == "g" and x[4] & 0x10}
                bwd = {x[1] for x in t["d"] if x[0] == "g" and x[1] in bytewebs} if BYTE_WEBS else set()
                out.append(dict(t=id(t), live=after | set(C.guses(t)), tmp=tmp, bw=bw, after=after, dsts=dsts,
                                dying=dying, tmpd=tmpd, tmps=tmps, bwd=bwd))
    return out


def load_prefs(blocks, col, pr):
    """Spillcosts' `mov G, gr` PREF site for a load through a coloured web: `mov G, [S + ..]` with S coloured
    gives G a PREF for S's register (pref_events site `mov G,gr` with src S; colorin.prefs takes a copy with one
    src only)"""
    for b in blocks:
        for t in b["it"]:
            d, sr = t["d"], t["s"]
            if t["op"] not in C.COPY or len(d) != 1 or d[0][0] != "g" or d[0][1] in col:
                continue
            if not any(x[0] == "m" for x in sr):
                continue
            gs = [x for x in sr if x[0] == "g"]
            if gs and gs[0][1] in col and col[gs[0][1]] in C.INT:
                pr.setdefault(d[0][1], Counter())[col[gs[0][1]]] += 1


def round_inputs(lines, el, colmap, new, first=True):
    blocks = C.parse(lines)
    recs = C.records(lines)
    li, lo = C.liveness(blocks)
    nb = C.neighbours(blocks, lo)
    av = C.avail(blocks, lo)
    st = C.webstats(blocks, recs, el, li, lo)
    if PREF_WALKED and not first:
        # Spillcosts walks only the blocks whose present set (B+0x50) holds a web of this pass (10b10420; rasim
        # pieces::spillcosts), so a later pass's PREF events come from those blocks only
        pres = [{C.hx(y) for y in next((x[2:] for x in l.split(" ") if x.startswith("n=")), "").split(",") if y}
                for l in lines if l.startswith("B ")]
        walked = [b for b, p in zip(blocks, pres) if p & new]
        pr = C.prefs(walked, colmap, new, C.MODE)
        if PREF_LOAD:
            load_prefs(walked, colmap, pr)
    else:
        pr = C.prefs(blocks, colmap, new, C.MODE)
    ptr = {C.hx(l.split(" ")[1]): l.split(" ")[2] for l in lines if l.startswith("R ")}
    ints = {n for n in st if n in recs and any(x[0] == "g" and x[1] == n and x[2] & 0xf000 in C.NIB
                                               for b in blocks for t in b["it"] for x in t["d"] + t["s"])}
    lastdef = {}
    for b in blocks:
        for t in b["it"]:
            for x in t["d"]:
                if x[0] == "g":
                    lastdef[x[1]] = t["op"]
    return dict(blocks=blocks, recs=recs, lo=lo, nb=nb, av=av, st=st, pr=pr, ptr=ptr, new=new, ints=ints,
                lastdef=lastdef)


def simulate(d, traced_deford=False, one_round=False, cls=0, chain=False):
    global ORDER, NAME
    C.set_class(cls)
    if cls == 6:
        ORDER, NAME = list(range(84, 92)), {84 + i: "xmm%d" % i for i in range(8)}
    else:
        ORDER, NAME = [1, 2, 3, 7, 8, 4, 6], {1: "eax", 2: "ecx", 3: "edx", 4: "ebx", 6: "ebp", 7: "esi", 8: "edi"}
    dumps = d.get("sdumps") or []
    el = d.get("c2", {}).get("ops", {}).get("enterload", 0x295)
    first = next((q["npass"] for q in d["pops"] if q.get("cls", 0) == cls), None)
    if first is None:
        return None
    last = max(q["npass"] for q in d["pops"] if q.get("cls", 0) == cls)
    rounds = [g for g in dumps if first <= g["npass"] <= last]
    if not rounds:
        return None
    state = {}          # record pointer -> web
    colour = {}         # record pointer -> register
    gone = Seq()        # record pointers spilled / retired, in that order
    lst = []            # record pointers, the sorted list
    pops, stop = [], None
    flagged = set()     # tuples InsertSplitPoints already cut (+0x1c & 1)
    cut_by = {}         # this round's cut tuples -> the web being coloured when they were cut
    folded = {}         # webs BetterToDefer folded: num -> (lea tuple, address leaf, component leaf)
    # split pieces -> their parent's record pointer, from the trace's `piece` decisions (traced rounds)
    tpieces = defaultdict(list)          # record pointer -> [(npass, after_pop, parent pointer)]: pointers are reused
    for x in d.get("decisions") or []:
        if x["t"] == "piece" and x.get("parent"):
            tpieces[x["gr"]].append((x["npass"], x.get("after_pop", 0), x["parent"]))

    def tparent_of(p, npass):
        c = [e for e in tpieces.get(p, ()) if e[0] < npass] or [e for e in tpieces.get(p, ()) if e[0] == npass]
        return max(c)[2] if c else None
    speed = next((q["x"].get("speed", 1) for q in d["pops"] if q.get("x")), 1)
    # CmdSetConstraints (OrderGlobregs) clears ebp from every int web's avail when the "ebp allocatable" flag (15.00
    # 51255a54) is 0; the export does not carry the flag (regalloc.md 3.6.12 round 12).  EBP_ORACLE=1 reads it from
    # c2's own insert avail sets: a measurement of what the missing input is worth, not a model
    noebp = {6} if EBP_ORACLE and cls == 0 and not any(
        6 in q["avail"] for q in d.get("inserts", []) if q.get("avail") and max(q["avail"]) <= 8) else set()
    if DALIGN and cls == 0 and not noebp:
        # CmdAdjustIntRegAvail / CmdSetDoubleAlignFlags: ebp is not allocatable when the function is double aligned
        # or has no FPO bit (must-align); the decision from tools/dalign.py (regalloc.md 3.6.12 round 13)
        import dalign
        da = dalign.for_snapshot(d, d.get("_path"))
        if da is not None and not da["ebp"]:
            noebp = {6}
    # Spillcosts' costs at /O1 (colorin.set_speed, COLOR_O1_COST; regalloc.md 3.6.12 round 15): the ebp flag is 0
    # in an ebp frame
    C.set_speed(speed, 0 if noebp else 1)
    if chain:
        ch = Chain(d, rounds[0]["lines"], rounds[0].get("npass", 0))
        if ISP_K and noebp:
            ch.regs = (ch.regs - noebp) or ch.regs          # the split walks' register set: no ebp either
        rounds = [rounds[0]]
    for ri, rd in enumerate(rounds):
        substd = ch.subst if chain else {}                 # CmdSubstDef this round: num -> (def, use, src tokens)
        if ISP_ROUND_RESET:
            cut_by = {}                                    # a traced round's points: only its own cuts
        lines = rd["lines"]
        ptr0 = {C.hx(l.split(" ")[1]): l.split(" ")[2] for l in lines if l.startswith("R ")}
        newset = next(({C.hx(x) for x in l.split(" ")[2].split(",") if x} for l in lines
                       if l.startswith("N %d" % cls) and len(l.split(" ")) > 2), set())
        if ri == 0:
            newset |= set(ptr0)
        if PTR_REUSE and ri > 0:
            # a new web in a record a retired web left (c2 reuses the GLOBREG memory): none of the old web's colour
            # or retirement carries over
            for m in newset:
                q = ptr0.get(m)
                if q is not None:
                    colour.pop(q, None)
                    gone.pop(q, None)
        colmap = {n: colour[p] for n, p in ptr0.items() if p in colour}
        gone0 = set(gone)                                  # gone minus gone0: spilled / folded in this round
        R = round_inputs(lines, el, colmap, newset, ri == 0)
        dil = C.deford_il(d["il"], lines, R["recs"], el) if d.get("il") and not os.environ.get("NO_DEFORD_IL") else {}
        num_of = {p: n for n, p in R["ptr"].items()}
        # webs no longer in the IL (split parents, spilled) leave the list
        lst = [p for p in lst if p in num_of and num_of[p] not in newset]
        # PREFs of this pass: use side for every uncoloured web, def side for the new ones
        for n, c in R["pr"].items():
            p = R["ptr"].get(n)
            if p in state and p not in colour and n not in newset and PREF_AGAIN:
                state[p]["prefs"].update(c)
        # Spillcosts runs over every web each round: queued webs get this round's benefit (and nEnter / blocks);
        # the list keeps its order
        for n, p in R["ptr"].items():
            if p in state and p not in colour and n not in newset and n in R["st"]:
                for k in RECOMPUTE:
                    state[p][k] = R["st"][n][k]
                state[p]["single"] = len(R["st"][n]["blks"]) == 1
        # new webs
        fresh, spilled_now = [], []
        for n in sorted(newset & R["ints"]):
            p = R["ptr"].get(n)
            g = dict(R["st"][n])
            par = (ch.parent.get(p) if chain else tparent_of(p, rd["npass"])) if PIECE_DEFORD and ri > 0 else None
            imm = R["recs"][n][0] == 13
            g.update(num=n, imm=imm, single=len(g["blks"]) == 1, deferred=False,
                     defOrd=0 if imm and PIECE_DEFORD else state[par]["defOrd"] if par in state
                     else dil.get(n) or g["defOrd"] or 0,
                     prefs=Counter(R["pr"].get(n, {})),
                     avail=set(R["av"].get(n, C.INT)) - {colmap[m] for m in R["nb"].get(n, ()) if m in colmap} - noebp)
            state[p] = g
            if g["nrefs"] < 2 and (g["ben"] <= 0 or R["lastdef"].get(n) not in (None, el)):
                gone.add(p)                                   # SpillObvious (Spill: CmdUpdateCost as well)
                spilled_now.append(n)
                continue
            if SUBST and g["nrefs"] == 2:
                sd = subst_def(lines, "%x" % n, speed)
                if sd:                                        # CmdSubstDef: the load folds into its use, retired
                    gone.add(p)
                    substd[n] = sd
                    continue
            fresh.append(p)
        if traced_deford:
            for q in d.get("inserts", []):
                if q.get("npass") == rd["npass"] and q.get("x") and R["ptr"].get(q.get("num")) in state:
                    state[R["ptr"][q["num"]]]["defOrd"] = q["x"]["defOrd"]
        for n in spilled_now:
            for m, dv in spill_bencost(R["blocks"], R["recs"], n).items():
                q = R["ptr"].get(m)
                if q in state:
                    state[q]["ben"] += dv
        for p in fresh:                                       # InsertInList, ascending number
            g = state[p]
            key = (g["prio"], g["defOrd"] & 0xffffffff)
            i = 0
            while i < len(lst) and (DEFER_PRIO or not state[lst[i]]["deferred"]) and \
                    (state[lst[i]]["prio"], state[lst[i]]["defOrd"] & 0xffffffff) > key:
                i += 1
            lst.insert(i, p)
        for p in state:
            if p in num_of:
                state[p]["num"] = num_of[p]
        blocks = R["blocks"]
        la = live_after(blocks, R["lo"])
        sblocks, srecs = SP.parse(lines) if ISP and cls == 0 else (None, None)
        bytewebs = {C.hx(l.split(" ")[1]) for l in lines if l.startswith("R ") and len(l.split(" ")) > 13
                    and C.hx(l.split(" ")[4]) >> 8 & 0x80 and (l.split(" ")[13] != "13" or not BW_NOIMM)}
        bsites, marked = (byte_sites(blocks, R["lo"], bytewebs) if cls == 0 else []), set()
        foldable = fold_candidates(lines, d.get("il") if not speed and O1_FOLD else None) if FOLD and cls == 0 else {}
        col0 = set(colour)                                 # coloured before this round (COLOR_FOLD_UNCOL)
        # Color's P (14.00 [esp+0x18], ColMakeSplitPoint's minus set): the numbers ChoosePhysReg coloured in the
        # earlier rounds of this class (this round's are coloured at the stop anyway)
        popped0 = {"%x" % m for m, r in pops if r in NAME.values()}
        cinfo = {}                                         # cut tuple -> splitsim.cut_extra (pick, immediates)
        stop = None
        while lst:
            p = lst.pop(0)
            g = state[p]
            n = g["num"]
            # Color 10b0d350..10b0d376: a benefit of 0 is coloured only under _Speed (COLOR_O1_BEN0=0: at /O1 too)
            if g["ben"] < 0 or g["ben"] == 0 and not (g["single"] and not g["imm"] and g["nrefs"] > 2 and (speed or not O1_BEN0)):
                cand = [(c, r) for r, c in g["prefs"].items() if r in g["avail"] and c > 0]
                # RestrictToReg 10b1b430: CmdLoadCost + benefit > 0 (colorin.load_cost: the /O1 costs too)
                if not g["airlock"] and C.load_cost(R["recs"].get(n, (13 if g["imm"] else 0, None))) + g["ben"] > 0 and cand:
                    best = max(cand, key=lambda e: e[0])[1]
                    g["avail"], g["ben"] = {best}, 1
                    lst.insert(0, p)
                    pops.append((n, "spill/defer"))
                    continue
                if not g["deferred"] and lst:
                    g["deferred"] = True
                    pops.append((n, "spill/defer"))
                    if g["imm"]:
                        i = len(lst)
                    else:
                        i = next((j for j, m in enumerate(lst) if state[m]["deferred"]), len(lst))
                        while i < len(lst) and not state[lst[i]]["imm"] and state[lst[i]]["ben"] < g["ben"]:
                            i += 1
                    if DEFER_PRIO:
                        # InsertByBenefit 10b11a24 / 10b11a63: the web takes the priority of the entry it goes
                        # before (the last one when appended)
                        g["prio"] = state[lst[min(i, len(lst) - 1)]]["prio"]
                    lst.insert(i, p)
                    continue
                if not g["airlock"] and (g["single"] or g["nenter"] == 0):
                    gone.add(p)
                    pops.append((n, "spill/defer"))
                    for m, dv in spill_bencost(blocks, R["recs"], n).items():
                        q = R["ptr"].get(m)
                        if q in state:
                            state[q]["ben"] += dv
                    continue
                pops.append((n, "spill/defer"))
                stop = "cut"
                # SpillOrDefer's cut (3.6.2 item 4): g, then every later entry with benefit <= 0, deferred, the same
                # immediate-ness and (airlock, or several blocks with nEnter > 0)
                cutset = [p] + [q for q in lst if state[q]["ben"] <= 0 and state[q]["deferred"]
                                and state[q]["imm"] == g["imm"]
                                and (state[q]["airlock"] or not state[q]["single"] and state[q]["nenter"] > 0)]
                split = {state[q]["num"]: ("forceair" if state[q]["airlock"] else "force1") for q in cutset}
                gone_now = []
                break
            if FOLD and n in foldable and not g["imm"] and not (FOLD_UNCOL and fold_comp_coloured(foldable[n], colour, state, col0)):
                pops.append((n, None))                       # BetterToDefer folds it: no register, retired
                gone.add(p)
                folded[n] = foldable[n]
                continue
            if not g["avail"]:
                pops.append((n, "split"))
                stop = "uncolourable"
                split = {n: "one"}
                break
            cur = {state[q]["num"]: colour[q] for q in colour if q in num_of}
            for site in bsites:
                if n not in site["live"]:
                    continue
                bw = {m for m in site["bw"] if m != n and m not in cur}
                if not site["tmp"] and not bw:
                    continue
                occ = len({cur[m] for m in site["live"] if m in cur} & BYTE) + site["tmp"] + len(bw)
                if BYTE_CODE:
                    # the count (10b13d90..10b14356): byte registers of coloured webs live across the instruction
                    # (live after, not defined there) plus max(defs, uses at their last use) that need one
                    acr = {cur[m] for m in site["after"] - site["dsts"] if m in cur} & BYTE
                    nd = len({cur[m] for m in site["dsts"] if m in cur} & BYTE) + site["tmpd"] + \
                        len({m for m in site["bwd"] if m != n and m not in cur})
                    nu = len({cur[m] for m in site["dying"] - site["after"] if m in cur} & BYTE) + site["tmps"] + \
                        len({m for m in bw if m not in site["bwd"]})
                    occ = len(acr) + max(nd, nu)
                    # InsertSplitPoints 10b14774..10b148f3 [C]: an instruction already flagged (+0x1c & 2) restricts
                    # g to _UnByteAbleRegs if it can; a count of exactly K-1 restricts g (not flagged when g could
                    # take one); a count above K-1 goes to CmdProcessBytePressure (the other webs) and flags it, g kept
                    if site["t"] in marked or occ == len(BYTE) - 1:
                        if g["avail"] & UNBYTE:
                            g["avail"] &= UNBYTE
                        else:
                            marked.add(site["t"])
                    elif occ > len(BYTE) - 1:
                        marked.add(site["t"])
                    continue
                if site["t"] in marked or (occ >= len(BYTE) - 1 if site["tmp"] or not BW_EQ else occ == len(BYTE) - 1):
                    marked.add(site["t"])
                    if g["avail"] & UNBYTE:
                        g["avail"] &= UNBYTE
            nbrs = [R["ptr"][m] for m in R["nb"].get(n, ()) if m in R["ints"] and R["ptr"].get(m) in state
                    and R["ptr"][m] not in colour and R["ptr"][m] not in gone and R["ptr"][m] in num_of]
            wt = Counter()
            for q in nbrs:
                h = state[q]
                if h["ben"] > 0:
                    for r, c in h["prefs"].items():
                        if r in h["avail"]:
                            wt[r] += c
                    if len(h["avail"]) == 1:
                        wt[next(iter(h["avail"]))] += h["ben"] * 100
            for r, c in g["prefs"].items():
                wt[r] -= c
            best = None
            for r in ORDER:
                if r in g["avail"] and (best is None or wt[r] < wt[best]):
                    best = r
            colour[p] = best
            pops.append((n, NAME[best]))
            pp = partners(blocks, n, la)
            for m in pp:
                q = R["ptr"].get(m)
                if q in state and q not in colour:
                    state[q]["prefs"][best] += pp[m] if PARTNER_COUNT else 1
            empty = False
            for q in nbrs:
                state[q]["avail"].discard(best)
                if not state[q]["avail"]:
                    empty = True
            press, cut, cmap, dead = False, set(), {}, set()
            if sblocks is not None and "%x" % n in srecs:
                # InsertSplitPoints (regalloc.md 3.6.5 item 1, splitsim.pressure_walk): where the count reaches K,
                # the uncoloured webs live across the instruction are split; a non-empty set starts a split round
                cmap = {"%x" % state[q]["num"]: colour[q] for q in colour if q in num_of and colour[q] and q != p}
                prio = {"%x" % state[q]["num"]: state[q]["prio"] for q in state if q in num_of}
                # K = _MaxPhysRegs[0] (CmdGetNumIntRegs counts the allocatable registers; CmdSetDoubleAlignFlags
                # and /O1's InitialSplitPoints ebp frame take one off): 6 without ebp (COLOR_ISP_K=0: always 7)
                kregs = SP.REGS - noebp if ISP_K else SP.REGS
                cut = SP.pressure_walk(sblocks, srecs, "%x" % n, cmap, len(kregs), kregs, flagged, cinfo, prio)
                flagged |= cut
                for t in cut:
                    cut_by[t] = "%x" % n
                cmap["%x" % n] = best
                dead = {"%x" % state[q]["num"] for q in gone if q in state} if ISP_DEAD else set()
                if ISP_SPILLED:
                    # Spill (10b17220) clears the web from B+0x50 / +0x48 / +0x4c of its blocks, so InsertSplitPoints'
                    # live set (from B+0x4c) no longer holds a web spilled this round [C]
                    dead |= {"%x" % state[q]["num"] for q in gone if q not in gone0 and q in state and q in num_of
                             and (ISP_SPILLED_FOLD or state[q]["num"] not in folded)}
                press = bool(cut) and isp_set(sblocks, srecs, cut, cmap, dead, cinfo, popped0)
            if empty or press:
                stop = "neighbour left with no register" if empty else "pressure"
                # UpdateAffectedGlobregs: the neighbours left with no register are walked (nbr); InsertSplitPoints'
                # set (isp) gets the points after the cut instructions
                bw8 = {C.hx(l.split(" ")[1]) for l in lines if l.startswith("R ") and len(l.split(" ")) > 13
                       and C.hx(l.split(" ")[4]) >> 8 & 0x80 and l.split(" ")[13] != "13"} if NBR8 else set()
                split = {state[q]["num"]: "nbr8" if state[q]["num"] in bw8 else "nbr"
                         for q in nbrs if not state[q]["avail"]}
                if ISP_ROUND and sblocks is not None:
                    # the points go after every instruction this round's InsertSplitPoints calls cut, for the
                    # webs still uncoloured at the stop (splitsim.pressure_points: all the round's pops)
                    cm = {"%x" % state[q]["num"]: colour[q] for q in colour if q in num_of and colour[q]}
                    ispp = isp_points(sblocks, srecs, set(cut_by) | cut, cm, dead, cinfo, popped0)
                else:
                    ispp = isp_points(sblocks, srecs, cut, cmap, dead, cinfo, popped0) if press else {}
                for m in ispp:
                    split.setdefault(int(m, 16), "isp")
                break
        if chain and stop is not None and not one_round and ri < CHAIN_MAX:
            if CHAIN_DEBUG:
                sys.stderr.write("chain r%d: stop %s after %d pops, split %s\n" % (
                    ri, stop, len(pops), {"%x" % k: v for k, v in sorted(split.items())}))
            ch.npops = len(pops)
            nxt = ch.step(lines, R, state, colour, gone, split, ispp if stop in ("pressure", "neighbour left with no register") else {},
                          rd.get("npass", 0), cut_by, folded)
            cut_by = {}
            if nxt is None:
                break
            rounds.append(nxt)
            continue
        if stop is None or one_round or ri + 1 >= len(rounds):
            break
    return pops, stop, None


def _ranges(txt):
    out = set()
    for x in txt.split():
        a, _, z = x.partition("-")
        out |= set(range(int(a, 16), int(z or a, 16) + 1))
    return out


# 15.00 _Opcode_dope (0x510389f8) & 0x40, read from the binary (14.00 10ce1e60 has the same bit, own numbering)
DOPE40 = _ranges("9 1e 21 23-2e 30-32 34 45-51 54-55 57-59 76-77 8c 9f c1 ca-cb cd-cf d6-da e7-ed f0-f9 fc-fd 10c-10e "
                 "118 11d-11e 129-12d 12f 135-137 139-13a 13c 13e-145 149 14b-152 154-156 158-159 15b 15f-160 162-164 "
                 "166-167 179 17c 17e 18d-18e 192-198 19a-19c 19f-1a4 1ac-1c1 1c3 1c5-1ca 1ce-1d7 1e4-1e5 1e9-1ea 1ef "
                 "1f8-1fb 1fe-201 204 249-276 27d-28e 290 293-2ae 2b1-2b2 2bf-2c6 2ca 2cd-2cf 2d6-2d9 2ee-2f1 2f4-2f8 "
                 "2fa-2fb 2ff-301 34b-34d 376-377 379-37a 37c 37e 380 382 384 386 388 38a 390 398 3a0 3a3-3a5 3a7-3a9 "
                 "3ac 3ae 3b0 3b5-3bc 3be 3c0-3c8 3ca 3cc-3cd 3cf 3d1 3da 3dc 3de 3e0 3e8 3f0 3f2 3f4-400")


def subst_def(lines, h, speed=1):
    """CmdSubstDef (14.00 10c25df0) for web h with two references [C]: its def D is `mov h, mem` (opcode 1, the
    dst leaf's +0x10 set, the first src a SYM (kind 2) or an INDIR (kind 6) leaf), the tuple after D is an
    instruction U with h as a top-level src REG leaf (RegFindInSrcList), CmdCanDirectSubstitute(U, that leaf)
    accepts, the leaf is not U's first src when _Opcode_dope[U] & 0x40, and at /O2 U is not a push (0xd). A
    smaller def than use refuses for an INDIR. -> (D id, U id, D's src tokens) or None"""
    items = [l.split(" ") for l in lines if l[:2] in ("I ", "L ", "P ", "S ", "B ")]
    dpos = [i for i, w in enumerate(items) if w[0] == "I" and "|" in w
            and any(re.match(r"g%s[/=]" % h, x) for x in w[w.index("|") + 1:w.index("|", w.index("|") + 1)
                                                         if w.count("|") > 1 else len(w)])]
    if len(dpos) != 1 or dpos[0] + 1 >= len(items):
        return None
    D, U = items[dpos[0]], items[dpos[0] + 1]
    if D[2] != "1" or U[0] != "I" or D.count("|") < 2 or U.count("|") < 2:
        return None
    b1 = D.index("|")
    b2 = D.index("|", b1 + 1)
    dst = D[b1 + 1]
    if dst.split("/")[2:3] in (["0"], []):
        return None
    src = D[b2 + 1:]
    if not src or not (src[0].startswith("s") or src[0].startswith("m6(")):
        return None
    u1 = U.index("|")
    u2 = U.index("|", u1 + 1)
    us = U[u2 + 1:]
    k = next((i for i, x in enumerate(us) if re.match(r"g%s[/=]" % h, x)), None)
    if k is None:
        return None
    op = int(U[2], 16)
    t = dict(op=op, d=[C.leaf(x) for x in U[u1 + 1:u2] if x], s=[C.leaf(x) for x in us if x])
    if not C.can_direct_substitute(t, t["s"][k]):
        return None
    if k == 0 and op in DOPE40:
        return None
    if speed and op == 0xd:
        return None
    ty = lambda x: int(x.split("/")[1], 16) & 0xfff if x.count("/") >= 1 and ")" not in x else \
        int(x[x.rindex(")") + 1:].split("/")[1], 16) & 0xfff
    if ty(src[0]) < ty(us[k]) and src[0].startswith("m"):
        return None
    return D[1], U[1], src


def fold_comp_coloured(fc, colour, state, col0):
    """the lea's component C got its register in this round (COLOR_FOLD_UNCOL): c2 does not ask BetterToDefer then
    (no `btd` decision: 00b7e840 16, 00ac1dc0 1b on sp40b; 0095aa80 49, 00587270 2d, 00da1fc0 1a on sp40lay, which
    the shape rules already leave out); no fold on sp45 / sp40lay / sp40b has C coloured in the same round (00a445a0 d,
    b: C coloured in an earlier round, folded)"""
    c = C.hx(re.match(r"g([0-9a-f]+)[/=]", fc[2]).group(1))
    return any(state[q]["num"] == c for q in colour if q in state and q not in col0)


def il_addrs(il):
    """tuple id -> [(symbol, base, index, disp)] of the address operands in the snapshot's IL text (`[sym+base+
    idx*s+disp]`)"""
    out = {}
    for ls in (il or {}).get("blocks", {}).values():
        for l in ls:
            w = l.split(" ")
            if len(w) < 2 or w[0] != "I":
                continue
            for a in re.findall(r"\[([^\[\]]*)\]", l):
                terms = a.split("+")
                try:
                    disp = int(terms[-1])
                    terms = terms[:-1]
                except ValueError:
                    disp = 0
                idx = sum(1 for x in terms if "*" in x)
                base = sum(1 for x in terms if "*" not in x and ":" in x)
                sym = sum(1 for x in terms if "*" not in x and ":" not in x)
                out.setdefault(w[1], []).append((sym, base, idx, disp))
            if len(w) > 2 and w[2] == "lea":
                out.setdefault(("lea", w[1]), out.get(w[1], [None])[0])
    return out


def _sb(v):
    return -0x80 <= v <= 0x7f


def fold_def_cost(a):
    """ComputeFoldLegalityAndWorth's /O1 cost of the lea (14.00 10b194c8..): 2 for [C], 3 for [C + d8], 6 with an
    index or a larger displacement; +1 with a symbol (/O2: 1)"""
    sym, base, idx, disp = a
    c = (2 if disp == 0 else 3) if not idx and _sb(disp) else 6
    return c + (1 if sym else 0)


def no_fold_benefit(a, d2):
    """CmdNoFoldBenefit (14.00 10c24900) at /O1: the bytes a use `[W + d2]` grows by when the lea `a` folds into
    it (/O2: 0)"""
    sym, base, idx, disp = a
    if not idx and _sb(disp):
        c = 0 if disp == 0 else 1 if d2 == 0 else 3 if _sb(d2) and not _sb(disp + d2) else 0
    else:
        c = 4 if d2 == 0 else 3 if _sb(d2) else 0
    return c + (1 if sym else 0)


def fold_candidates(lines, il=None):
    """BetterToDefer 10b19de0 (fold mode: DoFoldDef, ColRemoveGlobregFromHashTable): a web popped with benefit > 0
    whose only def is `lea W, [C + d]` (one component, a globreg) and whose every use is as the whole address of a
    memory operand `[W]` is folded into its uses and retired, when C's variable has no other def (ComponentKilled
    never holds).  Fitted on sp45 / sp40lay: the 8 folds and 10 refusals of the 22 webs of that shape (`btd`
    decisions); 4 shapes with a temporary component are not asked.  Round 5 (COLOR_FOLD_LIVE): not when C's leaf in
    the lea is its last use (+0x15 & 0x10): every refusal of this shape on sp40b (3) and sp40lay (af5b40) has it,
    no fold has it (8 of 8 on sp45 / sp40lay, 3 of 3 on sp40b).  -> {web: (lea tuple, the m5 leaf, C's leaf)}"""
    gre = re.compile(r"g([0-9a-f]+)[/=]")
    defs, bad, lea, symdefs = Counter(), set(), {}, Counter()
    uses, ad = {}, None          # web -> [(tuple, srcs)] of the instructions that read it (once each)
    for l in lines:
        if not l.startswith("I "):
            continue
        w = l.split(" ")
        bars = [i for i, x in enumerate(w) if x == "|"]
        if len(bars) < 2:
            continue
        ds, ss = w[bars[0] + 1:bars[1]], w[bars[1] + 1:]
        for x in ds:
            m = gre.match(x)
            if m:
                defs[m.group(1)] += 1
                f = x.split("/")
                if len(f) > 6:
                    symdefs[(f[6], m.group(1))] += 1
                if w[2] == "12" and len(ss) == 2 and ss[0].startswith("m5(") and gre.match(ss[1]):
                    inner = ss[0][3:ss[0].index(")")].split(",")
                    if len(inner) == 2 and inner[1] == "-" and gre.match(inner[0]):
                        lea[m.group(1)] = (w[1], ss[0], ss[1])
        for x in ss:
            m = gre.match(x)
            if m and x.startswith("g"):
                if not uses.get(m.group(1)) or uses[m.group(1)][-1][0] != w[1]:
                    uses.setdefault(m.group(1), []).append((w[1], ss))
        inm = set()
        for x in ds + ss:
            if x.startswith("m"):
                inner = x[x.index("(") + 1:x.index(")")].split(",") if "(" in x else []
                for k, y in enumerate(inner):
                    m = gre.match(y)
                    if m:
                        inm.add(m.group(1))
                        if not (x.startswith("m6(") and k == 0 and len(inner) == 2 and inner[1] == "-"):
                            bad.add(m.group(1))
                continue
            m = gre.match(x)
            if m and x in ss and m.group(1) not in inm:
                bad.add(m.group(1))
    out = {}
    for n, (t, m5, cl) in lea.items():
        if defs[n] != 1 or n in bad:
            continue
        c = gre.match(cl).group(1)
        f = cl.split("/")
        sym = f[6] if len(f) > 6 else None
        others = sum(v for (sy, m), v in symdefs.items() if sy == sym and m != c)
        if sym is None or others or symdefs[(sym, c)] != 1:
            continue
        if FOLD_LIVE and len(f) > 4 and int(f[4], 16) & 0x10:      # C dies at the lea: folding would lengthen it
            continue
        if il is not None:
            # /O1 (COLOR_O1_FOLD) [C]: ComputeFoldLegalityAndWorth's worth test (10b194c8), from BetterToDefer with
            # no extra: the uses' CmdNoFoldBenefit summed <= the lea's cost x its defs (one)
            if ad is None:
                ad = il_addrs(il)
            la = ad.get(("lea", t))                  # None: a lea made after Color's entry, no displacement known
            grow = 0 if la is not None else None
            for tid, ss in uses.get(n, ()) if la is not None else ():
                ua = ad.get(tid)
                if not ua:                            # a use the IL text does not have: no test
                    grow = None
                    break
                ua = [x for x in ua if x[1] == 1 and not x[2]] or ua
                grow += no_fold_benefit(la, ua[0][3])
            if grow is not None and grow > fold_def_cost(la):
                continue
        out[C.hx(n)] = (t, m5, cl)
    return out


def isp_set(blocks, recs, cut, cmap, dead=frozenset(), info=None, popped=frozenset()):
    """InsertSplitPoints' set S: the uncoloured int webs ColMakeSplitPoint puts at a cut instruction
    (splitsim.cut_webs: live across it and not its operands, plus the pick and the immediates); spilled webs
    (`dead`: SpillObvious, Spill) have no references left"""
    wcls = SP.web_classes(blocks)
    cmap = dict(cmap, **{m: 0 for m in dead})
    for b in blocks:
        live = set(b["lo"])
        for w in reversed(b["items"]):
            if w[0] != "I":
                continue
            d, u = SP.defs_uses(w)
            if w[1] in cut and any(m in recs and m not in cmap and not recs[m]["col"] and wcls.get(m, 0) == 0
                                   for m in SP.cut_webs(w, live, d, info, popped)):
                return True
            live = (live - d) | u
    return False


class Seq(dict):
    """a set that keeps the order things were added in"""
    def add(self, x):
        self.setdefault(x, None)


def isp_points(blocks, recs, cut, cmap, dead=frozenset(), info=None, popped=frozenset()):
    """ColMakeSplitPoint after each cut instruction, holding the uncoloured int webs splitsim.cut_webs gives:
    {web: {(bb, tuple)}}"""
    wcls = SP.web_classes(blocks)
    cmap = dict(cmap, **{m: 0 for m in dead})
    out = {}
    for b in blocks:
        live = set(b["lo"])
        for w in reversed(b["items"]):
            if w[0] != "I":
                continue
            d, u = SP.defs_uses(w)
            if w[1] in cut:
                for m in SP.cut_webs(w, live, d, info, popped):
                    if m in recs and m not in cmap and not recs[m]["col"] and wcls.get(m, 0) == 0:
                        out.setdefault(m, set()).add((b["bb"], w[1]))
            live = (live - d) | u
    return out


RUST = os.path.join(os.path.dirname(os.path.abspath(__file__)), "c2rs", "target", "release", "c2scope")


class Chain:
    """--chain: each split round made by the models instead of read from the trace.  At a round's stop the IL of
    that round (the previous step's output; the first is c2's IL at the first Spillcosts) gets the model's state
    as ColProcessSplitGlobregs sees it: colours in the R lines, spilled webs rewritten (Spill: enterloads and
    exitsaves deleted, other references read the home or the constant), ForceNoAirlocks' enterloads deleted,
    B+0x40 (u=) from the colours, and the split points splitsim places for the model's split set (pressure
    points, InsertAdditionalSplits / One, ForceSingleBlockLives, ForceNoAirlocks).  `rasim pieces --step` runs
    the split round (NewLiveRanges .. RewriteSplitGlobregs, record numbers from the free list) and writes the IL
    of the next Spillcosts pass, which the loop goes on with."""

    def __init__(self, d, lines, npass0=0):
        self.build = d.get("c2", {}).get("build", "14.00")
        self.el = "%x" % d.get("c2", {}).get("ops", {}).get("enterload", 0x295)
        nums = sorted(C.hx(l.split(" ")[1]) for l in lines if l.startswith("R "))
        # _FreeGlobs at Color's entry is not in the dump: the unused numbers, pushed in ascending order
        self.free = [k for k in range(1, (nums[-1] if nums else 0) + 1) if k not in set(nums)]
        if CHAIN_FREE == "desc":
            self.free.reverse()
        elif CHAIN_FREE == "none":
            self.free = []
        self.next = (nums[-1] if nums else 0) + 1
        # the export's Color-entry state (`freelist`: _NextGlobregNum and _FreeGlobs from the head, as rasim
        # check --predict reads it), when there is one
        fl = next((x for x in d.get("decisions") or [] if x.get("t") == "freelist"), None)
        if fl and CHAIN_FREE == "asc":
            self.free, self.next = list(reversed(fl["ids"])), fl["next"]
            # records retired / made before the first Spillcosts pass (npass 0) are part of that state too, and
            # (CHAIN_FREE_REPLAY, default on) those of the rounds before the chain's first one: x87 rounds that
            # ran first, whose pieces are already in the starting IL
            upto = npass0 if CHAIN_FREE_REPLAY else 1
            for x in d.get("decisions") or []:
                if x.get("npass", 0) >= upto:
                    continue
                if x.get("t") == "remove":
                    self.free.append(x["num"])
                elif x.get("t") == "new":
                    if x.get("num") in self.free:
                        self.free.remove(x["num"])
                    elif CHAIN_FREE_REPLAY and x.get("num", 0) >= self.next:
                        self.next = x["num"] + 1
        self.nblocks = sum(1 for l in lines if l.startswith("B "))
        av = set()
        for l in lines:
            if l.startswith("R "):
                av |= {C.hx(x) for x in next((w[2:] for w in l.split(" ") if w.startswith("a=")), "").split(",") if x}
        self.regs = (av & SP.REGS) or set(SP.REGS)
        self.ptrs = 0x7f000000
        self.parent = {}            # piece record pointer -> its parent's
        self.rc = 0                 # TryToRecalc copies made
        self.syn = 0
        self.spilled = set()
        self.subst = {}         # CmdSubstDef in the current round: num -> (def tuple, use tuple, src tokens)

    def spill_rewrite(self, lines, spilled, imm):
        """Spill: the web's enterloads / exitsaves go, its other references read memory (an immediate's the
        constant); the record is retired"""
        sp = {"%x" % n for n in spilled}
        out = []
        ex = "%x" % (int(self.el, 16) + 1)
        for l in lines:
            w = l.split(" ")
            if w[0] == "R" and w[1] in sp:
                continue
            if w[0] == "I":
                gl = [x[1:].split("/")[0].split("=")[0] for x in w if x.startswith("g")]
                if w[2] in (self.el, ex) and any(x in sp for x in gl):
                    continue
                inner = any(re.search(r"[(,]g%s[/=]" % n, x) for x in w if x.startswith("m") for n in sp)
                if (any(x in sp for x in gl) or inner) and SPILL_FORMS:
                    out.extend(self.spill_forms(w, sp, imm, out))
                    continue
                if any(x in sp for x in gl):
                    nw = []
                    for x in w:
                        n = x[1:].split("/")[0].split("=")[0] if x.startswith("g") else None
                        if n in sp:
                            ty = x.split("/")[1] if "/" in x else "1004"
                            nw.append(".7" if int(n, 16) in imm else "s0/%s" % ty)
                        else:
                            nw.append(x)
                    l = " ".join(nw)
            if w[0] == "B":
                nw = []
                for x in w:
                    k, eq, v = x.partition("=")
                    if eq and k in ("i", "o", "n"):
                        x = k + "=" + ",".join(y for y in v.split(",") if y and y not in sp)
                    nw.append(x)
                l = " ".join(nw)
            out.append(l)
        return out

    def spill_forms(self, w, sp, imm, out):
        """One instruction's references to spilled webs, as c2 rewrites them (sp45 / sp40lay dumps before and after
        a spill): an immediate's become the constant; a variable's reference reads its frame slot (`s0`) when the
        instruction has no other memory operand, else it goes through a scratch register: a reload `mov r?, s0`
        before it (an address component, a push (op 0xd), a second memory operand) or, for a def, a store
        `mov s0, r?` after it.  Returns the instruction line(s)."""
        bars = [i for i, x in enumerate(w) if x == "|"]
        if len(bars) < 2:
            return [" ".join(w)]
        head, ds, ss = w[:bars[0]], w[bars[0] + 1:bars[1]], w[bars[1] + 1:]
        gnum = lambda x: x[1:].split("/")[0].split("=")[0] if x.startswith("g") else None
        before, after = [], []

        def tup():
            self.syn += 1
            return "%x" % (0xfa000000 + self.syn)
        # address components: inside an m(..) leaf, and the address-operand leaves listed after it
        addr = set()
        for side in (ds, ss):
            for i, x in enumerate(side):
                if not x.startswith("m"):
                    continue
                for n in sp:
                    if re.search(r"[(,]g%s[/=]" % n, x) and int(n, 16) not in imm:
                        addr.add(n)
        reg = {}
        for n in sorted(addr):
            reg[n] = "r?/1004"
            before.append("I %s 1 13 1 0 | r?/1004 | s0/1004" % tup())

        def inner(x):
            for n in sp:
                if int(n, 16) in imm:
                    x = re.sub(r"(?<=[(,])g%s[/=][^,)]*" % n, ".7", x)
                elif n in reg:
                    x = re.sub(r"(?<=[(,])g%s[/=][^,)]*" % n, "r?/1004", x)
            return x
        mem = sum(1 for x in ds + ss if x[:1] in ("m", "s"))
        inmem = set()
        op = head[2]

        def leafs(side, isdst):
            nonlocal mem
            res = []
            seen_m = False
            for x in side:
                if x.startswith("m"):
                    seen_m = True
                    res.append(inner(x))
                    continue
                n = gnum(x)
                if n not in sp:
                    res.append(x)
                    continue
                ty = x.split("/")[1] if "/" in x else "1004"
                if int(n, 16) in imm:
                    res.append(".7")
                elif n in reg and seen_m:
                    res.append(reg[n])
                elif n in inmem:
                    res.append("s0/%s" % ty)
                elif mem == 0 and not (op == "d" and not isdst):
                    mem += 1
                    inmem.add(n)
                    res.append("s0/%s" % ty)
                elif isdst:
                    res.append("r?/%s" % ty)
                    after.append("I %s 1 13 1 0 | s0/%s | r?/%s" % (tup(), ty, ty))
                else:
                    res.append("r?/%s" % ty)
                    before.append("I %s 1 13 1 0 | r?/%s | s0/%s" % (tup(), ty, ty))
            return res
        nd = leafs(ds, True)
        ns = leafs(ss, False)
        return before + [" ".join(head + ["|"] + nd + ["|"] + ns)] + after

    def imm_rewrite(self, lines, cut_by, col, imm):
        """InsertSplitPoints at a cut instruction (14.00 10b14390..10b14560): every src that is an uncoloured
        immediate's web of the class, other than the web being coloured, is replaced by the constant (TupReplaceSrc),
        and the instruction gets +0x1c |= 1"""
        out = []
        for l in lines:
            w = l.split(" ")
            if w[0] == "I" and w[1] in cut_by:
                bars = [i for i, x in enumerate(w) if x == "|"]
                if len(bars) >= 2:
                    for i in range(bars[1] + 1, len(w)):
                        x = w[i]
                        if x.startswith("g"):
                            n = x[1:].split("/")[0].split("=")[0]
                            ty = int(x.split("/")[1], 16) if "/" in x else 0
                            if C.hx(n) in imm and C.hx(n) not in col and n != cut_by[w[1]] and ty >> 12 in SP.INTCLS:
                                w[i] = ".7"
                w[5] = "%x" % (C.hx(w[5]) | 1)
                l = " ".join(w)
            out.append(l)
        return out

    def subst_rewrite(self, lines, sub):
        """CmdSubstDef: TupReplaceSrcMemOpt puts the def's memory operand in place of the use's leaf (with the use's
        type), TupRemove deletes the def"""
        dead = {v[0] for v in sub.values()}
        use = {v[1]: (n, v[2]) for n, v in sub.items()}
        out = []
        for l in lines:
            w = l.split(" ")
            if w[0] == "I" and w[1] in dead:
                continue
            if w[0] == "I" and w[1] in use:
                n, src = use[w[1]]
                b2 = [i for i, x in enumerate(w) if x == "|"][1]
                for i in range(b2 + 1, len(w)):
                    if re.match(r"g%x[/=]" % n, w[i]):
                        ty = w[i].split("/")[1]
                        m = src[0]
                        if ")" in m:
                            head, tail = m[:m.rindex(")") + 1], m[m.rindex(")") + 1:].split("/")
                            m = head + "/".join([tail[0], ty] + tail[2:])
                        else:
                            f = m.split("/")
                            m = "/".join([f[0], ty] + f[2:])
                        w[i:i + 1] = [m] + src[1:]
                        break
                l = " ".join(w)
            out.append(l)
        return out

    def fold_rewrite(self, lines, fold):
        """DoFoldDef: the lea goes, and each use `[W]` becomes the lea's address `[C + d]`"""
        out = []
        dead = {v[0] for v in fold.values()}
        for l in lines:
            w = l.split(" ")
            if w[0] == "I" and w[1] in dead:
                continue
            if w[0] == "I":
                for n, (t, m5, cl) in fold.items():
                    h = "%x" % n
                    for i, x in enumerate(w):
                        if x.startswith("m6(g%s/" % h) or x.startswith("m6(g%s=" % h):
                            w[i] = m5[:m5.index(")") + 1] + x[x.index(")") + 1:]
                        elif re.match(r"g%s[/=]" % h, x):
                            w[i] = cl
                l = " ".join(w)
            out.append(l)
        return out

    def recalc(self, L, webs):
        """TryToRecalc 10b1a180 (UpdateAffectedGlobregs, a split web that is not folded): a web whose only def is
        `lea W, [..]` whose source webs have at most one def each gets a copy of that def before its first use after
        each of its split points in a block, in place of the reload there (fitted on the sp45 / sp40lay / sp40b
        traces: 18 of 23 such webs copied, 3 of 3 with a redefined source not; 16 of 24 copies sit there, the
        other 8 are elsewhere and not modelled)"""
        def regdefs(bars):                             # the webs a register dst leaf defines (not a store's address)
            return [x[1:].split("/")[0] for x in bars[1].split(" ") if x.startswith("g")] if len(bars) > 1 else []
        defs, ndef, bdef, col, bb = {}, Counter(), {}, {}, None
        for l in L:
            if l.startswith("R "):
                col[l.split(" ")[1]] = l.split(" ")[5]
            elif l.startswith("B "):
                bb = l.split(" ")[2]
            if l.startswith("I "):
                bdef[l.split(" ")[1]] = bb
                bars = l.split(" | ")
                for m in regdefs(bars):
                    ndef[m] += 1
                    defs[m] = l
        order = [l.split(" ")[2] for l in L if l.startswith("B ")]
        rng = {l.split(" ")[1]: (l.split(" ")[7], l.split(" ")[8]) for l in L if l.startswith("R ")}
        stores, bb2 = {}, None
        for l in L:
            if l.startswith("B "):
                bb2 = l.split(" ")[2]
            elif l.startswith("I ") and l.count(" | ") >= 1 and re.search(r"(^| )m\d\(", l.split(" | ")[1]):
                stores[bb2] = True

        def span(m):
            f0, l0 = rng.get(m, ("0", "0"))
            if f0 in order and l0 in order:
                return order[order.index(f0):order.index(l0) + 1]
            return order
        cand = {}
        for m in webs:
            l = defs.get(m)
            if ndef[m] != 1 or l is None or l.count(" | ") < 2:
                continue
            op, src = l.split(" ")[2], l.split(" | ", 2)[2]
            # CanRecalc 10b1b1b0: no src REG leaf with its last-use flag (+0x15 & 0x10); Spillcosts' fl5 8
            # (10b1107d): no non-globreg register in the def (UsesNonGlobregRegs: r? scratch or a physical register)
            if RECALC_CAN and (re.search(r"(^| |\(|,)(r\?|r\d)", src)
                               or any(int(f15, 16) & 0x10 for f15 in
                                      re.findall(r"(?:^| )g[0-9a-f]+/[0-9a-f]+/[0-9a-f]+/[0-9a-f]+/([0-9a-f]+)", src))):
                continue
            if op == "1" and RECALC_MOV and re.match(r"m[56]\(g", src):
                # a load `mov W, [src..]`: TryToRecalc bails when a store in the web's range may hit that memory
                # (ItfPartialInterf, 10b1a894 -> 10b1ab15); modelled as any memory dst in the range blocks (traces:
                # copied 3 of 3 with no store there, refused 20 of 21 with one)
                if any(stores.get(b2) for b2 in span(m)):
                    continue
            elif op != "12":
                continue
            srcs = set(SP.WEB_RE.findall(l.split(" | ", 2)[2])) - {m}
            # the sources hold a callee-saved register by now (RECALC_ANYREG=1: any colour, or none): eax / edx /
            # uncoloured sources are refused on the traces (0064b6b0, 008535d0, 00b78880), ebx / ebp / esi / edi taken
            if RECALC_CODE:
                # TryToRecalc's first loop (10b1a1d8..10b1a2ab): an immediate source is skipped; more than one
                # uncoloured source (GLOBREG+0x10 = 0) bails; the register a coloured source holds is not looked at
                ok = all(ndef[x] <= 1 for x in srcs) and sum(1 for x in srcs if col.get(x, "0") == "0") <= 1
            else:
                ok = all(ndef[x] <= 1 and (RECALC_ANYREG or col.get(x) in ("4", "6", "7", "8")) for x in srcs)
            if ok:
                cand[m] = (l, srcs, bdef[l.split(" ")[1]])
        if not cand:
            return L
        # clean[m][bb]: the value reaches the block's entry from its def on every path without a split point of m
        # (it is still in its register there); a use reached otherwise gets the copy too, at the first use in that
        # block (006433a0 web 15: split points in e8982c / e89b6c, the copy in e8b668; RECALC_FLOW=0: only uses
        # after a split point in the same block)
        blocks = SP.parse(L)[0]
        clean = {}
        for m, (dl, srcs, dbb) in cand.items():
            exits = {}
            for b in blocks:
                st = None                                 # None: no def or split point of m in the block
                for w in b["items"]:
                    if w[0] == "S" and len(w) > 3 and m in w[3].split(","):
                        st = False
                    elif w[0] == "I" and m in regdefs(" ".join(w).split(" | ")):
                        st = True
                exits[b["bb"]] = st
            cin = {b["bb"]: b["bb"] != blocks[0]["bb"] for b in blocks}
            for _ in range(len(blocks) + 2):
                ch = False
                for b in blocks:
                    v = bool(b["pred"]) and all((exits.get(q) if exits.get(q) is not None else cin.get(q, False))
                                                for q in b["pred"])
                    if v != cin[b["bb"]]:
                        cin[b["bb"]], ch = v, True
                if not ch:
                    break
            clean[m] = cin
        out, pend, bb, li, dead = [], set(), None, set(), set()
        for l in L:
            w = l.split(" ")
            if w[0] == "B":
                bb = w[2]
                li = set(next((x[2:] for x in w if x.startswith("i=")), "").split(","))
                pend = {m for m in cand if RECALC_FLOW and m in li and not clean[m].get(bb, True)}
            elif w[0] == "S" and len(w) > 3:
                pend |= set(w[3].split(",")) & set(cand)
            elif w[0] == "I" and pend:
                for m in sorted(pend):
                    if re.search(r"(^| |\()g%s[/=]" % m, l):
                        bars = l.split(" | ")
                        dl, srcs, dbb = cand[m]
                        # the sources must be live at the use (live into its block, or the def's own block): 00af5b40
                        live = RECALC_ANYLIVE or bb == dbb or srcs <= li
                        if m not in regdefs(bars) and not live and RECALC_CODE:
                            dead.add(m)                   # 10b1a5e1..10b1a715: a source not live in -> no copies
                        if m not in regdefs(bars) and live:
                            self.rc += 1
                            c = dl.split(" ")
                            c[1] = "%x" % (0xfd000000 + self.rc)
                            out.append(" ".join(c))
                        pend.discard(m)
            out.append(l)
        if RECALC_MOV:
            # a load's copies: a store or a call between its def and its last copy (layout order) may write the
            # memory it reads (ItfPartialInterf, 10b1a894 -> 10b1ab15 bails the whole call; 00da5660 web 7)
            for m, (dl, srcs, dbb) in cand.items():
                if dl.split(" ")[2] != "1":
                    continue
                on, hit, last = False, False, None
                for i, l in enumerate(out):
                    if l == dl:
                        on = True
                    elif on and l.startswith("I fd") and m in regdefs(l.split(" | ")):
                        last = i
                for i, l in enumerate(out):
                    if l == dl:
                        on = True
                        continue
                    if last is None or i >= last:
                        break
                    if on and l.startswith("I ") and (l.split(" ")[2] == "e" or (l.count(" | ") >= 1 and re.search(
                            r"(^| )m\d\(", l.split(" | ")[1]))):
                        hit = True
                        break
                if hit:
                    dead.add(m)
        if dead:
            out = [l for l in out if not (l.startswith("I fd") and set(regdefs(l.split(" | "))) & dead)]
        if RECALC_FL5:
            # TryToRecalc sets fl5 |= 0x10 on a web it made copies for (10b1a180); FlagSplitAppears then makes no
            # exitsave for its defs (10b129a0: f10 and not fl5 0x10), as the copies stand for the reloads (00cbea20
            # eb0380, web 68 / 1602 in c2's npass-3 split dump) [C]
            got = {m for l in out if l.startswith("I fd") for m in regdefs(l.split(" | "))}
            out = [(lambda w: " ".join(w[:4] + ["%x" % (C.hx(w[4]) | 0x1000)] + w[5:]))(l.split(" "))
                   if l.startswith("R ") and l.split(" ")[1] in got else l for l in out]
        return out

    def step(self, lines, R, state, colour, gone, split, ispp, npass, cut_by=None, folded=None):
        num_of = {p: n for n, p in R["ptr"].items()}
        col = {num_of[p]: c for p, c in colour.items() if p in num_of and c}
        # by record: a number a retired web freed comes back on a new web, which can be retired in its turn
        sp = [p for p in gone if p in num_of and (p not in self.spilled if CHAIN_SPILLED_PTR else num_of[p] not in self.spilled)]
        spilled = [num_of[p] for p in sp]
        imm = {n for n in spilled if R["recs"].get(n, (0,))[0] == 13}
        for n in spilled:                                # ColRemoveGlobregFromHashTable: pushed as they go
            self.free.append(n)
        self.spilled |= set(sp) if CHAIN_SPILLED_PTR else set(spilled)
        fold = {n: v for n, v in (folded or {}).items() if n in spilled}
        L = self.fold_rewrite(lines, fold) if fold else list(lines)
        sub = {n: v for n, v in self.subst.items() if n in spilled}
        self.subst = {}
        if sub:
            L = self.subst_rewrite(L, sub)            # then spill_rewrite drops their records and live bits
        spilled_mem = [n for n in spilled if n not in fold]
        L = self.spill_rewrite(L, spilled_mem, imm) if spilled_mem else L
        imms = {n for n, r in R["recs"].items() if r[0] == 13}
        if cut_by and CHAIN_IMM:
            L = self.imm_rewrite(L, cut_by, col, imms)
        # an immediate left with no register (the nbr / one sets) reads its constant at every byte use (operand type
        # x001): 282 of 282 such uses in the sp45 / sp40lay dumps at the split, none kept; its other uses stay
        nore = {"%x" % n for n, c in split.items() if c in ("nbr", "nbr8", "one") and n in imms and n not in col}
        if nore and CHAIN_IMM:
            out = []
            for l in L:
                w = l.split(" ")
                if w[0] == "I" and any(x.startswith("g") for x in w):
                    bars = [i for i, x in enumerate(w) if x == "|"]
                    for i in range(bars[1] + 1, len(w)) if len(bars) >= 2 else ():
                        x = w[i]
                        if x.startswith("g") and x[1:].split("/")[0].split("=")[0] in nore and "/" in x \
                                and int(x.split("/")[1], 16) & 0xfff == 1:
                            w[i] = ".7"
                    l = " ".join(w)
                out.append(l)
            L = out
        before = SP.parse(L)[0]
        # ForceNoAirlocks deletes the web's airlock enterloads
        air = {"%x" % n for n, c in split.items() if c == "forceair"}
        if air:
            L = [l for l in L if not (l.startswith("I ") and l.split(" ")[2] == self.el
                                      and any(SP.airlock_of(l.split(" "), a) for a in air))]
        # GLOBREG +0x28 / +0x2c (first / last range block; 0 in a record Spillcosts has not seen yet): the first and
        # the last block in layout order whose present set (B+0x50, `n=`) holds the web (10,480 of 10,480 dumped
        # ranges at the split, sp45 + sp40lay; CHAIN_RANGE=refs: the first / last referencing block, 96%)
        rng = {}
        for b in SP.parse(L)[0]:
            if CHAIN_RANGE == "refs":
                for w in b["items"]:
                    if w[0] == "I":
                        for m in SP.WEB_RE.findall(" ".join(w)):
                            rng.setdefault(m, [b["bb"], b["bb"]])[1] = b["bb"]
            else:
                for m in b["pr"]:
                    rng.setdefault(m, [b["bb"], b["bb"]])[1] = b["bb"]
        # colours, split marks (fl5 |= 2), B+0x40
        out = []
        for l in L:
            w = l.split(" ")
            if w[0] == "R":
                n = C.hx(w[1])
                w[5] = str(col.get(n, 0))
                if n in split:
                    w[4] = "%x" % (C.hx(w[4]) | 0x200)
                if (w[7] == "0" or CHAIN_RANGE == "always") and w[1] in rng:
                    w[7], w[8] = rng[w[1]]
                l = " ".join(w)
            elif w[0] == "B":
                li = next((x[2:] for x in w if x.startswith("i=")), "")
                u = sorted({col[C.hx(x)] for x in li.split(",") if x and C.hx(x) in col})
                w = [("u=" + ",".join("%x" % r for r in u)) if x.startswith("u=") else x for x in w]
                l = " ".join(w)
            out.append(l)
        L = out
        blocks, recs = SP.parse(L)
        pts = {}
        hs = {"%x" % n: c for n, c in split.items()}
        own = {m: set(v) for m, v in ispp.items()}
        for m, v in ispp.items():
            pts.setdefault(m, set()).update(v)
        # UpdateAffectedGlobregs 51067850: InsertAdditionalSplits on the byte webs left with no register (nbr8,
        # walked with the byte registers), then on the others (nbr)
        nbr8 = [m for m, c in hs.items() if c == "nbr8" and m in recs]
        if nbr8:
            for m, v in SP.additional_splits(blocks, recs, set(nbr8), {1, 2, 3, 4} & self.regs, self.nblocks,
                                             own if SP.NBR_OWN else None).items():
                pts.setdefault(m, set()).update(v)
        nbr = [m for m, c in hs.items() if c == "nbr" and m in recs]
        if nbr:
            for m, v in SP.additional_splits(blocks, recs, set(nbr), self.regs, self.nblocks,
                                             own if SP.NBR_OWN else None).items():
                pts.setdefault(m, set()).update(v)
        for m, c in hs.items():
            if m not in recs:
                continue
            if c == "force1":
                pts.setdefault(m, set()).update(SP.force_single(blocks, recs[m], m))
            elif c == "forceair":
                pts.setdefault(m, set()).update(SP.force_noair(before, blocks, recs[m], m))
            elif c == "one":
                pts.setdefault(m, set()).update(SP.additional_splits_one(blocks, recs, m, self.regs))
        model = {}
        for m, v in pts.items():
            for pt in v:
                model.setdefault(pt, set()).add(m)
        L = SP.with_points(L, set(recs), model)
        if CHAIN_RECALC:
            L = self.recalc(L, {"%x" % n for n in split if n not in imms})
        sbb = {b for b, _ in model}
        L = [(lambda w: " ".join(w[:4] + ["%x" % (C.hx(w[4]) | 0x40000)] + w[5:]))(l.split(" "))
             if l.startswith("B ") and l.split(" ")[2] in sbb else l for l in L]
        spec = dict(build=self.build, lines=L, split=sorted(n for n in split if "%x" % n in recs),
                    free=self.free, next=self.next)
        import tempfile, subprocess
        with tempfile.TemporaryDirectory() as td:
            ip, op = os.path.join(td, "in.json"), os.path.join(td, "out.json")
            json.dump(spec, open(ip, "w"))
            r = subprocess.run([RUST, "rasim", "pieces", "--step", ip, op], capture_output=True, text=True)
            if r.returncode:
                sys.stderr.write("chain: rasim pieces --step failed: %s\n" % r.stderr[-400:])
                return None
            res = json.load(open(op))
        key = (tuple(sorted(split)), len(res["lines"]), len(res["pieces"]))
        if key == getattr(self, "last", None):
            return None                               # the same round again: the loop would not end
        self.last = key
        self.free, self.next = res["free"], res["next"]
        pptr = {l.split(" ")[1]: l.split(" ")[2] for l in lines if l.startswith("R ")}
        nl = []
        for l in res["lines"]:
            w = l.split(" ")
            if w[0] == "R" and w[2] == "0":
                self.ptrs += 1
                w[2] = "%x" % self.ptrs
                l = " ".join(w)
            nl.append(l)
        # piece -> parent record pointer (NewLiveRanges: a piece takes its parent's defOrd)
        nptr = {l.split(" ")[1]: l.split(" ")[2] for l in nl if l.startswith("R ")}
        for q, par, _site in res.get("pieces", []):
            if "%x" % q in nptr and "%x" % par in pptr:
                self.parent[nptr["%x" % q]] = pptr["%x" % par]
        if os.environ.get("CHAIN_DUMP"):
            json.dump(dict(npass=npass + 1, lines=nl, gd=L, split=sorted(split), npops=self.npops), open(os.path.join(os.environ["CHAIN_DUMP"], "r%d.json" % (npass + 1)), "w"))
        return dict(lines=nl, npass=npass + 1)


CHAIN_IMM = os.environ.get("CHAIN_IMM", "1") == "1"     # 0: cut instructions keep their immediates' webs
CHAIN_MAX = int(os.environ.get("CHAIN_MAX", "60"))       # split rounds at most
CHAIN_DEBUG = os.environ.get("CHAIN_DEBUG") == "1"
CHAIN_RECALC = os.environ.get("CHAIN_RECALC", "1") == "1"   # 0: no TryToRecalc copies in the chain (round 6)
RECALC_ANYREG = os.environ.get("RECALC_ANYREG", "0") == "1"
RECALC_ANYLIVE = os.environ.get("RECALC_ANYLIVE", "0") == "1"
RECALC_FLOW = os.environ.get("RECALC_FLOW", "1") == "1"
RECALC_CAN = os.environ.get("RECALC_CAN", "1") == "1"     # 0: no CanRecalc / fl5 8 tests (round 8)
RECALC_MOV = os.environ.get("RECALC_MOV", "1") == "1"     # 0: lea defs only (round 8)
RECALC_FL5 = os.environ.get("CHAIN_RECALC_FL5", "1") == "1"   # [C] 0: copied webs keep fl5 without 0x10 (exitsaves made)
RECALC_CODE = os.environ.get("RECALC_CODE", "1") == "1"   # 0: round 7's fitted source rule (callee-saved colour)
PIECE_DEFORD = os.environ.get("COLOR_PIECE_DEFORD", "1") == "1"   # 0: a piece's defOrd from its own defs, an
                                                                   # immediate's from its defs (round 5)
FOLD_UNCOL = os.environ.get("COLOR_FOLD_UNCOL", "1") == "1"   # 0: folded whether or not C is coloured (round 3)
FOLD_LIVE = os.environ.get("COLOR_FOLD_LIVE", "1") == "1"   # 0: a lea whose component dies there is folded too (round 3)
FOLD = os.environ.get("COLOR_FOLD", "1") == "1"   # 0: lea temps are never folded at their pop (old)
CHAIN_RANGE = os.environ.get("CHAIN_RANGE", "present")
# 1: spilled webs (SpillObvious) never join InsertSplitPoints' set; worse on sp40lay (00da1fc0 traced, 0082d480
# chained), so off: a spilled web still counts there until the round ends
ISP_DEAD = os.environ.get("COLOR_ISP_DEAD", "0") == "1"
PTR_REUSE = os.environ.get("COLOR_PTR_REUSE", "1") == "1"   # 0: a reused record keeps its old web's colour / retirement
CHAIN_SPILLED_PTR = os.environ.get("CHAIN_SPILLED_PTR", "1") == "1"   # 0: retired webs remembered by number (old)
EBP_ORACLE = os.environ.get("COLOR_EBP_ORACLE", "0") == "1"   # 1: ebp off when c2's inserts never offer it (oracle)
DALIGN = os.environ.get("COLOR_DALIGN", "1") == "1"   # 0: ebp always allocatable (no double-align model, round 12)
# [C] InsertByBenefit copies its neighbour's priority into a deferred web, and InsertInList (new pieces) compares
# with deferred entries like any other (round 15).  0: deferred entries end the walk (old)
DEFER_PRIO = os.environ.get("COLOR_DEFER_PRIO", "1") == "1"
O1_FOLD = os.environ.get("COLOR_O1_FOLD", "1") == "1"   # [C] 0: /O1 folds without the worth test (round 15)
O1_UPDATECOST = os.environ.get("COLOR_O1_UPDATECOST", "1") == "1"   # [C] 0: no CmdUpdateCost at /O1 (round 15)
ISP_K = os.environ.get("COLOR_ISP_K", "1") == "1"   # [C] 0: InsertSplitPoints' K is 7 with or without ebp (round 15)
O1_BEN0 = os.environ.get("COLOR_O1_BEN0", "1") == "1"   # [C] 0: /O1 colours benefit-0 webs as /O2 does (round 15)
SUBST = os.environ.get("COLOR_SUBST", "1") == "1"   # [C] 0: SpillObvious' CmdSubstDef not modelled (old)
ISP_ROUND_RESET = os.environ.get("COLOR_ISP_ROUND_RESET", "1") == "1"   # 0: traced rounds keep earlier rounds' cuts
ISP_SPILLED = os.environ.get("COLOR_ISP_SPILLED", "1") == "1"   # [C] 0: webs spilled this round stay in the live set
ISP_SPILLED_FOLD = os.environ.get("COLOR_ISP_SPILLED_FOLD", "0") == "1"   # 1: folded webs leave it too
NBR8 = os.environ.get("CHAIN_NBR8", "1") == "1"   # 0: byte webs walked as nbr with every register (old)
ISP_ROUND = os.environ.get("CHAIN_ISP_ROUND", "1") == "1"   # 0: points only after the stopping pop's cuts
SPILL_FORMS = os.environ.get("CHAIN_SPILL_FORMS", "1") == "1"   # 0: every spilled reference -> s0 (old)
CHAIN_FREE_REPLAY = os.environ.get("CHAIN_FREE_REPLAY", "1") == "1"
CHAIN_FREE = os.environ.get("CHAIN_FREE", "asc")       # the Color-entry free list (not dumped): asc | desc | none
ISP = os.environ.get("COLOR_ISP", "1") == "1"
PREF_LOAD = os.environ.get("COLOR_PREF_LOAD", "1") == "1"   # 0: no PREF from a load through a coloured web
PREF_WALKED = os.environ.get("COLOR_PREF_WALKED", "1") == "1"   # 0: every block's PREF events each pass (old)
PREF_AGAIN = os.environ.get("COLOR_PREF_AGAIN", "1") == "1"
BW_SIDE = os.environ.get("BW_SIDE", "both")
BW_NOIMM = os.environ.get("BW_NOIMM", "1") == "1"
BW_EQ = os.environ.get("BW_EQ", "0") == "1"
BYTE_CODE = os.environ.get("COLOR_BYTE_CODE", "1") == "1"   # [C] InsertSplitPoints' three byte-count cases (round 12)
BYTE_WEBS = os.environ.get("COLOR_BYTE_WEBS", "1") == "1"   # 0: byte pressure from scratch temps only (old)     # 0: InsertSplitPoints never starts a split round (old)
CLS = int(os.environ.get("CLS", "0"))
USE_FLAGS = os.environ.get("USE_FLAGS") == "1"
RECOMPUTE = [k for k in os.environ.get("RECOMPUTE", "ben,nenter,blks,nrefs").split(",") if k]
PARTNER_COUNT = os.environ.get("PARTNER_COUNT", "1") == "1"   # 0: +1 per partner, not per copy (old)
PARTNER_USE = os.environ.get("PARTNER_USE", "lastuse")   # always: every mov reading X (old)
PARTNER_DEF = os.environ.get("PARTNER_DEF", "always")      # always | live | lastuse


def main(argv):
    tot = Counter()
    for p in [a for a in argv if not a.startswith("-")]:
        d = json.load(open(p))
        d["_path"] = p
        r = simulate(d, "--traced-deford" in argv, "--one-round" in argv, CLS, "--chain" in argv)
        if r is None:
            continue
        pops, stop, ints = r
        traced = [q for q in d["pops"] if q.get("cls", 0) == CLS]
        ok = 0
        for (n, what), q in zip(pops, traced):
            if n == q["num"] and what == q["reg"]:
                ok += 1
            else:
                if "-v" in argv:
                    print("  %s pop %d: model %s %s, c2 %s(%d) %s" % (d["func"], ok + 1, C.__name__ and n, what,
                                                                   q["name"], q["num"], q["reg"]))
                break
        tot["funcs"] += 1
        tot["pops"] += len(traced)
        tot["ok"] += ok
        full = ok == len(traced) and len(pops) == len(traced)
        tot["exact"] += full
        if stop:
            tot["stop_" + stop] += 1
        if "-v" in argv:
            print("%-22s %d of %d pops%s%s" % (d["func"], ok, len(traced), " EXACT" if full else "",
                                               " (stopped: %s)" % stop if stop else ""))
    print("functions %d, exact %d; pops matched in order before the first miss %d of %d; stopped at a split round: %s"
          % (tot["funcs"], tot["exact"], tot["ok"], tot["pops"],
             {k[5:]: v for k, v in tot.items() if k.startswith("stop_")}))


if __name__ == "__main__":
    main(sys.argv[1:])
