#!/usr/bin/env python3
"""What c2's list scheduler (sched.obj, Schedule@8) did to one function.  Doc: docs/c2/sched.md

usage: uv run tools/c2sched.py <src> --func SUBSTR [--keep DIR] [--all] [--verify [-v]] [-- <cl args>]
       uv run tools/c2sched.py --log LOG --func SUBSTR [--all] [--verify [-v]]      (a kept c2trace.log: no compile)

For every scheduling region (a run of at most 81 tuples ending at a branch/label/switch; regions with fewer than 2
instructions are skipped) it prints the instructions in their pre-schedule order, each with its DAG data, then the
order the scheduler issued them in:

  lex    position in the region (DAGNODE +0x3a; the entry pseudo-node is 0)
  ht     height: longest latency path to the region's exit (+0x38)
  ns     number of DAG successors (+0x26)
  fl     node flags (+0x40): L = reads memory (a SYM/INDIR source, bit 2), S = writes memory (bit 3),
         C = on the critical path (bit 0), B = bit 1
  prio   static priority (+0x2c) = (ht + ns) << 10 | L << 15 | B << 23 (+1 for an x87 store); sched.md rule 3
  rdy    cycle at which the node became ready (entered the ready list), est = earliest issue cycle (+0x34)
  cyc    issue cycle; '*' marks an instruction issued out of its original order

Only functions that Schedule runs on appear (not /Od, not SEH, not C++-EH functions unless -EHs: il_pipeline).
--all prints regions the scheduler left in order too. --verify instead checks sched.md rules 5-7 (height, static
priority, selection with the unit/busy model) on every region of the compile; -v lists the misses.
"""
import argparse, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import c2trace

NAME = "g10d123ac>0>0>4$"
IL = "g10d123ac>0>8>0>0x1c%"
ISSUE = "10d0fb60"          # _issueArray: DAGNODE* [3]
CCC = "g10d0fb4c>0"         # _SCHED_ccc: current cycle
HOOKS = [
    "@Schedule@8=%s,%s" % (NAME, IL),                                                    # 0 pre-schedule IL
    "@SchSchedGraph@4=" + CCC,                                                            # 1 region start
    "@SchAddToReadyList@4=ecx>0x1c,ecx>0x2c,ecx>0x38,ecx>0x24,ecx>0x40,ecx>0x34," + CCC + ",ecx>0x3c,ecx>0x1c>4",   # 2 node ready
    "@SchSelectInstrs@4=%s/xeax,%s,g%x>0>0x1c,g%x>0>0x1c,g%x>0>0x1c" % (
        CCC, CCC, int(ISSUE, 16), int(ISSUE, 16) + 4, int(ISSUE, 16) + 8),                # 3 issue group
    "@MdmSuperHack@4=%s,%s" % (NAME, IL),                                                 # 4 post-schedule IL
    "@SchComputeStaticPriority@4+0x40=esi>0x1c,eax>0xc>0x1c,eax>0x14,eax>0x10,esi>0x3c",  # 5 one DAG edge
]
HOOKS = c2trace.c2build.hooks("sched", HOOKS)    # another c2 build: its own table entry (port-1310.md)
# A build table may give the node-ready event's fields by name (`sched_ready`: t prio ht lex ns np fl est cyc lat unit
# op, one per spec of hook 2) when its DAGNODE packs them differently, and `sched_cyc_entry` when the issue cycle is
# SchSelectInstrs' own argument (logged at its entry) instead of a global (the Xbox 360 back end).
READY = c2trace.c2build.get("sched_ready")
CYC_ENTRY = bool(c2trace.c2build.get("sched_cyc_entry"))
PACKED_FLAGS = bool(c2trace.c2build.get("sched_packed_flags"))
_P5_OPS = c2trace.c2build.get("sched_p5_ops") or {}
P5_PAREN = int(_P5_OPS.get("paren", "263"), 16)
P5_OPMAX = int(_P5_OPS.get("opmax", "246"), 16)
G6_CFG = c2trace.c2build.get("sched_g6")


def parse(log, funcpat):
    """-> [(funcname, pre IL lines, post IL lines, regions)] ; region = dict(nodes={tuple: info}, issue=[(cyc, [t..])])"""
    funcs, cur, il_target, region, pend_edges, pend_marks = [], None, None, None, None, None
    sel_cyc = None
    for ln in log.splitlines():
        if ln.startswith("T "):
            if il_target is not None:
                il_target.append(ln[2:])
            continue
        if "|" not in ln or ln.startswith("#"):
            continue
        head, _, rest = ln.partition("|")
        f = head.split()
        ev, hk = f[0], int(f[3])
        v = c2trace._split(rest)
        il_target = None
        if hk == 0 and ev == "E":
            name = v[0].strip('"')
            cur = (name, [], [], []) if c2trace.func_match(funcpat, name) else None
            if cur:
                funcs.append(cur)
                il_target = cur[1]
        elif hk == 4 and ev == "E":
            if cur and cur[0] == v[0].strip('"'):
                il_target = cur[2]
            cur = None
        elif cur is None:
            continue
        elif hk == 5:
            if pend_edges is None:
                pend_edges = []
            a, b, lat, typ, plat = [int(x, 16) if x != "?" else 0 for x in v[:5]]
            pend_edges.append((a, b, lat & 0xffff, typ, plat & 0xff, lat >> 16 & 0xff))
        elif hk == 6:
            # 13.00.9044 only: the edge's break kind after SchComputeStaticPriority's marking pass (the hk-5 probe
            # reads it before marking, when it is still 0). Keyed by (from, to): one edge per pair (DagBuildGraph).
            if pend_marks is None:
                pend_marks = {}
            a, b, lat = [int(x, 16) if x != "?" else 0 for x in v[:3]]
            pend_marks[(a, b)] = lat >> 16 & 0xff
        elif hk == 1:
            edges = pend_edges or []
            if pend_marks:
                edges = [(a, b, lat, typ, plat, pend_marks.get((a, b), eb)) for a, b, lat, typ, plat, eb in edges]
            cpu = int(v[1], 16) if len(v) >= 2 and v[1] != "?" else None
            region = dict(nodes={}, issue=[], ready=[], events=[], edges=edges, cpu=cpu)
            pend_edges = pend_marks = None
            cur[3].append(region)
        elif hk == 2 and region is not None and READY:     # a build table's own field layout (sched_ready)
            d = dict(zip(READY, [int(x, 16) if x != "?" else 0 for x in v]))
            t = d.get("t", 0)
            region["nodes"][t] = dict(prio=d.get("prio", 0), ht=d.get("ht", 0) & 0xffff, lex=d.get("lex", 0) & 0xffff,
                                      ns=d.get("ns", 0) & 0xffff, np=d.get("np", 0) & 0xffff, fl=d.get("fl", 0) & 0xff,
                                      est=d.get("est", 0), rdy=sel_cyc if sel_cyc is not None else d.get("cyc", 0),
                                      lat=d.get("lat", 0) & 0xff, unit=d.get("unit", 0), op=d.get("op", 0))
            region["ready"].append(t)
            region["events"].append(("add", t))
        elif hk == 2 and region is not None:
            t, prio, hl, pn, fl, est, cyc, lu, op = [int(x, 16) if x != "?" else 0 for x in v[:9]]
            fl_v = (fl >> 6) & 0xf if PACKED_FLAGS else (fl & 0xff)
            unit_v = (lu >> 8) & 7 if PACKED_FLAGS else (lu >> 16)
            region["nodes"][t] = dict(prio=prio, ht=hl & 0xffff, lex=hl >> 16, ns=pn >> 16, np=pn & 0xffff,
                                      fl=fl_v, est=est, rdy=cyc, lat=lu & 0xff, unit=unit_v, op=op)
            if len(v) >= 12:      # optional (15.00 table): tuple kind/type word, kind words of the first two sources
                region["nodes"][t]["x"] = [int(x, 16) if x != "?" else 0 for x in v[9:12]]
            region["ready"].append(t)
            region["events"].append(("add", t))
        elif hk == 3 and ev == "E" and region is not None:
            region["events"].append(("sel", int(v[0], 16)))
            if CYC_ENTRY:
                sel_cyc = int(v[0], 16)
        elif hk == 3 and ev == "X" and region is not None:
            n = int(v[0], 16)
            if CYC_ENTRY:                            # the cycle is SchSelectInstrs' argument (Xbox 360), not a global
                cyc, tl = sel_cyc or 0, v[1:1 + n]
            else:
                cyc, tl = int(v[1], 16), v[2:2 + n]
            region["issue"].append((cyc, [int(x, 16) for x in tl]))
            region["events"].append(("iss", cyc, [int(x, 16) for x in tl]))
    return funcs


def instr_text(il):
    out = {}
    for l in il:
        if l.startswith("I "):
            p = l.split(None, 2)
            out[int(p[1], 16)] = p[2]
    return out


def flags(fl):
    return "".join(c for b, c in ((2, "L"), (3, "S"), (0, "C"), (1, "B")) if fl >> b & 1) or "-"


def short(text):
    op, _, ops = text.partition("|")
    return "%-7s %s" % (op.split()[0], ops.strip())


# _SchmdHWT: the static-priority row, shifts per field (B, height, nsucc, C, -, L, x87 store; negative = right
# shift). 14.00 / 15.00 / 13.10: (23, 10, 10, -1, -2, 15, 0) = (ht + ns) << 10 | L << 15 | B << 23 (+1 for an x87
# store), sched.md rule 3. A build table may give its own as `sched_hwt` (13.00.9044: port-1300.md).
HWT = tuple(c2trace.c2build.get("sched_hwt") or (23, 10, 10, -1, -2, 15, 0))


def _sh(x, n):
    return x << n if n >= 0 else x >> -n


def _region_cfg(r):
    if G6_CFG and r.get("cpu") == 6:
        return tuple(G6_CFG["hwt"]), G6_CFG.get("model", ""), bool(G6_CFG.get("p6_slots"))
    return HWT, c2trace.c2build.get("sched_model") or "", bool(c2trace.c2build.get("sched_p6_slots"))


def verify(funcs, verbose=False):
    """Check sched.md rules 5 (height), 6 (static priority) and 7 (selection) against every scheduled region."""
    np_ = nbad_p = nsel = nbad_sel = nbad_noest = 0
    for name, pre, post, regions in funcs:
        txt = instr_text(pre)
        for k, r in enumerate(regions):
            w = _region_cfg(r)[0]
            N = r["nodes"]
            for t, n in N.items():
                if not t:
                    continue
                fl = n["fl"]
                want = (_sh(fl >> 1 & 1, w[0]) + _sh(n["ht"], w[1]) + _sh(n["ns"], w[2]) + _sh(fl & 1, w[3])
                        + _sh(fl >> 2 & 1, w[5]))
                np_ += 1
                if n["prio"] not in (want, want + (1 << w[6])):
                    nbad_p += 1
                    if verbose:
                        print("PRIO %s r%d lex %d: %x want %x  %s" % (name, k, n["lex"], n["prio"], want,
                                                                      short(txt.get(t, "?"))))
            ready, issued, cyc = [], set(), None
            for e in r["events"]:
                if e[0] == "add":
                    ready.append(e[1])
                elif e[0] == "sel":
                    cyc, snap = e[1], [t for t in ready if t not in issued]
                else:
                    ts = [t for t in e[2] if t]
                    if ts and cyc is not None:
                        cand = [t for t in snap if t and N[t]["est"] <= cyc]
                        key = lambda t: (-N[t]["prio"], N[t]["lex"])
                        nsel += 1
                        if cand and min(cand, key=key) != ts[0]:
                            nbad_sel += 1
                            if verbose:
                                print("SEL  %s r%d cyc %d: issued lex %d (prio %x), rule says lex %d (prio %x)" % (
                                    name, k, cyc, N[ts[0]]["lex"], N[ts[0]]["prio"], N[min(cand, key=key)]["lex"],
                                    N[min(cand, key=key)]["prio"]))
                        c2 = [t for t in snap if t]
                        if c2 and min(c2, key=key) != ts[0]:
                            nbad_noest += 1
                    issued.update(e[2])
    nh = nbad_h = 0
    from collections import Counter
    lat_by_type = Counter()
    for name, pre, post, regions in funcs:
        txt = instr_text(pre)
        for k, r in enumerate(regions):
            N = r["nodes"]
            succ = {}
            for a, b, lat, typ, plat, eb in r["edges"]:
                succ.setdefault(a, []).append((b, lat))
                lat_by_type[("type %x" % typ, "0" if lat == 0 else "=prod" if lat == plat else
                             "prod%+d" % (lat - plat))] += 1
            for t, n in N.items():
                if not t or t not in succ:
                    continue
                want = 1 + max((N[b]["ht"] if b in N else 0) + lat for b, lat in succ[t])
                nh += 1
                if want != n["ht"]:
                    nbad_h += 1
                    if verbose:
                        print("HT   %s r%d lex %d: ht %d want %d  %s" % (name, k, n["lex"], n["ht"], want,
                                                                    short(txt.get(t, "?"))))
    print("rule 5 (height = 1 + max(succ height + edge latency)): %d of %d nodes match" % (nh - nbad_h, nh))
    print("edge latency by dep type (0 / = producer latency / other):")
    for ty in sorted({a for a, b in lat_by_type}):
        print("   %-12s %s" % (ty, "  ".join("%s:%d" % (b, c) for (a, b), c in sorted(lat_by_type.items()) if a == ty)))
    print("rule 6 (static priority): %d of %d nodes match" % (np_ - nbad_p, np_))
    print("rule 7 with the unit/busy model (simulate): %d of %d picks match" % simulate_check(funcs, verbose))
    print("rule 7, simplified (pick max (prio, -lex) among ready with est <= cycle): %d of %d picks match" % (
        nsel - nbad_sel, nsel))
    print("        (ignoring est, i.e. latency: %d of %d)" % (nsel - nbad_noest, nsel))


_COST = None


def op_cost(op):
    """OpSchedInfoP5[op] = (latency, cost, unit) (c2 0x10cdd328, 12-byte rows)."""
    global _COST
    if _COST is None:
        import struct
        from image import Image
        im = Image("c2")
        tbl, rows = (int(x, 16) for x in c2trace.c2build.get("opsched", ["10cdd328", "273"]))   # per build
        _COST = [struct.unpack("<iii", im.read(tbl + 12 * k, 12)) for k in range(rows)]
    return _COST[op] if op < len(_COST) else (0, 0, 0x300)


def simulate_check(funcs, verbose=False):
    hit = tot = 0
    for name, pre, post, regions in funcs:
        for k, r in enumerate(regions):
            _, model, slot_ready = _region_cfg(r)
            fn = _simulate_region_p5 if model == "p5" else (lambda nm, rk, rg, v: _simulate_region_p6(nm, rk, rg, slot_ready, v))
            a, b = fn(name, k, r, verbose)
            hit += a
            tot += b
    return hit, tot


def _p5_pairable(f, s):
    """SchmdPairable (13.00.9044 0x1075f2ee): may s issue in the V pipe next to f (issued first this cycle)?
    Pairing class = OpSchedInfo column 3: 0 UV, 0x100 U only, 0x200 V only, 0x300 not pairable; an x87 first
    instruction (type class 4) pairs only when its class is 0x102 and s is fxch (op 0x5f)."""
    if f["x"][0] >> 16 & 0xf000 == 0x4000:
        return op_cost(f["op"])[2] == 0x102 and s["op"] == 0x5f
    return op_cost(f["op"])[2] in (0, 0x100) and op_cost(s["op"])[2] in (0, 0x200)


def simulate_p5(funcs, verbose=False):
    n = bad = 0
    for name, pre, post, regions in funcs:
        for k, r in enumerate(regions):
            a, b = _simulate_region_p5(name, k, r, verbose)
            n += b
            bad += b - a
    return n - bad, n


def _simulate_region_p5(name, k, r, verbose=False):
    """Table key sched_model "p5" (13.00.9044; port-1300.md): SchSelectInstrs 0x10715a7c with the Pentium unit
    model. Each cycle fills up to 2 issue slots; for each slot the ready list is walked in (prio desc, lex asc)
    order and the first node that passes these tests is taken (the walk stops at the region's exit node):
      unit    SchmdGetFuncUnit 0x1075f249: an fdiv (op 0x46) waits while the last fdiv's 2-cycle flag is set;
              slot 0 needs units u and u+1 free (busy < 1; u = node +0x3a, 0 here), slot 1 needs SchmdPairable with
              slot 0's node and gets unit u+1
      AGI     SchmdCauseAGI 0x10715ce0: a node with an unissued predecessor over an address edge (the marked break
              kind, edge +0x16 & 0x1f >= 0x10) waits while that predecessor is itself ready (np == +0x24) and its
              est <= cycle + 1
      x87     SchmdBadForFPSch 0x10715d3e (/Ot): right after an fxch an integer node waits while an x87 node is ready
              with est <= cycle + 1 (and unit 2 busy <= 1)
      est     est <= cycle + max(busy[unit], 0)
    An issue adds the op's cost (column 2) to busy[unit]; every cycle subtracts 1 from every unit.

    Ready-list timing (the two slot-1 misses of the first model, port-1300.md 5): SchSelectInstrs fills slot 0 from
    the list as the cycle began, then slot 1 from the list AFTER slot 0's issue walk has added its successors
    (10715adc). A node becomes ready in the walk of its last non-breakable predecessor: if that predecessor took
    slot 0 the node is visible to slot 1, if it took slot 1 only to the next cycle. The trace logs every add between
    the cycle's entry and exit probes (the entry re-sort 15c7d re-adds the whole list), so a first add is placed by
    whether slot 1's node is one of its non-breakable predecessors, not by its position in the log."""
    n = bad = 0
    if True:
        if True:
            N = r["nodes"]
            preds = {}
            for a, b, lat, typ, plat, eb in r["edges"]:
                preds.setdefault(b, []).append((a, eb & 0x1f))
            busy, fdiv = [0, 0, 0, 0], 0
            ready, issued, added, pending, last, lastc = set(), set(), set(), [], None, None
            snap = []
            for e in r["events"]:
                if e[0] == "add":
                    if e[1] not in added:        # a first add (a re-add is the entry re-sort: membership unchanged)
                        added.add(e[1])
                        pending.append(e[1])
                    continue
                if e[0] == "sel":
                    ready.update(pending)        # the initial build's adds (before the first sel)
                    pending = []
                    if lastc is not None:
                        for c in range(lastc, e[1]):
                            busy = [b - 1 for b in busy]
                            fdiv -= 1
                    cyc = lastc = e[1]
                    snap = sorted(ready, key=lambda x: (-N[x]["prio"], N[x]["lex"]))
                    continue
                ts = [x for x in e[2] if x]
                t1 = ts[1] if len(ts) > 1 else None
                # place this cycle's first adds: a node is ready in the walk of its last non-breakable predecessor,
                # so it was added after slot 0 (visible to slot 1) unless slot 1's node is a non-breakable pred of it
                after0, after1 = [], []
                for x in pending:
                    late = any(p == t1 and not ty for p, ty in preds.get(x, ()))
                    (after1 if late else after0).append(x)
                pending = []
                first, units = None, []
                for j, t in enumerate(ts):
                    pool = snap if j == 0 else sorted(ready, key=lambda x: (-N[x]["prio"], N[x]["lex"]))

                    def unit(x):
                        X = N[x]
                        if X["op"] == 0x46 and fdiv > 0:
                            return None
                        u = X["unit"] & 0xffff
                        if u >= 4:
                            return 0 if all(b < 1 for b in busy) else None
                        if j == 0:
                            return u if busy[u] < 1 and busy[u + 1] < 1 else None
                        return u + 1 if _p5_pairable(N[first], X) else None

                    def agi(x):
                        return any(ty >= 0x10 and p in ready and N[p]["est"] <= cyc + 1
                                   for p, ty in preds.get(x, ()))

                    def badfp(x):
                        if last is None or not (N[last]["op"] == 0x5f or
                                                (N[last]["op"] == P5_PAREN and N[last]["x"][2] == 0x5f)):
                            return False
                        if not (1 << (N[x]["x"][0] >> 28) & 0xe):
                            return False
                        return busy[2] <= 1 and any(N[y]["x"][0] >> 16 & 0xf000 == 0x4000 and N[y]["est"] <= cyc + 1
                                                    for y in pool if y)

                    best = None
                    for x in pool:
                        if not x:
                            break                           # the exit node ends the walk
                        u = unit(x)
                        if u is None or agi(x) or badfp(x) or N[x]["est"] > cyc + max(busy[u], 0):
                            continue
                        best = x
                        break
                    n += 1
                    if best != t:
                        bad += 1
                        if verbose:
                            print("SIM  %s r%d cyc %d slot %d: issued lex %d (prio %x), model says %s" % (
                                name, k, cyc, j, N[t]["lex"], N[t]["prio"],
                                "lex %d (prio %x)" % (N[best]["lex"], N[best]["prio"]) if best else "nothing"))
                    u = unit(t)
                    u = (0 if j == 0 else 1) if u is None else u
                    ready.discard(t)
                    issued.add(t)
                    units.append((t, u))
                    if j == 0:
                        first = t
                        ready.update(after0)     # slot 0's issue walk added these: slot 1 (or the next cycle) sees them
                ready.update(after1)             # slot 1's issue walk added these: the next cycle sees them
                for t, u in units:
                    if 0 < N[t]["op"] < P5_OPMAX:
                        busy[u] = max(busy[u], 0) + op_cost(N[t]["op"])[1]
                        if N[t]["op"] == 0x46:
                            fdiv = 2
                    last = t
                issued.update(e[2])
    return n - bad, n


def simulate_p6(funcs, verbose=False):
    slot_ready = c2trace.c2build.get("sched_p6_slots")
    n = bad = 0
    for name, pre, post, regions in funcs:
        for k, r in enumerate(regions):
            a, b = _simulate_region_p6(name, k, r, slot_ready, verbose)
            n += b
            bad += b - a
    return n - bad, n


def _simulate_region_p6(name, k, r, slot_ready=None, verbose=False):
    """Replay each region's picks with SchSelectInstrs' unit model: 4 units, each takes one instruction per
    cycle while its busy counter is below 3; an issue adds the op's cost to its unit's counter, every cycle
    subtracts 1; a node is eligible once its est <= cycle + max(busy, 0). Units >= 4 mean 'any' (unit 0)."""
    n = bad = 0
    if True:
        if True:
            N = r["nodes"]
            # cl 15.00 only (table key sched_delay_cmp = [cmp, test, jcc opcodes]): SchmdShouldDelayCmp keeps a
            # cmp/test whose single successor is a jcc out of the pick while that jcc has another unissued
            # predecessor, so the pair stays adjacent (port-1500.md)
            dly = [int(x, 16) for x in c2trace.c2build.get("sched_delay_cmp", [])]
            succs, preds = {}, {}
            for ea, eb_ in ((e_[0], e_[1]) for e_ in r["edges"]) if dly else ():
                succs.setdefault(ea, set()).add(eb_)
                preds.setdefault(eb_, []).append(ea)       # one entry per edge: DAGNODE +0x24 counts edges

            def delayed(x):
                if not dly or N[x]["op"] not in dly[:2] or len(succs.get(x, ())) != 1:
                    return False
                j = next(iter(succs[x]))
                if j not in N or N[j]["op"] != dly[2]:
                    return False
                xx, jx = N[x].get("x"), N[j].get("x")
                if xx and jx and not (xx[1] >> 0 & 0xff == 1 or xx[2] & 0xff == 1):
                    return False                           # neither of the first two sources is a register
                if xx and jx and N[x]["op"] == dly[0] and (jx[0] >> 16 & 0x1f) not in (1, 2, 7, 8, 9, 10):
                    return False                           # cmp: only for these jcc type codes
                return len([p for p in preds.get(j, ()) if p in N and p and p not in issued]) != 1

            # cl 13.00.9466 only (table key sched_p6_slots; port-1300-9466.md 5): (1) a node first made ready by the
            # successor walk of the node issued in slot j is visible to slots j+1.. only (SchSelectInstrs walks the
            # list again from its head after each issue, 1075fe24 -> 1075f7ea); the trace logs a cycle's adds before
            # its exit, so each first add is placed at the highest slot of this cycle holding one of its
            # non-breakable predecessors (the edge marks of hook 6). (2) The busy counters change only after the
            # cycle (SchSchedGraph adds the issued nodes' costs once SchSelectInstrs returns, 1075f768), so every
            # slot of a cycle tests the counters the cycle began with.
            spreds, added, pending = {}, set(), []
            for ea, eb_, _lat, _typ, _plat, mark in r["edges"] if slot_ready else ():
                spreds.setdefault(eb_, set()).add((ea, mark & 0x1f))

            busy = [0, 0, 0, 0]
            ready, issued, cyc, last = [], set(), None, None
            for e in r["events"]:
                if e[0] == "add":
                    if slot_ready and e[1] not in added:
                        added.add(e[1])
                        pending.append(e[1])
                    ready.append(e[1])
                elif e[0] == "sel":
                    if last is not None:
                        for c in range(last, e[1]):
                            busy = [b - 1 for b in busy]
                    pending = []
                    cyc, last, snap = e[1], e[1], [t for t in ready if t not in issued]
                else:
                    used, late = set(), []
                    slots = [x for x in e[2] if x]
                    when = {x: max([j for j, s in enumerate(slots) if (s, 0) in spreds.get(x, ())] or [-1])
                            for x in pending}
                    for j, t in enumerate(slots):
                        pool = snap if j == 0 else [x for x in ready if x not in issued and when.get(x, -1) < j]

                        def unit_ok(x):
                            u = N[x]["unit"] & 0xff
                            if u >= 4:
                                return 0 if all(b < 3 for b in busy) else None
                            return u if u not in used and busy[u] < 3 else None

                        cand = [x for x in pool if x and unit_ok(x) is not None and
                                N[x]["est"] <= cyc + max(busy[unit_ok(x)], 0) and not delayed(x)]
                        n += 1
                        best = min(cand, key=lambda x: (-N[x]["prio"], N[x]["lex"])) if cand else None
                        if best != t:
                            bad += 1
                            if verbose:
                                print("SIM  %s r%d cyc %d: issued lex %d (prio %x), model says %s" % (
                                    name, k, cyc, N[t]["lex"], N[t]["prio"],
                                    "lex %d (prio %x)" % (N[best]["lex"], N[best]["prio"]) if best else "nothing"))
                        u = unit_ok(t)
                        u = 0 if u is None else u
                        used.add(u)
                        if slot_ready:
                            late.append(u)
                        else:
                            busy[u] = max(busy[u], 0) + op_cost(N[t]["op"])[1]
                        issued.add(t)
                    for u, t in zip(late, slots):
                        busy[u] = max(busy[u], 0) + op_cost(N[t]["op"])[1]
                    issued.update(e[2])
    return n - bad, n


def report(funcs, show_all=False):
    seen = {}
    for name, pre, post, regions in funcs:
        seen[name] = seen.get(name, 0) + 1          # Schedule can run more than once per function (Xbox 360: around
        many = sum(1 for f in funcs if f[0] == name) > 1   # Globregs and Color, and in CodegenFinish)
        print("== %s%s: %d regions scheduled" % (name, " (Schedule run %d)" % seen[name] if many else "", len(regions)))
        txt = instr_text(pre)
        for k, r in enumerate(regions):
            order = sorted((n for t, n in r["nodes"].items() if t), key=lambda n: n["lex"])
            tups = sorted((t for t in r["nodes"] if t), key=lambda t: r["nodes"][t]["lex"])
            issued = [(c, t) for c, ts in r["issue"] for t in ts if t]
            moved = [t for (c, t), u in zip(issued, tups) if t != u]
            if not moved and not show_all:
                continue
            print("-- region %d (%d instrs)%s" % (k, len(tups), "" if moved else "  [unchanged]"))
            print("   %3s %3s %3s %-4s %7s %3s %3s  %s" % ("lex", "ht", "ns", "fl", "prio", "rdy", "est", "instr"))
            for t in tups:
                n = r["nodes"][t]
                print("   %3d %3d %3d %-4s %7x %3d %3d  %s" % (n["lex"], n["ht"], n["ns"], flags(n["fl"]), n["prio"],
                                                            n["rdy"], n["est"], short(txt.get(t, "?%x" % t))))
            print("   issued:")
            for (c, t), u in zip(issued, tups):
                n = r["nodes"][t]
                print("   cyc %2d %s lex %2d  %s" % (c, "*" if t != u else " ", n["lex"], short(txt.get(t, "?%x" % t))))


# ---------------------------------------------------------------- the Rust engine (tools/c2rs, `c2scope sched log`)
# parse, verify and report run in Rust when tools/c2rs/target/release/c2scope is built: the same output
# (tests/sched_rs_diff.py diffs the two on every kept trace). C2SCOPE_PY=1 keeps the Python code. The build's
# parameters go in a file (the OpSchedInfo rows are read from the c2 image here). A change to parse, verify,
# simulate_p5 / p6 or report must be made in tools/c2rs/crates/sched/src/c2sched.rs too.
RUST_BIN = c2trace.c2build.exe(os.path.join(os.path.dirname(os.path.abspath(__file__)), "c2rs", "target", "release", "c2scope"))


def rust_engine():
    if c2trace.c2build.rust_bin(RUST_BIN) is None:   # (also a binary this host cannot run)
        return None
    return RUST_BIN


def run_rust(a, log=None):
    """c2sched on `log` (text; None: the file a.log) in `c2scope sched log`. -> exit code"""
    import json, subprocess, tempfile
    tmp = []
    try:
        path = a.log
        if path is None:
            fd, path = tempfile.mkstemp(suffix=".log", prefix="c2sched_")
            with os.fdopen(fd, "w") as fp:
                fp.write(log)
            tmp.append(path)
        if a.verify:
            op_cost(0)
        fd, pp = tempfile.mkstemp(suffix=".json", prefix="c2sched_params_")
        with os.fdopen(fd, "w") as fp:
            json.dump(dict(cost=[list(r) for r in (_COST or [])] if a.verify else [], hwt=list(HWT),
                           delay_cmp=[int(x, 16) for x in c2trace.c2build.get("sched_delay_cmp", [])],
                           model=c2trace.c2build.get("sched_model") or "", ready=READY, cyc_entry=CYC_ENTRY,
                           p6_slots=bool(c2trace.c2build.get("sched_p6_slots")),
                           packed_flags=PACKED_FLAGS, p5_paren=P5_PAREN, p5_opmax=P5_OPMAX, g6=G6_CFG), fp)
        tmp.append(pp)
        argv = ["sched", "log", path, "--params", pp, "--func", a.func]
        argv += ["--verify"] if a.verify else []
        argv += ["-v"] if a.v else []
        argv += ["--all"] if a.all else []
        sys.stdout.flush()
        return subprocess.call([RUST_BIN] + argv)
    finally:
        for p in tmp:
            os.unlink(p)


def main(argv):
    ap = argparse.ArgumentParser(prog="c2sched.py", usage=__doc__)
    ap.add_argument("--func", required=True)
    ap.add_argument("--keep")
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--verify", action="store_true", help="check the priority and selection rules; -v to list misses")
    ap.add_argument("-v", action="store_true")
    ap.add_argument("--log", help="no compile: read this c2trace.log of a run with these hooks (--keep DIR leaves one)")
    ap.add_argument("src", nargs="?")
    cl = []
    if "--" in argv:
        k = argv.index("--")
        argv, cl = argv[:k], argv[k + 1:]
    a = ap.parse_args(argv)
    if a.log:
        rc, log = 0, None
    else:
        if not a.src:
            ap.error("need <src> (or --log LOG)")
        img, hk, rc, out, log = c2trace.run_trace(a.src, HOOKS, cl, keep=a.keep)
        if rc:
            sys.stdout.write(out)
    if rust_engine():
        r = run_rust(a, log)
        return r or rc
    if log is None:
        log = open(a.log, errors="replace").read()
    funcs = parse(log, a.func)
    if not funcs:
        sys.exit("function %r never reached Schedule (not optimised, SEH, or C++ EH without -EHs?)" % a.func)
    if a.verify:
        verify(funcs, a.v)
    else:
        report(funcs, a.all)
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
