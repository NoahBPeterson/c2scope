#!/usr/bin/env python3
"""derive_prio: c2force's `prio` lines on cl 17.00 (NColor's processing order) derived from an original.
Doc: docs/c2/c2force.md "The prio derive" (under "cl 17.00"); the order rule: docs/c2/ncolor.md 2.

usage: derive_prio.py --c2 17.00 SRC --func F (--asm-vs ORIG | --image EXE --va VA [--size N]) [options] -- <cl args>
       derive_prio.py --repo MSVC-2012-Decomp VA [options]                (x86: the project's source, flags and check)
options: --max-compiles N (40)  --per-step N (8)  --then-reg  --write FILE  --keep DIR  --json FILE

NColor gives every candidate the first register of its order that is free over its whole range, one candidate at a
time, so the order decides who gets a contested register. The order is NColPrioritizeCandidates' (0x10184d70, read
from c2.dll; NColColPriorityCompare 0x1018e350 is in MSVC-2012-Decomp, forced):

  1. six lists, in this order: 0 non-int local, 1 non-int global, 2 int local, 3 int global, 4 int local and 5 int
     global with one definition from constants only (NColUsesOnlyConsts). int = SYM type class 1..4; class 6 (a small
     struct in an integer register) is non-int here. A candidate with no appearance is in no list (never processed).
  2. priority L+0x48: local (first and last tuple in one block) nTuples - (last - first); global, per range and per
     block of it: k appearances at the appearance cursor in the block -> + ((maxLive + 4) - live[b]) * k * 8, none
     -> - live[b]; each << (2 * zone depth) when optimising for speed (TLS dd08), 32-bit arithmetic.
  3. NColMdAdjustPriority (0x10185150), only when some global's range has a block of zone depth > 0 (and only when
     optimising for speed: the size path never records the depth) and FUNC+0xe4 & 0x80 is clear: the int global of
     list 3 with the greatest priority above 16 * max(1, the greatest priority of list 2), whose SYM+9 bit 2 is clear,
     moves into list 2 (list 3 is in descending lifetime index, the scan is `>`: a tie goes to the higher index).
  4. each list is qsorted alone by NColColPriorityCompare: `b->prio - a->prio` (a 32-bit difference), then `a - b`
     (the record's place in the lifetime array: the lifetime index). Output: list 0, 1, .., 5.

A `prio FUNC VAR N` line (c2force17, the DLL's force_norder at the state point) moves VAR to place N of its class
(non-int: lists 0-1, int: lists 2-5) of the array above; lines apply one after another. The derive reads, on each
compile, which register each candidate got (c2ncol's trace) and which one the original uses (x64metrics' register
map), and proposes only the moves whose relative order decides a register:

  * V wants W and H, processed before V, holds W over V's range: V before H, or H right after V (both: when H wants
    V's register too, a swap, one line for two registers);
  * V wants W, nothing before V holds W, and G, processed after V, holds or wants V's present register R over V's
    range: G before V (R is then taken when V's turn comes);

ranked by the registers they can fix, then by how near the two are in the source's order (same list, then the
smallest priority gap: the moves a source edit can reach first). Each step compiles the top --per-step proposals on top
of the kept lines and keeps the closest (edits, mapcost, byte compare); it stops at the original, when no proposal is
closer, or after --max-compiles. --then-reg runs c2force's register search (search64) on top of the kept lines.
For every kept line the report says what in the source's order it stands for: the priority gap, the list, the tie.

Forced compiles are an oracle: they say what the order would have to be, never a match."""
import argparse
import json
import os
import re
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

INT_CLASSES = (1, 2, 3, 4)          # NColPrioritizeCandidates: (1 << ((type >> 12) & 0x1f)) & 0x1e


# ---------------------------------------------------------------------------------------------- the order rule
def s32(x):
    x &= 0xffffffff
    return x - (1 << 32) if x & 0x80000000 else x


def prio_src(c, st):
    """L+0x48 as NColPrioritizeCandidates computes it (0x10184e2d..0x10184fd3, cold 0x102d07f9): one appearance cursor
    walks the appearance list across every range and block (a block counts the appearances at the cursor that lie in
    it); 32-bit arithmetic, the shift count masked to 5 bits as `shl r, cl` does. None without the data."""
    if not c.get("ranges") or not st or not st.get("blk"):
        return None
    blk = lambda t: st["blk"][t] if 0 <= t < len(st["blk"]) else None      # noqa: E731
    b0, b1 = blk(c["first"]), blk(c["last"])
    if b0 is None or b1 is None:
        return None
    if b0 == b1:
        return s32(st["ntup"] - (c["last"] - c["first"]))
    apps, k, tot = list(c.get("apps") or []), 0, 0
    live = lambda b: st["live"][b] if b < len(st["live"]) else 0           # noqa: E731
    for lo, hi in c["ranges"]:
        bl, bh = blk(lo), blk(hi)
        if bl is None or bh is None:
            return None
        for b in range(bl, bh + 1):
            sh = (2 * depth(st, b)) & 31 if st.get("speed") else 0
            if k < len(apps) and blk(apps[k]) == b:
                n = 0
                while k < len(apps) and blk(apps[k]) == b:
                    n, k = n + 1, k + 1
                tot = s32(tot + s32(s32((st["maxlive"] + 4 - live(b)) * n * 8) << sh))
            else:
                tot = s32(tot - s32(live(b) << sh))
    return tot


def depth(st, b):
    i = b * 13 + 11
    return st["info"][i] if i < len(st.get("info") or []) else 0


def compare(a, b):
    """NColColPriorityCompare on two (prio, index) pairs: < 0 when a is processed first. The priority difference is a
    32-bit subtraction: two priorities 2^31 or more apart compare the wrong way round (the sort is then not a total
    order, and the result depends on qsort's steps)."""
    d = s32(b[0] - a[0])
    return d if d else a[1] - b[1]


def lists_of(rec):
    """{candidate name: list 0..5} for a traced record: ncolsim's inference from the traced order (the state's blocks
    give the locality; the non-integer count of the state point, nf, the class split)."""
    import ncolsim
    try:
        return ncolsim.traced_lists(rec)
    except Exception:          # a record without the state's blocks
        return {}


# --------------------------------------------------------------------------------------------- tracing
def why_specs():
    """c2ncol's per-candidate specs (appearances, ranges, preference window, tie, anti set, index, SYM) with the lifetime
    array's TLS slot of the selected build (the x86-target c2.dll keeps NColor's TLS words 0x38 lower)."""
    import c2ncol
    import c2trace
    st = c2trace.c2build.hooks("ncol_state", None)
    m = re.search(r"=tf([0-9a-f]+)>0", st)
    delta = 0xf698 - int(m.group(1), 16) if m else 0
    return [x.replace("tf640>0", "tf%x>0" % (0xf640 - delta)) for x in c2ncol.why_specs()]


def trace_hooks():
    import c2ncol
    import c2trace
    hk = list(c2ncol.hooks())
    hk[c2ncol.CAND] += "," + ",".join(why_specs())
    st = c2trace.c2build.hooks("ncol_state", None) % dict(nblk=c2ncol.NBLK, ntup=c2ncol.NTUP, ninfo=13 * c2ncol.NBLK)
    nfp = (c2trace.force_point("order") or {}).get("nfp")
    hk.append(st + (",t%s>0" % nfp if nfp else ""))     # the non-integer candidates' count: the class split
    hk.append(c2trace.c2build.hooks("ncol_fn", None))
    hk.append(c2trace.c2build.hooks("ncol_pref", None))
    return hk


def trace_compile(src, cl, keep, reg=(), prio=()):
    """A traced compile with the why-level NColor hooks; reg: (FUNC, VAR, REG) lines, prio: whole `prio` lines.
    -> (log, obj path)."""
    import c2force
    import c2trace
    os.makedirs(keep, exist_ok=True)
    path = None
    if reg or prio:
        path = os.path.join(keep, "c2force.txt")
        c2force.write_force64(path, list(reg), more=list(prio))
    _, _, rc, out, log = c2trace.run_trace(src, trace_hooks(), cl, keep=keep, quiet=True, force=path)
    if rc:
        c2force.compile_failed(out, rc, keep)
    c2force.slim_dir(keep)
    return log, os.path.join(keep, os.path.splitext(os.path.basename(src))[0] + ".obj")


def nf_of(log):
    """{function: the non-integer candidates' count} from the state events' last word (per thread: c2 17.00 compiles
    on worker threads)."""
    import c2ncol
    import c2trace
    out, cur, th = {}, {}, 0
    for ln in log.splitlines():
        if ln.startswith("# thread "):
            th = int(ln.split()[2])
            continue
        if not ln.startswith("E ") or "|" not in ln:
            continue
        head, _, rest = ln.partition("|")
        kind, v = int(head.split()[3]), c2trace._split(rest)
        if kind == c2ncol.FN:
            cur[th] = v[0].strip('"') if v else "?"
        elif kind == c2ncol.STATE and len(v) >= 7 and th in cur:
            try:
                out[cur[th]] = int(v[6], 16)
            except ValueError:
                pass
    return out


def rec_of(log, fname):
    import c2ncol
    fns = [r for r in c2ncol.parse_all(log) if r.get("func") and r["cands"]]
    for test in (lambda n: n == fname, lambda n: n.startswith("?%s@" % fname)):
        hit = [r for r in fns if test(r["func"])]
        if hit:
            r = hit[-1]
            r["nf"] = nf_of(log).get(r["func"], 0)
            return r
    return None


def prio_events(log):
    """[(directive number, 'applied' place a -> b | 'refused' why)] of the DLL's prio lines."""
    out = []
    for ln in log.splitlines():
        m = re.match(r"# c2force (\d+) prio \S+ (\S+) gr \S+ web 0 nrefs 0 benefit 0 prio (-?\d+) -> (-?\d+)", ln)
        if m:
            out.append((int(m.group(1)), m.group(2), "applied", int(m.group(3)), int(m.group(4))))
            continue
        m = re.match(r"# c2force (\d+) refused \S+ prio (\S+): (.*)$", ln)
        if m:
            out.append((int(m.group(1)), m.group(2), "refused", m.group(3), None))
    return out


# ------------------------------------------------------------------------------------------- the proposals
def master(r):
    import c2force
    return c2force.master64(r)


def overlap(a, b):
    return a["first"] <= b["last"] and b["first"] <= a["last"]


def votes_of(orig, mine):
    """{(our register, the original's): instructions} over the shape-aligned rows (x64metrics' pairing, every pair
    counted, not only the majority map: a value the original keeps elsewhere while most of its register's uses agree is
    still seen)."""
    import collections
    import x64metrics as xm
    a, b = xm.keys(orig), xm.keys(mine)
    sa, sb = xm.shape(a), xm.shape(b)
    ra, rb = xm.registers(a), xm.registers(b)
    out = collections.Counter()
    for op, i1, i2, j1, j2 in xm.opcodes(sa, sb):
        if op != "equal":
            continue
        for k in range(i2 - i1):
            for x, y in zip(ra[i1 + k], rb[j1 + k]):
                out[(y, x)] += 1
    return out


def wants_of(rec, pairs, votes=None):
    """{candidate index: [(region, wanted master, weight)]}: every candidate region whose register's master maps to
    another one in x64metrics' register map (derive64's reading, weight 1000 + votes), then every other register the
    aligned rows pair it with (weight = those rows)."""
    out = {}
    for i, c in enumerate(rec["cands"]):
        for g in c["regions"]:
            m = master(g["reg"])
            if not m:
                continue
            ws = {}
            w = pairs.get(m)
            if w and w != m:
                ws[w] = 1000 + (votes or {}).get((m, w), 0)
            for (y, x), n in (votes or {}).items():
                if y == m and x != m and x not in ws:
                    ws[x] = n
            for w, n in sorted(ws.items(), key=lambda t: -t[1]):
                if w.startswith("xmm") == m.startswith("xmm") and w not in ("rsp",):
                    out.setdefault(i, []).append((g, w, n))
    return out


def var_of(rec, i):
    """The DLL's name for candidate i: its row name, with #k when the name is not unique."""
    cs = rec["cands"]
    nm = cs[i]["name"]
    same = [j for j, c in enumerate(cs) if c["name"] == nm]
    return nm if len(same) == 1 else "%s#%d" % (nm, same.index(i) + 1)


def place(rec, i):
    nf = rec.get("nf", 0) or 0
    return i if i < nf else i - nf


def same_class(rec, i, j):
    nf = rec.get("nf", 0) or 0
    return (i < nf) == (j < nf)


def proposals(rec, pairs, lists=None, prios=None, votes=None):
    """[(line, units, why, rank key)]: the moves whose relative order decides a wanted register (module doc)."""
    cs, fname = rec["cands"], rec["func"]
    want = wants_of(rec, pairs, votes)
    wreg = {i: xs[0][1] for i, xs in want.items()}
    have = lambda j: {master(g["reg"]) for g in cs[j]["regions"]} - {None}       # noqa: E731
    out = {}

    def add(mover, to_i, fixes, why, weight):
        """mover goes to the place candidate to_i has now (before it when moving up, right after it when moving
        down: the DLL removes the mover first)."""
        if mover == to_i or not same_class(rec, mover, to_i):
            return
        line = "prio %s %s %d" % (fname, var_of(rec, mover), place(rec, to_i))
        a, b = (mover, to_i) if to_i < mover else (to_i, mover)       # a is moved ahead of b
        gap = source_gap(rec, a, b, lists, prios)
        key = (-len(fixes), -min(weight, 1000), gap[0], gap[1], abs(mover - to_i))
        if line not in out or key < out[line][3]:
            out[line] = (line, sorted(fixes), why, key)

    for i, xs in want.items():
        for g, w, wt in xs:
            holders = [j for j in range(i) if any(master(h["reg"]) == w and overlap(h, g) for h in cs[j]["regions"])]
            for j in holders:
                fixes = {i} | ({j} if wreg.get(j) in have(i) else set())
                add(i, j, fixes, "%s wants %s, held by %s (processed before it)" % (cs[i]["name"], w, cs[j]["name"]), wt)
                add(j, i, fixes, "%s holds %s, which %s wants" % (cs[j]["name"], w, cs[i]["name"]), wt)
            if len(holders) > 1:
                add(i, min(holders), {i}, "%s wants %s: ahead of every holder" % (cs[i]["name"], w), wt)
            if not holders:
                r = master(g["reg"])
                for j in range(i + 1, len(cs)):
                    gj = [h for h in cs[j]["regions"] if overlap(h, g)]
                    if gj and (wreg.get(j) == r or (j not in wreg and any(master(h["reg"]) == r for h in gj))):
                        add(j, i, {i} | ({j} if wreg.get(j) == r else set()),
                            "%s takes %s first, so %s goes on to %s" % (cs[j]["name"], r, cs[i]["name"], w), wt)
    return sorted(out.values(), key=lambda p: p[3])


def source_gap(rec, a, b, lists, prios):
    """How far the source's order is from putting candidate a before b: (0 same list, 1 another list, 2 unknown;
    the priority a needs more, ties by lifetime index counted)."""
    cs = rec["cands"]
    if not lists or cs[a]["name"] not in lists or cs[b]["name"] not in lists:
        return (2, 0)
    la, lb = lists[cs[a]["name"]], lists[cs[b]["name"]]
    if la != lb:
        return (1, abs(la - lb))
    pa, pb = (prios or {}).get(a), (prios or {}).get(b)
    if pa is None or pb is None:
        return (0, 0)
    ia, ib = cs[a].get("index", a), cs[b].get("index", b)
    return (0, max(0, pb - pa + (1 if ia > ib else 0)))


def explain(rec, a, b):
    """What in NColPrioritizeCandidates' order puts b before a, and what a source would change to put a first."""
    import ncolsim
    cs, st = rec["cands"], rec.get("state") or {}
    lists = lists_of(rec)
    A, B = cs[a], cs[b]
    la, lb = lists.get(A["name"]), lists.get(B["name"])
    names = {0: "non-int local", 1: "non-int global", 2: "int local", 3: "int global", 4: "int local, constant def",
             5: "int global, constant def"}
    pa, pb = s32(A["prio"] or 0), s32(B["prio"] or 0)
    ia, ib = A.get("index"), B.get("index")
    head = "%s (list %s %s, prio %d, index %s) before %s (list %s %s, prio %d, index %s)" % (
        A["name"], la, names.get(la, "?"), pa, ia, B["name"], lb, names.get(lb, "?"), pb, ib)
    if la is None or lb is None:
        return head + ": lists unknown"
    if la != lb:
        if la == 2 and lb == 3 or la == 3 and lb == 2:
            hint = "locality (a local is one block, first to last tuple) or NColMdAdjustPriority's move into list 2"
        elif {la, lb} & {4, 5}:
            hint = "one definition from constants only (lists 4 / 5) or not"
        else:
            hint = "the type class (non-int lists come first) or locality"
        return head + ": another list; no priority crosses lists, the source must change %s" % hint
    if pa == pb:
        return head + ": tied; the lifetime index decides (the lower first): the order of first references / declarations"
    gap = pb - pa + (1 if (ia or 0) > (ib or 0) else 0)
    if la in (0, 2, 4):
        return head + ": locals sort by length; %s must be %d tuple(s) shorter (or %s longer)" % (
            A["name"], gap, B["name"])
    best = None
    if st.get("blk") and A.get("ranges"):
        blk = lambda t: ncolsim.blockof(st, t)            # noqa: E731
        for lo, hi in A["ranges"]:
            if blk(lo) is None or blk(hi) is None:
                continue
            for bb in range(blk(lo), blk(hi) + 1):
                sh = 2 * depth(st, bb) if st.get("speed") else 0
                live = st["live"][bb] if bb < len(st["live"]) else 0
                has = any(blk(x) == bb for x in A.get("apps") or [])
                w = ((st["maxlive"] + 4 - live) * 8) << sh
                first = w + (0 if has else live << sh)          # the first appearance also removes the -live
                n = 1 if first >= gap else 1 + -(-(gap - first) // w) if w > 0 else None
                if n and (best is None or n < best[0]):
                    best = (n, bb, w)
    if best is None:
        return head + ": priority gap %d" % gap
    return head + ": priority gap %d; e.g. %d appearance(s) more of %s in block %d (each worth %d)" % (
        gap, best[0], A["name"], best[1], best[2])


# ------------------------------------------------------------------------------------------------- search
def search(src, cl, keep, fname, score, max_compiles=40, per_step=8, given=(), reg=(), say=print):
    """The greedy search (module doc). score(obj, fname) -> metrics (edits, mapcost, regpairs, errors) or None.
    -> dict(lines, metrics, rec, base metrics, compiles, trials)."""
    n = [0]
    cache = {}

    def trial(lines):
        t = tuple(lines)
        if t not in cache:
            if n[0] >= max_compiles:
                return None
            n[0] += 1
            log, obj = trace_compile(src, cl, os.path.join(keep, "try%d" % n[0]), reg, lines)
            rec = rec_of(log, fname)
            m = score(obj, rec["func"] if rec else fname)
            ev = prio_events(log)
            cache[t] = (m, rec, ev)
        return cache[t]

    def k(m):
        return (m["edits"], m["mapcost"], len(m.get("errors") or []))
    lines = list(given)
    r0 = trial(lines)
    if r0 is None or r0[0] is None or r0[1] is None:
        sys.exit("derive_prio: the base compile has no NColor record or listing for %s" % fname)
    cm, crec = r0[0], r0[1]
    m0, rec0 = cm, crec
    say("# base: edits %d shape %d mapcost %d%s" % (cm["edits"], cm["edits_noreg"], cm["mapcost"], state_of(cm)))
    tried = []

    def step(options):
        """Compile each option (a whole list of lines with its note); -> the best (lines, metrics, rec) or None."""
        best = None
        for cand, why in options:
            r = trial(cand)
            if r is None:
                break
            m, rec, ev = r
            last = cand[-1] if cand else ""
            ok = [e for e in ev if e[2] == "applied" and e[1] == last.split()[2].split("#")[0]] if last else []
            tried.append(dict(lines=cand, why=why, edits=m["edits"] if m else None, applied=bool(ok)))
            say("#   try %-44s %s -> %s" % (" | ".join(x.split(None, 2)[2] for x in cand), why,
                                            "edits %d mapcost %d%s" % (m["edits"], m["mapcost"], state_of(m))
                                            if m else "no listing"))
            if m is not None and rec is not None and (best is None or k(m) < k(best[1])):
                best = (cand, m, rec)
            if m is not None and not m["edits"] and not m.get("errors"):
                break
        return best

    while (cm["edits"] or cm.get("errors")) and n[0] < max_compiles:
        lists = lists_of(crec)
        prios = {i: s32(c["prio"]) for i, c in enumerate(crec["cands"]) if c.get("prio") is not None}
        props = [p for p in proposals(crec, cm["regpairs"], lists, prios, cm.get("votes")) if p[0] not in lines]
        best = step([(lines + [p[0]], p[2]) for p in props[:per_step]]) if props else None
        if best is None or k(best[1]) >= k(cm):
            # the places of the kept lines one or two either way (a move that went too far or not far enough: the
            # register it was for is right, a neighbour's is not), the latest line first
            near = []
            for j in range(len(lines) - 1, len(given) - 1, -1):
                f = lines[j].split()
                for dlt in (-1, 1, -2, 2, -3, 3) if j == len(lines) - 1 else (-1, 1):
                    to = int(f[3]) + dlt
                    if to >= 0:
                        near.append((lines[:j] + [" ".join(f[:3] + [str(to)])] + lines[j + 1:],
                                     "line %d's place %+d" % (j + 1, dlt)))
            best2 = step(near[:max(per_step, 6)]) if near else None
            if best2 is not None and (best is None or k(best2[1]) < k(best[1])):
                best = best2
            if best is None or k(best[1]) >= k(cm):
                if not props:
                    say("# no proposal: no wanted register is decided by the order of two candidates")
                break
        lines, cm, crec = list(best[0]), best[1], best[2]
        say("# kept: %s  (edits %d mapcost %d%s)" % (" | ".join(lines), cm["edits"], cm["mapcost"], state_of(cm)))
    return dict(lines=lines, metrics=cm, rec=crec, base=m0, rec0=rec0, compiles=n[0], trials=tried)


def state_of(m):
    if m is None:
        return ""
    if m.get("state"):
        return ", " + m["state"]
    if "errors" in m:
        return ", bytes " + ("MATCH" if not m["errors"] else "differ")
    return ""


def notes_for(res):
    """Per kept line, what in the unforced order it overrides (explain) and the pair it reorders."""
    out = []
    rec0 = res["rec0"]
    names = [c["name"] for c in rec0["cands"]]
    order = list(range(len(names)))
    for ln in res["lines"]:
        f = ln.split()
        var, to = f[2], int(f[3])
        base = var.split("#")[0]
        nth = int(var.split("#")[1]) if "#" in var else 1
        idx = [i for i in order if names[i] == base]
        if len(idx) < nth:
            out.append((ln, "not in the base order"))
            continue
        me = idx[nth - 1]
        nf = rec0.get("nf", 0) or 0
        pos = order.index(me)
        lo = 0 if pos < nf else nf
        order.pop(pos)
        order.insert(lo + to, me)
        new = order.index(me)
        if new < pos:          # moved ahead of the one now right after it
            other = order[new + 1]
            out.append((ln, explain(rec0, me, other)))
        elif new > pos:        # moved behind the one now right before it
            other = order[new - 1]
            out.append((ln, explain(rec0, other, me)))
        else:
            out.append((ln, "no move"))
    return out


# ------------------------------------------------------------------------------------------------- drivers
def rows86(rows):
    """x86 rows in x64metrics' spelling: 32-bit registers as their 64-bit masters (derive17's rows_of), relocated
    operands' notes dropped."""
    import derive17
    out = derive17.rows_of([re.sub(r"\s*;.*$", "", t) for _o, t in rows])
    return [(o, re.sub(r"^call (?:0x[0-9a-f]+|\d+|<target>)$", "call <target>", t)) for o, t in out]


def listing(obj, fname, x86):
    """Our function's rows (offset, text) in x64metrics' spelling, or None."""
    import c2force
    if not x86:
        f = getattr(c2force, "obj_func64_orig", c2force.obj_func64)(obj, fname)     # (--then-reg wraps it)
        return f[2] if f else None
    import c2force17
    rows = c2force17.functions(obj).get(fname)
    return rows86(rows) if rows else None


def run_x64(a, cl):
    """--c2 17.00 (x64) or --c2 17.00-x86 with a source file and an original listing (or, x64 only, an image)."""
    import c2force
    import c2trace
    import x64check
    import x64metrics
    src = os.path.abspath(a.src)
    pe, va, size = None, None, None
    if a.image:
        pe, va = x64check.Pe(a.image), int(a.va, 16)
        size = a.size
        if not size:
            import lift2il64
            size = (lift2il64.index(lift2il64.Image(a.image)).get(va) or {}).get("size")
        orig = [(o, k.strip()) for o, k in x64check.listing(pe.read(va, size), va)]
    elif a.asm_vs:
        orig = c2force.orig_rows64(a.asm_vs)
    else:
        sys.exit("derive_prio: give the original (--asm-vs, or --image/--va)")

    x86 = c2trace.c2build.get("arch") != "x64"
    if x86:
        import derive17
        orig = rows86(orig)
        w64 = c2force.write_force64

        def write_force(p, directives, slots=(), colours=(), more=()):     # reg lines with the 32-bit names
            w64(p, [(fn, v, derive17.R2E.get(r, r)) for fn, v, r in directives], slots, colours, more)
        c2force.write_force64 = write_force

    def score(obj, fname):
        rows = listing(obj, fname, x86)
        if rows is None:
            return None
        m = x64metrics.metrics(orig, rows)
        m["votes"] = votes_of(orig, rows)
        if pe is not None and not x86:
            f = getattr(c2force, "obj_func64_orig", c2force.obj_func64)(obj, fname)
            m["errors"] = x64check.compare(f[0], pe, f[1], va, size)
        return m
    import c2ncol
    log0, obj0 = trace_compile(src, cl, os.path.join(a.keep, "name"))
    fname = next((r["func"] for r in c2ncol.parse_all(log0) if r.get("func") and r["cands"] and
                  (r["func"] == a.func or r["func"].startswith("?%s@" % a.func))), None)
    if fname is None:
        sys.exit("derive_prio: no NColor run for %s" % a.func)
    return src, cl, fname, score


def run_x86(a):
    import derive17
    repo = os.path.abspath(a.repo)
    derive17.load(repo)
    from derive17 import check, coff, markers, target, x64metrics
    import c2force
    image = target.Image(os.path.join(repo, "work", "target", "c2.dll"))
    va = int(a.va, 16)
    f = image.by_va[va]
    if a.file:
        path = os.path.relpath(os.path.abspath(a.file), repo)
    else:
        marks, _ = markers.read(repo)
        if va not in marks:
            sys.exit("derive_prio: no marker for 0x%08x in %s/src" % (va, repo))
        path = marks[va][2]
        path = path if path.startswith("src") else os.path.join("src", path)
    src = os.path.join(repo, path)
    cl = derive17.cl_flags(repo, path)
    orig = derive17.rows_of(check.lines(image, image.bytes(va, f.size), va))
    w64 = c2force.write_force64

    def write_force(p, directives, slots=(), colours=(), more=()):
        w64(p, [(fn, v, derive17.R2E.get(r, r)) for fn, v, r in directives], slots, colours, more)
    c2force.write_force64 = write_force

    def score(obj, fname):
        code = coff.Object(obj).functions.get(fname)
        if code is None:
            return None
        rows = derive17.rows_of(derive17.ours_lines(image, code))
        m = x64metrics.metrics(orig, rows)
        m["votes"] = votes_of(orig, rows)
        state, why = check.judge(image, f, code)
        m["errors"] = [] if state == "exact" else (why[:1] or ["differs"])
        m["state"] = state
        return m
    log0, obj0 = trace_compile(src, cl, os.path.join(a.keep, "name"))
    code0 = check.pick(image, coff.Object(obj0), f)
    if code0 is None:
        sys.exit("derive_prio: %s compiles no function that stands for 0x%08x" % (path, va))
    return src, cl, code0.name, score


def main(argv=None):
    if "--repo" in (sys.argv[1:] if argv is None else argv):
        os.environ["C2_BUILD"] = "17.00.61030-x86"      # MSVC-2012-Decomp: c2.dll is x86 code (before c2build loads)
    import c2trace                  # c2build takes --c2 out of sys.argv here
    argv = sys.argv[1:] if argv is None else argv
    tool, cl = c2trace.split_cl(argv)
    ap = argparse.ArgumentParser(usage=__doc__.split("\n\n")[1][7:])
    ap.add_argument("src", nargs="?")
    ap.add_argument("--func")
    ap.add_argument("--asm-vs")
    ap.add_argument("--image")
    ap.add_argument("--va")
    ap.add_argument("--size", type=int)
    ap.add_argument("--repo", help="MSVC-2012-Decomp: src is then the function's VA (x86, the project's check)")
    ap.add_argument("--file", help="with --repo: compile this file instead of the marker's")
    ap.add_argument("--max-compiles", type=int, default=40)
    ap.add_argument("--per-step", type=int, default=8)
    ap.add_argument("--then-reg", action="store_true", help="c2force's register search on top of the kept lines")
    ap.add_argument("--given", action="append", default=[], help="a prio line to start from (repeatable)")
    ap.add_argument("--write")
    ap.add_argument("--keep")
    ap.add_argument("--json")
    a = ap.parse_args(tool)
    a.keep = os.path.abspath(a.keep) if a.keep else tempfile.mkdtemp(prefix="derive_prio_")
    if a.repo:
        a.va = a.va or a.src
        src, cl, fname, score = run_x86(a)
    else:
        if not a.src or not a.func:
            sys.exit("derive_prio: give SRC --func F, or --repo REPO VA")
        src, cl, fname, score = run_x64(a, cl)
    import c2force
    res = search(src, cl, a.keep, fname, score, a.max_compiles, a.per_step, a.given)
    m, m0 = res["metrics"], res["base"]
    print("# %s: %d candidate(s) (%d non-int); base edits %d mapcost %d%s -> prio edits %d mapcost %d%s, %d compile(s)" % (
        fname, len(res["rec0"]["cands"]), res["rec0"].get("nf", 0), m0["edits"], m0["mapcost"], state_of(m0),
        m["edits"], m["mapcost"], state_of(m), res["compiles"]))
    for ln, why in notes_for(res):
        print(ln)
        print("#   %s" % why)
    out = dict(func=fname, base=dict(edits=m0["edits"], mapcost=m0["mapcost"], state=state_of(m0).strip(", ")),
               prio=dict(edits=m["edits"], mapcost=m["mapcost"], state=state_of(m).strip(", ")), lines=res["lines"],
               notes=[w for _l, w in notes_for(res)], compiles=res["compiles"], trials=res["trials"])
    regl = []
    if a.then_reg and (m["edits"] or m.get("errors")):
        cm64 = c2force.compile64
        prio_lines = list(res["lines"])

        def compile_with_prio(src_, cl_, keep_, directives=None, slots=(), colours=(), more=()):
            return cm64(src_, cl_, keep_, directives if directives is not None else [], slots, colours,
                        list(more) + prio_lines)
        c2force.compile64 = compile_with_prio

        def fx_score(fx):
            return None if fx is None else fx[-1]
        log1, obj1 = compile_with_prio(src, cl, os.path.join(a.keep, "reg-base"))
        rec1 = c2force.ncol_rec(log1, fname)
        sc = lambda obj: score(obj, fname)                 # noqa: E731
        c2force.obj_func64_orig = c2force.obj_func64
        c2force.obj_func64 = lambda obj, fn: (None, None, None, sc(obj)) if os.path.exists(obj) else None
        d, mr, nr = c2force.search64(src, cl, os.path.join(a.keep, "reg"), fname, rec1, sc(obj1), fx_score,
                                     max(10, a.max_compiles - res["compiles"]), say=lambda t: None)
        c2force.obj_func64 = c2force.obj_func64_orig
        regl = ["reg %s %s %s" % x for x in c2force.dirs_of(fname, d)]
        print("# then the register search (%d compile(s)): edits %d mapcost %d%s" % (nr, mr["edits"], mr["mapcost"],
                                                                                 state_of(mr)))
        for x in regl:
            print(x)
        out["then_reg"] = dict(lines=regl, edits=mr["edits"], mapcost=mr["mapcost"], state=state_of(mr).strip(", "))
    if a.write:
        with open(a.write, "w") as fh:
            fh.write("# c2force directives derived by derive_prio.py (an oracle's input, never a match)\n")
            fh.writelines(x + "\n" for x in res["lines"] + regl)
    if a.json:
        json.dump(out, open(a.json, "w"), indent=1)
    done = not (m["edits"] or m.get("errors"))
    return 0 if done else 5


if __name__ == "__main__":
    sys.exit(main())
