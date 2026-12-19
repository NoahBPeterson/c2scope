#!/usr/bin/env python3
"""c2's profile-guided block order (pogoopt.obj, cl 17.00.61030), re-implemented from the disassembly; docs/c2/layout.md
"Profile-guided block order".

  tools/pgolayout.py predict BLOCKS.json [--prob B=P ...]    the order for a c2force `blocks` listing and branch odds
  tools/pgolayout.py search BLOCKS.json [--tries N]          per function: the order with every branch 50/50, and
                                                             branch odds that give the marker's proven order, if any

BLOCKS.json: rows of {va, name, order (the proven ORDER, optional), blocks: [{n, end, to}]}, as
tools/pgolayout_trace.py forced writes them (c2force17's `# c2force block` lines: instrs, jcc/jmp/falls/ends, -> T).

PogoOptBuildRuns: PogoOptPrepTraceFormation -> PogoOptFormTracesCoreImpact (seeds by count, grown by
PogoOptFindBestSuccessorFull / PogoOptFindBestPredecessorFull) -> PogoOptSplitTraces (live / dead) ->
PogoOptReorderTracesImpactAffinityMod (live trace order) -> PogoOptSeparateDeadTraces (dead: stay / cold).
A graph: blocks 0..n-1 in lexical order, 0 the entry block, n-1 the exit block; count[b]; succ[b] = [(dst, count)]
in c2's successor-list order (the latest target first). Checked on 453 functions of real profiled links
(tools/pgolayout_trace.py): the order of the live blocks is c2's in all 453."""
import itertools
import json
import random
import sys

MINPCT = 0x33


class Graph:
    def __init__(self, n, count, succ, used=None, backedge=None, predorder=None):
        self.n, self.count, self.succ = n, list(count), [list(s) for s in succ]
        self.pred = [[] for _ in range(n)]
        for b in range(n):
            for d, c in self.succ[b]:
                self.pred[d].append((b, c))
        if predorder:                          # c2's own order of each predecessor list
            for d in range(n):
                if d in predorder:
                    rank = {p: k for k, p in enumerate(predorder[d])}
                    self.pred[d].sort(key=lambda pc: rank.get(pc[0], 1 << 30))
        self.dom = dominators(n, self.succ)
        self.used0 = set(used) if used is not None else {0, n - 1}
        self.back = set(backedge) if backedge is not None else prep_backedge(self)


def dominators(n, succ, root=0):
    """dom[b] = the set of blocks that dominate b (b itself included); unreachable blocks: all blocks."""
    preds = [[] for _ in range(n)]
    for b in range(n):
        for d, _c in succ[b]:
            preds[d].append(b)
    full = set(range(n))
    dom = [set(full) for _ in range(n)]
    dom[root] = {root}
    changed = True
    while changed:
        changed = False
        for b in range(n):
            if b == root:
                continue
            ps = [dom[p] for p in preds[b]]
            new = (set.intersection(*ps) if ps else set(full)) | {b}
            if new != dom[b]:
                dom[b], changed = new, True
    return dom


def prep_backedge(g):
    """PogoOptPrepTraceFormation 10215480: a block with one predecessor, later than it, and one successor, whose
    lexical predecessor has a successor in (b, p]."""
    out = set()
    for b in range(1, g.n):
        if len(g.pred[b]) == 1 and len(g.succ[b]) == 1:
            p = g.pred[b][0][0]
            if p > b and any(b < d <= p for d, _c in g.succ[b - 1]):
                out.add(b)
    return out


def isback(g, frm, to):
    """The loop-closing test of both searches: `to` is at or before `frm` and is flagged or dominates it."""
    return to <= frm and (to in g.back or to in g.dom[frm])


def best_succ(g, used, b, first, last, minpct=MINPCT):
    """PogoOptFindBestSuccessorFull 10214590."""
    if g.count[b] == 0:
        best = None
        for s, _c in g.succ[b]:
            if g.count[s] != 0 or len(g.pred[s]) != 1 or s in used or not first <= s <= last:
                continue
            if s <= b and (s in g.back or s in g.dom[b]):
                continue
            if s == b + 1:
                return s
            best = s
        return best
    sawback, nsucc, best = False, 0, None
    for s, c in g.succ[b]:
        nsucc += 1
        if s <= b and (s in g.back or s in g.dom[b]):
            sawback = True
            continue
        if s in used or not first <= s <= last or s in g.back or c <= 0 or g.count[s] <= 0:
            continue
        top = c                              # the heaviest unused way into s must be this arc
        win = True
        for p, pc in g.pred[s]:
            if p in used:
                continue
            if pc > top and (s > p or s not in g.dom[p]):
                top, win = pc, False
        if not win:
            continue
        if best is not None and c <= best[1]:
            continue
        best = (s, c)
    if best is None:
        return None
    if sawback or nsucc != 2:
        return best[0]
    if g.count[b] <= 0:
        return None
    return best[0] if best[1] * 100 // g.count[b] >= minpct else None


def best_pred(g, used, b, first, last, minpct=MINPCT):
    """PogoOptFindBestPredecessorFull 10214310."""
    if g.count[b] == 0:
        found = None
        for p, _c in g.pred[b]:
            if g.count[p] != 0 or len(g.succ[p]) != 1 or p in used or not first <= p <= last:
                continue
            if b <= p and (b in g.back or b in g.dom[p]):
                continue
            if p + 1 == b:
                return p
            found = p
        return found
    sawback, best = False, None
    for p, c in g.pred[b]:
        if b <= p and (b in g.back or b in g.dom[p]):
            sawback = True
            continue
        if p in used or not first <= p <= last or c <= 0:
            continue
        top, win = c, True
        for s, sc in g.succ[p]:
            if s in used:
                continue
            if sc > top and (s > p or (s not in g.back and s not in g.dom[p])):
                top, win = sc, False
        if not win:
            continue
        if p in g.back:
            return p
        if best is not None and c <= best[1]:
            continue
        best = (p, c)
    if best is None:
        return None
    p = best[0]
    if sawback or len(g.succ[p]) != 2:
        return p
    if g.count[p] <= 0:
        return None
    return p if best[1] * 100 // g.count[p] >= minpct else None


def form_traces(g, used, first, last, minpct=MINPCT):
    """PogoOptFormTracesCoreImpact 10214950 -> traces (lists of blocks) in seed order."""
    scratch = [b for b in range(first, last + 1) if b not in used]
    if not scratch:
        return []
    skip = 1 if first == 1 else 0
    n = len(scratch)
    if n > 1:                                  # PogoQuickSortBlocks(scratch, skip, n - skip - 1): by count, then number
        lo, hi = skip, n - skip - 1
        scratch[lo:hi + 1] = sorted(scratch[lo:hi + 1], key=lambda b: (-g.count[b], b))
    traces = []
    for seed in scratch:
        if seed in used:
            continue
        tr, cur = [], seed
        while cur is not None:
            tr.append(cur)
            used.add(cur)
            cur = best_succ(g, used, cur, first, last, minpct)
        cur = best_pred(g, used, seed, first, last, minpct)
        while cur is not None:
            tr.insert(0, cur)
            used.add(cur)
            cur = best_pred(g, used, cur, first, last, minpct)
        traces.append(tr)
    return traces


def reorder(g, live, branch_ends=None):
    """PogoOptReorderTracesImpactAffinityMod 102158d0 (cl 17.00): the trace holding the entry's successor first, then
    repeatedly the trace with the most count on arcs from placed traces (plus the arc from the last placed block when
    it ends in a jump); a trace entered from block 0 goes at once. Ties: the earlier seed. (The 0x595-tuple rule is
    not modelled.)"""
    if not live:
        return []
    tof = {b: k for k, t in enumerate(live) for b in t}
    entry_succ = g.succ[0][0][0] if g.succ[0] else None
    lst = list(range(len(live)))
    out, placed = [], set()
    e = tof.get(entry_succ)
    if e is not None:
        lst.remove(e)
        out.append(e)
        placed.add(e)
    cur = 0
    while lst:
        pick, wts = None, {}
        for k in lst:
            w = 0
            for b in live[k]:
                for p, c in g.pred[b]:
                    if g.count[p] == 0:
                        continue
                    if p not in tof:
                        if p == 0:
                            pick = k
                            break
                    elif tof[p] in placed:
                        w += c
                if pick is not None:
                    break
            if pick is not None:
                break
            first = live[k][0]
            for d, c in g.succ[cur]:
                if d == first:
                    if branch_ends is None or cur in branch_ends:
                        w += c
                    break
            wts[k] = w
        if pick is None:
            pick = lst[0]
            for k in lst[1:]:
                if wts[k] > wts[pick]:
                    pick = k
        lst.remove(pick)
        out.append(pick)
        placed.add(pick)
        cur = live[pick][-1]
    return [live[k] for k in out]


# ---- the cold split: PogoOptSeparateDeadTraces 10215d00, PogoOptInitSeparation 10214c00 and
# ---- PogoOptShouldSeparateDeadTrace 10215e90 (MSVC-2012-Decomp src/pogoopt/deadtrace.cpp). They run after
# ---- PogoOptReorderTrace has moved the live traces: the code is the entry, the live traces, then every other block
# ---- in lexical order.

BYTES = 3        # bytes of one instruction that is not a branch, when only instruction counts are known


class Code:
    """What the cold split reads of each flow-graph block: code[b] = (instructions, bytes of those other than the
    closing branch, how it ends: 'jcc' / 'jmp' / 'falls' / 'ends' (a return), the branch target)."""

    def __init__(self, code):
        self.code = code

    @classmethod
    def from_rows(cls, n, rows):
        """From a c2force `blocks` listing (instruction counts only: BYTES each)."""
        code = [(0, 0, "falls", None)] * n
        for i, r in enumerate(rows):
            end = r["end"]
            tgt = r["to"] + 1 if r.get("to") is not None and r["to"] >= 0 else n - 1
            br = end in ("jcc", "jmp")
            code[i + 1] = (r["n"], (r["n"] - br) * BYTES, end, tgt if br else None)
        return cls(code)


def separate_dead(g, code, placed):
    """-> separate(trace) for the dead traces, given the blocks placed so far (entry and live traces, in order).

    PogoOptInitSeparation: a running byte offset from 1 over the code (a jcc 6, a jmp 5) is kept on each label and
    branch; the trailing blocks with no count (the exit block's count is zeroed first), here every block not placed,
    lose theirs, and deadStart is where they start. PogoOptSeparateDeadTraces: a one-block trace that starts with a
    jmp or a return, or holds no instruction, stays; each other trace is separated when should_separate says so."""
    pset = set(placed)
    rest = [b for b in range(g.n) if b not in pset]
    lab, br, off = {}, {}, 1
    for b in placed:
        n, body, end, _t = code.code[b]
        lab[b] = off
        off += body
        if end in ("jcc", "jmp"):
            br[b] = off
            off += 6 if end == "jcc" else 5
    dead_start = off
    prev = {b: (placed[-1] if k == 0 else rest[k - 1]) for k, b in enumerate(rest)}

    def sep(t):
        n, body, end, _t = code.code[t[0]]
        if len(t) == 1 and (n == 0 or (n == 1 and end in ("jmp", "ends"))):
            return False
        return should_separate(g, code, t, lab, br, dead_start, prev[t[0]])
    return sep


def should_separate(g, code, t, lab, br, dead_start, prev):
    """PogoOptShouldSeparateDeadTrace: separated when nothing numbered branches into the trace, or when the bytes it
    would cost in the cold section are over 10: its own code; a branch out of it to live code 2 bytes when the target
    is within 128 bytes of deadStart, else 5 (jmp) / 6 (jcc), and a jmp to a live return block that block's code; a
    branch to a dead block other than the trace's next one 5 / 6; less 3 (jmp) / 4 (jcc) for each live branch into it
    within 128 bytes of deadStart; less 5 when the block before it in the code has a count and does not end in a jmp
    or a return."""
    near = lambda off: abs(dead_start - off) < 0x80   # noqa: E731
    total, saw = 0, False
    for k, b in enumerate(t):
        for p, _c in g.pred[b]:                        # the label's references: numbered branches into b
            n, body, end, tgt = code.code[p]
            if tgt == b and p in br:
                saw = True
                if near(br[p]):
                    total -= 3 if end == "jmp" else 4
        n, body, end, tgt = code.code[b]
        total += body
        if end in ("jcc", "jmp"):
            if tgt in lab:
                sz = 2 if near(lab[tgt]) else (5 if end == "jmp" else 6)
                tn, tbody, tend, _tt = code.code[tgt]
                if end == "jmp" and tend == "ends":
                    sz = tbody                         # a jmp to a return: the return's code is copied
                total += sz
            elif k + 1 >= len(t) or tgt != t[k + 1]:
                total += 5 if end == "jmp" else 6
    if not saw:
        return True
    if g.count[prev] != 0 and code.code[prev][2] in ("jcc", "falls"):
        total -= 5
    return total > 10


def layout(g, minpct=MINPCT, flaky=False, separate=None, code=None):
    """The order PogoOptBuildRuns gives: (blocks in order, the first cold block or None, traces). separate(trace) ->
    True when a dead trace goes to the cold section (PogoOptShouldSeparateDeadTrace); with `code` (a Code), c2's own
    byte score decides; with neither, no trace is separated."""
    used = set(g.used0)
    traces = form_traces(g, used, 0, g.n - 1, minpct)
    live, dead = [], []
    for t in traces:
        isdead = g.count[t[0]] == 0 and (not flaky or all(g.count[b] == 0 for b in t))
        (dead if isdead else live).append(t)
    order = [0]
    for t in reorder(g, live):
        order += t
    if code is not None:
        separate = separate_dead(g, code, order)
    stay, sep = [], []
    for t in dead:
        (sep if separate and separate(t) else stay).append(t)
    for t in stay + sep:
        order += t
    cold = sep[0][0] if sep else None
    rest = [b for b in range(g.n) if b not in set(order)]
    return order + rest, cold, traces


# ---- c2force `blocks` listings -> graphs (the listing's block k is flow-graph block k + 1) ----

GRID = (0.0, 0.02, 0.2, 0.5, 0.8, 0.98, 1.0)


def cfg(rows):
    """-> n, successor lists (latest target first), the jcc blocks as (block, jump target, next)."""
    m = len(rows)
    n, ex = m + 2, m + 1
    succ = [[1]] + [[] for _ in range(m)] + [[]]
    jcc = []
    for i, r in enumerate(rows):
        b, nxt = i + 1, i + 2
        tgt = r["to"] + 1 if r.get("to") is not None and r["to"] >= 0 else ex
        if r["end"] == "jcc":
            succ[b] = sorted({tgt, nxt}, reverse=True)
            if tgt != nxt:
                jcc.append((b, tgt, nxt))
        elif r["end"] == "jmp":
            succ[b] = [tgt]
        elif r["end"] == "falls":
            succ[b] = [nxt]
        else:                                   # ends: a return (a switch's cases are not in the listing)
            succ[b] = [ex]
    return n, succ, jcc


def solve(a, rhs):
    """Gaussian elimination with partial pivoting; None if singular."""
    n = len(rhs)
    m = [row[:] + [rhs[i]] for i, row in enumerate(a)]
    for c in range(n):
        p = max(range(c, n), key=lambda r: abs(m[r][c]))
        if abs(m[p][c]) < 1e-12:
            return None
        m[c], m[p] = m[p], m[c]
        for r in range(n):
            if r != c and m[r][c]:
                f = m[r][c] / m[c][c]
                for k in range(c, n + 1):
                    m[r][k] -= f * m[c][k]
    return [m[i][n] / m[i][i] for i in range(n)]


def counts(n, succ, prob, total=10000):
    """Block and arc counts for prob {block: (p of the jump, target, next)}; None if the flow does not converge."""
    P = [[0.0] * n for _ in range(n)]
    for b in range(n):
        if b in prob:
            p, t, f = prob[b]
            P[b][t] += p
            P[b][f] += 1 - p
        elif succ[b]:
            P[b][succ[b][0]] += 1.0
    a = [[(1.0 if i == j else 0.0) - P[j][i] for j in range(n)] for i in range(n)]
    x = solve(a, [total] + [0.0] * (n - 1))
    if x is None or max(x) > 1e12 or min(x) < -1e-6:
        return None
    return [int(round(v)) for v in x], [[(d, int(round(x[b] * P[b][d]))) for d in succ[b]] for b in range(n)]


def predict(rows, prob=None):
    """The ORDER text (listing numbers, '/' before the cold part) for branch odds prob {block: p of its jump}
    (default 0.5), or None. The cold split is c2's byte score (should_separate) with BYTES per instruction."""
    prob = prob or {}
    n, succ, jcc = cfg(rows)
    c = counts(n, succ, {b: (prob.get(b, 0.5), t, f) for b, t, f in jcc})
    if c is None:
        return None
    g = Graph(n, c[0], c[1])
    order, cold, _ = layout(g, code=Code.from_rows(n, rows))
    out, cut = [], None
    for b in order:
        if b == cold:
            cut = len(out)
        if 1 <= b <= len(rows):
            out.append(b - 1)
    if cut:
        return ",".join(map(str, out[:cut])) + "/" + ",".join(map(str, out[cut:]))
    return ",".join(map(str, out))


def flat(t):
    return t.replace("/", ",") if t else t


def loose(t, rows):
    """The order without the cold split and without one-instruction blocks: prove_layout cannot place those (a lone
    jump, or an instruction c2 may drop), so a marker's order fixes them only by its own convention."""
    return None if t is None else [int(x) for x in flat(t).split(",") if rows[int(x)]["n"] > 1]


def search(rows, want, tries=4000, rng=None):
    """Branch odds (from GRID) under which the model gives `want`: (odds for the exact order, odds for the loose one)."""
    rng = rng or random.Random(1)
    _n, _s, jcc = cfg(rows)
    bs = [b for b, _t, _f in jcc]
    if len(GRID) ** len(bs) <= tries:
        space = (dict(zip(bs, ps)) for ps in itertools.product(GRID, repeat=len(bs)))
    else:
        space = ({b: rng.choice(GRID) for b in bs} for _ in range(tries))
    found = near = None
    lw = loose(want, rows)
    for pr in space:
        t = predict(rows, pr)
        if t is None:
            continue
        if near is None and loose(t, rows) == lw:
            near = pr
        if t == want:
            return pr, near
    return found, near


def main():
    if len(sys.argv) < 3 or sys.argv[1] not in ("predict", "search"):
        sys.exit(__doc__)
    data = [r for r in json.load(open(sys.argv[2])) if r.get("blocks")]
    if sys.argv[1] == "predict":
        prob = {}
        for k, x in enumerate(sys.argv):
            if x == "--prob":
                b, p = sys.argv[k + 1].split("=")
                prob[int(b) + 1] = float(p)
        for r in data:
            print(r["va"], r.get("name", ""), predict(r["blocks"], prob))
        return
    tries = int(sys.argv[sys.argv.index("--tries") + 1]) if "--tries" in sys.argv else 4000
    st = dict(functions=0, guess=0, guess_loose=0, found=0, found_loose=0)
    for r in data:
        rows, want = r["blocks"], r.get("order")
        if not want or len(rows) != len(flat(want).split(",")):
            continue
        st["functions"] += 1
        g = predict(rows)
        st["guess"] += g == want
        st["guess_loose"] += g is not None and loose(g, rows) == loose(want, rows)
        f, near = search(rows, want, tries)
        st["found"] += f is not None
        st["found_loose"] += near is not None
        print("%s %3d blocks %2d jcc  want %-30s 50/50 %-30s %s" % (
            r["va"], len(rows), len(cfg(rows)[2]), want, g,
            "found " + ",".join("%d=%g" % (b - 1, p) for b, p in sorted(f.items())) if f else
            "found loose" if near else "not found"), flush=True)
    print(st)


if __name__ == "__main__":
    main()
