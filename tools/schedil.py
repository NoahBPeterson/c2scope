#!/usr/bin/env python3
"""Scheduler-INPUT inverse (x64, cl 17.00): which pre-schedule IL order of OUR tuples the Schedule model issues in
the original's order (docs/c2/sched17.md for the model it replays; schedwant.py for the DAG side).

usage: schedil.py <src> --func F --asm-vs ORIG.s [--region K] [--json OUT] [--budget N] [--selftest N]
                  [--keep DIR | --from-keep DIR] [-- <cl args>]                        (--c2 17.00)

schedwant.py perturbs the DAG (edges, successor counts, single statement moves) and replays the scheduler. This tool
keeps the DAG rule and changes only the IL ORDER the scheduler sees: for each region whose issue order differs from
the original's (same instructions, other order; regions and the wanted order are schedwant's), it searches the
orders of the region's tuples (every true register dependence kept; the jcc / label positions fixed) for one that
the model (c2sched17.predict_dag on the reordered IL: memory edges follow the new order, register anti / output
edges between two tuples whose order flipped are dropped, as another allocation would not have them; then
SchComputeStaticPriority and the replay, schedwant.replay17) issues in the wanted order:

  1. hill-climb from our IL order: at the first issue difference (we issue X, the original Y) try Y moved before X,
     X moved after Y and every position between, repaired into a valid order (stable topological sort, true
     dependences); keep the best (longest prefix of the wanted order, then most positions); repeat;
  2. the same from the wanted order itself (the original's issue order used as the IL order);
  3. a solution is minimised toward our IL order (each tuple put back where it was while the result stays wanted)
     and reported as the tuple pairs whose order must flip ("A before B") with their operands' source names.

Per region the verdict: `solved` (an IL order gives the wanted order), `prio` (no IL order does: at the first
difference the wanted tuple has a lower static priority or is not ready, so the DAG / priorities differ, not the
order), `nomodel` (the DAG of the region is not predicted from its IL: no order can be replayed). --json writes the
regions (nodes with tuple ids, IL text, source names; wanted / traced / solution orders; flips) and schedwant's
region map (each region's original listing indices and our offsets) for other tools.

Where no IL order gives it: `edgeedit`, the smallest DAG change (an edge removed, a latency or successor count
changed, a memory edge added) that does; and `gamereg`, the same model with the original's registers renamed onto
the matched tuples (its register anti / output edges): a region the original's allocation alone puts in order is a
register-allocation difference, not a scheduling one. --selftest N: the search run on N orders the model itself made
from random IL orders (how many it finds back).
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import schedwant as SW   # noqa: E402

OUT = []
BUDGET = [600]
_NAME = re.compile(r"\b([A-Za-z_]\w*)\$\d+\b|(?<![\w$@])([A-Za-z_][A-Za-z_0-9]{2,})(?=:[0-9a-f]{4}\b)|"
                   r"(?<![\w$])\?{1,2}([A-Za-z_]\w*)@")
_TEMP = re.compile(r"^(?:[ts]\d+|pas\d+|cc|cc_\w+|regset|s0|ymm\d+h|[re]?[a-d]x|[re]?[sd]i|[re]?bp|r\d+[dwb]?|"
                    r"xmm\d+|fxmm\d+s|[a-d][lh]|[sd]il|bpl|rsp)$")


def names(txt):
    """Source names in a tuple's IL text (`found$1`, `pCallback`, `newRef`), temporaries left out."""
    out = []
    for m in _NAME.finditer(txt or ""):
        n = m.group(1) or m.group(2) or m.group(3)
        if not n or _TEMP.match(n):
            continue
        n = n[6:] if n.startswith("__imp_") else n
        if n not in out:
            out.append(n)
    return out


def _memtext(txt):
    return set(re.findall(r"\[[^\]]*\]", txt or ""))


_LREG = re.compile(r"\b(r(?:[0-9]+[dwb]?|[a-ds][xpi]l?|[sb]p)|e[a-ds][xpi]|[a-d][xlh]|[sd]il|[sb]pl|xmm\d+|[sd]i|[sb]p)\b")
_IREG = re.compile(r"(?<![\w$\[])([a-z][a-z0-9_]*)(?=[=:])")
_INV = {}


def _regs():
    import c2sched17 as S
    rn = S._regnames17()
    if not _INV:
        for n, r in rn.items():
            _INV.setdefault(S.reginfo(r), n)
    return rn, S.reginfo


def fam(name):
    rn, ri = _regs()
    r = rn.get(name)
    return ri(r)[0] if r else None


def rename_map(ours, orig):
    """{our register family: the original's} from one instruction pair (same mnemonic, same register count)."""
    if not ours or not orig or ours[0] != orig[0]:
        return {}
    a = [fam(x) for x in _LREG.findall(ours[1] or "")]
    b = [fam(x) for x in _LREG.findall(orig[1] or "")]
    if len(a) != len(b) or None in a or None in b:
        return {}
    m = {}
    for x, y in zip(a, b):
        if m.get(x, y) != y:
            return {}
        m[x] = y
    return m


def rename_il(il, fmap):
    """The IL text with every register of a family in fmap replaced by the same-size part of the mapped family."""
    if not fmap or not il:
        return il
    rn, ri = _regs()

    def sub(m):
        n = m.group(1)
        r = rn.get(n)
        if not r:
            return n
        f, sz, off = ri(r)
        if f in fmap:
            return _INV.get((fmap[f], sz, off), n)
        return n
    head, sep, ops = il.partition(" | ")
    return head + sep + _IREG.sub(sub, ops) if sep else il


class Search:
    def __init__(self, reg, want, gamereg=False):
        self.reg, self.want = reg, list(want)
        self.S = reg.S
        self.rnodes = reg.r["nodes"]
        self.renamed = 0
        if gamereg and getattr(reg, "pair", None):
            rn = []
            for n in reg.r["nodes"]:
                fm = rename_map(*reg.pair[n["lex"]]) if n["lex"] in reg.pair else {}
                fm = {k: v for k, v in fm.items() if k != v}
                if fm and n.get("il") and n["il"] != "L":
                    self.renamed += 1
                    n = dict(n, il=rename_il(n["il"], fm))
                rn.append(n)
            self.rnodes = rn
        self.nodes = sorted(reg.r["nodes"], key=lambda n: n["lex"])
        self.seq0 = [n["lex"] for n in self.nodes]
        self.pos0 = {t: k for k, t in enumerate(self.seq0)}
        last = self.seq0[-1]
        self.fixed = {last} | {t for t in self.seq0 if reg.txt.get(t, "").startswith("label")}
        self.pred = {t: set() for t in self.seq0}
        for a, b, lat, ty in reg.edges:
            if a in self.pos0 and b in self.pos0:
                if ty & 1:                                   # a true register dependence: the value itself
                    self.pred[b].add(a)
                elif ty & 0x20 and _memtext(reg.txt.get(a, "")) & _memtext(reg.txt.get(b, "")):
                    self.pred[b].add(a)                      # a store and a reload of the same memory operand
        self.evals = 0
        self.cache = {}

    def valid(self, seq):
        p = {t: k for k, t in enumerate(seq)}
        return all(p[a] < p[b] for b in seq for a in self.pred[b]) and \
            all(p[t] == self.pos0[t] for t in self.fixed)

    def repair(self, keyseq):
        """A valid order as close to keyseq as a stable topological sort gets (fixed tuples at their places)."""
        key = {t: k for k, t in enumerate(keyseq)}
        free = [t for t in self.seq0 if t not in self.fixed]
        done, out = set(), []
        slots = len(self.seq0)
        remaining = sorted(free, key=lambda t: key[t])
        for k in range(slots):
            fx = [t for t in self.fixed if self.pos0[t] == k]
            if fx:
                t = fx[0]
                out.append(t)
                done.add(t)
                continue
            pick = None
            for t in remaining:
                if self.pred[t] <= done:
                    pick = t
                    break
            if pick is None:
                return None
            remaining.remove(pick)
            out.append(pick)
            done.add(pick)
        return out if self.valid(out) else None

    def run(self, seq):
        """The model's issue order (old lexical numbers) for the IL in the order seq."""
        k = tuple(seq)
        if k in self.cache:
            return self.cache[k]
        self.evals += 1
        reg, S = self.reg, self.S
        new = {old: i + 1 for i, old in enumerate(seq)}
        back = {v: o for o, v in new.items()}
        r = dict(reg.r)
        r["nodes"] = [dict(n, lex=new[n["lex"]]) for n in self.rnodes]
        r["sel"] = [dict(x, lex=new.get(x["lex"], x["lex"])) for x in reg.r["sel"]]
        if reg.r.get("kill"):
            r["kill"] = {str(new.get(int(kk), int(kk))): v for kk, v in reg.r["kill"].items()}
        try:
            nodes = S.predict_dag(r, True, reg.model, reg.info)
            ps = {e["lex"]: e for e in S.predicted_sel(r, nodes, reg.model)}
        except (KeyError, IndexError, ValueError):
            self.cache[k] = None
            return None
        edges = []
        for nd in nodes[:-1]:
            for e in nd["succ"]:
                a, b = nd["lex"], e["to"]
                if a in back and b in back and e["type"] & 7 and not e["type"] & ~7:
                    oa, ob = back[a], back[b]
                    if (self.pos0[oa] < self.pos0[ob]) != (a < b):
                        continue       # a register edge between a flipped pair: the old allocation's reuse
                edges.append((a, b, e["lat"] | e.get("brk", 0) << 16, e["type"] | SW._eflags(e)))
        o, _ = SW.replay17(S, reg.model, ps, edges, len(nodes) - 2)
        res = [back[t] for t in o] if o else None
        self.cache[k] = res
        return res

    def score(self, o):
        if not o:
            return (-1, -1)
        return (SW.prefix(o, self.want), sum(x == y for x, y in zip(o, self.want)))

    def neighbours(self, seq, o):
        p = SW.prefix(o, self.want)
        if p >= len(self.want):
            return []
        x, y = o[p], self.want[p]
        out = []
        # y to every place, x to every place (the repair keeps the true dependences)
        for i in range(len(seq)):
            s = [t for t in seq if t != y]
            s.insert(min(i, len(s)), y)
            out.append(s)
            s = [t for t in seq if t != x]
            s.insert(min(i, len(s)), x)
            out.append(s)
        # also y to the very front of the not yet issued part, x to the end
        s = [t for t in seq if t != y]
        s.insert(0, y)
        out.append(s)
        s = [t for t in seq if t != x]
        s.insert(len(s) - 1, x)
        out.append(s)
        # adjacent swaps around the issued prefix
        for i in range(len(seq) - 1):
            if seq[i] in o[:p + 2] or seq[i + 1] in o[:p + 2]:
                s = list(seq)
                s[i], s[i + 1] = s[i + 1], s[i]
                out.append(s)
        return out

    def climb(self, start, width=6):
        """Beam search: the `width` best orders (prefix of the wanted order, then positions in place) are expanded
        each step; equal scores are kept (plateaus), visited orders are not expanded twice."""
        seq = self.repair(start)
        if seq is None:
            return None, None
        o = self.run(seq)
        if o == self.want:
            return seq, o
        beam = [(self.score(o), seq, o)]
        seen = {tuple(seq)}
        top = beam[0]
        lim = self.evals + BUDGET[0]
        stale = 0
        while self.evals < lim and beam:
            nxt = []
            for _sc, sq, oo in beam:
                for s in self.neighbours(sq, oo or []):
                    s = self.repair(s)
                    if s is None or tuple(s) in seen:
                        continue
                    seen.add(tuple(s))
                    o2 = self.run(s)
                    if o2 == self.want:
                        return s, o2
                    nxt.append((self.score(o2), s, o2))
                    if self.evals >= lim:
                        break
                if self.evals >= lim:
                    break
            nxt.sort(key=lambda r: r[0], reverse=True)
            beam = nxt[:width]
            if beam and beam[0][0] > top[0]:
                top, stale = beam[0], 0
            else:
                stale += 1
                if stale >= 4:
                    break
        return top[1], top[2]

    def minimise(self, seq):
        """Each tuple back toward our IL order while the issue order stays the wanted one."""
        changed = True
        lim = self.evals + BUDGET[0]
        while changed and self.evals < lim:
            changed = False
            disp = sorted(seq, key=lambda t: -abs(seq.index(t) - self.pos0[t]))
            for t in disp:
                if seq.index(t) == self.pos0[t]:
                    continue
                s = [u for u in seq if u != t]
                # the place in s that keeps t's original neighbours: before the first tuple that followed it
                after = [u for u in self.seq0[self.pos0[t] + 1:]]
                k = min([s.index(u) for u in after if u in s] or [len(s)])
                s.insert(k, t)
                s = self.repair(s)
                if s and s != seq and self.run(s) == self.want and self.flips(s) < self.flips(seq):
                    seq, changed = s, True
        return seq

    def flips(self, seq):
        p = {t: k for k, t in enumerate(seq)}
        return sum(1 for a in seq for b in seq if self.pos0[a] < self.pos0[b] and p[a] > p[b])

    def moves(self, seq):
        """The fewest tuples whose move turns our IL order into seq (the complement of the longest run of tuples
        kept in our relative order) with their new neighbours: [{tuple, after, before}]."""
        p = [self.pos0[t] for t in seq]
        n = len(p)
        best, prev = [1] * n, [-1] * n
        for i in range(n):
            for j in range(i):
                if p[j] < p[i] and best[j] + 1 > best[i]:
                    best[i], prev[i] = best[j] + 1, j
        k = max(range(n), key=lambda i: best[i]) if n else -1
        keep = set()
        while k >= 0:
            keep.add(seq[k])
            k = prev[k]
        out = []
        for i, t in enumerate(seq):
            if t not in keep:
                out.append(dict(tuple=t, after=seq[i - 1] if i else None, before=seq[i + 1] if i + 1 < n else None))
        return out

    def flip_pairs(self, seq):
        p = {t: k for k, t in enumerate(seq)}
        return [(b, a) for a in self.seq0 for b in self.seq0 if self.pos0[a] < self.pos0[b] and p[a] > p[b]]


def verdict(reg, want):
    """'nomodel', 'prio' or None (searchable) with the reason at the first difference of our replay."""
    if not reg.how.startswith("predicted") or not reg.r.get("nodes"):
        return "nomodel", "the region's DAG is not the one predicted from its IL"
    return None, ""


EDGE_CAP = [6000]
_MEMOP = re.compile(r"\[([^\]]*)\](?:@(\d+))?")


def _memops(txt):
    """[(base, offset text, PAS)] of a tuple's memory leaves (`[rsp:1008+272]@6:1008` -> ('rsp', '272', '6'))."""
    out = []
    for m in _MEMOP.finditer(txt or ""):
        inner = m.group(1)
        base = re.split(r"[+\-*]", inner, 1)[0].split(":")[0].split("=")[-1].strip()
        off = (re.findall(r"[+-]\s*(?:0x[0-9a-f]+|\d+)$", inner) or [""])[0].replace(" ", "")
        out.append((base, off, m.group(2) or ""))
    return out


def construct(reg, a, b, ty):
    """The source construct an edge between tuples a and b stands for (named from their IL)."""
    ta, tb = reg.txt.get(a, ""), reg.txt.get(b, "")
    ca, cb = ta.split()[0] if ta else "?", tb.split()[0] if tb else "?"
    if "call" in (ca + cb).lower():
        return "call: memory is ordered around the call (a store / load the callee may see)"
    if ty & 0x2000:
        return "volatile access"
    if ty & 0x80000 and not ty & 0xe7:
        return "control edge: the region's branch / end holds it (block shape, not a source operand)"
    if not ty & 0xe0:
        return "register %s edge: the value / register reuse (allocation, not memory)" % (
            "anti" if ty & 2 else "output" if ty & 4 else "true")
    ma, mb = _memops(ta), _memops(tb)
    for t_, m_ in ((ta, ma), (tb, mb)):     # a home symbol (s175: a local / spill slot the IL names) is a stack leaf
        if not m_:
            h = re.search(r"(?:^|\s)(s\d+):", t_.split(" | ", 1)[-1])
            if h:
                m_.append(("home " + h.group(1), "", ""))
    if not ma or not mb:
        return "memory edge with one side without a memory leaf (a call-like / pseudo tuple)"
    (ba, oa, pa), (bb, ob, pb) = ma[0], mb[0]
    stack = {"rsp", "rbp"}
    if (ba in stack or ba.startswith("home ")) and (bb in stack or bb.startswith("home ")):
        return "stack slots [%s%s] / [%s%s]: locals / spills / outgoing arguments (frame layout)" % (ba, oa, bb, ob)
    if ba == bb:
        return "same base %s, %s field%s: one pointer / reference, %s" % (
            ba, "same" if oa == ob else "different", "" if oa == ob else " (%s vs %s)" % (oa or "+0", ob or "+0"),
            "the same location" if oa == ob else "c2 keeps the edge unless it proves the fields disjoint")
    if pa and pa == pb:
        return "different bases %s / %s, one alias set (PAS %s): two pointers / references that may alias" % (ba, bb, pa)
    return "different bases %s / %s, alias sets %s / %s" % (ba, bb, pa or "?", pb or "?")


def edgeedit(reg, want, cap=None, steps=8):
    """The minimal DAG change under the Schedule17 model that gives the original's order. Edits: an edge removed
    (memory / anti / output / control, never a true register dependence), a latency changed (+-1, +-2), a node's
    nsucc changed (+-1, +-2: a use more / less in the region), a memory edge added (a before b in both the IL and the
    original's order). First every single edit; when none gives the order, a greedy chain: at the first difference
    (ours x, the original's y) the targeted edits (edges into y / out of x removed, edges added into x or out of y,
    nsucc / latency of x and y) are scored (prefix, positions in place) and the best one kept, up to `steps` edits.
    -> {evals, found: [single edits], chain: [edits] or None, chain_ok, capped}"""
    cap = cap or EDGE_CAP[0]
    E0 = list(reg.edges)
    N = reg.N
    want = list(want)
    ev = [0]
    pw = {t: k for k, t in enumerate(want)}
    mem = {t for t in N if "[" in reg.txt.get(t, "")}

    def run(edges, nsd=None):
        if ev[0] >= cap:
            raise StopIteration
        ev[0] += 1
        try:
            o, _ = reg.replay(edges, nsd)
        except Exception:                                # noqa: BLE001
            return None
        return list(o or [])

    def score(o):
        return (SW.prefix(o, want), sum(x == y for x, y in zip(o, want))) if o else (-1, -1)

    def apply(E, nsd, ed):
        nsd = dict(nsd)
        if ed["edit"] == "remove":
            E = [e for e in E if not (e[0] == ed["a"] and e[1] == ed["b"])]
        elif ed["edit"] == "add":
            E = E + [(ed["a"], ed["b"], ed["lat"], 0x20)]
        elif ed["edit"] == "nsucc":
            nsd[ed["a"]] = nsd.get(ed["a"], 0) + ed["d"]
        elif ed["edit"] == "latency":
            E = [(a, b, (lat & ~0xffff) | max(0, (lat & 0xffff) + ed["d"]), ty) if (a == ed["a"] and b == ed["b"])
                 else (a, b, lat, ty) for a, b, lat, ty in E]
        return E, nsd

    def edits(E, nsd, x=None, y=None):
        have = {(a, b) for a, b, _l, _t in E}
        out = []
        for a, b, lat, ty in E:
            if a in N and b in N and not ty & 1 and (x is None or b == y or a == x):
                out.append(dict(edit="remove", a=a, b=b, lat=lat & 0xffff, type=SW.etype(ty & 0xfffff),
                                why=construct(reg, a, b, ty)))
        for t in (sorted(N) if x is None else (x, y)):
            for d in (-1, 1, -2, 2):
                out.append(dict(edit="nsucc", a=t, d=d, why="nsucc %+d: %s use%s of its value in the region" % (
                    d, "one more" if d > 0 else "one fewer", "" if abs(d) == 1 else "s")))
        for a, b, lat, ty in E:
            if a in N and b in N and (x is None or a in (x, y) or b in (x, y)):
                for d in (-2, -1, 1, 2):
                    if (lat & 0xffff) + d >= 0:
                        out.append(dict(edit="latency", a=a, b=b, lat=lat & 0xffff, d=d, type=SW.etype(ty & 0xfffff),
                                        why="latency %d -> %d: the producer's form (a folded memory operand / another "
                                            "instruction kind)" % (lat & 0xffff, (lat & 0xffff) + d)))
        for a in sorted(N):
            for b in sorted(N):
                if a < b and pw.get(a, -1) < pw.get(b, -1) and (a, b) not in have and (a in mem or b in mem) and \
                        (x is None or b == x or a == y):
                    for lat in (0, 1):
                        out.append(dict(edit="add", a=a, b=b, lat=lat, type="mem-true",
                                        why=construct(reg, a, b, 0x20)))
        return out
    found, chain, ok = [], None, False
    try:
        for ed in edits(E0, {}):
            E, nsd = apply(E0, {}, ed)
            if run(E, nsd) == want:
                found.append(ed)
        if not found:
            E, nsd, chain = E0, {}, []
            o = run(E, nsd)
            cur = score(o)
            for _k in range(steps):
                p = SW.prefix(o, want)
                if p >= len(want):
                    ok = True
                    break
                x, y = (o[p] if p < len(o) else None), want[p]
                best = None
                for ed in edits(E, nsd, x, y):
                    E2, n2 = apply(E, nsd, ed)
                    o2 = run(E2, n2)
                    sc = score(o2)
                    if sc > cur and (best is None or sc > best[0]):
                        best = (sc, ed, E2, n2, o2)
                if not best:
                    break
                cur, ed, E, nsd, o = best
                chain.append(dict(ed, prefix=cur[0], pos=cur[1]))
            ok = ok or o == want
    except StopIteration:
        return dict(evals=ev[0], found=found, chain=chain, chain_ok=ok, capped=True)
    return dict(evals=ev[0], found=found, chain=chain, chain_ok=ok, capped=False)


SELFTEST = [0]


def selftest(reg, n=5, seed=1):
    """The search's competence on this region: random valid IL orders P (k swaps of our order, repaired), their
    model issue orders W' = model(P), and whether the search finds an order giving W' from our IL order. -> (found,
    tried)."""
    import random
    rnd = random.Random(seed)
    found = tried = 0
    base = Search(reg, reg.order)
    for i in range(n):
        seq = list(base.seq0)
        for _ in range(1 + i):
            j = rnd.randrange(len(seq) - 1)
            seq[j], seq[j + 1] = seq[j + 1], seq[j]
        seq = base.repair(seq)
        if not seq:
            continue
        w = base.run(seq)
        if not w or w == base.run(base.seq0):
            continue
        tried += 1
        sr = Search(reg, w)
        for start in (sr.seq0, w + [t for t in sr.seq0 if t not in w]):
            _s, o = sr.climb(start)
            if o == w:
                found += 1
                break
    return found, tried


def ilorder(reg, want, a, k=None):
    L = lambda t: reg.N[t]["lex"] if t in reg.N else t
    base, prio = reg.replay(reg.edges)
    rec = dict(region=next((reg.tid[t] for t in sorted(reg.tid)), None), n=len(reg.N), how=reg.how, traced=list(reg.order), wanted=list(want),
               nodes=[dict(lex=t, tid=reg.tid.get(t), il=reg.txt.get(t, ""), names=names(reg.txt.get(t, "")),
                           prio=reg.N[t]["prio"] if t in reg.N else None,
                           orig=getattr(reg, "match", {}).get(t), off=getattr(reg, "opos", {}).get(t))
                      for t in sorted(reg.txt)])
    v, why = verdict(reg, want)
    p0 = SW.prefix(base, want)
    if p0 < len(want) and p0 < len(base):
        x, y = base[p0], want[p0]
        rec["first"] = dict(pos=p0, ours=x, orig=y, prio_ours=prio.get(x), prio_orig=prio.get(y))
    if v:
        rec.update(verdict=v, why=why)
        print("   ilorder: %s (%s)" % (v, why))
        OUT.append(rec)
        return rec
    if SELFTEST[0]:
        f, t = selftest(reg, SELFTEST[0])
        rec["selftest"] = [f, t]
        print("   selftest: the search finds %d of %d model-made orders" % (f, t))
    sr = Search(reg, want)
    sol = None
    for start in (sr.seq0, want + [t for t in sr.seq0 if t not in want]):
        seq, o = sr.climb(start)
        if o == want:
            sol = seq
            break
    best = max((sr.score(o) for o in sr.cache.values() if o), default=(0, 0))
    rec.update(evals=sr.evals, best_prefix=best[0], best_pos=best[1])
    # the same model with the ORIGINAL's registers on each matched tuple (its register anti / output / true edges):
    # does the original's allocation alone, or with an IL order, give the original's order? (schedule rows that are
    # register-allocation rows in disguise)
    gr = Search(reg, want, gamereg=True)
    g0 = gr.run(gr.seq0)
    rec["gamereg"] = dict(renamed=gr.renamed, same_order=g0 == want, prefix=gr.score(g0)[0], pos=gr.score(g0)[1])
    gsol = None
    if g0 != want and gr.renamed:
        for start in (gr.seq0, want + [t for t in gr.seq0 if t not in want]):
            seq, o = gr.climb(start)
            if o == want:
                gsol = gr.minimise(seq)
                break
        if gsol:
            rec["gamereg"]["il_order"] = gsol
            rec["gamereg"]["flips"] = [dict(before=b, after=a2) for b, a2 in gr.flip_pairs(gsol)]
            rec["gamereg"]["moves"] = gr.moves(gsol)
    print("   gamereg: %d tuples renamed to the original's registers: %s" % (
        gr.renamed, "the model gives the original's order" if g0 == want else
        ("an IL order gives it (%d flips)" % len(rec["gamereg"]["flips"])) if gsol else
        "prefix %d / %d, %d positions (ours %d / %d)" % (rec["gamereg"]["prefix"], len(want), rec["gamereg"]["pos"],
                                                         p0, len(want))))
    if sol:
        sol = sr.minimise(sol)
        pairs = sr.flip_pairs(sol)
        rec.update(verdict="solved", il_order=sol, flips=[dict(before=b, after=a2) for b, a2 in pairs],
                   moves=sr.moves(sol))
        print("   ilorder: SOLVED by IL order (%d evals): %s" % (sr.evals, " ".join(str(L(t)) for t in sol)))
        for m in rec["moves"]:
            nb = lambda t: "%s [%s]" % (reg.name(t), ", ".join(names(reg.txt.get(t))) or "-") if t else "-"
            print("     move %s to after %s (before %s)" % (nb(m["tuple"]), nb(m["after"]), nb(m["before"])))
    else:
        x, y = (rec.get("first") or {}).get("ours"), (rec.get("first") or {}).get("orig")
        why = ""
        if x is not None and prio.get(y, 0) < prio.get(x, 0):
            why = "at the first difference the original's tuple %s has priority %x < ours %s %x" % (
                reg.name(y), prio.get(y, 0), reg.name(x), prio.get(x, 0))
        rec.update(verdict="prio" if why else "unsolved", why=why or "no IL order found within the budget")
        ee = edgeedit(reg, want)
        L2 = lambda t: "%s [%s]" % (reg.name(t), ", ".join(names(reg.txt.get(t))) or "-")
        for f in ee["found"]:
            f["a_name"] = L2(f["a"])
            if "b" in f:
                f["b_name"] = L2(f["b"])
        rec["edgeedit"] = ee
        for f in ee.get("chain") or []:
            f["a_name"] = L2(f["a"])
            if "b" in f:
                f["b_name"] = L2(f["b"])
        print("   edgeedit: %d single DAG edits give the original's order; chain %s (%d evals%s)" % (
            len(ee["found"]), ("%d edits -> %s" % (len(ee["chain"]), "the order" if ee["chain_ok"] else "partial"))
            if ee.get("chain") is not None else "-", ee["evals"], ", capped" if ee["capped"] else ""))
        for f in (ee["found"] or ee.get("chain") or [])[:8]:
            print("     %s %s%s: %s" % (f["edit"], f["a_name"], (" -> " + f["b_name"]) if "b" in f else "", f["why"]))
        print("   ilorder: not solved by IL order (%d evals, best prefix %d / %d, %d positions)%s" % (
            sr.evals, best[0], len(want), best[1], ("; " + why) if why else ""))
    OUT.append(rec)
    return rec


def main(argv):
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    js = None
    if "--json" in argv:
        i = argv.index("--json")
        js = argv[i + 1]
        argv = argv[:i] + argv[i + 2:]
    if "--budget" in argv:
        i = argv.index("--budget")
        BUDGET[0] = int(argv[i + 1])
        argv = argv[:i] + argv[i + 2:]
    if "--selftest" in argv:
        i = argv.index("--selftest")
        SELFTEST[0] = int(argv[i + 1])
        argv = argv[:i] + argv[i + 2:]
    SW.analyse = lambda reg, want, a: ilorder(reg, want, a)
    SW.rust_engine = lambda: None
    rc = SW.main(argv)
    tot = len(OUT)
    sol = sum(r["verdict"] == "solved" for r in OUT)
    print("# schedil: %d differing regions: %d solved by IL order, %d priority / DAG differs, %d unsolved, "
          "%d no model; with the original's registers: %d by registers alone, %d by registers + IL order" % (
              tot, sol, sum(r["verdict"] == "prio" for r in OUT), sum(r["verdict"] == "unsolved" for r in OUT),
              sum(r["verdict"] == "nomodel" for r in OUT),
              sum(bool((r.get("gamereg") or {}).get("same_order")) for r in OUT),
              sum(bool((r.get("gamereg") or {}).get("il_order")) for r in OUT)))
    if js:
        json.dump(dict(regions=OUT, regmap=SW.REGMAP), open(js, "w", encoding="utf-8"), indent=0)
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
