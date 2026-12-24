"""regionjoin.py: the parts of a function that different versions got right, joined in one text.

A lifted function is compiled in some hundreds of versions, each one rewrite (or a chain of them) applied wherever it fits. In
a function with several places that differ from the original one version cures the first place, another the second, and a
rewrite that cures a place here breaks another there; none of them matches. join() keeps a listing of what each version's
code gets right, instruction by instruction of the original (Listing), and then

  - takes the closest version as the base and those that are right somewhere the base is not (cures);
  - splits what such a version's text has different from the base's into parts that can be taken alone (parts: runs of changed
    lines, held together when they set or declare the same variable);
  - compiles the base with each part, keeps every part that brought the code closer, puts the kept ones together, and goes on
    from the closest result.

It ends when no part brings anything. Every text is made of pieces of the lifter's versions, all of the same function; that a
join still does what the function does is shown by a match only, so nothing but a match is taken from here as the answer.
(A part may miss a line it depends on: such a text can come close and compute something else. So a row that no version
matches keeps the closest version that is not a joined one: lbench._second.) L2C_REGIONJOIN=0 turns it off.
"""
import os

import seqmatch
import textre as re

NAME = re.compile(r"\b[A-Za-z_]\w*\b")
DECL = re.compile(r"^\s+(?!return\b|goto\b|delete\b|throw\b)(?:(?:const|unsigned|signed|volatile|struct|class|register)\s+)*[A-Za-z_]\w*(?:\s*[*&])*\s+(\w+)(?:\[\w+\])*;$")
SETS = re.compile(r"^\s*(?:(?:const |unsigned |signed |volatile )*[A-Za-z_]\w*[ *&]+)?([A-Za-z_]\w*) (?:[-+*/&|^%]|<<|>>)?= ")
STEP = re.compile(r"\b(\w+)(?:\+\+|--)|(?:\+\+|--)(\w+)\b")
HEAD = re.compile(r"\bFUN_[0-9a-f]{8}\([^;]*$")


def on():
    return os.environ.get("L2C_REGIONJOIN", "1") == "1"


class Listing:
    """The original's instructions; wrong(code, relocations) -> which of them a version's code has not, and what it has more."""

    def __init__(self, code, va, mask):
        import nearmiss
        self.va, self.kept = va, {}
        self.A = self._read(code, nearmiss.mask_fields(mask))
        self.C = [x[1] for x in self.A]
        self.A = [x[0] for x in self.A]

    def _read(self, code, fields):
        import nearmiss, w8_diff
        return [(nearmiss._norm(i), w8_diff.canon_ins(i)) for i in w8_diff.dis(nearmiss._blank(code, fields), self.va)]

    def wrong(self, code, rels):
        """(the exact differences, the number of those that remain with the registers left out)"""
        key = (bytes(code), tuple(rels))
        if key not in self.kept:
            got = self._read(key[0], key[1])
            out = set()
            for t, a0, a1, b0, b1 in seqmatch.SequenceMatcher(None, self.A, [x[0] for x in got], autojunk=False).get_opcodes():
                if t != "equal":
                    out.update(range(a0, a1))
                    out.update((a0, k) for k in range((b1 - b0) - (a1 - a0)))
            n = 0
            for t, a0, a1, b0, b1 in seqmatch.SequenceMatcher(None, self.C, [x[1] for x in got], autojunk=False).get_opcodes():
                if t != "equal":
                    n += max(a1 - a0, b1 - b0)
            self.kept[key] = (frozenset(out), n)
        return self.kept[key]


def cost(w):
    """How far a version's code is off: every instruction that differs, more when it is another one and not another register."""
    return len(w[0]) + 2 * w[1]


def regions(wrong):
    """The places that differ: runs of instructions of the original at most two apart."""
    out = []
    for k in sorted({x if isinstance(x, int) else x[0] for x in wrong}):
        if out and k - out[-1][1] <= 3:
            out[-1][1] = k
        else:
            out.append([k, k])
    return [tuple(x) for x in out]


def _key(x):
    return x if isinstance(x, int) else x[0]


def within(wrong, reg):
    return [x for x in wrong if reg[0] <= _key(x) <= reg[1]]


def _names(lines):
    n = {}
    for l in lines:
        for w in NAME.findall(l):
            n[w] = n.get(w, 0) + 1
    return n


def _set_in(lines):
    out = {}
    for l in lines:
        m = DECL.match(l) or SETS.match(l)
        if m:
            out[m.group(1)] = out.get(m.group(1), 0) + 1
        for a, b in STEP.findall(l):
            out[a or b] = out.get(a or b, 0) + 1
    return out


def _balance(lines):
    """Braces open after these lines and the most that were closed before they were opened."""
    n = low = 0
    for l in lines:
        for c in l:
            if c == "{":
                n += 1
            elif c == "}":
                n -= 1
                low = min(low, n)
    return n, low


def parts(base, other):
    """The differences of two texts, each a list of (first line, end line, new lines) of base that is taken or left whole."""
    a, b = base.split("\n"), other.split("\n")
    hunks = [(a0, a1, b[b0:b1]) for t, a0, a1, b0, b1 in seqmatch.SequenceMatcher(None, a, b, autojunk=False).get_opcodes()
             if t != "equal"]
    # a run replaced by as many lines is line by line; the rest stays a run
    fine = []
    for a0, a1, new in hunks:
        if a1 - a0 == len(new) and all(_balance([a[a0 + k]]) == _balance([new[k]]) for k in range(len(new))):
            fine += [(a0 + k, a0 + k + 1, [new[k]]) for k in range(len(new))]
        else:
            fine.append((a0, a1, new))
    up = list(range(len(fine)))

    def top(k):
        while up[k] != k:
            k = up[k]
        return k
    where, depth, opened = {}, 0, []
    for k, (a0, a1, new) in enumerate(fine):
        old, neu = a[a0:a1], new
        s0, s1 = _set_in(old), _set_in(neu)
        moved = {v for v in set(s0) | set(s1) if s0.get(v, 0) != s1.get(v, 0) or any(DECL.match(l) for l in old + neu)}
        for v in moved:
            where.setdefault(v, []).append(k)
        d = _balance(neu)[0] - _balance(old)[0]
        if d:                                      # braces opened in one place and closed in another go together
            opened.append(k)
            depth += d
            if depth == 0:
                for j in opened[1:]:
                    up[top(j)] = top(opened[0])
                opened = []
    for k, (a0, a1, new) in enumerate(fine):
        n0, n1 = _names(a[a0:a1]), _names(new)
        for v in set(n0) | set(n1):
            if v in where and n0.get(v, 0) != n1.get(v, 0):
                up[top(k)] = top(where[v][0])
    out = {}
    for k, h in enumerate(fine):
        out.setdefault(top(k), []).append(h)
    return list(out.values())


def put(base, hunks):
    """base with these replacements, or None when two of them touch the same lines and are not the same."""
    a, end = base.split("\n"), None
    hunks = sorted({(x, y, tuple(z)) for x, y, z in hunks}, reverse=True)
    for a0, a1, new in hunks:
        if end is not None and (a1 > end[0] or a0 == end[0]):
            return None
        end = (a0, a1)
    for a0, a1, new in hunks:
        a[a0:a1] = new
    return "\n".join(a)


def idle(base, group):
    """Declarations alone change nothing."""
    a = base.split("\n")
    return all(not l.strip() or DECL.match(l) for a0, a1, new in group for l in a[a0:a1] + list(new))


def cures(base, pool, most):
    """The versions to take parts of: (wrong, text) of pool that is right where base is not. For each differing place in turn
    the version that has most of it right, among equals the one closest as a whole."""
    out, had = [], set()
    regs = regions(base[0][0])
    ranks = []
    for reg in regs:
        n = len(within(base[0][0], reg))
        c = []
        for k, (w, _t) in enumerate(pool):
            m = len(within(w[0], reg))
            if m < n:
                c.append((m, cost(w), k))
        c.sort()
        seen, uniq = set(), []
        for m, _c, k in c:                         # one version of each code
            if pool[k][0][0] not in seen:
                seen.add(pool[k][0][0])
                uniq.append(k)
        ranks.append(uniq)
    for depth in range(most):
        for r in ranks:
            if depth < len(r) and r[depth] not in had:
                had.add(r[depth])
                out.append(pool[r[depth]])
                if len(out) >= most:
                    return out
    return out


NEAR = 30                                          # a version this close (cost) is worth rewriting place by place


def closest(pool, n, slack):
    """The n closest of pool with different code, none more than `slack` further off than the first."""
    out, codes = [], set()
    for x in sorted(pool, key=lambda x: cost(x[0])):
        if out and cost(x[0]) > cost(out[0][0]) + slack or len(out) >= n:
            break
        if x[0][0] not in codes:
            codes.add(x[0][0])
            out.append(x)
    return out


def join(tried, comp, look, budget=20.0, width=3, most=12, each=40, rounds=8, log=None, pool=None,
         names=None):
    """tried: [(score, name, text)]; comp(text) -> score or None (with ahead() / has(): clbatch.Texts); look(text) -> what
    Listing.wrong says of that text's code, or None. -> ((score, name, text) of a match or None, how many were compiled,
    every version as (Listing.wrong, text))."""
    from clbatch import now
    ahead, has = getattr(comp, "ahead", lambda items, *_a: items), getattr(comp, "has", lambda _t: False)
    until, n = now() + budget, 0
    seen, codes = {t.strip() for _s, _n, t in tried}, set()
    if names is None:
        names = {t: name for _s, name, t in reversed(tried)}
    if pool is None:
        pool = [(w, t) for w, t in ((look(t), t) for _s, _n, t in tried) if w is not None]
    seen |= {t.strip() for _w, t in pool}
    done = set()
    for r in range(rounds):
        pool.sort(key=lambda x: cost(x[0]))
        bases, codes = [], set()
        for x in pool:
            if x[0][0] not in codes:
                codes.add(x[0][0])
                if x[1] not in done:
                    bases.append(x)
            if len(codes) >= width:
                break
        if not bases:
            break
        for base in bases:
            done.add(base[1])
            found = []

            def versions():
                for w, t in cures(base, pool, most):
                    gs = [g for g in parts(base[1], t) if not idle(base[1], g)]
                    if len(gs) < 2:
                        continue
                    for g in gs[:each]:
                        x = put(base[1], g)
                        if x:
                            yield g, x
            tested = []
            for g, x in ahead(versions(), until, seen):
                if x.strip() in seen:
                    continue
                if now() > until and not has(x):
                    return None, n, pool
                seen.add(x.strip())
                sc = comp(x)
                n += 1
                if not sc:
                    continue
                y = (sc, names.get(base[1], "") + ">joined", x)
                if sc["status"] == "MATCH":
                    return y, n, pool
                w = look(x)
                if w is None:
                    continue
                names[x] = y[1]
                if w[0] != base[0][0]:
                    pool.append((w, x))
                    tested.append((cost(w), g, w, x))
            c0 = cost(base[0])
            good = sorted((z for z in tested if z[0] < c0), key=lambda z: z[0])
            if log:
                log("round %d: base %d (%d places), %d parts compiled, %d closer: %s" % (
                    r, c0, len(regions(base[0][0])), len(tested), len(good), [z[0] for z in good[:8]]))
            combos, taken = [], []
            for z in good:                         # the kept parts one on top of the other
                x = put(base[1], [h for g in taken + [z[1]] for h in g])
                if x:
                    taken.append(z[1])
                    if len(taken) > 1:
                        combos.append((None, x))
            for _g, x in ahead(reversed(combos[-12:]), until, seen):
                if x.strip() in seen:
                    continue
                if now() > until and not has(x):
                    return None, n, pool
                seen.add(x.strip())
                sc = comp(x)
                n += 1
                if not sc:
                    continue
                y = (sc, names.get(base[1], "") + ">joined", x)
                if sc["status"] == "MATCH":
                    return y, n, pool
                w = look(x)
                if w is not None:
                    names[x] = y[1]
                    pool.append((w, x))
            if good:                               # on from what is closer
                break
    return None, n, pool
