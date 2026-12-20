"""Score caller-supplied cases and generate positive and negative controls."""
import re
from collections import Counter

import aligner as A
import truth as T


def truth_lines(spot):
    return {x: i for x, i in spot.items() if i is not None}


def score_place(p, spot):
    t = truth_lines(spot)
    if p.lines is None:
        return 'abstain: ' + p.why
    return ('correct, ' if p.lines == t else 'WRONG, ') + p.how


def score_order(v, spot, rows):
    """A verdict against the stored verifier log."""
    real = T.reversed_pairs(spot, rows)
    said = v.status if v.status != 'abstain' else 'abstain (%s)' % v.why
    if real is None:
        return 'original not a plain permutation here: ' + ('abstain' if v.status == 'abstain' else 'WRONG ' + said)
    kind = 'reordered' if real else 'same order'
    if v.status == 'abstain':
        return '%s: %s' % (kind, said)
    return '%s: %s' % (kind, 'correct' if set(v.pairs) == real else 'WRONG ' + said)


def plain(regs):
    """The regions as the stored traces' IL dump gives them: no '; s0= cc=' suffix."""
    return [r._replace(nodes={x: n._replace(text=n.text and n.text.partition(' ; ')[0]) for x, n in r.nodes.items()}) for r in regs]


def evaluate(regs, spots, rows, case):
    res = A.align(case._replace(regions=regs))
    place, order = Counter(), Counter()
    for k, (p, v) in res.items():
        place[score_place(p, spots[k])] += 1
        order[score_order(v, spots[k], rows)] += 1
    return place, order, res


def swapped(words, i, j):
    """words with word i moved to place j."""
    w = list(words)
    w.insert(j, w.pop(i))
    return tuple(w)


def controls(case, spots, rng):
    """Synthetic originals made from our own words, so that the right answer is known by construction."""
    out = Counter()
    places = A.place(case.regions, case.code)
    n = len(case.words)
    judge = lambda r, orig: A.compare(r, places[r.index], case.words, case.relocs, orig, case.base)
    for r in case.regions:
        spot = truth_lines(spots[r.index])
        lines = sorted(spot.values())
        if not lines:
            continue
        lex = {i: x for x, i in spot.items()}
        v = judge(r, case.words)
        out['original = ours: ' + v.status] += 1
        for i in lines[:-1]:                                    # + one neighbouring pair exchanged
            if case.words[i] == case.words[i + 1]:
                continue
            v = judge(r, swapped(case.words, i, i + 1))
            right = v.status == 'reordered' and v.pairs == [(lex[i], lex[i + 1])]
            out['neighbours exchanged: ' + ('correct' if right else 'abstain: ' + v.why if v.status == 'abstain' else 'WRONG ' + v.status)] += 1
        if len(lines) > 2:                                      # + one instruction moved two or more places
            i = rng.randrange(len(lines))
            j = rng.choice([j for j in range(len(lines)) if abs(i - j) > 1] or [None])
            if j is not None:
                i, j = lines[i], lines[j]
                want = {(lex[min(i, k)], lex[max(i, k)]) for k in range(min(i, j), max(i, j) + 1) if k != i}
                v = judge(r, swapped(case.words, i, j))
                out['one moved further: ' + ('correct' if v.status == 'reordered' and set(v.pairs) == want else
                                             'abstain: ' + v.why if v.status == 'abstain' else 'WRONG ' + v.status)] += 1
        if lines[-1] + 1 < n and case.words[lines[-1]] != case.words[lines[-1] + 1]:
            v = judge(r, swapped(case.words, lines[-1], lines[-1] + 1))     # - exchanged with the next region's word
            out['exchanged across the region end: ' + ('abstain' if v.status == 'abstain' else 'WRONG ' + v.status)] += 1
        i = rng.choice([i for i in lines if i not in case.relocs] or [None])    # - a word changed, not moved
        if i is None:
            continue
        w = list(case.words)
        w[i] ^= 1 << 21                                         # a target register bit
        v = judge(r, w)
        out['one register changed: ' + ('abstain' if v.status == 'abstain' else 'WRONG ' + v.status)] += 1
    # - the same function twice: nothing can be told apart
    twice = case.code + [i._replace(off=i.off + 4 * n) for i in case.code]
    for r, p in zip(case.regions, A.place(case.regions, twice).values()):
        out['code doubled: ' + ('abstain' if p.lines is None else 'WRONG placed')] += 1
    # - issue order damaged: two neighbouring instructions of the trace that are not alike, exchanged
    for r in case.regions:
        spot = truth_lines(spots[r.index])
        seq = [x for x in r.order if x in spot]
        ks = [k for k in range(len(seq) - 1) if A.mismatch(r.nodes[seq[k]], case.code[spot[seq[k + 1]]], A.frame_register(case.code))]
        if ks:
            k = rng.choice(ks)
            o = list(r.order)
            a, b = o.index(seq[k]), o.index(seq[k + 1])
            o[a], o[b] = o[b], o[a]
            bad = r._replace(order=o)
            p = A.place([bad], case.code)[r.index]
            out['trace order damaged, region alone: ' + ('abstain' if p.lines is None else 'WRONG placed')] += 1
            got = A.place([bad if x is r else x for x in case.regions], case.code)
            out['trace order damaged, in its function: ' + ('abstain' if got[r.index].lines is None else 'WRONG placed')] += 1
            out['trace order damaged, the other regions: ' + ('WRONG placed' if any(
                q.lines is not None and q.lines != truth_lines(spots[x]) for x, q in got.items() if x != r.index) else 'right or abstain')] += 1
    return out


def foreign(cases):
    """- each trace against the next function's code. Any place is a false one."""
    out, sizes = Counter(), Counter()
    for a, b in zip(cases, cases[1:] + cases[:1]):
        for alone in (True, False):
            res = {}
            for group in ([[r] for r in a.regions] if alone else [a.regions]):
                res.update(A.place(group, b.code))
            for r in a.regions:
                name = 'one region at a time' if alone else 'all regions of the function'
                hit = res[r.index].lines
                out['%s: %s' % (name, 'abstain' if hit is None else 'FALSE placed')] += 1
                if hit and alone:
                    sizes[len(hit)] += 1
    return out, sizes
