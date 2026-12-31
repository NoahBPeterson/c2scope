#!/usr/bin/env python3
# PowerPC aligner checks by alliebyte (LSC4), adapted from alliebyte/c2scope research/6251/alignment (truth.py and
# benchmark.py, commit 0f6be228, MIT: the same license as this repository). Their functions are kept as written;
# c2scope adds main(): one traced compile of SRC against a game image, scored against the emitted stream.
"""Check tools/x360/ppcalign.py on a real compile: the placement against the emitted stream (EncEmitFunc, hook 6),
the order verdicts against the original's words, and synthetic controls (originals made from our own words, so the
right answer is known by construction). Doc: docs/c2/port-x360-6251.md 5.4.

usage: uv run tools/x360/ppcalign_bench.py IMAGE.pe VA SIZE SRC.cpp [--func NAME] [--seed N] [--json OUT] [-- FLAGS]
       (C2_BUILD=6251 or xbox360; FLAGS default /O2). IMAGE `-`: no original (VA, SIZE ignored; --func required):
       the controls and the node-kind check on our own compile only

Prints per region the placement score (correct / WRONG / abstain: reason) and the order score, then the totals and
the controls' totals. WRONG anywhere is a bug in the aligner (or a trace it misreads): report it.
"""
import json, os, random, re, sys
from collections import Counter, defaultdict
from itertools import combinations

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ppcalign as A


# ---------------------------------------------------------------- truth.py: independent emission and order checks
def emission(log):
    """(tuple address of each emitted word, {label: the word it precedes}, [(word, label it branches to)], {word: called symbol})"""
    words, labels, jumps, calls, on = [], {}, [], {}, False
    for ln in log.splitlines():
        if not ln.startswith('T '):
            on = ln.startswith('E ') and ln.split()[3] == '6'
        elif on:
            p = ln.split(None, 4)
            if p[1] == 'L':
                labels['L' + p[2]] = len(words)
            elif p[1] == 'I':
                if m := re.search(r' s0=(L[0-9a-f]+)$', ln):
                    jumps.append((len(words), m[1]))
                elif p[3] == 'bl':
                    calls[len(words)] = ln.rsplit(' s0=', 1)[1]
                words.append(p[2])
    return words, labels, jumps, calls


def placement(log):
    """{region index: {lex: word index, or None for a node that emits nothing}} for the last Schedule run."""
    words = emission(log)[0]
    at = {t: i for i, t in enumerate(words)}
    assert len(at) == len(words)
    regs = []
    for ln in log.splitlines():
        head, _, rest = ln.partition('|')
        f = head.split()
        if ln.startswith('E ') and f[3] == '0':
            regs = []
        elif ln.startswith('E ') and f[3] == '1':
            regs.append({})
        elif ln.startswith('E ') and f[3] == '2':
            v = rest.split()
            if v[0] != '0' and v[8] != '?':
                regs[-1][int(v[3], 16) & 0xFFFF] = at.get(v[0])
    return {k: r for k, r in enumerate(regs) if len(r) > 1}


class ScoreRows(list):
    """rows_of()'s tuple-compatible rows plus the raw data used by the independent truth oracle."""
    def __init__(self, rows=(), words=None, orig=None, relocs=None, base=0):
        super().__init__(rows)
        self.words = None if words is None else tuple(words)
        self.orig = None if orig is None else tuple(orig)
        self.relocs = dict(relocs or {})
        self.base = base


def reversed_pairs(spot, rows):
    """{(lex, lex)} issued the other way round in the original, for a region's true placement. [] when the region has no
    differing line; None when the differing text inside it is not one permutation without repeats.

    rows_of() returns ScoreRows carrying the raw words, relocations and base. For those rows the truth check is
    relocation-aware: every changed word is matched with its own relocation mask against the placed original words,
    and the mapping must be unique (a repeated/ambiguous match, a word-count mismatch, or a moved relocated word whose
    target cannot be verified is None, never a success). Plain tuple rows keep the original text-equality path."""
    if isinstance(rows, ScoreRows) and rows.words is not None and rows.orig is not None:
        return _reversed_pairs_reloc(spot, rows)
    at = {i: x for x, i in spot.items() if i is not None}
    bad = [i for i in at if rows[i][0]]
    ours, theirs = defaultdict(list), defaultdict(list)
    for i in bad:
        ours[rows[i][1]].append(i)
        theirs[rows[i][2]].append(i)
    if ours.keys() != theirs.keys() or any(len(v) > 1 for v in [*ours.values(), *theirs.values()]):
        return None
    if any(rows[i][1] == rows[j][1] for i in bad for j in at if i != j):
        return None
    to = {ours[t][0]: theirs[t][0] for t in ours}
    return {(at[i], at[j]) for i, j in combinations(sorted(at), 2) if to.get(i, i) > to.get(j, j)}


def _truth_mask(reloc):
    """Independent copy of the relocation mask: the word bits the linker does not fill in."""
    if not reloc:
        return 0xFFFFFFFF
    return {0x06: 0xFC000003, 0x07: 0xFFFF0003, 0x02: 0}.get(reloc[0], 0xFFFF0000)


def _truth_target_ok(word, at, reloc, base, addend=0):
    """Independent relocation-target check (same rule as the aligner's contract, not its function)."""
    typ, sym = reloc
    m = re.match(r'\??(?:[A-Za-z]\w*?)_([0-9A-F]{8})(?:@|$)', sym)
    if not m or addend:
        return None
    addr = int(m[1], 16)
    if typ == 0x06:
        li = (word & 0x3FFFFFC) - (0x4000000 if word & 0x2000000 else 0)
        return base + 4 * at + li == addr
    if typ in (0x10, 0x11):
        return (word & 0xFFFF) == ((((addr + 0x8000) >> 16) if typ == 0x10 else addr) & 0xFFFF)
    return None


def _reversed_pairs_reloc(spot, rows):
    words, orig, relocs, base = rows.words, rows.orig, rows.relocs, rows.base
    if len(words) != len(orig):
        return None
    at = {i: x for x, i in spot.items() if i is not None}
    placed = sorted(at)
    if not placed or len(set(placed)) != len(placed):
        return None
    if any(i < 0 or i >= len(words) or i >= len(orig) for i in placed):
        return None
    bad = []
    for i in placed:
        rel = relocs.get(i)
        if (words[i] ^ orig[i]) & _truth_mask(rel):
            bad.append(i)
        elif rel and words[i] != orig[i]:
            # unmoved relocated word whose original word resolves to a different symbol
            ok = _truth_target_ok(orig[i], i, rel, base, 0 if rel[0] == 0x06 else words[i] & 0xFFFF)
            if ok is False:
                return None
    if not bad:
        return set()
    to = {}
    for i in bad:
        m = _truth_mask(relocs.get(i))
        cand = [j for j in placed if not ((words[i] ^ orig[j]) & m)]
        if len(cand) != 1:                       # not a permutation, or an ambiguous relocation-masked match
            return None
        to[i] = cand[0]
    if set(to.values()) != set(bad):              # collisions or a changed word landing on an unmoved slot
        return None
    if any(words[i] == words[j] and relocs.get(i) == relocs.get(j)
           for i in bad for j in placed if i != j):
        return None                                # identical twin stayed put: which copy moved is unknown
    for i in bad:
        rel = relocs.get(i)
        if rel:
            ok = _truth_target_ok(orig[to[i]], to[i], rel, base, 0 if rel[0] == 0x06 else words[i] & 0xFFFF)
            if ok is not True:                     # wrong target or uncheckable symbol: never a verified success
                return None
    return {(at[i], at[j]) for i, j in combinations(placed, 2) if to.get(i, i) > to.get(j, j)}


def check_stream(log, words, relocs):
    """The stream against the object file, without opcode names: word count, every internal branch lands on its label,
    every call has the symbol the relocation names. -> Counter"""
    tuples, labels, jumps, calls = emission(log)
    n = Counter(words=len(words), tuples=len(tuples))
    for i, lab in jumps:
        w = words[i]
        if w >> 26 not in (16, 18):                             # the address of a jump table, not a branch
            continue
        d = (w & 0xFFFC) - (0x10000 if w & 0x8000 else 0) if w >> 26 == 16 else (w & 0x3FFFFFC) - (0x4000000 if w & 0x2000000 else 0)
        n['branches'] += 1
        n['branches ok'] += lab in labels and i + d // 4 == labels[lab]
    for i, name in calls.items():
        n['calls'] += 1
        n['calls ok'] += relocs.get(i, ('', ''))[1] [:79] == name                 # the trace cuts names at 79
    return n

# ---------------------------------------------------------------- benchmark.py: score cases, positive and negative controls
def truth_lines(spot):
    return {x: i for x, i in spot.items() if i is not None}


def score_place(p, spot):
    t = truth_lines(spot)
    if p.lines is None:
        return 'abstain: ' + p.why
    return ('correct, ' if p.lines == t else 'WRONG, ') + p.how


def score_order(v, spot, rows):
    """A verdict against the stored verifier log."""
    real = reversed_pairs(spot, rows)
    said = v.status if v.status != 'abstain' else 'abstain (%s)' % v.why
    if real is None:
        return 'original not a plain permutation here: ' + (
            'abstain (%s)' % v.why if v.status == 'abstain' else 'WRONG ' + said)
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

# ---------------------------------------------------------------- c2scope: one compile against a game image
def traced_case(src, func, cl, keep=None, orig=None, base=0):
    """Compile src traced (c2sched's hooks + EncEmitFunc as hook 6). -> (Case, log, name). orig: the original's
    words (None: our own)."""
    import tempfile, shutil, c2trace, c2sched
    assert len(c2sched.HOOKS) == 6, "the Xbox 360 build tables have six c2sched hooks"
    kd = keep or tempfile.mkdtemp(prefix="ppcalign_")
    try:
        _img, _hk, rc, out, log = c2trace.run_trace(src, [A.extended(c2sched.HOOKS[0])] + c2sched.HOOKS[1:] + [A.emit_hook()], cl, keep=kd, quiet=True,
                                                   func=func)
        # hook 6 is 13.00.9044's edge marks to c2sched.parse: its events (not the IL lines under them) left out
        funcs = c2sched.parse("\n".join(ln for ln in log.splitlines()
                                        if not (ln[:2] in ("E ", "X ") and ln.split()[3:4] == ["6"])), func)
        if not funcs:
            raise SystemExit("%s never reached Schedule%s" % (func, ("\n" + out) if rc else ""))
        name, pre, _post, regions = funcs[-1]
        stem = os.path.join(kd, os.path.splitext(os.path.basename(src))[0])
        code = A.listing(open(stem + ".asm", errors="replace").read(), name)
        words, relocs = A.coff(stem + ".obj", name)
    finally:
        if not keep:
            shutil.rmtree(kd, ignore_errors=True)
    regs = A.from_c2sched(regions, c2sched.instr_text(pre, regions))
    return A.Case(name, regs, code, words, relocs, tuple(orig) if orig is not None else words, base), log, name


def rows_of(case):
    """truth.py's verifier rows from the words: (differs, our word, the original's word), relocated fields masked.
    The returned ScoreRows also keeps the raw words, relocations and base for the relocation-aware truth check:
    each moved word's own relocation mask applies to the original candidate, never the destination slot's mask."""
    out = ScoreRows(words=case.words, orig=case.orig, relocs=case.relocs, base=case.base)
    for i, w in enumerate(case.words):
        o = case.orig[i] if i < len(case.orig) else None
        m = A.mask(case.relocs.get(i))
        out.append((o is None or bool((w ^ o) & m), w & m, None if o is None else o & m))
    return out


def kinds(case, spots):
    """Counter of (node kind from the opcode, emitted or not in the stream): the code-less boundary checked."""
    c = Counter()
    for r in case.regions:
        for x, n in r.nodes.items():
            c["%s, emitted: %s" % (A.kind(n), "yes" if spots[r.index].get(x) is not None else "no")] += 1
    return c


def main(argv):
    cl = ["/O2"]
    if "--" in argv:
        k = argv.index("--")
        argv, cl = argv[:k], argv[k + 1:]
    opt = lambda n, d=None: argv[argv.index(n) + 1] if n in argv else d
    pos = [x for i, x in enumerate(argv) if not x.startswith("--") and (i == 0 or argv[i - 1] not in ("--func", "--seed", "--json"))]
    if len(pos) != 4:
        sys.exit(__doc__)
    image, va, size, src = pos[0], int(pos[1], 16), int(pos[2], 0), pos[3]
    func = opt("--func") or "FUN_%08X" % va
    orig, base = A.orig_words(image=image, va=va, size=size) if image != "-" else (None, 0)
    case, log, name = traced_case(src, func, cl, orig=orig, base=base)
    orig = case.orig
    spots = placement(log)
    rows = rows_of(case)
    stream = check_stream(log, case.words, case.relocs)
    print("# %s %08x: %d words ours, %d original; stream %s" % (name, va, len(case.words), len(orig), dict(stream)))
    place_c, order_c, res = evaluate(case.regions, spots, rows, case)
    for k, (p, v) in sorted(res.items()):
        print("  region %3d: place %-40s order %s" % (k, score_place(p, spots[k]), score_order(v, spots[k], rows)))
    ctl = controls(case, spots, random.Random(int(opt("--seed", "6251"))))
    kc = kinds(case, spots)
    for title, c in (("placement", place_c), ("order", order_c), ("node kind from the opcode, against the stream", kc),
                     ("controls", ctl)):
        print("# %s:" % title)
        for key, n in sorted(c.items(), key=lambda kv: (-kv[1], kv[0])):
            print("  %5d  %s" % (n, key))
    if opt("--json"):
        json.dump(dict(func=name, va=va, place=place_c, order=order_c, kinds=kc, controls=ctl, stream=stream),
                  open(opt("--json"), "w"), indent=1)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
