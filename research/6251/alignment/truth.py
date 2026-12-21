"""Independent emission and order checks on caller-provided logs."""
import re
from collections import Counter, defaultdict
from itertools import combinations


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


def reversed_pairs(spot, rows):
    """{(lex, lex)} issued the other way round in the original, for a region's true placement. [] when the region has no
    differing line; None when the differing text inside it is not one permutation without repeats."""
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
