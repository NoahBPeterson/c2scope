"""Replay every pick (both issue slots) of SchSelectInstrs 6251 d0be1 from a kept c2sched log (port-x360-6251-sched.md 2).
usage: C2_BUILD=6251 uv run python tools/x360sched/replay.py LOG:FUNC ...

Model, read in the code: at each cycle's entry the ready list is re-keyed (1021f4: key = prio + 7 / (6 - busy) >> 1 / 0
by the node's unit's busy counter, only for nodes with est <= cycle; the row's 8th shift is 0) and re-sorted (key desc,
lex asc). Each slot (2 per cycle, [0x1091fb9c]) takes the first node whose unit (+0x4c) is not already used this
cycle, whose unit is available (10218f: busy < limit or issued-count < limit; limits from 0x1091eb98) and whose
est <= cycle + max(busy, 0). An issue adds the op's cost (OpSchedInfo 0x10819db0 column 1) to its unit's busy;
every cycle subtracts 1. Needs the table's ready event with `unit` (+0x4c).
"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
args = sys.argv[1:]
import c2sched
LIM = [0, 2, 24, 1, 24, 24, 24, 24, 5, 14, 1]      # first word of each unit's pair at 0x1091eb98 (11 units)
logs = args   # LOG:FUNC ...
tot = bad = tot1 = bad1 = 0
for lf in logs:
    lg, func = lf.rsplit(':', 1)
    funcs = c2sched.parse(open(lg, errors='replace').read(), func)
    for name, pre, post, regions in funcs:
        for k, r in enumerate(regions):
            N = r['nodes']
            busy = [0] * 11; cnt = [0] * 11
            ready, issued, cyc, last = [], set(), None, None
            for e in r['events']:
                if e[0] == 'add':
                    ready.append(e[1]); continue
                if e[0] == 'sel':
                    if last is not None:
                        for c in range(last, e[1]):
                            busy = [b - 1 for b in busy]
                    cyc = last = e[1]
                    continue
                slots = [x for x in e[2] if x]
                pool = [x for x in ready if x not in issued and x]
                def key(x):
                    n = N[x]; b = busy[n['unit'] & 0xffff] if (n['unit'] & 0xffff) < 11 else 0
                    bonus = 0
                    if n['est'] <= cyc:
                        bonus = 7 if b <= 0 else 0 if b > 12 else (6 - b) >> 1
                    return (-(n['prio'] + bonus), n['lex'])
                pool.sort(key=key)
                used = []
                for j, t in enumerate(slots):
                    best = None
                    for x in pool:
                        if x in used: continue
                        u = N[x]['unit'] & 0xffff
                        if any(N[y]['unit'] & 0xffff == u for y in used): continue
                        if u < 11 and not (busy[u] < LIM[u] or LIM[u] > cnt[u]): continue
                        if N[x]['est'] > cyc + max(busy[u] if u < 11 else 0, 0): continue
                        best = x; break
                    tot += 1; tot1 += j == 0
                    if best != t:
                        bad += 1; bad1 += j == 0
                        print('MISS %s r%d cyc %d slot %d: issued lex %d, model lex %s' % (name[:30], k, cyc, j, N[t]['lex'], N[best]['lex'] if best else None))
                    used.append(t)
                for t in slots:
                    u = N[t]['unit'] & 0xffff
                    if u < 11:
                        busy[u] = max(busy[u], 0) + c2sched.op_cost(N[t]['op'])[1]; cnt[u] += 1
                issued.update(e[2])
print('all picks %d of %d; slot 0 %d of %d; slot 1 %d of %d' % (tot - bad, tot, tot1 - bad1, tot1, tot - tot1 - (bad - bad1), tot - tot1))
