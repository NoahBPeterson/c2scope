"""Print DAG edges into / out of nodes of one region.  C2_BUILD=6251 python tools/x360sched/edges.py LOG FUNC RUN REGION [LEX...]"""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
import c2sched
log, func, run, reg = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
lexes = set(int(x) for x in sys.argv[5:])
funcs = c2sched.parse(open(log, errors='replace').read(), func)
name, pre, post, regions = funcs[run - 1]
r = regions[reg]
N = r['nodes']
lx = lambda t: N[t]['lex'] if t in N else ('entry' if t == 0 else '?%x' % t)
for a, b, lat, typ, plat, eb in r['edges']:
    if not lexes or (a in N and N[a]['lex'] in lexes) or (b in N and N[b]['lex'] in lexes):
        print('%s -> %s  type %x lat %d brk %x' % (lx(a), lx(b), typ, lat, eb))
