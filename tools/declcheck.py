"""Our declarations against the 14.00 public names: convention and @N (bytes of ALL parameters, ecx/edx included).

Reads the last c2score run. Each wrong definition is printed with the original's ret N and the 15.00 PDB prototype (a hint: another build).
usage: python3 tools/declcheck.py
"""
import re, glob, os, collections
pub = collections.defaultdict(list)
for l in open('work/port1500/pubs14.txt'):
    p = l.split()
    if len(p) == 2: pub[p[0]].append(p[1])
def dec(n):
    for rx, c in ((r'@(\w+)@(\d+)', 'fastcall'), (r'_(\w+)@(\d+)', 'stdcall'), (r'_(\w+)', 'cdecl')):
        m = re.fullmatch(rx, n)
        if m: return m.group(1), c, int(m.group(2)) if m.lastindex > 1 else None
pdb = {}
for l in open('work/index/15.00.30729.1/c2.dll.csv', errors='replace'):
    for s in re.findall(r'\?(\w+)@@(Y\w[^\s,"]*)', l): pdb.setdefault(s[0], s[1])
def rets(va):
    p = f'work/c2judge/orig/{va}.s'
    if not os.path.exists(p): return '-'
    return '/'.join(sorted({m or '0' for m in re.findall(r'(?m)\bret[nl]?\s*(0x[0-9a-f]+|\d+)?\s*$', open(p).read())})) or 'none'
P = collections.defaultdict(set)
for va, ns in pub.items():
    for n in ns:
        imp = n.startswith('__imp_') and not n.startswith('__imp_load_'); d = dec(n[6:] if imp else n)
        if d: P[d[0]].add((d[1], d[2], imp, va))
decl = collections.defaultdict(list)
for f in glob.glob('src/c2/*.h'):
    for i, l in enumerate(open(f, encoding='latin-1'), 1):
        m = re.match(r'([^;/#]*?)\b(\w+)\(([^;{()]*)\);', l)
        if m: decl[m.group(2)].append((f'{os.path.basename(f)}:{i}', l.split('//')[0].strip()))
out = {'IMPORT': [], 'DEF': []}
for nm, ds in decl.items():
    w = [x for x in P.get(nm, ()) if x[2]]
    if w and not any(x for x in P[nm] if not x[2]) and any('dllimport' not in d for _, d in ds): out['IMPORT'].append((nm, w[0][:2], pdb.get(nm, '-'), ds))
for l in open('work/decomp/progress/c2_functions.txt'):
    m = re.match(r'([0-9a-f]{8})\s+\d+\s+(MATCH|\d+\s+diff)', l)
    if not m: continue
    ns = re.findall(r'(?<!\S)(@\w+@\d+|_\w+(?:@\d+)?)(?!\S)', l.split('(bound')[0]); o = dec(ns[-1]) if ns else None
    c = [x for x in map(dec, pub.get(m.group(1), [])) if x and o and x[0] == o[0]]
    if c and c[0] != o: out['DEF'].append((m.group(1), o, c[0][1:], rets(m.group(1)), 'MATCH' if m.group(2) == 'MATCH' else '', pdb.get(o[0], '-'), [d for _, d in decl.get(o[0], [])][:1]))
for k, v in out.items():
    print('==', k, len(v))
    for r in v: print(' | '.join(str(x) for x in r))
