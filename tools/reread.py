"""reread.py: where a location the code reads twice needs no volatile.

reloads.mark writes a second load of one location as a volatile read. c2 reads it again by itself where the value is a
call's object or stands in a condition, and where an address is read through a pointer of its own."""
import textre as re

PAT=re.compile(r'\*\(volatile (int|float|unsigned char|unsigned short|unsigned int)\*\)\(')
def bal(t,i):
    d=0
    for k in range(i,len(t)):
        d+=(t[k]=='(')-(t[k]==')')
        if d==0: return k+1
def ctx(t,i):
    """what a volatile read at i is: an object, an address, other"""
    k=i; 
    while k>0 and t[k-1] in '(' or t[k-5:k]=='(int)': k-= 5 if t[k-5:k]=='(int)' else 1
    p=t[max(0,k-40):k]
    if re.search(r'\w+\*\)$',p) and 'char*)' not in p[-8:]: return 'obj' if re.search(r'(?:C_|il2c_vc)\w+\*\)$',p) else 'addr?'
    if p.endswith('(char*)'): return 'addr'
    if p.rstrip().endswith('='): return 'asg'
    return 'other'


LEAVES = re.compile(r"\n +if \(([^\n]*) == \((?:unsigned )?int\)0\) \{\s*(?:break|continue|return[^;{}]*);\s*\}\s*$")


def plain(t):
    out = t
    for m in reversed(list(PAT.finditer(t))):
        e = bal(t, m.end() - 1)
        if re.match(r" [-+|&^]?= ", t[e:e + 4]):
            continue
        kind = ctx(t, m.start())
        ls = out.rfind("\n", 0, m.start()) + 1
        line = out[ls:out.find("\n", ls)]
        if kind == "addr":
            if line.lstrip().startswith(("}", "while", "case", "else")) or re.match(r" +if \(", line) and (
                    "&&" in out[ls:m.start()] or "||" in out[ls:m.start()]):
                continue
            nm = "vq%d" % m.start()
            out = out[:ls] + "%s%s* %s = (%s*)%s;\n" % (re.match(" *", line).group(0), m.group(1), nm, m.group(1),
                                                       out[m.end() - 1:e]) + out[ls:m.start()] + "*" + nm + out[e:]
        elif kind == "obj" or kind == "other":
            nx = out[ls + len(line) + 1:].lstrip()
            if line.lstrip().startswith(("}", "while")) or nx.startswith(("continue", "break")):
                continue
            if kind == "obj" and not re.search(r"\{\s*(?:t\d+ = [^;]*;\s*)*$", out[:ls]):
                g = LEAVES.search(out[:ls])            # (`if (p == 0) break; p->f()` tests it just before too)
                if not g or out[m.end() - 1:e] not in g.group(1):
                    continue                           # (something between the test and the call)
            out = out[:m.start()] + "*(%s*)(" % m.group(1) + out[m.end():]
    return out if out != t else None
