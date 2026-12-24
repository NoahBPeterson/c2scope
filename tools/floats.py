"""floats.py: float arithmetic written where it is used, without copies (the priorities of the SSE registers)."""
import textre as re
FN=re.compile(r"(?m)^[^\n;]*\bFUN_[0-9a-f]{8}\([^;\n]*\)\n\{\n")
def body(t):
    ms=list(FN.finditer(t))
    if not ms: return None
    e=t.find('\n}\n',ms[-1].end())
    return (ms[-1].end(),e) if e>0 else None
DEF=re.compile(r'^( +)(t\d+) = \(float\)\((.*)\);$')
def in_place(t, copies=True, ops=True, loads=True):
    if len(t)>9000 or 'float t' not in t: return None
    b=body(t)
    if not b: return None
    ls=t[b[0]:b[1]].split('\n'); F=set(re.findall(r'(?m)^ +float (t\d+);',t)); ch=True; any_=False
    n=0
    while ch and n<400:
        ch=False; n+=1
        for k,l in enumerate(ls):
            m=DEF.match(l)
            if not m or m.group(2) not in F: continue
            ind,x,e=m.groups(); p=re.compile(r'\b%s\b'%x)
            defs=[j for j,y in enumerate(ls) if re.match(r'^ +%s = '%x,y)]
            us=[j for j,y in enumerate(ls) if p.search(y) and j!=k and not re.match(r'^ +float %s;$'%x,y)]
            if len(defs)!=1 or not us or min(us)<k: continue
            cp=re.match(r'^\(?(t\d+)\)?$',e)
            if cp:
                if not copies: continue
                y=cp.group(1)
                if y not in F or sum(bool(re.match(r'^ +%s = '%y,z)) for z in ls)!=1: continue
                for j in us: ls[j]=p.sub(y,ls[j])
                del ls[k]; ch=any_=True; break
            if len(us)!=1 or len(p.findall(ls[us[0]]))!=1: continue
            u=us[0]
            if not ls[u].startswith(ind) or ls[u][len(ind)]==' ' or ls[u].lstrip().startswith(('}','while','for')): continue
            mid=ls[k+1:u]
            if any(len(z)-len(z.lstrip())!=len(ind) and z.strip() for z in mid): continue
            mem='*(' in e
            if mem and not loads or not mem and not ops: continue
            if re.match(r'^\(float\)\(?-?[\d.]',e): continue
            vs=set(re.findall(r'\b(?:t\d+|a\d+|v_\w+)\b',e))
            if any(re.match(r'^ +%s = '%z,y) for z in vs for y in mid): continue
            if mem or 'v_' in e:
                if any(re.search(r'FUN_|->|^ *\*\(|^ *\(\*\(|^ *v_',y) for y in mid) : continue
            if re.search(r'->|FUN_',e): continue
            if mem and re.search(r'= \(float\)\(%s\);$'%x,ls[u]): continue
            ls[u]=p.sub(lambda h:'((float)(%s))'%e,ls[u]); del ls[k]; ch=any_=True; break
    return t[:b[0]]+'\n'.join(ls)+t[b[1]:] if any_ else None
