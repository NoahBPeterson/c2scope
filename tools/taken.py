"""taken.py: `if (p) { q = p; p = 0; q->Release(); }`: the test reads the place, the value is taken inside."""
import textre as re


LD=re.compile(r'^( +)(t\d+) = \(int\)\((.*)\);$')


def inside(t, lf, ecx=True, store=False):
    ls=t.split('\n'); ch=False
    if ecx:
        webs={lf.var_written(k,'ecx') for k,i in enumerate(lf.ins) if i.mnemonic=='mov' and i.op_str.startswith('ecx, dword ptr [') and k+3<len(lf.ins) and any(x.mnemonic=='test' and x.op_str=='ecx, ecx' for x in lf.ins[k+1:k+4])}
    k=0
    while k<len(ls):
        m=LD.match(ls[k]); k+=1
        if not m: continue
        ind,x,e=m.groups()
        simple=re.match(r'^(?:\(int\)\()*\(?(?:v_l\d+|x\d+|\*\(int\*\)&[vx]\w+(?:\[\d+\])?|\*\(int\*\)\(\(char\*\)\(+(?:\(int\)\()*\w+\)+(?: \+ \d+)?\)|\*\(int\*\)g_[0-9a-f]+)\)*$',e)
        if not simple or 'volatile' in e: continue
        if ecx and x not in webs: continue
        j=k
        while j<len(ls) and j<k+3 and re.match(r'^ +t\d+ = \(int\)\(t\d+\);$',ls[j]) and not re.search(r'\b%s\b'%x,ls[j]): j+=1
        if j>=len(ls) or ls[j]!='%sif (%s != (int)0) {'%(ind,x): continue
        end=next((q for q in range(j+1,len(ls)) if ls[q].startswith(ind+'}')),None)
        if end is None or ls[end]!=ind+'}': continue
        al=[q for q,l in enumerate(ls) if re.search(r'\b%s\b'%x,l) and not re.match(r'^ +int %s;$'%x,l)]
        if any(q!=k-1 and not j<=q<end for q in al) or len(al)<3: continue
        if store and not any(re.match(r'^ +(?:\*\(\w+\*\)&?\(*)?',l) and re.sub(r'\(int\)','',l).strip().startswith(re.sub(r'\(int\)','',e)) for l in ls[j+1:end]): continue
        ls[j]='%sif ((int)(%s) != (int)0) {'%(ind,e)
        ls.insert(j+1,'%s    %s'%(ind,ls[k-1].strip())); del ls[k-1]; ch=True
    return '\n'.join(ls) if ch else None
