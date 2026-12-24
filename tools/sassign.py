"""sassign.py: structure assignments, where the code reads a field a second time or fills a local from a pointer."""
import textre as re
E_=r'\(char\*\)(\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\))(?: \+ (\d+))?'
ST=re.compile(r'^( +)\*\((int|float)\*\)\(%s\) = \((?:int|float)\)\((.*)\);$'%E_)
LD=re.compile(r'^\(*(?:\((?:int|float)\)\(?)*\*\((volatile )?(int|float)\*\)\(%s\)\)*$'%E_)
TL=re.compile(r'^( +)(t\d+) = \((?:int|float)\)\((.*)\);$')
def fields(t, vol=True, minn=2):
    """consecutive fields copied, one of them read a second time: the structure assignment they are"""
    ls=t.split('\n'); n=0; k=0; sizes=set()
    cnt=lambda x:sum(len(re.findall(r'\b%s\b'%x,l)) for l in ls if l and x in l and not re.match(r'^ +(?:int|float) %s;$'%x,l))
    while k<len(ls):
        # a copy starting at line k: one line, or a load and then its store
        def copy(j):
            m=ST.match(ls[j] or '') if j<len(ls) else None
            if m:
                q=LD.match(m.group(5).strip())
                if q: return (j+1,m.group(1),m.group(3),int(m.group(4) or 0),q.group(3),int(q.group(4) or 0),bool(q.group(1)),[])
                return None
            m=TL.match(ls[j] or '') if j<len(ls) else None
            if m and j+1<len(ls):
                q=LD.match(m.group(3).strip()); s=ST.match(ls[j+1] or '')
                if q and s and s.group(5).strip('()')==m.group(2) and cnt(m.group(2))==2:
                    return (j+2,s.group(1),s.group(3),int(s.group(4) or 0),q.group(3),int(q.group(4) or 0),bool(q.group(1)),[m.group(2)])
            return None
        run=[]; j=k
        while True:
            c=copy(j)
            if not c: break
            if run:
                a=run[-1]
                if not(c[1]==a[1] and c[2]==a[2] and c[4]==a[4] and c[3]==a[3]+4 and c[5]==a[5]+4): break
            run.append(c); j=c[0]
        if len(run)>=minn and (not vol or any(c[6] for c in run)) and len(run)<=16:
            c=run[0]; N=len(run); sizes.add(N); f=lambda e,o:'((char*)%s%s)'%(e,' + %d'%o if o else '')
            ls[k:j]=['%s*(il2c_S%d*)%s = *(il2c_S%d*)%s;'%(c[1],N,f(c[2],c[3]),N,f(c[4],c[5]))]; n+=1
        k+=1
    if not n: return None
    return ''.join('struct il2c_S%d { int m[%d]; };\n'%(N,N) for N in sorted(sizes))+'\n'.join(ls)
LS=re.compile(r'^( +)\(\*\(int\*\)&(v_l\w+)\[(\d+)\]\) = \((?:int|float)\)\((.*)\);$')
def local(t, minn=3, whole=False):
    """a local's dwords loaded from consecutive places: the structure it is, copied"""
    ls=t.split('\n'); n=0; sizes=set()
    cnt=lambda x:sum(len(re.findall(r'\b%s\b'%x,l)) for l in ls if l and x in l and not re.match(r'^ +(?:int|float) %s;$'%x,l))
    k=0
    while k<len(ls):
        m0=LS.match(ls[k] or '')
        m1=TL.match(ls[k] or '')
        if not m0 and not m1: k+=1; continue
        ind=(m0 or m1).group(1); got={}; j=k; tl={}; stop=False
        src=None; nm=None; off=None; lines=set()
        while j<len(ls) and j<k+14 and (ls[j] or '').startswith(ind) and ls[j][len(ind):len(ind)+1] not in(' ','}'):
            l=ls[j]
            a=TL.match(l); b=LS.match(l)
            if a and (q:=LD.match(a.group(3).strip())) and cnt(a.group(2))==2: tl[a.group(2)]=(j,q.group(3),int(q.group(4) or 0))
            elif b:
                e=b.group(4).strip(); q=LD.match(e); y=e.strip('()'); y=y[4:].strip('()') if y.startswith('int)') else y
                z=(None,q.group(3),int(q.group(4) or 0)) if q else tl.get(y)
                if z and (nm in(None,b.group(2))):
                    i=int(b.group(3)); o=z[2]-4*i
                    if src is None: src,nm,off=z[1],b.group(2),o
                    if z[1]==src and o==off and i not in got:
                        got[i]=j; lines.add(j)
                        if z[0] is not None: lines.add(z[0])
                elif nm==b.group(2): break
            elif 'FUN_' in l or '->' in l or re.match(r'^ *(if|while|for|do|return|switch|case|\w+:)',l): break
            elif src and any(re.match(r'^ +%s '%re.escape(x),l) for x in re.findall(r't\d+|a\d+',src)): break
            j+=1
        I=sorted(got)
        if len(I)>=minn and I==list(range(I[0],I[0]+len(I))) and off+4*I[0]>=0:
            N=len(I); sizes.add(N); f=min(lines)
            d=re.search(r'int %s\[(\d+)\];'%nm,t)
            if d and (not whole or int(d.group(1))==N):
                at=min(got.values()); o=off+4*I[0]
                ls[at]='%s*(il2c_S%d*)((int*)&%s + %d) = *(il2c_S%d*)((char*)%s%s);'%(ind,N,nm,I[0],N,src,' + %d'%o if o else '')
                for x in lines:
                    if x!=at: ls[x]=None
                ls=[x for x in ls if x is not None]; n+=1
        k+=1
    if not n: return None
    s='\n'.join(ls)
    return ''.join('struct il2c_S%d { int m[%d]; };\n'%(N,N) for N in sorted(sizes))+s.replace('((int*)&','((int*)&') 
