"""grown.py: `n = size ? size * 2 : 1; p = n ? alloc(n) : 0;`, a vector's growth.

c2 threads the second test through the arms of the first (n = 1 is not 0), and the lift of that is a loop run once with a
flag. Here it is the two tests again (Spore 00843bc0 and every container's DoInsertValue)."""
import os
import textre as re
import degoto, joinret, layout
from degoto import N


def growth(text):
    def f(lst, head):
        hit = False
        for l in list(joinret._lists(lst)):
            for k in range(len(l) - 2):
                m = re.match(r"^(il2c_f\d+) = 0;$", l[k].text or "") if l[k].kind == "stmt" else None
                d, z = l[k + 1], l[k + 2]
                if not m or d.kind != "do" or d.cond.strip() != "0" or z.kind != "if" or z.els or \
                        z.cond.strip() != "%s == 0" % m.group(1) or len(d.body) < 3:
                    continue
                q, X = d.body[0], d.body[1:]
                if q.kind != "if" or not q.els or X[-1].kind != "break" or X[-2].text != "%s = 1;" % m.group(1):
                    continue
                e = q.els[-1]
                if e.kind != "if" or e.els or len(e.then) != 1 or e.then[0].kind != "break":
                    continue
                w = re.match(r"^(t\d+) == \(int\)0$", e.cond)
                if not w or not any(re.match(r"^%s = " % w.group(1), y.text or "") for y in q.then):
                    continue
                if any(y.kind in ("break", "continue") for x in X[:-1] for y in joinret._walk([x])):
                    continue
                c = layout._split(layout._strip(q.cond), layout.INV)
                if not c:
                    continue
                l[k:k + 3] = [N("if", cond="%s %s %s" % (c[0], layout.INV[c[1]], c[2]), then=q.els[:-1], els=q.then),
                              N("if", cond="%s != (int)0" % w.group(1), then=X[:-2], els=z.then)]
                hit = True
                break
            if hit:
                break
        return hit
    out = None
    for _ in range(4):
        x = layout._rewrite(out or text, f)
        if not x:
            break
        out = x
    if not out:
        return None
    for v in set(re.findall(r"(?m)^ +int (il2c_f\d+);$", out)):
        if len(re.findall(r"\b%s\b" % v, out)) == 1:
            out = re.sub(r"(?m)^ +int %s;\n" % v, "", out)
    return out


_MEMST = re.compile(r"^( +)\*\(int\*\)\(\(char\*\)\((t\d+)\)(?: \+ (\d+))?\) = \(int\)\((t\d+)\);$")


def stored(t, near=6):
    """end, begin, capacity stored in that order: begin, end, capacity"""
    if 'FUN_00f473a0(' not in t and 'operator new' not in t: return None
    ls=t.split('\n'); ch=False
    for k in range(len(ls)-2):
        a=_MEMST.match(ls[k])
        if not a or not a.group(3): continue
        if int(a.group(3))%4: continue
        for j in range(k+1,min(len(ls),k+near)):
            b=_MEMST.match(ls[j])
            if b and b.group(1)==a.group(1) and b.group(2)==a.group(2) and int(b.group(3) or 0)==int(a.group(3))-4:
                d=[l for l in ls[k+1:j] if re.match(r'^ +%s = '%b.group(4),l)]
                if d or not any('%s + '%b.group(4) in l or ' + %s)'%b.group(4) in l for l in ls[j+1:j+9]): break
                ls.insert(k,ls.pop(j)); ch=True; break
            if not re.match(r'^ +(?:t\d+ = \(int\)\([^;*]*(?:\* \(int\)\d+|[-+] [^;*]*)\);|char\* op\d+ = [^;]*;|.*\) = \(int\)\(.*;)$',ls[j]) and not re.match(r'^ +t\d+ = \(int\)\(t\d+\);$',ls[j]) or 'FUN_' in ls[j] or '->' in ls[j]: break
    return '\n'.join(ls) if ch else None


_COPYBACK=re.compile(r'(?m)^( +)(t\d+) = \(int\)\((t\d+) \+ \(int\)\(-(\d+)\)\);\n\1(t\d+) = \(int\)\(\2 - (\(int\)\(\w+\)|t\d+)\);\n\1(t\d+) = \(int\)\(\5 >> \(int\)(\d)\);\n(\1(t\d+) = \(int\)\((?:\7 \+ \7|\7 \* \(int\)\d+)\);\n)(\1(t\d+) = \(int\)\(\10 \+ \10\);\n)?\1(t\d+) = \(int\)\(\3 - (t\d+)\);\n')


def copy_back(t, mode='ptr'):
    """copy_backward(first, end - 1, end): its size the difference of two pointers"""
    ch=[False]
    def f(m):
        ind,last,end,k,diff,first,q,sh,l1,d1,l2,d2,dst,dd=m.groups()
        if dd not in(d1,d2): return m.group(0)
        sz=1<<int(sh)
        if mode=='ptr':
            ch[0]=True
            T={1:'char',2:'short',4:'int',8:'double'}.get(sz)
            if not T: return m.group(0)
            return '%s%s* il2c_l = (%s*)(%s) - %d;\n%s%s = (int)((char*)il2c_l - (char*)(%s));\n%s%s = (int)((%s*)(%s) - (il2c_l - (%s*)(%s)));\n'%(ind,T,T,end,int(k)//sz,ind,diff,first,ind,dst,T,end,T,first)
        if mode=='vol':
            ch[0]=True
            return m.group(0)
        if mode=='inl':
            ch[0]=True
            return m.group(0).replace('%s = (int)(%s - %s)'%(diff,last,first),'%s = il2c_diff((int*)(%s), (int*)(%s))'%(diff,last,first))
    s=_COPYBACK.sub(f,t)
    if not ch[0] or s==t: return None
    if mode=='inl': s='__forceinline int il2c_diff(int* a, int* b) { return (char*)a - (char*)b; }\n'+s
    return s


_COPYEL=re.compile(r'^( +)\*\(([\w ]+)\*\)\(\(char\*\)\((t\d+)\)(?: ([+-]) (\d+))?\) = \([\w ]+\)\(\(*(?:\(?[\w ]+\)\()?\*\(([\w ]+)\*\)\(\(char\*\)\((t\d+)\)(?: ([+-]) (\d+))?\)\)*;$')


def source(t):
    """an element copied from the one before it (`new (end) T(end[-1])`): the source a pointer of its own"""
    ls=t.split('\n'); out=[]; k=0; n=0
    while k<len(ls):
        run=[]; j=k; st=None
        while j<len(ls):
            m=_COPYEL.match(ls[j])
            if not m or m.group(2)!=m.group(6) or m.group(3)!=m.group(7): break
            d=int((m.group(4) or '')+(m.group(5) or '0')); s=int((m.group(8) or '')+(m.group(9) or '0'))
            if st is None: st=d-s
            if d-s!=st or st<=0: break
            run.append((j,m,s)); j+=1
        if len(run)>=2:
            n+=1; ind=run[0][1].group(1); X=run[0][1].group(3)
            out.append('%schar* il2c_s%d = (char*)(%s) - %d;'%(ind,n,X,st))
            for q,m,s in run:
                o=s+st; l=ls[q]; i=l.rindex('((char*)(%s)'%X); e=l.index(')',i+len('((char*)(%s)'%X))
                out.append(l[:i]+'(il2c_s%d%s)'%(n,' + %d'%o if o else '')+l[e+1:])
            k=j; continue
        out.append(ls[k]); k+=1
    return '\n'.join(out) if n else None


def source_block(t):
    """`if (end) { .. *(end - K) .. }`: the element the new one is copied from, through one pointer"""
    ls=t.split('\n'); n=0; k=0
    while k<len(ls):
        m=re.match(r'^( +)if \((t\d+) != \(int\)0\) \{$',ls[k])
        if m:
            ind,X=m.group(1),m.group(2); e=next((j for j in range(k+1,len(ls)) if ls[j]==ind+'}'),None)
            if e and e-k<60:
                P=re.compile(r'\(char\*\)\(%s\) - (\d+)'%X)
                ks=[int(x) for l in ls[k+1:e] for x in P.findall(l)]
                ex=re.search(r'char\* (il2c_s\d+) = \(char\*\)\(%s\) - (\d+);'%X,'\n'.join(ls[k+1:e]))
                wr=any(re.match(r'^ +\*\([\w ]+\*\)\(\(char\*\)\(%s\)(?: \+ \d+)?\) = '%X,l) for l in ls[k+1:e])
                nodef=not any(re.match(r'^ +%s = '%X,l) for l in ls[k+1:e])
                if ks and wr and nodef and (ex and len(ks)>1 or not ex and len(set(ks))>=1 and len(ks)>=2):
                    st=int(ex.group(2)) if ex else max(ks); nm=ex.group(1) if ex else 'il2c_t%d'%n
                    first=any(re.match(r'^ +(?:\*\([\w ]+\*\)\(\(char\*\)\(%s\)\) = |t\d+ = )'%X,l) for l in ls[k+1:k+3])
                    if max(ks)<=st and (ex or first):
                        n+=1
                        for j in range(k+1,e):
                            if ex and ex.group(0) in ls[j]: continue
                            ls[j]=P.sub(lambda h:nm+(' + %d'%(st-int(h.group(1))) if st>int(h.group(1)) else ''),ls[j])
                        if ex and os.environ.get("L2C_GROWNSRC", "1") == "1":   # (its declaration ahead of every use: Spore 005c4390)
                            q=next(j for j in range(k+1,e) if ex.group(0) in ls[j])
                            ls.insert(k+1,ind+'    '+ls.pop(q).strip())
                        if not ex: ls.insert(k+1,ind+'    char* %s = (char*)(%s) - %d;'%(nm,X,st))
        k+=1
    return '\n'.join(ls) if n else None


_METHOD=re.compile(r'(?ms)^struct (il2c_m\w+) \{\n    __forceinline (\w[\w ]*) f\(([^)]*)\) \{\n(.*?)\n    \}\n\};\n')


def call_args(t, lf):
    """an inlined method's argument that is another's member's address, computed at the call"""
    out=t
    for m in list(_METHOD.finditer(t)):
        st,ret,ps,body=m.groups(); P=ps.split(', ') if ps else []
        B=body.split('\n'); d=[k for k,l in enumerate(B) if re.match(r'^        \w[\w ]* t\d+;$',l)]
        f=len(d)
        if f>=len(B): continue
        q=re.match(r'^        (t\d+) = \(int\)\((a\d+|t\d+) \+ \(int\)(\(?-?\d+\)?)\);$',B[f])
        if not q: continue
        x,a,c=q.groups(); names=[p.split()[-1] for p in P]
        if a not in names or 'int& '+a in P: continue
        rest='\n'.join(B[f+1:])
        if re.search(r'\b%s\b'%a,rest) or re.search(r'(?m)^ +%s = '%x,rest): continue
        k=next((k for k,i in enumerate(lf.ins) if i.mnemonic in('lea','add') and any(lf.var_written(k,r)==x for r in lf.acc[k][1])),None)
        if k is None or k+1>=len(lf.ins) or not re.match(r'lea e..,',lf.ins[k+1].mnemonic+' '+lf.ins[k+1].op_str): continue
        calls=[c_ for c_ in re.finditer(r'(?m)^(.*\b%s\*\)(?:.*)->f\(|.*\bmp\d+->f\()([^;\n]*)\);$'%st,out)]
        calls=[c_ for c_ in calls if st in c_.group(1)]
        if len(calls)!=1: continue
        A=calls[0].group(2).split(', '); i=names.index(a)
        if len(A)!=len(P): continue
        A2=list(A); A2[i]='(%s + %s)'%(A[i],c)
        nb=re.sub(r'(?m)^        int %s;\n'%x,'',body).replace(B[f]+'\n','',1)
        nb=re.sub(r'\b%s\b'%x,a,nb)
        out=out.replace(m.group(0),m.group(0).replace(body,nb)).replace(calls[0].group(0),calls[0].group(1)+', '.join(A2)+');')
    return out if out!=t else None


_UCOPY=re.compile(r'(?m)^( +)(t\d+) = \(int\)\((t\d+|\(int\)\(a\d+\)) - (t\d+|\(int\)\(a\d+\))\);\n((?:\1t\d+ = [^\n]*;\n)?)\1(t\d+) = \(int\)mem(cpy|move)\(\(void\*\)\(\(unsigned int\)\(([^\n]*?)\)\), \(const void\*\)\(\(unsigned int\)\(([^\n]*?)\)\), \(unsigned int\)\(\(unsigned int\)\(\2\)\)\);\n((?:\1t\d+ = [^\n]*;\n)?)\1(t\d+) = \(int\)\(\2 >> \(int\)(\d)\);\n\1(t\d+) = \(int\)\(\11 \* \(int\)(\d+)\);\n\1(t\d+) = \(int\)\(\6 \+ \13\);\n')


def ucopy(t, lf, mode='expr'):
    """uninitialized_copy(first, last, dest) of plain elements"""
    T={1:'char',2:'short',4:'int',8:'double'}; ch=[False]
    def f(m):
        ind,n,last,first,mid,r,fn,dst,src,mid2,u,sh,w,k,z=m.groups()
        sz=1<<int(sh)
        if sz not in T or int(k)!=sz or first.replace('(int)','').strip('()')!=src.replace('(int)','').strip('()') : return m.group(0)
        body=t.replace(m.group(0),'')
        if any(re.search(r'\b%s\b'%x,re.sub(r'(?m)^ +int %s;\n'%x,'',body)) for x in(n,u,w,r)): return m.group(0)
        if lf and any(lf.var_written(q,'esi')==n for q,i in enumerate(lf.ins) if 'esi' in lf.acc[q][1]): return m.group(0)   # (the size is coloured first: its parts have names)
        # the destination, made for this call
        mm=re.match(r'^ +(t\d+) = \(int\)\((.*)\);\n$',mid)
        if mm and re.sub(r'[()]|unsigned int','',dst).strip()==mm.group(1) and len(re.findall(r'\b%s\b'%mm.group(1),re.sub(r'(?m)^ +int t\d+;\n','',t)))==2:
            dst='(%s)'%mm.group(2); mid=''
        ch[0]=True
        if mode=='inl': return '%s%s%s = il2c_ucopy((%s*)(%s), (%s*)(%s), (%s*)(%s));\n'%(mid+mid2,ind,z,T[sz],first,T[sz],last,T[sz],dst)
        return '%s%s%s = (int)((%s*)mem%s((void*)(%s), (const void*)(%s), (unsigned int)((char*)(%s) - (char*)(%s))) + ((%s*)(%s) - (%s*)(%s)));\n'%(mid+mid2,ind,z,T[sz],fn,dst,src,last,first,T[sz],last,T[sz],first)
    s=_UCOPY.sub(f,t)
    if not ch[0]: return None
    return s


_LOAD=re.compile(r'^( +)(t\d+) = \(int\)\(\*\(int\*\)\(\(char\*\)\((t\d+|\(int\)\(self\)|\(int\)this)\)(?: \+ (\d+))?\)\);$')


def reserve(t, two=True):
    """first, last = begin, end, both kept over calls that are given them: made as an inlined function's arguments, last first"""
    ls=t.split('\n'); ch=False
    for k in range(len(ls)-1):
        a,b=_LOAD.match(ls[k]),_LOAD.match(ls[k+1])
        if not a or not b or a.group(1)!=b.group(1) or a.group(3)!=b.group(3) or int(b.group(4) or 0)!=int(a.group(4) or 0)+4: continue
        x,y=a.group(2),b.group(2)
        c=sum(1 for l in ls if re.search(r'FUN_\w+\((?:\(unsigned int\)\([^,]*\), )*\(unsigned int\)\(%s\), \(unsigned int\)\(%s\)'%(x,y),l))
        if c<(2 if two else 1): continue
        ls[k],ls[k+1]=ls[k+1],ls[k]; ch=True
    return '\n'.join(ls) if ch else None
