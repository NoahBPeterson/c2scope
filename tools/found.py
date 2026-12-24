"""found.py: an inlined container find, whose result is one of two iterators (`return p ? iterator(p, bucket) : end()`)."""
import textre as re


def _set(ind, s, k):
    return re.compile(r"^%s\(\*\(int\*\)&%s\[%d\]\) = \(int\)\((.*)\);$" % (ind, s, k))


def found(t):
    """an inlined `find`: its node's iterator if it found one, else the end's: one conditional"""
    ls=t.split('\n')
    for k,l in enumerate(ls):
        m=re.match(r'^( +)(il2c_f\d+) = 0;$',l)
        if not m or k+1>=len(ls): continue
        ind,f=m.groups(); q=re.match(r'^%sif \((t\d+) != \(int\)0\) \{$'%ind,ls[k+1])
        if not q: continue
        P=q.group(1); T=next((j for j in range(k+2,len(ls)) if ls[j]=='%sif (%s == 0) {'%(ind,f)),None)
        if T is None: continue
        e=next((j for j in range(T+1,len(ls)) if ls[j]==ind+'}'),None)
        if e is None: continue
        w=next((j for j in range(k+2,T) if ls[j].strip()=='%s = 1;'%f),None)
        if w is None or sum(f in x for x in ls)!=4: continue
        i2=(len(ls[w]) - len(ls[w].lstrip()))*' '; s=re.match(r'^%s\(\*\(int\*\)&(\w+)\[1\]\) = \(int\)\((t\d+)\);$'%i2,ls[w-1])
        if not s: continue
        sl,B=s.groups()
        if not (a:=_set(i2,sl,0).match(ls[w-2])) or a.group(1)!=P or ls[w+1].strip()!='break;': continue
        d={}; e0=e1=None; ok=True
        for x in ls[T+1:e]:
            x=x[4:]
            if (g:=_set(ind,sl,0).match(x)): e0=g.group(1)
            elif (g:=_set(ind,sl,1).match(x)): e1=g.group(1)
            elif (g:=re.match(r'^ +(t\d+) = (.*);$',x)): d[g.group(1)]=g.group(2)
            else: ok=False
        if not ok or e0 is None or e1 is None: continue
        rest='\n'.join(ls[e+1:])
        if any(re.search(r'\b%s\b'%x,rest) for x in d): continue
        def sub(x):
            for _ in range(5): x=re.sub(r'\bt\d+\b',lambda h:'(%s)'%d[h.group(0)] if h.group(0) in d else h.group(0),x)
            return x
        g=re.match(r'^%s(t\d+) = \(int\)\(\(int\)&%s\);$'%(ind,sl),ls[e+1])
        if not g or sl in '\n'.join(ls[e+2:]): continue
        w0=w-2
        if re.match(r'^ +if \(%s == \(int\)0\) \{$'%P,ls[w0-3]) and ls[w0-2].strip()=='break;': w0-=3
        x='(%s != 0 ? il2c_I(%s, %s) : il2c_I(%s, %s))'%(P,P,B,sub(e0),sub(e1))
        r=g.group(1); tail=ls[e+2:]; ctor=''
        c=re.match(r'^%s(t\d+) = \(int\)\(\*\(int\*\)\(\(char\*\)\(%s\) \+ 4\)\);$'%(ind,r),tail[0]); c2=c and re.match(r'^%sreturn il2c_R\(.*\*\(int\*\)\(\(char\*\)\(%s\)\).*, \(%s\)\);$'%(ind,r,c.group(1)),tail[1])
        if c2:
            new=['%sreturn il2c_R(%s);'%(ind,x)]; tail=tail[2:]; ctor=' il2c_R(const il2c_I& o) : m0(o.m0), m1(o.m1) {}'
        else: new=['%sconst il2c_I& il2c_i = %s;'%(ind,x),'%s%s = (int)&il2c_i;'%(ind,r)]
        mid=ls[k+1:w0]+[i2+'break;']+ls[w+2:T]
        out=ls[:k]+mid+new+tail
        s='\n'.join(x for x in out if x.strip() not in('int %s;'%f,'int %s[2];'%sl))
        s=s.replace('il2c_R(int a0, int a1)',ctor.strip()+' il2c_R(int a0, int a1)',1)
        return 'struct il2c_I { int m0; int m1; il2c_I(int a0, int a1) : m0(a0), m1(a1) {} };\n'+s
    return None
IND=lambda l:len(l)-len(l.lstrip())
DECL=re.compile(r'^    ((?:unsigned )?(?:int|float|char|short|double|__m128[id]?|__m64|__int64)) (x\d+|y\d+|v_l\w+)((?:\[\d+\])*);$')


def inner(t, pat='x|v_l|y'):
    """a variable the code takes the address of, declared in the block that uses it: its address has not escaped before"""
    i=t.rfind('\n{\n')
    if i<0: return None
    head,ls=t[:i+3],t[i+3:].split('\n'); end=next((k for k,l in enumerate(ls) if l=='}'),None); ch=False
    if end is None: return None
    for k in range(end):
        m=DECL.match(ls[k] or '')
        if not m or not re.match(pat,m.group(2)): continue
        nm=m.group(2); p=re.compile(r'\b%s\b'%nm)
        use=[j for j in range(end) if j!=k and ls[j] is not None and p.search(ls[j])]
        if not use or not any(re.search(r'&\(?%s\b(?!\[)'%nm,ls[j]) for j in use): continue
        lo,hi=use[0],use[-1]
        if any(re.match(r'^ *(case\b.*|default:|\w+:;?)$',l) for l in ls[:end] if l): continue
        # the block: its opening line above lo whose end is below hi
        best=None; j=lo if ls[lo].rstrip().endswith('{') is False else lo
        need=IND(ls[lo]); a=lo
        while True:
            # enclosing opener of line a
            o=next((x for x in range(a-1,-1,-1) if ls[x] and ls[x].strip() and IND(ls[x])<IND(ls[a]) and ls[x].rstrip().endswith('{')),None)
            if o is None: break
            c=next((x for x in range(o+1,end+1) if ls[x] and ls[x].strip() and IND(ls[x])==IND(ls[o])),None)
            if c is not None and c>hi: best=(o,c); break
            a=o
        if not best or best[0]<0 : continue
        o,c=best
        first=ls[lo].strip()
        if not re.match(r'^(?:\(?\*\([\w ]+\*\)&\(?%s\b(?:\[\d+\])?\)*|%s(?:\[\d+\])?) = '%(nm,nm),first) and not re.search(r'&\(?%s\b'%nm,first): continue
        dl=' '*(IND(ls[o])+4)+ls[k].strip(); ls[k]=None; ls[o]=ls[o]+'\n'+dl; ch=True
    return head+'\n'.join(l for l in ls if l is not None) if ch else None


def refs(t):
    """an inlined function's `int& aN` it writes first: a local of its own"""
    out=t
    for m in re.finditer(r'(?ms)^struct (il2c_m\w+) \{\n    __forceinline (\w[\w ]*) f\(([^)]*)\) \{\n(.*?)\n    \}\n\};\n',t):
        st,ret,ps,body=m.groups(); P=ps.split(', ')
        for a in re.findall(r'\bint& (a\d+)',ps):
            us=[l for l in body.split('\n') if re.search(r'\b%s\b'%a,l)]
            if not us or not re.match(r'^ *\*\(int\*\)&\(%s\) = '%a,us[0]): continue
            calls=list(re.finditer(r'(\b%s\*?\)?[^;\n]*->f|\w+->f)\(([^;\n]*)\);'%st,out))
            calls=[c for c in calls if st in c.group(0)]
            if len(calls)!=1: continue
            args=calls[0].group(2).split(', '); k=P.index('int& '+a)
            if len(args)!=len(P) or args[k]!=a or re.search(r'\b%s\b'%a,out[calls[0].end():]): continue
            # the body as a function of its own, its local declared inside
            f='\n{\n'+'    int %s;\n'%a.replace('a','x')+'\n'.join(l[4:] for l in re.sub(r'\b%s\b'%a,a.replace('a','x'),body).split('\n'))+'\n}\n'
            g=inner(f) or f
            nb='\n'.join('    '+l for l in g[3:-3].split('\n'))
            NP=P[:k]+P[k+1:]; NA=args[:k]+args[k+1:]
            new=m.group(0).replace('f(%s)'%ps,'f(%s)'%', '.join(NP)).replace(body,nb)
            c=calls[0].group(0); nc=c[:c.rindex('('+calls[0].group(2)+');')]+'('+', '.join(NA)+');'
            out=out.replace(m.group(0),new).replace(c,nc); break
    return out if out!=t else None


RET=re.compile(r"^( +)return (?:\((?:unsigned )?\w+\))?\(?(t\d+)\)?;$")


def one_ret(t):
    """several ways out that each return what a member now holds: the one `return m;` at the end (c2 gives each its own)"""
    i=t.rfind('\n{\n'); 
    if i<0: return None
    head,ls=t[:i+3],t[i+3:].split('\n'); end=next((k for k,l in enumerate(ls) if l=='}'),None)
    if end is None: return None
    f=end-1
    m=RET.match(ls[f])
    if not m or m.group(1)!='    ': return None
    q=re.match(r'^    %s = \(\w[\w ]*\)\(\*\((volatile )?(\w[\w ]*\*)\)(\(.*)\);$'%m.group(2),ls[f-1])
    if not q: return None
    M=q.group(3); ty=q.group(2); acc=re.compile(r'\*\((?:volatile )?%s\)%s'%(re.escape(ty),re.escape(M)))
    E=set()
    for _ in range(3):
        for l in ls[:end]:
            a=re.match(r'^ +(t\d+) = \(int\)\((.*)\);$',l)
            if a and (acc.fullmatch(a.group(2).strip()) or a.group(2).strip('()') in E): E.add(a.group(1))
            b=re.match(r'^ +(.*?) = \(\w[\w ]*\)\(\(?(t\d+)\)?\);$',l)
            if b and acc.fullmatch(b.group(1).strip()): E.add(b.group(2))
    gone=set(); fin=f-1
    rets=[k for k in range(end) if k!=f and RET.match(ls[k])]
    if not rets: return None
    for k in reversed(rets):
        x=RET.match(ls[k]).group(2)
        if x not in E: continue
        st=k
        if re.match(r'^ +%s = '%x,ls[k-1]) and len([l for l in ls[:end] if re.search(r'\b%s\b'%x,l) and not re.match(r'^ +int %s;'%x,l)])==2: st=k-1
        j=k+1; ok=None; lvl=IND(ls[k])
        while j<end:
            l=ls[j]
            if j in gone or not l.strip(): j+=1; continue
            if l.strip()=='}':
                o=next((y for y in range(j-1,-1,-1) if ls[y].strip() and IND(ls[y])==IND(l)),None)
                if o is None or not re.match(r'^ *(if|\} else)',ls[o]): ok=False; break
                j+=1; continue
            if re.match(r'^ *\} else',l):
                d=IND(l); j=next(y for y in range(j+1,end+1) if ls[y].strip()=='}' and IND(ls[y])==d)+1; continue
            ok= j==fin; break
        if ok: gone|=set(range(st,k+1))
    if not gone: return None
    if len([k for k in rets if k not in gone])>0 and False: return None
    ls[f-1]=ls[f-1].replace('*(volatile ','*(')
    out=[l for k,l in enumerate(ls) if k not in gone]
    s='\n'.join(out)
    s=re.sub(r'(?m)^( +)\} else \{\n\1\}\n',r'\1}\n',s)
    return head+s


import sinkstep
ST=re.compile(r'^( +)\*\((int|float|unsigned char|unsigned short|char|short)\*\)(\(.*?\)) = (.*);$')


def dblstore(t):
    """one place stored twice with nothing between that reads it: both are in the code"""
    ls=t.split('\n'); ch=False
    for k,l in enumerate(ls):
        m=ST.match(l)
        if not m: continue
        ind,ty,lv,_=m.groups()
        for j in range(k+1,min(len(ls),k+25)):
            y=ls[j]
            if not y.startswith(ind) or y[len(ind):len(ind)+1] in(' ','}','') : break
            if 'FUN_' in y or '->' in y or re.match(r'^ *(if|while|for|do|return|switch)\b',y): break
            n=ST.match(y)
            if n and n.group(2)==ty and n.group(3)==lv and lv not in n.group(4):
                ls[k]=l.replace('*(%s*)%s'%(ty,lv),'*(volatile %s*)%s'%(ty,lv),1); ch=True; break
            if lv in y: break
    return '\n'.join(ls) if ch else None


CALL=re.compile(r'\(\(\(il2c_gm(\d+)\*\)\((t\d+)\)\)->\*\(\*\(il2c_gp\1\*\)&\(\*\(int\*\)\(\(char\*\)\((t\d+)\)(?: \+ (\d+))?\)\)\)\)\(')


def bal(t,i):
    d=0
    for k in range(i,len(t)):
        d+=(t[k]=='(')-(t[k]==')')
        if d==0: return k+1


def slot_first(t, mode='nest'):
    """p->m(.., f(), ..): the method's slot is loaded first, then the arguments' calls are made: a virtual call whose arguments are written in it"""
    ls=t.split('\n'); ch=False; pre=[]; n=0
    for k in range(len(ls)):
        m=CALL.search(ls[k] or '')
        if not m: continue
        gm,obj,loc,off=m.groups(); off=int(off or 0)
        ind=re.match(' *',ls[k]).group(0)
        # back to where the slot's address was made
        D={}; st=k
        j=k-1; vt=None; pobj=None; okk=True; got=None
        while j>=0 and ls[j] is not None:
            q=re.match(r'^( *)(t\d+) = (.*);$',ls[j])
            if not q or q.group(1)!=ind: break
            x,e=q.group(2),q.group(3)
            if x in D: break
            D[x]=(j,e)
            a=re.match(r'^\(int\)\((t\d+) \+ \(int\)(\d+)\)$',D[loc][1]) if loc in D else None
            src=a.group(1) if a else (loc if loc in D else None)
            if src and src in D:
                b=re.match(r'^\(int\)\(\*\(int\*\)\(\(char\*\)\((t\d+|\(int\)\(a\d+\)|\(int\)\(self\))\)\)\)$',D[src][1])
                if b: got=(j,src,b.group(1),int(a.group(2)) if a else 0); break
            j-=1
        if not got: continue
        j,src,p,o2=got; slot=off+o2
        if slot%4: continue
        # object of the call is p, or a copy of it
        oo=obj
        if oo!=p:
            if not(oo in D and D[oo][1] in('(int)(%s)'%p,'(int)(%s)'%p.strip('()'))): continue
        e0=m.end()-1; e1=bal(ls[k],e0); args=ls[k][e0+1:e1-1]
        skip={src,loc,oo} if oo!=p else {src,loc}
        mid=[x for x in D if D[x][0]>j and x not in skip]
        mid.sort(key=lambda x:-D[x][0])
        ok=True
        rest='\n'.join(l for q,l in enumerate(ls) if l is not None and not re.match(r'^ *(?:unsigned |signed )?\w+ t\d+;$',l))
        for x in skip:
            if len(re.findall(r'\b%s\b'%x,rest))!=2 and not(x==src==loc): ok=False
        for x in mid:
            c=len(re.findall(r'\b%s\b'%x,rest))
            if c!=2 or len(re.findall(r'\b%s\b'%x,args))!=1 or sinkstep.CALL.search(D[x][1]) and sinkstep.table_first(args,x):
                ok=False; break                 # (a call inside another virtual call: that one's table was read after it)
            args=re.sub(r'\b%s\b'%x,lambda h:'(%s)'%D[x][1],args)
        if not ok: 
            continue
        td=re.search(r'typedef (.*) \(il2c_gm%s::\*il2c_gp%s\)\((.*)\);'%(gm,gm),t)
        if not td: continue
        if mode=='nest':
            ls[k]=ls[k][:e0+1]+args+ls[k][e1-1:]
            for x in mid: ls[D[x][0]]=None
            ch=True; continue
        if mode=='two' and args.count('(unsigned int)(')<2 and False: continue
        cls='il2c_vq%d'%n; n+=1; s=slot//4
        pre.append('struct %s {\n%s    virtual %s s%d(%s);\n};\n'%(cls,''.join('    virtual void s%d();\n'%z for z in range(s)),td.group(1),s,td.group(2)))
        ls[k]=ls[k][:m.start()]+'((%s*)(%s))->s%d(%s)'%(cls,p,s,args)+ls[k][e1:]
        for x in list(skip)+mid: 
            if x in D: ls[D[x][0]]=None
        ch=True
    if not ch: return None
    s='\n'.join(l for l in ls if l is not None)
    s=re.sub(r'\(\(\(il2c_vq',r'((il2c_vq',s) if False else s
    i=s.find('struct il2c_gm'); i=max(0,i)
    return s[:i]+''.join(pre)+s[i:]


_LOCAL=re.compile(r'(?m)^( +)(int|float) v_l(\d+)(?:\[(\d+)\])?;$')


def room(t, arr=False, mx=256):
    """a local whose address a call is given: it is as large as the room to the next one"""
    i=t.rfind('\n{\n')
    if i<0 or '(&v_l' in t: return None
    head,b=t[:i],t[i:]
    ds=list(_LOCAL.finditer(b)); N=sorted({int(d.group(3)) for d in ds}|{0})
    other={int(x) for x in re.findall(r'v_l(\d+)',b)}
    if not other<=set(N): N=sorted(other|{0})
    ch=False
    for d in ds:
        ind,ty,n,k=d.groups(); n=int(n); k0=int(k or 1); nm='v_l%d'%n
        if ty!='int' or k and not arr: continue
        if sum(1 for q in ds if int(q.group(3))==n)!=1: continue
        below=max(x for x in N if x<n); room=n-below
        if room%4 or room<=4*k0 or room>mx: continue
        # the address leaves the function
        if not re.search(r'\(int\)&%s\b(?!\[)'%nm,b): continue
        if k is None:
            if re.search(r'\*\([\w ]+\*\)&\(?%s\b|&%s \+'%(nm,nm),b): continue
            rest=b.replace(d.group(0),'')
            rest=re.sub(r'(?<!&)\b%s\b'%nm,'(*(int*)&%s[0])'%nm,rest)
            b=b.replace(d.group(0),'%sint %s[%d];'%(ind,nm,room//4))
            j=b.index('%sint %s[%d];'%(ind,nm,room//4)); L=len('%sint %s[%d];'%(ind,nm,room//4))
            b=re.sub(r'(?<!&)\b%s\b'%nm,'(*(int*)&%s[0])'%nm,b[:j])+b[j:j+L]+re.sub(r'(?<!&)\b%s\b'%nm,'(*(int*)&%s[0])'%nm,b[j+L:])
        else:
            b=b.replace(d.group(0),'%sint %s[%d];'%(ind,nm,room//4))
        ch=True
    return head+b if ch else None
