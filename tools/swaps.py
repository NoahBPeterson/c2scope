"""swaps.py: two containers swapped: their fields exchanged through references, their allocators compared."""
import textre as re


A=re.compile(r'^( +)(t\d+) = \(int\)\((\*\(int\*\)\(\(char\*\)(\(.*?\))(?: \+ \d+)?\))\);$')
L2=re.compile(r'(?m)^( +)if \(\(\((?:int)\)\((t\d+|\(int\)\((?:self|this)\)) \+ \(int\)(\d+)\)\) == \(\(int\)\(\(int\)\((a\d+)\) \+ \(int\)(\d+)\)\)\) \{$')


def member(t,v):
    """`__fastcall f(self, edx, ..)`: the member function it is"""
    if 'D_%08x'%v in t: return None
    m=re.search(r'(?m)^extern "C" ([\w ]+?\**) __fastcall FUN_%08x\(char\* self(?:, int edx_unused)?(?:, ([^)\n]*))?\)\n\{\n'%v,t)
    if not m: return None
    ret,ps=m.group(1).strip(),m.group(2) or ''
    e=t.find('\n}\n',m.end()); b=t[m.end():e] if e>0 else t[m.end():]
    if re.search(r'\bself\s*(?:=(?!=)|\+=|-=)|&\(?self\b|\bedx_unused\b',b): return None
    n='FUN_%08x'%v
    if re.search(r'\b%s\b'%n,b): return None
    b=re.sub(r'\bself\b','this',b)
    h='struct D_%08x { %s %s(%s); };\n%s D_%08x::%s(%s)\n{\n'%(v,ret,n,ps,ret,v,n,ps)
    t2=t[:m.start()]+h+b+(t[e:] if e>0 else '')
    return re.sub(r'(?m)^extern "C" [^\n]*__fastcall %s\([^\n]*\);\n'%n,'',t2)


def swap(t,v):
    """t = a; a = b; b = t: swap(a, b), its operands references"""
    ls=t.split('\n'); ch=False; out=[]; k=0
    while k<len(ls):
        m=A.match(ls[k])
        if m and k+2<len(ls):
            ind,x,a=m.group(1),m.group(2),m.group(3)
            p=re.match(r'^%s%s = \(int\)\(+(?:\(int\)\()?(\*\(int\*\)\(.*?\))\)*;$'%(ind,re.escape(a)),ls[k+1])
            q=re.match(r'^%s(\*\(int\*\)\(.*\)) = \(int\)\(%s\);$'%(ind,x),ls[k+2])
            if p and q:
                b=q.group(1)
                if b in ls[k+1].split(' = ',1)[1]:
                    u=sum(len(re.findall(r'\b%s\b'%x,l)) for l in ls if not re.match(r'^ +int %s;'%x,l))
                    if u==2:
                        out.append('%sil2c_swap(%s, %s);'%(ind,a,b)); k+=3; ch=True; continue
        out.append(ls[k]); k+=1
    if not ch: return None
    s='\n'.join(out)
    return 'template<class T> __forceinline void il2c_swap(T& a, T& b) { T x = a; a = b; b = x; }\n'+s


def containers(t, v):
    """swap of two containers: their allocators compared by address, their fields exchanged"""
    x=swap(t,v)
    m=L2.search(x or '')
    if not m: return x
    q=m.group(2)
    if q.startswith('t') and not re.search(r'(?m)^ +%s = \(int\)\(\(int\)\(self\)\);$'%q,x): return x
    k,k2=int(m.group(3)),int(m.group(5)); y=member(x,v)
    if k!=k2 or k%4 or not y: return x
    m=L2.search(y)
    y=y.replace(m.group(0),'%sif (((il2c_V*)(this))->a == ((il2c_V*)(%s))->a) {'%(m.group(1),m.group(4)),1)
    return 'struct il2c_A { int x; };\ninline bool operator==(const il2c_A& a, const il2c_A& b) { return &a == &b; }\nstruct il2c_V { int p[%d]; il2c_A a; };\n'%(k//4)+y
