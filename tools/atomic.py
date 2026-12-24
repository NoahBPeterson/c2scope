"""atomic.py: InterlockedIncrement / Decrement where the code adds 1 or -1 under lock."""
import textre as re
K=re.compile(r'(?m)^( +)(t\d+) = \(int\)\(\(int\)\(?(-?\d+)\)?\);\n')
XA=r'_InterlockedExchangeAdd\(\(long volatile\*\)\(((?:[^()]|\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\))*)\), \(long\)\(%s\)\)'
def steps(t, nest=True, inc=True):
    out=t; ch=False
    for m in list(K.finditer(t)):
        x,c=m.group(2),m.group(3); body=re.sub(r'(?m)^ +int %s;\n'%x,'',out)
        us=re.findall(r'\b%s\b'%x,body)
        if len(us)!=2: continue
        p=re.compile(XA%x); h=p.search(out)
        if not h: continue
        if not nest: continue
        out=out[:h.start()]+'_InterlockedExchangeAdd((long volatile*)(%s), %s)'%(h.group(1),c)+out[h.end():]
        out=out.replace(m.group(0),'',1); ch=True
    if not ch: return None
    if inc:
        def f(h):
            if h.group(2).count('(')!=h.group(2).count(')'): return h.group(0)
            return '%s_InterlockedIncrement((long volatile*)(%s));'%(h.group(1),h.group(2))
        o2=re.sub(r'(?m)^( +)_InterlockedExchangeAdd\(\(long volatile\*\)\((.*)\), 1\);$',f,out)
        o2=re.sub(r'(?m)^( +)_InterlockedExchangeAdd\(\(long volatile\*\)\((.*)\), -1\);$',lambda h:h.group(0) if h.group(2).count('(')!=h.group(2).count(')') else '%s_InterlockedDecrement((long volatile*)(%s));'%(h.group(1),h.group(2)),o2)
        # r = xadd(p, -1); .. r == 1
        for q in list(re.finditer(r'(?m)^( +)(t\d+) = \(int\)_InterlockedExchangeAdd\(\(long volatile\*\)\((.*)\), (-1|1)\);$',o2)):
            if q.group(3).count('(')!=q.group(3).count(')'): continue
            r=q.group(2); us=[l for l in o2.split('\n') if re.search(r'\b%s\b'%r,l) and not re.match(r'^ +int %s;$'%r,l)]
            k='1' if q.group(4)=='-1' else '-1'
            if len(us)==2 and re.search(r'\b%s (==|!=) \(int\)\(?%s\)?(?!\d)'%(r,k),us[1]):
                fn='_InterlockedDecrement' if k=='1' else '_InterlockedIncrement'
                o2=o2.replace(q.group(0),'%s%s = (int)%s((long volatile*)(%s));'%(q.group(1),r,fn,q.group(3)),1)
                o2=re.sub(r'\b%s (==|!=) \(int\)\(?%s\)?(?!\d)'%(r,k),r'%s \1 (int)0'%r,o2)
        for fn in('_InterlockedIncrement','_InterlockedDecrement'):
            if fn+'(' in o2 and 'intrinsic(%s'%fn not in o2:
                o2='extern "C" long __cdecl %s(long volatile*);\n#pragma intrinsic(%s)\n'%(fn,fn)+o2
        out=o2
    return out
