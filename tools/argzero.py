"""argzero.py: our calls of a proven callee that pass a literal 0 / 1-argument guess where no original call site loads 0
into that register: likely lost custom-register arguments. Compares, per callee, the set of constants each original
site passes (last write to the register before the call) with ours."""
import sys,os,re,json,collections; sys.path.insert(0,'tools')
import c2judge
from image import Image
from capstone import *
img=Image('c2.dll'); md=Cs(CS_ARCH_X86,CS_MODE_32)
am=json.load(open('work/c2judge/argmap.json')); rows={r['va']:r for r in c2judge.rows()}
for l in open('work/decomp/progress/c2_functions.txt'):
    p=l.split()
    m=re.search(r'@(\w+)@(\d+)',l)
    if m and re.fullmatch('[0-9a-f]{8}',p[0]): rows.setdefault(p[0],dict(sym=m.group(0)))
zero=collections.defaultdict(lambda: collections.Counter()); tot=collections.Counter()
F={'al':'eax','bl':'ebx','cl':'ecx','dl':'edx'}
for va,f in img.by_va.items():
    L=[x.split(None,2) for x in c2judge.orig_listing(img,md,f).splitlines()]
    for k,x in enumerate(L):
        if len(x)>2 and x[1]=='call' and x[2].startswith('0x') and x[2].strip()[2:] in am:
            t=x[2].strip()[2:]; tot[t]+=1
            for reg,i in am[t].items():
                for y in reversed(L[max(0,k-25):k]):
                    if len(y)<3: continue
                    o=[F.get(q.strip(),q.strip()) for q in y[2].split(',')]
                    if o[0]==reg and y[1] in('xor','mov','lea','and','or','pop','movzx'):
                        if (y[1]=='xor' and o[1]==reg) or (y[1]=='mov' and o[1]=='0'): zero[t][i]+=1
                        elif y[1]=='mov' and o[1] in('ebx','ebp','esi','edi') : zero[t][(i,'?')]+=1
                        break
src={}
for d,_,fs in os.walk('src/c2'):
    for n in fs:
        if n.endswith('.c') and not n.startswith('probe'): src[n]=open(os.path.join(d,n),encoding='latin-1').read()
def args(s,i):
    d=1;out=[];b=i
    while d:
        c=s[i]
        if c in '([{': d+=1
        elif c in ')]}': d-=1
        if (c==',' and d==1) or d==0: out.append(s[b:i].strip()); b=i+1
        i+=1
    return out,i
for t in sorted(am):
    r=rows.get(t)
    if not r: continue
    name=c2judge.base(r['sym'])
    for n,s in src.items():
        for m in re.finditer(r'(?<![\w>.])%s\('%re.escape(name),s):
            a,e=args(s,m.end())
            if re.match(r'\s*[\n]?\s*\{',s[e:e+6]): continue
            for i in am[t].values():
                if i<len(a) and a[i] in('0','C2_MISSING_ARG','NULL') and not zero[t][i]:
                    print('%s:%d'%(n,s.count('\n',0,m.start())+1),name,'arg',i,'is',a[i],'| original sites',tot[t],'zero 0, unknown',zero[t][(i,'?')],'|',', '.join(a)[:90])
