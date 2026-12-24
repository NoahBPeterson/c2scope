#!/usr/bin/env python3
"""Fuzz tools/degoto.py: random switch / goto functions and goto functions with tests of variables, every rewrite degoto.variants gives compiled natively (clang,
no cl) and its execution trace compared with the goto version's. A byte comparison cannot see a rewrite that changes
behaviour. usage: degoto_fuzz.py [PROGRAMS [SEED]]; exit 1 on a difference or a rewrite that does not compile."""
import os,sys,random,subprocess,collections,tempfile
sys.path.insert(0,os.path.join(os.path.dirname(os.path.abspath(__file__)),"..","tools"))
import degoto as D
_td=tempfile.TemporaryDirectory(); S=_td.name
N=int(sys.argv[1]) if len(sys.argv)>1 else 300; seed=int(sys.argv[2]) if len(sys.argv)>2 else 1
rnd=random.Random(seed)
def gen():
    nb=rnd.randint(3,7); L=["Lb%d"%k for k in range(nb)]
    out=["int f(int a)","{","    int t1;","    t1 = T(100);"]
    nsw=0; nest=0
    def sw(ind):
        vals=list(range(rnd.randint(2,6))); m=collections.OrderedDict()
        tg=rnd.sample(L,min(len(L),rnd.randint(2,4)))
        for v in vals: m.setdefault(rnd.choice(tg),[]).append(v)
        d=rnd.choice(tg)
        return ind+"switch ((unsigned int)(R(8))) { %s default: goto %s; }"%(" ".join("".join("case %d: "%v for v in vs)+"goto %s;"%l for l,vs in m.items()),d)
    # entry
    if rnd.random()<.3:
        out+=["    if (R(2) != 0) {","        t1 = T(101);",sw("        "),"    }"]
    else: out.append(sw("    "))
    for k,l in enumerate(L):
        out+=["    %s:;"%l,"    t1 = T(%d);"%k]
        for _ in range(rnd.randint(0,2)):
            c=rnd.random()
            if c<.4: out.append("    if (R(2) != 0) goto %s;"%rnd.choice(L[k:] if rnd.random()<.75 else L))
            elif c<.7: out+=["    if (R(2) != 0) {","        t1 = T(%d);"%(200+k),"    }"]
            else: out.append("    t1 = T(%d);"%(300+k))
        c=rnd.random()
        if c<.35: out.append("    return t1;")
        elif c<.6 and k+1<nb: out.append("    goto %s;"%rnd.choice(L[k+1:] if rnd.random()<.8 else L))
        elif c<.68: out.append(sw("    "))
    out+=["    return t1;","}"]
    return "\n".join(out)
def gen_tests():
    """Forward gotos around tests of two variables with small constants: jumps past tests whose answer is known (srcflow)."""
    nb=rnd.randint(3,7); L=["Lb%d"%k for k in range(nb)]; V=["v1","v2"]
    test=lambda: "%s %s (int)%d"%(rnd.choice(V),rnd.choice(["==","!=","==","!=","<=",">"]),rnd.choice([0,0,0,1]))
    def val():
        v=rnd.choice(V)
        return "%s = (int)((int)%d);"%(v,rnd.randint(0,1)) if rnd.random()<.5 else "%s = (int)(R(2));"%v
    out=["int f(int a)","{","    int v1;","    int v2;","    v1 = (int)(R(2));","    v2 = (int)(R(2));"]
    for k,l in enumerate(L):
        out+=["    %s:;"%l]+["    T(%d);"%k]*(rnd.random()<.5)
        for q in range(rnd.randint(1,3)):
            c=rnd.random()
            to=rnd.choice(L[k+1:]+["Lend"])
            if c<.3: out.append("    if (%s) goto %s;"%(test(),to))
            elif c<.55:
                out+=["    if (%s) {"%test(),"        T(%d);"%(200+10*k+q)]
                if rnd.random()<.4: out.append("        "+val())
                e=rnd.random()
                if e<.4: out.append("        goto %s;"%to)
                elif e<.55: out.append("        return (int)(%s);"%rnd.choice(V+["7"]))
                out.append("    }")
            elif c<.75: out.append("    "+val())
            else: out.append("    T(%d);"%(300+10*k+q))
        c=rnd.random()
        if c<.2: out.append("    return (int)(v1);")
        elif c<.4 and k+1<nb: out.append("    goto %s;"%rnd.choice(L[k+1:]))
    return "\n".join(out+["    Lend:;","    return (int)(v2);","}"])
PRE='''#include <stdio.h>
#include <stdlib.h>
#include <setjmp.h>
static unsigned s,h,n; static jmp_buf jb;
static void st(){ if(++n>300) longjmp(jb,1);}
static int T(int k){ st(); h=h*31+k+7; return k+(h&3);}
static unsigned R(int m){ st(); s=s*1103515245u+12345u; return ((s>>16)&0x7fff)%m;}
'''
MAIN='''int main(){ static char bd[99]; int nb=0; for(int q=0;q<400;q++){ unsigned ref=0;int rr=0; for(int v=0;v<NV;v++){ s=q*7919u+1;h=0;n=0; volatile int r=-5; if(!setjmp(jb)) r=F[v](q); unsigned hh=h; if(v==0){ref=hh;rr=r;} else if((hh!=ref||rr!=r)&&!bd[v]) {printf("%d %d\\n",v,q);bd[v]=1;nb=1;} } } return nb;}
'''
st=collections.Counter(); bad=[]
for it in range(N):
    src=gen() if it%2 else gen_tests()
    try: vs=D.variants(src)
    except D.Fail: st["refused"]+=1; continue
    st["ok"]+=1
    names=[n for n,_ in vs]; texts=[src]+[t for _,t in vs]
    st["sw/swg variants"]+=sum(n.startswith("sw") for n in names); st["variants"]+=len(names)
    c=PRE+"\n".join(t.replace("int f(int a)","static int f%d(int a)"%k) for k,t in enumerate(texts))
    c+="\nstatic int (*F[])(int)={%s};\n#define NV %d\n"%(",".join("f%d"%k for k in range(len(texts))),len(texts))+MAIN
    open(S+"/fz.c","w").write(c)
    p=subprocess.run(["clang","-w","-O0","-o",S+"/fz",S+"/fz.c"],capture_output=True,text=True)
    if p.returncode:
        st["nocompile"]+=1; bad.append(("CC",it,p.stderr[:300],names)); continue
    p=subprocess.run([S+"/fz"],capture_output=True,text=True,timeout=20)
    if p.returncode:
        vsb=[int(x.split()[0]) for x in p.stdout.splitlines()]
        st["BAD programs"]+=1
        for v in vsb: st["bad:"+names[v-1].split("+")[0]]+=1
        bad.append((str([names[v-1] for v in vsb])+" of %s"%names,it,src,texts[vsb[0]]))
print(dict(st))
bad.sort(key=lambda b: len(str(b[2])))
for b in [x for x in bad if x[0]!="CC"][:2]:
    print("=====",b[0],b[1]); print(b[2]); print("--->"); print(b[3])
sys.exit(1 if bad else 0)
