"""Random functions full of odd C++ syntax and permutations of them. gen.py SEED N OUTDIR -> base.cpp, <mutation>.cpp, map.json"""
import copy, json, os, random, sys
PRE='''struct S { int a, b, c; short h; unsigned char k; signed char q; unsigned f1:3, f2:5, f3:1; float x, y; double d; S* n; int v[8]; };
struct V { virtual int g0(int); virtual int g1(int,int); virtual void g2(); int m; };
union U { int i; float f; unsigned char b[4]; };
extern "C" { int e0(); int e1(int); int e2(int,int); void e3(S*); extern int G, H, T[64]; extern float F; extern S GS; }
'''
R=None
def pick(*w): return R.choice(w)
IV=['a','b','t','u','w']
def lv():
    return pick(('v','t'),('v','u'),('v','w'),('m','s','a'),('m','s','b'),('m','s','c'),('m','s','h'),('m','s','k'),('m','s','f2'),('g','G'),('g','H'),('ix','p',('n',R.randrange(8))),('ix','s->v',('and',('v',pick(*IV)),7)))
def leaf():
    return pick(('v',pick(*IV)),('v',pick(*IV)),('v',pick(*IV)),lv(),lv(),('n',R.choice([0,1,2,3,5,7,8,16,31,100,255,1000,-1,-8])),('m','s','q'),('m','s','f1'))
def ex(d):
    if d<=0 or R.random()<.2: return leaf()
    k=R.random(); x=lambda:ex(d-1)
    if k<.45: return ('b',pick('+','+','-','*','&','|','^'),x(),x())
    if k<.53: return ('sh',pick('<<','>>'),x(),R.randrange(1,31))
    if k<.60: return ('u',pick('-','~','!','!!','-~','~-'),x())
    if k<.70: return ('q',cond(d-1),x(),x())
    if k<.76: return ('comma',('as',('v',pick('t','u','w')),x()),x())
    if k<.82: return ('call',pick('e1'),[x()])
    if k<.86: return ('call','e2',[x(),x()])
    if k<.90: return ('vc',pick(0,1),x(),x())
    if k<.94: return ('cast',pick('unsigned char','short','unsigned short','signed char'),x())
    if k<.97: return ('div',x(),R.choice([2,3,4,7,10,16]))
    return ('cmpv',cond(d-1))
def cond(d):
    k=R.random()
    if d>0 and k<.18: return ('ll',pick('&&','||'),cond(d-1),cond(d-1))
    if k<.28: return ('fc',pick('<','>','<=','>='),pick('x','s->x','F'),pick('s->y','y','0.0f','1.5f'))
    if k<.36: return ('uc',pick('<','>','<=','>='),ex(d-1),ex(d-1))
    if k<.44: return ('nz',ex(d-1))
    return ('c',pick('<','>','<=','>=','==','!=','==','!='),ex(d-1),ex(d-1))
def st(d,loop=False):
    k=R.random()
    if d<=0 or k<.42: 
        j=R.random()
        if j<.6: return ('=',lv(),ex(2))
        if j<.8: return ('op',pick('+','-','^','|','&'),lv(),ex(1))
        if j<.87: return ('inc',lv(),pick('++','--'))
        if j<.92: return ('do',('call','e1',[ex(1)]))
        if j<.96: return ('f=',pick('s->x','s->y','F','x'),pick('x*s->y+F','x+y','s->x-x*2.0f','(float)a*x','s->y/x'))
        return ('do',('g2',))
    if k<.64: return ('if',cond(2),bl(d-1,loop),bl(d-1,loop) if R.random()<.55 else [])
    if k<.76: return ('for',R.choice([3,8,20]) if R.random()<.5 else None,bl(d-1,True))
    if k<.84: return ('switch',ex(1),[(bl(0,False,1),R.random()<.65) for _ in range(R.choice([3,4,6]))])
    if k<.88: return ('duff',)
    if k<.93: return ('ret?',cond(1),ex(1))
    return ('blk',bl(d-1,loop))
def bl(d,loop=False,n=None): return [st(d,loop) for _ in range(n or R.choice([1,2,2,3]))]
def fun(): return dict(decl=['t','u','w'],init={'t':ex(1) if 0 else ('v','a'),'u':('b','+',('v','b'),('n',3)),'w':('n',0)},body=bl(2,n=R.choice([2,3,4,5])),ret=ex(1),kill=set())
# ---------------------------------------------------------------- C text
class Pr:
    def __init__(s): s.n=0
    def e(s,x):
        k=x[0]; e=s.e
        if k=='v': return x[1]
        if k=='n': return '(%d)'%x[1] if x[1]<0 else str(x[1])
        if k=='g': return x[1]
        if k=='m': return '%s->%s'%(x[1],x[2])
        if k=='ix': return '%s[%s]'%(x[1],e(x[2]))
        if k=='xi': return '%s[%s]'%(e(x[2]) if x[2][0]=='n' else '('+e(x[2])+')',x[1])
        if k=='and': return '%s & %d'%(e(x[1]),x[2])
        if k=='b': return '(%s %s %s)'%(e(x[2]),x[1],e(x[3]))
        if k=='sh': return '(%s %s %d)'%(e(x[2]),x[1],x[3])
        if k=='u': return '(%s%s)'%(x[1],' '+e(x[2]) if e(x[2])[0]=='-' else e(x[2]))
        if k=='q': return '(%s ? %s : %s)'%(e(x[1]),e(x[2]),e(x[3]))
        if k=='comma': return '(%s = %s, %s)'%(e(x[1][1]),e(x[1][2]),e(x[2]))
        if k=='call': return '%s(%s)'%(x[1],', '.join(map(e,x[2])))
        if k=='vc': return 'o->g0(%s)'%e(x[2]) if not x[1] else 'o->g1(%s, %s)'%(e(x[2]),e(x[3]))
        if k=='g2': return 'o->g2()'
        if k=='cast': return '((%s)%s)'%(x[1],e(x[2]))
        if k=='div': return '(%s / %d)'%(e(x[1]),x[2])
        if k=='cmpv': return '(int)(%s)'%e(x[1])
        if k=='ll': return '(%s %s %s)'%(e(x[2]),x[1],e(x[3]))
        if k=='not': return '!(%s)'%e(x[1])
        if k=='fc': return '(%s %s %s)'%(x[2],x[1],x[3])
        if k=='uc': return '((unsigned)%s %s (unsigned)%s)'%(e(x[2]),x[1],e(x[3]))
        if k=='nz': return '(%s != 0)'%e(x[1])
        if k=='c': return '(%s %s %s)'%(e(x[2]),x[1],e(x[3]))
        raise Exception(x)
    def b(s,l): return '{ '+' '.join(s.s(x) for x in l)+' }'
    def s(s,x):
        k=x[0]; e=s.e; s.n+=1; n=s.n
        if k=='=': return '%s = %s;'%(e(x[1]),e(x[2]))
        if k=='op': return '%s %s= %s;'%(e(x[2]),x[1],e(x[3]))
        if k=='opx': return '%s = %s %s %s;'%(e(x[2]),e(x[2]),x[1],e(x[3]))
        if k=='inc': return '%s%s;'%(x[2],e(x[1]))
        if k=='do': return e(x[1])+';'
        if k=='f=': return '%s = %s;'%(x[1],x[2])
        if k=='tmp': return '{ int z%d = %s; %s = z%d; }'%(n,e(x[2]),e(x[1]),n)
        if k=='if': return 'if (%s) %s%s'%(e(x[1]),s.b(x[2]),' else '+s.b(x[3]) if x[3] else '')
        if k=='ifg': return '{ if (%s) goto L%d; %s goto M%d; L%d: ; %s M%d: ; }'%(e(x[1]),n,s.b(x[3]),n,n,s.b(x[2]),n)
        if k=='for':
            c='i%d < %s'%(n,x[1] if x[1] else 'b'); return 'for (int i%d = 0; %s; ++i%d) %s'%(n,c,n,s.b(x[2]))
        if k=='while': return '{ int i%d = 0; while (i%d < %s) { %s i%d++; } }'%(n,n,x[1] or 'b',s.b(x[2]),n)
        if k=='gloop': return '{ int i%d = 0; L%d: if (i%d < %s) { %s i%d++; goto L%d; } }'%(n,n,n,x[1] or 'b',s.b(x[2]),n,n)
        if k=='down': return '{ int i%d = %s; while (i%d > 0) { %s i%d--; } }'%(n,x[1] or 'b',n,s.b(x[2]),n)
        if k in('switch','swrev'):
            cs=[(i,c) for i,c in enumerate(x[2])]
            return 'switch (%s) { %s }'%(e(x[1]),' '.join('case %d: %s %s'%(i,s.b(c[0]),'break;' if c[1] else '') for i,c in cs))
        if k=='duff': return '{ int n%d = (b + 3) / 4; int* q%d = p; switch (b & 3) { case 0: do { *q%d++ = a; case 3: *q%d++ = a; case 2: *q%d++ = a; case 1: *q%d++ = a; } while (--n%d > 0); } }'%((n,)*7)
        if k=='ret?': return 'if (%s) return %s;'%(e(x[1]),e(x[2]))
        if k=='blk': return 'do %s while (0);'%s.b(x[1])
        raise Exception(x)
    def f(s,name,f):
        d=' '.join('int %s = %s;'%(v,s.e(f['init'][v])) for v in f['decl'])
        return 'extern "C" int %s(S* s, V* o, int* p, int a, int b, float x, float y)\n{ %s\n  %s\n  return %s; }\n'%(name,d,'\n  '.join(s.s(z) for z in f['body']),s.e(f['ret']))
# ---------------------------------------------------------------- permutations: each edits ONE random place it fits
def nodes(x,path=()):
    if isinstance(x,(list,tuple)):
        if isinstance(x,tuple) and x and isinstance(x[0],str): yield path,x
        for i,y in enumerate(x): yield from nodes(y,path+(i,))
def put(x,path,new):
    if not path: return new
    l=list(x); l[path[0]]=put(l[path[0]],path[1:],new); return l if isinstance(x,list) else tuple(l)
MIR={'<':'>','>':'<','<=':'>=','>=':'<=','==':'==','!=':'!='}; NEG={'<':'>=','>':'<=','<=':'>','>=':'<','==':'!=','!=':'=='}
def neg(c): return ('c',NEG[c[1]],c[2],c[3]) if c[0]=='c' else ('not',c)
def has_effect(x): return any(n[0] in('call','vc','comma','as') for _,n in nodes(x))
E={ # name: (same meaning?, function node -> new node or None)
 'commute':(1,lambda n:('b',n[1],n[3],n[2]) if n[0]=='b' and n[1]!='-' and n[2]!=n[3] and not(has_effect(n[2]) or has_effect(n[3])) else None),
 'revcmp':(1,lambda n:(n[0],MIR[n[1]],n[3],n[2]) if n[0] in('c','uc','fc') and n[2]!=n[3] and not(n[0]!='fc' and (has_effect(n[2]) or has_effect(n[3]))) else None),
 'notcmp':(1,lambda n:('not',('c',NEG[n[1]],n[2],n[3])) if n[0]=='c' else None),
 'invif':(1,lambda n:('if',neg(n[1]),n[3],n[2]) if n[0]=='if' and n[3] else None),
 'emptythen':(1,lambda n:('if',neg(n[1]),[],n[2]) if n[0]=='if' and not n[3] else None),
 'gotoif':(1,lambda n:('ifg',)+n[1:] if n[0]=='if' else None),
 'invq':(1,lambda n:('q',neg(n[1]),n[3],n[2]) if n[0]=='q' else None),
 'while':(1,lambda n:('while',)+n[1:] if n[0]=='for' else None),
 'gotoloop':(1,lambda n:('gloop',)+n[1:] if n[0]=='for' else None),
 'downloop':(1,lambda n:('down',)+n[1:] if n[0]=='for' and n[1] else None),
 'opassign':(1,lambda n:('opx',)+n[1:] if n[0]=='op' and not has_effect(n[2]) else None),
 'temp':(1,lambda n:('tmp',n[1],n[2]) if n[0]=='=' else None),
 'idxflip':(1,lambda n:('xi',)+n[1:] if n[0]=='ix' else None),
 'negtilde':(1,lambda n:('u','-~',n[2]) if n[0]=='b' and n[1]=='+' and n[3]==('n',1) else ('b','+',n[2],('u','-~',('n',0))) if n[0]=='b' and n[1]=='+' and n[3][0]!='n' and n[2][0]=='n' and n[2][1]==1 else ('b','-',('u','-',n[3]),('u','-',n[2])) if n[0]=='b' and n[1]=='+' and not has_effect(n) else None),
 'taildup':(1,None),'swapdecl':(1,None),'swapstmt':(0,None),
 'const+1':(0,lambda n:('n',n[1]+1) if n[0]=='n' and n[1] not in(0,-1) else None),
 'member':(0,lambda n:('m','s',{'a':'b','b':'c','c':'a','h':'a','k':'q'}[n[2]]) if n[0]=='m' and n[2] in 'abchk' and len(n[2])==1 else None),
 'unsigned':(0,lambda n:('uc',)+n[1:] if n[0]=='c' and n[1] not in('==','!=') else None),
 'cmpedge':(0,lambda n:('c',{'<':'<=','<=':'<','>':'>=','>=':'>','==':'!=','!=':'=='}[n[1]],n[2],n[3]) if n[0]=='c' else None),
 'extracall':(0,lambda n:('comma',('as',('v','w'),('call','e0',[])),n) if n[0]=='call' else None),
 'dropstmt':(0,None),'width':(0,lambda n:('cast',{'unsigned char':'signed char','signed char':'unsigned char','short':'unsigned short','unsigned short':'short'}[n[1]],n[2]) if n[0]=='cast' else None),
}
def blocks(b,path=()):
    yield path,b
    for p,n in nodes(b):
        for i,y in enumerate(n):
            if isinstance(y,list) and y and isinstance(y[0],tuple) and isinstance(y[0][0],str) and n[0] in('if','for','blk'): yield p+(i,),y
def mutate(f,name):
    f=copy.deepcopy(f)
    if name=='swapdecl':
        d=f['decl']; d[0],d[2]=d[2],d[0]; return f
    if name in('swapstmt','dropstmt','taildup'):
        c=[]
        for p,b in blocks(f['body']):
            for i in range(len(b)):
                if name=='dropstmt' and len(b)>1: c.append((p,b[:i]+b[i+1:]))
                if name=='swapstmt' and i+1<len(b): c.append((p,b[:i]+[b[i+1],b[i]]+b[i+2:]))
                if name=='taildup' and i+1<len(b) and b[i][0]=='if' and b[i+1][0] in('=','op','inc','do'): c.append((p,b[:i]+[('if',b[i][1],b[i][2]+[b[i+1]],b[i][3]+[b[i+1]])]+b[i+2:]))
        if not c: return None
        p,n=R.choice(c); f['body']=put(f['body'],p,n); return f
    fn=E[name][1]; whole=[f['body'],[('do',f['ret'])]]
    c=[(p,m) for p,n in nodes(whole) for m in [fn(n)] if m is not None and m!=n]
    if not c: return None
    p,m=R.choice(c); whole=put(whole,p,m); f['body'],f['ret']=whole[0],whole[1][0][1]; return f
if __name__=='__main__':
    seed,N,out=int(sys.argv[1]),int(sys.argv[2]),sys.argv[3]; R=random.Random(seed); os.makedirs(out,exist_ok=True)
    fs=[]
    while len(fs)<N:
        f=fun(); t=Pr().f('f',f)
        if 200<len(t)<2600: fs.append(f)
    w=lambda n,l:open(os.path.join(out,n+'.cpp'),'w').write(PRE+'\n'.join(Pr().f('f%04d'%i,f) for i,f in l))
    w('base',list(enumerate(fs))); 
    for m in E: w(m.replace('+','p'),[(i,g) for i,f in enumerate(fs) for g in [mutate(f,m)] if g])
