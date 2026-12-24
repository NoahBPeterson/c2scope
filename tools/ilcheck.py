#!/usr/bin/env python3
"""ilcheck.py EXPORT.jsonl OUT.jsonl [JOBS]: is the lifted IL right? (EXPORT: ilexport.py)

The original's code (Unicorn) and the IL (interpreted here) run from the same made-up state down the same branches.
Stores, calls (target, arguments), branch outcomes and the returned value must agree. Memory is a pure function of
(seed, address, calls so far): every address is readable, and what nothing wrote may change at a call, so a load moved
across a call shows. Run it with a Python that has unicorn and pefile (spore-decomp's .venv); ILCHECK_IMAGE = the image.

Verdicts: agrees; agrees, wild only (every judged run read or wrote the null page or the last one: weaker, counted
apart); agrees in part (more than half of the runs could not be judged); wrong (kind, msg: the first difference; ` (wild)`: in a run
with such an access); not judged; refused (no IL). `ins_run` of `nins` instructions ran; `fpbr`: float branches that went the
other way and were not judged (see below). It is a test, not a proof: what no run reached or no made-up state brings out stays unseen.

Integers and pointers, in arguments, stores and results, are compared exactly. What is let through, and why:
  a float the code computed, 1e-5 of it (TOL)       x87 rounds later than C says; only for what an x87 or SSE instruction
                                                    computed or stored. After fprem or fmod the error is absolute (SLACK)
  a float compare of two values so close,           the same rounding turns the branch: counted in `fpbr`. Exactly equal
  or equal ones after pow, sin and the like         operands, or really different ones, are judged
  frame bytes a call may have written over, bytes   nobody can know them (Mem.dead; Run.nar)
  above a narrow value
  the arguments a callee takes that are not         only what its own code surely reads is asked for (calleefacts.py); a callee
  certain                                           reached through a pointer is known by the stack's height at the end alone
A run says nothing (it is not judged, `nj` says why) where C has no answer or the state cannot be real: a local array read
outside its bounds on a forced branch, a copy onto itself, a return address overwritten, a domain error.
"""
import fractions, sys, json, re, struct, math, random, collections, itertools
from unicorn import *
from unicorn.x86_const import *
import os
IMG=os.environ.get('ILCHECK_IMAGE') or os.path.join(os.path.dirname(os.path.abspath(__file__)),'..','..','spore-decomp','work','SporeApp.analysis.bin')
M32=0xffffffff; ESP0=0x7E080004; FLO,FHI=0x7D100000,0x7E100000; RET=0x7D000000; TR=0x7C000000
MAXEV=int(400); MAXCALL=40; MAXSTEP=6000
REGS=dict(eax=UC_X86_REG_EAX,ecx=UC_X86_REG_ECX,edx=UC_X86_REG_EDX,ebx=UC_X86_REG_EBX,esi=UC_X86_REG_ESI,edi=UC_X86_REG_EDI,ebp=UC_X86_REG_EBP)
import unicorn
import ilsimd, sysins
class NotJudged(Exception): pass
class Stop(Exception): pass
def mix(*a):
    h=0x9E3779B97F4A7C15
    for x in a: h=((h^(x&0xffffffffffffffff))*0xBF58476D1CE4E5B9)&0xffffffffffffffff; h^=h>>29
    h=(h*0x94D049BB133111EB)&0xffffffffffffffff
    return h^(h>>32)
def f32(x):
    try: return struct.unpack('<f',struct.pack('<f',x))[0]
    except OverflowError: return math.inf if x>0 else -math.inf
IND=struct.unpack('<d',struct.pack('<Q',0xfff8<<48))[0]      # the NaN an invalid operation gives
def nan2(a,b):
    """the NaN an operation on a and b gives (one is a NaN): of two, x87 keeps the larger significand (Unicorn's SSE too,
    where the processor keeps the first: C says neither, and the emulator is what the IL is compared with)"""
    if a==a or b==b: return a if a!=a else b
    u,v=(struct.unpack('<Q',struct.pack('<d',z))[0] for z in(a,b)); m=(1<<52)-1
    return a if (u&m,-(u>>63))>=(v&m,-(v>>63)) else b
TAME=1000      # states from this seed on: nearly every value a pointer, so that few accesses are wild
EVEN=2000      # and from this one on: floats that are often equal, for a function that compares floats (a < b against a <= b)
def val(seed,*a):
    """a plausible dword: zero, small, a pointer, a float, noise"""
    h=mix(seed,*a); k=h%100; r=h>>8; p=seed%4 if seed<TAME else 4
    if seed>=EVEN:
        k=(k+37*seed)%100       # (so that each place is a float in some of these states)
        if k<95: return 0x30000000+((r%0x4000000)&~3) if k<40 else 0x3fc00000 if k<90 else 0
    t=((25,45,77,97),(8,20,87,98),(45,60,82,97),(15,30,52,96),(3,8,97,99))[p]
    if k<t[0]: return 0
    if k<t[1]: return (1+(r%6)) if r%3 else (-1-(r//3%200))&M32
    if k<t[2]: return 0x30000000+((r%0x4000000)&~3)
    if k<t[3]: return struct.unpack('<I',struct.pack('<f',((r%4001)-2000)/16.0))[0]
    return r&M32
class Img:
    def __init__(s):
        import pefile
        pe=pefile.PE(IMG,fast_load=True); s.base=pe.OPTIONAL_HEADER.ImageBase; s.size=(pe.OPTIONAL_HEADER.SizeOfImage+0xfff)&~0xfff
        s.mem=bytearray(s.size); d=open(IMG,'rb').read(); s.secs=[]
        t=pe.OPTIONAL_HEADER.DATA_DIRECTORY[9].VirtualAddress; k=pe.get_offset_from_rva(t) if t else 0
        s.tls=int.from_bytes(d[k+8:k+12],'little') if t else 0      # (where the image's index of its thread variables is)
        for x in pe.sections:
            b=d[x.PointerToRawData:x.PointerToRawData+x.SizeOfRawData][:max(x.Misc_VirtualSize,0) or None]
            s.mem[x.VirtualAddress:x.VirtualAddress+len(b)]=b
            s.secs.append((s.base+x.VirtualAddress,s.base+x.VirtualAddress+max(x.Misc_VirtualSize,x.SizeOfRawData),bool(x.Characteristics&0x80000000)))
    def dword(s,a):
        o=a-s.base
        if 0<=o<=s.size-4:
            v=struct.unpack_from('<I',s.mem,o)[0]
            for lo,hi,w in s.secs:
                if lo<=a<hi: return v,w
            return v,True
        return None
class Seg(dict):
    """the bytes one side stored outside the frame between two events; fl: those that are part of a float (its address, size)"""
    def __init__(s): s.fl={}
class Mem:
    def __init__(s,img,seed): s.img,s.seed,s.g,s.w=img,seed,0,{}; s.wild=False; s.fr={}; s.fl={}; s.log=Seg(); s.c={}; s.dead=set(); s.left={}; s.built={}   # dead: frame bytes a call wrote over (the code's side)
    def base(s,a,g):
        if a<0x1000: return 0x31000000+(mix(s.seed,a)%0x100000&~3)
        ro=s.img.dword(a)
        if ro and not ro[1]: return ro[0]
        fr=FLO<=a<FHI
        if not fr:
            for k in range(g,0,-1):
                if mix(s.seed,a,k,7)%3==0: return val(s.seed,a,k)
        if ro and ro[0]: return ro[0]
        return val(s.seed,a,0)
    def byte(s,a):
        x=s.w.get(a); d=a&~3
        if x is not None:
            v,gw=x
            if FLO<=a<FHI or gw==s.g: return v
            for k in range(s.g,gw,-1):
                if mix(s.seed,d,k,7)%3==0: return (val(s.seed,d,k)>>(8*(a&3)))&255
            return v
        q=(d,s.g); b=s.c.get(q)
        if b is None: b=s.c[q]=s.base(d,s.g)
        return (b>>(8*(a&3)))&255
    def rd(s,a,n):
        if a>=0xffff0000 or ((a&0xfff)+n>0x1000 and not FLO<=a<FHI): s.wild=True
        return bytes(s.byte((a+k)&M32) for k in range(n))
    def wr(s,a,b,flt=False):   # flt: the bytes are a float the code (or the IL) stores as one
        if a>=0xffff0000 or ((a&0xfff)+len(b)>0x1000 and not FLO<=a<FHI): s.wild=True
        for k,x in enumerate(b):
            t=(a+k)&M32
            if t<0x1000 or t>=0xfffff000: s.wild=True
            s.w[t]=(x,s.g); s.dead.discard(t)
            if not(FLO<=t<FHI): s.log[t]=x
        for k in range(len(b)):
            t=(a+k)&M32
            if flt: s.fl[t]=s.log.fl[t]=(a,len(b))
            else: s.fl.pop(t,None); s.log.fl.pop(t,None)
    def segment(s): x=s.log; s.log=Seg(); return x
    def given(s,regs,sp,stack):  # what a call is given: not a frame address an earlier call left in the padding of an object by value (left: the IL's run asks)
        q=regs+[z for j,z in enumerate(stack) if sp+4*j not in s.dead]; s.left[s.g]=set(stack)-set(q); return q
    def poke(s,a):  # what a callee given a frame address stores there
        n=ESP0-a if ESP0-4<a<ESP0 else 4                 # (a byte variable in the last dword: not over the return address)
        for k,x in enumerate(struct.pack('<I',val(s.seed,a,s.g,9))[:n]): s.w[(a+k)&M32]=(x,s.g); s.dead.discard((a+k)&M32)
IMGO=None
def result(seed,g): return val(seed,g,1),val(seed,g,2),((mix(seed,g,3)%4001)-2000)/16.0
# ------------------------------------------------------------------------------------------------ the IL
TY={'1001':('i',1,1),'2001':('i',1,0),'b001':('i',1,0),'1002':('i',2,1),'2002':('i',2,0),'1004':('i',4,1),'2004':('i',4,0),'1008':('i',8,1),'2008':('i',8,0),
    '5004':('f',4,0),'4004':('f',4,0),'e004':('f',4,0),'5008':('f',8,0),'4008':('f',8,0),'e008':('f',8,0),'e016':('v',16,0),
    'f010':('v',16,0),'e010':('v',16,0),'c008':('v',8,0)}     # __m128i, __m128d, __m64
def sx(v,n): v&=(1<<8*n)-1; return v-(1<<8*n) if v>>(8*n-1) else v
def split_ops(side):
    out,d,cur=[],0,''
    for ch in side:
        d+=ch=='['; d-=ch==']'
        if ch==' ' and d==0:
            if cur: out.append(cur)
            cur=''
        else: cur+=ch
    if cur: out.append(cur)
    return [o for o in out if o!='->']
def parse(l):
    f=l.split(None,5); rest=f[5].split('|',1)[1] if len(f)>5 and '|' in f[5] else ''
    rest,_,nt=rest.partition(' ; '); d,_,s=rest.partition('<-')
    n=dict(x.split('=',1) for x in nt.split() if '=' in x)
    for k in [k for k in n if re.match(r'bn\d+$',k)]: n['bv'+k[2:]]=str(4*len(n[k].replace('_','')))      # (copied member by member, one with a copy constructor of its own: the same bytes)
    return dict(a=int(f[1],16),op=f[2],d=split_ops(d.strip()),s=split_ops(s.strip()),n=n,t=l)
# ------------------------------------------------------------------------------------------------ exceptions
EHRET=RET+0x40                                  # where a handler or a funclet returns to
class EH:
    """What the C++ runtime does with an exception (__CxxFrameHandler), the same rules for both sides: each has its own
    reading of the tables (the code's from the image's FuncInfo, the IL's from its OPEH lines) and of the state."""
    def __init__(s,states,tries): s.states,s.tries=states,tries       # [(to, funclet or None)], [(low,high,chigh,[(adj,type,obj,handler)])]
    def find(s,state,ty):
        """(the try, its handler) that takes a `ty` thrown in `state`, or None"""
        for t in s.tries:
            if t[0]<=state<=t[1]:
                for c in t[3]:
                    if c[1] is None or c[1]==ty: return t,c
        return None
    def left(s,act,hit):
        """the handlers still running when an exception thrown in them goes to `hit`: those its try block is written in"""
        return [] if not hit else [x for x in act if x[0][1]<hit[0][0] and hit[0][1]<=x[0][2]]
    def unwind(s,state,to):
        """the funclets that run, and the state each runs in"""
        out=[]; n=0
        while state!=to:
            if not 0<=state<len(s.states) or n>1000: raise NotJudged('an unwind map that does not lead to the try')
            nx,f=s.states[state]; n+=1
            if f: out.append((f,nx))
            state=nx
        return out
class SEH:
    """__try: what _except_handler3 does with an exception, the same rules for both sides. scopes: [(the level around
    it, filter or None, handler)]. The filters run from the level the function is in outwards until one says 1; the
    __finally blocks inside that one's __try run, and the function goes on in its __except block."""
    seh=True
    def __init__(s,scopes): s.scopes=scopes
    def up(s,n):
        if not 0<=n<len(s.scopes): raise NotJudged('a level that is not in the scope table')
        return s.scopes[n][0]
    def start(s,level): s.cur=s.look=-1 if level==-2 else level; s.found=None; s.back=False
    def leave(s,level,to):
        """`return` in a __try: the __finally blocks out to `to`, then the function goes on"""
        s.start(level); s.found=-1 if to==-2 else to; s.back=True
    def next(s,v=None):
        """v: what the filter asked last said. -> ('filter' / 'finally' / 'except', address, the level now), ('go',) for a
        filter that lets the function go on where it was, None: the exception has left the function"""
        if s.found is None:
            if v is not None:
                v=sx(v&M32,4)
                if v<0: return ('go',)
                if v>0: s.found=s.look
                else: s.look=s.up(s.look)
            if s.found is None:
                n=0
                while s.look!=-1 and not s.scopes[s.look][1] and n<100: s.look=s.up(s.look); n+=1
                if s.look!=-1: return ('filter',s.scopes[s.look][1],s.cur)
                s.found=-1
        while s.cur!=s.found:
            f,h=s.scopes[s.cur][1:]; s.cur=s.up(s.cur)
            if not f: return ('finally',h,s.cur)
        if s.back: return ('back',None,s.cur)
        if s.found==-1: return None
        return ('except',s.scopes[s.found][2],s.up(s.found))
def scopes(img,t,level):
    """the scope table at t, as far as `level` needs it"""
    d=lambda a:img.dword(a)[0]
    def s32(v): return v-(1<<32) if v>>31 else v
    if s32(d(t))==-2 or s32(d(t))<-1: t+=16
    return SEH([(-1 if s32(d(t+12*k))==-2 else s32(d(t+12*k)),d(t+12*k+4) or None,d(t+12*k+8)) for k in range(level+1)])
def raising(mem,seed,g,at):
    """what the runtime leaves for the filters: the exception pointers' address in the frame"""
    p=0x34100000+(mix(seed,g,31)%0x8000&~63); mem.wr(at&M32,struct.pack('<I',p))
    mem.wr(p,struct.pack('<II',p+16,p+24)); mem.wr(p+16,struct.pack('<I',(0xE06D7363,0xC0000005,0xC00000FD,0xC0000094)[mix(seed,g,32)%4]))
def ehtables(img,h):
    """the EH of the handler stub at h, read from the image"""
    d=lambda a:img.dword(a)[0]; g=lambda a:img.mem[a-img.base]
    def s32(v): return v-(1<<32) if v>>31 else v
    k=next((q for q in range(h,h+64) if g(q)==0xb8 and g(q+5)==0xe9 and img.dword(d(q+1)) and d(d(q+1)) in(0x19930520,0x19930521,0x19930522)),None)
    if k is None: raise NotJudged('an exception handler of another kind')
    f=d(k+1); um,nt,tm=d(f+8),d(f+12),d(f+16)
    def nm(a):
        if not a: return None
        a+=8; b=bytearray()
        while g(a): b.append(g(a)); a+=1
        return b.decode('latin-1')
    return EH([(s32(d(um+8*n)),d(um+8*n+4)) for n in range(d(f+4))],
        [(d(q),d(q+4),d(q+8),[(d(e),nm(d(e+4)),s32(d(e+8)),d(e+12)) for e in (d(q+16)+16*c for c in range(d(q+12)))]) for q in (tm+20*n for n in range(nt))])
def caught(mem,seed,g,at,adj,size):
    """the caught object, or its address, made up where the handler expects it"""
    v=0x34000000+(mix(seed,g,21)%0x100000&~3)
    if adj&8: mem.wr(at&M32,struct.pack('<I',v)); return
    for k in range(0,size,4): mem.wr((at+k)&M32,struct.pack('<I',v if size==4 and k==0 and mix(seed,g,22)&1 else val(seed,g,23,k))[:min(4,size-k)])
class IL:
    def __init__(s,o):
        s.L=[]; s.lab={}; s.xret='xret' in o      # (xret: the result is a float in xmm0)
        for l in o['il']:
            if l.startswith('L '): s.lab[int(l.split()[1],16)]=len(s.L)
            elif l.startswith('I '): s.L.append(parse(l))
        s.x87call={}; s.calls=collections.defaultdict(list); s.br={}; s.sw={}; s.eh=None; s.ehesp={}; s.ehtypes=['-']; s.ehobj={}; s.ehsize=o.get('ehsize',{})
        s.locals={int(q) for l in o['il'] for q in re.findall(r'\b_l(\d+):',l)}
        fr=next((x for x in s.L if x['op']=='OPEHFRAME'),None)
        if fr and fr['n']['kind']=='seh':
            to=[int(q) for q in fr['n']['to'].split(',')]; q=[[t,None,None] for t in to]; big=1<<32
            for x in s.L:
                if x['op'][:4]!='OPEH' or 'level' not in x['n']: continue
                for k in map(int,x['n']['level'].split(',')): q[k][1 if x['op']=='OPEHFILTER' else 2]=x['a']+(big if x['op']!='OPEHEXCEPT' else 0)
                if 'esp' in x['n']: s.ehesp[x['a']]=int(x['n']['esp'])
            s.eh=SEH([tuple(z) for z in q]); s.ehinfo=int(fr['n']['info']); s.ehtypes+=['seh']
        elif fr:
            to=[int(q) for q in fr['n']['to'].split(',') if q!='-']; fu={}; tr=collections.OrderedDict()
            for x in s.L:
                n=x['n']
                if x['op'] in('OPEHUNWIND','OPEHCATCH'): s.ehesp[x['a']]=int(n['esp'])
                if x['op']=='OPEHUNWIND': fu.update({int(q):x['a'] for q in n['state'].split(',')})
                if x['op']=='OPEHCATCH':
                    ty=None if n['type']=='...' else n['type']
                    tr.setdefault(int(n['try']),(int(n['low']),int(n['high']),int(n['chigh']),[]))[3].append((int(n['adj'],16),ty,int(n['obj']) if 'obj' in n else None,x['a']))
            s.eh=EH([(t,fu.get(k)) for k,t in enumerate(to)],[tr[k] for k in sorted(tr)])
            ty=[]
            for t in s.eh.tries: ty+=[c[1] for c in t[3] if c[1] and c[1] not in ty]
            s.ehtypes+=ty+['.?AVother@@']             # what a call may throw; '-': it returns
        # the copy constructors by-value arguments imply (bc / bw notes): the IL has no line for those calls
        s.bc={int(q.split('.')[1],16) for x in s.L if x['op']=='OPCALL' for k,q in x['n'].items() if re.match(r'b[cw]\d+$',k)}
        h=set(o.get('helpers',())); s.ftol={x['a'] for x in s.L if x['op']=='OPASSIGN' and x['a'] in h and x['d'][0].rsplit(':',1)[1]!='1008'}
        for x in s.L:
            if x['op']=='OPCALL' and '__lift_' not in x['s'][0]: s.calls[x['a']].append(x)
            elif x['op']=='OPCALL' :
                s.calls.setdefault(x['a'],[]); f=re.match(r'\?__lift_(\w+?)@@',x['s'][0])
                if f and f.group(1) in X87CALL: s.x87call[x['a']]=X87CALL[f.group(1)]
            if x['op']=='OPBRANCH': s.br[x['a']]=x
            if x['op']=='OPSWITCH': s.sw[x['a']]=x
        s.regargs={int(a):v for a,v in o.get('regargs',{}).items()}      # the arguments the lifter says are in registers
        for x in s.br.values():                       # a branch to a place of its own on the edge (copies, then a jump on): to there
            k=s.lab.get(int(x['n']['s0'][1:],16),len(s.L)); x['to']=int(x['n']['s0'][1:],16)
            while k<len(s.L) and s.L[k]['op']=='OPASSIGN' and s.L[k]['a']==x['a']: k+=1
            if k<len(s.L) and s.L[k]['op']=='OPGOTO' and s.L[k]['a']==x['a']: x['to']=int(s.L[k]['n']['s0'][1:],16)
            x['to']&=M32                                  # (a __finally's second copy: its labels are the address + 2^32)
        s.chain={}                                    # a jump whose flags the next jumps of its path read too: several branches of the IL there
        for k,x in enumerate(s.L):                    # -> where they lead: the code runs by itself until there
            j=k-1
            while x['op']=='OPBRANCH' and j>=0 and s.L[j]['a']==x['a'] and s.L[j]['op'] in('OPCMP','OPASSIGN'): j-=1
            if x['op']=='OPBRANCH' and j>=0 and s.L[j]['a']==x['a'] and s.L[j]['op']=='OPBRANCH':
                t=s.chain.setdefault(x['a'],set()); t|={int(z['n']['s0'][1:],16) for z in(x,s.L[j])}
                t|={int(z['n']['s0'][1:],16) for z in s.L[k+1:k+2] if z['op']=='OPGOTO' and z['a']==x['a']}
        s.swc={a:sorted({int(p.split(':')[1][1:],16) for p in x['n']['sw'].split(',')}|({int(x['n']['def'][1:],16)} if 'def' in x['n'] else set())) for a,x in s.sw.items()}
    def words(s,x):
        """(has this, stack words or None) of a call line"""
        n=x['n']; a=x['s'][1:]; rg=s.regargs.get(x['a'],())
        if any(k.startswith('sret') for k in n): return 'thiscall' in n,None
        w=0
        ty=s.argty
        for k,t in enumerate(a):
            if k==0 and 'thiscall' in n or k<len(rg) and rg[k]: continue
            b=n.get('bv%d'%k)
            if not b: b=(n.get('bc%d'%k) or n.get('bw%d'%k) or '').split('.')[0]
            if b: w+=(int(b)+3)//4; continue
            y=ty.get(t.split(':')[0],t.rsplit(':',1)[1]); w+=TY.get(y,('i',4))[1]//4 or 1
        return 'thiscall' in n,w
class Run:
    throws=noret=()
    link=None
    def __init__(s,il,seed,plan,mem): s.il,s.seed,s.plan,s.m=il,seed,plan,mem; s.v={}; s.state=-1; s.todo=[]; s.act=[]; s.hd=None; s.fun=False; s.dev=sysins.Model(seed); s.ev=[]; s.hit=set(); s.nar={}; s.inexact=False; s.stray=set(); s.cw=False; s.rc=0; s.taken=0; s.at=0
    def name(s,n):
        if n=='_this': return M32&s.regs0['ecx']
        if n[:5]=='_axmm': return xmm0(s.seed,n[2:])
        m=re.match(r'^_a(e..)$',n)
        if m: return s.regs0[m.group(1)]
        raise NotJudged('name '+n)
    def thread(s,n):
        """the address of a __declspec(thread) variable, ?gt_N: at N in the block [[fs:2ch] + 4 * index]"""
        m=re.match(r'^\?gt_([0-9a-f]+)@',n)
        if not m or not s.m.img.tls: return None
        dw=lambda a:struct.unpack('<I',s.m.rd(a&M32,4))[0]
        return dw(dw(0x2c)+4*dw(s.m.img.tls))+int(m.group(1),16)&M32
    def cut(s,v):
        if v==v and (2**53<=abs(v)<2**63 or s.inexact and 0<abs(v)<2**53 and abs(v-round(v))<=1e-9*abs(v)):
            raise NotJudged('an integer cut from an inexact float, where rounding decides')      # (pow(x, 1) * 2048: 300 or 299.9999999)
    def rn(s,v):
        if s.rc: s.cut(v)
        return (round,math.floor,math.ceil,math.trunc)[s.rc](v)      # what the x87 control word says
    def faddr(s,n):
        m=re.match(r'^_([al])(\d+)$',n)
        return None if not m else (ESP0+int(m.group(2))) if m.group(1)=='a' else ESP0-int(m.group(2))
    def get(s,n,ty):
        k,sz,sg=TY[ty]
        if re.match(r'^-?\d+$',n): v=int(n); return float(v) if k=='f' else v
        if n.startswith('?'):
            m=re.match(r'^\?(ga|g|FUN)_([0-9a-f]{8})@',n); th=s.thread(n)
            if th is not None: return s.load(th,ty)
            if not m: raise NotJudged('symbol '+n)
            a=int(m.group(2),16)
            return s.load(a,ty) if m.group(1)=='g' else a
        a=s.faddr(n)
        if a is not None and n not in s.v: return s.load(a,ty)
        if n in s.v:
            w=s.v[n]
            if k=='f': return w if isinstance(w,float) else (struct.unpack('<f',struct.pack('<I',w&M32))[0] if sz==4 and isinstance(w,int) else w)
            if isinstance(w,float):
                if k=='i': return s.toint(w)
            if isinstance(w,bytes): return w if k=='v' else struct.unpack('<f',w[:4])[0] if k=='f' else int.from_bytes(w[:sz],'little')
            if k=='v': raise NotJudged('vector from scalar')
            return sx(w,sz) if sg else w&((1<<8*sz)-1)
        if n[0]=='_' : 
            w=s.name(n)
            if isinstance(w,float): return w
            return sx(w,sz) if sg else w&((1<<8*sz)-1)
        raise Wrong('unset','%s is read and nothing sets it'%n)
    def toint(s,x):
        if s.at in s.il.ftol: return sx(int(x),4) if abs(x)<2**63 else 0       # _ftol: the low half of an __int64
        if x!=x or abs(x)>=2**31: return -2**31
        return int(x)
    def load(s,a,ty):
        k,sz,sg=TY[ty]; b=s.m.rd(a&M32,sz)
        if k=='f': return struct.unpack('<f' if sz==4 else '<d',b)[0]
        if k=='v': return b
        return int.from_bytes(b,'little',signed=bool(sg))
    def addr(s,t):
        inner=t[1:t.rindex(']')]; r=0
        for x in re.split(r'\+(?=-?\d+$|[^+]*:)',inner):
            m=re.match(r'^(.+?):([0-9a-f]{4})(?:\*(\d+))?$',x)
            if m: r+=s.get(m.group(1),m.group(2))*(int(m.group(3) or 1)) if not isinstance(0,float) else 0
            elif re.match(r'^-?\d+$',x): r+=int(x)
            else: raise NotJudged('address '+t)
        return r&M32
    def place(s,t):
        """the address of a memory operand"""
        if t[0]=='[': return s.addr(t)
        n=t.rsplit(':',1)[0]; g=re.match(r'^\?g_([0-9a-f]{8})@',n); a=int(g.group(1),16) if g else s.thread(n) or s.faddr(n)
        if a is None: raise NotJudged('place '+t)
        return a
    def src(s,t,x):
        if t.startswith('['):
            a=s.addr(t)
            if FLO<=a<FHI and ESP0-a not in s.il.locals and (a not in s.m.w or ESP0-a>max(s.il.locals,default=0)): s.stray.add(a)
            return s.load(a,t.rsplit(':',1)[1])
        n,ty=t.rsplit(':',1)
        if n=='fconst':
            for q in x['n'].values():
                m=re.match(r'^-?[\d.]+(e[-+]?\d+)?',q)
                if m: return float(m.group(0))
            raise NotJudged('fconst')
        if x['n'].get('s0')=='&' and x['op']!='OPCALL':
            a=s.faddr(n)
            if a is not None: return a
        if ty not in TY: raise NotJudged('type '+ty)
        return s.get(n,ty)
    def conv(s,v,ty):
        k,sz,sg=TY[ty]
        if k=='f': return (f32(float(v)) if ty=='e004' else float(v)) if not isinstance(v,bytes) else struct.unpack('<f',v[:4])[0]
        if k=='v': return v
        if isinstance(v,float):
            s.cut(v)
            if sz==8: return int(v) if v==v and abs(v)<2**63 else -2**63
            return s.toint(v)
        if isinstance(v,bytes): return int.from_bytes(v[:sz],'little')
        return sx(v,sz) if sg else v&((1<<8*sz)-1)
    def narrow(s,t):
        n,ty=t.rsplit(':',1)
        if TY.get(ty,('i',4))[0]!='i': return 4
        if TY[ty][1]<4: return TY[ty][1]
        a=s.faddr(n)
        if a is not None and n not in s.v:
            k=[(a+j) in s.m.w for j in range(4)]
            return 4 if all(k) or not k[0] else 2 if k[1] else 1
        if not t.startswith('['): return s.nar.get(n,4)
        return 4
    def put(s,t,v):
        ty=t.rsplit(':',1)[1]
        if ty not in TY: raise NotJudged('type '+ty)
        v=s.conv(v,ty); k,sz,sg=TY[ty]
        if t.startswith('['): a=s.addr(t)
        else:
            n=t.rsplit(':',1)[0]; a=s.faddr(n)
            if n.startswith('?'):
                m=re.match(r'^\?g_([0-9a-f]{8})@',n)
                a=int(m.group(1),16) if m else s.thread(n)
                if a is None: raise NotJudged('store '+n)
            if a is None: s.v[n]=v; s.nar[n]=min(sz,4); return
        if k=='f':
            b=struct.pack('<f',f32(v)) if sz==4 else struct.pack('<d',v)
        elif k=='v': b=v
        else: b=(v&((1<<8*sz)-1)).to_bytes(sz,'little')
        s.m.wr(a,b,k=='f')
    def lift(s,f,x):
        a=[s.src(t,x) for t in x['s'][1:]]; m=s.m
        s.inexact|=f in INEXACT
        F=dict(sqrt=lambda p:math.sqrt(p) if p>=0 else p if p!=p else IND,abs=abs,sin=math.sin,cos=math.cos,tan=math.tan,exp=lambda p:math.exp(p) if p<709.78 or p!=p else math.inf,atan2=math.atan2,asin=lambda p:math.asin(p) if abs(p)<=1 else math.nan,acos=lambda p:math.acos(p) if abs(p)<=1 else math.nan)
        if f=='cas64':            # lock cmpxchg8b's zero flag (p, lo, hi, new lo, new hi)
            c=(a[2]&M32)<<32|a[1]&M32; return int(sysins.bits('casq',[a[0],(a[4]&M32)<<32|a[3]&M32,c],m.rd,m.wr)==c)
        if f in BITS: return sysins.bits(f,a,m.rd,m.wr)
        if f in sysins.CXX:       # hardware: both sides take the results of one made-up model
            seg=m.segment(); out=None
            if f[:5]=='cpuid':
                r=s.dev.do(f,a[1:],m.rd,m.wr); m.wr(a[0]&M32,r.to_bytes(16,'little'))
            else: out=s.dev.do(f,[int(z) for z in a],m.rd,m.wr)
            s.ev.append(('sys',x['a'],s.dev.log[-1],seg)); return out
        if f in F: return F[f](*map(float,a))
        if f=='iabs': return abs(sx(a[0],4))
        if f in('log','log10','atan','sinh','cosh','tanh','pow','fmod'):
            if f=='fmod': remainder(a)
            if f[:3]=='log' and not float(a[0])>0: raise Stop()      # (the emulator's fyl2x takes nothing off the x87 stack then: no more to learn from this run)
            try: r=getattr(math,f)(*map(float,a)); return r if f!='fmod' else r or 0.0      # (the emulator's fprem leaves +0 also of a negative value; a processor -0)
            except (ValueError,OverflowError): raise Stop()
        if f in('memcpy',): apart(a[0],a[1],s.lim(a[2])); m.wr(a[0]&M32,m.rd(a[1]&M32,s.lim(a[2]))); return a[0]
        if f in('movsd','movsb'):
            w=4 if f=='movsd' else 1
            for q in range(0,s.lim(a[2]*w),w): m.wr((a[0]+q)&M32,m.rd((a[1]+q)&M32,w))
            return a[0]
        if f=='memset': m.wr(a[0]&M32,bytes([a[1]&255])*s.lim(a[2])); return a[0]
        if f=='fill32': m.wr(a[0]&M32,struct.pack('<I',a[1]&M32)*s.lim(a[2])); return a[0]
        if f in('xadd','xchg','dec','inc','cas'):
            p=a[0]&M32; old=sx(int.from_bytes(m.rd(p,4),'little'),4)
            new={'xadd':lambda:old+a[1],'xchg':lambda:a[1],'dec':lambda:old-1,'inc':lambda:old+1,'cas':lambda:a[1] if sx(old,4)==sx(a[2],4) else old}[f]()
            if f!='cas' or sx(old,4)==sx(a[2],4): m.wr(p,struct.pack('<I',new&M32))
            return new if f in('dec','inc') else old
        g=re.match(r'^newsz(\d+)$',f)
        if g: v=(a[0]&M32)*int(g.group(1)); return v if v<=M32 else M32
        if f=='strlen':
            for k in range(300):
                if m.byte((a[0]+k)&M32)==0: return k
            raise Stop()
        if f=='wcslen':
            for k in range(300):
                if m.rd((a[0]+2*k)&M32,2)==b'\0\0': return k
            raise Stop()
        if f in('strcmp','wcscmp'):
            w=2 if f[0]=='w' else 1
            for k in range(300):
                p,q=(int.from_bytes(m.rd((z+w*k)&M32,w),'little') for z in a)
                if p!=q: return -1 if p<q else 1
                if p==0: return 0
            raise Stop()
        if f in('SseFloorToInt','SseCeilToInt','SseRoundToInt'):
            z=a[0]
            z=f32(z); r=round(z) if z==z and abs(z)<2**31 else -2**31
            if f[3]=='F' and (z!=z or z<f32(r)): r-=1
            if f[3]=='C' and (z!=z or f32(r)<z): r+=1
            return r
        if f.startswith('X87RoundToInt') and s.cw: raise NotJudged('x87 rounding mode')
        if f.startswith('X87RoundToInt'): return s.rn(a[0]) if a[0]==a[0] and abs(a[0])<2**63 else -2**63
        if f in('SseMaxZero','SseSaturate','SseClamp','SseMax','SseMin','SseClamp01','SseSaturate255ToByte'):
            mx=lambda p,q:p if p>q else q
            mn=lambda p,q:p if p<q else q
            z=a[0]
            if f=='SseMaxZero': return mx(0.0,z)
            if f=='SseSaturate': return mn(mx(0.0,z),a[1])
            if f=='SseSaturate255ToByte': r=mn(f32(mx(0.0,z)*255.0),255.0); return round(r)&255
            if f=='SseClamp01': return mn(mx(0.0,z),1.0)
            if f=='SseMax': return mx(z,a[1])
            if f=='SseMin': return mn(z,a[1])
            return mn(mx(z,a[1]),a[2])
        if f=='SseTruncToInt': return s.toint(a[0])
        if f in('rotl','rotr'): n=a[1]&31; z=a[0]&M32; n=n if f=='rotl' else -n&31; return (z<<n|z>>(32-n))&M32
        if f=='alloca':                         # the block the probe takes off the stack: esp behind it
            if a[0]&M32>0x40000 or a[0]&M32==0: raise Stop()         # (nothing taken, by a forced branch: what is read there is no block)
            top=ESP0+int(x['n']['at'])-s.taken; p=(top-(a[0]&M32))&-int(x['n']['align']); s.taken+=top-p; return p
        if f=='bswap': return int.from_bytes((a[0]&M32).to_bytes(4,'little'),'big')
        if f in('bsf','bsr'):
            z=a[0]&M32
            if not z:
                if len(a)>1: return a[1]       # (the destination stays as it was)
                raise Stop()
            return (z&-z).bit_length()-1 if f=='bsf' else z.bit_length()-1
        if f=='fill16': m.wr(a[0]&M32,struct.pack('<H',a[1]&0xffff)*s.lim(a[2])); return a[0]
        if f=='memcmp':
            for k in range(s.lim(a[2])):
                p,q=m.byte((a[0]+k)&M32),m.byte((a[1]+k)&M32)
                if p!=q: return -1 if p<q else 1
            return 0
        if f=='scasb':
            n=s.lim(a[2])
            for k in range(n):
                if m.byte((a[0]+k)&M32)==a[1]&255: return n-k-1
            return 0
        if f=='x87round64':
            if s.cw: raise NotJudged('x87 rounding mode')
            return s.rn(a[0]) if a[0]==a[0] and abs(a[0])<2**63 else -2**63
        if f=='x87load80':
            e,q=a[2]&0x7fff,(a[1]&M32)<<32|a[0]&M32; g=-1.0 if a[2]&0x8000 else 1.0
            if e==0x7fff: return g*float('inf') if q<<1&(1<<64)-1==0 else float('nan')
            try: return g*float(fractions.Fraction(q)*fractions.Fraction(2)**(e-16446)) if q else g*0.0
            except OverflowError: return g*float('inf')
        if f=='x87round16': v=s.rn(a[0]) if a[0]==a[0] and abs(a[0])<2**62 else 1<<16; return v if -32768<=v<32768 else -32768
        if f=='cvtss2si': return round(f32(a[0])) if a[0]==a[0] and abs(a[0])<2**31 else -2**31
        if f in('min4','max4'): p,q=(f32(float(z)) for z in a); return (p if p<q else q) if f=='min4' else (p if p>q else q)
        g=re.match(r'^fcmp(\w+)([48])$',f)
        if g:
            p,q=(f32(float(z)) if g.group(2)=='4' else float(z) for z in a)
            return struct.unpack('<f' if g.group(2)=='4' else '<d',(b'\xff' if CMPSS[g.group(1)](p,q) else b'\0')*int(g.group(2)))[0]
        if f in('x87round','cvtsd2si'):
            if s.cw and f=='x87round': raise NotJudged('x87 rounding mode')
            return (s.rn(a[0]) if f=='x87round' else round(a[0])) if a[0]==a[0] and abs(a[0])<2**31 else -2**31
        if f=='asfloat': return struct.unpack('<f',struct.pack('<I',a[0]&M32))[0]
        if f=='asint': return struct.unpack('<i',struct.pack('<f',f32(a[0])))[0]
        g=re.match(r'^f(xor|and|or|andn)([48])$',f)
        if g:
            w=int(g.group(2)); c='<f' if w==4 else '<d'; p,q=(int.from_bytes(struct.pack(c,f32(float(z)) if w==4 else float(z)),'little') for z in a)
            r={'xor':p^q,'and':p&q,'or':p|q,'andn':~p&q&((1<<8*w)-1)}[g.group(1)]
            return struct.unpack(c,r.to_bytes(w,'little'))[0]
        X=dict(frndint=lambda x:float(round(x)),f2xm1=lambda x:2.0**x-1 if abs(x)<=1 else math.nan,fldpi=lambda:math.pi,fldl2e=lambda:1/math.log(2),fldl2t=lambda:math.log2(10),
            fldlg2=lambda:math.log10(2),fldln2=lambda:math.log(2),fyl2x=lambda x,y:y*math.log2(x),fyl2xp1=lambda x,y:y*math.log2(x+1),
            fprem=lambda x,y:math.fmod(x,y) or 0.0,fprem1=lambda x,y:math.remainder(x,y),fscale=lambda x,y:math.ldexp(x,int(y)))
        if f in X:
            try: r=X[f](*map(float,a))
            except (ValueError,OverflowError): raise Stop()
            if f in('fprem','fprem1'): remainder(a)
            if r!=r: raise Stop()
            return r
        if f.startswith('mm_'):
            U=lambda b:struct.unpack('<4f',b); P=lambda z:struct.pack('<4f',*[f32(q) for q in z])
            g=re.match(r'^mm_(add|sub|mul|div|min|max)_([ps]s)$',f)      # (on the bits: a NaN, a -0 or an integer in a lane stays what it is)
            if g: r=ilsimd.ps(g.group(1),a[0],a[1]); return r if g.group(2)=='ps' else r[:4]+a[0][4:]
            if f=='mm_shuffle_ps':
                p,q,k=a; return b''.join(z[4*(k>>j&3):4*(k>>j&3)+4] for z,j in ((p,0),(p,2),(q,4),(q,6)))
            if f=='mm_setzero_ps': return bytes(16)
            pt=lambda n: s.place(x['s'][n])
            if f in('mm_loadu_ps',): return m.rd(pt(1)&M32,16)
            if f in('mm_storeu_ps','mm_stream_ps'): m.wr(pt(1)&M32,a[1]); return None
            if f in('mm_loadl_pi','mm_loadh_pi'): b=m.rd(pt(2)&M32,8); return b+a[0][8:] if f[7]=='l' else a[0][:8]+b
            if f in('mm_storel_pi','mm_storeh_pi'): m.wr(pt(1)&M32,a[1][:8] if f[8]=='l' else a[1][8:]); return None
            if f=='mm_set_ss' or f=='mm_load_ss': return P([a[0],0.0,0.0,0.0])
            if f=='mm_set_ps1': return P([a[0]]*4)
            if f=='mm_move_ss': return a[1][:4]+a[0][4:]
            if f=='mm_cvtss_f32': return U(a[0])[0]
            if f=='mm_movemask_ps': return sum((a[0][4*k+3]>>7)<<k for k in range(4))
            if f in('mm_movehl_ps',): return a[1][8:]+a[0][8:]
            if f=='mm_movelh_ps': return a[0][:8]+a[1][:8]
            if f=='mm_unpacklo_ps': p,q=a; return p[:4]+q[:4]+p[4:8]+q[4:8]
            if f=='mm_unpackhi_ps': p,q=a; return p[8:12]+q[8:12]+p[12:]+q[12:]
            I=lambda b:int.from_bytes(b,'little')
            if f in('mm_and_ps','mm_or_ps','mm_xor_ps','mm_andnot_ps'):
                p,q=I(a[0]),I(a[1]); r={'and':p&q,'or':p|q,'xor':p^q,'andnot':~p&q&((1<<128)-1)}[f[3:-3]]; return r.to_bytes(16,'little')
            def dv(p,q):
                if q==0 or p!=p or q!=q: raise Stop()
                return p/q
            def sq(p):
                if p<0 or p!=p: raise Stop()
                return math.sqrt(p)
            if f in('mm_rcp_ps','mm_rsqrt_ps'): return P([dv(1.0,p if f[4]=='c' else f32(sq(p))) for p in U(a[0])])
            if f=='mm_sqrt_ps': return P([sq(p) for p in U(a[0])])
            if f=='mm_sqrt_ss': return P([sq(U(a[0])[0]),0,0,0])[:4]+a[0][4:]
            if f in('mm_rcp_ss','mm_rsqrt_ss'): p=U(a[0])[0]; return P([dv(1.0,p if f[4]=='c' else f32(sq(p))),0,0,0])[:4]+a[0][4:]
            g=re.match(r'^mm_cmp(\w+)_ss$',f)
            if g: return (b'\xff'*4 if CMPSS[g.group(1)](U(a[0])[0],U(a[1])[0]) else bytes(4))+a[0][4:]
            g=re.match(r'^mm_cmp(\w+)_ps$',f)
            if g:
                o={'eq':lambda p,q:p==q,'lt':lambda p,q:p<q,'le':lambda p,q:p<=q,'neq':lambda p,q:p!=q,'nlt':lambda p,q:not p<q,'nle':lambda p,q:not p<=q,'ord':lambda p,q:p==p and q==q,'unord':lambda p,q:p!=p or q!=q}[g.group(1)]
                return b''.join(b'\xff'*4 if o(p,q) else bytes(4) for p,q in zip(U(a[0]),U(a[1])))
            if f=='mm_set_ps': return P(a[::-1])
            try: return ilsimd.model(f,a,lambda n: pt(n+1)&M32,m)
            except KeyError: pass
        raise NotJudged('intrinsic '+f)
    def lim(s,n):
        if n&M32>4096: raise Stop()
        return n&M32
    def cmp(s,cc,a,b,tya):
        if isinstance(a,float) or isinstance(b,float):
            a,b=float(a),float(b)
            if a!=a or b!=b: raise Stop()
            return {'e':a==b,'ne':a!=b,'l':a<b,'b':a<b,'le':a<=b,'be':a<=b,'g':a>b,'a':a>b,'ge':a>=b,'ae':a>=b}[cc]
        n=TY[tya][1]
        if cc in('b','be','a','ae','e','ne'): a&=(1<<8*n)-1; b&=(1<<8*n)-1
        else: a,b=sx(a,n),sx(b,n)
        return {'e':a==b,'ne':a!=b,'l':a<b,'b':a<b,'le':a<=b,'be':a<=b,'g':a>b,'a':a>b,'ge':a>=b,'ae':a>=b}[cc]
    def ty0(s,x):
        t=[q.rsplit(':',1)[1] for q in x['s'][:2]]; sz=[TY[y][1] for q,y in zip(x['s'],t) if not re.match(r'^-?\d+:',q) and y in TY]
        n=(8 if 8 in sz else min(sz)) if sz else 4       # (an __int64 against an unsigned int: C widens that one)
        return {1:'2001',2:'2002',8:'1008'}.get(n,'1004')
    def raised(s,ty):
        """an exception of type ty (None: the one being handled, again) leaves a call: the line to go on at, or None"""
        e=s.il.eh
        if hasattr(e,'seh'): raising(s.m,s.seed,s.m.g,ESP0+s.il.ehinfo); e.start(s.state); s.fun=True; return s.next()
        s.ty=ty=ty or (s.act[-1][1] if s.act else '.?AVother@@')
        hit=e.find(s.state,ty)
        s.todo=[(f,n) for f,n in e.unwind(s.state,hit[0][0] if hit else -1)]+([(hit[1][3],hit[0][1]+1)] if hit else [])
        s.act=e.left(s.act,hit); s.hd=hit; s.fun=True; return s.next()
    def next(s,v=None):
        s.v={}; s.nar={}                             # (no register keeps a value)
        if hasattr(s.il.eh,'seh'):
            q=s.il.eh.next(v)
            if q is None or q[0]=='go': s.ev.append(('exit',s.m.segment())); return None
            s.state=q[2]
            if q[0]=='back': s.fun=False; s.v,s.nar,k=s.kept; return k
            if q[0]=='except': s.fun=False; s.ev.append(('eh',q[1]&M32,s.m.segment()))
            k=s.il.lab.get(q[1])
            if k is None: raise Wrong('flow','no code for the block at %x'%(q[1]&M32))
            return k
        if not s.todo: s.ev.append(('exit',s.m.segment())); return None
        a,s.state=s.todo.pop(0)
        if not s.todo and s.hd:
            c=s.hd[1]; s.act.append((s.hd[0],s.ty)); s.fun=False
            if c[2] is not None: caught(s.m,s.seed,s.m.g,ESP0+c[2],c[0],s.il.ehsize.get(c[1],4))
            s.ev.append(('eh',a,s.m.segment()))
        k=s.il.lab.get(a)
        if k is None: raise Wrong('flow','no code for the handler at %x'%a)
        return k
    def go(s):
        pc=0; st=0; L=s.il.L; flags={}; ncall=0
        while True:
            if pc>=len(L): raise Wrong('flow','the IL runs off its end')
            x=L[pc]; op=x['op']; st+=1; s.hit.add(pc); s.at=x['a']
            if st>MAXSTEP or len(s.ev)>MAXEV: raise Stop()
            nx=pc+1; n=x['n']
            if op=='OPARG':
                q=x['d'][0].rsplit(':',1); s.nar[q[0]]=TY[x['s'][0].rsplit(':',1)[1]][1] if re.match(r'-?\d+:200[12]$',x['s'][0]) else s.narrow(x['s'][0]) if x['s'][0][0]!='[' and not re.match(r'-?\d+:',x['s'][0]) and x['n'].get('s0')!='&' else 4; v=s.src(x['s'][0],x); s.v[q[0]]=v if isinstance(v,(float,bytes)) else s.conv(v,q[1] if TY[q[1]][1]>=4 else '1004')
            elif op=='OPASSIGN':
                dn,dt=x['d'][0].rsplit(':',1); by=None
                if dn[0]=='t' and n.get('s0')!='&':          # the bytes of dn that are known (above them: what the register held)
                    q=x['s'][0]; sy=q.rsplit(':',1)[1]; dz=TY.get(dt,('i',4))[1]
                    by=dz if dz<4 else 4 if q[0]=='[' or re.match(r'-?\d+:',q) or TY.get(sy,('i',4))[1]<4 else s.narrow(q)
                v=s.src(x['s'][0],x)
                if isinstance(v,(bytes,bytearray)) and len(v)>16 and x['s'][0][0]==x['d'][0][0]=='[': apart(s.addr(x['d'][0]),s.addr(x['s'][0]),len(v))
                s.put(x['d'][0],v)
                if by: s.nar[dn]=by
            elif op in('add','sub','and','or','xor','shl','shr','sar','OPMUL','OPDIV','OPMOD'):
                a,b=s.src(x['s'][0],x),s.src(x['s'][1],x); ty=x['d'][0].rsplit(':',1)[1]; k,sz,sg=TY[ty]
                if isinstance(a,float) or isinstance(b,float):
                    a,b=float(a),float(b)
                    if a!=a or b!=b: s.put(x['d'][0],nan2(a,b)); pc=nx; continue
                    try: r={'add':lambda:a+b,'sub':lambda:a-b,'OPMUL':lambda:a*b,'OPDIV':lambda:a/b}[op]()
                    except (ZeroDivisionError,OverflowError): raise Stop()
                    except KeyError: raise NotJudged('float '+op)
                    if r!=r: r=IND
                else:
                    t0=x['s'][0].rsplit(':',1)[1]; n0=max(TY.get(t0,('i',4))[1],4 if sz<8 else 8); u=a&((1<<8*n0)-1)
                    if op=='OPDIV' or op=='OPMOD':
                        if b==0: raise Stop()
                        if not TY[ty][2] and sz==4 or (t0=='2004'): a&=M32; b&=M32
                        q=abs(a)//abs(b)*(1 if (a<0)==(b<0) else -1); r=q if op=='OPDIV' else a-b*q
                    else:
                        c=b&(63 if sz==8 else 31)
                        if sz==8 and op in('shl','shr','sar') and b&0xc0: c=128      # (_allshl, _aullshr, _allshr: all bits out from cl = 64 on)
                        r={'add':lambda:a+b,'sub':lambda:a-b,'and':lambda:a&b,'or':lambda:a|b,'xor':lambda:a^b,'shl':lambda:a<<c,'shr':lambda:u>>c,'sar':lambda:sx(a,n0)>>c,'OPMUL':lambda:a*b}[op]()
                s.put(x['d'][0],r)
            elif op=='neg': v=s.src(x['s'][0],x); s.put(x['d'][0],-v)
            elif op=='not': s.put(x['d'][0],~s.src(x['s'][0],x))
            elif op=='OPCMP': flags[x['d'][0].split(':')[0]]=(s.src(x['s'][0],x),s.src(x['s'][1],x),s.ty0(x))
            elif op=='OPBRANCH':
                a,b,t=flags[x['s'][1].split(':')[0]]
                try: c=s.cmp(n['cc'],a,b,t)
                except KeyError: raise NotJudged('cc '+n['cc'])
                if 'fneg' in n: c=not c
                tg=int(n['s0'][1:],16); f=s.plan(x['a'],(True,False)) if x['a'] not in s.il.chain else None
                if x['a'] not in s.il.chain: s.ev.append(('br',x['a'],c,(isinstance(a,float) or isinstance(b,float)) and close(float(a),float(b),s.inexact)))
                if f is not None: c=f
                if c: nx=s.lab.get(tg,s.il.lab.get(tg)) if hasattr(s,'lab') else s.il.lab.get(tg)
                if nx is None: raise NotJudged('no label')
            elif op=='OPGOTO':
                if n.get('eh')=='resume': s.v={}; s.nar={}; s.act.pop()
                nx=s.il.lab.get(int(n['s0'][1:],16))
                if nx is None: raise NotJudged('no label')
            elif op=='OPSWITCH':
                v=s.src(x['s'][0],x); sw={int(p.split(':')[0]):int(p.split(':')[1][1:],16) for p in n['sw'].split(',')}
                nat=sw.get(v,int(n['def'][1:],16) if 'def' in n else None)
                f=s.plan(x['a'],s.il.swc[x['a']])
                if nat is None: raise Stop()              # (a value the forced jumps in front let through: past the table)
                if f is None: f=nat
                s.ev.append(('sw',x['a'],nat))
                nx=s.il.lab.get(f)
                if nx is None: raise NotJudged('no label')
            elif op=='OPSETCC':
                c=int(s.cmp(n['cc'],s.src(x['s'][0],x),s.src(x['s'][1],x),s.ty0(x))); s.put(x['d'][0],-c if 'neg' in n else c)
            elif op=='OPSELECT':
                c=s.cmp(n['cc'],s.src(x['s'][0],x),s.src(x['s'][1],x),s.ty0(x)); s.put(x['d'][0],s.src(x['s'][2 if c else 3],x))
            elif op=='OPEHSTATE': s.state=int(s.src(x['s'][0],x)); s.state=sx(s.state,1) if n.get('byte') else sx(s.state,4)
            elif op=='OPEHRESUME': pass
            elif op=='OPEHLEAVE':
                s.kept=(s.v,s.nar,nx); s.fun=True; s.il.eh.leave(s.state,int(s.src(x['s'][0],x))); nx=s.next()
            elif op=='OPASM':
                if x['d']: s.put(x['d'][0],0x27f if n.get('asm')=='fnstcw' else 0)
                else: w=int(s.src(x['s'][0],x))&0xffff; s.cw=w&0x300!=0x200; s.rc=w>>10&3      # (the rounding asked for; another precision: not judged)
            elif op=='OPRET' and s.fun:                      # a funclet's end
                if hasattr(s.il.eh,'seh') and s.il.eh.found is None and not x['s']: raise Wrong('flow','a filter that says nothing')
                nx=s.next(s.src(x['s'][0],x) if x['s'] else None)
                if nx is None: return
            elif op=='OPRET':
                r=None
                if x['s']:
                    ty=x['s'][0].rsplit(':',1)[1]; r=(s.src(x['s'][0],x),{1:'2001',2:'2002'}.get(s.narrow(x['s'][0]) if x['s'][0][0]!='[' and not re.match(r'-?\d+:',x['s'][0]) else 4,ty) if TY[ty][0]=='i' and TY[ty][1]==4 else 'xmm:'*s.il.xret+ty)
                s.ev.append(('ret',s.m.segment(),r)); return
            elif op=='OPCALL':
                t=x['s'][0]; f=re.match(r'^\?__lift_(\w+?)@@',t)
                if f:
                    r=s.lift(f.group(1),x)
                    if x['d']: s.put(x['d'][0],r)
                else:
                    n0=t.rsplit(':',1)[0]; tg=s.src(t,x)&M32; args=[]
                    if s.link:                                          # (liftcalls.py: the callee's own IL)
                        r=s.link(x,tg,x['d'][0] if x['d'] else None)
                        if x['d']: s.put(x['d'][0],r)
                        pc=nx; continue
                    for k,q in enumerate(x['s'][1:]):
                        w=s.v[q.split(':')[0]] if q.split(':')[0] in s.il.argty and q.split(':')[0] in s.v else s.src(q,x); y=s.il.argty.get(q.split(':')[0],q.rsplit(':',1)[1])
                        o=n.get('bc%d'%k) or n.get('bw%d'%k)
                        if o: args.append(('obj',w&M32,(int(o.split('.')[0]),int(o.split('.')[1],16)))); continue
                        if 'bv%d'%k in n: z=int(n['bv%d'%k]); args.append(('mem',w&M32,(s.m.rd(w&M32,z),[((w+j)&M32) in s.m.w or not(FLO<=((w+j)&M32)<FHI) for j in range(z)]))); continue
                        args.append((y,w,s.nar.get(q.split(':')[0],4)))
                    ncall+=1
                    if ncall>MAXCALL: raise Stop()
                    s.ev.append(('call',x['a'],tg,args,s.m.segment(),s.m.g,dict(s.m.w) if 0 else None)); s.m.g+=1
                    if s.il.eh:
                        th=x['a'] in s.throws or x['a'] in s.noret; ty=s.plan(~x['a'],s.il.ehtypes[1:] if th else s.il.ehtypes)
                        if x['a'] in s.throws and args and not args[-1][1]: ty=None; th=True      # (`throw;`)
                        elif ty is None and th: ty=s.il.ehtypes[-1]
                        if th or ty not in(None,'-'):
                            for (y,w,_) in args:
                                if y not in('mem','obj') and isinstance(w,int) and FLO<=(w&M32)<FHI and (w&M32) not in s.m.left.get(s.m.g,()): s.m.poke(w&M32)
                            pc=s.raised(ty)
                            if pc is None: return
                            continue
                    if x['a'] in s.throws or x['a'] in s.noret: raise Stop()                # (_CxxThrowException does not come back)
                    for (y,w,_) in args:
                        if y not in('mem','obj') and isinstance(w,int) and FLO<=(w&M32)<FHI and (w&M32) not in s.m.left.get(s.m.g,()): s.m.poke(w&M32)
                    a,d,fl=result(s.seed,s.m.g)
                    if x['d']:
                        dt=x['d'][0].rsplit(':',1)[1]; k,sz,_=TY[dt]
                        s.put(x['d'][0],fl if k=='f' else a|(d<<32) if sz==8 else a)
            else: raise NotJudged('op '+op)
            pc=nx
INEXACT={'sin','cos','tan','exp','atan2','asin','acos','log','log10','atan','sinh','cosh','tanh','pow','f2xm1','fyl2x','fyl2xp1','fscale',
    'mm_rcp_ps','mm_rcp_ss','mm_rsqrt_ps','mm_rsqrt_ss'}      # what a library, a processor and Python round each their own way
BITS={'bittest','bittestandset','bittestandreset','bittestandcomplement','ibittestandset','ibittestandreset','iand','ior','ixor','cas16','casq'}
CMPSS={'eq':lambda p,q:p==q,'lt':lambda p,q:p<q,'le':lambda p,q:p<=q,'neq':lambda p,q:p!=q,'nlt':lambda p,q:not p<q,'nle':lambda p,q:not p<=q,'ord':lambda p,q:p==p and q==q,'unord':lambda p,q:p!=p or q!=q}
FPST=re.compile(r'^(f|movs[sd]$|mov[ahlu]+p[sd]|movq|movdq|movnt|cvt|movd$)')
PUSH={0x68,0x6a,0x50,0x52,0x53,0x55,0x56,0x57}      # (not `push ecx`: cl makes room with it)
def rooms(o,img):
    """the `push ecx` of the prolog: cl makes room for a local with it (a parameter it stores with a mov), so a function that
    reads the slot before it stores there reads a local nobody set (an empty allocator, `long hr; if (..) hr = ..; return hr;`)"""
    out=set()
    for i in o['ins']:
        if i[2] not in('push','mov','sub','xor','and','nop'): break
        b=img.mem[i[0]-img.base:i[0]-img.base+2]
        if b[0]==0xb9 or b[0] in(0x8b,0x33,0x2b) and b[1]>>3&7==1 or b[0]==0x89 and b[1]>>6==3 and b[1]&7==1: break      # (ecx set here: a value of its own)
        if b[0]==0x51: out.add(i[0])
    return out
def cleanups(o,img):
    """{address: bytes} of each `add esp, N` (`pop ecx` behind a call) that takes arguments off in the middle of a function:
    and apart, those with nothing but pops up to the ret, which free the frame too"""
    out,end={},{}; I=o['ins']; fs=any(img.mem[i[0]-img.base]==0x64 for i in I)      # (a frame list entry is pushed and freed as locals are)
    if not any(i[2] in('call','jmp') and i[3] is None or i[2]=='call' for i in I): return out,end      # (no call: no arguments)
    for k,i in enumerate(I):
        b=img.mem[i[0]-img.base:i[0]-img.base+6]
        n=b[2] if b[:2]==b'\x83\xc4' and b[2]<0x80 else int.from_bytes(b[2:6],'little') if b[:2]==b'\x81\xc4' else \
          4 if b[0]==0x59 and k and I[k-1][2]=='call' else 0
        if not n or any(j[2]=='and' and img.mem[j[0]-img.base:j[0]-img.base+2]==b'\x83\xe4' for j in I[max(0,k-3):k]): continue      # (`and esp, -16; add esp, 4`: a prolog)
        for j in I[k+1:k+12]:
            if j[2] in('call','push') or j[2][0]=='j' and j[2]!='jmp': out[i[0]]=n; break
            if j[2] in('ret','jmp'):
                if j[2]=='ret' and not fs: end[i[0]]=n
                break
    return out,end
EXP=bytes.fromhex('d9c0d9fcd9c9d8e1d9f0d9e8dec1d9fdddd9')         # 2^st0
X87CALL={k:bytes.fromhex(v) for k,v in dict(sqrt='d9fa',sin='d9fe',cos='d9ff',tan='d9f2ddd8',atan2='d9f3',atan='d9e8d9f3',log='d9edd9c9d9f1',
    log10='d9ecd9c9d9f1',exp='d9eadec9',pow='d9c9d9f1',acos='d9c0d8c8d9e8dee1d9fad9c9d9f3',asin='d9c0d8c8d9e8dee1d9fad9f3').items()}
for k in('exp','pow'): X87CALL[k]+=EXP
X87CALL['fmod']=bytes.fromhex('d9c9d9f8dfe09e7af9ddd9')
class Wrong(Exception):
    def __init__(s,kind,msg): s.kind,s.msg=kind,msg
# ------------------------------------------------------------------------------------------------ the code
class Asm:
    def __init__(s,img):
        s.img=img; uc=s.uc=Uc(UC_ARCH_X86,UC_MODE_32)
        uc.mem_map(img.base,img.size); uc.mem_write(img.base,bytes(img.mem))
        for a,n in((FLO,FHI-FLO),(RET,0x1000),(TR,0x1000)): uc.mem_map(a,n)
        uc.mem_map(0,0x1000,3)                      # (data: a call through a made-up small pointer runs nothing)
        uc.mem_write(0,b'\xff'*4096)
        s.mapped=set(); s.m=None; s.native=None; s.pend=None
        uc.hook_add(UC_HOOK_MEM_READ,s.on_read); uc.hook_add(UC_HOOK_MEM_WRITE,s.on_write)
        uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED|UC_HOOK_MEM_WRITE_UNMAPPED,s.unmapped)
        uc.hook_add(UC_HOOK_CODE,s.on_code)
        s.quiet=True
    def unmapped(s,uc,acc,a,n,v,u):
        for p in {a&~0xfff,(a+n-1)&0xfffff000}:
            if p not in s.mapped:
                try: uc.mem_map(p,0x1000,3)
                except UcError: pass                     # (one of those mapped from the start)
                s.mapped.add(p)
        if acc==UC_MEM_READ_UNMAPPED: s.fill(a,s.m.rd(a,n))
        return True
    def unroom(s,a):
        """the slot at a, if it still holds what a `push ecx` of the prolog left there: nobody has set it (rooms)"""
        v=s.room.pop(a,None)
        if v and v==[s.m.w.get(a+j) for j in range(4)]:
            for j in range(4): s.m.w.pop(a+j)
    def fill(s,a,b):
        """the bytes an instruction is about to read: into the emulator, round the top of the address space too"""
        k=min(len(b),0x100000000-a); s.uc.mem_write(a,b[:k])
        if k<len(b): s.uc.mem_write(0,b[k:])
    def on_read(s,uc,acc,a,n,v,u):
        if s.quiet or s.m is None: return
        if a==0 and n==4 and s.fs(): uc.mem_write(0,struct.pack('<I',s.fs0)); return
        if s.native is None and FLO<=a<FHI: s.claimed.update(range(a,a+n))      # (what the function reads back is its own)
        if s.native is None and s.room: s.unroom(a-a%4)
        if n<=16:
            o=a-s.img.base                       # (the runtime library's own variables: as the image has them)
            lib=s.native is not None and 0<=o<=s.img.size-n and not any(a+j in s.m.w for j in range(n))
            if (a&0xfff)+n>0x1000: s.unmapped(uc,None,a,n,0,None)      # (its second page may not be there yet)
            s.fill(a,bytes(s.img.mem[o:o+n]) if lib else s.m.rd(a,n))
    def fs(s):
        """Does the instruction running now go through fs: (fs:[0], the list of exception registrations)?"""
        q=s.cur-s.img.base; return 0<=q<s.img.size-1 and (s.img.mem[q]==0x64 or s.img.mem[q]==0x66 and s.img.mem[q+1]==0x64)
    def writable(s,a):
        for lo,hi,w in s.img.secs:
            if lo<=a<hi: return w
        return False
    def on_write(s,uc,acc,a,n,v,u):
        if not s.quiet and s.m is not None:
            if a==0 and n==4 and s.fs(): s.fs0=v&M32; return
            b=(v&((1<<8*n)-1)).to_bytes(n,'little'); f=s.native is None and s.last in s.fpst
            if f: s.fpv.update(b[k:k+4] for k in range(0,n&~3,4))
            elif n==4 and b in s.fpv: f=True               # (a float the function computed, moved on by an integer mov)
            if s.room:
                for t in range(a-a%4,a+n,4): s.unroom(t)
            s.m.wr(a,b,f); s.asmw.add(a)
            if s.last in s.roomp and s.native is None: s.room[a]=[(x,s.m.g) for x in b]
            if s.claimed: s.claimed.difference_update(range(a,a+n))
            if s.native is None and s.last is not None:
                q=s.last-s.img.base; q=s.img.mem[q],s.img.mem[q+1]
                if q[0] in PUSH or q[0]==0xff and q[1]>>3&7==6: s.pushed.add(a)
                else: s.pushed.discard(a)
    def on_code(s,uc,a,n,u):
        if s.quiet: return
        s.steps+=1; s.cur=a
        if s.pend: q,s.pend=s.pend,None; s.m.wr(q,bytes(uc.mem_read(q,4)))
        if s.lo<=a<s.hi or a in s.xt:
            s.seen.add(a); s.last2=s.last; s.last=a
            if a in s.trig and uc.reg_read(UC_X86_REG_FP0+(uc.reg_read(UC_X86_REG_FPSW)>>11&7))[1]&0x7fff>=16383+63: s.why='steps'; uc.emu_stop(); return      # (out of its range it computes and pushes nothing)
            if a in s.clean and s.native is None and s.lost is None:       # the caller takes its arguments off: each was some call's
                sp=uc.reg_read(UC_X86_REG_ESP); no=[k for k in range(0,s.clean[a],4) if sp+k not in s.claimed]
                if no: s.lost=(a,s.clean[a],len(no))
            if a in s.ends and s.native is None and s.lost is None:        # before the ret it frees the locals too: what was pushed
                sp=uc.reg_read(UC_X86_REG_ESP); no=[k for k in range(0,s.ends[a],4) if sp+k in s.pushed and sp+k not in s.claimed]
                if no: s.lost=(a,s.ends[a],len(no))
        if s.steps>MAXSTEP: s.why='steps'; uc.emu_stop(); return
        if s.native is not None:
            if a==s.native: uc.emu_stop()       # (code translated by an earlier run does not stop at emu_start's end)
            return
        if s.free and a in s.free: return
        if a in s.stops or s.free or not(s.lo<=a<s.hi or a in s.xt): s.why='stop'; s.pc=a; uc.emu_stop()
    def raised(s,ty,seed,il):
        """an exception of type ty (None: the one being handled) leaves a call: the address to go on at, or None"""
        rd=lambda a:struct.unpack('<I',s.m.rd(a&M32,4))[0]
        s.ty=ty=ty or (s.act[-1][1] if s.act else '.?AVother@@'); node=s.fs0; s.fun=True
        if node==M32 or not FLO<=node<FHI: s.hd=None; s.todo=[]; return s.next(seed,il)
        if hasattr(il.eh,'seh'):
            bp=node+16; st=sx(rd(bp-4),4)              # (ebp - 0x10: the registration; the scope table behind it, then the level)
            s.node=bp-12; s.seh=scopes(s.img,s.scopet,max(st,0)); raising(s.m,seed,s.m.g,bp-20); s.seh.start(-1 if st==-2 else st); return s.next(seed,il)
        s.node=node; e=ehtables(s.img,rd(node+4)); st=sx(rd(node+8),4); hit=e.find(st,ty); s.hd=hit; s.act=e.left(s.act,hit)
        s.todo=[(f,n) for f,n in e.unwind(st,hit[0][0] if hit else -1)]+([(hit[1][3],hit[0][1]+1)] if hit else [])
        return s.next(seed,il)
    def next(s,seed,il,v=None):
        """the next funclet, the handler, or the end"""
        uc=s.uc
        if s.seh:
            q=s.seh.next(v)
            if q is None or q[0]=='go': s.ev.append(('exit',s.m.segment())); return None
            a=q[1]; bp=s.node+12; s.m.wr(bp-4,struct.pack('<i',q[2]))
            if q[0]=='back':
                s.fun=False; s.seh=None; a,R=s.kept
                for k,z in R.items(): uc.reg_write(REGS[k],z)
                uc.reg_write(UC_X86_REG_ESP,s.keptsp); return a
            s.sp=(ESP0+il.ehesp.get(a,-0x4004))&M32
            if q[0]=='except': s.fun=False; s.ev.append(('eh',a,s.m.segment())); s.seh=None
            for k,z in regs0(seed*31+s.m.g).items(): uc.reg_write(REGS[k],mix(z,5)&M32)
            uc.reg_write(UC_X86_REG_EBP,bp&M32); uc.reg_write(UC_X86_REG_ESP,s.sp)
            uc.reg_write(UC_X86_REG_FPTAG,0xffff); uc.reg_write(UC_X86_REG_FPSW,0)
            s.m.wr(s.sp,struct.pack('<I',EHRET)); uc.mem_write(s.sp,struct.pack('<I',EHRET))
            return a
        if not s.todo: s.ev.append(('exit',s.m.segment())); return None
        a,st=s.todo.pop(0); s.m.wr(s.node+8,struct.pack('<i',st)); bp=s.node+12; s.sp=(ESP0+il.ehesp.get(a,-0x4004))&M32
        if not s.todo and s.hd:
            c=s.hd[1]; s.act.append((s.hd[0],s.ty,s.sp)); s.fun=False
            if c[2]: caught(s.m,seed,s.m.g,bp+c[2],c[0],il.ehsize.get(c[1],4))
            s.ev.append(('eh',a,s.m.segment()))
        for k,v in regs0(seed*31+s.m.g).items(): uc.reg_write(REGS[k],mix(v,5)&M32)
        uc.reg_write(UC_X86_REG_EBP,bp&M32); uc.reg_write(UC_X86_REG_ESP,s.sp)
        uc.reg_write(UC_X86_REG_FPTAG,0xffff); uc.reg_write(UC_X86_REG_FPSW,0)
        s.m.wr(s.sp,struct.pack('<I',EHRET)); uc.mem_write(s.sp,struct.pack('<I',EHRET))
        return a
    def back(s,seed,il):
        """a handler or a funclet has returned"""
        uc=s.uc; sp=uc.reg_read(UC_X86_REG_ESP)
        if sp!=((s.sp if s.fun else s.act[-1][2])+4)&M32: raise NotJudged('the stack is off at a handler\'s end')
        if s.fun: return s.next(seed,il,uc.reg_read(UC_X86_REG_EAX)) if s.seh else s.next(seed,il)
        a=uc.reg_read(UC_X86_REG_EAX); bp=s.node+12; s.act.pop()
        for k,v in regs0(seed*37+s.m.g).items(): uc.reg_write(REGS[k],mix(v,6)&M32)
        uc.reg_write(UC_X86_REG_EBP,bp&M32); uc.reg_write(UC_X86_REG_ESP,struct.unpack('<I',s.m.rd(bp-16,4))[0]); return a
    def run(s,o,il,seed,plan,mem):
        s.xt=frozenset(i[0] for i in o['ins'] if not int(o['va'],16)<=i[0]<int(o['va'],16)+o['size']); s.todo=[]; s.act=[]; s.hd=None; s.fun=False; s.fs0=M32; s.cur=0; s.seh=None; s.scopet=o.get('scopes'); inner=set(o.get('inner',()))
        uc=s.uc; s.lost=None; s.m=mem; s.seen=set(); s.steps=0; s.asmw=set(); ev=s.ev=[]
        s.lo=int(o['va'],16); s.hi=s.lo+o['size']; ins={i[0]:i for i in o['ins']}; s.regs0=R0=regs0(seed)
        s.fpv=set(); s.claimed=set(); s.clean,s.ends=cleanups(o,s.img); s.pushed=set(); s.roomp=rooms(o,s.img); s.room={}
        s.trig={i[0] for i in o['ins'] if i[2] in('fsin','fcos','fptan','fsincos')}
        s.fpst={i[0] for i in o['ins'] if FPST.match(i[2]) and s.img.mem[i[0]-s.img.base]!=0xa5}      # (a5: the string movsd)
        s.locks={i[0] for i in o['ins'] if i[2].startswith('lock') or i[2] in('xadd','cmpxchg') or (i[2]=='xchg' and s.img.mem[i[0]-s.img.base]==0x87 and s.img.mem[i[0]+1-s.img.base]<0xc0)}; s.pend=None
        s.stops=set(); SYS={q[0]:q for q in o.get('sys',())}; s.dev=sysins.Model(seed)
        for i in o['ins']:
            if i[0] in SYS or i[2]=='call' and i[0] not in inner or i[0] in il.br or i[0] in il.sw or i[0] in s.locks: s.stops.add(i[0])
        uc.mem_write(s.lo,bytes(s.img.mem[s.lo-s.img.base:s.hi-s.img.base]))
        s.swja={}; s.unchk=set()
        for k,i in enumerate(o['ins']):
            if i[0] in il.sw and 'def' in il.sw[i[0]]['n']:
                d=int(il.sw[i[0]]['n']['def'][1:],16)
                near=[j[0] for j in o['ins'][max(0,k-5):k] if j[2] in('ja','jae') and j[3]==d]
                if near: s.swja[near[-1]]=i[0]; s.stops.add(near[-1])      # (an earlier one is a test of its own, or another switch's)
        s.swf={}; s.last=s.last2=None; s.free=None; s.word=set(); s.unk=False
        for k,v in R0.items(): uc.reg_write(REGS[k],v)
        for k,z in o.get('entry_xmm',{}).items(): uc.reg_write(XREG[k],flow(xmm0(seed,k),z))
        uc.reg_write(UC_X86_REG_ESP,ESP0); uc.reg_write(UC_X86_REG_EFLAGS,0x202); uc.reg_write(UC_X86_REG_FPCW,0x27f); uc.reg_write(UC_X86_REG_FPTAG,0xffff); uc.reg_write(UC_X86_REG_FPSW,0); uc.reg_write(UC_X86_REG_MXCSR,0x1f80)
        mem.w.update({ESP0+k:(x,0) for k,x in enumerate(struct.pack('<I',RET))}); uc.mem_write(ESP0,struct.pack('<I',RET))
        pc=s.lo; s.quiet=False; ncall=0; guard=0
        try:
            while True:
                s.why=None; s.pc=None
                try: uc.emu_start(pc,0xFFFFFFF0)
                except UcError as e:
                    if e.errno in(UC_ERR_FETCH_UNMAPPED,UC_ERR_FETCH_PROT): s.pc=uc.reg_read(UC_X86_REG_EIP); s.why='stop'
                    else: raise NotJudged('emulator: %s at %x'%(e,uc.reg_read(UC_X86_REG_EIP)))
                if s.why=='steps': raise Stop()
                a=s.pc; s.at=a; guard+=1
                if guard>3000 or a is None: raise Stop()
                esp=uc.reg_read(UC_X86_REG_ESP)
                if a==RET:
                    want=ESP0+4+s.retpop(o)
                    if esp!=want: s.isoff(want); raise NotJudged('stack off by %d at the ret'%(esp-want))
                    s.built(); ev.append(('ret',mem.segment(),s.state())); return
                if a==EHRET:
                    pc=s.back(seed,il)
                    if pc is None: return
                    continue
                if a in o.get('leaves',()):
                    rd=lambda q:struct.unpack('<I',mem.rd(q&M32,4))[0]; four=rd(esp)<FLO or rd(esp)>=FHI       # (_local_unwind4: a cookie first)
                    reg,to=(rd(esp+4),rd(esp+8)) if four else (rd(esp),rd(esp+4)); s.node=reg+4; lv=sx(rd(reg+12),4)
                    s.seh=scopes(s.img,s.scopet,max(lv,0)); s.seh.leave(lv,sx(to,4)); s.fun=True; s.seen.add(a)
                    s.kept=(a+ins[a][1],{k:uc.reg_read(r) for k,r in REGS.items()}); s.keptsp=esp; pc=s.next(seed,il); continue
                if s.pend: q,s.pend=s.pend,None; mem.wr(q,bytes(uc.mem_read(q,4)))
                if a in SYS:
                    s.seen.add(a); g=mem.segment(); s.system(SYS[a][2]); ev.append(('sys',a,s.dev.log[-1],g)); pc=a+SYS[a][1]; continue
                if a in s.locks:
                    s.atomic(a); pc=a+ins[a][1]; continue
                if a in s.swja:
                    w=s.swja[a]; d=ins[a][3]; nat=s.cond(ins[a][2]); f=plan(w,il.swc[w])
                    if f is None: f=d if nat else 0
                    if f==d: ev.append(('sw',w,d if nat else None)); pc=d
                    else: s.swf[w]=(f,d if nat else None); pc=a+ins[a][1]
                    continue
                if a in il.chain and a in ins:
                    pc=a
                    while pc in ins and ins[pc][2][0]=='j' and ins[pc][3] is not None and (pc==a or pc not in il.chain[a]):
                        s.seen.add(pc); pc=ins[pc][3] if ins[pc][2]=='jmp' or s.cond(ins[pc][2]) else pc+ins[pc][1]
                    if not(s.lo<=pc<s.hi or pc in s.xt): raise NotJudged('a branch to another place')
                    continue
                if a in il.br and a in ins and ins[a][2] in('cmp','test'):       # one branch of the IL, several of the code: a 64-bit compare
                    g,todo,out,movs=set(),[a],set(),[]; nt=il.br[a]['to']
                    def ahead(t):              # (the next branch's own compare: `cmp [m], 0; lea esi, [m]; jne`)
                        while t in ins and t not in il.br and ins[t][2] in('mov','lea'): t+=ins[t][1]
                        return t
                    while todo:
                        q=todo.pop(); j=ins.get(q)
                        if q in g or q in out: continue
                        if j and j[2]=='mov' and q!=nt and q not in il.br and s.between(ins,q,j): g.add(q); movs.append(q); todo.append(q+j[1]); continue
                        if j is None or j[2] not in('cmp','test') and (j[2][0]!='j' or j[2]=='jmp' or j[3] is None) or q!=a and (q in il.br or q==nt or j[2] in('cmp','test') and ahead(q+j[1]) in il.br): out.add(q); continue
                        g.add(q); todo+=[q+j[1]]+([j[3]] if j[2][0]=='j' else [])
                    if nt not in out or len(out)!=2: raise NotJudged('a branch of several jumps')
                    s.free=g; s.pc=None
                    try: uc.emu_start(a,0xFFFFFFF0)
                    finally: s.free=None
                    if s.pc not in out: raise NotJudged('a branch of several jumps')
                    f=plan(a,(True,False)); c=s.pc==nt; ev.append(('br',a,c))
                    if f is not None and f!=c:                      # (the half loaded between the jumps: `jl; mov eax, [m]; jg; test eax, eax`)
                        for q in movs:
                            s.free={q}
                            try: uc.emu_start(q,0xFFFFFFF0)
                            finally: s.free=None
                    pc=nt if (c if f is None else f) else next(q for q in out if q!=nt); continue
                if a in il.br and a in ins:
                    r=a
                    if ins[a][2]=='jmp':                    # the IL has the branch it jumps to here (two compares, one jcc)
                        r=ins[a][3]
                        if r not in ins or ins[r][2][0]!='j' or ins[r][2]=='jmp': raise NotJudged('a branch at a jump')
                    c=s.cond(ins[r][2]); tg=ins[r][3]
                    f=plan(a,(True,False)); nt=il.br[a]['to']
                    if tg!=nt and r+ins[r][1]!=nt: raise NotJudged('a branch to another place')
                    inv=tg!=nt
                    ev.append(('br',a,c!=inv)); 
                    if f is not None: c=f!=inv
                    pc=tg if c else r+ins[r][1]; continue_at=pc
                    if not(s.lo<=pc<s.hi or pc in s.xt) : pass
                    else: continue
                    s.last=a; a=pc; tail=True
                elif a in il.sw and a in ins:
                    if a in s.swf: f,nat=s.swf.pop(a)
                    else: f,nat=plan(a,il.swc[a]),None; s.unchk.add(a)      # (in a loop turned round, the range check is a branch of its own)
                    if nat is None:
                        try: nat=s.target(ins[a],o)
                        except NotJudged: nat=None
                    if not f: f=nat
                    if f not in il.swc[a]: raise NotJudged('switch by itself')
                    ev.append(('sw',a,nat)); pc=f; continue
                else: tail=not(s.lo<=a<s.hi or a in s.xt)
                # a call (or a tail jump out of the function: the return address is on the stack)
                if tail:
                    key=s.last; i=ins.get(key)
                    if i and i[2]=='ret': s.isoff(ESP0+4+s.retpop(o)); raise NotJudged('the stack is off at a ret')
                    k=sorted(ins)
                    while k and ins[k[-1]][2] in('pop','add'): k.pop()
                    if a==s.hi and k and ins[k[-1]][2]=='call': raise Stop()      # (the last call never comes back: ExitThread. The run ends at it)
                    if i and i[2][0]!='j': raise NotJudged('the code runs off its end')
                    tg=a; sp=esp+4
                else:
                    key=a; i=ins[a]; tg=i[3] if i[3] is not None else s.target(i,o); sp=esp
                lines=il.calls.get(key)
                if not lines and (not tail or key in il.ftol) and tg is not None and s.img.base<=tg<s.img.base+s.img.size and s.img.mem[tg-s.img.base] not in (0xff,):
                    HELP[tg]+=1
                    if lines is None and tg in il.bc and i[4][0]==4:      # copy-constructs an argument: judged at its call
                        cx=uc.reg_read(UC_X86_REG_ECX)
                        if cx in mem.built: s.built()
                        mem.built[cx]=(tg,struct.unpack('<I',mem.rd(esp,4))[0],a)
                        for q,z in enumerate((UC_X86_REG_EAX,UC_X86_REG_ECX,UC_X86_REG_EDX)): uc.reg_write(z,cx if not q else mix(seed,mem.g,q,a)&M32)
                        uc.reg_write(UC_X86_REG_ESP,esp+4); pc=a+i[1]; continue
                    if lines is None and key not in o.get('helpers',()) and tg<HELPLO: raise Wrong('call','the IL has no call at %x (to %x)'%(a,tg))
                    s.claimed.update(range(esp,esp+64)); nx=RET if tail else a+i[1]
                    if not tail: uc.reg_write(UC_X86_REG_ESP,esp-4); mem.wr(esp-4,struct.pack('<I',nx)); uc.mem_write(esp-4,struct.pack('<I',nx))
                    x0=s.state()[2] if key in il.ftol else 0.0; s.quiet=False
                    s.native=nx
                    try: uc.emu_start(tg,nx,count=20000)
                    except UcError as e: raise NotJudged('a runtime helper fails')
                    finally: s.native=None
                    if s.why=='steps': raise Stop()                      # (the run's own limit, reached inside the helper)
                    if uc.reg_read(UC_X86_REG_EIP)!=nx: raise NotJudged('a runtime helper does not return')
                    if key in il.ftol and x0 is not None and (x0!=x0 or abs(x0)>=2**31):      # (its SSE2 way answers 0x80000000 there)
                        uc.reg_write(UC_X86_REG_EAX,int(x0)&M32 if abs(x0)<2**63 else 0)
                    pc=nx; continue
                if lines is None: raise Wrong('call','the IL has no call at %x'%(key or a))
                if not lines and key in il.x87call:                     # (the library's sqrt(st0) and its like, an import here)
                    b=il.x87call[key]; t=uc.reg_read(UC_X86_REG_FPSW)>>11&7; st=[uc.reg_read(UC_X86_REG_FP0+(t+k&7)) for k in(0,1)]
                    if b in(X87CALL['sin'],X87CALL['cos'],X87CALL['tan']) and st[0][1]&0x7fff>=16383+63: raise Stop()      # (out of fsin's range)
                    if b==X87CALL['pow'] and (st[1][1]&0x8000 or not st[1][0]):       # x <= 0: no logarithm
                        if st[1][0] or st[0][1]&0x8000 or not st[0][0]: raise Stop()
                        b=b'\xdd\xd8'                               # 0 to a positive power: x itself
                    b+=b'\x90'; uc.mem_write(TR+0x200,b); q,s.quiet=s.quiet,True
                    try: uc.emu_start(TR+0x200,TR+0x200+len(b)-1)
                    except UcError: raise NotJudged('a runtime helper fails')
                    finally: s.quiet=q
                    for z in(UC_X86_REG_EAX,UC_X86_REG_ECX,UC_X86_REG_EDX): uc.reg_write(z,mix(seed,mem.g,z,a)&M32)
                    pc=RET if tail else a+i[1]
                    if tail: raise NotJudged('a runtime helper')
                    continue
                if not lines: raise NotJudged('a runtime helper')
                x=lines[0]; this,w=il.words(x)
                if 'thiscall' in x['n'] and len(x['s'])<2: raise Wrong('argument','a thiscall without its this (call at %x)'%key)
                if i and i[2]=='call' and i[3] is None: s.word.add(key)
                if w is None: raise NotJudged('by-value object')
                stack=[struct.unpack('<I',mem.rd(sp+4*k,4))[0] for k in range(w)]
                rg=il.regargs.get(key,()); fk=[mem.fl.get(sp+4*k) if sp+4*k in mem.fl else None for k in range(w)]
                ev.append(('call',key,tg,(uc.reg_read(UC_X86_REG_ECX) if this else None,[(uc.reg_read(XREG[q]).to_bytes(16,'little') if q[:3]=='xmm' else '-' if q in('ecx','edx') and i and len(i)>4 and i[4] and len(i[4])>5 and q not in i[4][5] else uc.reg_read(REGS[q]) if q else None) for q in rg]),mem.segment(),stack,[sp+k not in mem.dead for k in range(4*w)],{q-sp:z for q,z in mem.built.items() if sp<=q<sp+4*w},[f is not None and f[1]>=4 for f in fk]))
                for q,z in zip(sorted(q for q in mem.built if sp<=q<sp+4*w),sorted((y for y in x['n'] if re.match(r'b[cw]\d+$',y)),key=lambda y:int(y[2:]))):
                    mem.dead.update(range(q,q+int(x['n'][z].split('.')[0])))      # (what its constructor made up: no old frame address in it)
                for q in [q for q in mem.built if q<sp+4*w]:
                    z=mem.built.pop(q)
                    if q<sp or not any(y.startswith(('bc','bw')) for y in x['n']): raise Wrong('call','the IL has no call at %x (to %x)'%(z[2],z[0]))
                s.claimed.update(range(sp,sp+4*w))
                ncall+=1
                if ncall>MAXCALL: raise Stop()
                if il.eh:
                    th=key in o.get('throws',()) or key in o.get('noret',()); ty=plan(~key,il.ehtypes[1:] if th else il.ehtypes)
                    if key in o.get('throws',()) and stack and not stack[-1]: ty=None
                    elif ty is None and th: ty=il.ehtypes[-1]
                    if th or ty not in(None,'-'):
                        mem.g+=1
                        for q in mem.given(([uc.reg_read(UC_X86_REG_ECX)] if this else [])+[uc.reg_read(REGS[q]) if z=='-' else z for q,z in zip(rg,ev[-1][3][1]) if isinstance(z,int) or z=='-'],sp,stack):
                            if FLO<=q<FHI: mem.poke(q)
                        pc=s.raised(ty,seed,il)
                        if pc is None: return
                        continue
                if key in o.get('throws',()) or key in o.get('noret',()): raise Stop()
                mem.g+=1
                for q in mem.given(([uc.reg_read(UC_X86_REG_ECX)] if this else [])+[uc.reg_read(REGS[q]) if z=='-' else z for q,z in zip(rg,ev[-1][3][1]) if isinstance(z,int) or z=='-'],sp,stack):
                    if FLO<=q<FHI: mem.poke(q)
                ra,rd,rf=result(seed,mem.g); info=i[4] if i and len(i)>4 else None
                if info and info[0] and info[0]!=4*w: raise Wrong('argument count' if not tail else 'thunk argument','the callee at %x takes %d stack bytes, the IL passes %d (call at %x)'%(tg,info[0],4*w,a if not tail else key))
                if info and len(info)>4:
                    if info[4] and info[4][-1]>=w: raise Wrong('argument','the callee at %x reads stack argument %d, the IL passes %d dwords (call at %x)'%(tg,info[4][-1]+1,w,key))
                    no=[q for q in info[5] if q not in rg and not(q=='ecx' and this)]
                    if no: raise Wrong('argument','the callee at %x takes a value in %s, the IL passes none (call at %x)'%(tg,no[0],key))
                if i and i[3] is not None and not(info and info[0] is not None):
                    if bytes(s.img.mem[tg-s.img.base:tg-s.img.base+2])==b'\xff\x25': s.word.add(key)      # (an import's `jmp [m]`: as through a pointer)
                    else: s.unk=True                                                           # (__SEH_prolog and the like)
                pop=info[0] if info and info[0] is not None else (4*w if this or 'stdcall' in x['n'] or 'fastcall' in x['n'] else 0)
                # what lies below the arguments' end is the callee's: its frame, and arguments it may change. Nobody can
                # know those bytes afterwards (an object built there later and not filled whole)
                mem.dead.update(q for q in mem.w if FLO<=q<sp+pop)
                old_c,old_d=uc.reg_read(UC_X86_REG_ECX),uc.reg_read(UC_X86_REG_EDX)
                if not info or len(info)<4 or info[3]: uc.reg_write(UC_X86_REG_EAX,ra)      # (a callee that never writes eax leaves it)
                if not info or info[1]: uc.reg_write(UC_X86_REG_ECX,mix(seed,mem.g,5)&M32)
                if not info or info[2]: uc.reg_write(UC_X86_REG_EDX,rd)
                fl=any(TY.get(d.rsplit(':',1)[1],'i')[0]=='f' for d in x['d'])
                if fl and 'xret' in x['n']: uc.reg_write(UC_X86_REG_XMM0,flow(rf,TY[x['d'][0].rsplit(':',1)[1]][1])); fl=False
                elif info and len(info)>6 and info[6] is not None:           # (what the callee's own code leaves in st0)
                    if fl and not info[6]: raise Wrong('result','the callee at %x returns no float, the IL reads one (call at %x)'%(tg,key))
                    fl=info[6]
                if tail: nxt=struct.unpack('<I',mem.rd(esp,4))[0]; uc.reg_write(UC_X86_REG_ESP,esp+4+pop)
                else: nxt=a+i[1]; uc.reg_write(UC_X86_REG_ESP,esp+pop)
                if fl:
                    s.quiet=True; uc.mem_write(TR,b'\xdd\x05'+struct.pack('<I',TR+0x100)+b'\x90'); uc.mem_write(TR+0x100,struct.pack('<d',rf)); uc.emu_start(TR,TR+6); s.quiet=False
                pc=nxt
                if pc==RET:
                    a=RET; esp=uc.reg_read(UC_X86_REG_ESP)
                    if esp!=ESP0+4+(pop if tail else s.retpop(o)): s.isoff(ESP0+4+(pop if tail else s.retpop(o))); raise NotJudged('stack off at a tail call')
                    s.built(); ev.append(('ret',mem.segment(),s.state())); return
        finally: s.quiet=True
    def between(s,ins,q,j):
        """a load into a register between the jumps of one 64-bit compare: a test and a jump, or a jump alone, comes next"""
        b=s.img.mem[q-s.img.base]
        if b not in(0x8b,0xa1): return False
        for _ in range(3):
            q+=j[1]; j=ins.get(q)
            if j is None: return False
            if j[2] in('cmp','test'): return ins.get(q+j[1],(0,0,' '))[2][0]=='j'
            if j[2][0]=='j': return j[2]!='jmp'
            if j[2]!='mov' or s.img.mem[q-s.img.base] not in(0x8b,0xa1): return False
        return False
    def isoff(s,want):
        """the stack is off at the end: through a pointer, only the IL says what a call took off"""
        d=s.uc.reg_read(UC_X86_REG_ESP)-want
        if d==0: raise NotJudged('the return address is overwritten')      # (a buffer made up too small)
        if s.word and not s.unk and abs(d)<0x1000: raise Wrong('argument','the stack is off by %d at the ret: the IL passes too few or too many dwords, or the wrong way, at one of the calls through a pointer at '%d+', '.join('%x'%q for q in sorted(s.word)))
    def unbuilt(s,o,il):
        """a run that stopped early: an object is still waiting for its call, and more calls of its constructor are missing
        from the IL than it has arguments made by it"""
        for tg in {z[0] for z in s.m.built.values()}:
            no=[i[0] for i in o['ins'] if i[2]=='call' and i[3]==tg and i[0] not in il.calls]
            if len(no)>sum(len(re.findall(r' b[cw]\d+=\d+\.0*%x\b'%tg,x['t'])) for x in il.L): s.built()
    def built(s):
        for tg,_v,a in s.m.built.values(): raise Wrong('call','the IL has no call at %x (to %x)'%(a,tg))
    def retpop(s,o):
        for i in o['ins']:
            if i[2]=='ret':
                q=i[0]-s.img.base
                if s.img.mem[q]==0xc2: return s.img.mem[q+1]|s.img.mem[q+2]<<8
        return 0          # (a handler's own ret pops nothing)
    def tail_at(s,o,il,a):
        """the jump that left the function for a"""
        for i in o['ins']:
            if i[2][0]=='j' and i[0] in s.seen and (i[3]==a): return i[0]
        for i in o['ins']:
            if i[2]=='jmp' and i[0] in s.seen and i[3] is None: return i[0]
        return None
    def system(s,d):
        """a system instruction, by sysins.Model"""
        R=dict(REGS,esp=UC_X86_REG_ESP); u=s.uc
        def wr(a,b): s.m.wr(a&M32,b); s.fill(a&M32,b)
        for r in d['args']+d['outs']:
            if r[0] in('ea','m'):
                for p in ((u.reg_read(R[r[1]]) if r[1] else 0)+(u.reg_read(R[r[2]])*r[3] if r[2] else 0)+r[4],): s.unmapped(u,0,p&M32,512,0,None)
        if d.get('step'): s.unmapped(u,0,u.reg_read(R[d['step'][0]]),512,0,None)
        sysins.execute(d,s.dev,lambda r:u.reg_read(R[r]),lambda r,v:u.reg_write(R[r],v),lambda a,n:s.m.rd(a&M32,n),wr)
        if d['name']=='writeeflags': u.reg_write(UC_X86_REG_EFLAGS,s.dev.state['efl']&0x8d5|0x202)
    def atomic(s,a):
        b=[s.img.mem[a-s.img.base+k] for k in range(14)]; k=0; z=4
        while b[k] in(0xf0,0x66): z=2 if b[k]==0x66 else z; k+=1
        two=b[k]==0x0f; op=b[k+1] if two else b[k]; k+=2 if two else 1
        R=[UC_X86_REG_EAX,UC_X86_REG_ECX,UC_X86_REG_EDX,UC_X86_REG_EBX,UC_X86_REG_ESP,UC_X86_REG_EBP,UC_X86_REG_ESI,UC_X86_REG_EDI]
        q=s.modrm(b,k); rg=R[b[k]>>3&7]; ext=b[k]>>3&7
        if q is None: raise NotJudged('atomic form')
        if two and op==0xc7 and ext==1:                      # cmpxchg8b
            v=lambda h,l:s.uc.reg_read(h)<<32|s.uc.reg_read(l); m=int.from_bytes(s.m.rd(q,8),'little'); s.seen.add(a)
            ok=m==v(UC_X86_REG_EDX,UC_X86_REG_EAX); f=s.uc.reg_read(UC_X86_REG_EFLAGS)&~0x40
            if ok: s.m.wr(q,v(UC_X86_REG_ECX,UC_X86_REG_EBX).to_bytes(8,'little'))
            else: s.uc.reg_write(UC_X86_REG_EAX,m&M32); s.uc.reg_write(UC_X86_REG_EDX,m>>32)
            s.uc.reg_write(UC_X86_REG_EFLAGS,f|(0x40 if ok else 0)); return
        if two and op in(0xab,0xb3,0xbb,0xba) and z==4:      # bts, btr, btc: a register counts bits from the address on
            n=b[k+(s.modlen(b,k))] if op==0xba else s.uc.reg_read(rg); way=ext if op==0xba else {0xab:5,0xb3:6,0xbb:7}[op]
            if op!=0xba: q=(q+((sx(n,4)>>5)*4))&M32
            m=struct.unpack('<I',s.m.rd(q,4))[0]; j=1<<(n&31); s.seen.add(a)
            s.m.wr(q,struct.pack('<I',m|j if way==5 else m&~j if way==6 else m^j)); f=s.uc.reg_read(UC_X86_REG_EFLAGS)&~1
            s.uc.reg_write(UC_X86_REG_EFLAGS,f|(1 if m&j else 0)); return
        if z==2:
            if not(two and op==0xb1): raise NotJudged('atomic form')
            m=int.from_bytes(s.m.rd(q,2),'little'); e=s.uc.reg_read(UC_X86_REG_EAX); s.seen.add(a)
            if e&0xffff==m: s.m.wr(q,struct.pack('<H',s.uc.reg_read(rg)&0xffff))
            else: s.uc.reg_write(UC_X86_REG_EAX,e&0xffff0000|m)
            f=s.uc.reg_read(UC_X86_REG_EFLAGS)&~0x8c1; s.uc.reg_write(UC_X86_REG_EFLAGS,f|(0x40 if e&0xffff==m else 0)); return
        old=struct.unpack('<I',s.m.rd(q,4))[0]; r=s.uc.reg_read(rg); w=lambda v:s.m.wr(q,struct.pack('<I',v&M32)); res=None
        if two and op==0xc1: w(old+r); s.uc.reg_write(rg,old); res=old+r
        elif two and op==0xb1:
            ea=s.uc.reg_read(UC_X86_REG_EAX); res=ea-old
            if ea==old: w(r)
            else: s.uc.reg_write(UC_X86_REG_EAX,old)
        elif op==0x87 and not two: w(r); s.uc.reg_write(rg,old)
        elif op==0xff and ext in(0,1): res=old+(1 if ext==0 else -1); w(res)
        elif not two and (op in(0x21,0x09,0x31) or op in(0x81,0x83) and ext in(1,4,6)):
            n=k+s.modlen(b,k); v=r if op<0x80 else sx(b[n],1)&M32 if op==0x83 else int.from_bytes(bytes(b[n:n+4]),'little')
            res={0x21:old&v,0x09:old|v,0x31:old^v}[op if op<0x80 else {4:0x21,1:0x09,6:0x31}[ext]]; w(res)
        elif op in(0x01,0x29): res=old+r if op==1 else old-r; w(res)
        else: raise NotJudged('atomic form')
        s.seen.add(a)
        if res is not None:
            res&=M32; f=s.uc.reg_read(UC_X86_REG_EFLAGS)&~0x8c1; s.uc.reg_write(UC_X86_REG_EFLAGS,f|(0x40 if res==0 else 0)|(0x80 if res>>31 else 0))
    def modlen(s,b,k):
        """the bytes of the modrm, sib and displacement at b[k]"""
        mod,rm=b[k]>>6,b[k]&7; sib=mod!=3 and rm==4
        return 1+sib+(1 if mod==1 else 4 if mod==2 or mod==0 and (rm==5 or sib and b[k+1]&7==5) else 0)
    def ea(s,a):
        b=[s.img.mem[a-s.img.base+k] for k in range(14)]; k=0
        while b[k] in(0xf0,0x66): k+=1
        k+=2 if b[k]==0x0f else 1
        return s.modrm(b,k)
    def modrm(s,b,k):
        R=[UC_X86_REG_EAX,UC_X86_REG_ECX,UC_X86_REG_EDX,UC_X86_REG_EBX,UC_X86_REG_ESP,UC_X86_REG_EBP,UC_X86_REG_ESI,UC_X86_REG_EDI]
        rg=lambda n:s.uc.reg_read(R[n])
        mod,rm=b[k]>>6,b[k]&7; k+=1; e=0
        if mod==3: return None
        if rm==4:
            sib=b[k]; k+=1
            if (sib>>3&7)!=4: e+=rg(sib>>3&7)<<(sib>>6)
            if (sib&7)==5 and mod==0: e+=int.from_bytes(bytes(b[k:k+4]),'little'); k+=4
            else: e+=rg(sib&7)
        elif rm==5 and mod==0: e+=int.from_bytes(bytes(b[k:k+4]),'little'); k+=4
        else: e+=rg(rm)
        if mod==1: e+=sx(b[k],1)
        elif mod==2: e+=int.from_bytes(bytes(b[k:k+4]),'little')
        return e&M32
    def target(s,i,o):
        """where the indirect call / jump at i goes (its r/m32 operand)"""
        a=i[0]; b=[s.img.mem[a-s.img.base+k] for k in range(12)]; k=0; seg=False
        while b[k] in (0x66,0x67,0x2e,0x3e,0x36,0x26,0x64,0x65): k+=1
        if b[k]!=0xff: raise NotJudged('indirect call form')
        R=[UC_X86_REG_EAX,UC_X86_REG_ECX,UC_X86_REG_EDX,UC_X86_REG_EBX,UC_X86_REG_ESP,UC_X86_REG_EBP,UC_X86_REG_ESI,UC_X86_REG_EDI]
        rg=lambda n:s.uc.reg_read(R[n])
        mod,rm=b[k+1]>>6,b[k+1]&7; k+=2
        if mod==3: return rg(rm)
        e=0
        if rm==4:
            sib=b[k]; k+=1
            if (sib>>3&7)!=4: e+=rg(sib>>3&7)<<(sib>>6)
            if (sib&7)==5 and mod==0: e+=int.from_bytes(bytes(b[k:k+4]),'little'); k+=4
            else: e+=rg(sib&7)
        elif rm==5 and mod==0: e+=int.from_bytes(bytes(b[k:k+4]),'little'); k+=4
        else: e+=rg(rm)
        if mod==1: e+=sx(b[k],1)
        elif mod==2: e+=int.from_bytes(bytes(b[k:k+4]),'little')
        return struct.unpack('<I',s.m.rd(e&M32,4))[0]
    def cond(s,mn):
        f=s.uc.reg_read(UC_X86_REG_EFLAGS); C,P,Z,S,O=f&1,f>>2&1,f>>6&1,f>>7&1,f>>11&1
        c=mn[1:]; neg=False
        t={'o':O,'no':not O,'b':C,'ae':not C,'e':Z,'ne':not Z,'be':C or Z,'a':not(C or Z),'s':S,'ns':not S,'p':P,'np':not P,'l':S!=O,'ge':S==O,'le':Z or S!=O,'g':not Z and S==O}
        if c in('ecxz','cxz'): return s.uc.reg_read(UC_X86_REG_ECX)&(M32 if c=='ecxz' else 0xffff)==0
        return bool(t[c])
    def state(s):
        u=s.uc; t=u.reg_read(UC_X86_REG_FPSW)>>11&7
        st=None
        try:
            s.quiet=True; u.mem_write(TR,b'\xdd\x15'+struct.pack('<I',TR+0x100)+b'\x90'); u.emu_start(TR,TR+6); st=struct.unpack('<d',bytes(u.mem_read(TR+0x100,8)))[0]
        except UcError: pass
        return u.reg_read(UC_X86_REG_EAX),u.reg_read(UC_X86_REG_EDX),st,u.reg_read(UC_X86_REG_XMM0),u.reg_read(UC_X86_REG_FP0)[0],-t&7      # (mm0: the mantissa of the x87 register it shares)
XREG={'xmm%d'%k:globals()['UC_X86_REG_XMM%d'%k] for k in range(8)}
def xmm0(seed,r): return ((mix(seed,int(r[3:]),79)%4001)-2000)/16.0
def flow(x,sz): return int.from_bytes(struct.pack('<f' if sz==4 else '<d',x),'little')
def regs0(seed): 
    d={k:mix(seed,n,77)&M32 for n,k in enumerate(REGS)}
    d['ecx']=0x38000000+(mix(seed,78)%0x100000&~3); return d
# ------------------------------------------------------------------------------------------------ comparing
TOL=1e-5           # what is computed in one step here and in two there (a sine, then a float): more is another value
NEAR=collections.Counter()
SLACK=[0.0]        # an absolute error, of a run with a remainder: the emulator's fprem is x - trunc(x/y)*y in doubles, not exact
def apart(d,s,n):
    """a copy between made-up pointers that overlap: `rep movs` and a struct assignment (or memcpy) then differ, and no
    program does it. The run says nothing"""
    if 0<(d-s&M32)<n or 0<(s-d&M32)<n: raise Stop()
def remainder(a):
    """x mod y by the emulator is off by up to x * 2^-50. Where that is no longer small beside y, the remainder is noise (and
    more so divided by y again, a value brought into a range): the run says nothing"""
    x,y=abs(float(a[0])),abs(float(a[1]))
    if not y or x*2.0**-50>TOL*y: raise Stop()
    SLACK[0]=max(SLACK[0],x*2.0**-50)
def near(a,b):
    """two floats a rounding apart, or two NaNs. Never for an integer or a pointer"""
    if a==b or (a!=a and b!=b): return True
    if a!=a or b!=b or math.isinf(a) or math.isinf(b): return False
    if os.environ.get('ILCHECK_NEAR'): NEAR['%s 1e%d'%(sys._getframe(1).f_code.co_name,math.ceil(math.log10(abs(a-b)/max(abs(a),abs(b)))))]+=1
    return abs(a-b)<=max(TOL*max(abs(a),abs(b)),SLACK[0])
def nans(m,n):
    """did both sides store a NaN as a float in one place, with other bits (which of two NaNs an x87 instruction keeps)?"""
    for a,(p,k) in m.fl.items():
        if a!=p or k!=4 or any(p+q not in z.w for q in range(4) for z in(m,n)): continue
        x,y=(int.from_bytes(bytes(z.w[p+q][0] for q in range(4)),'little') for z in(m,n))
        if x!=y and all(v&0x7f800000==0x7f800000 and v&0x7fffff for v in(x,y)): return True
    return False
def quiet(a,b):
    """are these 4 bytes one NaN, on one side quieted (a float copied through the x87 stack: bit 22 set)?"""
    v,w=(int.from_bytes(bytes(z),'little') for z in(a,b))
    return v|1<<22==w|1<<22 and v&0x7f800000==0x7f800000 and v&0x7fffff!=0
def close(a,b,inexact):
    """may two floats compare the other way for a rounding? Not when they are equal, or apart"""
    return a!=b and near(a,b) or a==b and inexact
def seg(A,B,mem,at):
    """two segments' stores: the code's A, the IL's B. Every byte is the same; only a float the code stored as one (an x87
    or SSE store, or a mov of what one had stored) may be off by a rounding (near)"""
    k=set(A)|set(B); bad=[a for a in k if A.get(a)!=B.get(a)]
    for a in sorted(bad):
        if a in A and a in B and a in A.fl:
            p,n=A.fl[a]
            if n in(4,8):
                x=[A.get(p+q) for q in range(n)]; y=[B.get(p+q) for q in range(n)]
                if None not in x and None not in y:
                    u,v=(struct.unpack('<f' if n==4 else '<d',bytes(z))[0] for z in (x,y))
                    if near(u,v): continue
        raise Wrong('store','at %x: %s'%(a,'the IL stores and the code does not' if a not in A else 'the code stores and the IL does not' if a not in B else 'another value'))
def compare(ea,ei,mem,done):
    for k,(a,b) in enumerate(zip(ea,ei)):
        if a[0]!=b[0] : raise Wrong('flow','the code reaches a %s, the IL a %s'%(a[0],b[0]))
        if a[0]=='br':
            if a[1]!=b[1]: raise Wrong('flow','branches at %x and %x'%(a[1],b[1]))
            if a[2]!=b[2]:
                if b[3]: FP.append(a[1]); continue
                raise Wrong('branch','the condition at %x'%a[1])
        elif a[0]=='sw':
            if a[1]!=b[1]: raise Wrong('flow','switch')
            if a[2] is not None and b[2] is not None and a[2]!=b[2] and a[2] in SWT.get(a[1],()): raise Wrong('branch','the case taken at %x'%a[1])
        elif a[0]=='sys':
            if a[1]!=b[1]: raise Wrong('flow','system instructions at %x and %x'%(a[1],b[1]))
            seg(a[3],b[3],mem,a[1])
            if a[2]!=b[2]: raise Wrong('argument','the inputs of %s at %x'%(a[2][0],a[1]))
        elif a[0]=='call':
            if a[1]!=b[1]: raise Wrong('flow','calls at %x and %x'%(a[1],b[1]))
            if a[2]!=b[2]: raise Wrong('call','another target at %x'%a[1])
            seg(a[4],b[4],mem,a[1])
            st=list(a[5]); this,rg=a[3]
            for j,(y,w,by) in enumerate(b[3]):
                if j==0 and this is not None:
                    if (w&M32)!=this: raise Wrong('argument','this of the call at %x'%a[1])
                    continue
                if y=='obj':
                    q=4*(len(a[5])-len(st)); st=st[(by[0]+3)//4:]
                    if a[7].pop(q,(0,0))[:2]!=(by[1],w): raise Wrong('argument','the by-value object copied for the call at %x'%a[1])
                    continue
                if y=='mem':
                    by,kn=by; n=(len(by)+3)//4; ck=a[6][4*(len(a[5])-len(st)):]; x=b''.join(struct.pack('<I',q) for q in st[:n])[:len(by)]; st=st[n:]
                    of=[q for q in range(min(len(x),len(by),len(kn),len(ck))) if x[q]!=by[q] and kn[q] and ck[q]]
                    if of and all(quiet(x[q&~3:(q&~3)+4],by[q&~3:(q&~3)+4]) for q in of): raise NotJudged('the bits of a NaN read as a number')
                    if of: raise Wrong('argument','by-value struct at %x'%a[1])
                    continue
                kind,sz,_=TY.get(y,('i',4,0))
                if j<len(rg) and rg[j]=='-': continue                       # (a __fastcall's register that the callee does not read)
                if j<len(rg) and isinstance(rg[j],bytes):                   # a float in an xmm register
                    if not isinstance(w,float) or not near(struct.unpack('<f' if sz==4 else '<d',rg[j][:sz])[0],f32(w) if sz==4 else w): raise Wrong('argument','the float in a register, argument %d of the call at %x'%(j,a[1]))
                    continue
                if j<len(rg) and rg[j] is not None: st.insert(0,rg[j])      # its value is the register's
                if kind=='f':
                    if sz==8: x=struct.unpack('<d',struct.pack('<II',*st[:2]))[0]; st=st[2:]
                    else: x=struct.unpack('<f',struct.pack('<I',st[0]))[0]; st=st[1:]
                    w=f32(float(w)) if sz==4 else float(w)
                    if not near(x,w): raise Wrong('argument','float argument %d of the call at %x: %r, the IL\'s %r'%(j,a[1],x,w))
                    continue
                fk=a[8][len(a[5])-len(st)] if len(a[5])>=len(st)>0 else False
                n=max(sz,4)//4; x=int.from_bytes(b''.join(struct.pack('<I',q) for q in st[:n]),'little'); st=st[n:]
                if isinstance(w,float): w=struct.unpack('<I',struct.pack('<f',f32(w)))[0]
                mask=(1<<8*min(sz,by or 4) if sz<=4 else 1<<64)-1
                if x&mask!=w&mask:
                    u,v=(struct.unpack('<f',struct.pack('<I',z&M32))[0] for z in(x,w))
                    if fk and near(u,v): continue             # (the code stored it as a float)
                    raise Wrong('argument','argument %d of the call at %x: %x, the IL\'s %x'%(j,a[1],x&mask,w&mask))
            if a[7]: raise Wrong('call','the IL has no call at %x (to %x)'%next((z[2],z[0]) for z in a[7].values()))
        elif a[0]=='eh':
            if a[1]!=b[1]: raise Wrong('flow','the exception goes to the handler at %x, in the IL to %x'%(a[1],b[1]))
            seg(a[2],b[2],mem,0)
        elif a[0]=='exit': seg(a[1],b[1],mem,0)
        elif a[0]=='ret':
            seg(a[1],b[1],mem,0)
            if a[2][5] and not(b[2] and TY[b[2][1]][0]=='f'): raise Wrong('return','the code leaves a float in st0, the IL returns none')
            if b[2]:
                w,ty=b[2]; x0=ty[:4]=='xmm:'; kind,sz,_=TY[ty[4*x0:]]
                if x0:                                                      # a static function's float, in xmm0
                    if not near(struct.unpack('<f' if sz==4 else '<d',a[2][3].to_bytes(16,'little')[:sz])[0],f32(float(w)) if sz==4 else float(w)): raise Wrong('return','the float returned in xmm0')
                    continue
                if kind=='v':
                    if a[2][3 if sz==16 else 4].to_bytes(16,'little')[:sz]!=w: raise Wrong('return','the returned vector')
                    continue
                if kind=='f':
                    if a[2][2] is None or not near(a[2][2],float(w)): raise Wrong('return','the returned float: %r, the IL\'s %r'%(a[2][2],float(w)))
                else:
                    x=a[2][0]|(a[2][1]<<32); m=(1<<8*sz)-1
                    if (x&m)!=(w&m): raise Wrong('return','the returned value: %x, the IL\'s %x'%(x&m,w&m))
    if done and len(ea)!=len(ei): raise Wrong('flow','one side goes on')
FP=[]; SWT={}; HELP=collections.Counter()
HELPLO=0x11e0000 if 'SporeApp' in IMG else 1<<32       # Spore's runtime library lies above this; elsewhere only the export's `helpers`
SEEDS=int(os.environ.get('ILCHECK_SEEDS','24'))            # more: until all code ran, or so many runs
def entry_esp(o,img):
    """The esp to enter with. An `and esp, -16` takes 0 to 12 bytes, by where the caller's stack is; the IL's frame has it
    taking none. Entering where that is so puts both frames at the same addresses (what a local holds before it is set
    depends on them)."""
    d=0
    for i in o['ins'][:12]:
        b=img.mem[i[0]-img.base:i[0]-img.base+6]
        if 0x50<=b[0]<=0x57: d+=4
        elif b[:2]==b'\x83\xec': d+=b[2]-(b[2]>>7<<8)
        elif b[:2]==b'\x81\xec': d+=int.from_bytes(b[2:6],'little')
        elif b[:2]==b'\x83\xe4': return 0x7E080000+d%16
        elif i[2]=='call' or i[2][0]=='j': break
    return 0x7E080004
def check(o,asm,seeds=SEEDS):
    global ESP0
    ESP0=entry_esp(o,asm.img)
    il=IL(o); il.argty={}
    for x in il.L:
        if x['op']=='OPARG':
            y=x['s'][0].rsplit(':',1)[1]; z=x['d'][0].rsplit(':',1)[1]
            il.argty[x['d'][0].split(':')[0]]=y if TY.get(y,('i',4))[0]=='f' else z
    o['pop']=0; res=dict(va=o['va'],size=o['size'],nins=len(o['ins']),nil=len(il.L)); seen=set(); hit=set(); nj=collections.Counter(); ok=0; cov={}
    SWT.clear(); SWT.update(il.swc)
    o['pop']=o.get('retpop',0); wrong=None; nfp=0; dry=0; wild=0
    ehx=il.eh and (hasattr(il.eh,'seh') or il.eh.tries)
    fcmp=any(x['op']=='OPCMP' and any(TY.get(y.rsplit(':',1)[1],'i')[0]=='f' for y in x['s'] if ':' in y) for x in il.L); done=False
    for seed in itertools.chain(range(1,(4 if ehx else 1)*seeds+1),range(TAME,TAME+8),range(EVEN,EVEN+8)):
        if done and seed<TAME or TAME<=seed<EVEN and (wild<ok or not ok) or seed>=EVEN and not fcmp: continue
        rng=random.Random(seed*7919); tab={}
        natural=seed<=3 and not il.sw; 
        def mk():
            cnt=collections.Counter(); r=random.Random(seed)
            def plan(a,ch):
                cnt[a]+=1
                if natural and len(ch)==2: return None
                ch=list(ch)
                un=[c for c in ch if (a,c) not in cov]
                h=mix(seed,a,cnt[a])
                if un: return un[h%len(un)]
                if cnt[a]>12 and len(ch)==2 and (a,'out') in cov: return None
                return ch[h%len(ch)]
            return plan
        used=set()
        def wrap(p,rec):
            def q(a,ch):
                f=p(a,ch)
                if rec and f is not None: used.add((a,f))
                return f
            return q
        m1=Mem(asm.img,seed); m2=Mem(asm.img,seed); ea=ei=r=None; da=di=False; SLACK[0]=0.0; FP.clear()
        try:
            try: asm.run(o,il,seed,wrap(mk(),True),m1); da=True
            except Stop: asm.unbuilt(o,il)
            ea=asm.ev
            m2.left=m1.left
            r=Run(il,seed,mk(),m2); r.throws=o.get('throws',()); r.noret=o.get('noret',()); r.regs0=regs0(seed); m2.w.update({ESP0+k:(x,0) for k,x in enumerate(struct.pack('<I',RET))})
            err=None
            try: r.go(); di=True
            except Stop: pass
            except Wrong as e:
                err=e
            compare(ea,r.ev,m2,da and di)
            if asm.lost: raise Wrong('argument','%d of the %d bytes the code takes off the stack at %x were no call\'s argument in the IL'%(4*asm.lost[2],asm.lost[1],asm.lost[0]))
            if err and (len(r.ev)<len(ea) or da): raise err
            hit|=r.hit; seen|=asm.seen; ok+=1; nfp+=len(FP); wild+=m1.wild or m2.wild
        except Wrong as e:
            low=ESP0-max(il.locals,default=0)                     # (below it: only what the code pushes)
            if r and any(a in m1.w and (a<low or not natural) for a in r.stray):
                # a branch the plan forced took a loop off the end of a local array, into a variable the IL has in a temporary
                nj['a local array read outside its bounds']+=1; continue
            if (m1.wild or m2.wild) and nans(m1,m2): nj['the bits of a NaN read as a number']+=1; continue
            if not natural and e.msg.startswith('the case taken at ') and int(e.msg[18:],16) in asm.unchk:      # (a forced range check)
                nj['a switch past its table']+=1; continue
            wrong=(e.kind,e.msg+(' (wild)' if m1.wild or m2.wild else ''),seed); break
        except NotJudged as e: nj[re.sub(r'[0-9a-f]{6,8}','X',str(e))]+=1
        except (RecursionError,struct.error,OverflowError,KeyError,TypeError,ValueError,ZeroDivisionError,UcError) as e:
            import traceback
            tb=traceback.extract_tb(e.__traceback__)[-1]; nj['checker: %s line %d %s'%(type(e).__name__,tb.lineno,str(e)[:40])]+=1
        n0=len(cov); cov.update({u:1 for u in used}); dry=dry+1 if len(cov)==n0 else 0
        if dry>=(20 if ehx else 7) and seed>=16 and (SEEDS==24 or len(seen)>=len(o['ins'])) and wild<ok: done=True
    res.update(runs=ok,wild=wild,ins_run=len(seen),il_run=len(hit),hits=sorted(hit),fpbr=nfp)
    if nj: res['nj']=dict(nj)
    if NEAR: res['near']=dict(NEAR); NEAR.clear()
    if wrong: res.update(verdict='wrong',kind=wrong[0],msg=wrong[1],seed=wrong[2])
    elif ok and ok>=sum(nj.values()): res['verdict']='agrees' if wild<ok else 'agrees, wild only'
    elif ok: res['verdict']='agrees in part'
    else: res['verdict']='not judged'
    return res
_IMG=None
def check2(o,n=[0],A=[None]):
    """check; anything but `agrees` once more in a new emulator (a run can leave an old one broken)"""
    global _IMG
    if _IMG is None: _IMG=Img()
    n[0]+=1
    if A[0] is None or n[0]%300==0: A[0]=Asm(_IMG)
    try: r=check(o,A[0])
    except Exception: r=None
    if r and r['verdict']=='agrees': return r
    A[0]=Asm(_IMG); r=check(o,A[0]); A[0]=None
    return r
_A=None
def work(l):
    global _A
    o=json.loads(l)
    if 'il' not in o: return dict(va=o['va'],size=o['size'],nins=o['nins'],verdict='refused' if 'refused' in o else 'error',msg=o.get('refused') or o.get('error'),unsup=o.get('unsup_at'),status=o['status'])
    try: r=check2(o)
    except Exception as e:
        import traceback
        r=dict(va=o['va'],size=o['size'],nins=o['nins'],verdict='not judged',nj={'crash '+traceback.format_exc()[-260:]:1})
    r['status']=o['status']
    if not os.environ.get('ILCHECK_HITS'): r.pop('hits',None)      # (the IL lines the judged runs executed: liftmut.py)
    r['c2']=o['c2']; r['od']=o['od']; return r
if __name__=='__main__':
    from concurrent.futures import ProcessPoolExecutor
    ls=open(sys.argv[1]).read().splitlines(); J=int(sys.argv[3]) if len(sys.argv)>3 else 3
    c=collections.Counter()
    with open(sys.argv[2],'w') as f, ProcessPoolExecutor(J) as ex:
        for r in ex.map(work,ls,chunksize=4): f.write(json.dumps(r)+'\n'); f.flush(); c[r['verdict']]+=1
    print(c)
    n=sum(r.get('fpbr') or 0 for r in map(json.loads,open(sys.argv[2])))
    if n: print('%d float branches went the other way on operands a rounding apart: not judged'%n)
