"""check.py DIR ARCH-OPT.. (run.py calls it, C2_BUILD set): neartriage's verdict on base.obj vs each mutation .obj against an oracle that shares no code with it."""
import collections, glob, json, os, re, struct, sys
import capstone
CC={'jl':'jge','jg':'jle','jb':'jae','ja':'jbe','je':'jne','js':'jns','jp':'jnp'}; 
def load(path):
    b=open(path,'rb').read(); mach,ns,_,so,nsym,oh,_=struct.unpack_from('<HHIIIHH',b,0); x64=mach==0x8664
    st=so+18*nsym; secs=[]
    for i in range(ns):
        o=20+oh+40*i; _,_,sz,ptr,rp,_,nr,_,ch=struct.unpack_from('<IIIIIIHHI',b,o+8); secs.append((b[ptr:ptr+sz],[struct.unpack_from('<IIH',b,rp+10*k) for k in range(nr)]))
    syms={}; i=0
    while i<nsym:
        o=so+18*i; n=b[o:o+8]; v,sec,ty,cl,na=struct.unpack_from('<IhHBB',b,o+8)
        if n[:4]==b'\0\0\0\0': q=st+struct.unpack('<I',n[4:])[0]; n=b[q:b.index(b'\0',q)]
        syms[i]=(n.rstrip(b'\0').decode(),v,sec-1,ty,cl); i+=1+na
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64 if x64 else capstone.CS_MODE_32); md.detail=True; out={}
    for n,v,s,ty,cl in syms.values():
        if not(ty==0x20 and s>=0 and re.match(r'_?f\d{4}$',n)): continue
        d,rl=secs[s]; rel={a:(syms[k],t) for a,k,t in rl}; end=len(d); ins=[]
        for I in md.disasm(d[:end],0):
            if I.address>=end: break
            ro=[a for a in range(I.address+1,I.address+I.size) if a in rel]; ops=[]
            if I.disp_offset and I.address+I.disp_offset in rel:       # the first jump table an instruction reads ends the code
                y=rel[I.address+I.disp_offset][0]
                if y[2]==s: end=min(end,y[1]+struct.unpack_from('<I',d,I.address+I.disp_offset)[0])
            for q in I.operands:
                if q.type==1: ops.append(('r',I.reg_name(q.reg)))
                elif q.type==2:
                    ops.append(('T',I.operands[0].imm) if I.mnemonic[0]=='j' and not ro else ('i','R') if ro and I.mnemonic in('call','jmp','push','mov','cmp') and I.imm_offset and I.address+I.imm_offset in ro else ('i',q.imm))
                else:
                    m=q.mem; dr=I.disp_offset and I.address+I.disp_offset in ro
                    ops.append(('m',I.reg_name(m.base) if m.base else None,I.reg_name(m.index) if m.index else None,m.scale,'R' if dr else m.disp,q.size))
            sym=[rel[a][0][0] for a in ro]
            ins.append((I.mnemonic,ops,I.address,sym))
        while ins and ins[-1][0] in('int3','nop'): ins.pop()
        at={x[2]:j for j,x in enumerate(ins)}
        out[n.lstrip('_')]=[(m,[('T',at.get(o[1],'?')) if o[0]=='T' else o for o in ops],sym) for m,ops,_,sym in ins]
    return out
PAD=lambda x:x[0]=='nop' or (x[0]=='lea' and x[1][0][1]==x[1][1][1] and x[1][1][2] is None and x[1][1][4]==0) or (x[0]=='mov' and x[1][0]==x[1][1])
def strip(L):
    keep=[j for j,x in enumerate(L) if not PAD(x)]; new={}; k=0
    for j in range(len(L)+1):
        new[j]=k; k+=j<len(L) and not PAD(L[j])
    return [(L[j][0],[('T',new.get(o[1],o[1])) if o[0]=='T' else o for o in L[j][1]],L[j][2]) for j in keep]
def blocks(L):
    lead={0}|{o[1] for x in L for o in x[1] if o[0]=='T'}|{j+1 for j,x in enumerate(L) if x[0][0]=='j' or x[0]=='ret'}
    out=[]
    for j,x in enumerate(L):
        if j in lead: out.append([])
        out[-1].append(repr((x[0],[('T',) if o[0]=='T' else o for o in x[1]])))
    return out
def fam(r):
    r=r.rstrip('dwb') if re.match(r'r\d',r) else r
    return {'l':r[0]+'x','h':r[0]+'x'}.get(r[1],r) if len(r)==2 and r[0] in 'abcd' else re.sub('^[er]','',r).replace('il','i').replace('pl','p') if r[0]!='x' and not re.match(r'r\d',r) else r
def wid(r): return 'x' if r[:3]=='xmm' else 8 if re.fullmatch(r'[abcd][lh]|[sd]il|[sb]pl|r\d+b',r) else 16 if re.fullmatch(r'[abcd]x|[sd]i|[sb]p|r\d+w',r) else 64 if r[0]=='r' and not re.fullmatch(r'r\d+d',r) else 32
def isbr(m): return m[0]=='j' or m[:3]=='set' or m[:4]=='cmov'
def oracle(A,B):
    """(what holds, classes that may be the verdict or None when this oracle cannot tell)."""
    t=lambda L:[(m,o) for m,o,_ in L]
    if t(A)==t(B): return 'same text',{'match'}
    a,b=strip(A),strip(B)
    if t(a)==t(b): return 'only pads differ',{'pad','match'}
    f=lambda L:collections.Counter('reg' if x[1][0][0]=='r' else 'mem' if x[1][0][0]=='m' else 'dir' for x in L if x[0]=='call')
    if f(a)!=f(b): return 'call census differs',{'calls','structure','tail-merge'}      # (a copied tail may hold the call)
    if [x[0] for x in a]==[x[0] for x in b]:
        kinds=set(); ebp=all(any(x[0]=='mov' and x[1]==[('r','ebp'),('r','esp')] for x in L) for L in(a,b)); FR=('esp','rsp')+(('ebp',) if ebp else ())
        for x,y in zip(a,b):
            for o,q in zip(x[1],y[1]):
                if o==q: continue
                if o[0]!=q[0]: kinds.add('form'); continue
                if o[0]=='r': kinds.add('reg' if wid(o[1])==wid(q[1]) else 'value')
                elif o[0]=='T': kinds.add('target')
                elif o[0]=='i': kinds.add('value')
                else:
                    fr=o[1] in FR and q[1] in FR
                    if o[1:3]!=q[1:3]: kinds.add('reg' if (o[1] is None)==(q[1] is None) and (o[2] is None)==(q[2] is None) else 'form')
                    if o[3]!=q[3]: kinds.add('value')
                    if o[5]!=q[5]: kinds.add('value')
                    if o[4]!=q[4]: kinds.add('disp-frame' if fr else 'value')
        if kinds=={'value','reg'}: return 'position by position, constants, widths and registers',{'values','operand-order'}
        fr=lambda L:[x[1][1] for x in L if x[0]=='sub' and x[1][0]in(('r','esp'),('r','rsp'))]
        if kinds=={'reg'}:
            m=collections.defaultdict(set)
            for x,y in zip(a,b):
                for o,q in zip(x[1],y[1]):
                    for r1,r2 in zip(o[1:3] if o[0]=='m' else (o[1],) if o[0]=='r' else (),q[1:3] if q[0]=='m' else (q[1],) if q[0]=='r' else ()):
                        if r1: m[fam(r1)].add(fam(r2))
            if all(len(v)==1 for v in m.values()): return 'one register renaming explains it all',{'registers'}
            moved=any(x!=y and x in v for u,v in zip(blocks(a),blocks(b)) for x,y in zip(u,v))
            return 'position by position, registers only',{'registers','operand-order'}|({'issue-order'} if moved else set())
        if kinds=={'disp-frame'}: return 'position by position, frame offsets only',{'slots'}
        if kinds=={'value'} and fr(a)==fr(b): return 'position by position, constants or offsets only',{'values'}
        if kinds=={'target'}: return 'only jump targets differ',{'block-order'}
    import cond; g=cond.sig(a,b)
    if g:
        w=' + '.join(sorted({'%s %s%s'%(k,r,' (cmp reversed)' if v else '') for k,r,v in g}))
        if all(r=='mirrored' and v for k,r,v in g): return 'only conditions differ: compare reversed',{'operand-order'}
        if all(r in('edge','sign','other','negated','sign+negated','edge+negated') and not v for k,r,v in g): return 'only conditions differ: another meaning',{'values'}
    ba,bb=blocks(a),blocks(b)
    if len(ba)==len(bb) and [sorted(x) for x in ba]==[sorted(x) for x in bb]: return 'every block the same instructions, other order',{'issue-order'}
    if [len(x) for x in ba]==[len(x) for x in bb] and [x[0] for x in a if x[0][0]=='j']==[x[0] for x in b if x[0][0]=='j'] and sum(ba,[])!=sum(bb,[]) and sorted(sum(ba,[]))==sorted(sum(bb,[])): return 'same instructions, some in another block',{'motion','issue-order','block-order'}
    ma,mb=(collections.Counter(x[0] for x in L if not isbr(x[0])) for L in(a,b))
    d=(ma-mb)+(mb-ma)
    if d and set(d)<={'push','pop'}: return 'push / pop count differs only',{'saved-set','count','structure','tail-merge'}
    if d: return 'other instructions on one side',{'count','structure','tail-merge','saved-set','x87-fxch'}
    return 'same mnemonics, mixed',None
if __name__=='__main__':
    d=sys.argv[1]; arch=os.environ['C2_BUILD']; sys.path.insert(0,'tools'); import neartriage as N
    rows=[]
    for cfg in sys.argv[2:]:
        base=load('%s/%s/base.obj'%(d,cfg))
        for ob in sorted(glob.glob('%s/%s/*.obj'%(d,cfg))):
            m=os.path.basename(ob)[:-4]; M=load(ob) if m!='base' else base; 
            for fn in sorted(M):
                sym=fn if arch=='17.00' else '_'+fn; r=dict(cfg=cfg,m=m,f=fn)
                try:
                    o=N.read_obj(d+'/'+cfg+'/base.obj',sym)[0]; p=N.read_obj(ob,sym)[0]; u=N.triage(o,p); v=N.triage(p,o)
                    r.update(cls=u['class'],sub=u.get('sub'),rev=v['class'],rsub=v.get('sub'),n=u.get('n'))
                except Exception as e: r.update(cls='CRASH',err='%s: %s'%(type(e).__name__,e),rev='CRASH')
                r['why'],ok=oracle(base[fn],M[fn]); r['ok']=None if ok is None else r['cls'] in ok; r['syms']=sum(x[2]!=y[2] for x,y in zip(base[fn],M[fn])) if len(base[fn])==len(M[fn]) else -1
                rows.append(r)
    json.dump(rows,open('%s/rows-%s.json'%(d,arch),'w'))
