#!/usr/bin/env python3
"""ilexport.py VAS.txt OUT.jsonl [JOBS]: each function lifted to IL, with the facts ilcheck.py needs (nothing compiled).
CORPUS=corpus file (default work/corpus/spore_hand.jsonl). A function that does not lift is listed with the reason."""
import sys,os,json,re
os.environ['MSVC_REMOTE']='0'; sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
import calleefacts
from concurrent.futures import ProcessPoolExecutor
CORPUS=os.environ.get('CORPUS','work/corpus/spore_hand.jsonl')
def own_sweep(img):
    """What the image's callers say of each function (callees.py, callers.py), without their files in work/corpus: for a
    temporary image (the tests'; EXPORT_TEMP=1)."""
    import callees,callers
    img._callers={k:dict(s) for k,s in callers.sweep(img).items()}
    img._callees={k:(s.fresh,s.used,s.stale,dict(s.clean)) for k,s in callees.sweep(img).items()}
def init(build):
    global cm,w8_emit,lift2il,xmmregs,c,img,rows,X
    os.environ['C2_BUILD']=build
    import corpus as cm, w8_emit, lift2il, xmmregs
    from capstone import x86 as X
    c=cm.Corpus(CORPUS); img=w8_emit.Image(c.head['image']); rows={r['va']:r for r in c.rows}
    if os.environ.get('EXPORT_TEMP')=='1': own_sweep(img)
    import ehtables; ehtables.attach(img,[(int(r['va'],16),r['size']) for r in c.rows])
def callee(t):
    """[bytes its ret pops or None, it may write ecx, edx, eax, the stack arguments it reads (0 = the first), the
    registers it reads before it writes them, does it leave a value in st0 (None: not known)]: calleefacts.py, which
    follows the calls it makes"""
    f=calleefacts.facts(img,t,lambda a:(rows.get('%08x'%a) or {}).get('size'))
    return [f['pop'],'ecx' in f['mod'],'edx' in f['mod'],'eax' in f['mod'],sorted(f['words']),sorted(f['regs']),f['fp']]
def one(v):
    r=rows[v]; va=int(v,16); m=cm.unpack(r['mask']); w8_emit.MASKS={va:m}; o=dict(va=v,size=r['size'],status=r['status'],c2=r['c2'],od='/Od' in r['flags'].split())
    ins=img.insns(va,r['size']); o['nins']=len(ins)
    try:
        if o['od']:
            import il2c_od  # noqa: the /Od switches it sets
        lf,il=lift2il.run_checked(img,va,r['size'],m,od=o['od'])
    except lift2il.Unsupported as e:
        o['refused']=str(e)
        if hasattr(e,'parent'): o['part']='%08x'%e.parent; return o
    except Exception as e: o['error']=repr(e)[:160]
    if 'refused' in o or 'error' in o:
        try:
            lf=lift2il.Lifter(img,va,r['size'],m,partial=True); lf.od_ret,lf.strict=o['od'],0; il=lf.run()
            o['unsup_at']=[l.split()[1] for l in il if 'UNSUP' in l]
        except Exception as e: o['partial_error']=repr(e)[:100]
        return o
    o['il']=il; o['flow_bad']=[str(x)[:100] for x in lf.flow_bad][:3]
    L=[]; parts=getattr(lf,'parts',[]); code=list(getattr(lf,'asis',lf.ins)); own={i.address for i in code}; end=max(va+r['size'],lf.va+lf.size)
    if parts:                                              # (the handlers' and funclets' own instructions, as they are)
        o['size']=end-va
        for q in parts:
            for i in q.asis:
                if i.address not in own: own.add(i.address); code.append(i)
            for a,x in q.call_regs.items(): lf.call_regs.setdefault(a,x)
            for a,x in getattr(q,'entry_web_regs',{}).items(): pass
        code.sort(key=lambda i:i.address)
        import ehtables; o['ehsize']={t:ehtables.type_size(img,t) for t in {l.split(' type=')[1].split()[0] for l in il if ' OPEHCATCH ' in l}-{'...'}}
    o['size']=max(o['size'],end-va)
    lf.code=code
    for i in (getattr(lf,'cookie',{}).get(i.address,i) for i in code):
        t=i.operands[0].imm&0xffffffff if i.operands and i.operands[0].type==X.X86_OP_IMM and i.mnemonic[0] in 'jc' and i.mnemonic[:3]!='cmp' else None
        e=[i.address,i.size,i.mnemonic,t]
        if t is not None and (i.mnemonic=='call' or not(va<=t<va+r['size'])): e.append(callee(t))
        L.append(e)
    o['regargs']={str(a):x for a,x in lf.call_regs.items() if any(x)}
    if getattr(lf,'inner',None): o['inner']=lf.inner        # (calls of a __finally block of its own: the IL goes there)
    x_=getattr(lf,'extent',None)
    if x_ is not None and x_.tab and x_.tab['kind']=='seh': o['scopes']=x_.tab['table']
    if o.get('scopes'): o['leaves']=[int(l.split()[1],16) for l in il if ' OPEHLEAVE ' in l]
    o['ins']=L; o['helpers']=helpers(lf,il)
    o['throws']=[i.address for i in lf.code if i.mnemonic=='call' and i.operands[0].type==2 and lf.throws(i.operands[0].imm&0xffffffff)]
    import ehtables
    end_={q.ins[k].address for q in [lf]+parts for k in q.flow_end if q.ins[k].mnemonic=='call'} if getattr(lf,'eh',None) else set()
    o['noret']=sorted({i.address for i in code if (i.address in end_ or i.mnemonic=='call' and i.operands[0].type==2 and ehtables.no_return(img,i.operands[0].imm&0xffffffff))}|{int(l.split()[1],16) for l in il if ' OPCALL ' in l and ' noreturn=1' in l}-set(o['throws']))
    # (`jmp terminate` with the frame still standing: it does not come back either)
    o['noret']=sorted({*o['noret'],*(i.address for q in [lf]+parts for k,i in enumerate(q.ins) if i.mnemonic=='jmp' and i.operands[0].type==2 and not va<=i.operands[0].imm&0xffffffff<end
                       and type((q.at.get(k) or (0,))[0]) is int and (q.at.get(k) or (0,))[0]<0 and i.address in {x.address for x in code})} if not o['od'] else o['noret'])
    if code and code[-1].mnemonic=='call' and code[-1].address not in o['throws']: o['noret']=sorted({code[-1].address,*o['noret']})   # (nothing behind it to come back to)
    o['entry_regs']=getattr(lf,'entry_web_regs',{})
    if getattr(lf,'xmm_ret',False): o['xret']=1
    x=xmmregs.takes(img,va) if lf.xmm_on() and not o['od'] else {}
    if x: o['entry_xmm']=x                                # the floats it is given in xmm registers: their bytes
    o['sys']=system(lf,il)
    return o
def system(lf,il):
    """The instructions the emulator cannot judge (sysins.py), as [address, size, description]: ilcheck gives both sides
    the same made-up results and compares what goes in. An int3 (filler after a call, or __debugbreak) and an fs: access
    (the EH frame's, a thread variable's) only where the IL has one: the others are not the function's own code."""
    import sysins
    own={l.split()[1] for l in il if '__lift_' in l}; out=[]
    for i in lf.code:
        d=sysins.decode(i,i.reg_name)
        if d is None: continue
        if (d['name']=='debugbreak' or 'fs' in d['name'][:7] and d['name'][:4] in('read','writ')) and '%x'%i.address not in own: continue
        if d['name']=='cpuid': d['leaf']=not calleefacts.only_for(lf.ins,i,'ecx',img.md.reg_name)
        out.append([i.address,i.size,d])
    return out
def helpers(lf,il):
    """The calls the lifter leaves out of the IL on purpose: the stack probe (_alloca's too), _ftol, and what 64-bit
    operators call (_allshl, _alldiv, _aulldvrm: the IL has the operator at the call). ilcheck runs them as they are."""
    h=[lf.ins[lf.chkstk[0]].address] if getattr(lf,'chkstk',None) else []
    h+=[a for a,i in getattr(lf,'cookie',{}).items() if i.mnemonic=='call']                       # (/GS's check)
    h+=[i.address for k,i in enumerate(lf.ins) if i.mnemonic=='call' and lf.alloca_align(k)]
    if hasattr(lf,'asis'):                                 # (the runtime's prologs and epilogs, written out by the lift)
        import ehtables as T
        h+=[i.address for i in lf.asis if i.mnemonic=='call' and i.operands[0].type==X.X86_OP_IMM and any(
            g(lf.img,i.operands[0].imm&0xffffffff) for g in (T.runtime_prolog,T.runtime_epilog))]
    ops=[l.split(None,3) for l in il if l[:2]=='I ']; calls={x[1] for x in ops if x[2]=='OPCALL'}
    wide={x[1] for x in ops if x[2] not in('OPCALL','OPARG','OPASSIGN') and re.search(r'\| \S+:[12]008 <-',x[3])}-calls
    h+=[i.address for i in lf.code if i.mnemonic=='call' and '%x'%i.address in wide]
    return h+[i.address for i in lf.code if i.mnemonic in('call','jmp') and i.operands[0].type==X.X86_OP_IMM and lf.is_ftol(i.operands[0].imm&0xffffffff)]
if __name__=='__main__':
    V=open(sys.argv[1]).read().split(); J=int(sys.argv[3]) if len(sys.argv)>3 else 3
    init('15.00'); b={}
    for v in V:
        if v in rows: b.setdefault('13.10' if str(rows[v]['c2']).startswith('13') else '15.00',[]).append(v)
    with open(sys.argv[2],'w') as f:
        for k,vs in b.items():
            with ProcessPoolExecutor(J,initializer=init,initargs=(k,)) as ex:
                for o in ex.map(one,vs,chunksize=8): f.write(json.dumps(o)+'\n')
