"""paramslots.py: a local that c2 keeps in the stack slot of a parameter whose value lives in a register is a local of its own
in the source (il2c_lift.param_homes has the plain cases, where the value stored never leaves by address)."""
import textre as re


def slots(t, v, refs=True, garb=True):
    """The unit with the parameter slots that hold another value (stored to or filled through their address, and read
    after) under names of their own, or None. An empty structure passed by value beside its call's result (`f(&a4, ..,
    a4)`: the garbage of one slot) becomes two."""
    m=re.search(r"(?m)^[^\n;]*\bFUN_%08x\(([^)]*)\)[^;{]*\n\{\n"%v,t)
    if not m: return None
    lines=t[m.end():].split('\n'); end=next((k for k,l in enumerate(lines) if l=='}'),len(lines)); ind_=lambda l:len(l)-len(l.lstrip(' ')); done=False
    for decl in m.group(1).split(','):
        q=re.match(r"^\s*(int|float) (a\d+)$",decl)
        if not q: continue
        a=q.group(2); use=re.compile(r"\b%s\b"%a); adr=re.compile(r"&\(?%s\b"%a); st=re.compile(r"^\s+(?:\*\([\w ]+\*\)&\(%s\)|%s) = "%(a,a))
        ys=False
        if garb:
            for k in range(end-1):       # (the slot's garbage read for an empty structure passed by value)
                g=re.match(r"^( +t\d+ = \(int\)\(\(int\))\*\(volatile int\*\)&\(%s\)\);$"%a,lines[k])
                if not g: continue
                tk=re.match(r"^ +(t\d+)",lines[k]).group(1)
                if any(adr.search(x) and re.search(r"\b%s\b"%tk,x) for x in lines[k+1:k+3]):
                    lines[k]=g.group(1)+"(y%s));"%a[1:]; ys=True
        body='\n'.join(lines[:end])
        part=re.compile(r"\*\([\w ]+\*\)\(\(char\*\)&%s(?: \+ \d+)?\)"%a)      # (one field of the parameter: its address stays here)
        taken=[k for k in range(end) if adr.search(part.sub('',st.sub('',lines[k])))]
        if not taken: continue
        C=next(k for k in range(end) if st.match(lines[k]) or k in taken)
        isst=bool(st.match(lines[C])); before=[k for k in range(C) if use.search(lines[k])]
        both=False
        if not isst:
            if not refs or not before: continue
            s=adr.sub('',lines[C]); both=bool(use.search(s))
            if both and re.search(r"\(t\d+ = ",lines[C]) and adr.search(lines[C]).start()<min(u.start() for u in use.finditer(lines[C]) if lines[C][:u.start()].rstrip('(')[-1:]!='&'):
                both=seq=True                                 # (`c || (t = f(&a), !(a->x))`: read after the call that fills it)
            else: seq=False
            if seq: both=False
            later=[C] if seq else [k for k in range(C+1,end) if use.search(adr.sub('',lines[k]))]
            prev=re.match(r"^\s+(t\d+) = \(int\)\(\(int\)\(%s\)\);$"%a,lines[C-1]) if C else None
            if both or prev and re.search(r"\b%s\b"%prev.group(1),lines[C]) and len(before)>1:
                if not garb: continue
                # an empty structure passed by value (its slot's garbage) beside the result's address
                if prev and not both: lines[C-1]=use.sub('y'+a[1:],lines[C-1])
                else:
                    z=lines[C]; z=adr.sub('\0',z); z=use.sub('y'+a[1:],z); lines[C]=z.replace('\0','&%s'%a)
                both=True
            elif not later: continue
        d=ind_(lines[C])
        close=next((k for k in range(C+1,end) if lines[k].strip() and ind_(lines[k])<d),end)
        if any(use.search(l) for l in lines[close:end]): continue
        sk=[]
        for k in range(C):
            s=lines[k].strip()
            while s and sk and ind_(lines[k])<=sk[-1][1]: sk.pop()
            if re.match(r"^(do|while|for)\b.*\{$",s): sk.append((k,ind_(lines[k])))
        sk=[x for x in sk if x[1]<d]
        if sk and any(k>sk[0][0] for k in before): continue
        if any(re.search(r"\bgoto \w+;",l) for l in lines[:end]): continue
        if isst and (use.search(lines[C].split(' = ',1)[1])): continue
        x='x'+a[1:]
        for k in range(C,end): lines[k]=use.sub(x,lines[k])
        dl=['    %s %s;'%(q.group(1),x)]+(['    int y%s;'%a[1:]] if both or ys else [])
        lines[0:0]=dl; end+=len(dl); done=True
    return t[:m.end()]+'\n'.join(lines) if done else None


def _early(lf):
    """parameters loaded into a callee-saved register in the entry block that reads them nowhere"""
    out=[]; depth=0; regs={}
    for k,i in enumerate(lf.ins):
        m=i.mnemonic
        if m.startswith('j') or m in('ret','call'): break
        for r in lf.acc[k][0]:
            regs.pop(r,None)
        q=re.match(r'^(esi|edi|ebx|ebp), dword ptr \[esp \+ (0x[0-9a-f]+|\d+)\]$',i.op_str)
        if m=='push': depth+=4
        elif m=='sub' and i.op_str.startswith('esp, '): depth+=int(i.op_str.split(', ')[1],0)
        elif m=='mov' and q:
            o=int(q.group(2),0)-depth
            if o>=4: regs[q.group(1)]='a%d'%o
    return set(regs.values())


def copies(t, lf, v):
    """A parameter loaded at the top, ahead of anything that reads it, is copied into a variable of its own there (a plain
    one is loaded where it is first needed): Spore 00b2ac90."""
    E=_early(lf)
    m=re.search(r"(?m)^[^\n;]*\bFUN_%08x\(([^)]*)\)[^;{]*\n\{\n"%v,t)
    if not E or not m: return None
    body=t[m.end():]; n=0
    for a in sorted(E):
        if not re.search(r'\bint %s\b'%a,m.group(1)) or re.search(r'&\(?%s\b'%a,body) or not re.search(r'\b%s\b'%a,body): continue
        if re.search(r'(?m)^    t\d+ = \(int\)\(\(int\)\(%s\)\);$'%a,body): continue
        dl=list(re.finditer(r'(?m)^    [\w ]+\*? \w+(?:\[\d+\])?;\n',body)); pos=0
        for d in dl:
            if d.start()==pos: pos=d.end()
        body='    int p%s;\n'%a+body[:pos]+'    p%s = %s;\n'%(a,a)+re.sub(r'\b%s\b'%a,'p'+a,body[pos:]); n+=1
    return t[:m.end()]+body if n else None


def arm_copy(t, v):
    """a parameter stepped in an arm that returns, read again outside it: the arm's own copy"""
    m=re.search(r"(?m)^[^\n;]*\bFUN_%08x\(([^)]*)\)[^;{]*\n\{\n"%v,t)
    if not m: return None
    ls=t[m.end():].split('\n'); end=next((k for k,l in enumerate(ls) if l=='}'),len(ls)); ch=False
    for a in re.findall(r'\bint (a\d+)\b',m.group(1)):
        st=[k for k in range(end) if re.match(r'^ +%s = \(int\)\(%s [-+] \(int\)\(?-?\d+\)?\);$'%(a,a),ls[k])]
        if not st or any(re.search(r'&\(?%s\b'%a,l) for l in ls[:end]): continue
        # top-level arm
        o=next((k for k in range(st[0],-1,-1) if re.match(r'^    \S.*\{$',ls[k])),None)
        if o is None or not ls[o].startswith('    if ('): continue
        c=next((k for k in range(o+1,end) if re.match(r'^    \}',ls[k])),None)
        if c is None or ls[c]!='    }' or not ls[c-1].strip().startswith('return') or max(st)>c: continue
        out=[k for k in range(end) if re.search(r'\b%s\b'%a,ls[k]) and not o<k<c]
        if not out or any(re.match(r'^ +%s = '%a,ls[k]) for k in out) : continue
        f=next(k for k in range(o+1,c) if re.search(r'\b%s\b'%a,ls[k]))
        if not ls[f].startswith('        ') or ls[f][8]==' ': continue
        for k in range(f,c): ls[k]=re.sub(r'\b%s\b'%a,'p'+a,ls[k])
        ls.insert(f,'        p%s = %s;'%(a,a)); ls.insert(0,'    int p%s;'%a); end+=2; ch=True
    return t[:m.end()]+'\n'.join(ls) if ch else None
