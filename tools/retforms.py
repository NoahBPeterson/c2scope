"""retforms.py: small spellings of a lifted unit's text that the original code shows (each from a function whose source is known)."""
import textre as re
import capstone.x86 as X


def tailjmps(lf):
    a0,a1=lf.ins[0].address,lf.ins[-1].address
    return [i for i in lf.ins if i.mnemonic=='jmp' and i.operands and (i.operands[0].type!=X.X86_OP_IMM or not a0<=i.operands[0].imm<=a1)]


def returned_compare(t, lf=None):
    """bool t; t = E; return t;  ->  return E;  where the code computes it in another register (`xor ecx, ecx; sete cl; mov
    al, cl`: a bool's own expression)."""
    if lf is not None and not any(i.mnemonic == "mov" and re.match(r"^al, [bcd]l$", i.op_str) for i in lf.ins) and any(
            i.mnemonic.startswith("set") and i.op_str == "al" for i in lf.ins) and not any(
            i.mnemonic == "xor" and i.op_str == "eax, eax" for i in lf.ins):
        return None
    out=t
    for m in re.finditer(r'(?m)^( +)(t\d+) = (.+);\n\1return (?:\(bool\)\()?(?:\(unsigned char\)\()?\2\)*;$',t):
        x=m.group(2)
        if not re.search(r'(?m)^    (?:bool|unsigned char|int) %s;$'%x,t) or len(re.findall(r'\b%s\b'%x,t))!=3: continue
        if not re.search(r'(==|!=|<|>|<=|>=)',re.sub(r'->|<<|>>','',m.group(3))): continue
        out=out.replace(m.group(0),'%sreturn (%s);'%(m.group(1),m.group(3)))
    return out if out!=t else None


def ranges(t, lf=None):
    """two compares of one loaded value with constants: the load at both (not where the code has cl's one test of a
    range, `add eax, -27; cmp eax, 1; ja`: that is of one value)"""
    out=t
    lo={-i.operands[1].imm for i in lf.ins if i.mnemonic=='add' and len(i.operands)==2 and i.operands[1].type==2} | {
        -i.operands[1].mem.disp for i in lf.ins if i.mnemonic=='lea' and i.operands[1].mem.disp<0} if lf else set()
    for m in re.finditer(r'(?m)^( +)(t\d+) = \(int\)\((\*\(int\*\)\(.*\))\);\n\1if \(\2 (>=|>|<|<=) \(int\)\(?-?\d+\)?(?:\) \{\n +if \(| (?:&&|\|\|) )\2 (>=|>|<|<=) \(int\)',t):
        x=m.group(2)
        if len(re.findall(r'\b%s\b'%x,t))!=4: continue
        if lo & {int(c) for c in re.findall(r'\(int\)\(?(-?\d+)',m.group(0)[m.group(0).index('if ('):])}: continue
        b=re.sub(r'\b%s\b'%x,lambda _:'(int)'+m.group(3),m.group(0)[m.group(0).index('\n')+1:]); out=out.replace(m.group(0),b); out=out.replace('    int %s;\n'%x,'')
    return out if out!=t else None


def ftou(t):
    """A float converted to 64 bits and cut to 32: `(unsigned int)f`."""
    x=re.sub(r'(?m)^( +)\(\*\(__int64\*\)&(v_l\d+)\[0\]\) = \(__int64\)\((.*)\);\n\1(t\d+) = \(int\)\((?:\(int\))?\(*\*\(__int64\*\)&\2\[0\]\)*;$',r'\1\4 = (int)((unsigned int)(\3));',t)
    return x if x!=t else None


def scope(t, lf):
    """a local in memory used in one straight run of the function's own block: a block of its own (the code ends in a jump to a function)"""
    if not tailjmps(lf): return None
    ls=t.split('\n'); ch=False
    for m in re.finditer(r'(?m)^    ((?:unsigned |signed )?\w+ (v_l\d+)(?:\[\d+\])?;)\n',t):
        d=next((k for k,l in enumerate(ls) if l.strip()==m.group(1) and l.startswith('    ') and l[4]!=' '),None)
        us=[k for k,l in enumerate(ls) if k!=d and re.search(r'\b%s\b'%m.group(2),l)]
        if d is None or not us: continue
        a,b=us[0],us[-1]
        # (its address in a temporary: the block reaches to the last use of that)
        for k in range(a,len(ls)):
            for q in re.findall(r'^\s+(t\d+) = .*&\(?%s\b'%m.group(2),ls[k]) if '*)&'+m.group(2) not in ls[k] or '(int)&'+m.group(2) in ls[k] else ():
                b=max([b]+[j for j,l in enumerate(ls) if j>k and re.search(r'\b%s\b'%q,l) and not re.match(r'^\s+\w+ %s;$'%q,l)])
        run=ls[a:b+1]
        if any(l and (not l.startswith('    ') or l[4]==' ' and 0) for l in run): continue
        if not ls[a].startswith('    ') or ls[a][4]==' ' or ls[b][4]==' ' or ls[b].strip().startswith(('return','}')): continue
        ls[a:b+1]=['    {','        '+m.group(1)]+['    '+l for l in run]+['    }']; del ls[d]; ch=True
    return '\n'.join(ls) if ch else None


def returned_copy(t):
    out=t
    for m in re.finditer(r'(?m)^( +)(t\d+) = \((.+)\);\n\1(t\d+) = \2;\n\1return \4;$',t):
        if len(re.findall(r'\b%s\b'%m.group(2),t))!=3 or len(re.findall(r'\b%s\b'%m.group(4),t))!=3: continue
        out=out.replace(m.group(0),'%sreturn (%s);'%(m.group(1),m.group(3)))
    return out if out!=t else None


def int64_store(t):
    x=t
    for m in re.finditer(r'(?m)^( +)(t\d+) = \(int\)\((t\d+)\);\n\1(t\d+) = \(__int64\)\(\3 >> (?:\(int\))?32\);\n\1(t\d+) = \(int\)\(\4\);\n((?:.*\n){0,4}?)\1\*\(int\*\)\((.*?)(?: \+ (\d+))?\) = \(int\)\(\2\);\n\1\*\(int\*\)\((.*) \+ (\d+)\) = \(int\)\(\5\);$',t):
        if m.group(7)!=m.group(9) or int(m.group(10))!=int(m.group(8) or 0)+4: continue
        x=x.replace(m.group(0),'%s%s*(__int64*)(%s + %s) = %s;'%(m.group(6),m.group(1),m.group(7),m.group(8) or 0,m.group(3)))
    return x if x!=t else None


def object_result(t):
    """A function declared to return a bool whose result is a call's object: a pointer."""
    x=t
    for f in set(re.findall(r'(?m)^extern "C" (?:bool|unsigned char) __\w+ (FUN_[0-9a-f]{8})\(',t)):
        if re.search(r'\*\)\((?:\(int\)\(?)+%s\('%f,t) : x=re.sub(r'(?m)^extern "C" (?:bool|unsigned char) (__\w+ %s\()'%f,r'extern "C" int \1',x)
    return x if x!=t else None


def kept_call(t, lf, v):
    """A call before the return that the code makes as a call where a jump would do: something kept it."""
    I=lf.ins; tg=set()
    for k,i in enumerate(I):
        if i.mnemonic=='call' and k+1<len(I) and I[k+1].mnemonic=='add' and I[k+1].op_str.startswith('esp') and i.operands[0].type==2:
            j=k+2
            while j<len(I) and I[j].mnemonic=='pop': j+=1
            if j<len(I) and I[j].mnemonic=='ret' and not I[j].op_str: tg.add('FUN_%08x'%(i.operands[0].imm&0xffffffff))
    m=re.search(r'(?m)^[^\n;]*\bFUN_%08x\(([^\n;]*)\)\n\{'%v,t)
    if not tg or not m or '__stdcall' in m.group(0): return None
    na=len([a for a in m.group(1).split(',') if a.strip() and a.strip()!='void'])-(2 if 'edx_unused' in m.group(1) else 0)
    out=t
    for f in tg:
        def g(h):
            d=n=0
            for c in h.group(3):
                d+=(c=='(')-(c==')'); n+=c==',' and d==0
            if h.group(3).strip() and n+1>na: return h.group(0)
            return h.group(1)+h.group(2)+f+'('+h.group(3)+');\n'+h.group(1)+'_ReadWriteBarrier();\n'+h.group(4)
        out=re.sub(r'(?m)^( +)(|t\d+ = \((?:int|bool)\))%s\((.*)\);\n( +return(?:;| \(int\)\(t\d+\);| \(bool\)\(.*\);))$'%f,g,out)
        out=re.sub(r'(?m)^( +)()%s\((.*)\);\n((?: *\}\n)+(?: +return;\n)?\}?)'%f,g,out)
    if out==t: return None
    return out if '_ReadWriteBarrier(void)' in out else ('extern "C" ' if 'extern "C"' in out else '') + 'void _ReadWriteBarrier(void);\n#pragma intrinsic(_ReadWriteBarrier)\n'+out


def base_destructor(t, lf, v):
    """A destructor that ends with a store of a vtable: its base's, inlined."""
    if not re.search(r'struct S0_%08x \{[^}]*[ ;]~S0_%08x\(\); \}'%(v,v),t): return None
    L=[l for l in lf.lines if l.startswith('I ')]; k=max([i for i,l in enumerate(L) if ' OPCALL ' in l] or [0])
    if not any(re.search(r'\| \[t\d+:1004\]:1004 <- \?g\w+@@3HA:1004',l) for l in L[k+1:]): return None
    return t.replace(' ~S0_%08x(); }'%v,' __forceinline ~S0_%08x() {} }'%v)


def copied_result(t):
    """`u = x - k; r = u; return r;` with a copy into eax at the end: x itself changed and returned."""
    x = re.sub(r"(?m)^( +)(t\d+) = \(int\)\((t\d+) ([-+&|^]) (.*)\);\n\1(t\d+) = \(int\)\(\2\);\n\1return \(int\)\(\6\);$",
               lambda m: "%s%s = (int)(%s %s %s);\n%sreturn (int)(%s);" % (m.group(1), m.group(3), m.group(3), m.group(4),
                                                                          m.group(5), m.group(1), m.group(3)), t)
    return x if x != t else None


def compared_value(t):
    """A compare's byte set into a variable known to be 0 there: the whole variable."""
    x=re.sub(r'(?m)^( +)\*\(unsigned char\*\)&\((t\d+)\) = \(unsigned char\)\((.* (?:<|>|<=|>=|==|!=) .*)\);$',r'\1\2 = (int)(\3);',t)
    return x if x!=t else None
