"""How two functions' conditions (jcc, cmovcc, setcc) differ when nothing else does: check.py's oracle for them."""
O=['l','le','g','ge','b','be','a','ae','e','ne']; NEG=dict(l='ge',ge='l',g='le',le='g',b='ae',ae='b',a='be',be='a',e='ne',ne='e',s='ns',ns='s',p='np',np='p'); MIR=dict(l='g',g='l',le='ge',ge='le',b='a',a='b',ae='be',be='ae',e='e',ne='ne',s='s',ns='ns',p='p',np='np')
EDGE=dict(l='le',le='l',g='ge',ge='g',b='be',be='b',a='ae',ae='a',e='?',ne='?'); SG=dict(l='b',b='l',g='a',a='g',le='be',be='le',ge='ae',ae='ge')
def rel(x,y):
    if x==y: return 'same'
    r=[n for n,f in (('negated',lambda c:NEG.get(c)),('mirrored',lambda c:MIR.get(c)),('edge',lambda c:EDGE.get(c)),('sign',lambda c:SG.get(c)),('edge+negated',lambda c:EDGE.get(NEG.get(c))),('sign+negated',lambda c:SG.get(NEG.get(c)))) if f(x)==y]
    return r[0] if r else 'other'
def cc(m): return ('j',m[1:]) if m[0]=='j' and m!='jmp' else ('cmov',m[4:]) if m[:4]=='cmov' else ('set',m[3:]) if m[:3]=='set' else None
def sig(A,B):
    """how the conditions differ, when that is all that differs: position by position every other instruction equal up to
    a cmp's operands exchanged; None otherwise. A, B: check.strip's result"""
    a,b=A,B
    if len(a)!=len(b): return None
    out=set(); rev=False
    for x,y in zip(a,b):
        cx,cy=cc(x[0]),cc(y[0])
        if cx and cy and cx[0]==cy[0]:
            if cx[1]!=cy[1]: out.add((cx[0],rel(cx[1],cy[1]),rev))
            if x[1]!=y[1]: 
                if cx[0]=='j': out.add(('j','target',rev))
                else: return None
        elif x[0]!=y[0]: return None
        elif x[1]!=y[1]:
            if x[0] in('cmp','comiss','ucomiss') and x[1]==y[1][::-1]: rev=True; continue
            return None
        if x[0] in('cmp','test','comiss','ucomiss','sub','add','and'): rev=False
    return tuple(sorted(out)) or None
