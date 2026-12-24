"""unfold.py: an indexed element's accesses through its one pointer again.

`T* p = &v[i]; p->a .. p->b` gives `[base + i*S + a]` for the uses c2 folds the sum into and `lea r, [base + i*S]` for
the rest; a lift of that computes the pointer late and the first accesses without it. Here the pointer is computed first
and every access goes through it (Spore 006ffbd0, 009941e0)."""
import textre as re

_SCALED = re.compile(r"^( +)(t\d+) = \(int\)\((\w+) \* \(int\)([248])\);$")
_SUM = re.compile(r"^( +)(t\d+) = \(int\)\((?:(.+) \+ (t\d+)|(t\d+) \+ (.+))\);$")


def _name(e):
    """The variable an operand is (`t12`, `(int)(a4)`, `(int)(self)`), else None."""
    m = re.match(r"^(?:\(int\)\()?(\w+)\)?$", e)
    return m.group(1) if m and not m.group(1).isdigit() else None


def pointers(text):
    lines = text.split("\n")
    k = 0
    changed = False
    while k < len(lines):
        m = _SCALED.match(lines[k])
        k += 1
        if not m:
            continue
        ind, ts, idx, S = m.groups()
        # the sum, within the next statements of the block
        sm = None
        for j in range(k, min(k + 4, len(lines))):
            q = _SUM.match(lines[j])
            if q and ts in (q.group(4), q.group(5)) and q.group(1) == ind:
                base = _name(q.group(3) or q.group(6) or "")
                if base and base != ts:
                    sm = (j, q.group(2), q.group(3) or q.group(6), base)
                break
        if not sm or len(re.findall(r"\b%s\b" % ts, text)) != 3:
            continue
        j, tp, bexp, base = sm
        chain = [k - 1, j]
        off, ptr = 0, tp
        q = re.match(r"^%s(t\d+) = \(int\)\(%s \+ \(int\)(\d+)\);$" % (ind, tp), lines[j + 1]) if j + 1 < len(lines) else None
        if q and len(re.findall(r"\b%s\b" % tp, "\n".join(lines))) == 3:
            chain.append(j + 1)
            ptr, off = q.group(1), int(q.group(2))
        acc = re.compile(r"\(char\*\)\((?:\(int\)\()?%s\)?\) \+ \(%s\)\*%s(?: \+ (\d+))?\)" % (base, idx, S))
        first, hits = None, []
        # up: statements of the block (and the conditions before it) while base and index stand
        for p in range(chain[0] - 1, max(-1, chain[0] - 14), -1):
            l = lines[p]
            if re.match(r"^ +(?:%s|%s) = " % (re.escape(base), re.escape(idx)), l) or l.strip().endswith(("{", "}")) and \
                    not l.startswith(ind + "if ("):
                break
            if not l.startswith(ind) or l[len(ind):len(ind) + 1] in (" ", "}"):
                break
            if l.startswith(ind + "if ("):
                break
            if acc.search(l):
                first = p
                hits.append(p)
        dn = []
        for p in range(chain[-1] + 1, min(len(lines), chain[-1] + 16)):
            l = lines[p]
            if l == "}" or not l.startswith(ind) or l.startswith(ind + "}"):
                break
            if re.search(r"\b(?:%s|%s) = " % (re.escape(base), re.escape(idx)), l):
                break
            if acc.search(l):
                dn.append(p)
        if not hits and not dn:
            continue
        for p in hits + dn:
            def f(h):
                d = int(h.group(1) or 0) - off
                return "(char*)(%s)%s)" % (ptr, " + %d" % d if d > 0 else " - %d" % -d if d < 0 else "")
            lines[p] = acc.sub(f, lines[p])
        if hits:
            mv = [lines[c] for c in chain]
            for c in reversed(chain):
                del lines[c]
            lines[first:first] = mv
        changed = True
    return "\n".join(lines) if changed else None


_MEMBER=re.compile(r'^( +)(t\d+) = \(int\)\((t\d+|\(int\)\((?:self|this|a\d+)\)) \+ \(int\)(\d+)\);$')


def member(t, reach=1,span=64,up=False,stores=True):
    """p = &q->m: what is read of *q past m is read through p"""
    ls=t.split('\n'); n=0; k=0
    while k<len(ls):
        m=_MEMBER.match(ls[k])
        if m:
            ind,p,q,K=m.groups(); K=int(K); Q=re.escape(q)
            A=re.compile(r'\(char\*\)\(%s\)(?: \+ (\d+))?\)'%Q if q.startswith('t') else r'\(char\*\)\(%s\)(?: \+ (\d+))?\)'%Q)
            used=any(j!=k and re.search(r'\b%s\b'%p,l) and not re.match(r'^ +int %s;'%p,l) for j,l in enumerate(ls))
            def sub(l):
                def f(h):
                    N=int(h.group(1) or 0)
                    if K<=N<K+span: return '(char*)(%s)%s)'%(p,' + %d'%(N-K) if N>K else '')
                    return h.group(0)
                h=re.match(r'^ +\(?\*\([\w ]+\*\)&?\(.*?\) [-+|&^]?= ',l)
                if h: return l[:h.end()]+A.sub(f,l[h.end():])     # (not what it stores to)
                return A.sub(f,l)
            ch=False
            if used:
                j=k+1; c=0
                while j<len(ls) and c<reach:
                    l=ls[j]
                    if len(l)-len(l.lstrip())<len(ind) or re.match(r'^ +(?:%s|%s) [-+]?= '%(p,Q),l): break
                    if not stores and re.match(r'^ +\*\(',l): c+=1; j+=1; continue
                    x=sub(l)
                    if x!=l: ls[j]=x; ch=True
                    if reach==1 and (l.strip().startswith(('if','while','for','switch','return','}')) or 'FUN_' in l or '->' in l): break
                    c+=1; j+=1
                if up:
                    j=k-1
                    b=[]
                    while j>=0 and k-j<=up and re.match(r'^%st\d+ = '%ind,ls[j]) and 'FUN_' not in ls[j] and '->' not in ls[j] and not re.match(r'^ +%s = '%Q,ls[j]):
                        if sub(ls[j])!=ls[j]: b.append(j)
                        j-=1
                    if b:
                        for y in b: ls[y]=sub(ls[y])
                        d=ls.pop(k); ls.insert(min(b),d); ch=True
            if ch: n+=1
        k+=1
    return '\n'.join(ls) if n else None


_OBJECT=re.compile(r'^( +)(t\d+) = \(int\)\((t\d+|\(int\)\((?:self|this|a\d+)\)) \+ \(int\)(\(?-?\d+\)?)\);$')


def early_object(t, lf, arg=True):
    """a call's object computed ahead of its arguments: a pointer cl keeps (__restrict)"""
    import rotnames
    E=rotnames.early(lf); ls=t.split('\n'); n=0; k=0
    while k<len(ls):
        m=_OBJECT.match(ls[k])
        if m and m.group(2) in E:
            ind,x,b,c=m.groups(); p=re.compile(r'\b%s\b'%x)
            us=[j for j,l in enumerate(ls) if j!=k and p.search(l) and not re.match(r'^ +int %s;$'%x,l)]
            if len(us)==1 and k<us[0]<=k+4:
                j=us[0]; q=re.search(r'\(\((C_[0-9a-f]{8})\*\)\(%s\)\)->'%x,ls[j])
                if q and ls[j].startswith(ind) and ls[j][len(ind)]!=' ':
                    n+=1; new='%s%s* __restrict er%d = (%s*)(%s + (int)%s);'%(ind,q.group(1),n,q.group(1),b,c)
                    ls[j]=ls[j].replace(q.group(0),'er%d->'%n)
                    ls[j]=p.sub('(%s + (int)%s)'%(b,c),ls[j])           # (the argument may be a member of the same object)
                    if arg:
                        a=re.search(r'->FUN_[0-9a-f]{8}\(\(unsigned int\)\(((?:\(int\)|\()*\*\(int\*\)\(\(char\*\)\(t\d+\)(?: \+ \d+)?\)\)*)\)(?=[,)])',ls[j])
                        if a and a.group(1).count('(')==a.group(1).count(')'):
                            ls[j]=ls[j].replace(a.group(1),'ea%d'%n,1); new='%sint ea%d = %s;\n'%(ind,n,a.group(1))+new
                    ls[k]=new
        k+=1
    return '\n'.join(ls) if n else None
