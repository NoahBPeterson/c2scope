"""layout.py: which arm of an if the source has first, read off the sense of the original's jumps.

cl lays an if out as it is written: `if (c) { A } B` jumps past A when c fails. So a lifted unit's conditions, in order,
give the original's conditional jumps with the opposite sense; where one has the same sense the arms stand the other
way round (Spore 0094d3c0: `if (h == -1) { .. return false; } return true;`)."""
import textre as re
import degoto, joinret
from degoto import N

JCC = {"je": "==", "jne": "!=", "jl": "<", "jb": "<", "jge": ">=", "jae": ">=", "jg": ">", "ja": ">", "jle": "<=",
       "jbe": "<=", "js": "<", "jns": ">="}
INV = {"==": "!=", "!=": "==", "<": ">=", ">=": "<", ">": "<=", "<=": ">"}


def _split(c, ops):
    """(left, op, right) at the one top-level operator of ops in c, else None."""
    d = 0
    k = 0
    hit = None
    while k < len(c):
        ch = c[k]
        if ch == "(":
            d += 1
        elif ch == ")":
            d -= 1
        elif d == 0:
            if c[k:k + 2] in ("->", "<<", ">>"):
                k += 2
                continue
            two = c[k:k + 2]
            op = two if two in ops else ch if ch in ops else None
            if op:
                if hit:
                    return None
                hit = (c[:k].strip(), op, c[k + len(op):].strip())
                k += len(op)
                continue
        k += 1
    return hit


def _parts(c, op):
    d, out, a = 0, [], 0
    k = 0
    while k < len(c):
        d += (c[k] == "(") - (c[k] == ")")
        if d == 0 and c[k:k + 2] == op:
            out.append(c[a:k].strip())
            a = k + 2
            k += 1
        k += 1
    return out + [c[a:].strip()]


def _strip(c):
    while c.startswith("(") and degoto._pend(c, 0) == len(c) - 1:
        c = c[1:-1].strip()
    return c


def jumps(c, want):
    """The senses of the jumps of `if (c)` that leave when c is `want` at its end."""
    c = _strip(c)
    ps = _parts(c, "||")
    if len(ps) > 1:
        out = []
        for p in ps[:-1]:
            out += jumps(p, True)
        return out + jumps(ps[-1], want)
    ps = _parts(c, "&&")
    if len(ps) > 1:
        out = []
        for p in ps[:-1]:
            out += jumps(p, False)
        return out + jumps(ps[-1], want)
    if c.startswith("!(") and degoto._pend(c, 1) == len(c) - 1:
        return jumps(c[2:-1], not want)
    ps = c.rsplit(", ", 1)
    q = _split(ps[-1] if len(ps) > 1 and ps[-1].count("(") == ps[-1].count(")") else c, INV)
    if not q:
        return ["?"]
    if "float" in c or "double" in c:
        return ["?"]
    return [q[1] if want else INV[q[1]]]


def expected(lst, out, owner=None):
    for k, n in enumerate(lst):
        if n.kind == "if":
            a = len(out)
            out += [(x, None) for x in jumps(n.cond, False)]
            if len(n.then) == 1 and n.then[0].kind == "ret" and not n.els and (
                    n.then[0].text == "return;" or re.match(r"return (?:\(\w+\))?\(?\w+\)?;$", n.then[0].text)):
                out[-1] = ("?", None)                  # (nothing to do but leave: a jump to the epilogue)
            elif len(out) == a + 1:
                out[a] = (out[a][0], (lst, k))
            expected(n.then, out)
            if n.els:
                expected(n.els, out)
        elif n.kind == "while":
            out += [(x, None) for x in jumps(n.cond, False)]
            expected(n.body, out)
        elif n.kind == "do":
            expected(n.body, out)
            if n.cond.strip() not in ("0", "1"):
                out += [(x, None) for x in jumps(n.cond, True)]
        elif n.kind in ("for", "blk"):
            if n.kind == "blk":
                for _h, b in n.parts:
                    expected(b, out)
            else:
                expected(n.body, out)
        elif n.kind in ("switch", "swgoto", "goto", "label"):
            raise degoto.Fail("switch")
        elif n.kind in ("stmt", "ret") and (" ? " in (n.text or "") or "&&" in (n.text or "") or "||" in (n.text or "") or
                                           re.search(r"il2c_m|\bstrcmp|memcmp|memcpy|strcpy|strlen|delete ", n.text or "")):
            raise degoto.Fail("a jump inside a statement")
    return out


def _flip(lst, k, top, void):
    n = lst[k]
    q = _split(_strip(n.cond), INV)
    if not q:
        return False
    cond = "%s %s %s" % (q[0], INV[q[1]], q[2])
    if n.els:
        n.cond, n.then, n.els = cond, n.els, n.then
        return True
    R = lst[k + 1:]
    if not n.then or n.then[-1].kind != "ret" or not R:
        return False
    if R[-1].kind != "ret":
        if lst is top:
            if not void:
                return False
            R = R + [N("ret", text="return;")]
        else:
            n.cond, n.then, n.els = cond, R, n.then
            del lst[k + 1:]
            return True
    then = n.then
    n.cond, n.then = cond, R
    lst[k + 1:] = then
    return True


def back_to_return(ins):
    """The addresses of the conditional jumps back to a straight run that returns. c2 merged that return with a later
    one, so such a jump's sense is not its if's (`if (b) return -1;` jumps to the first `return -1` when b holds)."""
    at, out = {i.address: k for k, i in enumerate(ins)}, set()
    for i in ins:
        m = re.match(r"^0x([0-9a-f]+)$", i.op_str) if i.mnemonic.startswith("j") and i.mnemonic != "jmp" else None
        k = at.get(int(m.group(1), 16)) if m else None
        if k is None or ins[k].address >= i.address:
            continue
        while k < len(ins) and not ins[k].mnemonic.startswith(("j", "ret", "call")):
            k += 1
        if k < len(ins) and ins[k].mnemonic.startswith("ret"):
            out.add(i.address)
    return out


def arrange(text, lf):
    """The unit's text with the arms in the original's order, or None."""
    back = back_to_return(lf.ins)
    real = ["?" if i.address in back else JCC.get(i.mnemonic, "?") for i in lf.ins
            if i.mnemonic.startswith("j") and i.mnemonic != "jmp"]
    if not real:
        return None
    lines = text.split("\n")
    bodies = degoto._bodies(lines)
    if not bodies:
        return None
    s, a, b = bodies[-1]
    decl, rest = degoto._decls_split(lines[a:b])
    void = degoto._void(lines[s])
    try:
        lst = degoto.parse(rest)
        done = False

        def wrong():
            e = expected(lst, [])
            if len(e) != len(real):
                return None
            return [(i, o) for i, (x, o) in enumerate(e) if "?" not in (x, real[i]) and x != real[i]]
        w = wrong()
        if not w:
            return None
        for _t in range(8):
            for i, o in w:
                if not o or not _flip(o[0], o[1], lst, void):
                    continue
                break
            else:
                break
            w2 = wrong()
            if w2 is None or len(w2) >= len(w):
                return None
            w, done = w2, True
            if not w:
                break
    except degoto.Fail:
        return None
    if not done or w and getattr(lf, "src_form", False):
        return None                               # (the source's flow, some jumps still not explained: no better reading)
    lines[a:b] = decl + degoto.emit(lst)
    return "\n".join(lines)


def common_tail(t):
    """the same last statements in both arms: after them"""
    ls=t.split('\n'); ch=False
    for s,a,b in reversed(degoto._bodies(ls)):
        decl,rest=degoto._decls_split(ls[a:b])
        try: lst=degoto.parse(rest)
        except degoto.Fail: continue
        for l in list(joinret._lists(lst)):
            k=0
            while k<len(l):
                n=l[k]; 
                if n.kind=='if' and n.els and n.then:
                    mv=[]
                    while n.then and n.els and n.then[-1].kind=='stmt' and n.els[-1].kind=='stmt' and n.then[-1].text==n.els[-1].text:
                        mv.insert(0,n.then.pop()); n.els.pop()
                    if mv:
                        l[k+1:k+1]=mv; ch=True
                        if not n.els: n.els=None
                k+=1
        ls[a:b]=decl+degoto.emit(lst)
    return '\n'.join(ls) if ch else None


def cases(t):
    """`if (x >= 16) { if (x <= 18) ..`, two compares in the code: a switch (cl makes one of a range test)."""
    ls=t.split('\n'); ch=False
    s,a,b=degoto._bodies(ls)[-1]
    decl,rest=degoto._decls_split(ls[a:b])
    try: lst=degoto.parse(rest)
    except degoto.Fail: return None
    for l in joinret._lists(lst):
        for n in l:
            if n.kind=='if' and not n.els and len(n.then)==1 and n.then[0].kind=='if' and not n.then[0].els:
                m=re.match(r'^(.*) >= \(?(?:\((?:unsigned )?int\))?\(?(-?\d+)\)*$',n.cond); q=re.match(r'^(.*) <= \(?(?:\((?:unsigned )?int\))?\(?(-?\d+)\)*$',n.then[0].cond)
                if m and q and m.group(1)==q.group(1) and '*' not in m.group(1) and 0<int(q.group(2))-int(m.group(2))<=8:
                    B=n.then[0].then; z=degoto.emit(B)
                    ch=(n,m.group(1),int(m.group(2)),int(q.group(2)),z); break
        if ch: break
    if not ch: return None
    n,x,lo,hi,z=ch
    n.kind='stmt'; n.text='switch (%s) {'%x+''.join('\ncase %d:'%c for c in range(lo,hi+1))+'\n'+'\n'.join(z)+'\nbreak;\n}'; n.then=[]
    ls[a:b]=decl+degoto.emit(lst); return '\n'.join(ls)


def _rewrite(t,f):
    ls=t.split('\n'); ch=False
    for s,a,b in reversed(degoto._bodies(ls)):
        decl,rest=degoto._decls_split(ls[a:b])
        try:
            lst=degoto.parse(rest)
            if f(lst,ls[s]): ls[a:b]=decl+degoto.emit(lst); ch=True
        except degoto.Fail: continue
    return '\n'.join(ls) if ch else None


def retried(t):
    """`for (;;) { p = take(); if (p) break; if (!more()) return 0; } use(p); return p;`: a do loop that returns from inside."""
    def f(lst,head):
        hit=False
        for l in list(joinret._lists(lst)):
            for k,n in enumerate(l):
                if n.kind=='for' and len(n.body)>=3 and n.body[-1].kind=='if' and not n.body[-1].els and n.body[-1].then and n.body[-1].then[-1].kind=='ret':
                    br=[j for j,x in enumerate(n.body) if x.kind=='if' and not x.els and len(x.then)==1 and x.then[0].kind=='break']
                    rest=l[k+1:]
                    if len(br)!=1 or not rest or rest[-1].kind!='ret' or any(y.kind in('break','continue') for x in n.body for y in joinret._walk([x]) if x is not n.body[br[0]]): continue
                    d=_split(_strip(n.body[-1].cond),INV)
                    if not d: continue
                    b=n.body[:-1]; b[br[0]].then=rest
                    l[k:]=[N('do',body=b,cond='%s %s %s'%(d[0],INV[d[1]],d[2]))]+n.body[-1].then; hit=True; break
        return hit
    return _rewrite(t,f)
