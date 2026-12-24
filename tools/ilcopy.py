"""ilcopy.py: copies in MSVC's IL that come from how the source named its values (il2c_lift.unit's `+recompute`,
`+readback`, `+reset` variants).

The lifter names every register web, so a value used twice is one variable however the source wrote it. MSVC's IL
of the source keeps a copy `v2 = v1` where a named variable takes an expression's value and is read again later, and
has none where the source wrote the expression (or a load) again and cl's common-subexpression pass found the first
one (work/ilcheck issues.py, "lifted IL has an extra copy", "MSVC IL has a copy the lifted IL lacks"):
  recompute  `n = e - b; f(n + 1); memcpy(d, b, n)` where the source wrote `pEnd - pBegin` at each use (an inlined
             EASTL RangeInitialize: `n` is the callee's, the second use the copy's length; Spore 0057cc10)
  readback   `t = x + n; p->end = t; *t = 0;` where the source read the member it had just stored (`mpEnd = ..;
             *mpEnd = 0;`): the load is the store's value, no copy
  reset      `if (t) { p->m = 0; t->Release(); }` where the source re-read the member into a local of an inlined
             reset and tested it again (`if (m) { old = m; m = 0; if (old) old->Release(); }`, Spore 00a11380):
             the copy and the second test are the source's, cl drops the test only after the IL we compare
Each only where nothing between can change what is read again (inplace._blocks).
"""
import textmemo
import textre as re

import inplace

DEF = re.compile(r"^(\s+)(t\d+) = (.+);$")
DECL = re.compile(r"^\s+(?:unsigned |signed )?(?:int|char|short) (t\d+);$")
TOK = re.compile(r"\b(?:t\d+|v_l\w+|a\d+|self|this)\b")
# an int expression of variables and literals: no load, no call, no address
PURE = re.compile(r"^[\w\s()+\-*|^<>~]*$")


def _assigns(ls, name):
    """Lines that write variable `name` (its definitions, compound assignments, increments)."""
    return [q for q, x in enumerate(ls) if name in x and (
        re.match(r"^\s+%s\s*(?:[-+*/|&^%%]|<<|>>)?= (?!=)" % re.escape(name), x)
        or re.search(r"(?:\+\+|--)\s*%s\b|\b%s\s*(?:\+\+|--)" % (name, name), x))]


def _taken(ls, name):
    return any(name in x and re.search(r"&\s*\(*\s*%s\b" % re.escape(name), x) and not re.search(r"&&\s*\(*\s*%s\b" % name, x)
               for x in ls)


def _pure(e):
    if not PURE.match(e) or "&" in e:
        return False
    r = re.sub(r"\((?:unsigned |signed )?(?:int|char|short)\)", "", e)
    return "*" not in r.replace(" * ", "") and not re.search(r"\b[A-Za-z_]\w*\s*\(", r) and \
        not re.search(r"\b(?:float|double)\b", e)


@textmemo.memo
def recompute(text, diff=False):
    """A temporary of plain int arithmetic on variables that are each written once (or parameters never written),
    read two or more times: the expression at each use (each such temporary of the text as given, once: not the
    temporaries its expansion gives more uses). diff: only differences (`end - begin`, a size: what source code
    writes again at each use)."""
    ls = text.split("\n")
    plan = []
    for k in range(len(ls)):
        m = DEF.match(ls[k])
        if not m:
            continue
        ind, t, e = m.groups()
        bare = re.sub(r"\((?:unsigned |signed )?(?:int|char|short)\)", "", e)
        if not _pure(e) or not re.search(r"[-+*|^]|<<|>>", bare) or (diff and not re.search(r"\w\s*\)*\s-\s", bare)):
            continue
        dl = [q for q, x in enumerate(ls) if t in x and DECL.match(x) and DECL.match(x).group(1) == t]
        if len(dl) != 1 or not re.match(r"^\s+int %s;$" % t, ls[dl[0]]):
            continue
        if _assigns(ls, t) != [k] or _taken(ls, t):
            continue
        ops = set(TOK.findall(e)) - {t}
        if not ops or any(len(_assigns(ls, o)) > (0 if re.match(r"a\d+$|self$|this$", o) else 1) or _taken(ls, o)
                          for o in ops):
            continue
        if any(o.startswith("t") and (not _assigns(ls, o) or _assigns(ls, o)[0] > k) for o in ops):
            continue
        uses = [q for q, x in enumerate(ls) if q != k and re.search(r"\b%s\b" % t, x) and not DECL.match(x)]
        if len(uses) < 2 or min(uses) < k:
            continue
        plan.append((k, dl[0], t, e, uses))
    if not plan:
        return text
    drop = set()
    for k, d, t, e, uses in plan:
        if any(t in TOK.findall(e2) for _k, _d, t2, e2, _u in plan if t2 != t):
            continue                            # (an operand of another expanded one: kept, not cascaded)
        for q in uses:
            ls[q] = re.sub(r"\b%s\b" % t, lambda _m: "(" + e + ")", ls[q])
        drop |= {k, d}
    return "\n".join(x for q, x in enumerate(ls) if q not in drop) if drop else text


STORE = re.compile(r"^(\s+)\*\((int|unsigned int)\*\)(\(.+\)) = \((?:unsigned )?int\)\((t\d+)\);$")


@textmemo.memo
def readback(text):
    """`*(int*)(P) = (int)(t);` then t read again in the plain statements after it (same block), nothing between
    writing memory, calling, or changing P's variables: `*(int*)(P)` there."""
    ls = text.split("\n")
    changed = False
    for k in range(len(ls)):
        m = STORE.match(ls[k])
        if not m:
            continue
        ind, ty, p, t = m.groups()
        if t in TOK.findall(p) or _taken(ls, t) or len(_assigns(ls, t)) != 1:
            continue
        names = set(TOK.findall(p))
        q, hit = k + 1, False
        while q < len(ls):
            s = ls[q]
            if not s.strip():
                q += 1
                continue
            if not s.startswith(ind) or (len(s) > len(ind) and s[len(ind)] == " "):
                break
            if re.match(r"^\s+%s\s*(?:[-+*/|&^]|<<|>>)?= " % t, s):
                break
            n = re.search(r"\b%s\b" % t, s)
            ctl = inplace.CTL.match(s)
            if n and (not ctl or re.match(r"^\s+(?:if \(|return |switch \()", s)):
                ls[q] = re.sub(r"\b%s\b" % t, lambda _m: "(int)(*(%s*)%s)" % (ty, p), s)
                hit = True
            if ctl or inplace._blocks(s, names):
                break
            q += 1
        changed |= hit
    return "\n".join(ls) if changed else text


@textmemo.memo
def reset(text):
    """`if (t != 0) { *(int*)(P) = (int)(x); ((C*)(t))->m(..);` with t loaded from P: the member read again into a
    local of its own, stored, and that local tested before the call."""
    ls = text.split("\n")
    out, changed, n = [], False, 0
    loads = {}
    line = {}
    for z, l in enumerate(ls):
        d = DEF.match(l)
        if d:
            line[d.group(2)] = z
            a = inplace._load(d.group(3))
            if a is not None:
                loads[d.group(2)] = (d.group(3), a, None)
            lm = re.match(r"^\(int\)\((?:\(int\)\()?((?:o\d+\.)?v_l\w+|x\d+)\)?\)$", d.group(3))
            if lm:                              # a local of the frame (an inlined smart pointer on the stack)
                loads[d.group(2)] = (d.group(3), None, lm.group(1))
    k = 0
    while k < len(ls):
        l = ls[k]
        m = re.match(r"^(\s+)if \((t\d+) != (?:\(int\)0|\(int\)\(0\)|(t\d+))\) \{$", l)
        if m and k + 2 < len(ls) and m.group(2) in loads and \
                not any(re.match(r"^\s+\(*\*\(", z) for z in ls[line[m.group(2)] + 1:k]):  # (a store between: not folded)
            ind, t = m.group(1), m.group(2)
            e, a, loc = loads[t]
            q = k + 1
            rq = re.match(r"^%s    (il2c_\w+)\* __restrict (rq\d+) = \(il2c_\w+\*\)\(%s\);$" % (re.escape(ind), t), ls[q])
            if rq:
                q += 1
            if q + 1 >= len(ls):
                out.append(l)
                k += 1
                continue
            if loc:
                st = re.match(r"^%s    (?:%s|\*\(int\*\)&\(?%s\)?) = (.+);$" % (re.escape(ind), re.escape(loc), re.escape(loc)), ls[q])
            else:
                st = re.match(r"^%s    \*\(int\*\)\(%s\) = (.+);$" % (re.escape(ind), re.escape(a[1:-1])), ls[q]) or \
                    re.match(r"^%s    \*\(int\*\)%s = (.+);$" % (re.escape(ind), re.escape(a)), ls[q])
            obj = rq.group(2) if rq else r"\(\(il2c_\w+\*\)\(%s\)\)" % t
            ca = re.match(r"^%s    (%s->\w+\(.*\);)$" % (re.escape(ind), obj), ls[q + 1])
            r = "r%s" % t[1:]
            call = ca and ("((%s*)(%s))%s" % (rq.group(1), r, ca.group(1)[len(rq.group(2)):]) if rq else
                           re.sub(r"\(\(il2c_(\w+)\*\)\(%s\)\)" % t, r"((il2c_\1*)(%s))" % r, ca.group(1)))
            if st and ca and not re.search(r"\b%s\b" % t, st.group(1) + call) and \
                    not (rq and any(re.search(r"\b%s\b" % rq.group(2), x) for x in ls[q + 2:])):
                out += [l, "%s    int %s = %s;" % (ind, r, e), ls[q],
                        "%s    if (%s != 0) {" % (ind, r),
                        "%s        %s" % (ind, call),
                        "%s    }" % ind]
                k = q + 2
                changed = True
                continue
        out.append(l)
        k += 1
    return "\n".join(out) if changed else text


@textmemo.memo
def assign(text):
    """`t = *(int*)(P); if (x != t) { .. *(int*)(P) = x; .. t ..` (an inlined smart pointer's assignment: `if (p !=
    mp) { old = mp; if (p) p->AddRef(); mp = p; if (old) old->Release(); }`): the member read again into a local of
    its own first thing in the block, and that local read after the store."""
    ls = text.split("\n")
    changed = False
    for k in range(len(ls)):
        m = re.match(r"^(\s+)if \((?:(t\d+) != (.+)|(.+) != (t\d+))\) \{$", ls[k])
        if not m:
            continue
        ind = m.group(1)
        t = m.group(2) or m.group(5)
        j = k - 1
        while j >= 0 and not (DEF.match(ls[j]) and DEF.match(ls[j]).group(2) == t):
            j -= 1
        if j < 0 or k - j > 4 or DEF.match(ls[j]).group(1) != ind:
            continue
        e = DEF.match(ls[j]).group(3)
        a = inplace._load(e)
        if a is None or _assigns(ls, t) != [j]:
            continue
        names = set(TOK.findall(a))
        if any(inplace._blocks(ls[q], names) for q in range(j + 1, k)):
            continue
        end = k + 1
        while end < len(ls) and not (ls[end].startswith(ind + "}") and not ls[end].startswith(ind + " ")):
            end += 1
        st = [q for q in range(k + 1, end) if re.match(r"^\s+\*\(int\*\)\(?%s\)? = " % re.escape(a), ls[q])]
        if not st or not any(re.search(r"\b%s\b" % t, ls[q]) for q in range(st[0] + 1, end)):
            continue
        r = "r%s" % t[1:]
        for q in range(st[0] + 1, end):
            ls[q] = re.sub(r"\b%s\b" % t, r, ls[q])
        ls[k] = ls[k] + "\n%s    int %s = %s;" % (ind, r, e)
        changed = True
    return "\n".join(ls) if changed else text


@textmemo.memo
def nestcall(text):
    """`t = f(..); .. g(.., t) ..` / `.. ((C*)(t))->m(..) ..` where the reading statement is not a plain call statement
    (callfold.fold's): an `if` condition, an assignment with casts around the call, a `return`. Only when that
    statement makes no other call and reads no memory outside the call (cl may order them against f), t is the
    call's last argument or its object (callfold._site's order rule; a direct member call's object only when its
    arguments read no memory), and t is read nowhere else."""
    import callfold
    import foldtmp
    ls = text.split("\n")
    changed = True
    while changed:
        changed = False
        occ = {}
        for l in ls:
            for x in re.findall(r"\bt\d+\b", l):
                occ[x] = occ.get(x, 0) + 1
        for k, l in enumerate(ls):
            m = DEF.match(l)
            if not m:
                continue
            ind, t, e = m.groups()
            if occ.get(t) != 3 or not foldtmp.calls(e) or not re.match(r"^\((?:unsigned )?int\)", e) or \
                    re.search(r"\b(?:float|double)\b", e):
                continue
            dl = [q for q, x in enumerate(ls) if t in x and DECL.match(x) and DECL.match(x).group(1) == t]
            if len(dl) != 1 or not re.match(r"^\s+int %s;$" % t, ls[dl[0]]):
                continue
            j = k + 1
            while j < len(ls) and not ls[j].strip():
                j += 1
            if j >= len(ls) or not ls[j].startswith(ind) or ls[j][len(ind)] == " " or \
                    not re.search(r"\b%s\b" % t, ls[j]):
                continue
            s = ls[j]
            if not re.match(r"^\s+(?:if \(|return |(?:t\d+|v_l\w+) = )", s) or callfold._outer(s) is not None:
                continue
            cs = callfold._calls(s)
            if len(cs) != 1 or "&&" in s or "||" in s or "?" in s:
                continue
            a, o, c = cs[0]
            args = callfold._args(s, o, c)
            sp, lo = None, a
            if args and callfold._bare(s[args[-1][0]:args[-1][1]], t):
                sp = args[-1] if s[a:a + 3] != "->s" else None  # (a virtual call: its table is read before t's call)
            elif s[a:a + 2] == "->":
                mm = re.search(r"\(\((?:C_[0-9a-f]{8}|il2c_vc\d+)\*\)(\(.*\))\)->(?:FUN_[0-9a-f]{8}|s\d+)\($", s[:o + 1])
                if mm and callfold._bare(mm.group(1), t):
                    sp, lo = mm.span(1), mm.start()
                    if "il2c_vc" not in s[mm.start():o] and foldtmp.reads_mem(s[o:c]):
                        sp = None
            if sp is None:
                continue
            outside = s[:lo] + s[c + 1:]
            if foldtmp.reads_mem(re.sub(r"\bt\d+\b", "x", outside)) or foldtmp.calls(re.sub(r"^\s+if \(", "", outside)):
                continue
            ls[j] = s[:sp[0]] + re.sub(r"\b%s\b" % t, lambda _m: "(%s)" % e, s[sp[0]:sp[1]]) + s[sp[1]:]
            ls = [x for q, x in enumerate(ls) if q not in (k, dl[0])]
            changed = True
            break
    return "\n".join(ls)


def _carg(t):
    import callfold
    return callfold.fold(t)


def variants(t):
    """(tag, text) for each rewrite that changes t, and the rewrites together."""
    out, seen = [], {t}
    rd = lambda t_: recompute(t_, True)
    for tag, fns in (("+readback", [readback]), ("+rediff", [rd]), ("+recompute", [recompute]), ("+reset", [reset]),
                     ("+assign", [assign]), ("+copies", [readback, rd, reset]),
                     ("+copies2", [readback, recompute, reset]), ("+copies3", [readback, rd, reset, assign]),
                     ("+nest", [nestcall]), ("+nest+carg", [nestcall, _carg]), ("+copies+nest", [readback, rd, reset, nestcall])):
        x = t
        try:
            for fn in fns:
                y = fn(x)
                if y == x and fn is fns[0] and fns[-1] is _carg:
                    break                       # (a pass of another module alone is that module's variant)
                x = y
        except Exception:
            continue
        if x not in seen:
            seen.add(x)
            out.append((tag, x))
    return out
