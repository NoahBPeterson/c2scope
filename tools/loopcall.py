"""loopcall.py: a loop that returned out of an inlined function, written as that function (il2c_lift.unit, /O2;
docs/c2/lift2il.md "Loops that return").

    static T* allocate(pool) {
        do {
            if (head) { T* p = head; head = p->next; return p; }
        } while (refill());
        return 0;
    }

inlined leaves no return: each becomes a jump to what follows the call, with the result in one variable. Written with
breaks, c1 sees one way out of the loop and c2 places the code of the ways out elsewhere. So where a loop's ways out give
one variable its value (with code of their own ahead of it), the loop is a `static __forceinline` function again and each
way out a return.
"""
import copy
import os
import textre as re

import branchform, degoto, loopform, loopturn
from branchform import CALL
from degoto import N, falls, negate, walk_nodes
from loopturn import ASG, DECL, FOREVER, LOOPS

ON = os.environ.get("L2C_LOOPCALL", "1") == "1"
FRAME = re.compile(r"\b__EH|\b_ReturnAddress\b|\b_?alloca\b|\bcatch\b|\btry\b")
SLOT = re.compile(r"\b(?:v_\w+|x\d+|il2c_v\d+)\b")          # (locals whose address is taken)
BLOCK = re.compile(r"\b(?:op|lq|vq|mp|p|q|r|il2c_sb)\d+\b")   # (declared where they are used)
DECLV = re.compile(r"^\s*((?:unsigned |signed )?\w+\*?) (\w+)((?:\[\d+\])*);$")
VARS = re.compile(r"\b(?:t\d+|a\d+|pa\d+|self|il2c_f\d+)\b")
FLAG = re.compile(r"^(il2c_f\d+) = (-?\d+);$")


def _exits(lst, out=None):
    """The breaks of a loop body: [(list, index)]."""
    return loopturn._breaks(lst)


def _texts(lst):
    return "\n".join(degoto.emit(lst))


def _flagged(lst, i):
    """`f = 0; loop; if (f != 0) { A } else { B }`: (index of the first, behind the last, f, A, B)."""
    if i + 1 >= len(lst) or lst[i + 1].kind != "if":
        return None
    n = lst[i + 1]
    m = re.match(r"^(il2c_f\d+) (!=|==) 0$", degoto._strip(n.cond).replace("(int)", ""))
    if not m:
        return None
    f, a, b = m.group(1), list(n.then), list(n.els or [])
    if m.group(2) == "==":
        a, b = b, a
    for k in range(i - 1, max(-1, i - 5), -1):
        x = lst[k]
        if x.kind == "stmt" and x.text == "%s = 0;" % f:
            return k, i + 2, f, a, b
        if x.kind != "stmt" or not (ASG.match(x.text) or DECL.match(x.text)):
            return None
    return None


def _value(arm, r):
    """(the statements ahead, the value) of a list that ends in `r = E;`, or None."""
    if arm and arm[-1].kind == "stmt":
        m = ASG.match(arm[-1].text)
        if m and m.group(1) == r:
            return arm[:-1], m.group(2)
    return None


def _sets(x):
    t = _texts(x if isinstance(x, list) else [x])
    return set(re.findall(r"(?m)(?:^\s*|[(,] ?)(t\d+|a\d+|pa\d+|il2c_f\d+) (?:[-+*/|&^]|<<|>>)?= ", t))


def one(u, lst, i, w, path, name, plain):
    """The loop lst[i] as a call: (from, to, the new statements, the function's text), or None."""
    after, _d = branchform.liveness(u)
    fl = _flagged(lst, i)
    lo, hi, f, A, B = fl or (i, i + 1, None, [], [])
    w = copy.deepcopy(w)
    once = w.kind == "do" and w.cond in ("0", "false")
    if once:                                        # (a block with ways out, no loop)
        return None
    if w.kind == "for" and w.text.strip() == ";;" or w.cond in FOREVER:
        its = loopturn.ends(w.body)
    else:
        its = list(w.body)
    ex = _exits(its)
    if not ex or any(x.kind == "ret" for _l, _i, x, _p in walk_nodes(its)):
        return None
    region = lst[lo:hi]
    if FRAME.search(_texts(region)):
        return None
    live = after[id(lst[hi - 1])]
    out = [v for v in sorted(_sets(region)) if v in live]
    asks = None
    if f and (len(out) != 1 or out[0] not in _sets(A) | _sets(B) and any(x.kind == "ret" for _l, _i, x, _p in walk_nodes(A + B)) or
              not (_value(A, out[0]) or _value(B, out[0]))):
        asks, hi = lst[i + 1], i + 1                # (whether it was found is all it says: the function returns that)
        out = [v for v in sorted(_sets(lst[lo:hi]) - {f}) if v in after[id(lst[i])]]
        if out or any(f in VARS.findall(_texts([x])) for x in lst[i + 2:]):
            return None
        region = lst[lo:hi]
        out, A, B = [f], [N("stmt", text="%s = true;" % f)], [N("stmt", text="%s = false;" % f)]
    if len(out) != 1:
        return None
    r = out[0]
    typ = "bool" if asks else u.type(r) or ("int" if re.search(r"\bint %s\b" % r, u.sig) else None)
    if not typ:
        return None
    # what r is when a way out does not set it
    given = None
    k = lo - 1
    while k >= 0 and lst[k].kind == "stmt" and given is None:
        m = ASG.match(lst[k].text)
        if not m and not DECL.match(lst[k].text):
            break
        if m and m.group(1) == r:
            e = m.group(2)
            if "*(" in e or CALL.search(e) or set(VARS.findall(e)) & (_sets(region) | {
                    ASG.match(x.text).group(1) for x in lst[k + 1:lo] if x.kind == "stmt" and ASG.match(x.text)}):
                break
            given = k, e
        elif m and r in VARS.findall(m.group(2)):
            break
        k -= 1
    used = [False]
    code = [0]

    def way(arm):
        """An arm's statements that end in a break, as they return."""
        if f:
            z = [x for x in arm if not (x.kind == "stmt" and x.text == "%s = 1;" % f)]
            hit = len(z) != len(arm)
            arm = z + copy.deepcopy(A if hit else B)
            if arm and not falls(arm) or degoto._escapes(arm):
                return None
        got = _value(arm, r)
        if got:
            code[0] += bool(got[0])
            return got[0] + [N("ret", text="return %s;" % got[1])]
        if r in _sets(arm):
            if any(x.kind == "stmt" and (m := ASG.match(x.text)) and m.group(1) == r for x in arm):
                code[0] += 1
                return arm + [N("ret", text="return (%s)(%s);" % (typ, r))]
            return None
        if given is None or not plain:
            return None                            # (set ahead of the loop: a variable in the source too)
        used[0] = True
        code[0] += bool(arm)
        return arm + [N("ret", text="return %s;" % given[1])]
    inner = _sets(its)
    for l, j in ex:
        a = way(l[:j])
        if a is None:
            return None
        l[:j + 1] = a
    body = None
    if w.kind == "for" and w.text.strip() == ";;" or w.cond in FOREVER:
        z = its[-1]
        if z.kind == "if" and not z.els and not falls(z.then) and len(its) > 1 and not loopturn._own_continue(its):
            body = [N("do", cond=negate(z.cond), body=its[:-1])] + z.then
        else:
            body = [N("for", text=";;", body=its)]
    else:
        w.body = its
        end = way([])
        if end is None:
            return None
        body = [w] + end
    if not code[0] and not plain:
        return None
    t = _texts(body)
    held = [l for l, _i, x, _p in walk_nodes(body) if x.kind == "stmt" and (m := ASG.match(x.text)) and m.group(1) == r]
    if any(falls(l) for l in held):
        return None                                # (r changes on the way round)
    if r in VARS.findall(t) and len(re.findall(r"\b%s = " % r, t)) != len(held):
        return None
    prev = after.get(id(lst[lo - 1])) if lo else None
    outside = u.sig + "\n" + _texts([x for x in u.body])      # (names; a set inside the region only is a local of it)
    names = list(dict.fromkeys(VARS.findall(t)))
    setin = _sets(body)
    params, locs = [], []
    for v in names:
        whole = len(re.findall(r"\b%s = " % v, outside))
        here = len(re.findall(r"\b%s = " % v, _texts(region)))
        isparam = bool(re.search(r"\b%s\b" % v, u.sig))
        if v == f:
            return None
        if v == r:
            locs.append(v)
        elif isparam or whole > here or v not in setin:
            if prev is not None and not isparam and v in setin and v not in prev:
                locs.append(v)
            else:
                params.append(v)
        else:
            locs.append(v)
    types = {}
    for v in params + locs:
        ty = u.type(v)
        if not ty:
            m = re.search(r"([\w ]+\*?) ?\b%s\b" % v, u.sig)
            ty = m and m.group(1).strip()
        if not ty:
            return None
        types[v] = ty
    # the frame's locals: the function's own when nothing else names them, else handed over as references
    refs, whole, here = [], _texts(u.body), _texts(region)
    inside = {m.group(2) for _l, _i, x, _p in walk_nodes(body) if x.kind == "stmt" for m in [DECLV.match(x.text)] if m} | set(
        re.findall(r"(?m)^\s*(?:unsigned )?\w+\*? ?(\w+) = ", t))
    if any(v not in inside for v in BLOCK.findall(t)):
        return None
    params = [v for v in params if v not in inside]
    locs = [v for v in locs if v not in inside]
    where = {m.group(2): (m.group(1), m.group(3)) for d in u.decls for m in [DECLV.match(d)] if m}
    where.update({m.group(2): (m.group(1), m.group(3)) for _l, _i, x, _p in walk_nodes(u.body)
                  if x.kind == "stmt" and x.text for m in [DECLV.match(x.text)] if m})
    own = []
    for v in dict.fromkeys(SLOT.findall(t)):
        if v in inside:
            continue
        if v not in where:
            return None
        n = len(re.findall(r"\b%s\b" % v, whole)) - sum(1 for _l, _i, x, _p in walk_nodes(u.body)
                                                       if x.kind == "stmt" and (m := DECLV.match(x.text)) and m.group(2) == v)
        if n == len(re.findall(r"\b%s\b" % v, here)) and any(DECLV.match(d) and DECLV.match(d).group(2) == v for d in u.decls):
            own.append(v)
            locs.append(v)
            types[v] = where[v][0]
        else:
            refs.append(v)
            types[v] = where[v][0]
    taken = {v for v in params if re.search(r"&\(?%s\b" % v, t)}
    fdims = {v: where[v][1] for v in own + refs}
    decls = ["    %s %s%s;" % (types[v], v, fdims.get(v, "")) for v in locs]
    takes = ["%s%s %s" % (types[v], "&" if v in taken else "", v) for v in params] + [
        "%s (&%s)%s" % (types[v], v, fdims[v]) if fdims[v] else "%s& %s" % (types[v], v) for v in refs]
    fn = "static __forceinline %s %s(%s)\n{\n%s\n}\n" % (typ, name, ", ".join(takes) or "void", "\n".join(decls + degoto.emit(body)))
    for v in own:
        u.decls = [d for d in u.decls if not (DECLV.match(d) and DECLV.match(d).group(2) == v)]
    call = "%s(%s)" % (name, ", ".join(params + refs))
    if asks:
        n = copy.deepcopy(asks)
        c = degoto._strip(n.cond).replace("(int)", "")
        n.cond = call if c.endswith("!= 0") else "!" + call
        return lo, i + 2, [n], fn
    call = N("stmt", text="%s = %s;" % (r, call))
    new = [call]
    a, b = lo, hi
    if given is not None and used[0]:
        if any(r in VARS.findall(_texts([x])) for x in lst[given[0] + 1:lo]):
            return None
        new = lst[given[0] + 1:lo] + new
        a = given[0]
    if f:
        new = [x for x in new]
    return a, b, new, fn


def calls(text, plain=False):
    """The text with its returning loops as inline functions, or None."""
    if not ON or "break;" not in text:
        return None
    try:
        u = branchform.Unit(text)
    except degoto.Fail:
        return None
    m = re.search(r"\bFUN_([0-9a-f]{8})\(", u.sig)
    fns, n = [], 0
    while n < 8:
        for lst, i, w, path in walk_nodes(u.body):
            if w.kind in LOOPS:
                got = one(u, lst, i, w, path, "il2c_l%d_%s" % (n + 1, m.group(1)), plain)
                if got:
                    a, b, new, fn = got
                    lst[a:b] = new
                    fns.append(fn)
                    n += 1
                    break
        else:
            break
    if not fns:
        return None
    u.head = u.head.rstrip("\n") + "\n\n" + "\n".join(fns) + "\n"
    return u.text()


def plain(text):
    return calls(text, True)



if __name__ == "__main__":
    import sys
    print(calls(open(sys.argv[1]).read()))
