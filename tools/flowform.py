"""flowform.py: loops and branches of a goto-free lift as the source had them (il2c_lift.unit, /O2; docs/c2/lift2il.md).

c2 tests a loop's condition once ahead of the loop and once at its bottom, and the lift writes both. Where only the
bottom test comes back, loopform.fors makes one `for` of them; a loop with a second way out (a search, `a && b`) keeps
both, and cl then turns the wrong test around. Here:

  loopguard   `if (c) { for (;;) { A; if (b) break; S; if (!c) return; } R }`  ->  `while (c) { A; if (b) { R; break; } S }`
              and `while (c && b) S` where nothing is done between the two tests and nothing after the second
  pick        `t = &a; if (c) t = &b;`  ->  `if (!c) t = &a; else t = &b;`
"""
import copy
import os
import textre as re

import branchform, degoto, loopform
from degoto import N, falls, negate, walk_nodes

ASG = re.compile(r"^(t\d+|a\d+|pa\d+|v_\w+) = (.*);$")
DECL = re.compile(r"^(?!return\b)(?:struct \{[^}]*\}|(?:unsigned |signed )?\w+\*?) \w+(?:\[\d+\])*;$")
ON = os.environ.get("L2C_FLOWFORM", "1") == "1"
LOOPS = ("while", "for", "do")


def after(u, lst, k, path):
    """The statements control runs through behind lst[k], up to a return (through the ends of the ifs around it), or None
    when it gets to a loop's end or a switch's."""
    out = []
    while True:
        for x in lst[k + 1:]:
            out.append(x)
            if not degoto.node_falls(x):
                return out if x.kind == "ret" else None
        if not path:
            return out + [N("ret", text="return;")] if u.ret() == "void" else None
        n, _role, up = path[-1]
        if n.kind != "if":
            return None
        k, lst, path = degoto._idx(up, n), up, path[:-1]


def same(a, b):
    """Are two statement lists one another's copies, but for the names of the values they set themselves?"""
    def canon(lst):
        t, names = "\n".join(degoto.emit(lst)), {}
        for m in re.finditer(r"(?m)^\s*(t\d+) = ", t):
            names.setdefault(m.group(1), "T%d" % len(names))
        first = {}
        for m in re.finditer(r"(?m)^\s*(?:(t\d+) = )?(.*)$", t):      # (a value read before it is set: another one)
            for v in re.findall(r"\bt\d+\b", m.group(2)):
                first.setdefault(v, "read")
            if m.group(1):
                first.setdefault(m.group(1), "set")
        return re.sub(r"\bt\d+\b", lambda m: names[m.group(0)] if first.get(m.group(0)) == "set" else m.group(0), t)
    return canon(a) == canon(b)


def _starts(ahead, names):
    """{variable: its value as a sum} of the names whose last assignment stands right ahead (nothing in between that
    changes what it reads)."""
    out, seen = {}, set()
    for x in reversed(ahead):
        m = x.kind == "stmt" and ASG.match(x.text)
        if not m:
            break
        v, e = m.groups()
        used = set(loopform.NAME.findall(e))
        if v in names and v not in seen and not used & seen and "*(" not in e and not branchform.CALL.search(e):
            out[v] = loopform.lin(e)
        seen.add(v)
    return out


def _sets(lst):
    return {m.group(1) for _l, _i, x, _p in walk_nodes(lst) if x.kind == "stmt" for m in [ASG.match(x.text)] if m}


def _breaks(lst):
    """The breaks of lst's own loop: [(list, index)]."""
    out = []
    for k, x in enumerate(lst):
        if x.kind == "break":
            out.append((lst, k))
        elif x.kind == "if":
            out += _breaks(x.then) + _breaks(x.els or [])
    return out


def _last(lst):
    while lst and lst[-1].kind == "if" and not lst[-1].els:
        lst = lst[-1].then
    return lst[-1].kind if lst else None


def _unnest(body):
    """`X; if (a) { Y; if (b) continue; } break;` at a body's end: `X; if (!a) break; Y; if (!b) break;`."""
    body, out = list(body), []
    while len(body) > 1 and body[-1].kind in ("break", "ret") and body[-2].kind == "if" and not body[-2].els and \
            body[-2].then and _last(body[-2].then) == "continue":
        n, leave = body[-2], body[-1]
        out += body[:-2] + [N("if", cond=negate(n.cond), then=[copy.deepcopy(leave)])]
        if len(n.then) == 1:
            return out
        body = n.then + [leave]
    return out + body


def _own_continue(lst):
    return any(x.kind == "continue" or x.kind in ("if", "switch") and any(_own_continue(s) for _r, s in degoto.children(x))
               for x in lst)


def _loop(u, outer, k, node, inner, j, path):
    """The loop inner[j], guarded by the if `node` at outer[k]: the statements to put for the if, or None."""
    w, pre, rest = inner[j], inner[:j], inner[j + 1:]
    body = _unnest(w.body) if w.kind == "for" else list(w.body)
    if _own_continue(body) or w.kind == "for" and w.text.strip() != ";;":
        return None
    end = body[-1] if body else None
    if w.kind == "do":
        if w.cond not in ("1", "true") or not body:
            return None
    if end is None or end.kind != "if" or end.els or falls(end.then) or len(body) < 2:
        return None
    c = negate(end.cond)
    names = set(loopform.NAME.findall(c)) | set(loopform.NAME.findall(node.cond))
    sub = {v: s for v, s in _starts(outer[:k] + pre, names).items()}
    u.consts = loopform._consts(u)
    if branchform._norm(c) != branchform._norm(node.cond):
        a, b = loopform._key(c, u, sub), loopform._key(node.cond, u, sub)
        if not a or a != b:
            return None
    aft = after(u, outer, k, path)
    if rest and rest[-1].kind == "ret" and aft is not None and same(rest, aft):
        rest = []                                  # (c2's or the lift's copy of what follows)
    leave = end.then
    if len(leave) == 1 and leave[0].kind == "break":
        if rest:
            return None
    elif leave[-1].kind != "ret" or aft is None or not same(leave, aft):
        return None
    # what stands between the guard and the loop: in the loop when it reads memory, else ahead of it
    changed = _sets(body)
    ahead, into = [], []
    for x in pre:
        m = x.kind == "stmt" and ASG.match(x.text)
        if x.kind == "stmt" and DECL.match(x.text):
            ahead.append(x)
            continue
        if not m or branchform.CALL.search(x.text):
            return None
        still = m.group(1) not in changed and m.group(1) not in names and \
            not set(loopform.NAME.findall(m.group(2))) & changed
        if "*(" not in m.group(2) and not (still and re.search(r" [-+*/] ", m.group(2))):
            ahead.append(x)
        elif not still or "*(" in m.group(2) and loopform.effects(body):
            return None
        else:
            into.append(x)
    body = body[:-1]
    out = [x for x in rest]
    if not out or falls(out):
        out = out + [N("break")]
    if degoto._escapes(rest):
        return None
    for b, i in reversed(_breaks(body)):
        b[i:i + 1] = copy.deepcopy(out)
    cond = c
    if w.kind == "while" and w.cond not in ("1", "true"):
        if not into and len(out) == 1 and out[0].kind == "break":
            cond = degoto._and(c, w.cond)
        else:
            body.insert(0, N("if", cond=negate(w.cond), then=copy.deepcopy(out)))
    return ahead + [N("while", cond=cond, body=into + body)]


def guards(u):
    done = False
    while True:
        for lst, i, n, path in list(walk_nodes(u.body)):
            if n.kind != "if" or n.els:
                continue
            j = next((j for j, x in enumerate(n.then) if x.kind in LOOPS), None)
            if j is None:
                continue
            new = _loop(u, lst, i, n, n.then, j, path)
            if new:
                lst[i:i + 1] = new
                done = True
                break
        else:
            return done


def loopguard(text):
    """The text with its guarded loops rewritten, or None."""
    if "if (" not in text or "while (" not in text and "for (;;)" not in text:
        return None
    return branchform._tree(guards)(text)



ADDR = re.compile(r"^(t\d+) = \(int\)\(\(int\)&(\w+(?:\[\d+\])?)\);$")


def picks(u):
    """`t = &a; if (c) t = &b;` is c2's code for `!c ? &a : &b` (std::max and min on two locals): the address set ahead of
    the test is the arm that was written first; written as it stands, cl sets the other one ahead."""
    done = False
    for lst, _i, n, _path in list(walk_nodes(u.body)):
        if n.kind != "if" or n.els or len(n.then) != 1 or n.then[0].kind != "stmt":
            continue
        b, i = ADDR.match(n.then[0].text), degoto._idx(lst, n)
        for j in range(i - 1, max(-1, i - 4), -1) if b else ():
            a = lst[j].kind == "stmt" and ADDR.match(lst[j].text)
            if a and a.group(1) == b.group(1):
                if not any(re.search(r"\b%s\b" % a.group(1), t) for t in [n.cond] + degoto.emit(lst[j + 1:i])):
                    n.cond, n.els, n.then = negate(n.cond), n.then, [lst[j]]
                    del lst[j]
                    done = True
                break
            if lst[j].kind != "stmt":
                break
    return done


def pick(text):
    """The text with its choices between two locals' addresses written so, or None."""
    return branchform._tree(picks)(text) if " = (int)((int)&" in text else None


def first(text):
    """il2c_lift's last step on the version that goes first."""
    if not ON or len(text) > 60000:
        return None
    old = text
    for f in (loopguard, pick):
        try:
            text = f(text) or text
        except degoto.Fail:                          # (a text with gotos)
            pass
    return text if text != old else None
