"""inplace.py: where a lifted unit keeps a load in a variable that the source read in place, or read once where the
source read twice (il2c_lift.unit's `+inplace` / `+reread` variants).

The lifter names every register web, so a value the code loaded once is one variable however the source wrote it.
MSVC's IL of the source differs in two ways that c2 can carry into the bytes (work/ilcheck issues.py, "load kept in a
variable vs read in place", "MSVC IL has a copy the lifted IL lacks"):
  in_place  `t = p->f; .. t .. t ..` where the source wrote `p->f` at each use: c2 finds the common load itself (no
            store or call between), and each use's place in the tree is the source's (Spore 00a4f0b0's argument).
  reread    `a = p->f; b = a;` where the source read the field into each of two locals (`first = list.next; node =
            anchor->next`, Spore 00a80b80): the second is a load of its own.
Both only where nothing between can change the location: no call, no store through a pointer, no write of a variable
the address is made from.
"""
import textmemo
import textre as re

DEF = re.compile(r"^(\s+)(t\d+) = (.+);$")
DECL = re.compile(r"^\s+(?:unsigned |signed )?(?:int|char|short|bool) (t\d+);$")
# a plain load of a non-float: `(int)(*(int*)(ADDR))` (ADDR names variables, never a call)
LOAD = re.compile(r"^\((?:unsigned |signed )?(?:int|char|short)\)\(\*\((?:unsigned |signed )?(?:int|char|short)\*\)(\(.*\))\)$")
CTL = re.compile(r"^\s*(?:if|while|for|switch|do|else|case|default|\}|\{|L\w+:|goto|break|continue|return)\b|^\s*[{}]")
TOK = re.compile(r"\b(?:t\d+|v_l\w+|a\d+|p?a\d+|self|this|rp_\w+)\b")


def _calls(s):
    import foldtmp
    return foldtmp.calls(s)


def _blocks(s, names):
    """Whether statement s may change a load of an address made of `names`: a call, a store through a pointer, an
    increment through one, or a write of one of the names."""
    if "__asm" in s or "volatile" in s or _calls(s):
        return True
    m = re.match(r"^\s+([^;=]*?) (?:[-+*/|&^]|<<|>>)?= (?!=)", s)
    if not m:
        return not re.match(r"^\s*;?$", s)       # (anything but an assignment: a statement we do not reason about)
    lhs = m.group(1).strip()
    if "*" in lhs or "[" in lhs or "." in lhs or "->" in lhs:
        return True
    return lhs in names


def _load(e):
    m = LOAD.match(e)
    if not m or _calls(e) or "volatile" in e or "&" in e:
        return None
    return m.group(1)


@textmemo.memo
def reread(text):
    """`t2 = (int)(t1);` with t1 a load a few plain statements above: the load again."""
    ls = text.split("\n")
    for k, l in enumerate(ls):
        m = re.match(r"^(\s+)(t\d+) = \(int\)\((t\d+)\);$", l)
        if not m:
            continue
        ind, tx, ty = m.groups()
        j = k - 1
        while j >= 0:
            d = DEF.match(ls[j])
            if d and d.group(2) == ty:
                break
            if not ls[j].startswith(ind) or ls[j][len(ind)] == " " or CTL.match(ls[j]):
                j = -1
                break
            j -= 1
        if j < 0 or d.group(1) != ind:
            continue
        a = _load(d.group(3))
        if a is None:
            continue
        names = set(TOK.findall(a)) | {ty}
        if any(_blocks(ls[q], names) and not DEF.match(ls[q]) or
               DEF.match(ls[q]) and (DEF.match(ls[q]).group(2) in names or _calls(ls[q]))
               for q in range(j + 1, k)):
            continue
        ls[k] = "%s%s = %s;" % (ind, tx, d.group(3))
    return "\n".join(ls)


@textmemo.memo
def in_place(text, nested=False):
    """`t = (int)(*(int*)(A));` read two or more times in the statements right after it (the last of them may be an
    `if` / `return` / `switch`), nothing between changing A's location: A at each use."""
    for _ in range(200):
        new = _in_place1(text, nested)
        if new is None:
            return text
        text = new
    return text


def _in_place1(text, nested=False):
    """One load written at its uses; nested: the uses may also stand in the `if` blocks that follow (every statement
    between, on any path, leaves the location alone)."""
    ls = text.split("\n")
    occ = {}
    for l in ls:
        for x in re.findall(r"\bt\d+\b", l):
            occ[x] = occ.get(x, 0) + 1
    for k, l in enumerate(ls):
        m = DEF.match(l)
        if not m:
            continue
        ind, t, e = m.groups()
        a = _load(e)
        if a is None or t in a:
            continue
        decl = [q for q, x in enumerate(ls) if t in x and DECL.match(x) and DECL.match(x).group(1) == t]
        if len(decl) != 1:
            continue
        names = set(TOK.findall(a))
        uses, q, ok = [], k + 1, True
        left = occ[t] - 2                         # (its declaration and this definition)
        while left > 0 and q < len(ls):
            s = ls[q]
            if not s.strip():
                q += 1
                continue
            same = s.startswith(ind) and (nested or s[len(ind)] != " ")
            n = len(re.findall(r"\b%s\b" % t, s))
            if not same:
                ok = False
                break
            if re.match(r"^\s+%s [-+*/|&^]?= " % t, s) or re.search(r"&\(?%s\b" % t, s):
                ok = False
                break
            if nested and re.match(r"^\s+(?:(?:\} else )?if \(.*\) \{|\} else \{|\})$", s) and not _calls(s):
                uses += [q] if n else []
                left -= n
                q += 1
                continue
            if CTL.match(s):
                if n and n == left and re.match(r"^\s+(?:if \(|return |switch \()", s) and \
                        not re.search(r"&&|\|\||\?", s):
                    uses.append(q)
                    left = 0
                else:
                    ok = False
                break
            if n:
                uses.append(q)
                left -= n
                # a statement that reads t and stores: the store is after the read, fine when it is the last use
                if left > 0 and _blocks(s, names):
                    ok = False
                    break
            elif _blocks(s, names):
                ok = False
                break
            q += 1
        if not ok or left or len(uses) < 1 or sum(len(re.findall(r"\b%s\b" % t, ls[u])) for u in uses) < 2:
            continue
        for u in uses:
            ls[u] = re.sub(r"\b%s\b" % t, lambda _m: "(" + e + ")", ls[u])
        return "\n".join(x for q, x in enumerate(ls) if q not in (k, decl[0]))
    return None
