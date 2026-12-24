"""valplace.py: where a value of the source was worked out, for two shapes the lifter's text spreads over several places.

header(text): a pointer read from memory whose uses before its last one all lie below it, the last one being the step down
itself:

    t1 = *(int*)(o + 60);                                   t2 = *(int*)(o + 60) - 24;
    n = *(int*)(t1 - 20) - *(int*)(t1 - 24);        ->      n = *(int*)(t2 + 4) - *(int*)t2;
    t2 = t1 - 24;

The source had one pointer (`Rec* v = (Rec*)(o->end - 24)`, `v = &list->back()`); c2 folds the step into the reads near it
and leaves the subtraction where its scheduler put it.

parts(text): three (or two) neighbouring floats worked out the same way and stored in a row, the first of them written into
its store while the others have a name: all have one (`d.x = a.x - b.x; d.y = ..; d.z = ..; out[0] = d.x; ..`).
"""
import textmemo
import textre as re

_STEP = re.compile(r"^( +)(t\d+) = \(int\)\((t\d+) ([-+]) \(int\)\(?(-?\d+)\)?\);$")
_FT = re.compile(r"^( +)(t\d+) = (?:\(float\))?\((.*)\);$|^( +)(t\d+) = ([^;]* [-+*/] [^;]*);$")
_FSTORE = re.compile(r"^( +)(\*\(float\*\)\([^;=]*\)) = ([^;]*);$")


def _bodies(L):
    """(first, last) line numbers of the function bodies: `{` in column 0 to `}` in column 0"""
    at = None
    for q, l in enumerate(L):
        if l == "{":
            at = q
        elif l == "}" and at is not None:
            yield at, q
            at = None


@textmemo.memo
def header(text):
    if not re.search(r"(?m)^ +t\d+ = \(int\)\(t\d+ [-+] ", text):
        return text
    L, done = text.split("\n"), set()
    for lo, hi in list(_bodies(L)):
        for q in range(lo, hi):
            m = _STEP.match(L[q])
            if not m:
                continue
            ind, b, a, k = m.group(1), m.group(2), m.group(3), int(m.group(5)) * (-1 if m.group(4) == "-" else 1)
            word = re.compile(r"\b%s\b" % a)
            use = [x for x in range(lo, hi + 1) if word.search(L[x]) and not re.match(r"^ +int %s;$" % a, L[x])]
            if k >= 0 or a == b or len(use) < 3 or use[-1] != q:
                continue
            d = use[0]
            dm = re.match(r"^( +)%s = \(int\)\((.*)\);$" % a, L[d])
            if not dm or dm.group(1) != ind or not dm.group(2).startswith("*(int*)") or word.search(dm.group(2)):
                continue
            if any(l.strip() and len(l) - len(l.lstrip()) < len(ind) for l in L[d:q]):
                continue
            if any(re.search(r"\b%s\b" % b, l) for l in L[d:q]):
                continue
            ok = re.compile(r"\(char\*\)\((?:\(int\)\()?%s\)?\) - (\d+)" % a)
            if any(len(word.findall(L[x])) != len(ok.findall(L[x])) for x in use[1:-1]):
                continue
            if min(-int(n) - k for x in use[1:-1] for n in ok.findall(L[x])) < 0:
                continue                          # (below the new pointer too: some other object's)

            def f(x, b=b, k=k):
                n = -int(x.group(1)) - k
                return "(char*)(%s)" % b + (" + %d" % n if n else "")
            for x in use[1:-1]:
                L[x] = ok.sub(f, L[x])
            L[d] = "%s%s = (int)((int)(%s) - (int)%d);" % (ind, b, dm.group(2), -k)
            L[q] = "\0"
            done.add(a)
        for q in range(lo, hi):
            if any(L[q].strip() == "int %s;" % a for a in done):
                L[q] = "\0"
        done.clear()
    return "\n".join(l for l in L if l != "\0")


@textmemo.memo
def parts(text):
    L, n = text.split("\n"), 0
    for q in range(2, len(L) - 1):
        s = _FSTORE.match(L[q] or "")
        if not s or not re.search(r" [-+*/] ", re.sub(r"\([^()]*\) [-+] \d+", "", s.group(3))) or "->" in s.group(3):
            continue
        k, names = q + 1, []
        while k < len(L):
            x = _FSTORE.match(L[k])
            if not x or x.group(1) != s.group(1) or not re.match(r"^t\d+$", x.group(3)):
                break
            names.append(x.group(3))
            k += 1
        at = q - len(names)
        defs = [_FT.match(l) for l in L[at:q]]
        if not names or not all(defs) or [d.group(2) or d.group(5) for d in defs] != names or \
                any((d.group(1) or d.group(4)) != s.group(1) for d in defs):
            continue
        shape = lambda e: re.sub(r"\d+", "#", re.sub(r"\(float\)|\(char\*\)|\(int\)|[() ]| [-+] \d+(?=\))", "", re.sub(r" [-+] \d+(?=\))", "", e)))
        if any(shape(d.group(0).split(" = ", 1)[1].rstrip(";")) != shape(s.group(3)) for d in defs):
            continue
        n += 1
        L[at] = "%sfloat fx%d = %s;\n%s" % (s.group(1), n, s.group(3), L[at])
        L[q] = "%s%s = fx%d;" % (s.group(1), s.group(2), n)
    return "\n".join(L)


_FDEF = re.compile(r"^( +)(?:float )?(t\d+|fx\d+) = ([^;]*);$")
_FIELD = "xyzw"


def _numbers(e):
    """e without the numbers added to its addresses, and those numbers (0 where none is written)"""
    e = re.sub(r"\(float\)|\(char\*\)|\(int\)", "", e)
    e = re.sub(r"\*\(float\*\)\(*(&?\w+)\)*(\[\d+\])?(?: ([-+]) (\d+)\))?", lambda m: "<%s%s%d>" % (
        m.group(1), "@", int((m.group(3) or "") + (m.group(4) or "0")) + 4 * int((m.group(2) or "[0]")[1:-1])), e)
    return re.sub(r"[() ]", "", re.sub(r"@-?\d+", "@", e)), [int(x) for x in re.findall(r"@(-?\d+)", e)]


def _group(L, q, hi, plain, far):
    """[(name, field)] of the floats worked out like the one line q sets, from the places next to its own: in the statements
    right after it, or (far) in the 14 after it in the same block"""
    first = _FDEF.match(L[q])
    calls = lambda e: "->" in e or re.search(r"\w\(", re.sub(r"\((?:float|int|char\*)\)", "", e))
    if not first or calls(first.group(3)):
        return []
    s0, n0 = _numbers(first.group(3))
    if not n0 or not (plain or re.search(r"[-+*/]", s0)):
        return []
    run = {0: (first.group(2), n0)}
    for k in range(q + 1, min(hi, q + 15)):
        l = L[k]
        if not l.startswith(first.group(1)) or l[len(first.group(1)):][:1] in " }" or l.endswith("{"):
            break
        m = _FDEF.match(l)
        if not m or calls(m.group(3)):
            if far:
                continue
            break
        s, num = _numbers(m.group(3))
        d = {b - a for a, b in zip(n0, num)} if s == s0 else {None}
        step = max(d - {0, None}, key=abs, default=None)
        if step and not d - {0, step} and step % 4 == 0 and abs(step) <= 12 and step // 4 not in run:
            run[step // 4] = (m.group(2), num)
    lo = min(run)
    while lo + 1 in run and lo < 0:
        lo += 1
    if lo:                                        # (0 is not reached without a gap)
        return []
    lo = 0
    while lo - 1 in run:
        lo -= 1
    out = []
    while lo + len(out) in run and len(out) < 4:
        out.append((run[lo + len(out)][0], _FIELD[len(out)]))
    return out


@textmemo.memo
def vectors(text, least=3, plain=False, far=False):
    """`t1 = a[0] - b[0]; t2 = a[1] - b[1]; t3 = a[2] - b[2];`, three floats worked out alike from neighbouring places: the
    components of one local vector. c2 gives a local's fields registers of their own and keeps their order; three float
    variables that are each read once it folds into the reader, one before the other. plain: also floats that are only
    read from memory."""
    L, n = text.split("\n"), 0
    for lo, hi in list(_bodies(L)):
        for q in range(lo + 1, hi):
            run = _group(L, q, hi, plain, far)
            names = [r[0] for r in run]
            if len(run) < least or len(set(names)) != len(names):
                continue
            body = "\n".join(L[lo:hi])
            if not all(len(re.findall(r"(?m)^ +(?:float )?%s = " % t, body)) == 1 and "&" + t not in body and
                       (t[0] == "f" or re.search(r"(?m)^ +float %s;$" % t, body)) for t in names):
                continue
            n += 1
            for x in range(lo, hi):
                for t, f in run:
                    if t not in L[x]:
                        continue
                    if L[x].strip() == "float %s;" % t:
                        L[x] = "\0"
                    else:
                        L[x] = re.sub(r"(?:^( +)float )?\b%s\b" % t, lambda m: (m.group(1) or "") + "fv%d.%s" % (n, f), L[x])
            L[lo] += "\n    struct { float %s; } fv%d;" % (", ".join(_FIELD[:len(run)]), n)
    return "\n".join(l for l in L if l != "\0")


def first(text):
    """The rules that never took a match away from the version tried first (Spore: 24 of 3,698 functions changed, 3 of them
    matches now)."""
    if "float" in text:
        text = vectors(parts(text))
    return header(text)


def versions(text):
    """[(name, text)] the wider readings, for the search"""
    if "float" not in text:
        return []
    out = []
    for n, x in (("vec3", vectors(parts(text), 3, False, True)), ("vec2", vectors(parts(text), 2, False, True)), ("vecload", vectors(text, 3, True, True))):
        if x != text and x not in [t for _n, t in out]:
            out.append((n, x))
    return out
