"""schedfix2: more of what the order of a function's instructions says about its source (after argref.py).

Text -> text readings (each returns the text as it was where its shape is not there), and evidence(): which of them the
original's own machine code asks for. Every one was found on a function whose C++ differed from the target in order only.
"""
import textre as re

_FADDR = r"&(?:fr\d+\.)?(v_l\d+)(?:\[(\d+)\])?"
_FST = re.compile(r"^( +)\(?\*\(((?:unsigned )?\w+)\*\)(?:\(\(char\*\)(%s) \+ (\d+)\)|(%s))\)? (\||\+|&)?= (.*);$" % (
    _FADDR.replace("(v_l", "(?:v_l").replace("(\\d+)", "\\d+"), _FADDR.replace("(v_l", "(?:v_l").replace("(\\d+)", "\\d+")))
_DEF = re.compile(r"^( +)(t\d+) = (.*);$")


def _frame_at(e, off):
    m = re.match(_FADDR, e)
    return (re.match(r"&((?:fr\d+\.)?v_l\d+)", e).group(1), int(m.group(2) or 0) * 4 + int(off or 0))


def _pure(e):
    return not re.search(r"\bFUN_|->|\+\+|--|(?<![=!<>])=(?!=)|__cdecl|\bnew\b", e)


def frame_order(text, which=None):
    """A local structure filled field by field (`m.flags = 0; m.count = 0; m.pos = *g; m.scale = 1.0f;`): the scheduler
    interleaves the constants with the loads, the source names the fields in order. Each run of stores to the frame is
    written in the order of the addresses, every value where it is stored (Spore 00e67510, 00bd6590). which: only the
    n-th run that changes (00653110)."""
    L, out, k, done, seen = text.split("\n"), [], 0, False, 0
    ptrs = set(re.findall(r"(?m)^ +(t\d+) = \(int\)\(\(int\)&", text))
    while k < len(L):
        m0 = _DEF.match(L[k]) or _FST.match(L[k])
        if not m0:
            out.append(L[k])
            k += 1
            continue
        ind, e, defs, sts, oth = m0.group(1), k, {}, [], []
        while e < len(L):
            s, d = _FST.match(L[e]), _DEF.match(L[e])
            if s and s.group(1) == ind and _pure(s.group(7)):
                sts.append((_frame_at(s.group(3) or s.group(5), s.group(4)), e, s))
            elif d and d.group(1) == ind and _pure(d.group(3)) and d.group(2) not in defs:
                defs[d.group(2)] = (e, d.group(3))
            else:
                break
            e += 1
        if e == k:
            out.append(L[k])
            k += 1
            continue
        keys = [a for a, _e, _s in sts]
        if len(sts) < 3 or len(set(keys)) != len(keys) or keys == sorted(keys) and not defs:
            out += L[k:e]
            k = e
            continue
        run, rest = "\n".join(L[k:e]), "\n".join(L[:k] + L[e:])
        new, left = [], []
        inl = {}
        for t, (q, x) in defs.items():
            const = re.match(r"^[()\w. *+-]*$", x) and not re.search(r"\*\(|\bt\d+\b", x) and not re.search(r"g_[0-9a-f]{8}", x)
            mem = "*(" in x
            used_out = len(re.findall(r"\b%s\b" % t, rest)) > 1
            base = re.findall(r"\bt\d+\b", x)
            if used_out or "v_l" in x or any(b in defs or b in ptrs for b in base) or (
                    mem and len(re.findall(r"\b%s\b" % t, run)) != 2):
                left.append((q, t))
                continue
            inl[t] = x
        if any("*(" in defs[t][1] and "v_l" in defs[t][1] for _q, t in left):
            out += L[k:e]
            k = e
            continue

        def sub(x):
            for _ in range(3):
                x = re.sub(r"\bt\d+\b", lambda m: "(%s)" % inl[m.group(0)] if m.group(0) in inl else m.group(0), x)
            return x
        # values that other values read first, addresses for the next call last
        first = [(q, t) for q, t in left if re.search(r"\b%s\b" % t, "\n".join(s.group(7) for _a, _e, s in sts))]
        last = [x for x in left if x not in first]
        new = [L[q] for q, _t in sorted(first)]
        for a, q, s in sorted(sts, key=lambda v: v[0]):
            new.append(L[q][:s.start(7)] + sub(s.group(7)) + ";")
        new += [re.sub(r"= (.*);$", lambda m: "= %s;" % sub(m.group(1)), L[q]) for q, _t in sorted(last)]
        if new != L[k:e]:
            seen += 1
            if which is None or which == seen:
                done = True
            else:
                new = L[k:e]
        out += new
        k = e
    frame_order.count = seen
    return "\n".join(out) if done else text


# ---- pieces
def _strip(e):
    """e without the casts to int and the parentheses around all of it."""
    e = e.strip()
    while True:
        m = re.match(r"^\((?:unsigned )?int\)", e)
        if m:
            e = e[m.end():].strip()
            continue
        if e.startswith("(") and _close(e, 0) == len(e) - 1:
            e = e[1:-1].strip()
            continue
        return e


def _close(s, at):
    """The index of the parenthesis that closes the one at s[at]."""
    d = 0
    for k in range(at, len(s)):
        if s[k] == "(":
            d += 1
        elif s[k] == ")":
            d -= 1
            if d == 0:
                return k
    return -1


def _args(s, at):
    """[(begin, end)] of the arguments of the call whose `(` is s[at]; and the index of its `)`."""
    e = _close(s, at)
    if e < 0:
        return [], -1
    out, d, b = [], 0, at + 1
    for k in range(at + 1, e):
        if s[k] in "([{":
            d += 1
        elif s[k] in ")]}":
            d -= 1
        elif s[k] == "," and d == 0:
            out.append((b, k))
            b = k + 1
    return (out + [(b, e)] if e > at + 1 else []), e


_LOAD = re.compile(r"^\*\(((?:unsigned )?\w+)\*\)\(\(char\*\)\((t\d+|\(int\)\((?:self|a\d+)\))\)(?: \+ (\d+))?\)$")


def _load(e):
    """(type, base, offset) where e is only a read of memory through a pointer."""
    m = _LOAD.match(_strip(e))
    return (m.group(1), m.group(2), int(m.group(3) or 0)) if m else None


def _mem(ty, b, k):
    return "*(%s*)((char*)(%s)%s)" % (ty, b, " + %d" % k if k else "")


def _sum(e):
    """(base, offset) of `(int)(B + (int)K)`."""
    m = re.match(r"^(t\d+|\(int\)\((?:self|a\d+)\)) \+ (?:\(int\))?\(?(\d+)\)?$", _strip(e))
    return (m.group(1), int(m.group(2))) if m else None


def _n(v, text):
    return len(re.findall(r"\b%s\b" % re.escape(v), text))


def _own(text):
    """Start of the function's own definition (the last one that has a body)."""
    ms = [m.start() for m in re.finditer(r"(?m)^[^\n;]*\bFUN_[0-9a-f]{8}\([^;\n]*\)(?: : [^\n]*)?\n\{", text)]
    return ms[-1] if ms else len(text)


def _top(text, decl):
    """decl put before the function and its helpers' bodies."""
    i = _own(text)
    return text[:i] + decl + text[i:]


def _drop(text, *vs):
    for v in vs:
        if _n(v, text) == 1:
            text = re.sub(r"(?m)^ +(?:unsigned )?\w+ %s;\n" % v, "", text)
    return text


def _between(ls, safe_store=True):
    """No call, jump or label in these lines."""
    return not any(re.search(r"\bFUN_|->|__cdecl|__stdcall|[{}]|\breturn\b|\bbreak\b|\bcontinue\b|\bgoto\b|^\s*\w+:", l) for l in ls)


# ---- the readings
def through_base(text):
    """`x = *(p + 40); q = p + 28; q->f(x)` is `q = p + 28; q->f(*(q + 12))`: a member's own method that hands on its own
    field. The load keeps its offset from q where c2 folds p + 28 late (Spore 00cd18a0, 00cf4ea0)."""
    L, n, k = text.split("\n"), 0, 0
    for k in range(len(L)):
        m = _DEF.match(L[k])
        s = m and _sum(m.group(3))
        if not s:
            continue
        q, (p, K) = m.group(2), s
        for j in range(k - 1, max(-1, k - 5), -1):
            d = _DEF.match(L[j])
            if not d or d.group(1) != m.group(1):
                break
            ld = _load(d.group(3))
            if ld and ld[1] == p and K <= ld[2] < K + 64 and K >= 4 and not re.search(r"\b%s\b" % d.group(2), "\n".join(L[j + 1:k + 1])):
                line = "%s%s = (int)(%s);" % (d.group(1), d.group(2), _mem(ld[0], q, ld[2] - K))
                L[j:k + 1] = L[j + 1:k + 1] + [line]
                n += 1
                break
    if not n:
        return text
    t = "\n".join(L)
    return re.sub(r"(?m)^( +)int& (ar\d+) = (t\d+);\n((?: +t\d+ = [^\n]*\n){0,2} +[^\n]*)\((?:\2)\)", r"\1\4(\3)", t)


_METH = re.compile(r"(?m)^struct (il2c_m\w+) \{\n    __forceinline (\w[\w ]*) f\(([^)\n]*)\) \{\n((?:        .*\n)*)    \}\n\};\n")


def own_field(text):
    """`x = *(p + 160); .. ((M*)(p + 160))->f(x)`: the method reads its own first field (a smart pointer's reset:
    `if (mp) { .. }`); then what stands between the load and the call comes first (Spore 00e9a0c0)."""
    done = False
    for m in list(_METH.finditer(text)):
        cls, _ret, ps, body = m.groups()
        names = [p.split()[-1] for p in ps.split(", ")] if ps else []
        calls = [c for c in re.finditer(r"\(\(%s\*\)" % cls, text)]
        if len(calls) != 1 or not names:
            continue
        a = calls[0].end()
        if text[a] != "(":
            continue
        e = _close(text, a)
        obj = text[a:e + 1]
        o = _sum(obj) or (_strip(obj), 0)
        if text[e + 1:e + 6] != ")->f(":
            continue
        args, z = _args(text, e + 5)
        if len(args) != len(names):
            continue
        for k, (b, f) in enumerate(args):
            v = text[b:f].strip()
            if not re.match(r"^t\d+$", v) or not re.match(r"^\s*int\b", ps.split(", ")[k]) or _n(v, text[_own(text):]) != 3:
                continue
            d = re.search(r"(?m)^ +%s = (.*);\n" % v, text[_own(text):])
            ld = d and _load(d.group(1))
            if not ld or ld[1] != o[0] or not 0 <= ld[2] - o[1] < 16 or ld[0] != "int":
                continue
            own = _own(text)
            s0, s1 = own + d.start(), own + d.end()
            if not s1 <= calls[0].start() or not _between(text[s1:text.rfind("\n", 0, calls[0].start()) + 1].split("\n")[:-1]) or \
                    re.search(r"(?m)^ +(?:\(?\*\()", text[s1:calls[0].start()]):
                continue
            x = text[:b] + "@@" + text[f:]
            x = re.sub(r"(?:, ?)?@@", "", x, count=1) if k else re.sub(r"@@(?:, )?", "", x, count=1)
            x = x[:s0] + x[s1:]
            off = ld[2] - o[1]
            np = ", ".join(p for q, p in enumerate(ps.split(", ")) if q != k)
            nb = "        int %s = *(int*)((char*)this%s);\n" % (names[k], " + %d" % off if off else "") + body
            x = x.replace(m.group(0), m.group(0).replace("f(%s)" % ps, "f(%s)" % np).replace(body, nb), 1)
            text = _drop(x, v) if v != names[k] else re.sub(r"(?m)^    int %s;\n" % v, "", x[_own(x):]).join(
                [x[:_own(x)], ""])
            done = True
            break
    return text


def struct_move(text, least=3):
    """Dwords loaded one after another and stored in a row, one side a local structure: one structure assignment (`Vec3 v
    = *p;`, `mPolicy = policy;`): its loads and stores are placed as one block (Spore 00ea6230, 00a67440)."""
    L, done, k, sizes = text.split("\n"), False, 0, set()
    at = lambda e: (lambda m: m and (m.group(1), int(m.group(2) or 0) * 4 + int(m.group(3) or 0), "&"))(
        re.match(r"^\*\(\w+\*\)(?:\(\(char\*\))?&((?:fr\d+\.)?v_l\d+)(?:\[(\d+)\])?(?: \+ (\d+)\))?$", _strip(e))) or (
            lambda l: l and (l[1], l[2], "*"))(_load(e)) or (
            lambda m: m and (m.group(1), 0, "&"))(re.match(r"^((?:fr\d+\.)?v_l\d+)$", _strip(e)))
    slots = {}
    h = re.search(r"struct il2c_fr0 \{\n((?:    int v_l\d+(?:\[\d+\])?;\n)+)\};", text)
    if h:                                                # fields of the frame structure, side by side
        o = 0
        for nm, n in re.findall(r"int (v_l\d+)(?:\[(\d+)\])?;", h.group(1)):
            slots["fr0." + nm] = o
            o += 4 * int(n or 1)
    fix = lambda a: ("fr0", slots[a[0]] + a[1], a[2]) if a and a[0] in slots else a
    while k < len(L):
        e, ld, st = k, {}, []
        while e < len(L) and L[e].strip() and _between([L[e]]) and len(L[e]) - len(L[e].lstrip()) == len(L[k]) - len(L[k].lstrip()):
            d = _DEF.match(L[e])
            s = re.match(r"^ +(.*?[\w)\]]) = (.*);$", L[e]) if not d else None
            if d and (a := fix(at(d.group(3)))):
                ld[d.group(2)] = (a, e)
            elif s and (a := fix(at(s.group(1)))):
                v = _strip(s.group(2))
                st.append((a, v, e))
            e += 1
        got = None
        val = {a[:2]: v for a, v, _e in st if a[2] == "&"}          # what a frame dword was given
        pair = []
        for a, v, q in st:
            if v in ld and ld[v][1] < q:
                pair.append((a, ld[v][0], q, ld[v][1]))
            elif a[2] == "*":
                f = [x for x, w, r in st if x[2] == "&" and w == v and r < q]
                if f:
                    pair.append((a, f[0], q, None))
        for a, b, q, r in pair:
            if a[2] == b[2] == "*" or a[2] == b[2] == "&":
                continue
            g = sorted((x for x in pair if x[0][0] == a[0] and x[1][0] == b[0] and x[0][1] - x[1][1] == a[1] - b[1]),
                       key=lambda x: x[0][1])
            g = [x for i, x in enumerate(g) if x[0][1] == g[0][0][1] + 4 * i]
            own = {x[2] for x in g} | {x[3] for x in g if x[3] is not None}
            mid = [L[i] for i in range(min(own), max(own)) if i not in own]
            if len(g) >= least and not any(_far_store(l) for l in mid):
                got = g
                break
        if got:
            n = len(got)
            (d0, do, dk), (s0, so, sk) = got[0][0], got[0][1]
            ind = re.match(r" *", L[k]).group(0)
            nm = lambda b, o, kind: "(il2c_sm%d*)%s" % (n, "((char*)(%s) + %d)" % (b, o) if kind == "*" else
                                                         "((char*)&%s + %d)" % (b, o))
            line = "%s*%s = *%s;" % (ind, nm(d0, do, dk), nm(s0, so, sk))
            gone = {x[2] for x in got}
            run = "\n".join(L)
            for x in got:
                if x[3] is not None:
                    t = _DEF.match(L[x[3]]).group(2)
                    if _n(t, run) == 3:
                        gone.add(x[3])
            put = max(x[2] for x in got) if sk == "&" else min(x[2] for x in got)
            new = []
            for i in range(k, e):
                if i == put:
                    new.append(line)
                if i not in gone:
                    new.append(L[i])
            L[k:e] = new
            sizes.add(n)
            done = True
            k += len(new)
            continue
        k = max(e, k + 1)
    if not done:
        return text
    return _top("\n".join(L), "".join("struct il2c_sm%d { int m[%d]; };\n" % (n, n) for n in sorted(sizes)))


_FARST = re.compile(r"^( +)(\*\(int\*\)\(\(char\*\)\((.*)\)(?: \+ \d+)?\)) = (.*);$")


_OST = re.compile(r"^( +)\*\((?:volatile )?((?:unsigned )?\w+)\*\)\((?:\(char\*\)\((.+?)\)|(op\d+|il2c_mp\d+))(?: \+ (\d+))?\) = (.*);$")


def object_order(text):
    """A constructor's fields set to constants, in the order they are declared: each run of such stores through one object is
    written in address order, float constants where they are stored (the scheduler moves the loads of float constants and
    the stores behind them; Spore 00f04740). A run ends at an integer kept in a variable: sorting those too was worse."""
    L, k, n = text.split("\n"), 0, 0
    base = {}
    for l in L:
        m = re.match(r"^ +char\* (op\d+|il2c_mp\d+) = \(char\*\)\((.+?)\)(?: \+ (\d+))?;$", l)
        if m:
            base[m.group(1)] = (_strip(m.group(2)), int(m.group(3) or 0))
    single = {v for v in re.findall(r"(?m)^ +(?:\w+ )+(t\d+);$", text) if len(re.findall(r"(?m)^ +%s = " % v, text)) == 1}
    const = {}
    for l in L:
        d = _DEF.match(l)
        if d and d.group(2) in single and not re.search(r"\*\(|\*\w|\bt\d+\b|\ba\d+\b|self|v_l|->|FUN_", d.group(3)):
            const[d.group(2)] = d.group(3)
    copy = {m.group(1): m.group(2) for l in L if (m := re.match(r"^ +(t\d+) = \(int\)\((t\d+)\);$", l)) and m.group(1) in single and m.group(2) in single}
    while k < len(L):
        e, st, keep, ind = k, [], [], re.match(" *", L[k]).group(0)
        while e < len(L) and L[e].startswith(ind) and L[e].strip():
            s, d = _OST.match(L[e]), _DEF.match(L[e])
            if s and s.group(1) == ind:
                b = base.get(s.group(4)) if s.group(4) else (_strip(s.group(3)), 0)
                v = _strip(re.sub(r"^(?:\((?:unsigned )?(?:int|char|short|float|bool)\))+", "", s.group(6)))
                if not b or not (v in const and s.group(2) == "float" or re.match(r"^\(?-?[\d.]+f?\)?$", v) or re.match(r"^(?:\(int\))?\(?g_[0-9a-f]{8}\)?$", v)):
                    break
                f = const[v] if v in const and s.group(2) == "float" else s.group(6)
                st.append((copy.get(b[0], b[0]), b[1] + int(s.group(5) or 0), s.group(2), f, b[0]))
            elif d and d.group(1) == ind and d.group(2) in const or re.match(r"^ +char\* (?:op|il2c_mp)\d+ = ", L[e]):
                keep.append(L[e])
            else:
                break
            e += 1
        offs = [x[1] for x in st]
        cut = next((i for i in range(len(st)) if offs[i] in offs[:i]), 0)      # the base's vtable, then this class's
        while cut and "g_" in st[cut - 1][3]:
            cut -= 1
        a, b2 = sorted(st[:cut], key=lambda x: x[1]), sorted(st[cut:], key=lambda x: x[1])
        if len(st) >= 3 and len({x[0] for x in st}) == 1 and len(set(offs[cut:])) == len(offs) - cut and len(set(offs[:cut])) == cut and \
                [x[1] for x in a + b2] != offs:
            L[k:e] = keep + ["%s*(%s*)((char*)(%s) + %d) = %s;" % (ind, t, b, o, v) for _r, o, t, v, b in a + b2]
            n += 1
        k = max(e, k + 1)
    return "\n".join(L) if n else text


def returned_struct(text):
    """`mPos = node->GetPosition();`: the fields of what a call's result points to, stored side by side, are one structure
    assignment (Spore 00f343a0: the next call's `this` is loaded after it)."""
    calls = set(re.findall(r"(?m)^ +(t\d+) = \(int\)(?:\(*\(C_\w+\*\)[^\n]*\)->)?FUN_[0-9a-f]{8}\([^\n]*;$", text))
    L, k, sizes = text.split("\n"), 0, set()
    while k < len(L) and calls:
        e, ld, st = k, {}, []
        while e < len(L) and L[e].strip() and _between([L[e]]):
            d, s = _DEF.match(L[e]), _FARST.match(L[e])
            if d and (a := _load(d.group(3))):
                ld[d.group(2)] = (a, e)
            elif s and (w := _load(s.group(2))):
                v = _strip(s.group(4))
                a, q = ld.get(v) or (_load(v), None)
                if a and a[1] in calls and a[0] == "int":
                    st.append((w, a, e, q, v))
            e += 1
        g = [x for x in st if x[1][1] == st[0][1][1] and x[0][1] == st[0][0][1]] if st else []
        own = {x[2] for x in g} | {x[3] for x in g if x[3] is not None}
        run = "\n".join(L[k:e])
        if len(g) >= 3 and [x[1][2] for x in g] == [4 * i for i in range(len(g))] and \
                [x[0][2] - g[0][0][2] for x in g] == [4 * i for i in range(len(g))] and all(
                    x[3] is None or _n(x[4], run) == 2 and _n(x[4], text) == 3 for x in g) and not any(
                    _far_store(L[i]) for i in range(min(own), max(own)) if i not in own):
            n = len(g)
            sizes.add(n)
            line = "%s*(il2c_rs%d*)((char*)(%s) + %d) = *(il2c_rs%d*)(%s);" % (
                re.match(" *", L[k]).group(0), n, g[0][0][1], g[0][0][2], n, g[0][1][1])
            at = min(own)
            L[k:e] = [x for i in range(k, e) for x in (([line] if i == at else []) + ([L[i]] if i not in own else []))]
            e -= len(own) - 1
        k = max(e, k + 1)
    if not sizes:
        return text
    return _top(object_inline("\n".join(L), True), "".join("struct il2c_rs%d { int m[%d]; };\n" % (n, n) for n in sorted(sizes)))


def release(text):
    """`mpX = 0; old->Release();` inside `if (old)`: a smart pointer's own reset(), which reads the member itself (Spore
    00bcb430: the value read before it stays apart)."""
    n, at = 0, _own(text)
    va = re.search(r"FUN_([0-9a-f]{8})", text[at:])
    head, own, decl = text[:at], text[at:], ""
    pat = re.compile(r"(?m)((?:^ +t\d+ = [^\n]*;\n){1,3})^( +)if \((?:\(int\))*\(?(t\d+)\)? != \(int\)0\) \{\n +(\*\(int\*\)\([^\n]*\)) = "
                     r"\(int\)\(\(int\)\(?0\)?\);\n +\(\((il2c_vc\d+)\*\)\((t\d+)\)\)->(s\d+)\(\);\n\2\}\n")
    for m in list(pat.finditer(own)):
        defs = [_DEF.match(l) for l in m.group(1).rstrip("\n").split("\n")]
        d = {x.group(2): x.group(3) for x in defs}
        root = lambda v: root(_strip(d[v])) if re.match(r"^t\d+$", _strip(d.get(v, ""))) else v
        v, w, mem = m.group(3), m.group(6), _load(m.group(4))
        r = root(v)
        if root(w) != r or not mem or r not in d or _load(d[r]) != mem:
            continue
        n += 1
        dead = [x.group(0) + "\n" for x in defs if x.group(2) in (v, w) and _n(x.group(2), own) == 2 + m.group(0).count(x.group(2)) - 1 and
                x.group(2) != r]
        pre = m.group(1)
        for x in dead:
            pre = pre.replace(x, "")
        rest = own.replace(m.group(0), "")
        if r in (v, w) and _n(r, rest) == 1:
            pre = "".join(l + "\n" for l in pre.rstrip("\n").split("\n") if not l.lstrip().startswith(r + " = "))
        nm = "il2c_rl%d_%s" % (n, va.group(1))
        decl += "struct %s { int p; __forceinline void f() { int q = p; if (q) { p = 0; ((%s*)(q))->%s(); } } };\n" % (nm, m.group(5), m.group(7))
        own = own.replace(m.group(0), "%s%s((%s*)((char*)(%s) + %d))->f();\n" % (pre, m.group(2), nm, mem[1], mem[2]), 1)
    if not n:
        return text
    return _drop(head + decl + own, *re.findall(r"(?m)^ +int (t\d+);$", own))


def doubles(text):
    """x87 values kept in variables are `double` (`double dy = a[1] - b[1]; return dy * dy + ..`): a float variable's sum
    squares its operands in the other order (Spore 010434c0)."""
    vs = [v for v in re.findall(r"(?m)^ +float (t\d+);$", text) if re.search(r"\b%s \* %s\b" % (v, v), text)]
    for v in vs:
        text = re.sub(r"(?m)^( +)float %s;$" % v, r"\1double %s;" % v, text)
        text = re.sub(r"(?m)^( +%s = )\(float\)" % v, r"\1(double)", text)
    return text


def doubles_last(text):
    vs = [v for v in re.findall(r"(?m)^ +float (t\d+);$", text) if re.search(r"\b%s \* %s\b" % (v, v), text)]
    if len(vs) < 2:
        return text
    v = vs[-1]
    text = re.sub(r"(?m)^( +)float %s;$" % v, r"\1double %s;" % v, text)
    return re.sub(r"(?m)^( +%s = )\(float\)" % v, r"\1(double)", text)


def _far_store(l):
    """A store that is not to a local or a parameter of the function."""
    if re.match(r"^ +(?:\w+ )*\w+\*? (?:__restrict )?\w+ = ", l):                 # a declaration
        return False
    return not _DEF.match(l) and bool(re.search(r"(?<![=!<>])=(?!=)", l)) and not re.match(
        r"^ +\(?\*\((?:unsigned )?\w+\*\)(?:\(\(char\*\))?&\(?(?:(?:fr\d+|o\d+)\.)?(?:v_l|a|x)\d+|^ +(?:\w+ )*(?:fr\d+\.)?(?:v_l|a|t|rs)\d+ [-+*]?= ", l)


def object_inline(text, near=False):
    """An object read ahead of other statements and used only as a later call's object: read in the call (`gTree->f(&r)`
    after `r = x`; Spore 00ec9a80). near: also one read right before its call."""
    L, done = text.split("\n"), False
    k = 0
    while k < len(L):
        lq = re.match(r"^( +)int\* (lq\d+) = \(int\*\)(.*);$", L[k])
        if lq and k + 1 < len(L) and re.match(r"^ +(t\d+) = \(int\)\(\*%s\);$" % lq.group(2), L[k + 1]):
            t = L[k + 1].split()[0]
            e = "*(int*)" + lq.group(3)
            n = 2
        else:
            m = _DEF.match(L[k])
            if not m or not (_load(m.group(3)) or re.match(r"^\*\(int\*\)\(?g_[0-9a-f]{8}\)?$", _strip(m.group(3)))):
                k += 1
                continue
            t, e, n = m.group(2), _strip(m.group(3)), 1
        j = k + n
        while j < len(L) and j < k + n + 8 and not re.search(r"\b%s\b" % t, L[j]):
            if not _between([L[j]]) or _far_store(L[j]):           # what it stores could be the object's own field
                break
            j += 1
        if j == k + n and not near or j >= len(L) or _n(t, text) != 3 or not (
                o := re.search(r"\(\((?:C_|il2c_vc)\w+\*\)(\((?:\(int\)|\()*%s(?: \+ \(int\)\(?\d+\)?)?\)*)\)->" % t, L[j])):
            k += 1
            continue
        b = re.search(r"t\d+", e)
        if b and any(re.match(r"^ +%s = " % b.group(0), l) for l in L[k + n:j]):
            k += 1
            continue
        L[j] = re.sub(r"\b%s\b" % t, lambda _m: "(int)(%s)" % e, L[j])
        del L[k:k + n]
        done = True
    return _drop("\n".join(L), *re.findall(r"(?m)^ +int (t\d+);$", text)) if done else text


def base_vtable(text, ptr=True):
    """A constructor with cleanup whose base is built by a call: the vtable is stored after the base's state is set, so
    the store belongs to the next member's scope; a member's zero fields through the member's own `this` (Spore 00a247f0)."""
    m = re.search(r"(?m)^struct S0_\w+ \{.*__forceinline S0_\w+\(char\* self\) \{\n((?:.*\n)*?)    \}", text)
    n = re.search(r"(?m)^struct S1_\w+ \{.*__forceinline S1_\w+\(char\* self\) \{\n((?:.*\n)*?)    \}", text)
    if not m or not n:
        return text
    v = re.search(r"(?m)^        \*\(int\*\)\(\(char\*\)\(\(int\)\(self\)\)\) = \(int\)\(\(int\)g_\w+\);\n$", m.group(1))
    if not v or "->" not in m.group(1)[:v.start()] and "FUN_" not in m.group(1)[:v.start()] or m.group(1)[v.end():].strip():
        return text
    b0, b1 = m.group(1), n.group(1)
    nb = v.group(0) + b1
    if ptr:
        nb = v.group(0) + own_this(b1)
    return text.replace(b1, nb, 1).replace(b0, b0[:v.start()], 1) if text.index(b1) != text.index(b0) else text


_SZ = re.compile(r"(?m)^( +)\*\(int\*\)\(\(char\*\)\((\(int\)\(self\)|t\d+)\) \+ (\d+)\) = (\(int\)\(\(int\)\(?0\)?\));$")


def own_this(body):
    """Zeros stored side by side: through a pointer to the first (a member's constructor)."""
    L, k, n = body.split("\n"), 0, 0
    while k < len(L):
        ms = []
        while k + len(ms) < len(L) and (m := _SZ.match(L[k + len(ms)])) and (
                not ms or m.group(2) == ms[0].group(2) and int(m.group(3)) == int(ms[0].group(3)) + 4 * len(ms)):
            ms.append(m)
        if len(ms) >= 2:
            n += 1
            ind = ms[0].group(1)
            L[k:k + len(ms)] = ["%sint* zp%d = (int*)((char*)(%s) + %s);" % (ind, n, ms[0].group(2), ms[0].group(3))] + [
                "%szp%d[%d] = 0;" % (ind, n, q) for q in range(len(ms))]
            k += 1
        k += 1
    return "\n".join(L)


def call_in_arg(text):
    """`t = q->g(); p->f(.. t ..);` with p's vtable read before q->g() is called: one expression (Spore 006090e0)."""
    L, done, k = text.split("\n"), False, 1
    while k < len(L):
        o = re.search(r"\)->s\d+\(", L[k])
        m = _DEF.match(L[k - 1])
        if o and m and not L[k].rstrip().endswith("{") and re.search(r"->|\bFUN_", m.group(3)):
            t = m.group(2)
            if _n(t, text) == 3 and _n(t, L[k][o.end():]) == 1:
                L[k] = L[k][:o.end()] + re.sub(r"\b%s\b" % t, lambda _m: "(%s)" % m.group(3), L[k][o.end():])
                del L[k - 1]
                done = True
                k = max(1, k - 1)
                continue
        k += 1
    return "\n".join(L) if done else text


def plain_object(text):
    """The store before the vtable load (`mp = 0; p->Release();` in that order): p is an ordinary pointer, not the
    restrict one another reading gave it (Spore 007f2240)."""
    return re.sub(r"(il2c_vc\d+\*) __restrict (rq\d+)\b", r"\1 \2", text)


def param_restrict(text):
    """`a4 = p; p->f(); g(&a4);`: the store to the parameter's own slot passes p's vtable load only where p points at
    nothing else (`T* __restrict p = a4;`, Spore 00abf640)."""
    ps = set(re.findall(r"(?m)^ +\*\(int\*\)&\(a\d+\) = \(int\)\((t\d+)\);$", text))
    at = _own(text)
    for v in sorted(ps):
        own = text[at:]
        ds = re.findall(r"(?m)^ +%s = (.*);$" % v, own)
        if len(ds) != 1 or not re.search(r"(?m)^    int %s;$" % v, own):
            continue
        own = re.sub(r"(?m)^    int %s;$" % v, "    int* __restrict %s;" % v, own)
        own = re.sub(r"(?m)^( +)%s = \(int\)(.*);$" % v, r"\1%s = (int*)\2;" % v, own)
        own = re.sub(r"\b%s\b(?! = |;)" % v, "(int)" + v, own)
        text = text[:at] + own
    return text


_OBJ = re.compile(r"\(\(((?:C_|il2c_vc)\w+)\*\)(\()")


def named_object(text, which=None):
    """An object read from memory inside the call, as a variable set before it (`Cat* b = mB; b->Find(mSel + K)`): the
    arguments' reads are then placed after it in the source (Spore 00e1d610). which: only the n-th such call."""
    L, n, seen, out = text.split("\n"), 0, 0, []
    for l in L:
        if l.startswith("  ") and l.rstrip().endswith(";") and not re.search(r"^ *(?:return|for|while|if)\b|\{", l):
            m = _OBJ.search(l)
            if m:
                e = _close(l, m.end() - 1)
                x = l[m.end():e]
                ld = _load(x)
                a, _z = _args(l, l.index("(", e + 1)) if "(" in l[e + 1:] else ([], 0)
                if ld and any("*(" in l[b:f] for b, f in a):
                    seen += 1
                    if which is None or which == seen:
                        n += 1
                        ind = re.match(" *", l).group(0)
                        out.append("%sint no%d = %s;" % (ind, n, x))
                        l = l[:m.end()] + "no%d" % n + l[e:]
        out.append(l)
    named_object.count = seen
    return "\n".join(out) if n else text


def post_step(text):
    """`t = i, i = i + 1, M != t` is `M != i++` (Spore 006248d0)."""
    x = re.sub(r"(t\d+) = \(int\)\((t\d+)\), \2 = \(int\)\(\2 \+ \(int\)(1|\(-1\))\), ([^\n]*?) (==|!=|<|>|<=|>=) \1(?=\))",
               lambda m: "%s %s %s%s" % (m.group(4), m.group(5), m.group(2), "++" if m.group(3) == "1" else "--"), text)
    f = lambda m: m.group(0) if _n(m.group(2), text) != 3 else "%s%s" % (m.group(1), re.sub(
        r"\b%s\b" % m.group(2), m.group(3) + ("++" if m.group(4) == "1" else "--"), m.group(5)))
    x = re.sub(r"(?m)^( +)(t\d+) = \(int\)\((t\d+)\);\n +\3 = \(int\)\(\3 \+ \(int\)(1|\(-1\))\);\n((?: +)if \((?:(?!\3\b)[^\n])*\b\2\b(?:(?!\3\b)[^\n])*)$",
               lambda m: m.group(0) if f(m) == m.group(0) else f(m).lstrip("\n"), x)
    return _drop(x, *re.findall(r"(?m)^ +int (t\d+);$", text)) if x != text else text


def end_first(text):
    """`p = begin; e = p + n;` is `e = begin + n; p = begin;` (an inlined copy(begin, begin + n, ..) makes its arguments
    from the last to the first; Spore 00fa96d0)."""
    L, done = text.split("\n"), False
    for k in range(len(L)):
        m = _DEF.match(L[k])
        if not m or not re.match(r"^(?:\w+|\*\(\w+\*\)\(.*\))$", _strip(m.group(3))) or re.match(r"^t\d+$", _strip(m.group(3))):
            continue
        a = m.group(2)
        for j in range(k + 1, min(k + 5, len(L))):
            d = _DEF.match(L[j])
            if not d or d.group(1) != m.group(1):
                break
            if re.search(r"\b%s\b" % a, d.group(3)):
                b = d.group(2)
                if not re.match(r"^\(int\)\(%s [+] " % a, d.group(3)) or not re.search(
                        r"\b%s\b\)? (?:!=|<|==) \(?(?:\(\w[\w ]*\)\()*%s\b|\b%s\b\)? (?:!=|>|==) \(?(?:\(\w[\w ]*\)\()*%s\b" % (a, b, b, a), text):
                    break
                new = "%s%s = %s;" % (d.group(1), b, re.sub(r"\b%s\b" % a, lambda _m: "(%s)" % m.group(3), d.group(3), count=1))
                L[k:j + 1] = L[k + 1:j] + [new, L[k]]
                done = True
                break
    return "\n".join(L) if done else text


_FILL = re.compile(r"(?m)^( +)\{ (\w+)\* il2c_p = \(\2\*\)\((t\d+)\); for \(unsigned int il2c_n = \(unsigned int\)\((t\d+)\); il2c_n; --il2c_n, \+\+il2c_p\) \*il2c_p = \(\2\)\((.*)\); \}$")


def fill_loop(text):
    """`rep stos` of shorts or bytes whose pointer is loaded before the count is tested: `for (i = 0; i < n; ++i) p[i] =
    v;`, the load moved out of the loop by c2 (Spore 0082cc60)."""
    m = _FILL.search(text)
    if not m:
        return text
    ind, ty, p, n, v = m.groups()
    b = text.rfind("{\n", 0, m.start())
    lines = text[b + 2:m.start()].split("\n")
    defs = {}
    for l in lines:
        d = _DEF.match(l)
        if l.strip() and not d:
            return text
        if d:
            defs[d.group(2)] = _strip(d.group(3))
    x = v
    for _ in range(8):
        x = _strip(re.sub(r"\bt\d+\b", lambda q: "(%s)" % defs[q.group(0)] if q.group(0) in defs else q.group(0), _strip(x)))
    zero = not re.search(r"[1-9]|t\d", re.sub(r"int|<< \(int\)16|<< 16|(?:unsigned )?short", "", x))
    if not zero or not defs.get(n) and not re.match(r"a\d+|t\d+", n):
        return text
    cnt = defs.get(n, n)
    ls = text.rfind("\n", 0, b) + 1
    g = re.match(r"^( +)if \(\(unsigned int\)\(?(.*?)\)? > \(unsigned int\)0\) \{$", text[ls:b + 1])
    e = m.end() + 1
    if not g or _strip(g.group(2)) != _strip(cnt) or text[e:].split("\n", 1)[0] != g.group(1) + "}":
        return text
    if any(_n(t, text) != _n(t, "\n".join(lines) + m.group(0)) + 1 for t in defs):
        return text
    loop = "%sfor (unsigned int il2c_i = 0; il2c_i < (unsigned int)(%s); ++il2c_i) ((%s*)(%s))[il2c_i] = 0;\n" % (g.group(1), cnt, ty, p)
    return _drop(text[:ls] + loop + text[e:].split("\n", 1)[1], *defs)


def one_result(text):
    """`r = true; if (c) return false; ..; return r;` with the `mov al, 1` ahead of the jump is one result variable:
    `bool r = true; if (c) r = false; else { .. } return r;` (Spore 00a42640)."""
    L = text.split("\n")
    for k in range(len(L)):
        m = re.match(r"^    (t\d+) = (true|false|\(int\)\(\(int\)\(?-?\d+\)?\));$", L[k])
        if not m or k + 3 >= len(L) or not re.match(r"^    if \(.*\) \{$", L[k + 1]):
            continue
        r = m.group(1)
        d, q = re.match(r"^        (t\d+) = (.*);$", L[k + 2]), k + 3
        z = re.match(r"^        return (?:\(\w+\))?\(?(?:\(int\))?(\w+)\)?;$", L[q])
        if not d or not z or z.group(1) != d.group(1) or L[q + 1] != "    }":
            continue
        e = next((j for j in range(q + 2, len(L)) if L[j].startswith("}")), None)
        if e is None or not re.match(r"^    return .*\b%s\b.*;$" % r, L[e - 1]) or any("return" in l for l in L[q + 2:e - 1]):
            continue
        body = ["    " + l for l in L[q + 2:e - 1]]
        L[k + 2:e - 1] = ["        %s = %s;" % (r, d.group(2))] + (["    } else {"] + body if body else []) + ["    }"]
        return _drop("\n".join(L), d.group(1))
    return text


def outer_ctor(text):
    """`new T(a)` whose constructor is only the call of another function: that function is the constructor, and the
    pointer used afterwards is what it returns (Spore 00688dd0)."""
    return re.sub(r"(?m)^    __forceinline (N\d+_\w+\(([^)\n]*)\)) \{\n        (?:\(\(C_\w+\*\)\(\(int\)this\)\)->)?FUN_[0-9a-f]{8}\(([^\n]*)\);\n    \}$",
                  lambda m: "    %s;" % m.group(1) if re.findall(r"\ba\d+\b", m.group(2)) == re.findall(r"\ba\d+\b", m.group(3)) and
                  len(re.findall(r"\(unsigned int\)", m.group(3))) <= len(re.findall(r"\ba\d+\b", m.group(2))) else m.group(0), text)


def param_struct(text):
    """A structure built from consecutive parameters only to be passed on by value is one parameter (`void f(.., Elem v,
    ..) { g(.., v, ..); }`, Spore 00ba7a80)."""
    at = _own(text)
    h = re.match(r"([^\n]*\bFUN_[0-9a-f]{8}\()([^;\n]*)(\)\n\{)", text[at:])
    if not h:
        return text
    ps = h.group(2).split(", ")
    for m in re.finditer(r"\((il2c_bi_\w+)(\()", text[at:]):
        s = text[at:]
        args, z = _args(s, m.start(2))
        names, ds = [], []
        for b, e in args:
            v = re.sub(r"^\(float\)", "", _strip(s[b:e]))
            if re.match(r"^t\d+$", v):
                d = re.search(r"(?m)^ +%s = (.*);\n" % v, s)
                if not d or _n(v, s) != 3:
                    break
                ds.append((d.group(0), v))
                v = re.sub(r"^\(float\)", "", _strip(d.group(1)))
            if not re.match(r"^a\d+$", v) or _n(v, s) != 2:
                break
            names.append(v)
        nums = [int(v[1:]) for v in names]
        if len(names) != len(args) or len(names) < 2 or nums != list(range(nums[0], nums[0] + 4 * len(nums), 4)):
            continue
        own = [p for p in ps if p.split()[-1] in names]
        if len(own) != len(names):
            continue
        k = ps.index(own[0])
        np = ps[:k] + ["%s %s" % (m.group(1), names[0])] + ps[k + len(own):]
        x = s[:m.start()] + "(" + names[0] + s[z + 1:]
        for d, _v in ds:
            x = x.replace(d, "", 1)
        x = x.replace(h.group(0), h.group(1) + ", ".join(np) + h.group(3), 1)
        x = _drop(x, *[v for _d, v in ds])
        pre = re.sub(r"(?m)^(struct %s \{ (.*?); __forceinline .*) (%s\(const %s&)\); \};$" % ((m.group(1),) * 3), lambda q: "%s %s o) : %s {} };" % (
            q.group(1), q.group(3), ", ".join("%s(o.%s)" % (n, n) for n in re.findall(r"\w+ (m\d+)(?:;|$)", q.group(2)))), text[:at])
        return pre + x
    return text


def step_in_arms(text):
    """`x = *(p + 8); p = *p; if (x == k) { A } ..` (the compare stands before the step in the code): both ways go on from
    the next element, the step written in each (`if (p->key == k) { p = p->next; A } p = p->next;`, Spore 00b5db40)."""
    L = text.split("\n")
    for k in range(len(L) - 3):
        a, b = _DEF.match(L[k]), _DEF.match(L[k + 1])
        c = re.match(r"^( +)if \((.*)\) \{$", L[k + 2])
        if not a or not b or not c or not _load(a.group(3)) or not _load(b.group(3)) or _load(b.group(3))[1] != b.group(2) or \
                _load(a.group(3))[1] != b.group(2) or _n(a.group(2), text) != 3 or _n(a.group(2), c.group(2)) != 1:
            continue
        ind = c.group(1)
        e = next((j for j in range(k + 3, len(L)) if L[j].startswith(ind + "}")), None)
        if e is None or L[e] != ind + "}":
            continue
        step = L[k + 1]
        L[k:e + 1] = ["%sif (%s) {" % (ind, re.sub(r"\b%s\b" % a.group(2), lambda _m: a.group(3), c.group(2))), "    " + step] + \
            L[k + 3:e] + [ind + "}", step]
        return _drop("\n".join(L), a.group(2))
    return text


_FLOAD = r"\*\(float\*\)(?:&?\((?:\w+|\w+ \+ \d+|\(char\*\)\((?:t\d+|\(int\)\((?:self|a\d+)\))\)(?: \+ \d+)?)\)|\w+)"


def float_reads(text):
    """A float read into a variable and used twice (`(b - a) * t + a`) is the field written twice: the second reading
    joins the first late, so each stays beside its use (Spore 007f6910)."""
    L, n, k = text.split("\n"), 0, 0
    while k < len(L):
        m = re.match(r"^( +)(t\d+) = (%s);$" % _FLOAD, L[k])
        uses = m and _n(m.group(2), text) - 2
        if not m or uses < 2 or not re.search(r"(?m)^ +float %s;$" % m.group(2), text):
            k += 1
            continue
        v, b = m.group(2), re.findall(r"\b(?:t\d+|self|a\d+|il2c_mp\d+|op\d+)\b", m.group(3))
        got, j = 0, k + 1
        while j < len(L) and got < uses and j < k + 24:
            got += _n(v, L[j])
            if got == uses:
                break
            if not _between([L[j]]) or not re.match(r"^ +(?:(?:float )?t\d+ = |\(*\*\(float\*\)&(?:fr\d+\.)?v_l\d+)", L[j]) or any(
                    re.match(r"^ +%s = " % x, L[j]) for x in b):
                j = len(L)
            j += 1
        if j >= len(L) or got != uses or re.match(r"^ +(?:while|for|\} while)", L[j]):
            k += 1
            continue
        for q in range(k + 1, j + 1):
            L[q] = re.sub(r"\b%s\b" % v, lambda _m: m.group(3), L[q])
        del L[k]
        n += 1
    return _drop("\n".join(L), *re.findall(r"(?m)^ +float (t\d+);$", text)) if n else text


def by_value(text):
    """`aN = x; F(.., &aN, ..)` where the parameter is not used again: an inlined writer's own by-value parameter (`void
    WriteU32(S* s, uint v) { Write(s, &v, 1, 0); }`), kept in the dead parameter's slot (Spore 00a846c0)."""
    at = _own(text)
    L, n, decl = text[at:].split("\n"), 0, ""
    va = re.search(r"FUN_([0-9a-f]{8})", text[at:]).group(1) if n == 0 and "FUN_" in text[at:] else "0"
    for k in range(len(L)):
        m = re.match(r"^ +\*\(int\*\)&\((a\d+)\) = (.*);$", L[k])
        if not m:
            continue
        a = m.group(1)
        if re.search(r"\b%s\b" % a, m.group(2)):
            continue
        adr = None
        for q in range(max(0, k - 2), min(len(L), k + 3)):
            d = _DEF.match(L[q])
            if d and _strip(d.group(3)) == "&" + a:
                adr = (q, d.group(2))
        for j in range(k + 1, min(len(L), k + 5)):
            c = re.match(r"^( +)((?:t\d+ = )?)(\(\w+\))?(FUN_[0-9a-f]{8})(\(.*\));$", L[j])
            if not c and not _DEF.match(L[j]):
                break
            if not c:
                continue
            ar, _e = _args(c.group(5), 0)
            xs = [c.group(5)[b:e].strip() for b, e in ar]
            hit = [i for i, x in enumerate(xs) if (w := re.sub(r"^\(\w[\w ]*\)", "", _strip(re.sub(r"^\(unsigned int\)", "", x)))) and
                   _strip(w) in ("&" + a, adr and adr[1])]
            if len(hit) != 1 or "\n".join(L[j + 1:]).count("&" + a) or re.search(r"\b%s\b" % a, "\n".join(L[j + 1:])):
                break
            n += 1
            nm = "il2c_bv%d_%s" % (n, va)
            ps = ["int p%d" % i for i in range(len(xs))]
            body = ", ".join("(unsigned int)(&p%d)" % i if i in hit else "(unsigned int)(p%d)" % i for i in range(len(xs)))
            ret = bool(c.group(2))
            decl += "__forceinline %s %s(%s) { %s%s(%s); }\n" % ("int" if ret else "void", nm, ", ".join(ps), "return (int)" if ret else "",
                                                               c.group(4), body)
            L[j] = "%s%s%s(%s);" % (c.group(1), c.group(2), nm, ", ".join(
                "(int)(%s)" % (m.group(2) if i in hit else x) for i, x in enumerate(xs)))
            L[k] = None
            if adr and _n(adr[1], text) == 3:
                L[adr[0]] = None
            break
    if not n:
        return text
    return _drop(text[:at] + decl + "\n".join(l for l in L if l is not None), *re.findall(r"(?m)^ +int (t\d+);$", text))


def _terms(e):
    """The products of a left to right sum, or None."""
    while True:
        e = re.sub(r"^\(float\)(?=\()", "", e.strip())
        if e.startswith("(") and _close(e, 0) == len(e) - 1:
            e = e[1:-1]
            continue
        break
    d, cut, op = 0, None, None
    for k in range(len(e)):
        d += (e[k] in "([") - (e[k] in ")]")
        if d == 0 and e[k:k + 3] in (" + ", " - ", " * ", " < ", " > ", ", ", " / "):
            if e[k:k + 3] == " + ":
                cut, op = k, "+"
            elif op != "+":
                cut, op = k, e[k + 1]
            elif e[k + 1] != "*":
                return None
    if op == "+":
        a, b = _terms(e[:cut]), _terms(e[cut + 3:])
        return a + b if a and b and len(b) == 1 else None
    return [e] if op == "*" and re.match(r"^(?:\(float\))?\(?(t\d+)\)? \* (?:\(float\))?\(?(t\d+)\)?$", e) else None


def running_sum(text):
    """`d = x * x; d += y * y; d += z * z; if (d < r * r)`: a sum written in steps is evaluated in that order, and before
    what it is compared with (Spore 00c6af40)."""
    L, n, k = text.split("\n"), 0, 0
    while k < len(L):
        l = L[k]
        if l.count(" * ") >= 3 and not re.search(r"\b(?:while|for|else)\b", l):
            for m in re.finditer(r"\(", l):
                e = _close(l, m.start())
                t = _terms(l[m.start():e + 1]) if e > 0 else None
                if t and len(t) >= 3:
                    n += 1
                    ind, v = re.match(" *", l).group(0), "rs%d" % n
                    b, z = m.start(), e + 1
                    if l[:b].endswith("(float)"):
                        b -= 7
                    c = re.match(r"^( *if \(!?\()(.*) (>|<|>=|<=) $", l[:b]) or re.match(r"^( *if \(!?\()(.*) (>|<|>=|<=) \($", l[:b] + "\0")
                    if c and l[z:].startswith(")"):
                        l = c.group(1) + v + {">": " < ", "<": " > ", ">=": " <= ", "<=": " >= "}[c.group(3)] + c.group(2) + l[z:]
                    else:
                        l = l[:b] + v + l[z:]
                    L[k:k + 1] = ["%sfloat %s = %s;" % (ind, v, t[0])] + ["%s%s += %s;" % (ind, v, x) for x in t[1:]] + [l]
                    k += len(t)
                    break
        k += 1
    if not n:
        return text
    t = "\n".join(L)
    for m in re.finditer(r"(?m)^ +(t\d+) = \(float\)\(\(float\)\((\*\(float\*\)g_[0-9a-f]{8})\)\);\n", t):
        v = m.group(1)                                   # a constant squared: read where it is used
        if _n(v, t) == 4 and re.search(r"\brs\d+ \S+ [^\n]*\b%s \* %s\b" % (v, v), t):
            t = re.sub(r"\b%s\b(?!;)" % v, lambda _m: "(%s)" % m.group(2), t.replace(m.group(0), "", 1))
            return re.sub(r"(?m)^ +float %s;\n" % v, "", t)
    return t


def axes(text):
    """`dx = p->x - q->x; dy = ..; dz = ..;` in the fields' order, whatever order the sum reads them in (Spore 00576550)."""
    L, k, n = text.split("\n"), 0, 0
    fd = re.compile(r"^( +)(t\d+) = \(float\).*;$")
    while k < len(L):
        e, rows = k, []
        while e < len(L) and (m := fd.match(L[e])):
            a = re.search(r"\*\(float\*\)\((?:\(char\*\))?\(?(\(int\)\(\w+\)|\w+)\)?\)(?: \+ (\d+))?\)", L[e])
            a = a or re.search(r"\*\(float\*\)\(\(char\*\)\((\(int\)\(\w+\)|\w+)\)(?: \+ (\d+))?\)", L[e])
            if not a or " - " not in L[e] or any(re.search(r"\b%s\b" % r[2], L[e]) for r in rows) or rows and a.group(1) != rows[0][3]:
                break
            rows.append((int(a.group(2) or 0), L[e], m.group(2), a.group(1)))
            e += 1
        if len(rows) >= 3 and [r[0] for r in rows] != sorted(r[0] for r in rows):
            L[k:e] = [r[1] for r in sorted(rows, key=lambda r: r[0])]
            n += 1
        k = max(e, k + 1)
    return "\n".join(L) if n else text


def loop_init(text):
    """A loop's counter and its bound are set in the loop's own statement: `for (i = 0, n = p->n; i < n; ..)` after what
    stands before the loop, where the scheduler mixes them (Spore 01154410)."""
    L, n = text.split("\n"), 0
    for k in range(2, len(L) - 1):
        g = re.match(r"^( +)if \((.*)\) \{$", L[k])
        if not g or L[k + 1] != g.group(1) + "    do {":
            continue
        e = next((j for j in range(k + 2, len(L)) if L[j].startswith(g.group(1) + "    } while (")), None)
        if e is None:
            continue
        b = k
        while b > 0 and (m := _DEF.match(L[b - 1])) and m.group(1) == g.group(1) and _pure(m.group(3)):
            b -= 1
        run = [(_DEF.match(l).group(2), l) for l in L[b:k]]
        mine = {v for v, l in run if re.search(r"\b%s\b" % v, L[e]) and (_n(v, g.group(2)) or re.match(
            r"^ +t\d+ = \(int\)\(\(int\)\(?0\)?\);$", l)) and not any(_n(v, x) for w, x in run if w != v)}
        new = [l for v, l in run if v not in mine] + [l for v, l in run if v in mine]
        if mine and new != L[b:k]:
            L[b:k] = new
            n += 1
    return "\n".join(L) if n else text


def short_setter(text):
    """Values zero-extended from 16 bits twice (`movzx edx, dx` on a register movzx has filled) went through `unsigned
    short` parameters: an inlined `Set(ushort x, ushort y, ..)` that stores the fields in their order (Spore 007c4a60)."""
    at = _own(text)
    va = re.search(r"FUN_([0-9a-f]{8})", text[at:])
    L, n, decl = text[at:].split("\n"), 0, ""
    k = 0
    while k < len(L):
        e, defs, st = k, {}, []
        while e < len(L) and L[e].startswith("    ") and L[e][4] != " " and _between([L[e]]):
            d = _DEF.match(L[e])
            s = re.match(r"^ +\*\((int|float)\*\)\(\(char\*\)\((.*)\) \+ (\d+)\) = (.*);$", L[e])
            if d and _pure(d.group(3)):
                defs[d.group(2)] = d.group(3)
            elif s:
                st.append((int(s.group(3)), s.group(1), s.group(2), s.group(4)))
            else:
                break
            e += 1
        if len(st) < 3 or not defs:
            k = max(e, k + 1)
            continue

        def full(x):
            for _ in range(12):
                y = re.sub(r"\bt\d+\b", lambda m: "(%s)" % defs[m.group(0)] if m.group(0) in defs else m.group(0), x)
                if y == x:
                    return x
                x = y
            return None
        rest = "\n".join(L[e:])
        obj = {full(b) and _strip(full(b)) for _o, _t, b, _v in st}
        vals = [(o, ty, full(v)) for o, ty, _b, v in sorted(st)]
        sh = [v for _o, ty, v in vals if v and ty == "int" and v.count("(unsigned short)") >= 2]
        if len(obj) != 1 or None in obj or len(sh) < 2 or any(v is None for _o, _t, v in vals) or len({o for o, _t, _v in vals}) != len(vals) or \
                any(_n(t, rest) for t in defs) or any(ty == "int" and not _strip(v).startswith("(unsigned short)") or ty == "float" and "*(" in v for _o, ty, v in vals):
            k = max(e, k + 1)
            continue
        n += 1
        ps, body, args = [], "", []
        for o, ty, v in vals:
            if ty == "int":
                ps.append("unsigned short p%d" % o)
                args.append("(unsigned short)(%s)" % v)
            body += " *(%s*)((char*)this + %d) = %s;" % (ty, o, "p%d" % o if ty == "int" else v)
        nm = "il2c_us%d_%s" % (n, va.group(1))
        decl += "struct %s { __forceinline void f(%s) {%s } };\n" % (nm, ", ".join(ps), body)
        L[k:e] = ["    ((%s*)(%s))->f(%s);" % (nm, obj.pop(), ", ".join(args))]
        k += 1
    if not n:
        return text
    x = text[:at] + decl + "\n".join(L)
    return _drop(x, *re.findall(r"(?m)^ +(?:int|float|unsigned short) (t\d+);$", text[at:]))


def one_exit(text):
    """The same call before every return (`Unlock(&m); return;`, written out at each exit by c2's tail duplication): once
    at the end, reached by `goto` (Spore 00921bc0: the registers are restored before its argument is pushed)."""
    at = _own(text)
    L = text[at:].split("\n")
    seen = {}
    for k in range(1, len(L)):
        if re.match(r"^ +return\b.*;$", L[k]) and re.match(r"^ +.*(?:->|\bFUN_|__stdcall|__cdecl).*\);$", L[k - 1]) and not _DEF.match(L[k - 1]):
            seen.setdefault((L[k - 1].strip(), L[k].strip()), []).append(k)
    if not seen:
        return text
    (a, b), ks = max(seen.items(), key=lambda x: len(x[1]))
    end = next((k for k, l in enumerate(L) if l.startswith("}")), None)
    if len(ks) < 2 or end is None or not re.match(r"^    return\b.*;$", L[end - 1]):
        return text
    q = end - 2                                           # the last copy may run into the function's last return
    while q > 0 and L[q].strip() == "}":
        q -= 1
    if L[q].strip() == a and L[end - 1].strip() == b:
        L[q:q] = ["    il2c_out:;"]
    else:
        return text
    for k in sorted((k for k in ks if k != end - 1), reverse=True):
        L[k - 1:k + 1] = [re.match(" *", L[k]).group(0) + "goto il2c_out;"]
    return text[:at] + "\n".join(L)


# ---- /Od
def od_factor(text):
    """/Od: `scale * (b >> 4)`: the field is read before the integer is converted, though the code multiplies the converted
    value by it (Spore 004154b0). And a pointer's own arithmetic, `keys + 36 + i * 3`: the pointer is read first."""
    out, at = text, 0
    while True:
        m = re.compile(r"\((?=\(float\)\(int\)\()").search(out, at)
        if not m:
            break
        at = m.end()
        z = _close(out, m.start())
        b = m.end() + len("(float)(int)")
        e = _close(out, b)
        if z < 0 or e < 0 or not out.startswith(" * (float)*(float*)", e + 1):
            continue
        a, c = out[m.end():e + 1], out[e + 4:z]
        if _close(c, c.index("(", len("(float)*(float*)"))) != len(c) - 1 and not re.match(r"^\(float\)\*\(float\*\)\(char\*\)\w+$", c):
            continue
        out = out[:m.end()] + c + " * " + a + out[z:]
    return re.sub(r"\(int\)\(int\)\(\(int\)\(\(int\)\*\(int\*\)((?:\(\w+\*?\))*\w+) \+ (\w+ \* \d+)\) \+ (\d+)\)",
                  r"(int)(*(char**)\1 + \3 + \2)", out)


def od_return(text):
    """/Od: `if (heap) return p; else if (n) return buf; return 0;` in an inlined accessor: the first arm jumps to the
    function's end and then over the else (`jmp; jmp`, Spore 0041e990)."""
    m = re.search(r"(?m)^( +)if \((.*)\) \{\n +(fb\.v_l\d+|v_l\w+) = (.*);\n\1\} else if \((.*)\) \{\n +\3 = (.*);\n\1\} else \{\n +\3 = (.*);\n\1\}\n"
                  r"\1return \(?\3\)?;\n", text)
    if not m or any("fb." in x or "v_l" in x or re.search(r"\ba\d+\b", x) for x in m.group(2, 4, 5, 6, 7)) or "(int)this" not in text:
        return text
    at = [x.start() for x in re.finditer(r"(?m)^\w[\w ]* D_[0-9a-f]{8}::FUN_", text)]
    if not at:
        return text
    h = "struct il2c_odr { __forceinline int f() { if (%s) return %s; else if (%s) return %s; return %s; } };\n" % m.group(2, 4, 5, 6, 7)
    x = text[:m.start()] + "%sreturn ((il2c_odr*)this)->f();\n" % m.group(1) + text[m.end():]
    x = re.sub(r"(return \(\(il2c_odr\*\)this\)->f\(\);\n    \}) else \{\n    (    return [^\n]*\n)    \}\n", lambda q: q.group(1) + "\n" + q.group(2)[4:], x)
    x = x[:at[0]] + h + x[at[0]:]
    return re.sub(r"(?m)^ +Fr0_\w+ fb;\n", "", x) if x.count("fb.") == 0 else x


def od_low_byte(text):
    """/Od: `v & -256 | x & 255` whose x is masked first is a store to the bitfield in v's lowest byte (Spore 012349e0)."""
    x = re.sub(r"(?m)^( +)(v_l\w+) = \2 & -256 \| (.*) & 255;$", r"\1il2c_bf_0_8(&(\2), \3);", text)
    if x == text:
        return text
    d = "struct il2c_bfs_0_8 { unsigned int f : 8; };\n__forceinline void il2c_bf_0_8(void* p, unsigned int x) { ((il2c_bfs_0_8*)p)->f = x; }\n"
    return x if "il2c_bfs_0_8 {" in x else _top(x, d)


def od_bytes(text):
    """/Od: `*(char*)(d + K) = *(char*)(s + K)` whose value is read before d: a structure of one byte is copied (a member
    with a constructor; Spore 004b6a30)."""
    x = re.sub(r"(?m)^( +)\*\(unsigned char\*\)(\(\(char\*\)\w+ \+ \d+\)) = (?:\(unsigned char\))*\*\(unsigned char\*\)(\(\(char\*\)\w+ \+ \d+\));$",
               r"\1*(il2c_b1*)\2 = *(il2c_b1*)\3;", text)
    return _top(x, "struct il2c_b1 { unsigned char c; };\n") if x != text else text


def od_table(text):
    """/Od: `table[a][b]..`: the table's address first in the sum, where the code adds it to the first two indices
    (Spore 00556440)."""
    def f(m):
        e = _close(text, m.start(1))
        s = text[m.start(1) + 1:e]
        g = re.search(r" \+ \(int\)(g_[0-9a-f]{8})(?= \+|$)", s)
        if not g:
            return None
        return m.start(1), e, "(int)%s + %s" % (g.group(1), s[:g.start()] + s[g.end():])
    for m in re.finditer(r"\(char\*\)(\()\(\w+ << \d+\) \+ \(\w+ << \d+\) \+ \(int\)g_", text):
        r = f(m)
        if r:
            return text[:r[0] + 1] + r[2] + text[r[1]:]
    return text


RULES = [("forder", frame_order), ("thrbase", through_base), ("ownfld", own_field), ("smove", struct_move), ("corder", object_order), ("rets", returned_struct), ("rel", release),
         ("dbllast", doubles_last), ("objin", object_inline), ("basevt", base_vtable), ("argcall", call_in_arg),
         ("prestr", param_restrict), ("objvar", named_object), ("pstep", post_step), ("endfirst", end_first),
         ("fill", fill_loop), ("oneres", one_result), ("octor", outer_ctor), ("pstruct", param_struct), ("arms", step_in_arms), ("fread", float_reads),
         ("byval2", by_value), ("rsum", running_sum), ("axes", axes), ("linit", loop_init), ("ushort", short_setter), ("exit1", one_exit), ("norq", plain_object)]
OD_RULES = [("odbyte", od_bytes), ("odtab", od_table), ("odmul", od_factor), ("odret", od_return), ("odbf", od_low_byte)]


# ---- barriers, from the machine code
def disasm(code, va):
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True
    return list(md.disasm(code, va))


def held_loads(ins):
    """[store's displacement]: the stores through a pointer right behind which a parameter is loaded that could have been
    loaded before them, although the store before took its value from a parameter as well (`mov [eax+8], ecx; mov edx,
    [esp+16]; mov [eax+12], edx`): something kept the statements apart."""
    out = []
    for k in range(1, len(ins) - 1):
        p, q = ins[k - 1], ins[k]
        if p.mnemonic != "mov" or q.mnemonic != "mov" or len(p.operands) != 2 or p.operands[0].type != 3 or q.operands[0].type != 1 or \
                q.operands[1].type != 3 or p.operands[1].type != 1:
            continue
        a, b = p.operands[0].mem, q.operands[1].mem
        if not a.base or a.index or p.reg_name(a.base) == "esp" or q.reg_name(b.base) != "esp" or b.index or \
                q.operands[0].size != 4 or q.reg_name(q.operands[0].reg) == p.reg_name(p.operands[1].reg):
            continue
        # the value is stored straight away
        n = ins[k + 1]
        if n.mnemonic != "mov" or n.operands[0].type != 3 or n.operands[1].type != 1 or n.operands[1].reg != q.operands[0].reg:
            continue
        out.append(a.disp)
    return out


def barriers(text, disps):
    """A compiler barrier behind each store held_loads names (Spore 008f3090, 00a59c50)."""
    import argref
    if not disps:
        return text
    base = {m.group(1): int(m.group(2) or 0) for m in re.finditer(
        r"(?m)^ +char\* (\w+) = \(char\*\)\(\w+\)(?: \+ (\d+))?;$", text)}
    L, n = text.split("\n"), 0
    st = re.compile(r"^ +\*\((?:unsigned )?\w+\*\)\((?:\(char\*\)\((.+?)\)|(op\d+|\w+))(?: \+ (\d+))?\) = (.*);$")
    for d in dict.fromkeys(disps):
        hit = [(k, m) for k, l in enumerate(L) for m in [st.match(l)] if m and base.get(_strip(m.group(1) or m.group(2)), 0) + int(
            m.group(3) or 0) == d]
        if len(hit) != disps.count(d):
            hit = [(k, m) for k, m in hit if re.match(r"^a\d+$", _strip(m.group(4)))]
        if len(hit) != disps.count(d):
            continue
        for k, _m in reversed(hit):
            L.insert(k + 1, re.match(" *", L[k]).group(0) + "_ReadWriteBarrier();")
            n += 1
    if not n:
        return text
    t = "\n".join(L)
    return t if "void _ReadWriteBarrier(void)" in t else argref._BAR + t


def forms(text, ins=None, od=False):
    """[(name, text)]: all the readings that apply, one after another, then each by itself."""
    rules = list(OD_RULES if od else RULES)
    if not od and ins:
        if any(i.mnemonic.endswith("ss") and i.mnemonic[:3] in ("mov", "mul", "sub", "add") for i in ins):
            rules = [r for r in rules if not r[0].startswith("dbl")]        # SSE keeps floats as floats
        ds = held_loads(ins)
        if ds:
            rules.append(("hbar", lambda t: barriers(t, ds)))
    out, seen, t, on = [], {text.strip()}, text, []
    for n, fn in rules:
        try:
            x = fn(text)
        except Exception:
            continue
        if not x or x.strip() in seen:
            continue
        seen.add(x.strip())
        out.append((n, x))
        if n != "norq":
            on.append((n, fn))
        if n in ("objvar", "forder") and fn.count > 1:
            for k in range(1, min(fn.count, 4) + 1):
                y = fn(text, k)
                if y.strip() not in seen:
                    seen.add(y.strip())
                    out.append(("%s%d" % (n, k), y))
    if len(on) > 1:
        for n, fn in on:
            try:
                t = fn(t) or t
            except Exception:
                pass
        if t.strip() not in seen:
            out.insert(0, ("sched2", t))
    return out


def variants(vs, ins, n=3):
    """The readings on the first n versions (il2c_lift.unit; second.climb writes them on the closest)."""
    have, out = {t.strip() for _n2, t in vs}, []
    for name, t in vs[:n]:
        for tag, x in forms(t, ins):
            if x.strip() not in have:
                have.add(x.strip())
                out.append((name + "+" + tag, x))
    return out


def od_unit(text, lf):
    """An /Od unit with its readings as variants (the lift has one text there)."""
    vs = getattr(lf, "goto_variants", None) or getattr(lf, "alt_variants", None) or [("plain", text)]
    more = []
    try:
        for name, t in vs[:2]:
            more += [(name + "+" + tag, x) for tag, x in forms(t, None, True) if x not in [v[1] for v in vs]]
    except Exception:
        pass
    if more and hasattr(lf, "ins"):
        setattr(lf, "goto_variants" if getattr(lf, "goto_shapes", None) else "alt_variants", list(vs) + more)
    return text, lf
