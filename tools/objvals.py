"""objvals.py: small objects written as values: tags, pairs made by a constructor, the element a container returns."""
import ast
import os
import textmemo
import textre as re
from calleebody import _split

ON = os.environ.get("L2C_OBJVALS", "1") == "1"
WIDTHS = os.environ.get("L2C_OBJWIDTHS", "1") == "1"
BODIES = os.environ.get("L2C_CALLEEBODY", "1") == "1"
CONTAINERS = os.environ.get("L2C_CONTAINERS", "1") == "1"

_ZERO = r"\(int\)\(\(?int\)?\)?0\)"


def _close(s, i):
    d = 0
    for j in range(i, len(s)):
        d += (s[j] == "(") - (s[j] == ")")
        if d == 0:
            return j
    return -1


def bare(e):
    """e without the casts to int / unsigned int / char and the parentheses around the whole of it."""
    e = e.strip()
    while True:
        m = re.match(r"^\((?:int|unsigned int|unsigned char|void\*)\)", e)
        if m and (re.match(r"^[\w&*]+$", e[m.end():]) or e[m.end():].startswith("(") and
                  _close(e, m.end()) == len(e) - 1 or re.match(r"^\((?:int|unsigned int)\)", e[m.end():])):
            e = e[m.end():].strip()
        elif e.startswith("(") and _close(e, 0) == len(e) - 1 and not re.match(r"^\((?:int|unsigned int)\)$", e):
            e = e[1:-1].strip()
        else:
            return e


def count(name, s):
    return len(re.findall(r"\b%s\b" % name, s))


_CALL = re.compile(r"(?:->|[ ()])(FUN_[0-9a-f]{8})\(")
_JUMP = re.compile(r"^\s*(?:if|while|for|do|switch|case|default|goto|break|continue|return|else|\w+:|\})")


def calls(line):
    """[(name, start of the arguments, end, arguments)] of the direct calls in a line."""
    out = []
    if not line.startswith(" "):                       # (a declaration)
        return out
    for m in _CALL.finditer(line):
        e = _close(line, m.end() - 1)
        if e > 0:
            out.append((m.group(1), m.end(), e, _split(line[m.end():e])))
    return out


def retype(text, name, k, n, ty):
    """The declaration of the function name with n parameters: the k-th has the type ty. None where that cannot be said."""
    m = re.search(r"(?m)^(struct C_[0-9a-f]{8} \{ [\w ]+? %s\()([^()]*)(\); \};)$" % name, text) or \
        re.search(r"(?m)^((?:extern \"C\" )?[\w ]+? __\w+ %s\()([^()]*)(\);)$" % name, text)
    if not m:
        return None
    p = m.group(2).strip()
    ts = ["unsigned int"] * n if p == "..." else _split(p)
    if len(ts) != n or ts[k] not in ("unsigned int", "int"):
        return None if len(ts) != n or ts[k] != ty else text
    ts[k] = ty
    return text.replace(m.group(0), m.group(1) + ", ".join(ts) + m.group(3), 1)


_TAGST = re.compile(r"^( *)(?:\*\(unsigned char\*\)&\((\w+)\)|\(\*\(unsigned char\*\)&(\w+)\)) = (.*);$")


def _is_zero(e, L, k):
    e = bare(e)
    if e == "0":
        return True
    d = [l for l in L if re.match(r"^\s*%s = " % e, l)] if re.match(r"^t\d+$", e) else []
    return len(d) == 1 and bare(d[0].split(" = ", 1)[1][:-1]) == "0"


@textmemo.memo
def tags(text):
    """The tags of _tags, also where one function is called several times, if each of its calls makes one."""
    skip = set()
    while "*(unsigned char*)&" in text:
        new, bad = _tags(text, frozenset(skip)), set()
        for l in new.split("\n"):
            for name, _a, _b, args in calls(l):
                m = re.search(r"\b%s\(([^()]*)\); ?\}?;?$" % name, new, re.M) if "il2c_tag" in new else None
                ts = _split(m.group(1)) if m else []
                if any(ty == "il2c_tag" and (k >= len(args) or args[k] != "il2c_tag()") for k, ty in enumerate(ts)):
                    bad.add(name)
        if not bad - skip:
            return new
        skip |= bad
    return text


def _tags(text, many=None):
    """`f(first, last, false_type())`: a byte of 0 stored in a slot of its own whose whole dword is then pushed is an
    empty class passed by value, made on the spot."""
    done, again = True, []
    while done:
        done = False
        L = text.split("\n")
        for k, l in enumerate(L):
            m = _TAGST.match(l)
            if not m or not _is_zero(m.group(4), L, k):
                continue
            x = m.group(2) or m.group(3)
            q, copy = k + 1, None
            while q < len(L) and not calls(L[q]) and not _JUMP.match(L[q]):
                c = re.match(r"^\s*(t\d+) = (.*);$", L[q])
                if c and bare(c.group(2)) == x and copy is None:
                    copy = (q, c.group(1))
                elif count(x, L[q]):
                    break
                q += 1
            cs = calls(L[q]) if q < len(L) else []
            if len(cs) != 1:
                continue
            name, a, b, args = cs[0]
            want = copy[1] if copy else x
            at = [i for i, e in enumerate(args) if bare(e) == want]
            if len(at) != 1 or copy and (count(copy[1], text) != (3 if re.search(r"\bint %s;" % copy[1], text) else 2)):
                continue
            rest = "\n".join(L[q + 1:])
            end = rest.find("\n}")
            rest = rest[:end] if end >= 0 else rest
            if count(x, rest) and not any(bare(e) == "&" + x for e in args):
                continue
            if many is not None and name in many or many is None and sum(c[0] == name for z in L for c in calls(z)) != 1:
                continue
            top = "\n".join(L[:k])                     # (the home of a parameter that held an object of the whole
            if re.search(r"\(int\)&(?:hs_|p)?%s\b" % re.sub(r"^\D+", "a", x), top):
                continue                               #  function before: a temporary does not go there)
            args[at[0]] = "il2c_tag()"
            L[q] = L[q][:a] + ", ".join(args) + L[q][b:]
            drop = {k} | ({copy[0]} if copy else set())
            new = retype("\n".join(z for i, z in enumerate(L) if i not in drop), name, at[0], len(args), "il2c_tag")
            if new is None:
                continue
            text, done = new, True
            if re.search(r"\(int\)&%s\b" % x, top):         # (what had the place before the tag: its scope had ended)
                again.append(x)
            break
    text = scopes(text, tuple(again)) if again else text
    if "il2c_tag" in text and "struct il2c_tag" not in text:
        text = "struct il2c_tag {};\n" + text
    return text


def tag_calls(text):
    """The functions that are handed a tag."""
    return {int(m.group(1), 16) for m in re.finditer(r"\bFUN_([0-9a-f]{8})\([^;{}\n]*il2c_(?:tag|et)[(),]", text)}


_FOUND = re.compile(
    r"(?m)^( +)(t\d+) = \(int\)\((\(\*\(int\*\)&(v_l\d+)(?:\[0\])?\)|\(int\)\(?\(?(?:v_l\d+|x\d+)\)*)\);\n"
    r"\1if \(\2 (==|!=) ([^\n]*)\) \{\n((?:\1 [^\n]*\n)*?)"
    r"\1 {4}\2 = \(int\)\(([^\n]*)\);\n\1\}\n"
    r"((?:\1t\d+ = [^\n;{}]*;\n)?)\1return ([^\n;]*);\n")


@textmemo.memo
def found(text):
    """`it = find(k); if (it.node != end) return it.node->value; .. return insert(..).node->value;`: the element that was
    found is returned from where it is tested. Lifted, both ways meet in one variable, which cl loads before the
    operands it is compared with."""
    def new(m):
        ind, t, v, _a, op, end, body, w, tail, ret = m.groups()
        if op != "==" or count(t, end) or count(t, body) or count(t, w):
            return m.group(0)
        d = re.match(r"^ +(t\d+) = \((?:int|unsigned int)\)\((.*)\);\n$", tail) if tail else None
        if tail and (not d or bare(ret) != d.group(1)):
            return m.group(0)
        e = d.group(2) if d else ret
        if count(t, e) != 1 or count(t, m.group(0)) != (4 if d else 4) or count(t, text) - count(t, m.group(0)) != (
                1 if re.search(r"\bint %s;" % t, text) else 0):
            return m.group(0)
        put = lambda x: ind + "%sreturn (int)(" + re.sub(r"\b%s\b" % t, lambda _: "(int)(%s)" % x, e) + ");\n"
        if ret.startswith("(void") or not ret.startswith("(int)"):
            return m.group(0)
        return "%sif (%s != %s) {\n%s%s}\n%s%s" % (ind, "(int)" + v if v[0] != "(" else v, end, put(v) % "    ", ind, re.sub(
            r"(?m)^    ", "", body), put(w) % "")
    if "if (" not in text:
        return text
    return _FOUND.sub(new, text)


_FIELD = re.compile(r"^ *(?:\(\*\((int|float|unsigned char)\*\)&(v_l\d+)(?:\[(\d+)\])?\)|\*\((int|float|unsigned char)\*\)&(v_l\d+)"
                    r"(?:\[(\d+)\])?) = (.*);$")
_SET = re.compile(r"^ *(t\d+) = (.*);$")
_LOAD = re.compile(r"^\*\((int)\*\)(?:\(char\*\))?\(?(?:\(char\*\)\()?\(?(?:\(int\)\()?(\w+)\)*(?: \+ (\d+)\)*)?$")


def _load(e):
    """(the pointer, the offset) of a dword loaded through a variable, or None."""
    e = bare(e)
    m = _LOAD.match(e)
    return (m.group(2), int(m.group(3) or 0)) if m else None


@textmemo.memo
def pairs(text):
    """`f(value_type(key, mapped_type()))`: an object of the frame that is filled right before the call that is given its
    address and used nowhere after, its first words copied from the key and the others 0: a pair made by its
    constructor from the key and a value made on the spot. The value is an object of its own that is copied whole, so
    each of its words is a register of its own (`xor ecx, ecx; xor eax, eax`)."""
    if "&v_l" not in text:
        return text
    L, types, again = text.split("\n"), {}, []
    q = 0
    while q < len(L):
        q += 1
        cs = calls(L[q - 1])
        if len(cs) != 1:
            continue
        at = q - 1
        name, a, b, args = cs[0]
        for i, e in enumerate(args):
            m = re.match(r"^&(v_l\d+)$", bare(e))
            if not m or count(m.group(1), L[at]) != 1:
                continue
            v = m.group(1)
            rest = "\n".join(L[at + 1:])
            rest = rest[:rest.index("\n}")] if "\n}" in rest else rest
            if count(v, rest):
                continue
            put, sets, k = {}, {}, at - 1
            while k >= 0 and not _JUMP.match(L[k]) and not calls(L[k]) and not L[k].startswith("{") and "->" not in L[k]:
                f, s = _FIELD.match(L[k]), _SET.match(L[k])
                if f and (f.group(2) or f.group(5)) == v:
                    j = int(f.group(3) or f.group(6) or 0)
                    if j in put:
                        put = None
                        break
                    put[j] = (k, f.group(1) or f.group(4), f.group(7))
                elif count(v, L[k]) and not re.match(r"^ *int v_l\d+\[\d+\];$", L[k]):
                    put = None
                    break
                elif s:
                    sets.setdefault(s.group(1), (k, s.group(2)))
                k -= 1
            wide = put and sorted(put) == [0, 2, 3]            # (an 8-byte value stands at 8)
            if not put or not wide and sorted(put) != list(range(len(put))) or len(put) < 2 or len(put) > 8:
                continue
            if wide:
                put = {0: put[0], 1: put[2], 2: put[3]}
            drop, val = set(), {}
            for j, (k, ty, e) in put.items():
                drop.add(k)
                x = bare(e)
                if x in sets:
                    val[j] = (ty, bare(sets[x][1]), x)
                else:
                    val[j] = (ty, x, None)
            n = len(put)
            ld = {j: _load(val[j][1]) for j in range(n)}
            key = 0
            while key < n and ld[key] and ld[key][0] == ld[0][0] and ld[key][1] == ld[0][1] + 4 * key and val[key][0] == "int":
                key += 1
            if not key or key == n or any(val[j][1] not in ("0", "(float)0") for j in range(key, n)):
                continue
            tys = [val[j][0] for j in range(key, n)]
            regs = {val[j][2] or -j for j in range(key, n)}
            if 1 < len(regs) < n - key or wide and tys != ["int", "int"]:
                continue
            if len(regs) == 1 and n - key > 1 and key > 1:
                continue                               # (a key of two words and one register: no object was copied)
            plain = len(regs) == 1 and n - key > 1     # (one register for all words: a type without a constructor)
            if "unsigned char" in tys:
                continue
            for x in {val[j][2] for j in range(n)} - {None}:           # (their temporaries, where nothing else reads them)
                uses = sum(count(x, z) for z in L if not re.match(r"^ *(?:int|unsigned char|float|bool) %s;$" % x, z))
                mine = sum(count(x, L[put[j][0]]) for j in range(n))
                if uses == mine + 1:
                    drop.add(sets[x][0])
            nk, nv = key, n - key
            code = "".join("ib"[t == "unsigned char"] if t != "float" else "f" for t in tys)
            pt = "il2c_pr%d%s" % (nk, code)
            K = "int" if nk == 1 else "il2c_k%d" % nk
            if nk > 1:
                types[K] = "struct %s { int %s; };" % (K, ", ".join("m%d" % j for j in range(nk)))
            cty = {"int": "int", "float": "float", "unsigned char": "bool"}
            if wide:
                V, made, pt = "unsigned __int64", "0", "il2c_prq"
            elif nv == 1:
                V, made = cty[tys[0]], {"int": "0", "float": "0.0f", "unsigned char": "false"}[tys[0]]
            else:
                V = ("il2c_mz" if plain else "il2c_mv") + code
                pt += "z" if plain else ""
                made = V + "()"
                types[V] = "struct %s { %s%s };" % (V, " ".join("%s m%d;" % (cty[t], j) for j, t in enumerate(tys)), "" if plain else
                                                    " %s() : %s {}" % (V, ", ".join("m%d(0)" % j for j in range(nv))))
            types[pt] = "struct %s { %s first; %s second; %s(const %s& k, const %s& v) : first(k), second(v) {} };" % (pt, K, V, pt, K, V)
            p, off = ld[0]
            src = "*(%s*)((char*)(%s)%s)" % (K, p, " + %d" % off if off else "")
            new = sum(c[0] == name for z in L for c in calls(z)) == 1 and retype("\n".join(L), name, i, len(args), "const %s&" % pt)
            made = "%s(%s, %s)" % (pt, src, made)
            args[i] = made if new else "(unsigned int)&(const %s&)%s" % (pt, made)
            L = new.split("\n") if new else L           # (as many lines: c2 follows what the function does with it only
            L[at] = L[at][:a] + ", ".join(args) + L[at][b:]  #  through a pointer, not through an integer)
            L = [z for k, z in enumerate(L) if k not in drop]
            again.append(v)                            # (what the same place held before: its scope ended there)
            q = at - len([k for k in drop if k < at]) + 1
            break
    if not types:
        return text
    return "".join(d + "\n" for t, d in types.items()) + scopes("\n".join(L), tuple(again))


_DECL = re.compile(r"^( +)(int|float|double|unsigned char|unsigned short|short|char|bool) (\w+)(\[\d+\])?;$")


def _blocks(L, a, b):
    """The lines a..b-1 of a function's body as blocks: {line: (its first line, the line that closes it)} of the
    innermost block each line stands in. None where braces are not one to a line's end."""
    st, at, end = [a], {}, {a: b}
    for k in range(a, b):
        l = L[k]
        o, c = l.count("{"), l.count("}")
        if c and l.lstrip().startswith("}"):
            end[st.pop()] = k
            c -= 1
            if not st:
                return None
        at[k] = st[-1]
        if o == c:
            continue
        if o != c + 1 or not l.endswith("{"):
            return None
        st.append(k + 1)
    return ({k: (s, end[s]) for k, s in at.items() if s in end}, end) if len(st) == 1 else None


def _heads(L):
    """[(first line, last line + 1)] of the bodies of the functions at the outer level."""
    out = []
    for k, l in enumerate(L):
        if l == "{":
            e = next((j for j in range(k, len(L)) if L[j] == "}"), None)
            if e:
                out.append((k + 1, e))
    return out


@textmemo.memo
def scopes(text, wrap=()):
    """An object of the frame whose address is taken lives in the innermost block that names it; those named in wrap get
    a block of their own, from their first use to the last. cl gives two objects one place in the frame only when their
    scopes do not overlap, and makes the last call a jump only when no such object is left."""
    if "&v_l" not in text and "&x" not in text:
        return text
    done = set()
    while True:
        L, hit = text.split("\n"), False
        for a, b in _heads(L):
            bl = _blocks(L, a, b)
            if not bl:
                continue
            at, _end = bl
            for k in range(a, b):
                d = _DECL.match(L[k])
                if not d or (a, d.group(3)) in done or not re.match(r"^(?:v_l|x)\d+$", d.group(3)):
                    continue
                v = d.group(3)
                done.add((a, v))
                names, more = {v}, True               # (and the variables its address is kept in)
                while more:
                    use = [q for q in range(a, b) if q != k and any(count(n, L[q]) for n in names) and not _DECL.match(L[q])]
                    more = {m.group(1) for m in (_SET.match(L[q]) for q in use) if m and any(
                        re.search(r"\(int\)&%s\b" % n if n == v else r"\b%s\b" % n, m.group(2)) for n in names) and
                            "->" not in m.group(2) and "FUN_" not in m.group(2) and not re.search(r"\*\(", m.group(2))} - names
                    names |= more
                if any(re.match(r"^(?!t\d+ = )[^=]*[^=!<>]= .*\(int\)&%s\b" % v, L[q].lstrip()) and "FUN_" not in L[q] and "->" not in L[q] for q in use):
                    continue                           # (kept in memory: how long is not known)
                body = "\n".join(L[q] for q in use)
                if not use or min(use) < k or sum(bool(_DECL.match(L[q])) and _DECL.match(L[q]).group(3) == v for q in range(a, b)) != 1 \
                        or not re.search(r"\(int\)&%s\b" % v, body):
                    continue
                s = at[use[0]]
                while not (s[0] <= use[0] and use[-1] < s[1]):
                    s = at.get(s[0] - 1)
                    if s is None:
                        break
                if s is None:
                    continue
                here = at[k]
                lo, hi = use[0], use[-1]
                # the statement of that block each end stands in
                while at[lo] != s:
                    lo = at[lo][0] - 1
                while at[hi] != s:
                    hi = at[hi][1]
                    while hi < b and L[hi].endswith("{") and at.get(hi) == s and at.get(hi + 1) != s:
                        hi = at[hi + 1][1]
                first = L[use[0]]
                sure = re.search(r"&%s\b" % v, first) or re.match(r"^ *\(?\*\([\w ]+\*\)&\(?%s\b[^=]* = " % v, first)
                part = L[lo:hi + 1]
                own = v in wrap and not any(re.match(r"^ *\w+:$", L[q]) or _DECL.match(L[q]) and at[q] == s for q in range(lo, hi + 1) if q != k) and \
                    sum(z.count("{") - z.count("}") for z in part) == 0 and not part[0].lstrip().startswith("}")
                if s == here and not own or s != here and not sure:
                    continue
                ind = re.match(r"^ *", L[lo]).group(0)
                dec = "%s%s %s%s;" % (ind, d.group(2), v, d.group(4) or "")
                if own:
                    L[lo:hi + 1] = [ind + "{", "    " + dec] + ["    " + z if q + lo != k else None for q, z in enumerate(L[lo:hi + 1])] + [ind + "}"]
                else:
                    L.insert(s[0], dec)
                j = next(q for q, z in enumerate(L) if z is not None and q >= a and z == "%s%s %s%s;" % (
                    d.group(1), d.group(2), v, d.group(4) or "") and (q == k or q == k + 1 and s[0] <= k)) if not lo <= k <= hi else None
                if j is not None:
                    del L[j]
                text, hit = "\n".join(z for z in L if z is not None), True
                break
            if hit:
                break
        if not hit:
            return text


_LASTCALL = re.compile(r"(?m)^( +)(return \((?:int|bool|unsigned char|unsigned int)\)\(?|)(\(\((\w+)\*\)\()(.*)\)\)->(\w+)\((.*)$")


_LASTARG = re.compile(r"(?m)^( +)\*\(int\*\)&\((x\d+)\) = \(int\)\((.*)\);\n( +.*)\(int\)\(\2\)(.*\);)(\n(?: +\}\n| +return;\n)*(?:\}|$))")


def tail_targets(lf):
    """What the function's tail jumps go to: {"FUN_<va>", ..., "" for one through a register or memory}."""
    ins = list(getattr(lf, "ins", None) or [])
    if not ins:
        return frozenset()
    lo, hi, out = ins[0].address, ins[-1].address + ins[-1].size, set()
    for i in ins:
        if i.mnemonic != "jmp":
            continue
        if i.op_str.startswith("0x"):
            to = int(i.op_str, 16)
            if not lo <= to < hi:
                out.add("FUN_%08x" % to)
        elif "*" not in i.op_str:
            out.add("")
    return frozenset(out)


@textmemo.memo
def tail_calls(text, to):
    """The object of a call the original jumps to (`jmp eax`), when a local's address is out: `T* __restrict q = p;
    q->f();`. c2 makes the jump only where no argument can point into the frame it takes down, and a pointer read back
    from memory a callee has written may, for all it knows. (The original's callee stood in its unit, or the pointer
    was restrict.)"""
    if not to or not re.search(r"\(int\)&(?:v_l|x)\d", text):
        return text
    if "" in to or any(to_ + "(" in text for to_ in to):
        text = _LASTARG.sub(lambda m: "%s%s%s%s" % (m.group(4), m.group(3), m.group(5), m.group(6)) if
                            m.group(4).count("(int)(%s)" % m.group(2)) == 0 and count(m.group(2), m.group(5) + m.group(6)) == 0
                            and "->" in m.group(4) and "FUN_" not in m.group(3) else m.group(0), text)
        live = [m.group(1) for m in re.finditer(r"(?m)^    (?:int|float|double) ((?:v_l|x)\d+)(?:\[\d+\])?;$", text)
                if "(int)&" + m.group(1) in text]
        if live:                                       # (an object still in scope at the end: no jump)
            text = scopes(text, tuple(live))
    L = text.split("\n")
    for k, l in enumerate(L):
        if "->" not in l:
            continue
        m = _LASTCALL.match(l)
        if not m or not l.endswith(";"):
            continue
        f = m.group(6)
        if (f if f.startswith("FUN_") else "") not in to:
            continue
        q = k + 1
        while q < len(L) and L[q].strip() == "}":
            q += 1
        if not m.group(2) and not (q < len(L) and (L[q].strip() == "return;" or L[q] == "" or L[q].startswith("}"))) and q < len(L):
            continue
        p = _close(l, m.end(3) - 1)
        if p is None or l[p + 1:p + 2] != ")" or l[p + 2:p + 4] != "->":
            continue
        ty, e = m.group(4), l[m.end(3):p]
        v = bare(e)
        if not re.match(r"^t\d+$", v) or re.search(r"(?m)^ +%s = .*(?:->|FUN_)" % v, text):
            continue
        got = [z.group(1) for z in re.finditer(r"(?m)^ +%s = (.*);$" % v, text)]
        if not any(re.search(r"\b(?:v_l|x)\d+", z) or any(re.search(
                r"(?m)^ +%s = .*(?:->|FUN_).*\(int\)&(?:v_l|x)\d" % t, text) for t in re.findall(r"\bt\d+\b", z) if "*(" in z) for z in got):
            continue                                    # (only one read back from an object of the frame, or through
                                                        #  what a call that had its address came back with)
        L[k] = "%s{ %s* __restrict il2c_q = (%s*)(%s); %sil2c_q%s }" % (m.group(1), ty, ty, e, m.group(2), l[p + 2:].strip())
    return "\n".join(L)


_FRAMEOBJ = re.compile(r"(?m)^( +)(int|float|double|short|char|unsigned char|unsigned short|__int64) (v_l(\d+))(?:\[(\d+)\])?;$")
_WIDTH = {"int": 4, "float": 4, "double": 8, "short": 2, "char": 1, "unsigned char": 1, "unsigned short": 2, "__int64": 8}


def touched(lf):
    """The dwords of the frame the function's own instructions name (entry-relative offsets): reads, writes, addresses
    taken, registers saved; None where the stack is not followed throughout."""
    ins, at, out = getattr(lf, "ins", None) or [], getattr(lf, "at", None) or {}, set()
    if not ins or not at:
        return None
    ebp = None
    for k, i in enumerate(ins):
        if k not in at:
            if i.mnemonic in ("nop", "int3", "lea") or not i.operands:
                continue
            if "esp" in i.op_str or i.mnemonic == "push":
                return None
            continue
        esp = at[k][0]
        if i.mnemonic == "push" and not (k in lf.pro and i.op_str == "ecx"):
            if k in lf.pro:
                out.add((esp - 4) // 4)
        if i.mnemonic == "mov" and i.op_str == "ebp, esp" and k in lf.pro:
            ebp = esp
        if i.mnemonic in ("and", "sub") and i.op_str.startswith("esp, ") and i.mnemonic == "and":
            return None
        for op in i.operands:
            if op.type != 3:                             # (X86_OP_MEM)
                continue
            b = i.reg_name(op.mem.base) if op.mem.base else ""
            base = esp if b == "esp" else ebp if b == "ebp" and ebp is not None else None
            if base is None:
                continue
            a = base + op.mem.disp
            for d in range(a // 4, (a + max(op.size, 1) - 1) // 4 + 1):
                out.add(d)
    return frozenset(out)


@textmemo.memo
def widths(text, seen, own=None):
    """An object of the frame whose address a callee gets reaches up to the next thing the function names there: cl packs
    a frame without gaps, so bytes nothing touches are the rest of the object (a hash iterator's bucket, of which only
    the node is used). own: from this depth on the locals are the lifter's (what cpuid fills), not places of the frame."""
    if "(int)&v_l" not in text:
        return text
    objs = {}
    for m in _FRAMEOBJ.finditer(text):
        objs.setdefault(int(m.group(4)), []).append(m)
    ext = {n: n - max(_WIDTH[m.group(2)] * int(m.group(5) or 1) for m in ms) for n, ms in objs.items()}
    for n in sorted(ext):
        ms, top, v = objs[n], ext[n], "v_l%d" % n
        if own and n > own:
            continue
        if len(ms) != 1 or ms[0].group(2) != "int" or n % 4 or not re.search(r"\(int\)&%s\b" % v, text) or \
                any(top < x < n or x > n > y for x, y in ext.items() if x != n):
            continue
        k = 0
        while top - 4 * k >= 4 and -(top - 4 * k) // 4 not in seen and not any(y < top - 4 * k <= x for x, y in ext.items() if x != n):
            k += 1
        if not k:
            continue
        w = (n - top) // 4 + k
        if ms[0].group(5):
            if re.search(r"\(&%s\)\[" % v, text):
                continue
            text = re.sub(r"(?m)^( +int %s)\[\d+\];$" % v, r"\1[%d];" % w, text)
        else:
            a, sep, b = text.rpartition('extern "C"')
            b = re.sub(r"(?m)^( +int) %s;$" % v, r"\1 @@[%d];" % w, b)
            text = a + sep + re.sub(r"(?<!\(int\)&)\b%s\b" % v, "(*(int*)&%s[0])" % v, b).replace("@@", v)
    return text


def empties(text, path):
    """`f(n, Hash(), Equal(), Alloc())` with const references: an address handed to a function that never looks at that
    parameter is an empty object's, made on the spot (cl puts it on any free place, a parameter's home). path: the image."""
    if not path or not re.search(r"\(int\)&(?:a|x|v_l)\d", text):
        return text
    import calleebody
    decl = calleebody.declared(text)
    for va, d in decl.items():
        name = "FUN_%08x" % va
        L = text.split("\n")
        at = [(k, c) for k, l in enumerate(L) for c in calls(l) if c[0] == name]
        if len(at) != 1:
            continue
        k, (_n, a, b, args) = at[0]
        held = {}
        for i, e in enumerate(args):
            v = bare(e)
            if re.match(r"^t\d+$", v):
                ds = [q for q, l in enumerate(L) if re.match(r"^\s*%s = " % v, l)]
                if len(ds) != 1 or count(v, text) != 3:
                    continue
                e_ = bare(L[ds[0]].split(" = ", 1)[1][:-1])
                if e_.startswith("&"):
                    held[i] = ds[0]
                    v = e_
            if re.match(r"^&(?:a|x|v_l)\d+$", v):
                held.setdefault(i, None)
        if not held or d[4] is not None and len(d[4]) != len(args):
            continue
        conv, this = ("thiscall", 1) if d[0] == "member" else (d[3].strip("_"), 0)
        tys = d[4] or ["unsigned int"] * len(args)
        n = sum(calleebody.slots(t) for t in tys)
        sm = calleebody.summary(path, va, conv, n) if conv != "fastcall" else None
        if not sm or len(sm[0]) < n + this:
            continue
        drop, ty, was, done = set(), "const il2c_et&", text, 0
        for i, q in held.items():
            p = this + sum(calleebody.slots(t) for t in tys[:i])
            if sm[0][p] != ("no", "no", False, False) or (p - this) in sm[4] or p in sm[4]:
                continue
            new = retype(text, name, i, len(args), ty)
            if new is None:
                continue
            text = new
            args[i] = "il2c_et()"
            done += 1
            drop |= {q} if q is not None else set()
        if done < 3:                                    # (one or two: as often an object of which the callee happens to
            text = was                                  #  look at nothing)
            continue
        L = text.split("\n")
        L[k] = L[k][:a] + ", ".join(args) + L[k][b:]
        text = "\n".join(l for q, l in enumerate(L) if q not in drop)
    if "il2c_et()" in text and "struct il2c_et " not in text:
        text = "struct il2c_et { il2c_et() {} };\n" + text
    return text


_PUT = re.compile(r"^( +)(?:\(\*\((int|float)\*\)&(v_l\d+)\[(\d+)\]\)|\*\((int|float)\*\)&(v_l\d+)\[(\d+)\]|"
                  r"\*\((int|float)\*\)\(\(char\*\)\((.+?)\)(?: \+ (\d+))?\)) = (.*);$")
_TAKE = re.compile(r"^( +)(t\d+) = (?:\(int\)|\(float\))?\(*\*\((?:int|float)\*\)&(v_l\d+)(?:\[(\d+)\])?\)*;$")


@textmemo.memo
def copied(text):
    """`mPolicy = Policy(10000.0f);`: three words or more of an object set and, in the same breath, stored to a second
    place as well: the object is made by its constructor and copied whole. It lives from there on in a block of its own
    (an object that had the place before is another one)."""
    if "&v_l" not in text:
        return text
    L, hit = text.split("\n"), []
    k = 0
    while k < len(L):
        e = k
        while e < len(L) and L[e].startswith(" ") and L[e].endswith(";") and not _JUMP.match(L[e]) and not calls(L[e]) and "->" not in L[e] \
                and not _DECL.match(L[e]):
            e += 1
        if e - k < 6:
            k = e + 1
            continue
        obj, dst, take = {}, {}, {}
        for q in range(k, e):
            m = _TAKE.match(L[q])
            if m:
                take[m.group(2)] = (m.group(3), int(m.group(4) or 0), q)
                continue
            m = _PUT.match(L[q])
            if not m:
                continue
            if m.group(3) or m.group(6):
                obj.setdefault(m.group(3) or m.group(6), {})[int(m.group(4) or m.group(7))] = (q, bare(m.group(11)).replace("(float)", ""))
            else:
                dst.setdefault(m.group(9), {})[int(m.group(10) or 0)] = (q, bare(m.group(11)))
        done = False
        for o, ws in obj.items():
            for b, ds in dst.items():
                at = {}
                for off, (q, v) in ds.items():
                    w = take[v][1] if v in take and take[v][0] == o and count(v, text) == 3 else next(
                        (w for w, (_q, z) in ws.items() if z == v), None)
                    if w is not None:
                        at.setdefault(off - 4 * w, {})[w] = (q, v)
                for off, got in at.items():
                    n = len(got)
                    if n < 3 or sorted(got) != list(range(n)) or set(ws) != set(got) or not any(v in take for _q, v in got.values()):
                        continue
                    drop = {q for q, _v in got.values()} | {take[v][2] for _q, v in got.values() if v in take}
                    last = max(drop | {ws[w][0] for w in got})
                    ind = re.match(r"^ *", L[last]).group(0)
                    lo = min(ws[w][0] for w in got)
                    out = [l for q, l in enumerate(L[k:last + 1], k) if q not in drop]
                    L[k:last + 1] = out + ["%s*(il2c_so%d*)((char*)(%s) + %d) = *(il2c_so%d*)&%s;" % (ind, n, b, off, n, o)]
                    hit.append((o, n, lo - sum(q < lo for q in drop)))
                    done = True
                    break
                if done:
                    break
            if done:
                break
        k = k + 1 if done else e + 1
        if done:
            break
    if not hit:
        return text
    o, n, lo = hit[0]
    text = "\n".join(L)
    if "struct il2c_so%d " % n not in text:
        text = "struct il2c_so%d { int w[%d]; };\n" % (n, n) + text
        lo += 1
    return parted(text, o, n, lo)


def parted(text, o, n, lo):
    """The object o from line lo on as one of its own, of n words, where o was used before."""
    L = text.split("\n")
    hd = next(((a, b) for a, b in _heads(L) if a <= lo < b), None)
    if not hd or not any(count(o, L[q]) and not _DECL.match(L[q]) for q in range(hd[0], lo)):
        return text
    a, b = hd
    bl = _blocks(L, a, b)
    new = "x9" + o[3:]
    if not bl or bl[0][lo][0] != a or count(new, text) or any(re.match(r"^ *\w+:$", l) for l in L[a:b]):
        return text                                        # (only at the function's outer level, without labels: the text's
    ds = [q for q in range(a, b) if _DECL.match(L[q]) and _DECL.match(L[q]).group(3) == o]      # order is the code's)
    if len(ds) != 1 or bl[0][ds[0]][0] != a:
        return text
    top = max([n] + [int(z) + 1 for q in range(lo, b) for z in re.findall(r"&%s\[(\d+)\]" % o, L[q])])
    for q in range(lo, b):
        L[q] = re.sub(r"\b%s\b" % o, new, L[q])
    L.insert(ds[0], "    int %s[%d];" % (new, top))
    return scopes("\n".join(L), (o, new))


# ---- a vector's operator= -----------------------------------------------------------------------------------------

def _defs(L, a, b):
    """{temporary: (line, its value)} of those set once in the lines a..b-1."""
    n, out = {}, {}
    for q in range(a, b):
        m = _SET.match(L[q])
        if m:
            n[m.group(1)] = n.get(m.group(1), 0) + 1
            out[m.group(1)] = (q, m.group(2))
    return {t: v for t, v in out.items() if n[t] == 1}


_BARRIER = 'extern "C" void _ReadWriteBarrier(void);\n#pragma intrinsic(_ReadWriteBarrier)\n'


def spent(text, path):
    """`it = uninitialized_copy(first, last, dest, tag());`: a call that gets the address of a parameter's home (what it
    returns goes there) and, for a parameter it never looks at, the value of the same home: an empty object by value,
    which nothing sets. The other arguments are read before it."""
    if not path or not re.search(r"\(int\)&[ax]\d", text):
        return text
    import calleebody
    was = text
    for m in re.finditer(r"(?m)^static __forceinline void (il2c_w5_(\w{8})v)\([^)]*\) \{ (FUN_\2)\(b0, b1, b2, b3, b4\); \}\n", text):
        text = text.replace(m.group(0), "").replace(m.group(1) + "(", m.group(3) + "(")
    L = text.split("\n")
    for a, b in _heads(L):
        defs = _defs(L, a, b)

        def val(e):
            e = bare(e)
            while e in defs:
                e = bare(defs[e][1])
            return e[5:] if e.startswith("(int)*(volatile") else e
        for k in range(a, b):
            m = re.match(r"^( +)(?:(t\d+) = \(int\))?(FUN_([0-9a-f]{8}))\(", L[k])
            cs = calls(L[k]) if m else []
            if len(cs) != 1 or len(cs[0][3]) < 4:
                continue
            name, x, y, args = cs[0]
            vs = [val(e) for e in args]
            out = [i for i, v in enumerate(vs) if re.match(r"^&[ax]\d+$", v)]
            if len(out) != 1:
                continue
            h = vs[out[0]][1:]
            tag = [i for i, v in enumerate(vs) if v in (h, "y" + h[1:], "a" + h[1:])]
            if len(tag) != 1 or tag[0] != len(args) - 1 or sum(c[0] == name for z in L for c in calls(z)) != 1:
                continue
            d = calleebody.declared(text).get(int(m.group(4), 16))
            sm = calleebody.summary(path, int(m.group(4), 16), d[3].strip("_"), len(args)) if d and d[0] == "free" else None
            if not sm or len(sm[0]) < len(args) or sm[0][tag[0]] != ("no", "no", False, False) or tag[0] in sm[4]:
                continue
            put, ret = None, bool(count(h, "\n".join(L[k + 1:b])))
            if h[0] == "x":                              # (the home held the last iterator meanwhile: a register's spill)
                ps = [q for q in range(a, k) if re.match(r"^ +\*\(int\*\)&\(%s\) = " % h, L[q])]
                if len(ps) > 1 or ps and count(h, "\n".join(L[a:b])) > 6:
                    continue
                put = ps[0] if ps else None
            elif ret:
                continue
            if ret and put is not None:
                continue
            if out[0] or m.group(2) or "%s(" % name.replace("FUN_", "il2c_uc_") in text:
                continue
            new = []
            for i in range(1, len(args) - 1):
                if put is not None and re.match(r"^\*\(volatile int\*\)&\(%s\)$" % h, vs[i]):
                    new.append(L[put].split(" = ", 1)[1][:-1])
                else:
                    new.append(args[i])
            uc, n = name.replace("FUN_", "il2c_uc_"), range(len(new))
            put_, line = L[put] if put is not None else None, "%s%s%s(%s);" % (m.group(1), "*(int*)&(%s) = " % h if ret else "", uc, ", ".join("(int)(%s)" % e for e in new))
            body = [l for q, l in enumerate(L[a:k], a) if q != put] + [line] + L[k + 1:b]
            j = "\n".join(body)
            for t in {bare(args[-1]), bare(args[0]), *[bare(args[i]) for i in range(len(args)) if "volatile" in vs[i]]}:
                if t in defs and len(re.findall(r"\b%s\b" % t, j)) == 2:                             # (their temporaries)
                    j = re.sub(r"(?m)^ +%s = .*\n" % t, "", j)
            for o in (h, "y" + h[1:]):
                if o[0] != "a" and not count(o, re.sub(r"(?m)^ +int %s;\n" % o, "", j)):
                    j = re.sub(r"(?m)^ +int %s;\n" % o, "", j)
            if put_ and count(h, j):
                continue                                 # (read elsewhere as well)
            text = "\n".join(L[:a] + j.split("\n") + L[b:])
            hs = [q for q, l in enumerate(text.split("\n")) if re.search(r"\b%s\([^{]*\);$" % name, l) and not l.startswith(" ")]
            if len(hs) != 1:
                return was
            Z = text.split("\n")
            Z[hs[0]] = "\n".join([
                "struct il2c_it { int p; explicit il2c_it(int q) : p(q) {} };",
                *([] if "struct il2c_et " in text else ["struct il2c_et { il2c_et() {} };"]),
                "il2c_it __cdecl %s(%s, il2c_et);" % (name, ", ".join("il2c_it" for _ in n)),
                "static __forceinline %s %s(%s)" % ("int" if ret else "void", uc, ", ".join("int a%d" % q for q in n)), "{",
                "    const il2c_it i(%s(%s, il2c_et()));" % (name, ", ".join("il2c_it(a%d)" % q for q in n)), *(["    return i.p;"] if ret else []), "}"])
            return "\n".join(Z)
    return was


@textmemo.memo
def reread(text):
    """`x.mpBegin` kept in a temporary at its first use and named again later: read again each time, as the source does
    (cl finds the equal loads itself and weighs each by its own uses). Only where nothing on the way can have written."""
    L = text.split("\n")
    for a, b in _heads(L):
        bl = _blocks(L, a, b)
        if not bl:
            continue
        for t, (k, e) in _defs(L, a, b).items():
            m = re.match(r"^\*\(int\*\)\(\(char\*\)\((?:\(int\)\((?=\w+\)\)))?(\w+)\)?\)(?: \+ \d+)?\)$", bare(e))
            us = [q for q in range(a, b) if q != k and re.search(r"\b%s\b(?!;)" % t, L[q])]
            if not m or not us or us[0] < k or len(re.findall(r"(?m)^ +%s = " % m.group(1), text)) > 1:
                continue

            def clean(u):
                q = u - 1
                while q > k:
                    l = L[q].strip()
                    if l.startswith("} else"):                                    # (the other arm is not on the way)
                        o = bl[0][q - 1][0]
                        if o <= k:
                            return False
                        q = o - 1
                        if L[q].strip().startswith("} else"):
                            continue
                    if calls(L[q]) or "->" in L[q] or "il2c_uc" in L[q] or re.match(r"^(?:mem|str)\w+\(", l) or re.match(r"^\*.* [-+|&^]?= ", l) or l.endswith(":") or \
                            re.match(r"^(?:for|while|do)\b", l):
                        return False
                    q -= 1
                return True
            if all(clean(u) for u in us):
                for u in us:
                    L[u] = re.sub(r"\b%s\b" % t, lambda _m: "((int)(%s))" % bare(e), L[u])
                L[k] = ""
    return "\n".join(l for l in L if l)


def _term(e, env):
    """The value of an expression with its temporaries put in, as a sum: a sorted tuple of (factor, term) (None: not one)."""
    e = re.sub(r"\((?:unsigned )?int\)|\(char\*\)", "", e)
    e = re.sub(r"\*\(int\*\)", "M", e)
    try:
        t = ast.parse(e.strip(), mode="eval").body
    except SyntaxError:
        return None

    def go(n):
        if isinstance(n, ast.Constant) and isinstance(n.value, int):
            return {(): n.value}
        if isinstance(n, ast.Name):
            return go_name(n.id)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "M" and len(n.args) == 1:
            x = go(n.args[0])
            return None if x is None else {(("M", key(x)),): 1}
        if isinstance(n, ast.BinOp):
            x, y = go(n.left), go(n.right)
            if x is None or y is None:
                return None
            if isinstance(n.op, (ast.Add, ast.Sub)):
                s_ = 1 if isinstance(n.op, ast.Add) else -1
                out = dict(x)
                for k_, v in y.items():
                    out[k_] = out.get(k_, 0) + s_ * v
                return {k_: v for k_, v in out.items() if v}
            if isinstance(n.op, ast.Mult):
                if set(y) - {()}:
                    x, y = y, x
                if set(y) - {()}:
                    return None
                return {k_: v * y.get((), 0) for k_, v in x.items()}
            if isinstance(n.op, ast.LShift) and not set(y) - {()}:
                return {k_: v << y.get((), 0) for k_, v in x.items()}
        return None

    def go_name(t_):
        if t_ in env:
            e_ = env[t_]
            return dict(e_) if isinstance(e_, tuple) else {((t_,),): 1}
        return {((t_,),): 1}

    def key(x):
        return tuple(sorted(x.items(), key=repr))
    r = go(t)
    return None if r is None else key(r)


@textmemo.memo
def one_end(text):
    """`.. mpEnd = mpBegin + n;` after an if with three arms: cl copies the statement into the arms, so each arm of the
    machine code sets the same member from the same sum; the source has it once, behind them."""
    if text.count(" + 4) = ") < 3:
        return text
    L = text.split("\n")
    for a, b in _heads(L):
        bl = _blocks(L, a, b)
        if not bl:
            continue
        defs = _defs(L, a, b)
        env = {}
        for t, (q, e) in sorted(defs.items(), key=lambda z: z[1][0]):
            if calls(L[q]) or "->" in L[q] or "M" in e or "*(" in e or re.search(r"\)\(%s\) \+ 4\) = " % t, text):
                continue                                # (loads and calls stay names)
            v = _term(e, env)
            if v is not None:
                env[t] = v
        ends = []
        for k in range(a, b):                          # an arm's end: the member's store, then only stores or a load's name
            m = re.match(r"^( +)\*\(int\*\)\(\(char\*\)\((\w+)\) \+ 4\) = (.*);$", L[k])
            if m:
                ends.append((k, m.group(2), m.group(3)))
        for o in {e[1] for e in ends}:
            es = [e for e in ends if e[1] == o]
            if len(es) != 3:
                continue
            got = []
            for k, _o, e in es:
                q = k + 1
                while q < b and re.match(r"^ +\*\(int\*\)\(\(char\*\)\(%s\)(?: \+ 8)?\) = [^;]*;$" % o, L[q]):
                    q += 1
                if not L[q].lstrip().startswith("}"):
                    break
                lo = bl[0][k][0]
                loc, begin = dict(env), None
                for z in range(lo, q):
                    s = _SET.match(L[z])
                    if s and s.group(1) in defs and bare(s.group(2)) == "*(int*)((char*)(%s))" % o:
                        loc[s.group(1)] = _term("*(int*)((char*)(%s))" % o, {})      # (the name of its first member)
                    elif s and s.group(1) in defs and "->" not in L[z] and not calls(L[z]) and "*(" in L[z]:
                        v = _term(s.group(2), loc)
                        if v is not None:
                            loc[s.group(1)] = v
                    elif s and s.group(1) in defs and "->" not in L[z] and not calls(L[z]):
                        v = _term(s.group(2), loc)
                        if v is not None:
                            loc[s.group(1)] = v
                    s = re.match(r"^ +\*\(int\*\)\(\(char\*\)\(%s\)\) = (.*);$" % o, L[z])
                    if s:
                        begin = _term(s.group(1), loc)
                v = _term(e, loc)
                if v is None:
                    break
                if begin is not None:                   # (what it just stored there, as the member)
                    d = dict(v)
                    if len(begin) != 1 or d.get(begin[0][0]) != begin[0][1]:
                        break
                    del d[begin[0][0]]
                    f = dict(_term("*(int*)((char*)(%s))" % o, {}))
                    for x_, c in f.items():
                        d[x_] = d.get(x_, 0) + c
                    v = tuple(sorted(d.items(), key=repr))
                got.append((k, q, v))
            if len(got) != 3 or len({v for _k, _q, v in got}) != 1:
                continue
            v = dict(got[0][2])
            mem = _term("*(int*)((char*)(%s))" % o, {})[0][0]
            ns = [x_ for x_ in v if x_ != mem]
            if v.get(mem) != 1 or len(ns) != 1 or len(ns[0]) != 1 or len(ns[0][0]) != 1:
                continue
            n, by = ns[0][0][0], v[ns[0]]
            out = {bl[0][q - 1] for _k, q, _v in got}
            # the block the three arms stand in: the one that holds the if of the first
            top = bl[0][min(bl[0][k][0] for k, _q, _v in got) - 1]
            last = max(q for _k, q, _v in got)
            z = last
            while bl[0].get(z) != top and z + 1 < b and L[z + 1].lstrip().startswith("}"):
                z += 1
            if L[z].strip() != "}" or bl[0].get(z) != top or len(out) != 3:
                continue
            ind = re.match(r"^ *", L[z]).group(0)
            drop = {k for k, _q, _v in got}
            new = [l for q, l in enumerate(L[:z + 1]) if q not in drop] + [
                "%s*(int*)((char*)(%s) + 4) = (int)(((int)(%s) * %d) + (int)*(int*)((char*)(%s)));" % (ind, o, n, by, o)] + L[z + 1:]
            text = "\n".join(new)
            for t in defs:                              # (their sums' names)
                if len(re.findall(r"\b%s\b" % t, text)) == 2 and not calls(L[defs[t][0]]) and "->" not in L[defs[t][0]]:
                    text = re.sub(r"(?m)^ +%s = .*\n" % t, "", text)
            return text
    return text


def container(text, path):
    """A vector's operator= and its copy constructor: the whole of the rules spent to fields (each is right there and
    seldom elsewhere: measured)."""
    x = spent(text, path)
    y = one_end(x)
    if y != x:
        return pointers(reread(spans(scaled(y))))
    if x == text:
        return text
    y = scaled(x)
    return pointers(reread(y)) if y != x else fields(x)


def first(text, lf):
    """The version that goes first, with the objects of this module (the last step of il2c_lift.unit)."""
    if not ON or "FUN_" not in text:
        return text
    path = getattr(getattr(lf, "img", None), "path", None)
    if CONTAINERS:
        x = container(text, path)
        if x != text:
            return x
    if "& (unsigned char)2)" in text:
        import condtemp
        x = condtemp.conditional(text)
        if x != text:
            text = condtemp.allok(x)
    if "return il2c_R(" in text:
        import insertform
        text = insertform.first(text, lf)
    x = pairs(tags(found(ends(joined(text)))))
    if WIDTHS and "(int)&v_l" in x:
        seen = touched(lf)
        x = widths(x, seen, 0x4000 if hasattr(lf, "sys_slot") else None) if seen is not None else x
    if BODIES:
        try:
            x = empties(x, path)
        except Exception:
            pass
    x = tail_calls(scopes(copied(x)), tail_targets(lf))
    if BODIES and ("il2c_tag" in x or "il2c_et()" in x):
        import calleebody                               # a function that takes a tag is a container's own: its body
        to = tag_calls(x)                               #  stands in the caller's unit
        if to and path:
            x = calleebody.bodies(x, path, lambda va, d: va in to)[0]
    return x


@textmemo.memo
def ends(text):
    """`node* r = &mAnchor; while (..) ..; if (r == &mAnchor || ..)`: the address of a member that a variable starts from
    and is compared with later, written out at each place. Kept in one variable, cl knows on the way that skips the loop
    that the two are equal and jumps past the comparison the original makes."""
    for m in list(re.finditer(r"(?m)^( +)(t\d+) = \(int\)\((\(int\)\((?:self|this)\) \+ \(int\)\d+)\);\n", text)):
        e = m.group(2)
        c = re.search(r"(?m)^%s(t\d+) = \(int\)\(%s\);$" % (m.group(1), e), text)
        if not c or len(re.findall(r"(?m)^ *%s = " % e, text)) != 1 or len(re.findall(r"(?m)^ *%s = " % c.group(1), text)) < 2 or \
                not re.search(r"\b(?:%s [!=]= %s|%s [!=]= %s)\b" % (c.group(1), e, e, c.group(1)), text):
            continue
        text = re.sub(r"\b%s\b" % e, "((int)(%s))" % m.group(3), re.sub(r"(?m)^ +int %s;\n" % e, "", text.replace(m.group(0), "", 1)))
    return text


_LASTTWO = re.compile(r"(?m)^( +)( +)(t\d+) = \(int\)\((t\d+) \+ \(int\)(\d+)\);\n\1\2return \(int\)\(\3\);\n\1\}\n"
                      r"\1(t\d+) = \(int\)\((t\d+) \+ \(int\)\5\);\n\1return \(int\)\(\6\);$")


@textmemo.memo
def joined(text):
    """`if (..) {it = insert(..);} return it->second;`: two ways out at the end that return the same member of what
    each found, one return after the if. cl copies such a return into the arm by itself, behind it."""
    def new(m):
        return "%s%s%s = %s;\n%s}\n%sreturn (int)(%s + (int)%s);" % (m.group(1), m.group(2), m.group(7), m.group(4), m.group(1), m.group(1),
                                                                  m.group(7), m.group(5))
    return _LASTTWO.sub(new, text) if "return" in text else text


_READ = re.compile(r"^(?:\(int\))?\*\(int\*\)(\(\(char\*\)\([^;]*\))$")


@textmemo.memo
def pointers(text, every=False):
    """`copy(x.mpBegin, x.mpEnd, ..)`: a word of memory that is handed on as it was read, and that the function also
    reads for arithmetic (`x.mpEnd - x.mpBegin`): a pointer. cl keeps a pointer read and an integer read of one address
    apart, so the original reads it twice where ours, with integers only, has one register or a spill for both.
    With every: each word handed on straight from memory."""
    L = text.split("\n")
    done = False
    for a, b in _heads(L):
        defs, body, hits = _defs(L, a, b), "\n".join(L[a:b]), []
        for k in range(a, b):
            if "(" not in L[k]:
                continue
            for name, x, y, args in calls(L[k]):
                for i, e in enumerate(args):
                    v, t = bare(e), None
                    if v in defs and defs[v][0] == k - 1 and len(re.findall(r"\b%s\b" % v, body)) == 3:
                        t, v = v, bare(defs[v][1])       # (read just before the call, for it alone)
                    m = _READ.match(v)
                    if not m or _close(v, v.index("((char*)") if v.startswith("*") else v.index("((char*)")) != len(v) - 1:
                        continue
                    if not every:
                        n = body.count("*(int*)" + m.group(1))
                        if n - sum(bare(z).endswith("*(int*)" + m.group(1)) for q in range(a, b) if "FUN_" in L[q]
                                   for c in calls(L[q]) for z in c[3]) - (t is not None) < 1:
                            continue
                    hits.append((k, name, i, len(args), e, m.group(1), t))
        for k, name, i, n, e, at, t in hits:
            c = next((c for c in calls(L[k]) if c[0] == name and i < len(c[3]) and c[3][i] in (e, "(char*)(%s)" % e)), None)
            if not c:
                continue
            T = "\n".join(L)
            d = re.search(r"(?m)^(?!  ).*\b%s\(\.\.\.\)" % name, T)
            args, ty = list(c[3]), "*(char**)" + at
            if not d:
                new = retype(T, name, i, n, "char*")
                if new is None:
                    args[i] = "(unsigned int)(%s)" % ty
                    continue
                if new != T:
                    L = new.split("\n")
                    for q in range(a, len(L)):           # (its other calls hand an integer on)
                        for o in reversed(calls(L[q])):
                            if o[0] == name and len(o[3]) == n and not o[3][i].startswith("(char*)("):
                                z = list(o[3])
                                z[i] = "(char*)(%s)" % z[i]
                                L[q] = L[q][:o[1]] + ", ".join(z) + L[q][o[2]:]
                    c = next(c for c in calls(L[k]) if c[0] == name and c[3][i] == "(char*)(%s)" % e)
                    args = list(c[3])
            args[i] = ty
            L[k] = L[k][:c[1]] + ", ".join(args) + L[k][c[2]:]
            if t:
                L[k - 1] = ""
            done = True
    return "\n".join(l for l in L if l) if done else text


_SPAN = re.compile(r"^( +)(?:(t\d+) = \(int\))?(mem(?:cpy|move))\(")


@textmemo.memo
def spans(text):
    """`memcpy(d, f, l - f)`: a copy of the range f..l, by a small inline function of the three pointers."""
    if "memcpy(" not in text and "memmove(" not in text:
        return text
    L, used = text.split("\n"), set()
    for a, b in _heads(L):
        defs = _defs(L, a, b)
        for k in range(a, b):
            m = _SPAN.match(L[k])
            e = _close(L[k], m.end() - 1) if m else -1
            if e < 0 or L[k][e:] != ");" or m.group(2):
                continue
            args = [bare(z) for z in _split(L[k][m.end():e])]
            args = [bare(re.sub(r"^\((?:const )?void\*\)|^\(unsigned int\)", "", z)) for z in args]
            args = [bare(re.sub(r"^\(unsigned int\)", "", z)) for z in args]
            if len(args) != 3 or args[2] not in defs or defs[args[2]][0] >= k or \
                    any(calls(L[q]) or "->" in L[q] or _SPAN.match(L[q]) or re.match(r"^ +\*", L[q]) for q in range(defs[args[2]][0], k)) or \
                    len(re.findall(r"\b%s\b" % args[2], "\n".join(L[a:b]))) != 3:
                continue
            s_ = re.match(r"^(.*) - (.*)$", defs[args[2]][1][5:] if defs[args[2]][1].startswith("(int)") else "")
            if not s_ or s_.group(1).count("(") != s_.group(1).count(")") + 1:
                continue
            last, f = bare(s_.group(1)[1:]), bare(s_.group(2)[:-1])
            if bare(re.sub(r"^\(int\)", "", f)) != bare(re.sub(r"^\(int\)", "", args[1])):
                continue
            L[k] = "%sil2c_span_%s((char*)(%s), (char*)(%s), (char*)(%s));" % (m.group(1), m.group(3), args[1], last, args[0])
            L[defs[args[2]][0]] = ""
            used.add(m.group(3))
    if not used:
        return text
    text = "\n".join(l for l in L if l)
    at = text.index("\n", text.rindex("#include")) + 1 if "#include" in text else 0
    i = next((m.start() for m in re.finditer(r"(?m)^(?:struct|extern|static|class)\b", text) if m.start() >= at), at)
    return text[:i] + "".join("static __forceinline char* il2c_span_%s(const char* f, const char* l, char* d)\n{\n    %s(d, f, (unsigned int)(l - f));\n"
                              "    return d;\n}\n" % (n, n) for n in sorted(used)) + text[i:]


@textmemo.memo
def scaled(text):
    """`n * 28` as cl makes it, `(n * 8 - n) * 4` in steps of one temporary each: the product again."""
    if not re.search(r"= \(int\)\(t\d+ - t\d+\);", text):
        return text
    L, hit = text.split("\n"), False
    for a, b in _heads(L):
        defs, env = _defs(L, a, b), {}
        for t, (q, e) in sorted(defs.items(), key=lambda z: z[1][0]):
            if "*(int*)" in e or "->" in e or "FUN_" in e or not re.match(r"^\(int\)\([()\w +*<-]*\)$", e):
                continue
            v = _term(e, env)
            d = dict(v) if v is not None else {}
            if len(d) == 1 and next(iter(d)) and next(iter(d.values())) > 1:
                env[t] = v
                (x,), c = next(iter(d.items()))
                x = x[0] if len(x) == 1 else ""
                if x and c & (c - 1) and (" - " in e or "* (int)" in e) and bare(e) != "%s * (int)%d" % (x, c) and x != t:
                    L[q] = "%s%s = (int)(((int)(%s) * %d));" % (re.match(r"^ *", L[q]).group(0), t, x, c)
                    hit = True
    if not hit:
        return text
    text = "\n".join(L)
    more = True
    while more:                                       # (the steps nobody reads now)
        more = False
        for m in re.finditer(r"(?m)^ +(t\d+) = \(int\)\([()\w +*<-]*\);\n", text):
            if len(re.findall(r"\b%s\b" % m.group(1), text)) == 2 and "FUN_" not in m.group(0):
                text, more = text.replace(m.group(0), "", 1), True
                break
    return text


_MEMBER = re.compile(r"^( +)\*\(int\*\)\(\(char\*\)\((t\d+|(?:\(int\)\()?(?:self|this)\)?)\)(?: \+ (\d+))?\) = \(int\)\((t\d+|\(int\)0)\);$")


@textmemo.memo
def fields(text):
    """`mpBegin(p), mpEnd(p), mpCapacity(p + n)`: a constructor sets an object's members in their order; the machine code
    has the stores as the scheduler left them."""
    t2 = re.sub(r"(?m)^( +)char\* (op\d+) = \(char\*\)\((\w+)\) \+ (\d+);\n\1\*\(int\*\)\(\2\) = ", lambda m: m.group(0) if len(re.findall(r"\b%s\b" % m.group(2), text)) != 2 else
                "%s*(int*)((char*)(%s) + %s) = " % (m.group(1), m.group(3), m.group(4)), text)
    L, hit, k = t2.split("\n"), False, 0
    while k < len(L):
        m = _MEMBER.match(L[k])
        q = k
        while m and q < len(L) and (n := _MEMBER.match(L[q])) and n.group(2) == m.group(2):
            q += 1
        if m and q - k >= 2:
            ks = [int(_MEMBER.match(l).group(3) or 0) for l in L[k:q]]
            if ks != sorted(ks) and len(set(ks)) == len(ks) and sorted(ks) == list(range(min(ks), min(ks) + 4 * len(ks), 4)):
                L[k:q] = sorted(L[k:q], key=lambda l: int(_MEMBER.match(l).group(3) or 0))
                hit = True
        k = max(q, k + 1)
    return "\n".join(L) if hit else text
