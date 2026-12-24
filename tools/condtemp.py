"""condtemp.py: `String s = name ? Convert(name) : String();`: a class with a destructor, made by one of two temporaries.

cl gives such a statement a word of flags (which temporary was made, so which one to destroy): the machine code sets 1 or
2, copies the object with its copy constructor, and tests the two bits, each with the destructor written out behind it. In
lifted text that is thirty statements on three arrays and a flag; no such text makes cl keep the flag's first store or
give the object's words registers as the class does. conditional() writes the class (its constructor and destructor as the
statements have them) and the statement."""
import os
import textmemo
import textre as re
from calleebody import _split
from objvals import _blocks, _close, _defs, _heads, bare, calls

ON = os.environ.get("L2C_CONDTEMP", "1") == "1"
_WORD = r"\(\*\(int\*\)&%s\[(\d+)\]\)"


def _until(L, k, ind):
    """The line that closes the block opened in line k, at the indentation ind."""
    q = k + 1
    while q < len(L) and not L[q].startswith(ind + "}"):
        q += 1
    return q


def _gone(L, k, defs, obj):
    """The destructor of obj written out from line k on: (the line after it, (mask, bound, the function that frees)), or
    None. `d = w2 - w0; [d = d & mask;] if (d > n) { if (w0 != 0) { free(w0); } }`."""
    word = {}

    def val(e):
        e = bare(e)
        for _ in range(8):
            if e.startswith("(int)") and _close(e, 5) == len(e) - 1:
                e = bare(e[5:])
            if e in defs:
                e = bare(defs[e][1])
            else:
                break
        m = re.match(r"^\*\(int\*\)&%s\[(\d+)\]$" % obj, e)
        return "w%s" % m.group(1) if m else word.get(e, e)
    ind = re.match(r"^ *", L[k]).group(0)
    q, seen, mask = k, {}, None
    while q < len(L) and (m := re.match(r"^%s(t\d+) = (.*);$" % ind, L[q])):
        e = m.group(2)
        if "FUN_" in e or "->" in e:
            return None
        d = re.match(r"^\(int\)\((.*) - (.*)\)$", e)
        a = re.match(r"^\(int\)\((t\d+) & \(int\)\(-(\d+)\)\)$", e)
        if d and val(d.group(1)) == "w2" and val(d.group(2)) == "w0":
            seen[m.group(1)] = None
        elif a and a.group(1) in seen:
            seen[m.group(1)] = int(a.group(2))
        elif val(m.group(1)) not in ("w0", "w2") and not re.match(r"^\(int\)\(t\d+ & \(int\)\(-3\)\)$", e):
            return None
        q += 1
    if q + 4 >= len(L):
        return None
    m = re.match(r"^%sif \((t\d+) > \(int\)(\d+)\) \{$" % ind, L[q])
    n = re.match(r"^%s    if \((t\d+|\(\*\(int\*\)&\w+\[0\]\)) != (t\d+|\(int\)0)\) \{$" % ind, L[q + 1])
    f = re.match(r"^%s        (FUN_[0-9a-f]{8})\(\(unsigned int\)\((.*)\)\);$" % ind, L[q + 2])
    if not m or m.group(1) not in seen or not n or not f or val(n.group(1)) != "w0" or val(f.group(2)) != "w0" or \
            val(n.group(2)) not in ("(int)0", "0") or L[q + 3] != ind + "    }" or L[q + 4] != ind + "}":
        return None
    return q + 5, (seen[m.group(1)], int(m.group(2)), f.group(1))


@textmemo.memo
def conditional(text):
    if not ON or "& (unsigned char)2)" not in text or "& (unsigned char)1)" not in text or "} else {" not in text:
        return text
    L = text.split("\n")
    for a, b in _heads(L):
        defs = _defs(L, a, b)
        for k in range(a, b):
            m = re.match(r"^( +)if \((.*)\) \{$", L[k])
            if not m:
                continue
            got = _one(L, a, b, k, m.group(1), m.group(2), defs)
            if got:
                return got
    return text


def _one(L, a, b, k, ind, cond, defs):
    e1 = _until(L, k, ind)
    if L[e1] != ind + "} else {":
        return None
    e2 = _until(L, e1, ind)
    if L[e2] != ind + "}" or e2 + 6 > b:
        return None
    # the first arm: the flag 1, and a call whose first argument is where its object goes
    flag = res = call = None
    for l in L[k + 1:e1]:
        l = l.strip()
        if m := re.match(r"^(t\d+) = \(int\)\((?:t\d+ [+|] )?\(int\)1\);$", l):
            flag = m.group(1)
        elif (cs := calls("    " + l)) and len(cs) == 1 and (m := re.match(r"^(t\d+) = \(int\)FUN_", l)):
            res, call = m.group(1), cs[0]
        elif not re.match(r"^t\d+ = \(int\)\(\(\*\(int\*\)&\w+\[\d+\]\)\);$", l):
            return None
    if not flag or not res or len(call[3]) < 2:
        return None

    arm = {}

    def val(e):
        e = bare(e)
        while e in defs or e in arm:
            e = bare(defs[e][1] if e in defs else arm[e])
        return e[5:] if e.startswith("(int)&") else e
    o1 = re.match(r"^&(\w+)$", val(call[3][0]))
    # the second: the flag 2, and an object built in place
    init, o2, meth, two = {}, None, None, False
    for l in L[e1 + 1:e2]:
        l = l.strip()
        if l == "%s = (int)((int)2);" % flag:
            two = True
        elif m := re.match(r"^\(\*\(int\*\)&(\w+)\[(\d+)\]\) = \(int\)\((.*)\);$", l):
            if o2 not in (None, m.group(1)):
                return None
            o2 = m.group(1)
            init[int(m.group(2))] = val(m.group(3))
        elif m := re.match(r"^\(\(C_([0-9a-f]{8})\*\)\((t\d+)\)\)->FUN_\1\((.*)\);$", l):
            if meth or val(m.group(2)) != "&%s" % o2:
                return None
            meth = (m.group(1), [val(z) for z in _split(m.group(3))])
        elif m := re.match(r"^(t\d+) = \(int\)\((.*)\);$", l):
            if m.group(1) == res:
                if val(m.group(2)) != "&%s" % o2:
                    return None
            elif "FUN_" in l or "*(" in l:
                return None
            else:
                arm[m.group(1)] = m.group(2)
        else:
            return None
    consts = [*init.values(), *(meth[1] if meth else [])]
    if not o1 or not two or not o2 or o1.group(1) == o2 or sorted(init) != [0, 1, 2] or \
            any(not re.match(r"^(?:\(int\))?(?:\d+|\(-\d+\)|g_\w+)$", z) for z in consts):
        return None
    o1 = o1.group(1)
    arm.clear()
    # the copy
    m = re.match(r"^%s(t\d+) = \(int\)\(\(int\)&(\w+)\);$" % ind, L[e2 + 1])
    c = m and re.match(r"^%s\(\(C_([0-9a-f]{8})\*\)\(%s\)\)->FUN_\1\(\(unsigned int\)\(%s\)\);$" % (ind, m.group(1), res), L[e2 + 2])
    if not c:
        return None
    o3, q = m.group(2), e2 + 3
    # the two temporaries go
    how = set()
    for bit, o in ((2, o2), (1, o1)):
        m = re.match(r"^%s(t\d+) = \(unsigned char\)\(\(unsigned char\)\(%s\) & \(unsigned char\)%d\);$" % (ind, flag, bit), L[q])
        if not m or L[q + 1] != "%sif (%s != (unsigned char)0) {" % (ind, m.group(1)):
            return None
        if o == o2:                                     # (its words are the constants, or what the first arm read of them)
            more = {}
            for l in L[k + 1:e1]:
                if z := re.match(r"^ *(t\d+) = \(int\)\((\(\*\(int\*\)&%s\[\d+\]\))\);$" % o2, l):
                    more[z.group(1)] = (0, "(int)(%s)" % z.group(2))
            g = _gone(L, q + 2, {**defs, **more}, o)
        else:
            g = _gone(L, q + 2, defs, o)
        if not g or L[g[0]] != ind + "}":
            return None
        how.add(g[1])
        q = g[0] + 1
    if len(how) != 1:
        return None
    # the object itself goes at the end of its block
    end = q
    while end < b and not (L[end].startswith(ind[:-4] + "}") and len(ind) > 4) and L[end] != "}":
        end += 1
    out = None
    for z in range(q, end):
        if L[z].startswith(ind) and L[z][len(ind)] != " " and (g := _gone(L, z, defs, o3)) and g[1] in how:
            y = z
            out = (y, g[0])
            break
    if not out:
        return None
    rest = "\n".join(L[out[1]:end])
    mid = "\n".join(L[q:out[0]])
    if re.search(r"\b%s\b" % o3, rest) or re.search(r"\b(?:return|goto)\b", mid):
        return None
    w0 = [t for t, (at, e) in defs.items() if q <= at < out[0] and bare(e) == "*(int*)&%s[0]" % o3]
    if any(re.search(r"\b%s\b" % t, rest) for t in w0):
        return None
    inside = "\n".join(L[a:k] + L[q:out[0]] + L[out[1]:b])
    if any(re.search(r"\b%s\b(?!\[\d+\];|;)" % o, inside) for o in (o1, o2)):
        return None
    name, obj = "il2c_s%s" % call[0][4:], "x7%s" % re.sub(r"\D", "", o3)
    text = "\n".join(L)
    if len(re.findall(r"\b%s\(" % call[0], text)) != 2 or re.search(r"\b%s\b" % obj, text) or name in text:
        return None
    args = ", ".join(call[3][1:])
    new = L[a:k] + ["%s%s %s((%s) ? %s(%s) : %s());" % (ind, name, obj, cond, call[0], args, name)] + \
        [l for z, l in enumerate(L[q:out[0]], q) if not any(z == defs[t][0] for t in w0)] + L[out[1]:b]
    j = "\n".join(new)
    for t in w0:
        j = re.sub(r"(?m)^ +int %s;\n" % t, "", j)
        j = re.sub(r"\b%s\b" % t, "%s.w[0]" % obj, j)
    j = re.sub(r"\(\*\(int\*\)&%s\[(\d+)\]\)" % o3, r"%s.w[\1]" % obj, j)
    j = re.sub(r"\(int\)&%s\b" % o3, "(int)&%s" % obj, j)
    if re.search(r"\b%s\b(?!\[\d+\];)" % o3, j):
        return None
    j = re.sub(r"(?m)^ +int (?:%s)\[\d+\];\n" % "|".join((o1, o2, o3)), "", j)
    # the flag's first store: the class makes its own
    for m in list(re.finditer(r"(?m)^ +(v_l\d+) = \(int\)\((t\d+|\(int\)0)\);\n", j)):
        if val(m.group(2)) in ("(int)0", "0") and len(re.findall(r"\b%s\b" % m.group(1), j)) == 2:
            j = re.sub(r"(?m)^ +int %s;\n" % m.group(1), "", j.replace(m.group(0), "", 1))
    mask, n, free = next(iter(how))
    d = "w[2] - w[0]" if mask is None else "((w[2] - w[0]) & -%d)" % mask
    decl = ["struct %s {" % name, "    int w[4];",
            "    %s() { %s%s }" % (name, " ".join("w[%d] = (int)(%s);" % (i, init[i]) for i in (0, 1, 2)),
                                   " FUN_%s(%s);" % (meth[0], ", ".join(meth[1])) if meth else ""),
            "    __forceinline %s(const %s& o) { FUN_%s((unsigned int)&o); }" % (name, name, c.group(1)),
            "    __declspec(noalias) void FUN_%s(unsigned int);" % c.group(1),
            "    ~%s() { if (%s > %d) if (w[0] != 0) %s((unsigned int)(w[0])); }" % (name, d, n, free)] + \
        (["    void FUN_%s(%s);" % (meth[0], ", ".join("unsigned int" for _ in meth[1]))] if meth else []) + ["};",
         "%s __cdecl %s(%s);" % (name, call[0], ", ".join("unsigned int" for _ in call[3][1:]))]
    H = "\n".join(L[:a])
    H2 = re.sub(r"(?m)^[^\n ][^\n]*\b%s\([^\n{]*\);$" % call[0], "", H, count=1)
    if H2 == H:
        return None
    at = [m.end() for m in re.finditer(r"(?m)^(?:extern|struct|static|#)[^\n]*(?:;|>)$\n", H2)]
    free_at = re.search(r"(?m)^[^\n]*\b%s\([^\n]*;\n" % free, H2)
    if not free_at:
        return None
    # behind the last declaration the class needs, before the function
    at = max([free_at.end()] + [m.end() for g in consts if "g_" in g
                               for m in [re.search(r"(?m)^[^\n]*\b%s\b[^\n]*;\n" % g[g.index("g_"):], H2)] if m])
    return H2[:at] + "\n".join(decl) + "\n" + H2[at:] + "\n" + j + "\n" + "\n".join(L[b:])


_AND = re.compile(r"(?m)^( +)if \((v_l\d+) == \(unsigned char\)0 \|\| \((.*?)(t\d+) = \(int\)(FUN_[0-9a-f]{8}\(.*\)), \2 = \(unsigned char\)\(\(int\)1\), "
                  r"\(unsigned char\)\(\4\) == \(unsigned char\)0\)\) \{\n\1    \2 = \(unsigned char\)\(\(int\)0\);\n\1\}$")


@textmemo.memo
def allok(text):
    """`ok = ok && Write(w, it);` in a loop."""
    if "= (unsigned char)((int)1), " not in text:
        return text

    def new(m):
        if len(re.findall(r"\b%s\b" % m.group(4), text)) != 3:
            return m.group(0)
        pre = m.group(3)
        return "%s%s = %s != 0 && (%s(unsigned char)(%s)) != 0;" % (m.group(1), m.group(2), m.group(2), pre, m.group(5))
    return _AND.sub(new, text)
