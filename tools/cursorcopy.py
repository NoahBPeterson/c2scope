"""A range copy that returns its cursor in a one-pointer structure (EASTL uninitialized_copy over generic_iterator),
from an /O2 lift's C++ (il2c_lift.unit):

    R f(I first, I last, T* dest) { R r(dest); for (; first != last; ++first, ++r.p) new (r.p) T(*first); return r; }

The structure is returned through a hidden pointer and lives there (`*a4 = dest;`), kept in a register over a loop
that calls nothing and stored again after it; the iterators are structures passed by value, whose slots cl keeps up to
date (`mov [esp+8], edx` each time round). As ints cl holds all of them in registers (Spore 00b73890; 64 matched rows
of the project are written so by hand, 70 unmatched ones have the shape).
"""
import textre as re

P = r"(?:a%d|\(int\)\(a%d\))"
MEM = r"\*\(int\*\)\(\(char\*\)\((?:%s|\(int\)\(%s\))\)\)"


def rewrite(text, va):
    m = re.search(r'(?m)^(?:extern "C" )?(int|void) __cdecl FUN_%08x\(int (a\d+), ([^)]*)\)\n\{\n' % va, text)
    if not m:
        return text
    ps = re.findall(r"\bint (a\d+)\b", m.group(3))
    if len(ps) < 3 or len(ps) != m.group(3).count(",") + 1:
        return text
    ret, res, body = m.group(1), m.group(2), text[m.end():]
    e = body.find("\n}")
    tail, body = body[e:], body[:e]
    mem = re.compile(MEM % (res, res))
    f = re.search(r"(?m)^    %s = \(int\)\((?:\(int\)\()?(a\d+|t\d+)\)*;\n" % mem.pattern, body)
    if not f:
        return text
    cur = f.group(1)
    dest = cur
    if cur[0] == "t":                                  # a copy of the last parameter
        d = re.search(r"(?m)^    %s = \(int\)\(\(int\)\((a\d+)\)\);\n" % cur, body)
        if not d:
            return text
        dest = d.group(1)
        body = body[:d.start()] + body[d.end():]
        f = re.search(r"(?m)^    %s = \(int\)\((?:\(int\)\()?%s\)*;\n" % (mem.pattern, cur), body)
    if dest != ps[-1]:
        return text
    body = body[:f.start()] + "    il2c_rv il2c_r(%s);\n" % dest + body[f.end():]
    # the cursor in a register: assigned in the loop, stored after it
    kept = re.search(r"(?m)^\s+%s = \(int\)\(%s\);\n" % (mem.pattern, cur), body)
    if kept:
        body = body[:kept.start()] + body[kept.end():]
        a = body.index("il2c_r(") + len("il2c_r(%s);" % dest)
        body = body[:a] + re.sub(r"\b%s\b" % cur, "il2c_r.p", body[a:])
    body = mem.sub("il2c_r.p", body)
    # a pointer into the element, stepped beside the cursor
    for q in []:                                       # (off: cl steps the same second pointer)
        c = re.search(r"(?m)^\s+%s = \(int\)\(il2c_r\.p \+ \(int\)(\d+)\);\n" % q, body)
        s = re.findall(r"(?m)^\s+%s = \(int\)\(%s \+ \(int\)\d+\);\n" % (q, q), body)
        if len(s) != 1:
            continue
        b2 = body[:c.start()] + body[c.end():]
        b2 = b2.replace(s[0], "")
        b2 = re.sub(r"(?m)^\s+int %s;\n" % q, "", b2)
        k = int(c.group(1))

        def at(x):
            o = k + int((x.group(1) or "0").replace(" ", ""))
            return "(char*)(il2c_r.p)" + (" + %d" % o if o > 0 else " - %d" % -o if o else "")
        b2 = re.sub(r"\(char\*\)\(%s\)( [+-] \d+)?" % q, at, b2)
        if not re.search(r"\b%s\b" % q, b2):
            body = b2
    # the returned pointer
    body = re.sub(r"(?m)^    (t\d+) = \(int\)\((?:\(int\)\()?%s\)*;\n    return \(int\)\(\1\);" % res, "    return il2c_r;", body)
    body = re.sub(r"(?m)^    return(?: \(int\)\((?:\(int\)\()?%s\)*)?;$" % res, "    return il2c_r;", body)
    if re.search(r"\b%s\b" % res, body) or "return il2c_r;" not in body:
        if re.search(r"\b%s\b" % res, body):
            return text
        body += "\n    return il2c_r;"
    if re.search(r"(?m)^\s+return (?!il2c_r;)", body) or re.search(r"(?m)^\s+return;", body):
        return text
    its = [a for a in ps[:-1] if re.search(r"(?m)^\s+%s = \(int\)\(%s [+-] " % (a, a), body)]
    if len(its) != 1:
        return text
    bound = re.search(r"\b%s != (?:\(int\)\(?)?(a\d+)" % its[0], body)
    if not bound or bound.group(1) not in ps or bound.group(1) == dest:
        return text
    sig = []
    for a in ps:
        if a in (its[0], bound.group(1)):
            sig.append("il2c_it %s" % a)
            body = re.sub(r"\b%s\b(?!\.p)" % a, a + ".p", body)
        else:
            sig.append("int %s" % a)
    # the element's constructor: its `this` and its source are variables
    lines = body.split("\n")
    g = next((q for q, l in enumerate(lines) if re.match(r"^\s+if \(il2c_r\.p != \(int\)0\) \{$", l)), None)
    if g is not None:
        ind = re.match(r"\s*", lines[g]).group(0)
        e = next((q for q in range(g + 1, len(lines)) if lines[q].startswith(ind + "}")), None)
        if e is not None:
            it = its[0] + ".p"
            for q in range(g + 1, e):
                lines[q] = re.sub(r"\bil2c_r\.p\b", "il2c_t", lines[q])
                lines[q] = re.sub(r"\b%s\b" % re.escape(it), "il2c_s", lines[q])
            lines[g] += "\n%s    int il2c_t = il2c_r.p;\n%s    int il2c_s = %s;" % (ind, ind, it)
            body = "\n".join(lines)
    return text[:m.start()] + "struct il2c_it { int p; };\nstruct il2c_rv { int p; il2c_rv(int q) : p(q) {} };\n" + \
        "il2c_rv __cdecl FUN_%08x(%s)\n{\n" % (va, ", ".join(sig)) + body + tail
