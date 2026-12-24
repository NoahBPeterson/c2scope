"""scaled.py: an element's offset (`i * 40`, lifted as the shifts and adds cl makes of it) written where it is used, as
`v[i].x` has it: cl computes it once all the same, but as no variable of the source it takes part in the registers and
in the order of an address's two registers (`[i + v]`, where a variable's is `[v + i]`: Spore 006884f0)."""
import textre as re

_DEF = re.compile(r"^( +)(t\d+) = \(int\)\((.*)\);$")
_T = r"(?:\(int\)\()?(t\d+|a\d+)\)?"
_MUL = re.compile(r"^%s \* \(int\)(\d+)$" % _T)
_ADD = re.compile(r"^(?:\(int\)\()?%s ([-+]) %s\)?$" % (_T, _T))


def inline(text, least=1, least_k=3):
    m = re.search(r"(?m)^[^\n;]*\bFUN_[0-9a-f]{8}\([^;\n]*\)\n\{\n", text)
    if not m:
        return None
    head, lines = text[:m.end()], text[m.end():].split("\n")
    body = "\n".join(lines)
    ndef = {}
    for l in lines:
        d = re.match(r"^ +(t\d+|a\d+) (?:[-+*/|&^]|<<|>>)?= ", l)
        if d:
            ndef[d.group(1)] = ndef.get(d.group(1), 0) + 1
    lin, at = {}, {}

    def form(x):
        return lin.get(x, (x, 1))
    for k, l in enumerate(lines):
        d = _DEF.match(l)
        if not d or ndef.get(d.group(2)) != 1 or re.search(r"&\(?%s\b" % d.group(2), body):
            continue
        t, e = d.group(2), d.group(3)
        q = _MUL.match(e)
        f = None
        if q:
            b, c = form(q.group(1))
            f = (b, c * int(q.group(2)))
        q = _ADD.match(e)
        if q:
            (b1, c1), (b2, c2) = form(q.group(1)), form(q.group(3))
            if b1 == b2 and (q.group(1) in lin or q.group(3) in lin or q.group(1) == q.group(3)):
                f = (b1, c1 + c2 if q.group(2) == "+" else c1 - c2)
        if f and f[1] > 0 and (ndef.get(f[0], 0) == 0 and f[0][0] == "a" or ndef.get(f[0]) == 1 and f[0][0] == "t"):
            if f[0][0] == "a" and re.search(r"&\(?%s\b" % f[0], body):
                continue
            lin[t], at[t] = f, k
    changed = False
    # the last of each chain: read by something other than a chain
    for t in sorted(lin, key=lambda t: -at[t]):
        b, c = lin[t]
        uses = [k for k, l in enumerate(lines) if l is not None and re.search(r"\b%s\b" % t, l) and k != at[t] and
                not re.match(r"^    int %s;$" % t, l)]
        if not uses:
            lines[at[t]] = None
            for k, l in enumerate(lines):
                if l == "    int %s;" % t:
                    lines[k] = None
            continue
        if any(_DEF.match(lines[k]) and _DEF.match(lines[k]).group(2) in lin for k in uses):
            continue
        if c in (1, 2, 4, 8) or c < least_k or len(uses) < least:
            continue
        for k in uses:
            lines[k] = re.sub(r"\(int\)\(%s\)|\(char\*\)\(%s\)|\b%s\b" % (t, t, t), lambda h: (
                "(char*)((int)(%s) * %d)" if h.group(0).startswith("(char*)") else "((int)(%s) * %d)") % (b, c), lines[k])
        changed = True
        lines[at[t]] = None
        for k, l in enumerate(lines):
            if l == "    int %s;" % t:
                lines[k] = None
    if not changed:
        return None
    return head + "\n".join(l for l in lines if l is not None)
