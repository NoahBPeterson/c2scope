"""A second pointer beside the loop's own (`lea ecx, [esi + 0x14]`, both stepped alike) is cl's doing.

    for (; first != last; ++first, ++dest) if (dest) *dest = *first;

When the elements hold member objects, a member's fields are at (dest + 12) + 4, + 8 and so on, and cl keeps dest + 0x14
(the second such address) in a register of its own, with every field at a displacement from it. With all fields written
off dest there is no second pointer; with that pointer written out, the loop's shape is another one. So:

  * class copies below and at a stepped second pointer (two members in a row) go back to the loop's own pointer (their members give the second one), and
    so does `next = cur + 1` stepped beside cur;
  * where the text has fields only, the three around the second pointer's place get a member of their own
    (`int gq = cur + 12;`).

Which pointers are in the machine code decides (pairs); the addresses stay what they were. L2C_GROUP=0 turns it off."""
import os
import textre as re

ON = os.environ.get("L2C_GROUP", "1") == "1"
_LEA = re.compile(r"(e\w\w), \[(e\w\w) \+ (0x[0-9a-f]+|\d+)\]$")
_NUM = lambda s: int(s, 0)


def pairs(lf):
    """[(distance, step)] of the pointers a loop steps beside another one, fields read or written below them."""
    ins = getattr(lf, "ins", None) or []
    out = []
    for n, i in enumerate(ins):
        x = _LEA.match(i.op_str) if i.mnemonic == "lea" else None
        if not x or x.group(2) in ("esp", "ebp") or x.group(1) == x.group(2) or _NUM(x.group(3)) < 8:
            continue
        r2, r1 = x.group(1), x.group(2)
        step = {r: next(((j.mnemonic == "sub" and -1 or 1) * _NUM(j.op_str[5:]) for j in ins[n:]
                         if j.mnemonic in ("add", "sub") and re.match(r"%s, (?:0x[0-9a-f]+|\d+)$" % r, j.op_str)), 0) for r in (r1, r2)}
        below = 0
        for j in ins[n + 1:n + 40]:
            below += "[%s - " % r2 in j.op_str
            if j.mnemonic in ("mov", "lea", "pop") and j.op_str.startswith(r2):
                break
        if below and step[r1] and step[r1] == step[r2]:
            out.append((_NUM(x.group(3)), step[r1]))
    return out


_PTR = r"(?:cur\.p|a\d+\.p|t\d+|a\d+|\(int\)\(a\d+\))"
_AT = lambda b: r"\(char\*\)(?:\(%s\)|\(\(int\)\(%s\)\))((?: (?:[-+]) -?\d+)*)\)" % (re.escape(b), re.escape(b))
_OFF = lambda s: sum((-1 if a == "-" else 1) * int(b) for a, b in re.findall(r"([-+]) (-?\d+)", s))
_TO = lambda b, k: "(char*)(%s)%s)" % (b, " + %d" % k if k > 0 else " - %d" % -k if k else "")


def beside(body):
    """[(t, base, distance, its first line, its step's line)] of the variables stepped beside another one."""
    out = []
    for m in re.finditer(r"(?m)^ *(t\d+) = \(int\)\((%s) \+ \(int\)(\d+)\);\n" % _PTR, body):
        t, b = m.group(1), m.group(2)
        st = re.findall(r"(?m)^( *%s = \(int\)\(%s ([-+]) \(int\)\(?(-?\d+)\)?\);\n)" % (t, t), body)
        bs = re.findall(r"\b%s = \(int\)\((?:\(int\)\()?%s\)? ([-+]) \(int\)\(?(-?\d+)\)?\)" % ((re.escape(b[6:-1] if b.startswith("(int)(") else b),) * 2), body)
        if b != t and len(st) == 1 and set(bs) == {st[0][1:]} and len(re.findall(r"\b%s = " % t, body)) == 2:
            out.append((t, b, int(m.group(3)), m.group(0), st[0][0]))
    return out


def rewrite(text, lf):
    """text with the second pointers cl makes by itself left to it, or None."""
    if not ON or " do {" not in text:
        return None
    ps = pairs(lf)
    if not ps:
        return None
    e = text.find("\n{\n")
    if e < 0:
        return None
    head, body = text[:e], text[e:]
    bs = [x for x in beside(body) if any(x[2] == k for k, _ in ps)]
    # (class copies below that pointer and at it: two members in a row)
    def own(t):
        at = [_OFF(x) for x in re.findall(r"\*\(il2c_\w+\*\)\(" + _AT(t), body)]
        return 0 in at and min(at) < 0

    if bs and not any(own(t) or (k, k) in ps for t, _, k, _, _ in bs):
        return None
    new = body
    for t, b, k, a, s in bs:
        new = new.replace(a, "", 1).replace(s, "", 1)
        new = re.sub(_AT(t), lambda m: _TO(b, k + _OFF(m.group(1))), new)
        new = re.sub(r"(?m)^    int %s;\n" % t, "", new)
        new = re.sub(r"\b%s\b" % t, lambda m: "(int)(%s + (int)%d)" % (b, k), new)
    if any((k, k) in ps for _, _, k, _, _ in bs):   # (the end read again after `--last`: from memory without that too)
        new = re.sub(r"(while \(%s != \(int\)\*\()volatile (int\*\))" % _PTR, r"\1\2", new)
    for k in {k for k, _ in ps} - {k for t, _, k, _, _ in bs if own(t)}:
        new = member(new, k) or new
    return head + new if new != body else None


def member(body, k):
    """The fields at k - 8 .. k from one stepped pointer, through a pointer of their own."""
    g = k - 8
    for b in dict.fromkeys(re.findall(r"\(char\*\)\((%s)\)" % _PTR, body)):
        if g <= 0 or not re.search(r"\b%s = \(int\)\(%s [-+] " % (re.escape(b), re.escape(b)), body):
            continue
        ls = [(m, [_OFF(x) for x in re.findall(_AT(b), m.group(0))]) for m in re.finditer(r"(?m)^( *)[^{}\n]*;\n", body)]
        ls = [(m, x) for m, x in ls if x]
        if any(re.search(r"\*\(il2c_\w+\*\)\(" + _AT(b), m.group(0)) and g <= min(x) <= k for m, x in ls):
            continue                               # (class copies there have members enough)
        at = [(m, x) for m, x in ls if all(g <= y <= k for y in x)]
        if {y for _, x in at for y in x} != {g, g + 4, k}:
            continue
        a0, a1, ind = at[0][0].start(), at[-1][0].end(), at[0][0].group(1)
        mid = body[a0:a1]
        if re.search(r"[{}]|\b(?:%s|gq) = " % re.escape(b), mid) or any(m.group(1) != ind for m in re.finditer(r"(?m)^( *)\S", mid)):
            continue
        mid = re.sub(_AT(b), lambda m: _TO("gq", _OFF(m.group(1)) - g) if g <= _OFF(m.group(1)) <= k else m.group(0), mid)
        return body[:a0] + "%s{\n%s    int gq = (int)(%s + (int)%d);\n" % (ind, ind, b, g) + re.sub(r"(?m)^", "    ", mid.rstrip("\n")) + "\n%s}\n" % ind + body[a1:]
    return None
