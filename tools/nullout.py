"""A pointer made or 0, and its use guarded by its own test: `p = c ? make() : 0; if (p) p->AddRef();`.

c2 threads the 0 past the test: the arm that sets 0 jumps to the code after the use, from the function's end, where a
block that only one jump reaches is moved. The lift of that code has the use inside the first arm:

    if (t) { A; x = f(t); if (x) { U } } else { x = 0; }     (or the same with the arms exchanged, and, where x is
                                                              known to be set (an inline constructor), without the test)
 -> if (t) { A; x = f(t); } else { x = 0; }
    if (x) { U }

cl given the first keeps `x = 0` in line (Spore 00ada110, 005c70d0). arms(text, n) makes the change for the arms that
the code has out of line.
"""
import textre as re
import degoto
from degoto import N

ZERO = re.compile(r"^(\w+) = \((?:int|unsigned char)\)\(\((?:int|unsigned char)\)0\);$")


def outline(ins):
    """How many times a forward conditional jump goes to a block that only clears a register (or a frame slot) and
    jumps back to before itself."""
    at = {i.address: k for k, i in enumerate(ins)}
    n = 0
    for k, i in enumerate(ins):
        if i.mnemonic not in ("je", "jne") or i.operands[0].type != 2:
            continue
        q = at.get(i.operands[0].imm)
        if q is None or q <= k or q + 1 >= len(ins) or ins[q - 1].mnemonic not in ("ret", "jmp"):
            continue
        z, j = ins[q], ins[q + 1]
        a = [x.strip() for x in z.op_str.split(",")]
        if (z.mnemonic == "xor" and a[0] == a[1] or z.mnemonic == "mov" and a[1] == "0") and j.mnemonic == "jmp" and \
                j.operands[0].type == 2 and i.address < j.operands[0].imm < z.address:
            n += 1
    return n


def _test(c, x):
    """Is the condition c that x is not 0? (zero: a constant, or a variable that the caller checked)"""
    m = re.match(r"^%s != (\(int\)0|\w+)$" % re.escape(x), c.strip())
    return m and m.group(1)


def _lists(lst):
    yield lst
    for n in lst:
        for sub in (n.then, n.els, n.body):
            if sub:
                yield from _lists(sub)
        for _h, b in n.parts or ():
            yield from _lists(b)


def _split(arm, x):
    """(the arm up to x's last assignment, the guarded use, the guard) of the arm that makes x, else None."""
    k = next((k for k in range(len(arm) - 1, -1, -1) if arm[k].kind == "stmt" and
              re.match(r"^%s = " % re.escape(x), arm[k].text)), None)
    if k is None or k + 1 >= len(arm):
        return None
    use = arm[k + 1:]
    if len(use) == 1 and use[0].kind == "if" and not use[0].els and _test(use[0].cond, x):
        return arm[:k + 1], use[0].then, use[0].cond
    if all(n.kind == "stmt" for n in use) and len(use) <= 3:
        return arm[:k + 1], use, "%s != (int)0" % x
    return None


def arms(text, limit=9):
    """The unit with up to `limit` such uses moved behind both arms, or None."""
    lines, done = text.split("\n"), 0
    for s, a, b in reversed(degoto._bodies(lines)):
        decl, rest = degoto._decls_split(lines[a:b])
        try:
            lst = degoto.parse(rest)
        except degoto.Fail:
            continue
        hit = 0
        for l in list(_lists(lst)):
            k = 0
            while k < len(l):
                n = l[k]
                k += 1
                if n.kind != "if" or not n.els or done + hit >= limit:
                    continue
                for zero, made, neg in ((n.then, n.els, True), (n.els, n.then, False)):
                    z = ZERO.match(zero[-1].text or "") if len(zero) == 1 and zero[0].kind == "stmt" else None
                    got = _split(made, z.group(1)) if z else None
                    if not got:
                        continue
                    n.cond, n.then, n.els = degoto.negate(n.cond) if neg else n.cond, got[0], zero
                    l.insert(k, N("if", cond=got[2], then=got[1], els=None))
                    hit += 1
                    break
        if hit:
            lines[a:b] = decl + degoto.emit(lst)
            done += hit
    return "\n".join(lines) if done else None
