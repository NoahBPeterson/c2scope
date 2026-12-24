"""Structure copies of an /O2 lift (il2c_lift.unit): dwords loaded from consecutive offsets of one pointer and stored to
consecutive offsets of another are `*d = *s` in the source (the answer key: 28 of 148 functions that differ from their
source have one). Copied member by member cl is free to move each load and store; a structure copy is one operation
that code generation splits, so its moves stay together and in order, and it kills nothing in between.

copies(text) -> the text with each run of two or more such dwords written `*(il2c_scN*)(d) = *(il2c_scN*)(s);`, or the
text unchanged.
"""
import textre as re

_P = r"(?:\(int\)\(self\)|self|t\d+|a\d+|\(int\)\(a\d+\))"
MEM = r"\*\(int\*\)\(\(char\*\)\((?P<%s>" + _P + r")\)(?: (?P<%s>[+-] \d+))?\)|\*\(int\*\)g_(?P<%s>[0-9a-f]{8})|(?P<%s>a\d+)"
_L = MEM % ("sb", "so", "sg", "sa")    # (sa: a parameter's dword, `a20`: one of a by-value structure's)
_D = MEM % ("db", "do", "dg", "da")
LOAD = re.compile(r"^(?P<i>\s+)(?P<t>t\d+) = (?:\(int\))*\((?:\(int\))?\(?(?:" + _L + r")\)?\);$")
STORE = re.compile(r"^(?P<i>\s+)(?:" + _D + r") = \(int\)\((?P<t>t\d+)\);$")
BOTH = re.compile(r"^(?P<i>\s+)(?:" + _D + r") = (?:\(int\))*\((?:\(int\))?\(?(?:" + _L + r")\)?\);$")
PLAIN = re.compile(r"^\s+(t\d+) = ([^;]*);$")
CALL = re.compile(r"\b(?!sizeof\b)[A-Za-z_]\w*\s*\(|->|__cdecl|__stdcall|volatile")


def _at(m, b, o, g):
    if m.group(g):
        return "g", int(m.group(g), 16)
    if m.group(g[0] + "a"):
        return "&", int(m.group(g[0] + "a")[1:])
    return m.group(b).replace("(int)", "").strip("()"), int((m.group(o) or "0").replace(" ", ""))


def _addr(base, off):
    if base == "g":
        return "g_%08x" % off
    if base == "&":
        return "((char*)&a%d)" % off
    e = "(char*)(%s)" % base
    return "(%s%s)" % (e, " + %d" % off if off > 0 else " - %d" % -off if off else "")


def _paired_only(out, t, a, b):
    """t (a temporary lift2il reused) is elsewhere only loaded and stored at once (`t = [x]; [y] = t;`), as here:
    the value loaded at a is read by the store at b alone."""
    for q, l in enumerate(out):
        if q in (a, b) or l is None or not re.search(r"\b%s\b" % t, l) or re.match(r"^\s+int %s;$" % t, l):
            continue
        ml = LOAD.match(l)
        if ml and ml.group("t") == t:
            continue
        ms = STORE.match(l)
        if ms and ms.group("t") == t and q and out[q - 1] is not None and LOAD.match(out[q - 1]) and \
                LOAD.match(out[q - 1]).group("t") == t:
            continue
        return False
    return True


def copies(text):
    lines = text.split("\n")
    out, k, sizes, gs = list(lines), 0, set(), set()
    while k < len(out):
        m0 = LOAD.match(out[k]) or BOTH.match(out[k])
        if not m0:
            k += 1
            continue
        ind = m0.group("i")
        loads, pairs, extra, bad, j = {}, [], [], False, k
        while j < len(out):
            l = out[j]
            if not l.startswith(ind) or l[len(ind):len(ind) + 1] in (" ", "}"):
                break
            ml, ms, mb = LOAD.match(l), STORE.match(l), BOTH.match(l)
            if mb:
                pairs.append((_at(mb, "db", "do", "dg"), _at(mb, "sb", "so", "sg"), j, j))
            elif ms and ms.group("t") in loads:
                pairs.append((_at(ms, "db", "do", "dg"), loads[ms.group("t")][0], loads[ms.group("t")][1], j))
            elif ml:
                loads[ml.group("t")] = (_at(ml, "sb", "so", "sg"), j)
            else:
                p = PLAIN.match(l)
                if not p or CALL.search(re.sub(r"\((?:unsigned )?(?:int|char|short)\*?\)", "", p.group(2))):
                    break
            j += 1
        # the longest consecutive run with one source and one destination
        best = None
        for d0, s0, _a, _b in pairs:
            run = []
            for q in range(64):
                x = next((p for p in pairs if p[0] == (d0[0], d0[1] + 4 * q) and p[1] == (s0[0], s0[1] + 4 * q)), None)
                if x is None:
                    break
                run.append(x)
            if len(run) >= 2 and (best is None or len(run) > len(best[2])):
                best = (d0, s0, run)
        if not best:
            k = k + 1
            continue
        d0, s0, run = best
        n = len(run)
        ls = {x[2] for x in run} | {x[3] for x in run}
        lo, hi = min(ls), max(ls)
        # every loaded temporary is read by its store alone; nothing else in the run writes a base or memory
        ok = True
        bases = {d0[0], s0[0]} - {"g"}
        txt = "\n".join(out)
        for x in run:
            if x[2] != x[3]:
                t = LOAD.match(out[x[2]]).group("t")
                if len(re.findall(r"\b%s\b" % t, txt)) != 3 and not _paired_only(out, t, x[2], x[3]):
                    ok = False
        for q in range(lo, hi + 1):
            if q in ls:
                t = LOAD.match(out[q])
                if t and t.group("t") in bases:
                    ok = False
                continue
            p = PLAIN.match(out[q])
            if STORE.match(out[q]) or BOTH.match(out[q]) or not p or p.group(1) in bases:
                ok = False
        if not ok:
            k += 1
            continue
        last = max(x[3] for x in run)
        sizes.add(n)
        new = "%s*(il2c_sc%d*)%s = *(il2c_sc%d*)%s;" % (ind, n, _addr(*d0), n, _addr(*s0))
        for a in (d0, s0):
            if a[0] == "g":
                gs.add(a[1])
        for q in ls:
            out[q] = None
        out[last] = new
        keep = [l for l in out[:last + 1] if l is not None]
        nk = len(keep)
        out = keep + [l for l in out[last + 1:] if l is not None]
        k = max(0, nk - (hi - lo) - 1)
        while k < nk and LOAD.match(out[k]) is None and BOTH.match(out[k]) is None:
            k += 1
    if not sizes:
        return text
    res = "\n".join(out)
    dead = re.findall(r"(?m)^\s+int (t\d+);$", res)
    for t in dead:
        if len(re.findall(r"\b%s\b" % t, res)) == 1:
            res = re.sub(r"(?m)^\s+int %s;\n" % t, "", res, count=1)
    head = "".join("struct il2c_sc%d { %s };\n" % (n, " ".join("int m%d;" % q for q in range(n))) for n in sorted(sizes))
    i = 0                                        # after the #include lines
    for m in re.finditer(r"(?m)^#include [^\n]*\n", res):
        i = m.end()
    return res[:i] + head + res[i:]
