"""framecopy: a frame structure copied out by dwords, written back as one structure assignment (il2c_lift's text).

`Vector3 v(x, y, z); p->pos = v;` compiles to three float stores into the frame and three integer moves out of it (cl
copies a 12-byte structure with mov, whatever its fields are): `movss [esp], xmm0; mov edx, [esp]; mov [esi+0xc], edx`.
The lift of those moves is a bit cast per dword (`t = *(int*)&v_l12; *(int*)(p + 12) = t`), which takes the address of
three separate locals: another frame, other code.  Here the slots become the fields of one local structure and the moves one
assignment: `v_g12.f0 = x; ..; *(il2c_fs3*)(p + 12) = v_g12;`.  (Spore: 1,172 of 5,000 benchmark lifts have such a slot.)
"""
import collections
import textre as re

READ = re.compile(r"^(\s*)(t\d+) = \(int\)\(\(\*\(int\*\)&v_l(\d+)\)\);$")
STORE = re.compile(r"^(\s*)\*\(int\*\)\((.*)\) = \(int\)\((t\d+)\);$")
DIRECT = re.compile(r"^(\s*)\*\(int\*\)\((.*)\) = \(int\)\(\(\*\(int\*\)&v_l(\d+)\)\);$")


def place(e):
    """(base text, offset) of a store's address text."""
    m = re.match(r"^(.*) \+ (\d+)$", e)
    return (m.group(1), int(m.group(2))) if m else (e, 0)


def moves(lines):
    """[(slot, base, offset, line of the read, line of the store)]: a slot's bits moved to memory, in one block."""
    text = "\n".join(lines)
    out, reads = [], {}
    for k, l in enumerate(lines):
        m = DIRECT.match(l)
        if m:
            b, o = place(m.group(2))
            out.append((int(m.group(3)), b, o, k, k))
            continue
        m = READ.match(l)
        if m:
            if len(re.findall(r"\b%s\b" % m.group(2), text)) == 3:      # declared, read here, stored once
                reads[m.group(2)] = (int(m.group(3)), k, m.group(1))
            continue
        m = STORE.match(l)
        if m and m.group(3) in reads:
            s, r, ind = reads.pop(m.group(3))
            if ind == m.group(1) and not any(re.search(r"[{}]|^\s*L\w+:", x) for x in lines[r:k]):
                b, o = place(m.group(2))
                out.append((s, b, o, r, k))
    return out


def groups(mv):
    """Runs of moves whose slots and destinations step together by 4: [[move, ..]] of 2 moves or more, adjacent ones."""
    out, used = [], set()
    for k, m in enumerate(mv):
        if k in used:
            continue
        g = {m[2]: k}
        d = m[0] + m[2]                          # slot -N goes to offset o: N + o is the same for every field
        for j in range(k + 1, min(len(mv), k + 8)):
            x = mv[j]
            if j not in used and x[1] == m[1] and x[0] + x[2] == d and x[2] not in g:
                g[x[2]] = j
        off = [m[2]]
        while off[-1] + 4 in g:
            off.append(off[-1] + 4)
        while off[0] - 4 in g:
            off.insert(0, off[0] - 4)
        if 2 <= len(off) <= 8:
            ks = [g[o] for o in off]
            used.update(ks)
            out.append([mv[j] for j in ks])
    return out


def rewrite(text):
    """The text with its frame structure copies as assignments, or None when there is none (or it does not fit)."""
    head, sep, body = text.partition("\n{\n")
    if not sep:
        return None
    lines = body.split("\n")
    gs = []
    for g in groups(moves(lines)):
        lo, hi = min(m[3] for m in g), max(m[4] for m in g)
        slots = {m[0] for m in g}
        if any(re.search(r"[{}]|^\s*L\w+:", x) for x in lines[lo:hi]):
            continue
        rd = {m[0]: m[3] for m in g}
        # a slot written again after its read, inside the run: two structures interleaved
        if any(re.match(r"^\s*v_l%d = " % s, lines[k]) for s in slots for k in range(rd[s], hi + 1)):
            continue
        gs.append((g, lo, hi, slots))
    # a slot belongs to one structure: the same slots, or none of them
    keep, owner = [], {}
    for g, lo, hi, slots in sorted(gs, key=lambda x: -len(x[3])):
        own = {owner.get(s) for s in slots}
        if own == {None}:
            for s in slots:
                owner[s] = max(slots)
        elif len(own) != 1 or None in own or sum(v in own for v in owner.values()) < len(slots) or \
                max(slots) not in own:
            continue
        keep.append((g, lo, hi, slots))
    if not keep:
        return None
    size = collections.Counter(owner.values())
    drop, put = set(), collections.defaultdict(list)
    for g, lo, hi, slots in keep:
        top, n = owner[max(slots)], len(slots)
        ind = re.match(r"\s*", lines[g[0][4]]).group(0)
        base, off = min(((m[1], m[2]) for m in g), key=lambda x: x[1])
        at = max(max(m[3] for m in g), min(m[4] for m in g))
        src = "v_g%d" % top if size[top] == n else "*(il2c_fs%d*)&v_g%d" % (n, top)
        put[at].append("%s*(il2c_fs%d*)(%s) = %s;" % (ind, n, base + (" + %d" % off if off else ""), src))
        for m in g:
            drop.update((m[3], m[4]))
    out = []
    for k, l in enumerate(lines):
        if k not in drop:
            out.append(l)
        out += put.get(k, [])
    body = "\n".join(out)
    if re.search(r"&v_l(%s)\b" % "|".join(str(s) for s in owner), re.sub(r"\(\*\(int\*\)&v_l\d+\)", "", body)):
        return None                              # a field's address goes somewhere: more of the object is unknown
    sizes = set()
    for top in size:
        n = size[top]
        sizes.add(n)
        for s in [s for s in owner if owner[s] == top]:
            body, k = re.subn(r"(?m)^    (?:unsigned )?(int|float) v_l%d;\n" % s, "", body)
            ty = "float"
            body = re.sub(r"\(\*\(int\*\)&v_l%d\)" % s, "(*(int*)&v_g%d.f%d)" % (top, (top - s) // 4), body)
            body = re.sub(r"\bv_l%d\b" % s, "v_g%d.f%d" % (top, (top - s) // 4), body)
        body = "    il2c_fs%d v_g%d;\n" % (n, top) + body
    sizes |= {len(s) for _g, _l, _h, s in keep}
    for t in set(re.findall(r"(?m)^    int (t\d+);$", body)):
        if len(re.findall(r"\b%s\b" % t, body)) == 1:
            body = re.sub(r"(?m)^    int %s;\n" % t, "", body)
    defs = "".join("struct il2c_fs%d { %s };\n" % (n, " ".join("float f%d;" % k for k in range(n))) for n in sorted(sizes))
    return defs + head + sep + body
