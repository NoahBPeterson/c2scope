#!/usr/bin/env python3
"""portmatch: find a c2.dll build's functions, probe sites and globals from another build of the same back end
(no PDB on either side), as the Xbox 360 ports did.  Doc: docs/c2/port-x360-6251.md section 3

usage: portmatch.py pairs REF.dll TGT.dll ANCHORS.csv OUT.csv     call-graph walk from anchor pairs
       portmatch.py align REF.dll TGT.dll REF_RVA TGT_RVA [ADDR ...] [--data]   one pair, instruction by instruction
       portmatch.py probe DLL FUNC_RVA:PROBE_RVA ...                 is each probe hookable

pairs: ANCHORS has `ref_rva,tgt_rva` (hex) per line (e.g. the back-end driver found by its byte shape). From the
anchors outward, each pair's callee lists (address order) are aligned by dynamic programming on the similarity of
the callees' register-erased instruction multisets; aligned callees with similarity >= 0.5 become pairs (score and
"callee of" kept in OUT). Names are leads: confirm each by reading the code or a trace.
align: the two functions' instructions (mnemonic + register-erased operands) aligned with difflib; prints the match
ratio, each REF ADDR's counterpart, and with --data the votes of aligned absolute operands (ref VA -> target VA).
probe: for a mid-function hook (c2trace's 5-byte detour): is it an instruction boundary, which instructions it
steals, and does anything in the function branch into them (c2trace cannot check this on a build without a PDB).
RVAs are hex; x86 code (the c2.dll's own), any image base.
"""
import collections, csv, os, re, struct, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import seqmatch
import capstone, pefile


class Img:
    def __init__(s, path):
        pe = pefile.PE(path, fast_load=True)
        s.base = pe.OPTIONAL_HEADER.ImageBase
        import pemem
        s.mem = pemem.mapped(pe)
        t = pe.sections[0]
        s.lo, s.hi = t.VirtualAddress, t.VirtualAddress + t.Misc_VirtualSize
        s.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        s.md.detail = False
        s.cache = {}
        s.fcache = {}

    def ins(s, rva):
        if rva in s.cache:
            return s.cache[rva]
        g = next(s.md.disasm_lite(s.mem[rva:rva + 16], rva), None)
        s.cache[rva] = g
        return g

    def func(s, e):
        """-> (list of (rva, mnem, ops) sorted by rva, calls in address order [(rva, target)])"""
        if e in s.fcache:
            return s.fcache[e]
        todo, seen, out, calls = [e], set(), [], []
        while todo:
            a = todo.pop()
            while s.lo <= a < s.hi and a not in seen:
                g = s.ins(a)
                if g is None:
                    break
                _, size, mn, ops = g
                seen.add(a)
                out.append((a, mn, ops))
                b = s.mem[a]
                if mn == "call" and b == 0xe8:
                    calls.append((a, a + 5 + struct.unpack_from("<i", s.mem, a + 1)[0]))
                elif mn.startswith("j") and mn != "jmp":
                    try:
                        todo.append(int(ops, 16))
                    except ValueError:
                        pass
                elif mn == "jmp":
                    try:
                        t = int(ops, 16)
                    except ValueError:
                        break
                    if b == 0xe9 and (t < e or t > e + 0x4000):   # tail call
                        calls.append((a, t))
                        break
                    a = t
                    continue
                elif mn in ("ret", "int3"):
                    break
                a += size
        out.sort()
        calls.sort()
        s.fcache[e] = (out, calls)
        return s.fcache[e]

    def sig(s, e):
        out, _ = s.func(e)
        c = collections.Counter()
        for _a, mn, ops in out:
            k = re.sub(r"\b(e[abcd]x|e[sd]i|ebp|esp|[abcd][lh]|[sd]il?|[abcd]x)\b", "R", ops)
            k = re.sub(r"0x[0-9a-f]{5,}", "A", k)
            c[mn + " " + k] += 1
        return c


def sim(a, b):
    inter = sum((a & b).values())
    tot = max(sum(a.values()), sum(b.values()))
    return inter / tot if tot else 0.0


def align(R, T, rl, tl):
    """DP alignment of callee lists by similarity; returns [(ri, ti, score)]"""
    n, m = len(rl), len(tl)
    sc = [[0.0] * (m + 1) for _ in range(n + 1)]
    bt = [[None] * (m + 1) for _ in range(n + 1)]
    S = {}
    for i in range(n):
        for j in range(m):
            a, b = rl[i][1], tl[j][1]
            if (a, b) not in S:
                S[(a, b)] = sim(R.sig(a), T.sig(b)) if R.lo <= a < R.hi and T.lo <= b < T.hi else 0
    for i in range(n + 1):
        for j in range(m + 1):
            if i == 0 and j == 0:
                continue
            best, how = -1, None
            if i > 0 and sc[i - 1][j] > best:
                best, how = sc[i - 1][j], "u"
            if j > 0 and sc[i][j - 1] > best:
                best, how = sc[i][j - 1], "l"
            if i > 0 and j > 0:
                v = sc[i - 1][j - 1] + S[(rl[i - 1][1], tl[j - 1][1])]
                if v > best:
                    best, how = v, "d"
            sc[i][j], bt[i][j] = best, how
    i, j, out = n, m, []
    while i or j:
        h = bt[i][j]
        if h == "d":
            out.append((i - 1, j - 1, S[(rl[i - 1][1], tl[j - 1][1])]))
            i, j = i - 1, j - 1
        elif h == "u":
            i -= 1
        else:
            j -= 1
    return out[::-1]




def key(mn, ops):
    k = re.sub(r"\b(e[abcd]x|e[sd]i|ebp|[abcd][lh]|[sd]il?|[abcd]x)\b", "R", ops)
    return mn + " " + re.sub(r"0x[0-9a-f]{5,}", "A", k)


def pairmap(R, T, a, b):
    ra, ta = R.func(a)[0], T.func(b)[0]
    sm = seqmatch.SequenceMatcher(None, [key(m, o) for _x, m, o in ra], [key(m, o) for _x, m, o in ta], autojunk=False)
    mp = {}
    for i, j, n in sm.get_matching_blocks():
        for k in range(n):
            mp[ra[i + k][0]] = ta[j + k][0]
    return ra, ta, mp, sm.ratio()


def cmd_pairs(a):
    R, T = Img(a[0]), Img(a[1])
    pairs, work = {}, []
    for ln in open(a[2]):
        if ln.strip() and not ln.startswith("#"):
            x, y = (int(v, 16) for v in ln.split(",")[:2])
            pairs[x] = (y, 1.0, "anchor")
            work.append(x)
    used = {v[0]: k for k, v in pairs.items()}
    while work:
        x = work.pop(0)
        rl, tl = R.func(x)[1], T.func(pairs[x][0])[1]
        if len(rl) * len(tl) > 40000:
            continue
        for i, j, s in align(R, T, rl, tl):
            ra, tb = rl[i][1], tl[j][1]
            if s < 0.5 or ra in pairs or tb in used:
                continue
            pairs[ra] = (tb, s, "callee of %x" % x)
            used[tb] = ra
            work.append(ra)
    with open(a[3], "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["ref", "tgt", "score", "how"])
        for x, (y, s, h) in sorted(pairs.items()):
            w.writerow(["%x" % x, "%x" % y, "%.2f" % s, h])
    print("%d pairs -> %s" % (len(pairs), a[3]))


def cmd_align(a):
    data = "--data" in a
    a = [x for x in a if x != "--data"]
    R, T = Img(a[0]), Img(a[1])
    ra, ta, mp, ratio = pairmap(R, T, int(a[2], 16), int(a[3], 16))
    print("ratio %.3f, %d/%d ref instructions mapped" % (ratio, len(mp), len(ra)))
    rd, td = {x: (m, o) for x, m, o in ra}, {x: (m, o) for x, m, o in ta}
    for s in a[4:]:
        x = int(s, 16)
        y = mp.get(x)
        print("%x %s %s  ->  %s" % (x, *rd.get(x, ("?", "")), "%x %s %s" % (y, *td[y]) if y else "--"))
    if data:
        votes = collections.defaultdict(collections.Counter)
        for x, y in mp.items():
            for va, vb in zip(re.findall(r"0x[0-9a-f]{7,8}", rd[x][1]), re.findall(r"0x[0-9a-f]{7,8}", td[y][1])):
                votes[va][vb] += 1
        for va, c in sorted(votes.items()):
            print("data", va, dict(c))


def cmd_probe(a):
    img = Img(a[0])
    for spec in a[1:]:
        fn, pr = (int(x, 16) for x in spec.split(":"))
        out, _ = img.func(fn)
        n, x, ins = 0, pr, []
        while n < 5:
            g = img.ins(x)
            ins.append("%s %s" % (g[2], g[3]))
            n += g[1]
            x += g[1]
            if g[2] == "jmp":
                break
        bad = []
        for y, m, o in out:
            if m.startswith("j") or m == "call":
                try:
                    t = int(o, 16)
                except ValueError:
                    continue
                if pr < t < pr + n:
                    bad.append("%x %s %s" % (y, m, o))
        print("%x in %x: boundary=%s steal=%d [%s] branches into it: %s" % (
            pr, fn, pr in {y for y, _m, _o in out}, n, "; ".join(ins), ", ".join(bad) or "none"))


if __name__ == "__main__":
    cmds = {"pairs": (cmd_pairs, 4), "align": (cmd_align, 4), "probe": (cmd_probe, 2)}
    if len(sys.argv) < 2 or sys.argv[1] not in cmds or len(sys.argv) - 2 < cmds[sys.argv[1]][1]:
        sys.exit(__doc__)
    cmds[sys.argv[1]][0](sys.argv[2:])
