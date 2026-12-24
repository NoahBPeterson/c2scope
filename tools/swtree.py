"""Sparse switches of an /O2 lift (il2c_lift.unit0): `cmp x, P; jg RIGHT; je CASE_P; ...` and sub / cmp chains -> OPSWITCH.

c2 lowers a switch over few or sparse values to a binary tree (docs/c2/layout.md 3.2, isel.md 9): a split is `cmp x, P;
jg RIGHT; je CASE_P`, a leaf an ascending chain of `cmp x, K; je` or of `sub x, K1; je; sub x, K2; je`, and every other
way out is the one default. An if chain compares x with each value (no sub, no jg), so a tree or a sub chain is a switch.
run(il, lf, chains=True) also takes a plain ascending chain of three or more `cmp x, K; je`, which an `||` gives too.
"""
import collections, os
import textre as re

import lift2il

FIRST = re.compile(r"^I (\S+) (sub|OPCMP) \S+ \S+ \| t\d+:\w+ <- (t\d+|_[al]\d+|_this):1004 (-?\d+):1004\s*$")
SUB = re.compile(r"^I \S+ (sub|add) \S+ \S+ \| (t\d+):1004 <- (\w+):1004 (-?\d+):1004\s*$")
CMP = re.compile(r"^I \S+ OPCMP \S+ \S+ \| (t\d+):9000 <- (\w+):1004 (-?\d+):1004\s*$")
BR = re.compile(r"^I \S+ OPBRANCH \S+ \S+ \|\s+<- s0:0 (t\d+):9000 -> ; cc=(\w+) s0=(L[0-9a-f]+)\s*$")
GO = re.compile(r"^I \S+ OPGOTO .* s0=(L[0-9a-f]+)\s*$")
FLOW = re.compile(r" (OPBRANCH|OPCALL|OPGOTO|OPRET|OPSWITCH|OPCMP|OPSETCC|OPARG|OPASM) ")


def _s32(v):
    return (v + 2 ** 31) % 2 ** 32 - 2 ** 31


def _consts(out):
    """The lines with a register that only ever holds one constant written as it in a sub's or compare's operand."""
    d, c = collections.Counter(), {}
    for l in out:
        m = re.match(r"^I \S+ \S+ \S+ \S+ \| (t\d+):(\w+) <- (.*)$", l)
        if m:
            d[m.group(1)] += 1
            k = re.match(r"^(-?\d+):1004\s*$", m.group(3))
            if k and " OPASSIGN " in l and m.group(2) == "1004":
                c[m.group(1)] = k.group(1)
    c = {t: v for t, v in c.items() if d[t] == 1}
    return [re.sub(r"^(I \S+ (?:sub|OPCMP) .*<- \S+ )(t\d+):1004\s*$",
                   lambda m: m.group(1) + c.get(m.group(2), m.group(2)) + ":1004", l) if l.startswith("I ") else l
            for l in out]


class _Tree:
    def __init__(self, out):
        self.out = out
        self.refs = collections.Counter()
        for l in out:
            if l.startswith("I "):
                self.refs.update(re.findall(r"\bL[0-9a-f]+\b", l.partition(" ; ")[2]))
        self.at = {"L" + l.split()[1]: q for q, l in enumerate(out) if l.startswith("L ")}
        self.lines, self.keep, self.cases, self.defs = set(), [], {}, set()
        self.sub = self.split = False
        self.uns = None                                 # the splits are unsigned (ja)

    def line(self, q):
        return self.out[q] if 0 <= q < len(self.out) else ""

    def final(self, lab):
        """Where control goes from lab: past jumps and to the last of several labels at one place."""
        for _ in range(8):
            q = self.at.get(lab)
            if q is None:
                break
            while self.line(q + 1).startswith("L "):
                q += 1
            lab = "L" + self.out[q].split()[1]
            g = GO.match(self.line(q + 1))
            if not g:
                break
            lab = g.group(1)
        return lab

    def link(self, q, names, root):
        """The test at line q: (its lines, the names, value, cc, target, fall-through label, the line after) or None."""
        mine, kept, s = [], [], None
        names = dict(names)
        while True:
            l = self.line(q)
            m = SUB.match(l)
            if m and m.group(3) in names and s is None:
                names[m.group(2)] = names[m.group(3)] + int(m.group(4)) * (1 if m.group(1) == "sub" else -1)
                s = m.group(2)
                mine.append(q)
            elif l.startswith("I ") and not FLOW.search(l) and s is not None and root \
                    and not any(re.search(r"(?<!\w)%s:" % y, l) for y in names):
                kept.append(q)                          # scheduled between the first sub and its jump
            else:
                break
            q += 1
        c, b = CMP.match(self.line(q)), BR.match(self.line(q + 1))
        if not c or not b or c.group(1) != b.group(1) or c.group(2) not in names or (s and c.group(2) != s):
            return None
        g = GO.match(self.line(q + 2))
        if g and os.environ.get("L2C_SWJMP", "1") == "1":
            # the last test of a leaf, its je shared with another leaf's (`cmp x, K; jmp J; .. J: je CASE`: c2's tail
            # merging, which lift2il has undone): what it does not take goes to the jump's target
            return (mine + [q, q + 1, q + 2], kept, names, _s32(names[c.group(2)] + int(c.group(3))), b.group(2),
                    b.group(3), g.group(1), None, s is not None)
        if not self.line(q + 2).startswith("L "):
            return None
        return (mine + [q, q + 1], kept, names, _s32(names[c.group(2)] + int(c.group(3))), b.group(2), b.group(3),
                "L" + self.line(q + 2).split()[1], q + 3, s is not None)

    def chain(self, q, names, lab, prev=None, pivot=None):
        """Follow the tests from line q (lab: its label, the default when no test stands here); False: no switch."""
        k = self.link(q, names, lab is None)
        if k is not None and k[4] in ("l", "b") and not k[8] and k[7] is not None and (
                prev is None or self.key(k[3]) > self.key(prev)) and pivot is None and lab is not None and \
                os.environ.get("L2C_SWRANGE", "1") == "1":
            # a run of values: `cmp x, A; jl DEFAULT; cmp x, B; jg DEFAULT` (or jle CASE)
            k2 = self.link(k[7], names, False)
            hi = {"l": ("g", "le"), "b": ("a", "be")}[k[4]]
            if k2 is not None and k2[4] in hi and not k2[8] and 0 < k2[3] - k[3] < 256 and not self.refs[k[6]]:
                case = k2[6] if k2[4] == hi[0] else k2[5]
                if any(v in self.cases for v in range(k[3], k2[3] + 1)):
                    return False
                self.lines.update(k[0] + k2[0] + [k[7] - 1])
                if self.uns not in (None, k[4] == "b"):
                    return False
                self.uns = k[4] == "b"
                if prev is not None or self.line(q - 1).startswith("L "):
                    self.lines.add(q - 1)
                self.cases.update((v, case) for v in range(k[3], k2[3] + 1))
                self.defs.add(self.final(k[5]))
                if k2[4] == hi[0]:
                    self.defs.add(self.final(k2[5]))
                    return True
                if k2[7] is None:
                    self.defs.add(self.final(k2[6]))
                    return True
                return self.chain(k2[7], names, k2[6], k2[3])
        if k is None or k[4] not in ("e", "ne", "g", "a") or (k[7] is None and k[4] in ("g", "a")) or (prev is not None and self.key(k[3]) <= self.key(prev)) or \
                (pivot is not None and k[3] != pivot) or (k[4] in ("g", "a") and (k[8] or self.refs[k[5]] != 1 or k[5] not in self.at or self.refs[k[6]])):
            g = GO.match(self.line(q))
            if lab is None or pivot is not None:
                return False
            if g:
                lab = g.group(1)
            self.defs.add(self.final(lab))
            return True
        mine, kept, names, v, cc, tgt, fall, after, s = k
        if lab is not None and self.refs[lab] and prev is not None:
            self.defs.add(self.final(lab))              # someone else comes in here: the default
            return True
        self.sub |= s
        self.lines.update(mine)
        self.keep += kept
        if prev is not None or lab is not None and q - 1 >= 0 and self.line(q - 1).startswith("L "):
            self.lines.add(q - 1)                       # the label in front of this test
        if cc in ("g", "a"):
            if self.uns not in (None, cc == "a") or (self.uns is None and cc == "a" and self.cases):
                return False
            self.uns = cc == "a"
            p = self.at[tgt] - 1
            while self.line(p).startswith("L "):
                p -= 1
            if not re.search(r" (OPGOTO|OPRET|OPSWITCH) ", self.line(p)):
                return False
            self.split = True
            self.lines.add(after - 1)
            right = self.link(self.at[tgt] + 1, names, False)
            if right is None and not GO.match(self.line(self.at[tgt] + 1)):
                return False
            # the left side first compares with the pivot again (its je)
            return self.chain(after, names, "L" + self.line(after - 1).split()[1], None, v) and \
                self.chain(self.at[tgt] + 1, names, tgt, None)
        if v in self.cases:
            return False
        if after is None:
            self.cases[v], d = (fall, tgt) if cc == "ne" else (tgt, fall)
            self.defs.add(self.final(d))
            return True
        if cc == "ne":
            self.cases[v] = fall
            self.defs.add(self.final(tgt))
            return True
        self.cases[v] = tgt
        return self.chain(after, names, fall, None if pivot is not None else v)

    def key(self, v):
        return v % 2 ** 32 if self.uns else v


def _only_read_by(lf, k, own):
    """Is the register instruction k writes (a chain's sub) read by the chain alone?"""
    i = lf.ins[k]
    if i.mnemonic not in ("sub", "dec", "add") or not i.operands or i.operands[0].type != 1:
        return False
    r = lift2il.full(lf.md.reg_name(i.operands[0].reg))
    for (ku, rr), ds in lf.reach_defs.items():
        if rr != r or not any(d[0] == k for d in ds) or ku in own:
            continue
        j = lf.ins[ku]
        if j.mnemonic == "ret" and (not lf.fn_value or (lf.value_rets and lf.byte_rets == lf.value_rets)):
            continue                                    # (a void function's ret; a bool function's reads only al)
        o = j.op_str.split(", ")
        if j.operands and j.operands[0].type == 1 and j.operands[0].size < 4 and lift2il.full(o[0]) == r and (
                j.mnemonic.startswith("set") or (j.mnemonic == "mov" and r not in lift2il.full(o[-1])) or
                (j.mnemonic in ("xor", "sub") and o[0] == o[-1])):
            continue                                    # a byte write, not a read
        return False
    return True


def run(il, lf, chains=False):
    out = list(il)
    refs = {x for l in out if l.startswith("I ") for x in re.findall(r"\bL[0-9a-f]+\b", l.partition(" ; ")[2])}
    out = [l for q, l in enumerate(out) if not (q and l.startswith("L ") and out[q - 1].startswith("L ") and
                                                "L" + l.split()[1] not in refs)]
    idx = {i.address: k for k, i in enumerate(lf.ins)}
    n = 0
    view = _consts(out)
    while n < len(out):
        m = FIRST.match(view[n])
        if not m:
            n += 1
            continue
        t = _Tree(view)
        x = m.group(3)
        # the split needs its pivot's je right behind it, so a pivot compare has the same value twice
        ok = t.chain(n, {x: 0}, None) and len(t.defs) == 1 and \
            len(t.cases) >= (2 if t.sub and not t.split else 3) and (t.sub or t.split or chains)
        if ok:
            ins = [q for q in t.lines if out[q].startswith("I ")]
            own = {idx.get(int(out[q].split()[1], 16)) for q in ins}
            ok = None not in own and all(_only_read_by(lf, idx[int(out[q].split()[1], 16)], own) for q in ins
                                         if re.match(r"^I \S+ (sub|add) ", out[q]))
        if ok:
            # the run of the tree's own lines from its first on: the switch stands at its end
            e = n
            own = t.lines | set(t.keep)
            while e + 1 in own:
                e += 1
            # (a signed compare splits it, jg: the switch is on an int)
            sw = "I %s OPSWITCH 0 0 | <- %s:1004 ; sw=%s def=%s%s" % (
                m.group(1), x, ",".join("%d:%s" % c for c in sorted(t.cases.items())), next(iter(t.defs)),
                " sgn=1" if t.uns is False and os.environ.get("L2C_SWSIGN", "1") == "1" else "")
            res = []
            for q, l in enumerate(out):
                if q not in t.lines:
                    res.append(l)
                if q == e:
                    res.append(sw)
            out = res
            view = _consts(out)
        n += 1
    return out
