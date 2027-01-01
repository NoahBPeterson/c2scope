#!/usr/bin/env python3
"""Region scoring for c2force on big functions (--score regions).

c2force judges a directive by the whole function's aligned bdiff and rdiff. On a big function a few dozen instructions
that no register, slot, scratch or order choice can add or remove (an extra or missing load, another branch layout)
dominate that figure, so a directive that makes one block exactly the original's is "no better" and is dropped.

Here the original's code is cut into regions (its basic blocks: split at every jump target and after every jump or
return), ours is aligned against it once (masked instruction shapes: mnemonic and operand kinds, registers, frame
slots and displacements blanked), and each region is classified on the base compile:

  shape-equal   ours holds the same number of instructions with the same mnemonics, in the same order, as the
                original's block (registers, slots, constants and operand kinds masked: an immediate where the original
                has a register is a spill / unspill choice): forcing can make it exact
  order-only    the same instructions in another order (the scheduler's choice: an `order` directive forces it)
  structural    another number or kind of instructions: no forced choice changes that; reported, not scored

A trial is scored region by region (Regions.score): the sum of bdiff and rdiff of each region's instructions (ours as
the trial's alignment gives them: instructions between two aligned ones go to the region of the original
instructions they replace, else to the following one). A region that a trial makes worse than the unforced compile
counts double, so a directive that fixes one region and breaks another is not kept for the first; a structural region
counts what it counted unforced, so its noise (an extra instruction's shifts) does not decide a search. A structure
that a choice fixes (a spill, an x87 stack choice) turns a frozen region into a scored one.

Regions is built once (base listing, original listing); score(listing) -> (bdiff, rdiff) is what the searches compare.
report(listing) is the per-region summary the run prints. tools/c2force.py: --score auto|whole|regions.
"""
import bisect, re, seqmatch
import tsweep

MIN = 500           # --score auto: regions from this many instructions of the original
_REG = re.compile(r"\b(?:e?[abcd]x|[abcd][lh]|e?[sd]i|e?[sb]p|xmm\d|st\(\d\)|st)\b", re.I)
_NUM = re.compile(r"(?<![\w$@?])-?(?:0x[0-9a-f]+|\d+)\b", re.I)


def mask(k):
    """A bdiff key with registers, constants and displacements blanked: (mnemonic, operand shapes)."""
    out = [k[0]]
    for o in k[1:]:
        o = _REG.sub("R", o)
        o = _NUM.sub("N", o)
        out.append(o.replace("-N", "+N").replace("R-R", "R+R"))
    return tuple(out)


def prep(lst):
    """(masked keys, instruction index per key) of one side: data (`db`) and alignment pads left out."""
    dec = getattr(lst, "decoded", None) or [tuple(x) + (False, False) for x in lst]
    rng = tsweep._addr_range(getattr(lst, "va0", None))
    keys, pos = [], []
    for i, d in enumerate(dec):
        if d[0] == "db":
            continue
        k = tsweep._bkey(d, rng)
        if k == ("npad",):
            continue
        keys.append(mask(k))
        pos.append(i)
    return keys, pos


def _num(t):
    t = t.strip().lower()
    try:
        return int(t, 16) if t.startswith("0x") else None
    except ValueError:
        return None


def blocks_of(orig):
    """[(first, last)] instruction indices of the original's basic blocks: a block starts at the function's start, at
    every jump target inside it and after every jump or return; ends before the next start."""
    addrs = getattr(orig, "addrs", None)
    n = len(orig)
    if not addrs:
        return [(0, n - 1)] if n else []
    at = {a: i for i, a in enumerate(addrs)}
    starts = {0}
    for i, (mn, ops) in enumerate(orig):
        if mn.startswith("j") or mn.startswith("loop") or mn == "ret":
            if i + 1 < n:
                starts.add(i + 1)
            t = _num(ops)
            if t is not None and t in at:
                starts.add(at[t])
    s = sorted(starts)
    return [(a, (s[k + 1] if k + 1 < len(s) else n) - 1) for k, a in enumerate(s)]


def sub(lst, i1, i2, first_ours=None):
    """lst[i1:i2] as a listing of its own (bdiff and rdiff read it as they read the whole). first_ours: for the
    original's slice, the offset in our listing its first instruction lines up with (its va0), so that the byte
    shifts bdiff counts are measured inside the region."""
    s = tsweep.Instrs(lst[i1:i2])
    dec = getattr(lst, "decoded", None)
    s.decoded = dec[i1:i2] if dec is not None else None
    addrs = getattr(lst, "addrs", None)
    s.addrs = addrs[i1:i2] if addrs is not None else None
    s.listing = getattr(lst, "listing", False)
    if first_ours is None:
        s.va0 = getattr(lst, "va0", None)
    elif s.addrs:
        s.va0 = s.addrs[0] - first_ours
    return s


class Regions:
    """The original's regions, classified on the base compile (see the module's text)."""

    def __init__(self, base, orig):
        self.orig = orig
        self.okeys, self.opos = prep(orig)
        self.blocks = []                 # (first key, last key + 1, first instr, last instr) per original block
        for a, b in blocks_of(orig):
            ka = bisect.bisect_left(self.opos, a)
            kb = bisect.bisect_right(self.opos, b)
            if kb > ka:
                self.blocks.append((ka, kb, a, b))
        al = self.align(base)
        cuts = self.cuts(al)
        self.kind = self.kinds(al, cuts)
        self.scored = [k for k, kd in enumerate(self.kind) if kd != "structural"]
        parts = [self.part(base, k, cuts, al[1]) for k in range(len(self.blocks))]
        self.b0, self.r0 = [x[0] for x in parts], [x[1] for x in parts]

    def kinds(self, al, cuts):
        """The class of every region in the listing `al` aligns (shape-equal, order-only, structural)."""
        out = []
        for (ka, kb, _a, _b), (c1, c2) in zip(self.blocks, cuts):
            ours, want = [x[0] for x in al[0][c1:c2]], [x[0] for x in self.okeys[ka:kb]]
            out.append("shape-equal" if ours == want else "order-only" if sorted(ours) == sorted(want) else "structural")
        return out

    # -- alignment

    def align(self, lst):
        """(our keys, our instruction index per key, {original key index: our key index})."""
        keys, pos = prep(lst)
        sm = seqmatch.SequenceMatcher(None, keys, self.okeys, autojunk=False)
        amap = {m.b + k: m.a + k for m in sm.get_matching_blocks() for k in range(m.size)}
        return keys, pos, amap

    def cuts(self, al):
        """[(first, end)] of our key indices per original block (extras between two aligned instructions go with the
        original instructions they replace, in order, else to the block that follows)."""
        keys, _pos, amap = al
        mj = sorted(amap)
        starts = []
        for ka, _kb, _a, _b in self.blocks:
            q = bisect.bisect_left(mj, ka)                # first matched original index at or after the block start
            p = q - 1                                     # the last one before it
            ip = amap[mj[p]] + 1 if p >= 0 else 0
            jp = mj[p] if p >= 0 else -1
            inx = amap[mj[q]] if q < len(mj) else len(keys)
            extras = max(0, inx - ip)
            starts.append(min(len(keys), ip + min(extras, max(0, ka - jp - 1))))
        starts.append(len(keys))
        return [(starts[k], max(starts[k], starts[k + 1])) for k in range(len(self.blocks))]

    def slices(self, lst, k, cuts, pos):
        """(ours slice, original slice) of region k as listings."""
        c1, c2 = cuts[k]
        _ka, _kb, a, b = self.blocks[k]
        i1 = pos[c1] if c1 < len(pos) else len(lst)
        i2 = pos[c2] if c2 < len(pos) else len(lst)
        addrs = getattr(lst, "addrs", None)
        first = addrs[i1] if addrs and i1 < len(addrs) else None
        return sub(lst, i1, i2), sub(self.orig, a, b + 1, first)

    def part(self, lst, k, cuts, pos):
        o, g = self.slices(lst, k, cuts, pos)
        return tsweep.bdiff(o, g), tsweep.rdiff(o, g)

    # -- scoring

    def score(self, lst):
        """(bdiff, rdiff) of one listing, region by region. A region that is not structural in this listing counts
        its own bdiff and rdiff, doubled where it is worse than in the unforced compile (a directive that fixes one
        region and breaks another is not kept for the first). A region structural in both the unforced compile and
        this listing counts what it counted unforced (frozen: no register or order choice changes it, and its noise is
        not the search's business); one that was not structural and is now (a choice added or dropped an
        instruction there) counts that, plus its size and 2."""
        al = self.align(lst)
        pos = al[1]
        cuts = self.cuts(al)
        kind = self.kinds(al, cuts)
        b = r = 0
        for k in range(len(self.blocks)):
            if kind[k] == "structural":
                if self.kind[k] == "structural":
                    b, r = b + self.b0[k], r + self.r0[k]
                else:
                    extra = 2 + self.blocks[k][1] - self.blocks[k][0] + 1
                    b, r = b + self.b0[k] + extra, r + self.r0[k] + extra
                continue
            o, g = self.slices(lst, k, cuts, pos)
            bk, rk = tsweep.bdiff(o, g), tsweep.rdiff(o, g)
            b += bk + max(0, bk - self.b0[k])
            r += rk + max(0, rk - self.r0[k])
        return b, r

    # -- report

    def span(self, k):
        """(first VA, last VA) of region k in the original, or its instruction indices when it has no addresses."""
        _ka, _kb, a, b = self.blocks[k]
        ad = getattr(self.orig, "addrs", None)
        return (ad[a], ad[b]) if ad else (a, b)

    def summary(self, lst):
        """The per-region facts of the report, classified on this listing (the forced one: a region the base compile
        has another number of instructions in, and a spill, unspill or x87 choice fixes, is shape-equal here): counts,
        the exact regions and the structural spans (adjacent structural blocks merged) with the original's address
        range and the instruction counts of both sides. `searched`: the regions the searches scored (the base's)."""
        n = len(self.blocks)
        al = self.align(lst)
        cuts = self.cuts(al)
        kind = self.kinds(al, cuts)
        sc = [k for k in range(n) if kind[k] != "structural"]
        pos = al[1]
        ex = []
        for k in sc:
            o, g = self.slices(lst, k, cuts, pos)
            if not tsweep.bdiff(o, g):
                ex.append(k)
        spans, k = [], 0
        while k < n:
            if kind[k] != "structural":
                k += 1
                continue
            j = k
            while j + 1 < n and kind[j + 1] == "structural":
                j += 1
            lo, hi = self.span(k)[0], self.span(j)[1]
            n_orig = sum(self.blocks[q][1] - self.blocks[q][0] for q in range(k, j + 1))
            n_ours = sum(cuts[q][1] - cuts[q][0] for q in range(k, j + 1))
            ad = getattr(lst, "addrs", None)
            c1, c2 = cuts[k][0], cuts[j][1]
            olo = ad[pos[c1]] if ad and c1 < len(pos) and c2 > c1 else None          # our offsets, for icount's runs
            ohi = ad[pos[c2 - 1]] if olo is not None else None
            spans.append(dict(first=k, last=j, lo=lo, hi=hi, orig=n_orig, ours=n_ours, olo=olo, ohi=ohi))
            k = j + 1
        return dict(regions=n, shape_equal=kind.count("shape-equal"), order_only=kind.count("order-only"),
                    structural=kind.count("structural"), exact=len(ex), scored=len(sc),
                    instrs_scored=sum(self.blocks[k][1] - self.blocks[k][0] for k in sc), instrs=len(self.okeys),
                    spans=spans, exact_regions=ex, searched=len(self.scored),
                    shape_equal_base=self.kind.count("shape-equal"))

    def lines(self, lst, label="forced"):
        """The report's text lines, and the summary dict."""
        s = self.summary(lst)
        out = ["# regions: %d of %d regions shape-equal when %s (same mnemonics in the same order; %d at the unforced "
               "compile)%s; %d of those exact; %d structural (reported, not scored); the searches scored %d regions" % (
                   s["shape_equal"], s["regions"], label, s["shape_equal_base"],
                   " and %d more in another order" % s["order_only"] if s["order_only"] else "", s["exact"],
                   s["structural"], s["searched"]),
               "# forced-equal except structure: %d of %d original instructions (%.0f%%) lie in scored regions; the "
               "%d scored regions are %s" % (
                   s["instrs_scored"], s["instrs"], 100.0 * s["instrs_scored"] / max(1, s["instrs"]), s["scored"],
                   "all exact" if s["exact"] == s["scored"] else "exact in %d, %d still differ" % (
                       s["exact"], s["scored"] - s["exact"]))]
        for sp in s["spans"][:40]:
            out.append("#   structural %s-%s: the original %d instruction(s), ours %d%s" % (
                hex(sp["lo"]), hex(sp["hi"]), sp["orig"], sp["ours"], "" if sp["first"] == sp["last"] else
                " (%d blocks)" % (sp["last"] - sp["first"] + 1)))
        if len(s["spans"]) > 40:
            out.append("#   ... %d more structural span(s)" % (len(s["spans"]) - 40))
        return out, s
