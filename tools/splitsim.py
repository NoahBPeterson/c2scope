"""splitsim.py SNAP.json...: where Color's split points go (docs/c2/regalloc.md 3.6.5), scored against the trace.

Input: `c2trace.py regs --pieces --spilldumps` snapshots. Each split round's dump (`gdumps`) holds the IL with the
split points the pops since the previous round made; the `decisions` say why each web was split (force1 =
ForceSingleBlockLives, forceair = ForceNoAirlocks, mark site isp = InsertSplitPoints, nbr / nbr8 = a neighbour left
with no register: InsertAdditionalSplits). For each web, the model's split points (block, place) are compared with
the trace's. A place is "top" (after the block's label) or the tuple the point follows.
"""
import json
import re, os, sys
from collections import Counter, defaultdict

_TBL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "c2builds",
                    os.environ.get("C2_BUILD", "15.00.30729.1") + ".json")
OPS = json.load(open(_TBL)).get("regs_ops", {}) if os.path.exists(_TBL) else {}
ENTERLOAD = OPS.get("enterload", "295")                         # 15.00: 2e0
EXITSAVE = OPS.get("exitsave", "%x" % (int(ENTERLOAD, 16) + 1))   # 15.00: 2e1 (BlockSplitsOne 51069070)
REGS = {1, 2, 3, 4, 6, 7, 8}                                    # eax ecx edx ebx ebp esi edi (_AvailPhysRegs[int])
UNBYTE = {6, 7, 8}                                              # _UnByteAbleRegs: ebp esi edi


def phys(r):
    """register number of a physical leaf: al..bl 17..20, ax..di 9..16 -> the dword register"""
    return r - 16 if 17 <= r <= 20 else r - 8 if 9 <= r <= 16 else r


def leaves(w):
    """(dst leaves, src leaves) of an I line, each split on '/'"""
    j = " ".join(w)
    parts = j.split("|")
    return [t.split("/") for t in parts[1].split()], [t.split("/") for t in parts[2].split()] if len(parts) > 2 else []


def parse(lines):
    """-> blocks [dict(bb, li, succ, items)], recs {num: dict(ptr, fb, lb)}"""
    blocks, recs = [], {}
    for l in lines:
        w = l.split()
        if not w:
            continue
        if w[0] == "B":
            kv = dict(x.split("=", 1) for x in w[5:] if "=" in x)
            lst = lambda k: [x for x in kv.get(k, "").split(",") if x]
            blocks.append(dict(tup=w[1], bb=w[2], fl=int(w[4], 16), pred=lst("p"), succ=lst("s"),
                               li=set(lst("i")), lo=set(lst("o")), pr=set(lst("n")),
                               u={int(x, 16) for x in lst("u")}, items=[]))
        elif w[0] == "R":
            recs[w[1]] = dict(ptr=w[2], col=int(w[5]), fb=w[7], lb=w[8], sk=int(w[13]) if len(w) > 13 else 0,
                              prio=int(w[10]) if len(w) > 10 else 0)
        elif blocks and w[0] in ("I", "L", "P", "S"):
            blocks[-1]["items"].append(w)
    return blocks, recs


def traced_points(blocks):
    """{web num: {(bb, place)}} from the S lines"""
    out = defaultdict(set)
    for b in blocks:
        prev = "top"
        for w in b["items"]:
            if w[0] == "S":
                for n in (w[3].split(",") if len(w) > 3 else []):
                    out[n].add((b["bb"], prev))
            elif w[0] in ("I", "P"):
                prev = w[1]
    return out


def range_blocks(blocks, rec):
    """the blocks from the web's first to its last range block, in layout order (GLOBREG +0x28 .. +0x2c)"""
    bbs = [b["bb"] for b in blocks]
    if rec["fb"] not in bbs or rec["lb"] not in bbs:
        return blocks
    i, j = bbs.index(rec["fb"]), bbs.index(rec["lb"])
    return blocks[min(i, j):max(i, j) + 1]


def force_single(blocks, rec, n):
    """ForceSingleBlockLives 10b1b3b0: the top of every range block where the web is live in"""
    return {(b["bb"], "top") for b in range_blocks(blocks, rec) if n in b["li"]}


def force_noair(blocks_before, blocks, rec, n):
    """ForceNoAirlocks 10b1b280: for each airlock enterload of the web (0x295, operand flag 0x80) in a range block,
    the top of every successor where the web is live in (the enterloads are gone from the dump that has the points,
    so they are looked up in the dump before)"""
    li = {b["bb"]: b["li"] for b in blocks}
    out = set()
    for b in range_blocks(blocks_before, rec):
        for w in b["items"]:
            if w[0] == "I" and w[2] == ENTERLOAD and airlock_of(w, n):
                out |= {(s, "top") for s in b["succ"] if n in li.get(s, ())}
    return out


def airlock_of(w, n):
    """an enterload line whose dst is g<n> with operand flag 0x80 (g<n>/<ty>/<+0x10>/<+0x14>/<+0x15>/...)"""
    dst = " ".join(w).split("|")[1].split()
    for t in dst:
        f = t.split("/")
        if f[0] == "g" + n and len(f) > 4 and int(f[4], 16) & 0x80:
            return True
    return False


def place_before(b, idx):
    """the place in front of b's item idx: after the last I / P tuple before it, or the top"""
    for w in reversed(b["items"][:idx]):
        if w[0] in ("I", "P"):
            return w[1]
    return "top"


def place_bottom(b):
    return place_before(b, len(b["items"]))


def block_splits_one(n, b, F, mode, regs, recs, pts, own=()):
    """BlockSplitsOne 51068fc0 (15.00): -> (1, F out) when a register is free for web n at b's end, else 0.
    own: split points of web n already in the IL (InsertSplitPoints' pressure points, predicted)"""
    U = set(b["u"])
    Fw = set(F)
    col = lambda m: recs.get(m, {}).get("col", 0)
    for idx, w in enumerate(b["items"]):
        if w[0] == "S":                                  # the dump holds the traced points of this window: W's own
            if n in (w[3].split(",") if len(w) > 3 else []) and not IGNORE_OWN:     # are what is being predicted
                if mode:
                    Fw = set()
                else:
                    return 0
            continue
        if w[0] != "I":
            continue
        here = (b["bb"], place_before(b, idx))
        if own and here in own or SEE_MADE and here in pts:     # a split point holding W in front of it (one
            # made earlier in this InsertAdditionalSplitsOne call is in the IL too: 51068ffe tests every 0x1c tuple)
            if mode:
                Fw = set()
            else:
                return 0
        ds, ss = leaves(w)
        if w[2] != EXITSAVE:
            for f in ss:
                if f[0] == "g" + n or f[0].split("=")[0] == "g" + n:
                    if not Fw:
                        Fw = regs - U
                        pts.add((b["bb"], place_before(b, idx)))
                        if not mode:
                            return 0
                    else:
                        F.clear(); F.update(Fw)
        if int(w[5], 16) & 2 and BYTE_CHECK and not (BYTE_WEB_SKIP and regs <= BYTEABLE):   # needs a byte register;
            Fw &= UNBYTE
            if not Fw:
                Fw = (regs - U) & UNBYTE
                pts.add((b["bb"], place_before(b, idx)))
                if not mode:
                    return 0
        for f in ss:
            if f[0].startswith("g"):
                m = f[0][1:].split("=")[0]
                if col(m) and len(f) > 4 and int(f[4], 16) & 0x10 and not int(f[3], 16) & 0x80:
                    U.discard(col(m))
            elif f[0].startswith("r") and f[0][1:] != "?":
                r = phys(int(f[0][1:]))
                if len(f) > 4 and f[4] == "3":
                    if int(f[2], 16) & 0x10 and not int(f[3], 16) & 0x80:
                        U.discard(r)
                else:
                    Fw.discard(r)
        for f in ds:
            if f[0].startswith("g"):
                m = f[0][1:].split("=")[0]
                if col(m):
                    Fw.discard(col(m)); U.add(col(m))
            elif f[0].startswith("r") and f[0][1:] != "?":
                r = phys(int(f[0][1:]))
                Fw.discard(r)
                if len(f) > 4 and f[4] == "3":
                    U.add(r)
            elif f[0].startswith("K"):
                Fw -= {phys(int(x, 16)) for x in f[0].partition(":")[2].split(",") if x}
                if AFTER_CALL[0] and not Fw and live_after(b, idx, n):   # isp: the point follows the call
                    pts.add((b["bb"], w[1]))
                    Fw = regs - U - {phys(int(x, 16)) for x in f[0].partition(":")[2].split(",") if x}
                    if not mode and AFTER_CALL_STOP:
                        return 0
        if w[2] == ENTERLOAD and EL_NOT_LIVE and n not in b["li"]:
            if any(f[0].split("=")[0] == "g" + n for f in ds):
                Fw = regs - U                              # W's first load in a block it is not live into
        if w[2] != ENTERLOAD:
            for f in ds:
                if f[0].split("=")[0] == "g" + n:
                    if len(f) > 3 and int(f[3], 16) & 0xf:
                        break
                    Fw = regs - U
                    if not mode:
                        return 0
    END[0] = True                                          # mode 0 sets B+0x3c = B+0x38 here (51069486)
    if not Fw:
        pts.add((b["bb"], place_bottom(b)))
        return 0
    F.clear(); F.update(Fw)
    return 1


END = [False]
SEE_MADE = os.environ.get("SPLIT_SEE_MADE", "1") == "1"   # 0: the walk ignores the points it made itself (old)


IGNORE_OWN = os.environ.get("SPLIT_KEEP_OWN", "0") != "1"
RESERVE_EBP = os.environ.get("SPLIT_EBP", "0") == "1"   # 1: the "some web got ebp" proxy (worse: 34 vs 38 webs)
RESERVE_EBX = os.environ.get("SPLIT_EBX", "0") == "1"
EBP_K = os.environ.get("SPLIT_EBP_K", "1") == "1"   # [C] 0: K = 7 and ebp in the walks whatever dalign says (round 15)
ISP_PRESSURE = os.environ.get("SPLIT_ISP_PRESSURE", "1") == "1"   # 0: region walk only (536 of 873)
MODEL_ISP = os.environ.get("SPLIT_ISP", "1") == "1"   # InsertSplitPoints approximated by the region walk
SEED_NOT_LIVE = os.environ.get("SPLIT_SEED_NOT_LIVE", "0") == "1"   # 1: a seed block W is not live into starts with F = regs: worse (593 vs 856 isp points)
EL_NOT_LIVE = os.environ.get("SPLIT_EL_NOT_LIVE", "0") == "1"   # 1: an enterload of W refills F where W is not live in: worse (705 vs 856)
BFS_SEEDED = os.environ.get("SPLIT_BFS_SEEDED", "0") == "1"   # 1: every block the region walk reached is no seed later (old)
NBR_OWN = os.environ.get("SPLIT_NBR_OWN", "1") == "1"   # 0: the walk does not see InsertSplitPoints' points (old)
ISP_WALK = os.environ.get("SPLIT_ISP_WALK", "0") == "1"   # 1: the region walk for every isp web too (old model)
ISP_OWN = os.environ.get("SPLIT_ISP_OWN", "0") == "1"   # 1: the walk sees the pressure points as split points: worse (821 vs 856 points, 32 vs 67 webs)
BYTE_CHECK = os.environ.get("SPLIT_BYTE", "1") == "1"
# the byte check applies when W is not byte-restricted (+6 & 2); a byte web (the nbr8 set, walked with the
# byte-able registers) skips it.  SPLIT_BYTE_WEB=0: every web takes it (old)
BYTE_WEB_SKIP = os.environ.get("SPLIT_BYTE_WEB", "1") == "1"
BYTEABLE = {1, 2, 3, 4}


AFTER_CALL = [False]
AFTER_CALL_STOP = os.environ.get("SPLIT_CALL_STOP", "0") == "1"


def live_after(b, idx, n):
    """web n is referenced later in b or live out of it"""
    for w in b["items"][idx + 1:]:
        if w[0] == "I" and any(f[0].split("=")[0] == "g" + n for side in leaves(w) for f in side):
            return True
    return n in b["lo"]


def additional_splits_one(blocks, recs, n, regs, own=()):
    """InsertAdditionalSplitsOne 51068b00 (15.00): regions grown forward from each range block holding the web"""
    pts = set()
    bym = {b["bb"]: b for b in blocks}
    region, seeded, rid, F = {}, set(), 0, set()
    for b in range_blocks(blocks, recs[n]):
        if n not in b["pr"] or b["bb"] in seeded:
            continue
        rid += 1
        seeded.add(b["bb"])
        if not region.get(b["bb"]):
            region[b["bb"]] = rid
            F = set(regs) if SEED_NOT_LIVE and n not in b["li"] else set()
        else:
            F = set(regs)
        if not block_splits_one(n, b, F, 1, regs, recs, pts, own) or n not in b["lo"]:
            continue
        if any(region.get(x) for x in b["succ"]):
            pts.add((b["bb"], place_bottom(b)))
            continue
        work = []
        for x in b["succ"]:
            if x in bym and n in bym[x]["li"]:
                region[x] = rid
                work.insert(0, x)
        while work:
            nxt = []
            for x in work:
                sb = bym[x]
                END[0] = False
                ok = block_splits_one(n, sb, F, 0, regs, recs, pts, own)
                if END[0] or BFS_SEEDED:     # a walk that stopped early leaves +0x3c clear: walked again as a seed
                    seeded.add(x)
                if not ok or n not in sb["lo"]:
                    continue
                if any(region.get(y) not in (None, 0, rid) for y in sb["succ"]):
                    pts.add((x, place_bottom(sb)))
                    continue
                for y in sb["succ"]:
                    if not region.get(y) and y in bym and n in bym[y]["li"]:
                        region[y] = rid
                        nxt.insert(0, y)
            work = nxt
    return pts


MULTI = os.environ.get("SPLIT_MULTI", "1") == "1"   # 0: every set walked one web at a time (the old model)
MULTI_BLOCKS = int(os.environ.get("SPLIT_MULTI_BLOCKS", "100"))     # _NumBlocks threshold (cmp 0x64, jl)


def block_splits(n, b, regs, recs, pts):
    """BlockSplits 51068740 (15.00; 14.00 10b16360): the several-web walk of one block for web n.  Like
    BlockSplitsOne in mode 1, but it never returns early and puts nothing at the block's end: U = B+0x40,
    F = regs - U; a use of n (not in an exitsave) with F empty refills F and gets a point in front."""
    U = set(b["u"])
    Fw = set(regs) - U
    col = lambda m: recs.get(m, {}).get("col", 0)
    for idx, w in enumerate(b["items"]):
        if w[0] != "I":
            continue
        ds, ss = leaves(w)
        if w[2] != EXITSAVE and not Fw and any(f[0].split("=")[0] == "g" + n for f in ss):
            Fw = set(regs) - U
            pts.add((b["bb"], place_before(b, idx)))
        for f in ss:
            if f[0].startswith("g"):
                m = f[0][1:].split("=")[0]
                if col(m) and len(f) > 4 and int(f[4], 16) & 0x10 and not int(f[3], 16) & 0x80:
                    U.discard(col(m))
            elif f[0].startswith("r") and f[0][1:] != "?":
                r = phys(int(f[0][1:]))
                if len(f) > 4 and f[4] == "3":
                    if int(f[2], 16) & 0x10 and not int(f[3], 16) & 0x80:
                        U.discard(r)
                else:
                    Fw.discard(r)
        if int(w[5], 16) & 2 and BYTE_CHECK and not (BYTE_WEB_SKIP and regs <= BYTEABLE):   # (SbvAnd, no point)
            Fw &= UNBYTE
        for f in ds:
            if f[0].startswith("g"):
                m = f[0][1:].split("=")[0]
                if col(m):
                    Fw.discard(col(m)); U.add(col(m))
            elif f[0].startswith("r") and f[0][1:] != "?":
                r = phys(int(f[0][1:]))
                Fw.discard(r)
                if len(f) > 4 and f[4] == "3":
                    U.add(r)
            elif f[0].startswith("K"):
                Fw -= {phys(int(x, 16)) for x in f[0].partition(":")[2].split(",") if x}
        if w[2] != ENTERLOAD:
            for f in ds:
                if f[0].split("=")[0] == "g" + n:
                    if not (len(f) > 3 and int(f[3], 16) & 0xf):
                        Fw = set(regs) - U
                    break


MULTI_PHYS = os.environ.get("SPLIT_MULTI_PHYS", "all")


def phys_taken(b):
    """B+0x54 as InitialSplitPoints 10b0ded0 seeds it: the int registers referenced in the block (a register leaf,
    a call's kill set).  SPLIT_MULTI_PHYS=none: coloured webs only; =1: register leaves whose +0x18 symbol is kind 1"""
    out = set()
    if MULTI_PHYS == "none":
        return out
    for w in b["items"]:
        if w[0] != "I":
            continue
        ds, ss = leaves(w)
        for f in ds + ss:
            if f[0].startswith("K:"):
                out |= {phys(int(x, 16)) for x in f[0][2:].split(",") if x}
            elif f[0].startswith("r") and f[0][1:] != "?" and (MULTI_PHYS == "all" or (len(f) > 4 and f[4] == "1")):
                out.add(phys(int(f[0][1:])))
    return out & REGS


def additional_splits(blocks, recs, webs, regs, nblocks, own=None):
    """InsertAdditionalSplits 51068130 (15.00; 14.00 10b15d50) -> {web: points}.  Fewer than 3 webs or fewer than
    100 blocks (_NumBlocks): InsertAdditionalSplitsOne for each web.  Otherwise one region pass for the whole set:
    every block (function order) whose present set (B+0x50) holds one of the webs gets F = regs - B+0x54 (the
    registers of coloured webs present there).  F empty: BlockSplits for each web, and the block is region 0.
    Else it joins the region of the first predecessor, then successor, whose busy union leaves a register of F
    (the region's union |= B+0x54), or starts a region.  Then, for each visited block (last first): region 0 ->
    a point at its top and bottom; else no predecessor in its region -> a point at its top, otherwise one at the
    bottom of each predecessor in another region; no successor in its region -> its bottom, otherwise the top of
    each successor in another region.  Those points carry the whole set (ColMakeSplitPoint), no liveness test."""
    webs = sorted(webs, key=lambda x: int(x, 16))
    if not MULTI or len(webs) < 3 or nblocks < MULTI_BLOCKS:
        return {n: additional_splits_one(blocks, recs, n, regs, (own or {}).get(n, ())) for n in webs}
    out = {n: set() for n in webs}
    shared = set()
    bym = {b["bb"]: b for b in blocks}
    col = lambda m: recs.get(m, {}).get("col", 0)
    region, rset, visited = {}, {}, []
    for b in blocks:
        if not set(webs) & b["pr"]:
            continue
        visited.append(b)
        busy = {col(m) for m in b["pr"] if col(m)} | phys_taken(b)
        F = set(regs) - busy
        if not F:
            region[b["bb"]] = 0
            for n in webs:
                block_splits(n, b, regs, recs, out[n])
            continue
        rid = None
        for x in b["pred"] + b["succ"]:
            r = region.get(x)
            if r and F - rset[r]:
                rid = r
                break
        if rid is None:
            rid = len(rset) + 1
            rset[rid] = set()
        region[b["bb"]] = rid
        rset[rid] |= busy
    for b in reversed(visited):
        rid = region[b["bb"]]
        if not rid:
            shared.add((b["bb"], "top")); shared.add((b["bb"], place_bottom(b)))
            continue
        ps = [x for x in b["pred"] if x in bym]
        same = [x for x in ps if region.get(x, 0) == rid]
        if len(same) < len(ps):
            if not same:
                shared.add((b["bb"], "top"))
            else:
                shared |= {(x, place_bottom(bym[x])) for x in ps if region.get(x, 0) != rid}
        ss = [x for x in b["succ"] if x in bym]
        same = [x for x in ss if region.get(x, 0) == rid]
        if len(same) < len(ss):
            if not same:
                shared.add((b["bb"], place_bottom(b)))
            else:
                shared |= {(x, "top") for x in ss if region.get(x, 0) != rid}
    for n in webs:
        out[n] |= shared
    return out


INTCLS = {1, 2, 3, 4, 6}          # _RegClass[ty >> 12] == 0
WEB_RE = re.compile(r"(?<![0-9a-z])g([0-9a-f]+)")


CLS_TYPES = [INTCLS]               # the class being walked (pressure_points sets it): {ty >> 12}
FPCLS = {5}                        # _RegClass[ty >> 12] == 1 (x87)
FPREGS = set(range(0x1f, 0x27))    # GF0..GF7: _AvailPhysRegs[1], _MaxPhysRegs[1] = 8
X87_FLAGS = os.environ.get("SPLIT_X87_FLAGS", "0") == "1"
X87_PRESSURE = os.environ.get("SPLIT_X87", "1") == "1"   # 0: InsertSplitPoints modelled for int pops only (old)


def int_leaf(f):
    """a leaf of the class being walked (int unless pressure_points says otherwise; memory, regset and other
    leaves pass)"""
    if f[0][:1] not in ("g", "r"):
        return True
    return len(f) > 1 and int(f[1], 16) >> 12 in CLS_TYPES[0]


def defs_uses(w):
    """webs an I line defines (register dsts) and reads (srcs, and webs inside memory dsts)"""
    ds, ss = leaves(w)
    d, u = set(), set()
    for f in ds:
        if f[0].startswith("g"):
            d.add(f[0][1:].split("=")[0])
        else:
            u |= set(WEB_RE.findall("/".join(f)))
    for f in ss:
        u |= set(WEB_RE.findall("/".join(f)))
    return d, u


ISP_OPND = os.environ.get("SPLIT_ISP_OPND", "1") == "1"       # [C] 0: a cut's point holds every web live across
ISP_POPPED = os.environ.get("SPLIT_ISP_POPPED", "0") == "1"   # [C] 1: earlier rounds' coloured numbers leave (no effect)
ISP_IMM_BEFORE = os.environ.get("SPLIT_ISP_IMM", "1") == "1"   # 0: the cut's immediates not looked up (traced dumps)


def top_srcs(w):
    """the top-level REG leaves of a GLOBREG in an I line's src list, in order: [(web, +0x15 byte, leaf)]"""
    return [(f[0][1:].split("=")[0], int(f[4], 16) if len(f) > 4 else 0, f) for f in leaves(w)[1]
            if f[0].startswith("g")]


def cut_extra(w, recs, g, colour, uses, defs, prio=None):
    """InsertSplitPoints 14.00 10b14390..10b146bf at a cut instruction (web g being coloured, `colour` the webs
    coloured before it) -> (pick, immediates) [C]:
    - immediates: the src leaves whose symbol is an immediate's (kind 0xd), of the class, uncoloured, not g; each
      goes into the point's set (and its use becomes the constant, TupReplaceSrc);
    - local_44: the distinct uncoloured src webs of the class other than g (a leaf counts at its last occurrence in
      the list) without the last-use flag (+0x15 & 0x10), less the immediates' leaves without it;
    - when local_44 > uses - defs (local_58 - local_68), local_44 - (uses - defs) picks, each the src web (not g,
      uncoloured, no last-use flag) of lowest priority (+0xc; the first on a tie). The picks don't exclude each
      other, so they are all the same web."""
    pr = prio if prio is not None else {n: r.get("prio", 0) for n, r in recs.items()}
    ss = [(n, fl, f) for n, fl, f in top_srcs(w) if int_leaf(f) and n != g and n not in colour]
    imms, l44 = set(), 0
    for i, (n, fl, f) in enumerate(ss):
        if recs.get(n, {}).get("sk") == 13:
            imms.add(n)
            l44 -= not fl & 0x10
        if any(m == n for m, _, _ in ss[i + 1:]):
            continue
        l44 += not fl & 0x10
    pick = None
    if l44 > 0 and uses - defs < l44:
        for n, fl, f in ss:
            if n in imms or fl & 0x10:
                continue
            if pick is None or pr.get(n, 0) < pr.get(pick, 0):
                pick = n
    return pick, imms


def cut_webs(w, live, d, info, popped=frozenset()):
    """ColMakeSplitPoint 10b185d0 (14.00) at InsertSplitPoints' call 10b146bf [C]: the point's set is
    (InsertSplitPoints' live set - every top-level REG operand of the instruction, dst or src - the webs
    ChoosePhysReg coloured since Color took this class, by number) | (the picks and immediates, cut_extra).
    live: the webs live after w; d: its register dsts."""
    s = live - d
    ex = info.get(w[1]) if info else None
    if ISP_OPND and ex is not None:
        s -= {n for n, _, _ in top_srcs(w)}
    if ISP_POPPED:
        s -= set(popped)
    if ISP_OPND and ex is not None:
        s |= ex[1] | ({ex[0]} if ex[0] else set())
    return s


def pressure_walk(blocks, recs, g, colour, K, avail, flagged, info=None, prio=None, orig=None):
    """InsertSplitPoints 51065a30 (15.00) for web g: the tuples where the count reaches K -> set of tuple ids.
    colour: {web: register} of the webs coloured before g.  info (a dict) gets {tuple: cut_extra(..)} of each
    tuple cut.  orig: {tuple: I line} before InsertSplitPoints replaced the cut immediates (a dump made after it
    has the constants)."""
    out = set()
    T = 0                                                   # live temporaries (14.00 local_48), never reset
    for b in range_blocks(blocks, recs[g]):
        if g not in b["pr"]:
            continue
        R = {colour[n] for n in b["lo"] if n in colour} & avail      # B+0x44 & _AvailPhysRegs[class]
        glive = g in b["lo"]
        for w in reversed(b["items"]):
            if w[0] != "I":
                continue
            ds, ss = leaves(w)
            defs = uses = 0
            for f in filter(int_leaf, ds):
                h = f[0]
                if h.startswith("K:"):                          # a call's kills
                    defs += len({phys(int(x, 16)) for x in h[2:].split(",") if x} & avail)
                elif h.startswith("g"):
                    n = h[1:].split("=")[0]
                    if n in colour:
                        R.discard(colour[n]); defs += 1
                    elif n == g:
                        glive = False; defs += 1
                    elif w[2] != ENTERLOAD:
                        defs += 1
                elif h == "r?":                                 # a temporary
                    T -= 1; defs += 1
                elif h.startswith("r"):
                    r = phys(int(h[1:]))
                    if r in avail:
                        if len(f) > 4 and f[4] == "1":
                            defs += 1
                        elif int(f[2], 16) & 0x10:
                            R.discard(r); defs += 1
            cnt = len(R) + glive + T
            for f in filter(int_leaf, ss):
                h = f[0]
                if h.startswith("g"):
                    n = h[1:].split("=")[0]
                    if n in colour:
                        if colour[n] not in R:
                            R.add(colour[n]); uses += 1
                    elif n == g:
                        if not glive:
                            glive = True; uses += 1
                    elif w[2] != EXITSAVE and recs.get(n, {}).get("sk") != 13:     # an immediate's use is free
                        uses += 1
                elif h == "r?":
                    T += 1; uses += 1
                elif h.startswith("r"):
                    r = phys(int(h[1:]))
                    if r in avail and len(f) > 4 and f[4] != "1" and int(f[2], 16) & 0x10 and r not in R:
                        R.add(r); uses += 1
            if cnt + max(uses, defs) >= K and w[1] not in flagged:
                out.add(w[1])
                if info is not None:
                    # local_58 counts an uncoloured web once (at its last leaf in the src list)
                    seen = [n for n, _, f in top_srcs(w) if int_leaf(f) and n != g and n not in colour
                            and w[2] != EXITSAVE and recs.get(n, {}).get("sk") != 13]
                    wi = orig.get(w[1], w) if orig and ISP_IMM_BEFORE else w
                    info[w[1]] = cut_extra(wi, recs, g, colour, uses - (len(seen) - len(set(seen))), defs, prio)
    return out


def web_classes(blocks):
    """{web: register class} from the type of its register leaves: 1 for x87 types, else 0"""
    out = {}
    for b in blocks:
        for w in b["items"]:
            if w[0] != "I":
                continue
            for side in leaves(w):
                for f in side:
                    if f[0].startswith("g") and len(f) > 1:
                        out.setdefault(f[0][1:].split("=")[0], 1 if int(f[1], 16) >> 12 in FPCLS else 0)
    return out


def pressure_points(blocks, recs, pops, avail, flagged, earlier=None, orig=None):
    """InsertSplitPoints over one round's pops -> ({web: {(bb, tuple)}}, flagged tuples).  A flagged tuple gets
    a split point after it for the uncoloured webs cut_webs gives (live across it, not its operands, plus the
    pick).  Int pops walk the int leaves with K = |avail|; x87 pops (class 1) the x87 leaves with GF0..GF7, K = 8.
    earlier: {class: web numbers ChoosePhysReg coloured in earlier rounds} (ColMakeSplitPoint's minus set)."""
    byp = {r["ptr"]: n for n, r in recs.items()}
    popped = {byp.get(p["gr"]) for p in pops}
    colour = {n: r["col"] for n, r in recs.items() if r["col"] and n not in popped}
    new, cut_cls = set(), {}
    wcls = web_classes(blocks)
    # +0x1c & 1 (an instruction is cut once): SPLIT_X87_FLAGS=1 shares it between the classes; by default an
    # instruction an x87 pop cut can still be cut for an int pop and the other way round
    cut = lambda c: {t for t, k in list(flagged.items()) + list(cut_cls.items()) if X87_FLAGS or k == c}
    info = {}
    for p in pops:
        n = byp.get(p["gr"])
        if n is None or not p.get("reg") or p["reg"].startswith("spill") or "choice" not in p:
            continue
        if p.get("cls") == 1:
            CLS_TYPES[0] = FPCLS
            fp = pressure_walk(blocks, recs, n, colour, len(FPREGS), FPREGS, cut(1), info, None, orig)
            CLS_TYPES[0] = INTCLS
            new |= fp
            cut_cls.update((t, 1) for t in fp)
        else:
            ip = pressure_walk(blocks, recs, n, colour, len(avail), avail, cut(0), info, None, orig)
            new |= ip
            cut_cls.update((t, 0) for t in ip)
        if recs[n]["col"]:
            colour[n] = recs[n]["col"]
    pts = {}
    for b in blocks:
        live = set(b["lo"])
        for w in reversed(b["items"]):
            if w[0] != "I":
                continue
            d, u = defs_uses(w)
            if w[1] in new:
                c = cut_cls.get(w[1], 0)
                for n in cut_webs(w, live, d, info, (earlier or {}).get(c, ())):   # the round's webs of the class
                    if n in recs and not recs[n]["col"] and wcls.get(n, 0) == c:
                        pts.setdefault(n, set()).add((b["bb"], w[1]))
            live = (live - d) | u
    return pts, cut_cls


def causes(d, groups=None):
    """per split round: {web ptr: first cause}.  groups (a list) gets, per round, (marks, sets): marks {web ptr:
    [(pop key, site)]}, sets {(pop key, site): ptrs}: the webs one UpdateAffectedGlobregs call marked at one site
    (nbr8 = its first InsertAdditionalSplits call's set, nbr = its second's; isp = InsertSplitPoints' set)."""
    out, prev = [], (0, -1)
    for g in d.get("gdumps", []):
        key = (g["npass"], g["after_pop"])
        cz, sets, marks = {}, defaultdict(set), defaultdict(list)
        for x in d["decisions"]:
            k = (x["npass"], x.get("after_pop", 0))
            if prev < k <= key:
                if x["t"] == "mark":
                    cz.setdefault(x["gr"], x["site"])
                    marks[x["gr"]].append((k, x["site"]))
                    sets[(k, x["site"])].add(x["gr"])
                elif x["t"] in ("force1", "forceair"):
                    cz.setdefault(x["gr"], x["t"])
        out.append(cz)
        if groups is not None:
            groups.append((marks, sets))
        prev = key
    return out


def predict(d):
    """per traced split round of snapshot d: (k, gdump, blocks, recs, traced points, {web: (cause, model points or
    None when the cause is not modelled)})"""
    gd = d.get("gdumps", [])
    # UpdateAffectedGlobregs: _AvailPhysRegs[int] without ebp / ebx when the function cannot allocate them
    # (51067884: two flags; stood in for by "some web got that register")
    used = {p.get("reg") for p in d.get("pops", [])}
    regs_all = REGS - ({6} if "ebp" not in used and RESERVE_EBP else set()) - ({4} if "ebx" not in used and RESERVE_EBX else set())
    if EBP_K and not RESERVE_EBP:
        # _MaxPhysRegs[0] = CmdGetNumIntRegs, which counts the ebp flag; CmdSetDoubleAlignFlags and /O1's
        # InitialSplitPoints ebp frame clear it: K = 6 and no ebp in the walks (tools/dalign.py; round 15) [C]
        import dalign
        da = dalign.for_snapshot(d, d.get("_path"))
        if da is not None and not da["ebp"]:
            regs_all = regs_all - {6}
    flagged, prevkey = {}, (0, -1)
    popped = defaultdict(set)       # Color's P (14.00 [esp+0x18]): numbers ChoosePhysReg coloured, per class
    groups = []
    # _NumBlocks: counted by CreateBlockBvs at Color's entry (Color 10b0cf40 zeroes it), so the blocks of the
    # earliest dump; airlock blocks made by later split rounds do not count
    first = min(d.get("sdumps", []) + gd, key=lambda x: (x["npass"], x["after_pop"]), default=None)
    nblocks = sum(1 for l in first["lines"] if l.startswith("B ")) if first else 0
    for k, (g, cz) in enumerate(zip(gd, causes(d, groups))):
        blocks, recs = parse(g["lines"])
        key = (g["npass"], g["after_pop"])
        ppts = {}
        if ISP_PRESSURE:
            pops = [p for p in d.get("pops", []) if prevkey < (p["npass"], p["pop"]) <= key
                    and (p.get("cls") == 0 or p.get("cls") == 1 and X87_PRESSURE)]
            sd0 = [x for x in d.get("sdumps", []) if prevkey < (x["npass"], x["after_pop"]) <= key]
            orig = {w[1]: w for b in parse(min(sd0, key=lambda x: (x["npass"], x["after_pop"]))["lines"])[0]
                    for w in b["items"] if w[0] == "I"} if sd0 else None
            ppts, new = pressure_points(blocks, recs, pops, regs_all, flagged, popped, orig)
            for p in pops:
                if p.get("reg") and not p["reg"].startswith("spill") and "num" in p:
                    popped[p.get("cls", 0)].add("%x" % p["num"])
            flagged.update(new)
        prevkey = key
        sd = [x for x in d.get("sdumps", []) if (x["npass"], x["after_pop"]) <= key and x["npass"] <= g["npass"]]
        before = parse(max(sd, key=lambda x: (x["npass"], x["after_pop"]))["lines"])[0] if sd else blocks
        tp = traced_points(blocks)
        byptr = {r["ptr"]: n for n, r in recs.items()}
        multi = lambda ptrs: MULTI and len(ptrs) >= 3 and nblocks >= MULTI_BLOCKS
        cache = {}

        def set_points(ptrs, n, r):
            key = (frozenset(ptrs), frozenset(r))
            if key not in cache:
                cache[key] = additional_splits(blocks, recs, {byptr[p] for p in ptrs if p in byptr}, r, nblocks,
                                              ppts if ISP_PRESSURE and NBR_OWN else None)
            return cache[key].get(n, set())
        out = {}
        for ptr, cause in cz.items():
            n = byptr.get(ptr)
            if n is None:
                continue
            if cause == "force1":
                mine = force_single(blocks, recs[n], n)
            elif cause == "forceair":
                mine = force_noair(before, blocks, recs[n], n)
            elif cause == "isp" and MODEL_ISP and ISP_WALK:   # the old model: every isp web walked as well
                AFTER_CALL[0] = os.environ.get("SPLIT_AFTER_CALL") == "1"     # worse: 463 vs 536 points
                mine = additional_splits_one(blocks, recs, n, regs_all,
                                             ppts.get(n, set()) if ISP_PRESSURE and ISP_OWN else ())
                AFTER_CALL[0] = False
                if ISP_PRESSURE:
                    mine |= ppts.get(n, set())
            elif cause in ("isp", "nbr", "nbr8"):
                # UpdateAffectedGlobregs 51067850: InsertAdditionalSplits runs on the byte set (nbr8) and then on
                # the no-register set minus the byte set (nbr), never on InsertSplitPoints' set (isp), whose
                # webs get the pressure points only, plus a walk when they also lost their last register
                mine = ppts.get(n, set()) if ISP_PRESSURE and cause == "isp" else set()
                for kk, site in groups[k][0][ptr]:
                    if site in ("nbr", "nbr8"):
                        mine |= set_points(groups[k][1][(kk, site)], n,
                                           regs_all if site == "nbr" else {1, 2, 3, 4} & regs_all)
            else:
                mine = None
            out[n] = (cause, mine)
        yield k, g, blocks, recs, tp, out


def with_points(lines, keep, model):
    """a gdump's lines with the split points replaced: the S lines keep only the webs in `keep` (unmodelled
    causes, webs no cause names), and model points {(bb, place): webs} are added as S lines at their place"""
    out, bb, prev = [], None, "top"
    pending = defaultdict(set)
    for (b, pl), ws in model.items():
        pending[(b, pl)] |= ws

    def flush(place):
        ws = pending.pop((bb, place), None)
        if ws:
            out.append("S %x 0 %s" % (0xf0000000 + len(out), ",".join(sorted(ws, key=lambda x: int(x, 16)))))
    for l in lines:
        w = l.split()
        if w and w[0] == "B":
            if bb is not None:
                flush(prev)
            bb, prev = w[2], "top"
            out.append(l)
            continue
        if w and w[0] in ("I", "P"):
            flush(prev)
            prev = w[1]
        if w and w[0] == "S":
            ws = [x for x in (w[3].split(",") if len(w) > 3 else []) if x in keep]
            if ws:
                out.append(" ".join(w[:3] + [",".join(ws)]))
            continue
        out.append(l)
    if bb is not None:
        flush(prev)
    return out


def export(path, dst):
    """SNAP with every gdump's split points of modelled webs replaced by the model's (for `rasim pieces`)"""
    d = json.load(open(path))
    d["_path"] = path
    for k, g, blocks, recs, tp, out in predict(d):
        model = defaultdict(set)
        drop = set()
        for n, (cause, mine) in out.items():
            if mine is None:
                continue
            drop.add(n)
            for pt in mine:
                model[pt].add(n)
        keep = set(recs) - drop
        g["lines"] = with_points(g["lines"], keep, model)
    json.dump(d, open(dst, "w"))


def main(argv):
    verbose = "-v" in argv
    if "--export" in argv:                     # splitsim.py --export SNAP.json OUT.json
        i = argv.index("--export")
        export(argv[i + 1], argv[i + 2])
        return
    tot = Counter()
    for path in [a for a in argv if not a.startswith("-")]:
        d = json.load(open(path))
        d["_path"] = path
        for k, g, blocks, recs, tp, out in predict(d):
            for n, (cause, mine) in out.items():
                if mine is None:
                    tot[cause + " (not modelled)"] += len(tp.get(n, ()))
                    continue
                want = tp.get(n, set())
                tot[cause + " webs"] += 1
                tot[cause + " webs exact"] += mine == want
                tot[cause + " points"] += len(want)
                tot[cause + " points right"] += len(mine & want)
                tot[cause + " extra"] += len(mine - want)
                if verbose and mine != want:
                    print("%s r%d %s g%s: want %s model %s" % (d["func"], k, cause, n, sorted(want), sorted(mine)))
    for k in sorted(tot):
        print("%-28s %d" % (k, tot[k]))


if __name__ == "__main__":
    main(sys.argv[1:])
