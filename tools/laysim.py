#!/usr/bin/env python3
"""laysim.py: block order of c2's phase-2 reorder (FgDFOReorderLoopRecog), predicted from the IL at its entry.

Input: `c2trace.py il SRC --func F --at @FgDFOReorderLoopRecog@4,@SymGarbageCollection@4,...` output (one file per
function; work/c2model/layexport.sh). The first section is the IL at the reorder's entry, the next
@SymGarbageCollection section the IL after it. Blocks are rebuilt between the two, so the order is compared on the
instruction tuples present in both: each block of the entry IL is placed by the first of its tuples that survives,
and the predicted block order must be that order ("tuple order exact" asks every surviving tuple to keep its place,
which other passes between the two dumps break).

Model (layout.md 2): FgAddAllArcs walks the blocks in lexical order and prepends each arc to its source's successor
list, so a block's successors are in reverse lexical order of the targets; the order is the reverse postorder of a DFS
from the entry over those lists. Then LgRemoveBreakBlocks (layout.md 4): innermost loop first, the blocks inside a
natural loop's span that are not in the loop move to just after its last block. Rotation (layout.md 5) copies the head,
so it does not change the order of the blocks that exist at the entry.

    python3 tools/laysim.py work/c2model/lay100/*.txt [-v]
    python3 tools/laysim.py --motion work/c2model/layall40/*.txt [-v]    # FgCodeMotion's block mover (il_fg.md 8)
"""
import re
import sys
from collections import Counter

import os
THREAD = os.environ.get("LAY_THREAD", "0") == "1"      # jump threading before the DFS: worse (all 131, fall 121, branch 140 of 150)
THREAD_MODE = os.environ.get("LAY_THREAD_MODE", "fall")
SWITCH_MAX = int(os.environ.get("LAY_SWITCH_MAX", "3"))
SWITCH_GUARD = os.environ.get("LAY_SWITCH_GUARD", "1") == "1"   # 0: the case-count cut (SWITCH_MAX)
SWITCH_ORDER = os.environ.get("LAY_SWITCH", "1") == "1"
BREAKS = os.environ.get("LAY_BREAKS", "1") == "1"
COND = {"OPBRANCH"}
UNCOND = {"OPGOTO"}
NOFALL = {"OPGOTO", "OPRET", "OPRETURN", "OPSWITCH", "OPEXIT", "OPTHROW", "OPNORETCALL"}
TARGET_RE = re.compile(r"\bs0=L([0-9a-f]+)")
CASE_RE = re.compile(r"^C [0-9a-f]+ \S+ \S+ L([0-9a-f]+)")
DEFAULT_RE = re.compile(r"default=L([0-9a-f]+)")


def sections(text):
    out, cur = [], None
    for l in text.splitlines():
        if l.startswith("== "):
            cur = (l.split()[1], [])
            out.append(cur)
        elif cur is not None:
            cur[1].append(l.strip())
    return out


def blocks_of(lines):
    """[{id, labels, instrs: [(tup, op, line)], targets, fall}] in lexical order"""
    bl = []
    for l in lines:
        w = l.split()
        if not w:
            continue
        if w[0] == "B":
            bl.append(dict(id=w[1], labels=[], instrs=[], targets=[], last=None))
        elif not bl:
            continue
        elif w[0] == "L":
            bl[-1]["labels"].append(w[1])
        elif w[0] == "I":
            bl[-1]["instrs"].append((w[1], w[2], l))
            bl[-1]["last"] = (w[2], l)
            m = TARGET_RE.search(l)
            if w[2] in COND | UNCOND and m:
                bl[-1]["targets"].append(m.group(1))
            m = DEFAULT_RE.search(l)
            if w[2] == "OPSWITCH" and m:
                bl[-1]["targets"].append(m.group(1))
        elif w[0] == "C":
            m = CASE_RE.match(l)
            if m:
                bl[-1]["targets"].append(m.group(1))
    return [b for b in bl if b["id"] != "0"]


def switch_unguarded(bl, i):
    """a switch with no range check in front (no block of its own after a branch to its default): a small switch that
    is later lowered to compares, not a jump table"""
    b = bl[i]
    m = re.search(r"default=L(\w+)", b["last"][1])
    prev = bl[i - 1] if i else None
    guarded = bool(m and prev and prev["last"] and prev["last"][0] == "OPBRANCH" and m.group(1) in prev["targets"]
                   and not b["instrs"][:-1])
    return not guarded


def succs(bl):
    """successor lists as FgAddAllArcs leaves them: arcs added walking the targets in lexical order, each prepended"""
    lab = {}
    for i, b in enumerate(bl):
        for x in b["labels"]:
            lab[x] = i
    into = {i: [] for i in range(len(bl))}            # target -> sources, in the order the walk adds them
    for i, b in enumerate(bl):
        last = b["last"][0] if b["last"] else None
        fall = last not in NOFALL and i + 1 < len(bl)
        for t in b["targets"]:
            if t in lab:
                into[lab[t]].append(i)
        if fall:
            into[i + 1].append(i)
    if THREAD:                                        # FgThreadDFO: an arc into a block that is only a goto goes to
        def thr(j, seen=()):                          # the goto's target
            b = bl[j]
            if len(b["instrs"]) == 1 and b["last"][0] in UNCOND and b["targets"] and b["targets"][0] in lab \
                    and j not in seen:
                return thr(lab[b["targets"][0]], seen + (j,))
            return j
        into2 = {i: [] for i in range(len(bl))}
        for j in range(len(bl)):
            for i in into[j]:
                ft = j == i + 1 and not (bl[i]["targets"] and bl[i]["targets"][-1] in bl[j]["labels"])
                use = THREAD_MODE == "all" or (THREAD_MODE == "fall") == ft
                into2[thr(j) if use else j].append(i)
        into = into2
    sl = {i: [] for i in range(len(bl))}
    for j in range(len(bl)):                          # lexical order of the targets
        for i in into[j]:
            if j not in sl[i]:
                sl[i].insert(0, j)
    if SWITCH_ORDER:                                  # a switch: its cases in table order, then the default
        for i, b in enumerate(bl):
            if b["last"] and b["last"][0] == "OPSWITCH" and (switch_unguarded(bl, i) if SWITCH_GUARD else
                                                            len(b["targets"]) - 1 <= SWITCH_MAX):
                tg = b["targets"][1:] + b["targets"][:1]
                sl[i] = list(dict.fromkeys(lab[t] for t in tg if t in lab))
    return sl


def rpo(bl, sl):
    seen, post = set(), []

    def dfs(i):
        stack = [(i, iter(sl[i]))]
        seen.add(i)
        while stack:
            n, it = stack[-1]
            for s in it:
                if s not in seen:
                    seen.add(s)
                    stack.append((s, iter(sl[s])))
                    break
            else:
                post.append(n)
                stack.pop()

    dfs(0)
    order = post[::-1]
    order += [i for i in range(len(bl)) if i not in seen]   # unreachable: left where they were (not checked)
    return order


def loops(sl, order):
    """natural loops: {header: body set}, a back edge n -> h where h dominates n"""
    n = len(sl)
    preds = {i: [] for i in range(n)}
    for i in sl:
        for j in sl[i]:
            preds[j].append(i)
    seen, work = {0}, [0]                              # dominators over the blocks the entry reaches: an
    while work:                                       # unreachable predecessor must not empty a dominator set
        for j in sl[work.pop()]:
            if j not in seen:
                seen.add(j)
                work.append(j)
    reach = [i for i in order if i in seen]
    dom = {i: set(reach) for i in reach}
    dom[0] = {0}
    changed = True
    while changed:
        changed = False
        for i in reach[1:]:
            ps = [dom[p] for p in preds[i] if p in dom]
            new = (set.intersection(*ps) if ps else set()) | {i}
            if new != dom[i]:
                dom[i], changed = new, True
    out = {}
    for i in reach:
        for h in sl[i]:
            if h in dom.get(i, ()):
                body, work = {h, i}, [i] if i != h else []
                while work:
                    x = work.pop()
                    for p in preds[x]:
                        if p not in body and p in dom:
                            body.add(p)
                            work.append(p)
                out.setdefault(h, set()).update(body)
    return out


def remove_break_blocks(order, lp):
    """LgRemoveBreakBlocks (layout.md 4): innermost loop first, blocks inside a loop's span that are not in the loop
    move, in order, to just after the loop's last block"""
    order = list(order)
    for h, body in sorted(lp.items(), key=lambda kv: len(kv[1])):
        idx = [order.index(x) for x in body]
        first, last = min(idx), max(idx)
        out = [x for x in order[first:last + 1] if x not in body]
        if not out:
            continue
        span = [x for x in order[first:last + 1] if x in body]
        order = order[:first] + span + out + order[last + 1:]
    return order


def rpo_reached(sl):
    seen, st = set(), [0]
    while st:
        x = st.pop()
        if x not in seen:
            seen.add(x)
            st += sl[x]
    return seen


def tuple_order(bl, order):
    return [t for i in order for t, _, _ in bl[i]["instrs"]]


def score(path, verbose=False):
    """(block order exact, lexical order already right, tuple order exact, #blocks): blocks are placed by the first
    of their tuples that survives to the next dump"""
    secs = sections(open(path, errors="replace").read())
    pre = next((s for s in secs if s[0].startswith("@FgDFOReorderLoopRecog")), None)
    post = next((s for s in secs if s[0].startswith("@SymGarbageCollection")), None)
    if not pre or not post:
        return None
    bl = blocks_of(pre[1])
    after = [t for b in blocks_of(post[1]) for t, _, _ in b["instrs"]]
    pos = {t: k for k, t in enumerate(after)}
    key = {i: min(pos[t] for t, _, _ in b["instrs"] if t in pos)
           for i, b in enumerate(bl) if any(t in pos for t, _, _ in b["instrs"])}
    sl = succs(bl)
    order = rpo(bl, sl)
    live = set(rpo_reached(sl))
    key = {i: k for i, k in key.items() if i in live}   # FgThreadDFOAndFreeDeadCode frees the rest; their tuple
    want = sorted(key, key=key.get)                     # addresses come back as new tuples elsewhere
    if BREAKS:
        order = remove_break_blocks(order, loops(sl, order))
    pred = [i for i in order if i in key]
    ok = pred == want
    same = sorted(key) == want
    tp = [t for t in tuple_order(bl, order) if t in pos]
    tok = tp == sorted(tp, key=pos.get)
    if verbose and not ok:
        print(path, "c2", want, "model", pred)
    return ok, same, tok, len(bl)


def main(argv):
    v = "-v" in argv
    t = Counter()
    for p in [a for a in argv if not a.startswith("-")]:
        r = score(p, v)
        if r is None:
            t["no dump"] += 1
            continue
        ok, same, tok, n = r
        t["functions"] += 1
        t["order exact"] += ok
        t["tuple order exact"] += tok
        t["lexical order already right"] += same
        t["exact where it moves"] += ok and not same
        t["moves"] += not same
    for k in ("functions", "order exact", "lexical order already right", "moves", "exact where it moves",
              "tuple order exact", "no dump"):
        print("%-28s %d" % (k, t[k]))


if __name__ == "__main__" and "--motion" not in sys.argv and "--tails" not in sys.argv:
    main(sys.argv[1:])


# ---- FgCodeMotion (il_fg.md 8): from the IL at its entry to the label order at the next FgCoalesceLabels ----

NOFALL_X86 = {"jmp", "ret", "_eret", "_ret", "OPEXIT", "OPRET", "_jmp", "int3"}


def stream(lines):
    """[(kind, id, op, target)] of the tuple list: L lines and I lines"""
    out = []
    for l in lines:
        w = l.split()
        if not w:
            continue
        if w[0] == "L":
            out.append(("L", w[1], None, None))
        elif w[0] == "I":
            m = TARGET_RE.search(l)
            out.append(("I", w[1], w[2], m.group(1) if m else None))
    return out


def falls(x):
    return not (x[0] == "I" and (x[2] in NOFALL_X86 or (x[2] == "jmp" and x[3] is None)))


def can_move(s, lab, jmp_idx):
    """FgCanMoveCode: L is entered only by jumps, is not the jump itself, and the code from L reaches an
    instruction that does not fall through before the jump -> (start, end) inclusive, else None"""
    try:
        k = next(i for i, x in enumerate(s) if x[0] == "L" and x[1] == lab)
    except StopIteration:
        return None
    p = k - 1
    while p >= 0 and s[p][0] == "L":
        p -= 1
    if p < 0 or falls(s[p]):
        return None
    for e in range(k, len(s)):
        if e == jmp_idx:
            return None
        if s[e][0] == "I" and not falls(s[e]):
            if k <= jmp_idx <= e:
                return None
            return k, e
    return None


def code_motion(s):
    s = list(s)
    i = 0
    while i < len(s):                                  # pass 1: block moving
        x = s[i]
        if x[0] == "I" and x[2] == "jmp" and x[3]:
            r = can_move(s, x[3], i)
            prev = s[i - 1] if i else None
            if r is None and prev and prev[0] == "I" and prev[2] == "_jcc" and prev[3]:
                r2 = can_move(s, prev[3], i)
                if r2 is not None:                     # FgInvertAndSwapBranches: j!cc B; jmp A, A pulled in
                    s[i - 1] = ("I", prev[1], "_jcc", x[3])
                    r = r2
            if r is not None:
                a, b = r
                blk = s[a:b + 1]
                rest = s[:a] + s[b + 1:]
                j = rest.index(x)
                s = rest[:j] + blk + rest[j + 1:]
                i = 0 if MOTION_RESTART else j + len(blk)
                continue
        i += 1
    return s


MOTION_RESTART = os.environ.get("LAY_MOTION_RESTART", "0") == "1"


def score_motion(path):
    secs = sections(open(path, errors="replace").read())
    k = next((n for n, s in enumerate(secs) if s[0].startswith("@FgCodeMotion")), None)
    if k is None or k + 1 >= len(secs):
        return None
    pre, post = secs[k][1], secs[k + 1][1]
    before = [x[1] for x in stream(pre) if x[0] == "L"]
    after = [l.split()[1] for l in post if l.startswith("L ")]
    pred = [x[1] for x in code_motion(stream(pre)) if x[0] == "L"]
    cm = set(after) & set(pred)
    f = lambda o: [y for y in o if y in cm]
    return f(pred) == f(after), f(before) == f(after)


TAIL_LIMIT = int(os.environ.get("LAY_TAIL_LIMIT", "20"))      # FgCodeMotion pass 2: csize limit at /O2 (2 at /O1)
TAIL_NO_JCC = os.environ.get("LAY_TAIL_JCC", "0") != "1"   # a region ending in a conditional branch is not copied
TAIL_END = {"_eret", "jmp", "_jcc", "OPSWITCH", "switch", "OPEXIT", "_ret", "ret"}


def x86_size(op, l):
    """rough x86 length of one IL instruction (csize stand-in): enough to decide the 20-byte copy limit"""
    body = l.split('|', 1)[-1] if '|' in l else ''
    imms = [int(x) for x in re.findall(r'(?<![\w\[+])(-?\d+):\d', body)]
    big = any(not -128 <= v < 128 for v in imms)
    mem = '[' in body
    disp = re.findall(r'\+(-?\d+)\]', body)
    bigdisp = any(not -128 <= int(d) < 128 for d in disp)
    if re.search(r'\[0\]:', body):
        return 7                                         # fs:[0] (EH frame link)
    slot = re.search(r'(?<![\w=])(s\d+|_v_l\d+|_x\d+|__\$ArrayPad)(~[^:]*)?:', body)
    if slot and op in ('mov', 'add', 'sub', 'cmp', 'lea', 'and', 'or', 'xor', 'test'):
        return 4 + (1 if imms else 0)                    # [esp+disp8]: modrm + sib + disp8
    if op in ('_epop', '_epush', 'push', 'pop', 'inc', 'dec', 'leave', 'cdq'):
        return 1 + (4 if mem else 0)
    if op == '_eret': return 1 if re.search(r'<- 0:', body) else 3
    if op == 'call':                                    # call rel32; call reg (the target in a register); call [m]
        tgt = body.split('<-', 1)[-1].split()[0] if '<-' in body else ''
        return 2 if re.match(r'e[a-d]x=|e[sd]i=|ebp=', tgt) else 3 + (1 if bigdisp else 0) * 3 if tgt.startswith('[') else 5
    if op in ('jmp', '_jcc'): return 2
    if op in ('add', 'sub', 'and', 'or', 'cmp', 'xor', 'test', 'mov', 'lea', 'shl', 'shr', 'sar'):
        nz = [int(d) for d in disp if int(d) != 0]                    # [r+0]: no displacement byte
        n = 2 + (1 if re.search(r'\[esp', body) else 0) + ((4 if bigdisp else 1) if nz else 0)
        if imms and not mem and op in ('mov',):
            return 2 if re.match(r'\s*[a-d]l=', body) else 5          # mov r8, imm8: 2 bytes
        if imms: n += 4 if big else 1
        return n
    return 3

def tail_copy(s, lines):
    """FgCodeMotion pass 2 (il_fg.md 8): for each jmp L not to the next instruction, the code from L to the first
    return / branch / switch / exit is moved over the jump when an unconditional jump precedes it and it has no inner
    label, else copied when its size is at most TAIL_LIMIT; a copy is scanned in turn (its own jmp copies the next
    region, e.g. the epilogue)"""
    s = list(s); i = 0; n_new = 0
    while i < len(s):
        x = s[i]
        if not (x[0] == 'I' and x[2] == 'jmp' and x[3]):
            i += 1; continue
        j = i + 1
        while j < len(s) and s[j][0] == 'L' and s[j][1] != x[3]: j += 1
        if j < len(s) and s[j][0] == 'L' and s[j][1] == x[3]:
            i += 1; continue                         # a jump to the next instruction
        k0 = next((n for n, y in enumerate(s) if y[0] == 'L' and y[1] == x[3]), None)
        if k0 is None: i += 1; continue
        e = next((n for n in range(k0, len(s)) if s[n][0] == 'I' and s[n][2] in TAIL_END), None)
        if e is None or k0 <= i <= e or (TAIL_NO_JCC and s[e][2] == "_jcc"): i += 1; continue
        p = k0 - 1
        while p >= 0 and s[p][0] == 'L': p -= 1
        inner = any(y[0] == 'L' for y in s[k0 + 1:e + 1])
        reg = s[k0 + 1:e + 1]
        if p >= 0 and not falls(s[p]) and not inner:
            rest = s[:k0 + 1] + s[e + 1:]            # move: the label stays (coalesces), the code goes in place
            ii = rest.index(x)
            s = rest[:ii] + reg + rest[ii + 1:]
            i = ii; continue
        cs = sum(x86_size(y[2], lines.get(y[1], '')) for y in reg if y[0] == 'I')
        if cs <= TAIL_LIMIT:
            cp = []
            for y in reg:
                n_new += 1
                if y[0] == 'I': lines['c%d' % n_new] = lines.get(y[1], '')
                cp.append((y[0], 'c%d' % n_new, y[2], y[3]))
            s = s[:i] + cp + s[i + 1:]
            continue                                 # the copy is scanned too (its own trailing jmp)
        i += 1
    return s


def score_tails(path):
    """returns in the code after FgCodeMotion: predicted from its entry (pass 1, then pass 2)"""
    secs = sections(open(path, errors="replace").read())
    k = next((n for n, s in enumerate(secs) if s[0].startswith("@FgCodeMotion")), None)
    if k is None or k + 1 >= len(secs):
        return None
    pre, post = secs[k][1], secs[k + 1][1]
    lines = {l.split()[1]: l for l in pre if l.split() and l.split()[0] == "I"}
    s = tail_copy(code_motion(stream(pre)), lines)
    want = [l.split()[2] for l in post if l.split() and l.split()[0] == "I"]
    got = [x[2] for x in s if x[0] == "I"]
    return got.count("_eret"), want.count("_eret"), got == want


if __name__ == "__main__" and "--tails" in sys.argv:
    t = Counter()
    for p in [a for a in sys.argv[1:] if not a.startswith("-")]:
        r = score_tails(p)
        if r is None:
            continue
        got, want, seq = r
        t["functions"] += 1
        t["opcode sequence exact"] += seq
        t["return count exact"] += got == want
        t["returns (c2)"] += want
        t["returns (model)"] += got
        if "-v" in sys.argv and not seq:
            print(p, "returns: c2", want, "model", got)
    for k in t:
        print("%-24s %d" % (k, t[k]))
    sys.exit(0)


if __name__ == "__main__" and "--motion" in sys.argv:
    t = Counter()
    for p in [a for a in sys.argv[1:] if not a.startswith("-")]:
        r = score_motion(p)
        if r is None:
            continue
        ok, same = r
        t["functions"] += 1
        t["exact"] += ok
        t["unchanged by the pass"] += same
        t["moved, exact"] += ok and not same
        t["moved"] += not same
        if "-v" in sys.argv and not ok:
            print("miss", p)
    print(dict(t))
