#!/usr/bin/env python3
"""Proof of the scheduler's pick: cl 15.00's list scheduler (machine code) does what c2sched.py's class P6 does.

usage: schedpick.py [WRONG]     WRONG: limit | slot | est | busy | delay | tie | signed | ready | cost | store
                                (a wrong model on purpose: the run must fail)

Proved, each for every value of the fields it reads (docs/c2/sched.md "The proof"):
  walk     SchSelectInstrs passes over or takes a node of the ready list exactly as P6.pick does (the unit test, the held
           compare, the earliest cycle), so a slot takes the first node of the list that passes; the exit node ends it
  take     the node leaves the ready list, is marked issued and gets its unit; its unissued predecessors go to SchmdBreakDep
  edge     one successor edge: est, the two predecessor counts, and when the successor becomes ready
  insert   SchAddToReadyList keeps the list sorted: priority (unsigned) down, then lexical index up
  cost     after the cycle the op's cost goes to the busy counter of its unit; then every counter falls by one
  prio     SchComputeStaticPriority's formula; height: one step of its maximum
Not covered: SchmdDepIsBreakable and SchmdBreakDep (which edges break and what the graph becomes), DagBuildGraph.

Assumed: _preSched is 0 (nothing sets it in Schedule), records do not overlap, fewer than 2^15 edges at a node, loops
end (partial correctness), and x86 means what `run` says. Needs z3-solver and c2.dll of 15.00.30729.1. About 25 s.
"""
import glob, os, struct, sys, time
os.chdir(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path += glob.glob('.venv/lib/python3*/site-packages')
import capstone, pefile
from capstone.x86 import X86_OP_REG, X86_OP_IMM
from z3 import *

WRONG = sys.argv[1] if len(sys.argv) > 1 else ''
pe = pefile.PE(glob.glob('work/toolchain/c2-15.00.30729.1/VC/[Bb]in/c2.dll')[0], fast_load=True)
BASE = pe.OPTIONAL_HEADER.ImageBase
rd = lambda a, n: pe.get_data(a - BASE, n)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.detail = True
CODE = {}
for at, size in ((0x511da260, 469), (0x51236e50, 176), (0x512378c0, 120), (0x51237940, 134), (0x511da440, 135),
                 (0x511da182, 201), (0x511d9e93, 409)):
    for i in md.disasm(rd(at, size), at): CODE[i.address] = i
B = lambda v, w=32: BitVecVal(v, w)
bv = BitVecSort(32)
# globals
HEAD, TAIL, LEN, EXIT, PRESCHED, SPEED = 0x51255bc4, 0x51255bc0, 0x51255bbc, 0x51255ba4, 0x51255b94, 0x51253d10
CYCLE, NUNITS, RATE, UNITFN, LAST, OPTAB = 0x51255b98, 0x51255848, 0x51255850, 0x51255844, 0x51255b90, 0x512894c8
HWT, FPSD, MULT = 0x51247070, 0x5125580c, 0x512543a4
ISSUED, UNITS = 0x51255bac, 0x51255854                          # issueArray; units: limit (word), .., busy at +8
# DAGNODE and DAGEDGE fields (offset, bytes); an edge: next successor 0, next predecessor 8, from 8?, to 0xc
NEXT, PREV, PREDS, SUCCS, TUP = (0x10, 4), (0x14, 4), (8, 4), (0xc, 4), (0x1c, 4)
NP, NS, NC, SPRIO, PRIO, EST, HT, LEX, UNIT, FLAGS = ((0x24, 2), (0x26, 2), (0x28, 2), (0x2c, 4), (0x30, 4), (0x34, 4),
                                                       (0x38, 2), (0x3a, 2), (0x3e, 2), (0x40, 1))
E_NEXT, E_NPRED, E_SRC, E_DST, E_LAT, E_MARK = (0, 4), (4, 4), (8, 4), (0xc, 4), (0x14, 2), (0x16, 1)
T_OP, T_SRC, T_KIND, T_TYPE, T_TYPEW, L_NEXT = (4, 4), (0x28, 4), (8, 1), (0xa, 1), (0xa, 2), (0, 4)
HWTPRE = struct.unpack('<I', rd(0x51236621 + 6, 4))[0]          # the row SchmdInitialize stores when _preSched is 0
W = struct.unpack('<7h', rd(HWTPRE, 14))
INIT = struct.unpack('<8h', rd(0x510314b2 - 2, 16))             # SchmdUnitsInit: limit, x per unit
LIMIT = INIT[0]; assert set(INIT[::2]) == {LIMIT}
REGS = 'eax ebx ecx edx esi edi ebp esp'.split()
LOW = {'ax': 'eax', 'bx': 'ebx', 'cx': 'ecx', 'dx': 'edx', 'si': 'esi', 'di': 'edi', 'al': 'eax', 'bl': 'ebx', 'cl': 'ecx', 'dl': 'edx'}
FP = 0x100000                                                    # ebp of the frame that runs


class State:
    def __init__(s, pc, regs, mem, glob_, busy, issued, path=()):
        s.pc, s.r, s.m, s.g, s.busy, s.isd = pc, dict(regs), dict(mem), dict(glob_), list(busy), list(issued)
        s.path, s.fl, s.stk, s.ob, s.writes = list(path), None, {}, [], set()

    def copy(s):
        t = State(s.pc, s.r, s.m, s.g, s.busy, s.isd, s.path)
        t.fl, t.stk, t.ob, t.writes = s.fl, dict(s.stk), list(s.ob), set(s.writes); return t


def field(mem, f, p):
    if f not in mem: mem[f] = FIELDS.setdefault(f, Array('m%x_%d' % f, bv, BitVecSort(8 * f[1])))
    return Select(mem[f], p)


FIELDS = {}
name = lambda i, r: i.reg_name(r)
def address(s, i, o):
    m = o.mem; a = B(m.disp)
    if m.base: a = a + s.r[name(i, m.base)]
    if m.index: a = a + s.r[name(i, m.index)] * m.scale
    return simplify(a)


def table(s, i, o):
    """(list, [address of each entry]) when the operand is an entry of the unit table or of issueArray."""
    m, a = o.mem, address(s, i, o)
    if is_bv_value(a):
        d = a.as_long()
        if UNITS <= d < UNITS + 48: return ('limit' if (d - UNITS) % 12 == 0 else s.busy), (d - UNITS) // 12, None
        if ISSUED <= d < ISSUED + 12: return s.isd, (d - ISSUED) // 4, None
        return None
    d = m.disp & 0xffffffff
    if d in (UNITS, UNITS + 8): return ('limit' if d == UNITS else s.busy), None, [d + 12 * k for k in range(4)]
    if d == ISSUED or i.address == 0x51236ec5: return s.isd, None, [ISSUED + 4 * k for k in range(3)]


def load(s, i, o):
    w = 8 * o.size; a = address(s, i, o); t = table(s, i, o)
    if t:
        lst, k, at = t
        if lst == 'limit': return B(LIMIT, w)
        if k is not None: return lst[k]
        s.ob.append((list(s.path), Or([a == B(x) for x in at]), '%x: table index' % i.address))
        v = lst[-1]
        for x, e in list(zip(at, lst))[-2::-1]: v = If(a == B(x), e, v)
        return v
    if is_bv_value(a):
        d = a.as_long()
        if FP - 0x80 < d < FP + 0x80: return s.stk[d]
        if HWTPRE <= d < HWTPRE + 14: return B(W[(d - HWTPRE) // 2], 16)
        return s.g[d]
    return field(s.m, (o.mem.disp, o.size), simplify(a - o.mem.disp))


def store(s, i, o, v):
    a = address(s, i, o); t = table(s, i, o)
    if t:
        lst, k, at = t; assert lst != 'limit'
        if k is not None: lst[k] = v; return
        s.ob.append((list(s.path), Or([a == B(x) for x in at]), '%x: table index' % i.address))
        for j, x in enumerate(at): lst[j] = If(a == B(x), v, lst[j])
        return
    if is_bv_value(a):
        d = a.as_long()
        (s.stk if FP - 0x80 < d < FP + 0x80 else s.g)[d] = v; return
    f = (o.mem.disp, o.size); p = simplify(a - o.mem.disp); field(s.m, f, p); s.writes.add(f); s.m[f] = Store(s.m[f], p, v)


def get(s, i, o):
    if o.type == X86_OP_REG:
        n = name(i, o.reg); return s.r[n] if n in REGS else Extract(8 * o.size - 1, 0, s.r[LOW[n]])
    return B(o.imm, 8 * o.size) if o.type == X86_OP_IMM else load(s, i, o)


def put(s, i, o, v):
    if o.type != X86_OP_REG: return store(s, i, o, v)
    n = name(i, o.reg)
    if n in REGS: s.r[n] = v
    else: n = LOW[n]; s.r[n] = Concat(Extract(31, v.size(), s.r[n]), v)


JCC = {'je': lambda a, b: a == b, 'jne': lambda a, b: a != b, 'jl': lambda a, b: a < b, 'jge': lambda a, b: a >= b,
       'jle': lambda a, b: a <= b, 'jg': lambda a, b: a > b, 'ja': UGT, 'jbe': ULE, 'jb': ULT, 'jae': UGE}
SEEN = set()
def run(s, stop):
    """Every path from s to an address in `stop` (a call listed there is not made)."""
    work, ends, sol = [s], [], Solver(); sol.set('timeout', 60000); first = True
    while work:
        s = work.pop()
        while True:
            if s.pc in stop and not first: ends.append(s); break
            first = False; i = CODE[s.pc]; SEEN.add(s.pc); m, o = i.mnemonic, i.operands; s.pc += i.size
            if m == 'mov': put(s, i, o[0], get(s, i, o[1]))
            elif m == 'lea': put(s, i, o[0], address(s, i, o[1]) if name(i, o[0].reg) != 'esp' else s.r['esp'])
            elif m in ('add', 'sub', 'and', 'or', 'xor', 'shl', 'shr', 'inc', 'dec', 'neg'):
                a = get(s, i, o[0]); b = get(s, i, o[1]) if len(o) > 1 else B(1, a.size())
                if m in ('shl', 'shr') and b.size() < a.size(): b = ZeroExt(a.size() - b.size(), b) & 31
                v = {'add': a + b, 'inc': a + b, 'sub': a - b, 'dec': a - b, 'neg': -a, 'and': a & b, 'or': a | b, 'xor': a ^ b,
                     'shl': a << b, 'shr': LShR(a, b)}[m]
                put(s, i, o[0], simplify(v)); s.fl = (v, B(0, v.size())) if m != 'sub' else (a, b)
            elif m == 'cmp': s.fl = (get(s, i, o[0]), get(s, i, o[1]))
            elif m == 'test': v = get(s, i, o[0]) & get(s, i, o[1]); s.fl = (v, B(0, v.size()))
            elif m in ('sete', 'setle', 'setg'): put(s, i, o[0], If(JCC['j' + m[3:]](*s.fl), B(1, 8), B(0, 8)))
            elif m == 'movzx': v = get(s, i, o[1]); put(s, i, o[0], ZeroExt(32 - v.size(), v))
            elif m == 'movsx': v = get(s, i, o[1]); put(s, i, o[0], SignExt(32 - v.size(), v))
            elif m == 'push': v = get(s, i, o[0]); s.r['esp'] = simplify(s.r['esp'] - 4); s.stk[s.r['esp'].as_long()] = v
            elif m == 'pop': s.r[name(i, o[0].reg)] = s.stk[s.r['esp'].as_long()]; s.r['esp'] = simplify(s.r['esp'] + 4)
            elif m == 'call':
                s.r['esp'] = simplify(s.r['esp'] - 4); s.stk[s.r['esp'].as_long()] = s.pc
                s.pc = o[0].imm if o[0].type == X86_OP_IMM else s.g[o[0].mem.disp & 0xffffffff].as_long()
            elif m == 'ret':
                s.pc = s.stk[s.r['esp'].as_long()]; s.r['esp'] = simplify(s.r['esp'] + 4 + (o[0].imm if o else 0))
                if s.pc is None: ends.append(s); break
            elif m == 'jmp': s.pc = o[0].imm
            else:
                c = simplify(JCC[m](*s.fl)); t = s.copy(); t.pc = o[0].imm; t.path.append(c); s.path.append(Not(c))
                work += [q for q in (t, s) if sol.check(*q.path) != unsat]; break
    return ends


failed = [0]
def prove(path, goal, what):
    k = Solver(); k.set('timeout', 60000); k.add(*path); k.add(Not(goal)); c = k.check()
    if c != unsat: failed[0] += 1; print('  FAIL', what, c)


n, X, e, q, cyc, slot, u0 = BitVecs('n exit e q cyc slot u0', 32)
busy = BitVecs('b0 b1 b2 b3', 32); isd = BitVecs('i0 i1 i2', 32)
F = lambda f, p: field({}, f, p)
def start(pc, path=(), g=(), **regs):
    r = {x: BitVec(x + '_', 32) for x in REGS}; r['ebp'], r['esp'] = B(FP), B(FP - 0x40); r.update(regs)
    gl = {PRESCHED: B(0), SPEED: BitVec('speed', 32), NUNITS: B(4, 16), RATE: B(3, 16), UNITFN: B(0x51236e50), EXIT: X, CYCLE: cyc,
          HEAD: BitVec('head', 32), TAIL: BitVec('tail', 32), LEN: BitVec('len', 32), LAST: BitVec('last', 32), FPSD: BitVec('fpsd', 16),
          OPTAB: B(struct.unpack('<I', rd(0x51236671 + 6, 4))[0]), MULT: BitVec('mult', 32), HWT: B(HWTPRE)}
    gl.update(g); s = State(pc, r, {}, gl, busy, isd, path)
    s.stk = {FP - 4: slot, FP - 8: cyc, FP - 0xc: BitVec('saved', 32)}
    for k in range(7): s.stk[FP - 0x40 + 4 * k] = BitVec('stk%d' % k, 32)
    assert Solver().check() == sat; k = Solver(); k.add(*path); assert k.check() == sat; return s


def unchanged(s, *but):
    """Nothing else was written: the fields, the globals, the unit table, issueArray."""
    c = [s.m[f] == FIELDS[f] for f in s.writes if f not in but]
    c += [a == b for a, b in zip(s.busy, busy)] if 'busy' not in but else []
    c += [a == b for a, b in zip(s.isd, isd)] if 'issued' not in but else []
    return And(c + [BoolVal(True)])


def report(what, ends, check):
    before = failed[0]
    for s in ends:
        for path, ok, t in s.ob: prove(path, ok, what + ' ' + t)
        for goal, t in check(s): prove(s.path, goal, '%s -> %s: %s' % (what, '%x' % s.pc if s.pc else 'ret', t))
    print('%-44s %3d path(s)  %s' % (what, len(ends), 'proved' if failed[0] == before else 'NOT PROVED'))


# ---- the model (c2sched.P6) ----
top = lambda k: If(k <= 0, B(0), k)
at_unit = lambda lst, k: If(k == 0, lst[0], If(k == 1, lst[1], If(k == 2, lst[2], lst[3])))
lim = LIMIT + 1 if WRONG == 'limit' else LIMIT
def unit(x):
    """P6.unit -> (free, unit): x's own unit, or 0 when any unit will do"""
    fu = ZeroExt(16, F(UNIT, x)); used = Or([And(B(j) < slot, ZeroExt(16, F(UNIT, isd[j])) == fu) for j in range(3)])
    free = And([b < lim for b in busy]) if WRONG != 'slot' else And([b < lim for b in busy] + [Not(used)])
    return If(fu >= 4, free, And(Not(used), at_unit(busy, fu) < lim)), If(fu >= 4, B(0), fu)
def delayed(x):
    """P6.delayed (SchmdShouldDelayCmp)"""
    t = F(TUP, x); op = F(T_OP, t); src = F(T_SRC, t); j = F(E_DST, F(SUCCS, x)); jt = F(TUP, j); cc = F(T_TYPE, jt) & 0x1f
    reg = Or(F(T_KIND, src) == 1, F(T_KIND, F(L_NEXT, src)) == 1)
    codes = [1, 2, 7, 8, 9, 10][:5 if WRONG == 'delay' else 6]
    return And(F(NS, x) == 1, t != 0, Or(op == 0x2f, op == 0x33), reg, jt != 0, F(T_OP, jt) == 0xf,
               Or(op == 0x33, Or([cc == c for c in codes])), F(NP, j) != 1)
free, un = unit(n)
late = cyc + (B(0) if WRONG == 'est' else top(at_unit(busy, un)))
takes = And(n != X, free, Not(delayed(n)), ULE(F(EST, n), late))

# ---- walk: one node of the ready list ----
WALK, NOMORE, TAKE, DONE = 0x511da2b0, 0x511da319, 0x511da323, 0x511da42b
def walked(s):
    q = [(unchanged(s), 'nothing written'), (And(s.stk[FP - 4] == slot, s.stk[FP - 8] == cyc), 'slot and cycle kept')]
    if s.pc == TAKE: return q + [(takes, 'the model takes it too'), (And(s.r['edi'] == n, s.r['esi'] == un, s.r['ebx'] == top(at_unit(busy, un)),
                                                                        s.stk[FP - 0xc] == s.r['ebx']), 'node, unit, busy')]
    q += [(Not(takes), 'the model passes it too')]
    if s.pc == DONE: return q + [(n == X, 'the exit node ends the slot')]
    return q + [(And(n != X, s.r['edi'] == F(NEXT, n), (s.r['edi'] == 0) == (s.pc == NOMORE)), 'on to the next node, or the end')]
inslot = [UGE(slot, 0), ULT(slot, 3), n != 0]
report('walk: one node', run(start(WALK, inslot, edi=n), {WALK, NOMORE, TAKE, DONE}), walked)

# ---- take: off the list, issued; its unissued predecessors are broken off ----
BREAK, CALLBREAK, AFTER, NEXTP, EDGES = 0x511da390, 0x511da39d, 0x511da3a2, 0x511da3a9, 0x511da3af
s0 = start(TAKE, inslot + [ULT(un, 4), F(NEXT, n) != n, F(PREV, n) != n], edi=n, esi=un, ebx=top(at_unit(busy, un)))
s0.stk[FP - 0xc] = s0.r['ebx']; hd, tl = s0.g[HEAD], s0.g[TAIL]
def taken(s):
    nx, pv = F(NEXT, n), F(PREV, n); N1 = If(hd == n, FIELDS[NEXT], Store(FIELDS[NEXT], pv, nx)); P1 = If(tl == n, FIELDS[PREV], Store(FIELDS[PREV], nx, pv))
    g = [(And(s.g[HEAD] == If(hd == n, nx, hd), s.g[TAIL] == If(tl == n, pv, tl)), 'head and tail'),
         (And(s.m[NEXT] == Store(N1, n, B(0)), s.m[PREV] == Store(P1, n, B(0))), 'unlinked'),
         (s.m[FLAGS] == Store(FIELDS[FLAGS], n, F(FLAGS, n) | 0x10), 'marked issued'),
         (s.m[UNIT] == Store(FIELDS[UNIT], n, Extract(15, 0, un)), 'its unit'),
         (And([s.isd[j] == If(slot == j, n, isd[j]) for j in range(3)]), 'issueArray'), (unchanged(s, NEXT, PREV, FLAGS, UNIT, 'issued'), 'nothing else')]
    none = Or(F(NP, n) == 0, F(PREDS, n) == 0)
    return g + ([(And(Not(none), s.r['eax'] == F(PREDS, n)), 'predecessors to break')] if s.pc == BREAK else [(none, 'none to break')])
report('take: off the list', run(s0, {BREAK, EDGES}), taken)
gone = F(FLAGS, F(E_SRC, e)) & 0x10 != 0
report('take: one predecessor edge', run(start(BREAK, [e != 0, n != 0], eax=e, edi=n), {BREAK, CALLBREAK, EDGES}), lambda s: [(unchanged(s), 'nothing written')] + (
    [(And(Not(gone), s.stk[s.r['esp'].as_long()] == e, s.r['esi'] == F(E_NPRED, e)), 'SchmdBreakDep for an unissued one')] if s.pc == CALLBREAK else
    [(And(gone, s.r['esi'] == F(E_NPRED, e), (s.r['esi'] == 0) == (s.pc == EDGES)), 'an issued one is passed')]))
report('take: until none holds it', run(start(AFTER, [n != 0], edi=n, esi=q), {BREAK, EDGES}), lambda s: [(unchanged(s), 'nothing written'),
    (Or(F(NP, n) == 0, q == 0) if s.pc == EDGES else And(F(NP, n) != 0, q != 0, s.r['eax'] == q), 'stops at the last')])

# ---- edge: one successor edge ----
EDGE, READY, NEXTE = 0x511da3c3, 0x511da404, 0x511da409
b0 = BitVec('b', 32); d = F(E_DST, e); s0 = start(EDGE, [e != 0], esi=e, ebx=b0)
def edged(s):
    r = ZeroExt(16, F(E_LAT, e)) + b0 + cyc; np, nc = F(NP, d), F(NC, d); mk = F(E_MARK, e) & 0x1f != 0
    nc2 = If(mk, nc - 1, nc); add = np - 1 == nc2 if WRONG == 'ready' else And(np != nc, np - 1 == nc2)
    return [(s.m.get(EST, FIELDS[EST]) == If(UGT(r, F(EST, d)), Store(FIELDS[EST], d, r), FIELDS[EST]), 'est'),
            (s.m[NP] == Store(FIELDS[NP], d, np - 1), 'predecessors'), (s.m.get(NC, FIELDS[NC]) == If(mk, Store(FIELDS[NC], d, nc - 1), FIELDS[NC]), 'breakable ones'),
            (add if s.pc == READY else Not(add), 'ready exactly when only breakable ones are left'), (s.r['esi'] == e, 'edge kept'),
            (s.r['ecx'] == d if s.pc == READY else BoolVal(True), 'SchAddToReadyList of the successor'), (unchanged(s, EST, NP, NC), 'nothing else')]
report('edge: one successor', run(s0, {READY, NEXTE}), edged)
SLOT, SELECT = 0x511da40f, 0x511da2a0
def onward(first):
    def check(s): return [(unchanged(s), 'nothing written'), ((s.r['esi'] == 0) == (s.pc == SLOT), 'ends at the last edge'),
                          (s.r['esi'] == first, 'the edge'), (s.r['ebx'] == b0, 'busy kept')]
    return check
s0 = start(EDGES, [n != 0], edi=n, ebx=b0); report('edge: the first', run(s0, {EDGE, SLOT}), onward(F(SUCCS, n)))
s0 = start(NEXTE, [e != 0], esi=e); s0.stk[FP - 0xc] = b0
report('edge: the next', run(s0, {EDGE, SLOT}), lambda s: onward(F(E_NEXT, e))(s)[:3 if s.pc == SLOT else 4])
report('slot: the next one', run(start(SLOT, inslot, edi=n), {SELECT, DONE}), lambda s: [
    ((slot + 1 < 3) == (s.pc == SELECT), 'three slots'), (And(s.stk[FP - 4] == slot + 1, s.g[LAST] == n, unchanged(s)), 'slot + 1')])

# ---- insert: SchAddToReadyList ----
new, cur = n, q; ADD, LOOP = 0x511da440, 0x511da470; P, L = F, (lambda x: F(LEX, x))
def before(a, b):
    """the model's order: a stands before b"""
    gt = F(PRIO, a) > F(PRIO, b) if WRONG == 'signed' else UGT(F(PRIO, a), F(PRIO, b))
    return Or(gt, And(F(PRIO, a) == F(PRIO, b), ULE(L(a), L(b)) if WRONG == 'tie' else ULT(L(a), L(b))))
s0 = start(ADD, [new != 0], ecx=new); s0.stk[FP - 0x40] = None; hd, tl = s0.g[HEAD], s0.g[TAIL]
report('insert: entry', run(s0, {LOOP}), lambda s: [(And(s.r['eax'] == hd, hd != 0, s.r['ecx'] == new, s.r['esi'] == F(PRIO, new), unchanged(s)), 'to the first node')] if s.pc else
       [(And(hd == 0, s.g[HEAD] == new, s.g[TAIL] == new, Select(s.m[NEXT], new) == 0, Select(s.m[PREV], new) == 0, unchanged(s, NEXT, PREV)), 'an empty list')])
pv, nx = F(PREV, cur), F(NEXT, cur)
s0 = start(LOOP, [new != 0, cur != 0, new != cur, pv != new, tl != new, tl != 0, (cur == hd) == (pv == 0)], eax=cur, ecx=new, esi=F(PRIO, new))
s0.r['esp'] = B(FP - 0x44); s0.stk[FP - 0x44] = BitVec('esi_saved', 32); s0.stk[FP - 0x40] = None
def inserted(s):
    if s.pc: return [(And(Not(before(new, cur)), s.r['eax'] == nx, nx != 0, s.r['ecx'] == new, s.r['esi'] == F(PRIO, new), unchanged(s)), 'passes a node that stands before it')]
    N0, P0 = FIELDS[NEXT], FIELDS[PREV]
    here = And(before(new, cur), s.m[NEXT] == Store(If(pv == 0, N0, Store(N0, pv, new)), new, cur), s.m[PREV] == Store(Store(P0, new, pv), cur, new),
               s.g[HEAD] == If(pv == 0, new, hd), s.g[TAIL] == tl)
    last = And(Not(before(new, cur)), nx == 0, s.m[NEXT] == Store(Store(N0, tl, new), new, B(0)), s.m[PREV] == Store(P0, new, tl), s.g[HEAD] == hd, s.g[TAIL] == new)
    return [(Or(here, last), 'before the first node it precedes, or last'), (unchanged(s, NEXT, PREV), 'nothing else')]
report('insert: one node', run(s0, {LOOP}), inserted)
x, y, z = BitVecs('x y z', 32); bad = failed[0]
prove([before(x, y), before(y, z)], before(x, z), 'transitive'); prove([], Not(And(before(x, y), before(y, x))), 'antisymmetric')
prove([L(x) != L(y)], Or(before(x, y), before(y, x)), 'total')
print('%-44s              %s' % ('insert: the order is total', 'proved' if failed[0] == bad else 'NOT PROVED'))

# ---- cost: after the cycle ----
COST, COSTED, FALL, CYCLES = 0x511da182, 0x511da203, 0x511da21b, 0x511da0f0
fu = ZeroExt(16, F(UNIT, n)); t = F(TUP, n); op = F(T_OP, t); s0 = start(COST, [n != 0, t != 0, ULT(fu, 4)], ebx=n)
row = s0.g[OPTAB] + 12 * op; cst = F((0 if WRONG == 'cost' else 4, 4), row)
CODE.update({i.address: i for i in md.disasm(rd(0x511da0f0, 1), 0x511da0f0)})
report('cost: one issued node', run(s0, {COSTED}), lambda s: [(unchanged(s, 'busy'), 'nothing else')] + [
    (s.busy[k] == If(And(fu == k, op != 0, ULT(op, 0x2be)), (busy[k] if WRONG == 'busy' else If(busy[k] < 0, B(0), busy[k])) + cst, busy[k]), 'unit %d' % k) for k in range(4)])
report('cost: the cycle passes', run(start(FALL, edi=B(0)), {CYCLES}), lambda s: [(And([a == b - 1 for a, b in zip(s.busy, busy)] + [s.g[CYCLE] == cyc + 1, unchanged(s, 'busy')]), 'all counters')])

# ---- prio and height: SchComputeStaticPriority ----
sh = lambda v, k: v << k if k >= 0 else LShR(v, -k)
fl = ZeroExt(24, F(FLAGS, n)); bit = lambda k: LShR(fl, k) & 1; ty = F(T_TYPEW, F(TUP, n)) & 0xf000
st = B(0) if WRONG == 'store' else sh(bit(3), W[6])
want = sh(bit(1), W[0]) + sh(ZeroExt(16, F(HT, n)), W[1]) + sh(ZeroExt(16, F(NS, n)), W[2]) + sh(bit(0), W[3]) + sh(bit(2), W[5]) + If(And(F(TUP, n) != 0, ty == 0x5000), st, B(0))
report('prio: the formula', run(start(0x511d9f46, [n != 0], esi=n), {0x511da01c}), lambda s: [
    (And(s.m[PRIO] == Store(FIELDS[PRIO], n, want), s.m[SPRIO] == Store(FIELDS[SPRIO], n, want)), 'both copies'), (unchanged(s, PRIO, SPRIO), 'nothing else')])
best = BitVec('best', 32); v = ZeroExt(16, F(HT, F(E_DST, e))) + ZeroExt(16, F(E_LAT, e))
report('height: one successor', run(start(0x511d9ea1, [e != 0], eax=e, edx=best), {0x511d9ea1, 0x511d9eba}), lambda s: [
    (And(s.r['edx'] == If(best < v, v, best), unchanged(s)), 'max of height + latency'), (And(s.r['eax'] == F(E_NEXT, e), (s.r['eax'] == 0) == (s.pc == 0x511d9eba)), 'on to the next')])
report('height: stored', run(start(0x511d9eba, [n != 0], esi=n, edx=best), {0x511d9ec2}), lambda s: [
    (And(s.m[HT] == Store(FIELDS[HT], n, Extract(15, 0, best + 1)), unchanged(s, HT)), 'height = max + 1')])
miss = [a for at, size in ((0x511da2b0, 0x17b), (0x51236e50, 173), (0x512378c0, 120), (0x51237940, 134), (0x511da440, 135)) for a in range(at, at + size)
        if a in CODE and a not in SEEN and CODE[a].mnemonic not in ('nop', 'int3', 'lea')]
# the _preSched halves of the two test functions, SchSelectInstrs' epilogue, a jump nothing leads to and the two calls the cuts stop at
known = {0x511da3b8} | set(range(0x51236e67, 0x51236e8f)) | set(range(0x5123794a, 0x512379bb)) | set(range(0x512379bf, 0x512379c6)) | set(range(NOMORE, TAKE)) | {CALLBREAK, READY}
miss = [a for a in sorted(miss) if a not in known]
print('instructions no path reached (but _preSched code): ' + ('; '.join('%x %s %s' % (a, CODE[a].mnemonic, CODE[a].op_str) for a in miss) or 'none'))
print('SchSelectInstrs%s: %s, %.1f s' % (' (wrong model: %s)' % WRONG if WRONG else '', '%d failure(s)' % failed[0] if failed[0] else 'proved', time.process_time()))
sys.exit(bool(failed[0]))
