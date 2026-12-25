"""Lockstep proof: VS2008's ChoosePhysReg (machine code) against rasim's `choose` (predict.rs), as two state machines."""
import sys, glob, struct, time
sys.path += glob.glob('.venv/lib/python3*/site-packages')
import capstone, pefile
from z3 import *
MUT = sys.argv[1] if len(sys.argv) > 1 else 'i32'
B = lambda n, w=32: BitVecVal(n, w)
pe = pefile.PE(glob.glob('work/toolchain/c2-15.00.30729.1/VC/[Bb]in/c2.dll')[0], fast_load=True)
BASE = pe.OPTIONAL_HEADER.ImageBase
rd = lambda a, n: pe.get_data(a - BASE, n)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.detail = True
CODE = {}
for a, n in ((0x51066f30, 0x6fe), (0x51057560, 0xa4), (0x510565b0, 0xc0)):
    for i in md.disasm(rd(a, n), a): CODE[i.address] = i
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM
COST, NODE, LO, HI = 0x5125b840, 0x51253c10, 0x51253c18, 0x51253c1c
SETM, CLRM, HASH, ORDP = 0x51049fa8, 0x5104a1a8, 0x5125b9c0, 0x5103a4fc
ORDER_AT = struct.unpack('<I', rd(ORDP, 4))[0]
ORDER = struct.unpack('<8I', rd(ORDER_AT, 32))
bv32 = BitVecSort(32)
F = {}
def fld(off, p):                       # read-only heap field at offset off
    return F.setdefault(off, Function('f%x' % off, bv32, bv32))(p)
Hash, G = Function('hash', bv32, bv32), Function('web', bv32, bv32)
ChainOK, PrefOK = Function('chainok', bv32, bv32, BoolSort()), Function('prefok', bv32, BoolSort())
NodeOK = Function('nodeok', bv32, BoolSort())
def ctz(x):
    n = x.size(); r = B(n)
    for i in reversed(range(n)): r = If(Extract(i, i, x) == 1, B(i), r)
    return r
def ones(x): return Sum([ZeroExt(31, Extract(i, i, x)) for i in range(x.size())])
CNT = Function('cnt', BitVecSort(64), bv32)      # what the code's popcount returns; tied to ones() by the lemma
bits = lambda n: Concat(fld(8, n), fld(4, n))
# ---- what is assumed about c2's data (each unfolding is one definition step) ----
def chain_def(n, r): return ChainOK(n, r) == And(n != 0, If(fld(0x1c, n) == r, n == G(r), ChainOK(fld(0x30, n), r)))
def pref_def(p): return PrefOK(p) == Or(p == 0, And(fld(4, p) != 0, ULT(fld(0x1c, fld(4, p)), 93), PrefOK(fld(0, p))))
def node_def(n): return NodeOK(n) == Or(n == 0, And(fld(0, n) & 63 == 0, fld(0, n) != 0xffffffc0, bits(n) != 0, NodeOK(fld(0xc, n))))
def web_ok(w):
    h = fld(0, fld(0x20, w))
    return And(w != 0, fld(0x20, w) != 0, Or(h == 0, And(fld(0, h) == 0, bits(h) != 0, fld(0xc, h) == 0)), PrefOK(fld(0x38, w)))
def avail(w):
    h = fld(0, fld(0x20, w)); return If(h == 0, B(0, 64), bits(h))
def cnt_def(x): return And((CNT(x) == 1) == And(x != 0, x & (x - 1) == 0), ULE(CNT(x), 64), (CNT(x) == 0) == (x == 0))

class Bad(Exception): pass
class St:
    def __init__(s): s.r, s.stk, s.cost, s.it, s.fl, s.pc, s.pv, s.sh, s.out, s.ob = {}, {}, None, None, None, 0, [], [], None, []
    def copy(s):
        t = St(); t.r, t.stk, t.cost, t.it, t.fl, t.pc = dict(s.r), dict(s.stk), s.cost, list(s.it), s.fl, s.pc
        t.pv, t.sh, t.out, t.ob = list(s.pv), list(s.sh), s.out, list(s.ob); return t
fresh = [0]
def new(n, w=32): fresh[0] += 1; return BitVec('%s!%d' % (n, fresh[0]), w)
R = lambda i, x: i.reg_name(x)
def place(s, i, o):
    m = o.mem; b, x = R(i, m.base) if m.base else None, R(i, m.index) if m.index else None; d = m.disp & 0xffffffff
    assert o.size == 4, i
    if b == 'ebp' and not x: return 'stk', m.disp
    if x is None and b is None: return 'glob', d
    ix = s.r[x] if x else None
    if b is None: return {(COST, 4): 'cost', (HASH, 4): 'hash', (ORDP, 4): 'ordp', (SETM, 8): 'setlo', (SETM + 4, 8): 'sethi',
                          (CLRM, 8): 'clrlo', (CLRM + 4, 8): 'clrhi'}[d, m.scale], ix
    if x: return 'order', simplify(s.r[b] + ix * m.scale + m.disp)
    v = simplify(s.r[b])
    if is_bv_value(v): return 'order', simplify(v + m.disp)
    return 'heap', (v, m.disp)
def load(s, i, o):
    k, a = place(s, i, o); ob = lambda c, t: s.ob.append((list(s.pv), c, '%x: %s' % (i.address, t)))
    if k == 'stk': return s.stk[a]
    if k == 'glob': return s.it[(NODE, LO, HI).index(a)]
    if k == 'cost': ob(ULT(a, 93), 'cost index in range'); return s.cost[a]
    if k == 'hash': ob(ULT(a, 1024), 'hash index'); return Hash(a)
    if k == 'ordp': ob(a == 0, 'class 0'); return B(ORDER_AT)
    if k == 'order':
        v = a.as_long(); assert ORDER_AT <= v < ORDER_AT + 32 and v % 4 == 0; return B(ORDER[(v - ORDER_AT) // 4])
    if k in ('setlo', 'sethi', 'clrlo', 'clrhi'):
        ob(ULT(a, 64), 'mask index'); one = B(1, 64) << ZeroExt(32, a); one = ~one if k[0] == 'c' else one
        return Extract(31, 0, one) if k.endswith('lo') else Extract(63, 32, one)
    ob(a[0] != 0, 'no null read'); return fld(a[1], a[0])
def get(s, i, o): return s.r[R(i, o.reg)] if o.type == X86_OP_REG else B(o.imm) if o.type == X86_OP_IMM else load(s, i, o)
def put(s, i, o, v):
    if o.type == X86_OP_REG: s.r[R(i, o.reg)] = v; return
    k, a = place(s, i, o)
    if k == 'stk': s.stk[a] = v
    elif k == 'glob': s.it[(NODE, LO, HI).index(a)] = v
    elif k == 'cost': s.ob.append((list(s.pv), ULT(a, 93), '%x: cost index in range' % i.address)); s.cost = Store(s.cost, a, v)
    elif k == 'heap' and i.address == 0x510671e6: s.out = (a, v)
    else: raise Bad('write outside the model at %x' % i.address)
seen_ins = set()
def cond(s, m):
    k, a, b = s.fl; z = a == b if k == 'cmp' else a == 0
    if m == 'je': return z
    if m == 'jne': return Not(z)
    return {'jae': UGE, 'jle': lambda x, y: x <= y, 'jge': lambda x, y: x >= y}[m](a, b) if k == 'cmp' else Bad
def run(s, stop):
    """All paths from s to an address in `stop`."""
    work, ends = [s], []; sol = Solver(); sol.set('timeout', 60000); first = True     # first: `s` itself may start at a cut
    while work:
        s = work.pop()
        while True:
            if s.pc in stop and not first: ends.append(s); break
            first = False; i = CODE[s.pc]; seen_ins.add(s.pc); m, o = i.mnemonic, i.operands; s.pc += i.size
            if m == 'mov': put(s, i, o[0], get(s, i, o[1]))
            elif m == 'lea' and R(i, o[0].reg) == 'esp': pass                        # padding: lea esp, [esp]
            elif m == 'lea':
                q = o[1].mem; v = B(q.disp)
                if q.base: v = v + s.r[R(i, q.base)]
                if q.index: v = v + s.r[R(i, q.index)] * q.scale
                put(s, i, o[0], v)
            elif m in ('add', 'sub', 'and', 'or', 'xor', 'inc', 'shl', 'shr', 'imul'):
                a = get(s, i, o[0] if m != 'imul' else o[1]); b = B(1) if m == 'inc' else get(s, i, o[2] if m == 'imul' else o[1])
                v = {'add': a + b, 'inc': a + b, 'sub': a - b, 'and': a & b, 'or': a | b, 'xor': a ^ b, 'shl': a << b, 'shr': LShR(a, b), 'imul': a * b}[m]
                v = simplify(v); put(s, i, o[0], v); s.fl = ('res', v, None)
            elif m == 'cmp': s.fl = ('cmp', get(s, i, o[0]), get(s, i, o[1]))
            elif m == 'test': s.fl = ('res', get(s, i, o[0]) & get(s, i, o[1]), None)
            elif m == 'bsf': v = get(s, i, o[1]); s.fl = ('res', v, None); put(s, i, o[0], If(v == 0, new('undef'), ctz(v)))
            elif m == 'nop': pass
            elif m == 'movzx': put(s, i, o[0], ZeroExt(16, Extract(15, 0, s.r['e' + R(i, o[1].reg)])))
            elif m == 'push': s.sh.append(get(s, i, o[0]))
            elif m == 'pop': s.r[R(i, o[0].reg)] = s.sh.pop()
            elif m == 'jmp': s.pc = o[0].imm
            elif m == 'call' and o[0].imm == 0x510565b0:
                lo, hi = s.sh.pop(), s.sh.pop(); s.r['eax'] = CNT(Concat(hi, lo)); s.r['ecx'], s.r['edx'] = new('ecx'), new('edx')
            elif m == 'call' and o[0].imm == 0x51057560: s.sh.append(s.pc); s.pc = o[0].imm
            elif m == 'ret': s.pc = s.sh.pop(); assert isinstance(s.pc, int)
            elif m in ('je', 'jne', 'jae', 'jle', 'jge'):
                c = cond(s, m); t = s.copy(); t.pc = o[0].imm; t.pv.append(c); s.pv.append(Not(c)); keep = []
                for q in (t, s):
                    if sol.check(*q.pv) != unsat: keep.append(q)
                work += keep; break
            else: raise Bad('%x %s %s' % (i.address, m, i.op_str))
    return ends
# ---- the cut points ----
START, L1, L2, FOUND, PREF, PDONE, SCAN, NDONE, OWN0, OWN, PICK, STEP, END = (0x51066f51, 0x51066f70, 0x51066f7f, 0x51066f94, 0x51066fb0,
    0x51067006, 0x51067031, 0x51067080, 0x51067114, 0x51067120, 0x51067136, 0x51067155, 0x510671e9)
CUTS = {START, L1, L2, FOUND, PREF, PDONE, SCAN, NDONE, OWN0, OWN, PICK, STEP, END}
wide = MUT == 'i64'; WB = 64 if wide else 32
ext = (lambda x: SignExt(32, x)) if wide else (lambda x: x)
sym = BitVec('sym', 32); W = Array('W', bv32, BitVecSort(WB)); K_ = BitVec('k', 32)
def rel(s, W, ks):
    ks = [B(k) if isinstance(k, int) else k for k in ks]; return And([Implies(ULT(k, 64), s.cost[k] == Extract(31, 0, W[k])) for k in ks])
def state(pc):
    s = St(); s.pc = pc; s.r = {x: new(x) for x in 'eax ebx ecx edx esi edi'.split()}
    s.stk = {k: new('stk') for k in (-0x10, -0xc, -8, -4)}; s.stk[8], s.stk[0xc] = sym, B(0)
    s.cost = Array('C', bv32, bv32); s.it = [new('node'), new('lo'), new('hi')]; return s
def it_ok(it): return And(NodeOK(it[0]), Implies(it[0] == 0, Concat(it[2], it[1]) == 0), Implies(it[0] != 0, And(fld(0, it[0]) & 63 == 0, fld(0, it[0]) != 0xffffffc0)))
nfail = [0]; npath = [0]
def prove(hyp, goal, what):
    sol = Solver(); sol.set('timeout', 120000); sol.add(*hyp); sol.add(Not(goal)); c = sol.check()
    if c != unsat:
        nfail[0] += 1; print('  FAIL', what, c)
        if c == sat and nfail[0] <= 2:
            m = sol.model(); print('    e.g.', ', '.join('%s=%s' % (n, m.eval(e, True)) for n, e in SHOW))
    return c == unsat
SHOW = []
def cut(name, s, hyp, stop, check):
    """Run from s, then `check(end state) -> [(goal, text)]` for every end."""
    s.pv = list(hyp); assert Solver().check() == sat
    q = Solver(); q.add(*hyp); assert q.check() == sat, name + ': the assumptions contradict each other'
    ends = run(s, stop); ok = True
    for e in ends:
        npath[0] += 1
        for pv, c, t in e.ob: ok &= prove(pv, c, name + ' ' + t)
        for g, t in check(e): ok &= prove(e.pv, g, '%s -> %x: %s' % (name, e.pc, t))
    print('%-34s %2d path(s) -> %-28s %s' % (name, len(ends), ' '.join(sorted({'%x' % e.pc for e in ends})), 'proved' if ok else 'NOT PROVED'))
keep = lambda e: (And(e.stk[8] == sym, e.stk[0xc] == 0), 'arguments kept')
same = lambda e, W2, xs=(): (rel(e, W2, [K_]), 'costs equal')
def upd(W, r, v, c=True): return If(And(ULT(r, 64), c), Store(W, r, v), W)
t0 = time.time()
# the popcount function, one doubling step at a time. The code holds the counts of 2, 4, 8, 16-bit groups side by side in
# one register; each step is proved with the groups as free variables bounded by what the step before gave.
def popcount():
    pc, ok = 0x510565b0, True
    def at(s0, stop):
        e, = run(s0, {stop}); return e
    s = St(); s.pc = pc; s.it = [B(0)] * 3; s.r = {x: new(x) for x in 'eax ebx ecx edx esi edi'.split()}
    a, b = BitVecs('a b', 32); s.stk = {8: a, 12: b}; s.r['ebp'] = s.r['esp'] = B(0)
    def half(s, x, stops):
        """x: the half counted; stops: (address, register that holds the packed counts) after each step"""
        nonlocal ok
        n, prev = 1, [Extract(i, i, x) for i in range(32)]; hyp = []
        for addr, reg in stops:
            e = at(s, addr); w = 2 * n; now = []
            for k in range(32 // w):
                f = Extract(w * k + w - 1, w * k, e.r[reg])
                ok &= prove(hyp, f == ZeroExt(w - n, prev[2 * k]) + ZeroExt(w - n, prev[2 * k + 1]), 'popcount groups of %d' % w)
            now = [new('g', w) for _ in range(32 // w)]          # the sums just proved, under fresh names, with their bound
            hyp = [ULE(g, w) for g in now]; s = e; s.pv = []; s.r[reg] = Concat(*reversed(now)); prev, n = now, w
        return s, prev, hyp
    s, g1, h1 = half(s, a, ((0x510565c8 + 2, 'eax'), (0x510565da + 2, 'ecx'), (0x510565ec + 2, 'eax'), (0x510565fe + 2, 'ecx')))
    s = at(s, 0x5105660d)
    s, g2, h2 = half(s, b, ((0x5105661c + 2, 'eax'), (0x5105662e + 2, 'ecx'), (0x51056640 + 2, 'eax'), (0x51056652 + 2, 'ecx')))
    e = at(s, 0x51056662); z = lambda g: ZeroExt(16, g)
    ok &= prove(h1 + h2, e.r['eax'] == z(g1[0]) + z(g1[1]) + z(g2[0]) + z(g2[1]), 'popcount total')
    return ok
def one_bit():
    """ones(x) == 1 exactly when x is a power of two, and == 0 when x is 0: induction over the width"""
    ok = True
    for n in range(1, 64):
        X, bit, c = BitVec('X', n), BitVec('bit', 1), BitVec('c', 32)
        pr = lambda c, X, n: And((c == 0) == (X == 0), (c == 1) == And(X != 0, X & (X - 1) == 0), ULE(c, n))
        if n == 1: ok &= prove([], pr(ZeroExt(31, X), X, 1), 'one bit, base')
        ok &= prove([pr(c, X, n)], pr(c + ZeroExt(31, bit), Concat(bit, X), n + 1), 'one bit, width %d' % (n + 1))
    return ok
ok = popcount(); print('popcount = number of ones'.ljust(34), 'proved' if ok else 'NOT PROVED', '%.1fs' % (time.time() - t0))
ok = one_bit(); print('ones == 1 is one bit set'.ljust(34), 'proved' if ok else 'NOT PROVED', '%.1fs' % (time.time() - t0))
y, p, r = BitVecs('y p r', 32); ben = fld(0x40, y); A = avail(y)
ctx = lambda s, *k: [rel(s, W, [K_, *k])]
# START: both empty
s = state(START); n0 = s.r['esi']; s.cost = K(bv32, B(0)); W0 = K(bv32, B(0, WB)); h = fld(0, n0)
def next_spec(node, w):                                  # the next neighbour: (none, r, node', bits')
    n2 = If(w == 0, fld(0xc, node), node); w2 = If(w == 0, bits(n2), w); none = And(w == 0, Or(node == 0, n2 == 0))
    return none, fld(0, n2) + ctz(w2), n2, w2 & (w2 - 1)
def at_next(e, spec, W2):
    none, r2, n2, w2 = spec
    if e.pc == OWN0: return [(none, 'both at the end of the neighbours'), same(e, W2), keep(e)]
    return [(Not(none), 'both have a neighbour'), (e.r['eax'] == r2, 'same neighbour'), (And(e.it[0] == n2, Concat(e.it[2], e.it[1]) == w2), 'same rest'),
            (it_ok(e.it), 'iterator well formed'), same(e, W2), keep(e)]
none = h == 0
cut('start', s, [n0 != 0, NodeOK(h), node_def(h)], CUTS, lambda e: at_next(e, (none, fld(0, h) + ctz(bits(h)), h, bits(h) & (bits(h) - 1)), W0))
# L1/L2: the hash chain gives the web of r
s = state(L1); rr = s.r['eax']
cut('neighbour: hash bucket', s, ctx(s) + [it_ok(s.it), ChainOK(Hash(rr & 0x3ff), rr)], CUTS,
    lambda e: [(ChainOK(e.r['ecx'], rr), 'on the chain'), (e.r['eax'] == rr, 'r kept'), same(e, W), keep(e), (And([u == v for u, v in zip(e.it, s0)]), 'iterator kept')]
    ) if not (s0 := list(s.it)) is None else None
s = state(L2); rr = s.r['eax']; s0 = list(s.it)
cut('neighbour: chain step', s, ctx(s) + [ChainOK(s.r['ecx'], rr), chain_def(s.r['ecx'], rr)], CUTS,
    lambda e: ([(And(e.r['ecx'] == G(rr), e.stk[-4] == G(rr)), 'found the web')] if e.pc == FOUND else [(ChainOK(e.r['ecx'], rr), 'on the chain')])
    + [(e.r['eax'] == rr, 'r kept'), same(e, W), keep(e), (And([u == v for u, v in zip(e.it, s0)]), 'iterator kept')])
webh = lambda w: [web_ok(w)]
# FOUND: benefit test, then the PREF list
s = state(FOUND); s.r['ecx'] = s.stk[-4] = y; s0 = list(s.it); SHOW = [('benefit', ben)]
bt = ben >= 0 if MUT == 'ben>=0' else ben > 0
def chk(e):
    q = [same(e, W), keep(e), (And([u == v for u, v in zip(e.it, s0)]), 'iterator kept')]
    if e.pc == NDONE: return q + [(Not(bt), 'both skip the neighbour')]
    q += [(bt, 'both take the neighbour'), (e.stk[-4] == y, 'web kept')]
    return q + ([(And(e.r['esi'] == fld(0x38, y), e.r['esi'] != 0, e.r['edi'] == y), 'first PREF')] if e.pc == PREF else [(fld(0x38, y) == 0, 'no PREF')])
cut('neighbour: benefit', s, ctx(s) + webh(y), CUTS, chk)
# PREF: one preference
s = state(PREF); s.r['edi'] = s.stk[-4] = y; s.r['esi'] = p; s0 = list(s.it); pr = fld(0x1c, fld(4, p)); pc_ = fld(8, p)
has = Extract(0, 0, LShR(A, ZeroExt(32, pr))) == 1
W2 = upd(W, pr, W[pr] + ext(pc_), True if MUT == 'noavail' else has)
SHOW = [('reg', pr), ('count', pc_), ('avail', A)]
cut('neighbour: one preference', s, ctx(s, pr) + webh(y) + [p != 0, PrefOK(p), pref_def(p)], CUTS,
    lambda e: [same(e, W2), keep(e), (e.stk[-4] == y, 'web kept'), (And([u == v for u, v in zip(e.it, s0)]), 'iterator kept'),
               (And(e.r['esi'] == fld(0, p), PrefOK(e.r['esi']), e.r['edi'] == y, e.r['esi'] != 0) if e.pc == PREF else fld(0, p) == 0, 'cursor')])
# PDONE: only one register left?
s = state(PDONE); s.stk[-4] = y; s0 = list(s.it); one = CNT(A) == 1; SHOW = [('avail', A), ('benefit', ben)]
cut('neighbour: count registers', s, ctx(s) + webh(y) + [cnt_def(A)], CUTS,
    lambda e: [same(e, W), keep(e), (And([u == v for u, v in zip(e.it, s0)]), 'iterator kept')] +
    ([(And(one, e.stk[-4] == y, e.r['ebx'] == fld(0, fld(0x20, y)), e.r['esi'] == 0), 'both see one register')] if e.pc == SCAN else [(Not(one), 'both see not one')]))
s = state(SCAN); s.stk[-4] = y; s0 = list(s.it); s.r['ebx'] = fld(0, fld(0x20, y)); q = s.r['esi']; t = ctz(A)
W2 = Store(W, t, W[t] + ext(ben) * (99 if MUT == '99' else 100))
cut('neighbour: its only register', s, ctx(s, t) + webh(y) + [A != 0, A & (A - 1) == 0, ULE(q, t)], CUTS,
    lambda e: [keep(e), (And([u == v for u, v in zip(e.it, s0)]), 'iterator kept')] +
    ([(And(ULE(e.r['esi'], t), e.r['esi'] == q + 1, e.r['ebx'] == s.r['ebx'], e.stk[-4] == y), 'the scan gets closer and stops at the bit'), same(e, W)] if e.pc == SCAN else [same(e, W2)]))
# NDONE: the next neighbour
s = state(NDONE); w = Concat(s.it[2], s.it[1]); nd = s.it[0]; SHOW = [('node', nd), ('bits', w)]
cut('next neighbour', s, ctx(s) + [it_ok(s.it), node_def(nd), node_def(fld(0xc, nd))], CUTS, lambda e, sp=next_spec(nd, w): at_next(e, sp, W))
# the value's own preferences
s = state(OWN0)
cut('own preferences', s, ctx(s) + webh(sym), CUTS, lambda e: [same(e, W), keep(e)] + ([(And(e.r['eax'] == fld(0x38, sym), e.r['eax'] != 0, e.r['edx'] == sym, e.r['edi'] == 0), 'first PREF')]
    if e.pc == OWN else [(fld(0x38, sym) == 0, 'no PREF'), (And(e.r['edx'] == sym, e.r['edi'] == 0), 'registers')]))
s = state(OWN); s.r['edx'], s.r['edi'], s.r['eax'] = sym, B(0), p
W2 = upd(W, pr, W[pr] + ext(pc_) if MUT == 'ownsign' else W[pr] - ext(pc_))
cut('own: one preference', s, ctx(s, pr) + [p != 0, PrefOK(p), pref_def(p)], CUTS,
    lambda e: [same(e, W2), keep(e), (And(e.r['edx'] == sym, e.r['edi'] == 0), 'registers'),
               (And(e.r['eax'] == fld(0, p), PrefOK(fld(0, p)), fld(0, p) != 0) if e.pc == OWN else fld(0, p) == 0, 'cursor')])
# the choice, register by register
SA = avail(sym); best = BitVec('best', 32); order = list(ORDER[:ORDER.index(0)])
if MUT == 'order': order[3], order[4] = order[4], order[3]
def step(i, b):
    c = B(order[i]); lt = W[c] <= W[b] if MUT == '<=' else W[c] < W[b]
    return If(And(Extract(order[i], order[i], SA) == 1, Or(b == 0, lt)), c, b)
def at_step(e, i, b): return [(And(e.r['edi'] == i, e.r['esi'] == ORDER[i], e.r['ebx'] == ORDER_AT), 'position'), (e.stk[-4] == b, 'same best so far'),
                              (Implies(b != 0, e.stk[-0xc] == e.cost[b]), 'its cost'), (And(e.stk[8] == sym, e.stk[0xc] == fld(0, fld(0x20, sym))), 'value and its registers kept'), (rel(e, W, order), 'costs equal')]
s = state(PICK); s.r['edx'], s.r['edi'] = sym, B(0)
cut('choice: start', s, [rel(s, W, order)] + webh(sym), CUTS, lambda e: at_step(e, 0, B(0)))
isreg = lambda b, i: Or([b == 0] + [b == c for c in ORDER[:i]])
def at_end(e, b): return [(e.out is not None and e.out[0][1] == 0x10 and And(e.out[0][0] == sym, e.out[1] == 0x51250640 + b * 96), 'sym->phys is the same register')]
for i in range(7):
    s = state(STEP); s.r['edi'], s.r['esi'], s.r['ebx'], s.stk[-4] = B(i), B(ORDER[i]), B(ORDER_AT), best
    s.stk[0xc] = fld(0, fld(0x20, sym))
    b2 = step(i, best); SHOW = [('avail', SA), ('best so far', best), ('its cost', W[best]), ('candidate', B(order[i])), ('its cost', W[B(order[i])])]
    cut('choice: register %d' % ORDER[i], s, [rel(s, W, order), isreg(best, i), Implies(best != 0, s.stk[-0xc] == s.cost[best])] + webh(sym), CUTS,
        lambda e: at_end(e, b2) if e.pc == END else at_step(e, i + 1, b2) + [(isreg(b2, i + 1), 'best is a register')] if i < 6 else [(False, 'must end')])
# the inverse: the model picks R if and only if R is available and no rival beats it (tools/regback.py, `condition`)
true_order = list(ORDER[:ORDER.index(0)]); b = B(0)
for i in range(7): b = step(i, b)
has = lambda r: Extract(r, r, SA) == 1
for k, r in enumerate(true_order):
    rows = [Implies(has(q), W[B(q)] > W[B(r)] if j < k else W[B(q)] >= W[B(r)]) for j, q in enumerate(true_order) if q != r]
    ok = prove([], (b == r) == And(has(r), *rows), 'inverse for register %d' % r)
    print('%-34s %s' % ('inverse: register %d' % r, 'proved: chosen if and only if the condition holds' if ok else 'NOT PROVED'))
miss = [a for a in CODE if START <= a < END and a not in seen_ins and CODE[a].mnemonic not in ('nop',)]
print('%s: %d paths, %d failure(s), %.1fs; instructions never reached: %s' % (MUT, npath[0], nfail[0], time.time() - t0,
      '; '.join('%x %s' % (a, CODE[a].mnemonic) for a in miss) or 'none'))
sys.exit(bool(nfail[0]))
