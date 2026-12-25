#!/usr/bin/env python3
"""Proof of the colouring order: cl 15.00's InsertInList (machine code) keeps the list of values sorted.

usage: ordering.py [WRONG]     WRONG: signed | tie | order  (a wrong model on purpose: the run must fail)

Proved for every list, every priority and every def order: the new value goes in front of the first value that is not
greater, where greater means a higher priority (signed), and at equal priority a higher def order (unsigned). So a sorted
list stays sorted, and of two equal values the one inserted later is coloured first.

Assumed: the records do not overlap, the links are consistent (prev is the inverse of next), the list ends (partial
correctness), and x86 means what `run` below says. Needs z3 (python3 with z3-solver) and c2.dll of 15.00.30729.1.
"""
import glob, os, sys
os.chdir(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path += glob.glob('.venv/lib/python3*/site-packages')
import capstone, pefile
from capstone.x86 import X86_OP_REG, X86_OP_IMM
from z3 import *

WRONG = sys.argv[1] if len(sys.argv) > 1 else ''
AT, SIZE, LOOP = 0x51063f00, 123, 0x51063f26
FL, PRIO, NEXT, PREV, DEFO = 4, 0xc, 0x14, 0x18, 0x44
pe = pefile.PE(glob.glob('work/toolchain/c2-15.00.30729.1/VC/[Bb]in/c2.dll')[0], fast_load=True)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.detail = True
CODE = {i.address: i for i in md.disasm(pe.get_data(AT - pe.OPTIONAL_HEADER.ImageBase, SIZE), AT)}
bv = BitVecSort(32)


class State:
    def __init__(s, pc, regs, mem, path):
        s.pc, s.r, s.m, s.path, s.cmp, s.stack, s.reads, s.n = pc, dict(regs), dict(mem), list(path), None, [], [], 0

    def copy(s):
        t = State(s.pc, s.r, s.m, s.path); t.cmp, t.stack, t.reads, t.n = s.cmp, list(s.stack), list(s.reads), s.n; return t


def run(s):
    """Every path from s to `ret` or to the loop head."""
    work, ends = [s], []
    reg = lambda i, n: i.reg_name(n)
    while work:
        s = work.pop()
        while True:
            if s.pc == LOOP and s.n: ends.append(s); break
            s.n += 1; i = CODE[s.pc]; m, o = i.mnemonic, i.operands; s.pc += i.size
            def field(x):
                assert not x.mem.index
                s.reads.append((list(s.path), s.r[reg(i, x.mem.base)] != 0)); return x.mem.disp, s.r[reg(i, x.mem.base)]
            def get(x):
                if x.type == X86_OP_REG: return s.r[reg(i, x.reg)]
                if x.type == X86_OP_IMM: return BitVecVal(x.imm, 32)
                f, p = field(x); return s.m[f][p]
            if m == 'and' and o[0].size == 1 and o[0].mem.disp == 5: field(o[0])     # a flag bit, not part of the order
            elif m == 'mov':
                v = get(o[1])
                if o[0].type == X86_OP_REG: s.r[reg(i, o[0].reg)] = v
                else: f, p = field(o[0]); s.m[f] = Store(s.m[f], p, v)
            elif m == 'push': s.stack.append(s.r[reg(i, o[0].reg)])
            elif m == 'pop': s.r[reg(i, o[0].reg)] = s.stack.pop()
            elif m == 'cmp': s.cmp = (get(o[0]), get(o[1]))
            elif m == 'test': assert o[0].reg == o[1].reg; s.cmp = (get(o[0]), BitVecVal(0, 32))
            elif m == 'jmp': s.pc = o[0].imm
            elif m == 'ret': s.pc = None; ends.append(s); break
            else:
                a, b = s.cmp
                c = {'je': a == b, 'jne': a != b, 'jg': a > b, 'jl': a < b, 'jae': UGE(a, b), 'ja': UGT(a, b)}[m]
                for q, cc, pc in ((s.copy(), c, o[0].imm), (s, Not(c), s.pc)):
                    q.path.append(cc); q.pc = pc; k = Solver(); k.add(*q.path)
                    if k.check() != unsat: work.append(q)
                break
    return ends


failed = 0
def prove(path, goal, what):
    global failed
    k = Solver(); k.set('timeout', 60000); k.add(*path); k.add(Not(goal)); c = k.check()
    if c != unsat: failed += 1; print('  FAIL', what, c)


mem = {f: Array('m%x' % f, bv, bv) for f in (PRIO, NEXT, PREV, DEFO)}
new, head, cur, any_ = BitVecs('new head cur any', 32)
P, D = mem[PRIO], mem[DEFO]
def greater(a, b):                                    # the model
    lt = UGT(P[a], P[b]) if WRONG == 'signed' else P[a] > P[b]
    tie = UGE(D[a], D[b]) if WRONG == 'tie' else UGT(D[a], D[b])
    return Or(lt, And(P[a] == P[b], ULT(D[a], D[b]) if WRONG == 'order' else tie))
notnew = [new != 0, head != new, cur != new, mem[NEXT][cur] != new, mem[PREV][cur] != new]
regs = lambda **k: {**{r: BitVec(r + '0', 32) for r in 'eax ebx ecx edx esi edi'.split()}, **k}


def links(e, changed):
    """Only these links differ from before; priorities and def orders are untouched."""
    n, p = mem[NEXT], mem[PREV]
    for f, at, v in changed:
        if f == NEXT: n = Store(n, at, v)
        else: p = Store(p, at, v)
    return And(e.m[NEXT][any_] == n[any_], Implies(any_ != new, e.m[PREV][any_] == p[any_]), e.m[PRIO] == P, e.m[DEFO] == D)


def ended(name, ends, at_loop):
    for e in ends:
        for path, ok in e.reads: prove(path, ok, name + ': no null read')
        if e.pc is not None: at_loop(e); continue
        out = e.r['eax']; m = e.m
        yield e, out, m
    print('%-14s %d path(s)' % (name, len(ends)))


# from the entry: an empty list, a new head, or on to the loop with a head that is greater
s = State(AT, regs(eax=new, edi=head), mem, notnew)
def to_loop(e):
    prove(e.path, And(e.r['ecx'] == head, e.r['edi'] == head, e.r['eax'] == new, e.r['esi'] == P[new], head != 0), 'loop entry: registers')
    prove(e.path, greater(head, new), 'loop entry: the head is greater')
    prove(e.path, links(e, [(NEXT, new, BitVecVal(0, 32))]), 'loop entry: list unchanged')
for e, out, m in ended('entry', run(s), to_loop):
    prove(e.path, And(out == new, m[NEXT][new] == head), 'new head')
    prove(e.path, Implies(head != 0, And(Not(greater(head, new)), m[PREV][head] == new)), 'new head: the old one is not greater')
    prove(e.path, links(e, [(NEXT, new, head)] + [(PREV, head, If(head == 0, mem[PREV][head], new))]), 'new head: nothing else changes')

# from the loop head: everything up to `before` is greater; cur is the head, or the node after `before`
before = mem[PREV][cur]
start = dict(mem); start[NEXT] = Store(mem[NEXT], new, BitVecVal(0, 32))
inv = notnew + [cur != 0, head != 0, greater(head, new),
                Or(cur == head, And(before != 0, before != cur, mem[NEXT][before] == cur, greater(before, new)))]
s = State(LOOP, regs(eax=new, edi=head, ecx=cur, esi=P[new]), start, inv); s.stack = [BitVec('saved', 32)]
nxt = mem[NEXT][cur]
def again(e):
    prove(e.path, And(e.r['ecx'] == nxt, nxt != 0, e.r['edi'] == head, e.r['eax'] == new, e.r['esi'] == P[new]), 'step: the next node')
    prove(e.path, greater(cur, new), 'step: the node passed is greater')
    prove(e.path, links(e, [(NEXT, new, BitVecVal(0, 32))]), 'step: list unchanged')
for e, out, m in ended('one step', run(s), again):
    here = And(Not(greater(cur, new)), m[NEXT][before] == new, m[PREV][new] == before, m[NEXT][new] == cur, m[PREV][cur] == new,
               greater(before, new), links(e, [(NEXT, before, new), (NEXT, new, cur), (PREV, cur, new)]))
    last = And(greater(cur, new), nxt == 0, m[NEXT][cur] == new, m[PREV][new] == cur, m[NEXT][new] == 0,
               links(e, [(NEXT, new, BitVecVal(0, 32)), (NEXT, cur, new)]))
    prove(e.path, And(out == head, Or(here, last)), 'the new value goes before the first that is not greater, or last')

# the order itself: transitive and total, so neighbours in order means the whole list in order
a, b, c = BitVecs('a b c', 32)
prove([], Implies(And(Not(greater(b, a)), Not(greater(c, b))), Not(greater(c, a))), 'the order is transitive')
prove([], Not(And(greater(a, b), greater(b, a))), 'the order is antisymmetric')
print('InsertInList%s: %s' % (' (wrong model: %s)' % WRONG if WRONG else '', '%d failure(s)' % failed if failed else 'proved'))
sys.exit(bool(failed))
