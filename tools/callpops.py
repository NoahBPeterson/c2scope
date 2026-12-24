"""callpops.py: how many bytes each call pops, from the function's own stack balance (for lift2il).

A call through a pointer (or of a function whose code does not say) pops some multiple of 4 bytes. The code around it
pins the number: two ways into one block have one stack depth, a `ret` finds the depth the function was entered with, and a
saved register is popped where it was pushed. What the body reads through esp says more: it is none of the return address,
the saved registers and the constants of the prologue, nor an argument the function's own `ret N` does not take off.
Each unknown call is one variable; every join and every ret is a linear equation. solve() returns what follows from them.

    solve(lf) -> ({index of a call: bytes}, why, {block address: esp there})
                                                     why: None, or how the known calls contradict the code
"""
from fractions import Fraction
import re


SAVED = ("ebx", "esi", "edi")


def _add(e, c, sign=1):
    """linear expressions: {None: constant, call index: coefficient}"""
    r = dict(e)
    for k, v in c.items():
        r[k] = r.get(k, 0) + sign * v
        if k is not None and not r[k]:
            del r[k]
    return r


def equations(lf):
    """([expression that is 0, the address it comes from], {block: (esp, ebp)}, [expression that is never above 0: esp
    against the frame's bottom, behind what takes arguments off], [expression of a word that is read], the words no read
    means); None when the depth cannot be followed"""
    ins, eqs, at0 = lf.ins, [], {None: 0}
    if any(i.op_str.startswith("esp, ") and i.mnemonic in ("xchg",) or i.mnemonic in ("enter", "pushal", "popal") for i in ins):
        return None
    IN, todo, pops, slot, bottom, under = {0: (at0, None)}, [0], {}, {}, {0: 0}, []
    reads, never = [], {0}
    while todo:
        b = todo.pop()
        (esp, ebp), low = IN[b], bottom[b]
        for k in lf.bl[b]:
            i, was = ins[k], esp
            m, o = i.mnemonic, i.op_str
            if k in lf.pro:
                if m == "push" and set(esp) <= {None} and (o in SAVED + ("ebp",) or i.operands[0].type == 2):
                    never.add(esp.get(None, 0) - 4)
            elif k not in lf.eh_ins:
                reads += [_add(esp, {None: x.mem.disp}) for x in i.operands if x.type == 3 and x.mem.base and not x.mem.index and
                          i.reg_name(x.mem.base) == "esp" and x.access & 1 and m != "lea"]
            if lf.chkstk and k == lf.chkstk[0]:
                esp = _add(esp, {None: -lf.chkstk[1]})
            elif m == "call":
                op = i.operands[0]
                if lf.no_return(k) and (op.type == 2 or k == lf.bl[b][-1]):
                    esp = None
                    break
                if lf.alloca_align(k):
                    esp = None                                       # (_alloca: the depth from here is not a number)
                    break
                n = lf.pop_of(k)
                esp = _add(esp, {None: n} if n is not None else {k: 1})
                if n is None:
                    pops[k] = esp
            elif m in ("push", "pushfd"):
                if k in lf.pro and o in SAVED:
                    slot.setdefault(o, _add(esp, {None: -4}))
                esp = _add(esp, {None: -(i.operands[0].size if i.operands and i.operands[0].size == 2 else 4)})
            elif m in ("pop", "popfd"):
                if k in lf.pro and o in slot and any(_add(esp, slot[o], -1).values()):
                    eqs.append((_add(esp, slot[o], -1), i.address))  # a saved register comes back from its slot
                esp = _add(esp, {None: i.operands[0].size if i.operands and i.operands[0].size == 2 else 4})
                if o == "ebp":
                    ebp = None
            elif m == "leave" or m == "mov" and o == "esp, ebp":
                if ebp is None:
                    return None
                esp = _add(ebp, {None: 4}) if m == "leave" else ebp
                if m == "leave":
                    ebp = None
            elif m == "mov" and o == "ebp, esp":
                ebp = esp
            elif k == 1 and lf.bias:
                ebp = _add(esp, {None: -lf.bias})
            elif m in ("add", "sub") and o.startswith("esp, "):
                if i.operands[1].type != 2:
                    return None
                esp = _add(esp, {None: i.operands[1].imm if m == "add" else -i.operands[1].imm})
            elif m == "lea" and o.startswith("esp, "):
                g = re.match(r"^esp, \[(esp|ebp)(?: ([+-]) (0x[0-9a-f]+|\d+))?\]$", o)
                if not g or g.group(1) == "ebp" and ebp is None:
                    return None
                d = int(g.group(3) or "0", 0) * (-1 if g.group(2) == "-" else 1)
                esp = _add(esp if g.group(1) == "esp" else ebp, {None: d})
            elif m == "add" and o.startswith("ebp, ") and lf.bias and ebp is not None and i.operands[1].type == 2:
                ebp = _add(ebp, {None: i.operands[1].imm})
            elif m == "and" and o.startswith("esp, "):
                pass
            elif m == "ret":
                eqs.append((esp, i.address))
                esp = None
                break
            elif lf.wr_esp(k):
                return None
            elif ebp is not None and "ebp" in lf.regs(i)[1]:
                ebp = None
            if k in lf.pro:
                d = _add(esp, was, -1)
                low = low + d.get(None, 0) if low is not None and set(d) <= {None} else None
            elif low is not None and m == "pop" and o in SAVED + ("ebp",):
                low = None                                           # (an epilogue spread over the last statements)
            elif low is not None and m in ("call", "add", "pop"):
                under.append(_add(esp, {None: -low}))
        if esp is None:
            continue
        for s in lf.succ.get(b, ()):
            if s not in IN:
                IN[s], bottom[s] = (esp, ebp), low
                todo.append(s)
            else:
                e = _add(esp, IN[s][0], -1)
                if any(e.values()):
                    eqs.append((e, ins[lf.bl[s][0]].address))
                if ebp is None or IN[s][1] is None or ebp != IN[s][1]:
                    if IN[s][1] is not None and (ebp is None or not any(k for k in _add(ebp, IN[s][1], -1) if k is not None)):
                        if ebp is None:
                            IN[s] = (IN[s][0], None)
    return eqs, IN, under, reads, never


def _near(lf, k, far=False):
    """the bytes pushed for the call at k: since the call, the jump or the block's start before it. far: also what is pushed
    ahead of a call that takes none of it (`push a; push b; call getter; push eax; mov ecx, esi; call edx`: three)"""
    n, q, owed = 0, k - 1, 0
    while q >= 0 and q not in lf.pro:
        i = lf.ins[q]
        if i.mnemonic == "push" and owed:
            owed -= 4
        elif i.mnemonic == "push":
            n += 4
        elif i.mnemonic == "call" and far and lf.pop_of(q) is not None and not owed and (
                lf.pop_of(q) or i.operands[0].type == 2 and lf.reads_at(q) == (0, True)):
            owed = lf.pop_of(q)
        elif i.mnemonic == "sub" and i.op_str.startswith("esp, ") and i.operands[1].type == 2:
            n += i.operands[1].imm
        elif i.mnemonic in ("call", "ret", "pop") or i.mnemonic[0] == "j" or i.op_str.startswith("esp, "):
            break
        if i.address in lf.bstart:
            break
        q -= 1
    have = 0
    for i in lf.ins[k + 1:]:                                         # (`push 0; push -1; call [m]; push eax; call g`, and g pops
        if i.address in lf.bstart or i.mnemonic[0] == "j" or i.mnemonic == "ret":      # 12: two of them were g's)
            break
        if i.mnemonic == "push":
            have += 4
        elif i.mnemonic in ("add", "sub") and i.op_str.startswith("esp, "):
            if i.operands[1].type != 2:
                break
            have += i.operands[1].imm * (-1 if i.mnemonic == "add" else 1)
        elif i.mnemonic == "call":
            y = lf.pop_of(lf.ins.index(i))
            if y is None or have < 0:
                break
            if y > have:
                return max(0, n - (y - have))
            have -= y
    return n


def _reduce(rows, e):
    """rows (each solved for one call) with the equation e = 0 added. -> (rows, what is left of e when it says nothing)"""
    e = {k: Fraction(v) for k, v in e.items()}
    for p, r in rows:
        if e.get(p):
            e = _add(e, {k: v * e[p] for k, v in r.items()}, -1)
    vs = [k for k, v in e.items() if k is not None and v]
    if not vs:
        return rows, e.get(None, 0)
    p = min(vs)
    e = {k: v / e[p] for k, v in e.items()}
    return [(q, _add(r, {k: v * r[p] for k, v in e.items()}, -1) if r.get(p) else r) for q, r in rows] + [(p, e)], 0


def _known(rows):
    """{call: bytes} for the calls the rows settle; None when one of them cannot be a call's"""
    got = {}
    for p, r in rows:
        vs = [k for k, v in r.items() if k is not None and v]
        c = -r.get(None, 0)
        if len(vs) == 1:
            got[p] = c
        elif c == 0 and all(r[k] > 0 for k in vs):                   # no call pops less than nothing
            got.update({k: Fraction(0) for k in vs})
        elif c < 0 and all(r[k] > 0 for k in vs):
            return None
    return got if all(v >= 0 and v.denominator == 1 and v % 4 == 0 for v in got.values()) else None


def solve(lf):
    eqs = equations(lf)
    if eqs is None:
        return {}, None, {}
    eqs, IN, under, reads, never = eqs
    pop = lf.max_ret_pop
    rows = []
    for e, a in eqs:
        rows, over = _reduce(rows, e)
        if over:
            return {}, "%d bytes at %x" % (over, a), {}
    got = _known(rows)
    if got is None:
        return {}, "a call that pops no number of dwords", {}

    def holds(got):                                                  # no more taken off than was pushed (an unknown
        return all(any(v < 0 for k, v in e.items() if k is not None and k not in got) or             # one: at least 0)
                   e.get(None, 0) + sum(v * got[k] for k, v in e.items() if k in got) <= 0 for e in under)

    def means(got):                                                  # no read whose place is known is of what no read means
        at = [e.get(None, 0) + sum(v * got[k] for k, v in e.items() if k is not None) for e in reads
              if all(k is None or k in got for k in e)]
        return not any(x in never or pop and x > pop for x in at)
    if not holds(got):
        under = []
    calls = sorted({k for _p, r in rows for k in r if k is not None})
    left = [400]

    def search(rows, got):
        """what each unknown call pops, each time what is pushed for it first; None: no way, or too many"""
        k = next((k for k in calls if k not in got), None)
        if k is None:
            return rows, got
        n = _near(lf, k)
        for x in dict.fromkeys([_near(lf, k, True), *range(n, -1, -4), *range(n + 4, n + 36, 4)]):
            left[0] -= 1
            if left[0] < 0:
                return None
            more, over = _reduce(rows, {k: 1, None: -x})
            now = _known(more) if not over else None
            if now is not None and holds(now) and means(now):
                r = search(more, now)
                if r is not None:
                    return r
        return None
    if means(got):
        rows, got = search(rows, got) or (rows, got)
    for k in calls:                                                  # sums of several calls: each what is pushed for it,
        if k not in got:                                             # as long as the sums allow it
            n = _near(lf, k)
            for x in dict.fromkeys([_near(lf, k, True), *range(n, -1, -4), *range(n + 4, n + 36, 4)]):
                more, over = _reduce(rows, {k: 1, None: -x})
                now = _known(more) if not over else None
                if now is not None and holds(now):
                    rows, got = more, now
                    break
    at = {}
    for b, (e, _ebp) in IN.items():
        if all(k is None or k in got for k in e):
            at[lf.ins[lf.bl[b][0]].address] = int(e.get(None, 0) + sum(v * got[k] for k, v in e.items() if k is not None))
    return {k: int(v) for k, v in got.items()}, None, at
