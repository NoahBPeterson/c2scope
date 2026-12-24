"""What c2's scheduler (docs/c2/sched.md) says about the order a function's source had, read off its machine code.

The scheduler only permutes the instructions between two calls / jumps / labels, after registers are allocated, so its
input is the same instructions in another order. The edges of its dependency graph hold in both orders. From them come
each instruction's height and successor count, and with those its priority:

    prio = (height + successors) * 1024 + 32768 if it reads memory + 2^23 if it sets the flags of the final jump

and the rule: issue the ready instruction with the highest priority, the earlier one in the source when they tie. So

    ties(img, va, size)        pairs (a, b): a was ready, b was issued ahead of a, at equal priority: b came first in
                               the source. Where the priorities differ the order issued says nothing of the source's.
    violations                 b issued ahead of a ready instruction of higher priority: an edge that is not in the code
                               (two pointers c2 could not tell apart, a volatile): the source had something there
"""
import collections
import textre as re
import capstone.x86 as X

GPR = {}
for full_, parts in (("eax", "ax al ah"), ("ebx", "bx bl bh"), ("ecx", "cx cl ch"), ("edx", "dx dl dh"), ("esi", "si"),
                     ("edi", "di"), ("ebp", "bp"), ("esp", "sp")):
    GPR[full_] = full_
    for p_ in parts.split():
        GPR[p_] = full_
ALU = {"add", "adc", "and", "cmp", "or", "sbb", "sub", "test", "xor", "inc", "dec", "neg", "push", "pop"}
LAT = {"movzx": 3, "movsx": 3, "imul": 10, "mul": 11, "div": 17, "idiv": 22, "cdq": 1, "fadd": 3, "fmul": 3, "faddp": 3,
       "fmulp": 3, "fsub": 3, "fsubp": 3, "fsubr": 3, "fdiv": 39, "fdivp": 39, "fdivr": 39, "addss": 3, "subss": 3,
       "mulss": 3, "divss": 18, "sqrtss": 18, "cvtsi2ss": 4, "cvttss2si": 4, "cvtss2sd": 3, "cvtsd2ss": 3, "comiss": 3,
       "ucomiss": 3, "minss": 3, "maxss": 3}


class Node:
    __slots__ = ("i", "reads", "writes", "mem", "pred", "succ", "lat", "prio", "h", "fl", "rd", "x87")


def _mem(md, i, n, depth, defs):
    """The memory an operand reaches: (kind, key, lo, hi)."""
    o = i.operands[n]
    m = o.mem
    b = md.reg_name(m.base) if m.base else None
    x = md.reg_name(m.index) if m.index else None
    if m.segment and md.reg_name(m.segment) == "fs":
        return ("fs", None, m.disp, m.disp + 4)
    if b == "esp" and not x:
        return ("stk", None, m.disp - depth, m.disp - depth + o.size)
    if b is None and x is None:
        a = m.disp & 0xFFFFFFFF
        return ("glob", None, a, a + o.size)
    if x or not b:
        return ("ptr", ("any", i.address), 0, 0)
    return ("ptr", (b, defs.get(b, "in")), m.disp, m.disp + o.size)


def _interf(a, b, taken):
    ka, kb = a[0], b[0]
    if ka == kb == "stk" or ka == kb == "glob" or ka == kb == "fs":
        return a[2] < b[3] and b[2] < a[3]
    if "fs" in (ka, kb):
        return False
    if "stk" in (ka, kb):
        return taken and (ka, kb) != ("stk", "glob") and (kb, ka) != ("stk", "glob")
    if ka == kb == "ptr" and a[1] == b[1] and a[1][0] != "any":
        return a[2] < b[3] and b[2] < a[3]
    return True


def segments(insns, targets):
    """Runs of instructions the scheduler permutes: cut at jumps (kept as the last), calls (dropped), labels, rets."""
    cur = []
    for i in insns:
        if i.address in targets and cur:
            yield cur, None
            cur = []
        m = i.mnemonic
        if m == "call":
            yield cur, "call"
            cur = []
        elif m.startswith("j"):
            yield cur + [i], "jmp"
            cur = []
        elif m.startswith("ret"):
            yield cur, "ret"
            cur = []
        else:
            cur.append(i)
    if cur:
        yield cur, None


def build(md, seg, taken, own=None):
    """The scheduler's graph of one segment. own: {instruction address: name} of the accesses made through a pointer of
    their own."""
    ns, depth, defs = [], 0, {}
    for i in seg:
        n = Node()
        n.i, n.pred, n.succ, n.mem, n.x87 = i, {}, {}, [], i.mnemonic.startswith("f")
        rd, wr = i.regs_access()
        n.reads = {GPR.get(md.reg_name(r), md.reg_name(r)) for r in rd}
        n.writes = {GPR.get(md.reg_name(r), md.reg_name(r)) for r in wr}
        m = i.mnemonic
        for s in (n.reads, n.writes):
            s.discard("eflags")
        if m in ALU and m not in ("push", "pop") or m in ("shl", "shr", "sar", "comiss", "ucomiss", "imul", "mul"):
            n.writes.add("eflags")
        if m.startswith("j") and m != "jmp" or m.startswith("set") or m in ("adc", "sbb") or m.startswith("cmov"):
            n.reads.add("eflags")
        if m in ("xor", "sub") and len(i.operands) == 2 and i.op_str.split(", ")[0] == i.op_str.split(", ")[-1]:
            n.reads -= {GPR.get(i.op_str.split(", ")[0])}
        n.rd = False
        for q, o in enumerate(i.operands):
            if o.type == X.X86_OP_MEM and m not in ("lea", "nop"):
                k = _mem(md, i, q, depth, defs)
                if own and i.address in own and k[0] == "ptr":
                    k = ("ptr", ("own", own[i.address]), k[2], k[3])
                if "esp" in n.reads and m not in ("push", "pop") and k[0] == "stk":
                    n.reads.discard("esp") if not (m == "add") else None
                if o.access & 1 or m in ("fld", "fild", "fadd", "fmul", "fsub", "fdiv", "fcomp", "fcom"):
                    n.mem.append(("r", k))
                    n.rd = True
                if o.access & 2:
                    n.mem.append(("w", k))
        if m == "push":
            depth += 4
            n.reads.add("esp")
            n.writes.add("esp")
        elif m == "pop":
            depth -= 4
        elif m in ("add", "sub") and i.op_str.startswith("esp, "):
            depth += i.operands[1].imm if m == "sub" else -i.operands[1].imm
        lat = LAT.get(m, 1)
        if m in ALU and n.mem:
            lat += 2 if any(a == "w" for a, _k in n.mem) else 1
        n.lat, n.fl = lat, False
        ns.append(n)
        for r in n.writes:
            defs[r] = i.address
    last, uses = {}, collections.defaultdict(list)

    def edge(a, b, l):
        if a is b:
            return
        ns[a].succ[b] = max(ns[a].succ.get(b, 0), l)
        ns[b].pred[a] = 1
    mems = []
    for k, n in enumerate(ns):
        for r in n.reads:
            if r in last:
                edge(last[r], k, ns[last[r]].lat)
            uses[r].append(k)
        for r in n.writes:
            for u in uses[r]:
                if u != k:
                    edge(u, k, 0)
            if r in last:
                edge(last[r], k, 0)
            last[r], uses[r] = k, []
        if n.x87:
            if "x87" in last:
                edge(last["x87"], k, ns[last["x87"]].lat)
            last["x87"] = k
        for a, w in n.mem:
            for q, b, v in mems:
                if (a == "w" or b == "w") and q != k and _interf(w, v, taken):
                    edge(q, k, 1 if b == "w" and a == "r" and w[0] == "stk" else 0)
        mems += [(k, a, w) for a, w in n.mem]
    j = len(ns) - 1
    if ns and ns[j].i.mnemonic.startswith("j"):
        for k in range(j):                              # (the jump is the region's last)
            if not ns[k].succ:
                ns[k].succ[j] = 0
                ns[j].pred[k] = 1
        if "eflags" in ns[j].reads:
            for p in ns[j].pred:
                if "eflags" in ns[p].writes:
                    ns[p].fl, ns[p].lat = True, 1
                    ns[p].succ[j] = 1
    for n in reversed(ns):
        n.h = 1 + max([ns[s].h + l for s, l in n.succ.items()] or [0])
        n.prio = ((n.h + max(len(n.succ), 1)) << 10) + (n.rd << 15) + (n.fl << 23)
    return ns


def check(ns):
    """(ties, violations) of the order the instructions stand in: pairs of indices (passed over, issued instead)."""
    done, ties, bad = set(), [], []
    j = len(ns) - 1

    def delayed(q):
        """SchmdShouldDelayCmp (cl 15.00, port-1500.md 6.3): a cmp / test of a register read by the final jump alone
        waits for everything else the jump waits for."""
        m = ns[q]
        return m.i.mnemonic in ("cmp", "test") and list(m.succ) == [j] and ns[j].i.mnemonic.startswith("j") and any(
            o.type == X.X86_OP_REG for o in m.i.operands[:2]) and len([p for p in ns[j].pred if p not in done]) > 1

    for k, n in enumerate(ns):
        for q in range(k + 1, len(ns)):
            m = ns[q]
            if delayed(q):
                continue
            if m.x87 != n.x87 or any(p not in done for p in m.pred):
                continue
            if m.prio == n.prio:
                ties.append((q, k))
            elif m.prio > n.prio:
                bad.append((q, k))
        done.add(k)
    return ties, bad


def function(img, md, va, size):
    ins = list(img.insns(va, size)) if hasattr(img, "insns") else list(md.disasm(bytes(img.bytes_at(va, size)), va))
    tg = {i.operands[0].imm for i in ins if i.mnemonic.startswith("j") and i.operands and
          i.operands[0].type == X.X86_OP_IMM}
    taken = any(i.mnemonic == "lea" and "esp" in i.op_str for i in ins)
    for seg, how in segments(ins, tg):
        if len(seg) > 1:
            yield build(md, seg, taken), how


# ---- applying it to a lifted unit's text

def _kept(fn):
    """One answer per lifted function (the readings of one function ask again and again)."""
    def f(lf, *a):
        memo = lf.__dict__.setdefault("_unsched", {})
        key = (fn.__name__,) + a
        if key not in memo:
            memo[key] = fn(lf, *a)
        return memo[key]
    f.__doc__, f.__name__ = fn.__doc__, fn.__name__
    return f


@_kept
def hidden(lf):
    """[(instruction passed over, instruction issued ahead of it)] of a lifted function's own code: there the source
    had a dependence the code does not show."""
    tg = {i.operands[0].imm for i in lf.ins if i.mnemonic.startswith("j") and i.operands and
          i.operands[0].type == X.X86_OP_IMM}
    taken = any(i.mnemonic == "lea" and "esp" in i.op_str for i in lf.ins)
    out = []
    for seg, _how in segments(lf.ins, tg):
        if len(seg) > 1:
            ns = build(lf.md, seg, taken)
            out += [(ns[q].i, ns[k].i) for q, k in check(ns)[1]]
    return out


_MCALL = re.compile(r"(?m)^( +)\(\((il2c_m\d+_[0-9a-f]{8})\*\)\(\(int\)\((\w+) \+ \(int\)(\d+)\)\)\)->f\(")


def own_pointers(text, lf):
    """A member object's inlined method whose load stayed below an earlier store: its `this` is a pointer of its own (as
    an inlined destructor's is: sched.md 4a), which c2 cannot tell from the store's (Spore 006016c0)."""
    off = {o.mem.disp for q, _k in hidden(lf) for o in q.operands
           if o.type == X.X86_OP_MEM and o.mem.base and not o.mem.index}
    n = [0]

    def f(m):
        ind, st, b, k = m.groups()
        if int(k) not in off:
            return m.group(0)
        n[0] += 1
        return "%s%s* mp%d = (%s*)(%s + (int)%s);\n%smp%d->f(" % (ind, st, n[0], st, b, k, ind, n[0])
    return _MCALL.sub(f, text)


def _score(ns):
    """The picks of a segment that the model does not allow and a pointer could explain."""
    return {(ns[q].i.address, ns[k].i.address) for q, k in check(ns)[1]}


@_kept
def solve(lf, limit=3):
    """[[instruction, ..], ..]: the accesses each made through a pointer of their own (a member object's) with which the
    model gives the order the code has: runs of accesses through one register, added one run at a time, the one that
    leaves the fewest picks unexplained first."""
    tg = {i.operands[0].imm for i in lf.ins if i.mnemonic.startswith("j") and i.operands and
          i.operands[0].type == X.X86_OP_IMM}
    taken = any(i.mnemonic == "lea" and "esp" in i.op_str for i in lf.ins)
    out = []
    for seg, _how in segments(lf.ins, tg):
        if not 2 < len(seg) <= 60:
            continue
        bad = _score(build(lf.md, seg, taken))
        if not bad:
            continue
        acc = []
        for i in seg:
            for o in i.operands:
                if o.type == X.X86_OP_MEM and o.mem.base and not o.mem.index and i.mnemonic != "lea" and \
                        lf.md.reg_name(o.mem.base) not in ("esp",):
                    acc.append((i, lf.md.reg_name(o.mem.base), o.mem.disp))
                    break
        if len(acc) < 2:
            continue
        cand = []
        for a in range(len(acc)):
            for b in range(a, min(len(acc), a + 6)):
                run = acc[a:b + 1]
                if len({x[1] for x in run}) == 1 and len(run) < len(acc) and max(x[2] for x in run) - min(
                        x[2] for x in run) <= 32 and min(x[2] for x in run) != 0:   # (at 0: a copy of the pointer)
                    cand.append(run)
        own, picked = {}, []
        for _r in range(limit):
            best = None
            for run in cand:
                if any(x[0].address in own for x in run):
                    continue
                w = dict(own, **{})
                w.update({x[0].address: len(picked) for x in run})
                z = _score(build(lf.md, seg, taken, w))
                key = (len(z), len(run), not any(x[0].address in {q for q, _k in bad} for x in run))
                if len(z) < len(bad) and z <= bad and (best is None or key < best[0]):
                    best = (key, run, w, z)
            if best is None:
                break
            own, bad = best[2], best[3]
            picked.append([x[0] for x in best[1]])
            if not bad:
                break
        out += picked
    return out


def _value(lf, k, i):
    """The variable instruction k loads, where it only loads one."""
    if i.mnemonic in ("mov", "movss", "movzx", "movsx") and i.operands[0].type == X.X86_OP_REG:
        try:
            return lf.var_written(k, lf.md.reg_name(i.operands[0].reg))
        except Exception:
            return None
    return None


def _stored(lf, k, i, text):
    """The variable instruction k stores whole (`mov [m], r`), where the text names it."""
    if i.mnemonic == "mov" and i.operands[0].type == X.X86_OP_MEM and i.operands[1].type == X.X86_OP_REG:
        try:
            v = lf.var_read(k, lf.md.reg_name(i.operands[1].reg))
        except Exception:
            return None
        return v if re.search(r"\b%s\b" % v, text) else None
    return None


def member_pointers(text, lf, more=False):
    """A unit's text with the accesses solve() names made through pointers of their own. more: also where the text
    writes `self` for the variable the register holds, and a store is found by the value it stores."""
    idx = {i.address: k for k, i in enumerate(lf.ins)}
    n = 0
    for run in solve(lf):
        at = []
        for i in run:
            q, o = next((q, o) for q, o in enumerate(i.operands) if o.type == X.X86_OP_MEM)
            nm = lf.var_read(idx[i.address], lf.md.reg_name(o.mem.base))
            if more and nm != "_this" and not re.search(r"\b%s\b" % nm, text):
                nm = "_this"
            nm = r"(?:\(int\)\(self\)|\(int\)this|self|%s)" % nm if nm == "_this" else nm
            d = o.mem.disp
            at.append((re.compile(r"\*\((\w[\w ]*)\*\)\(\(char\*\)\((\(*%s\)*)\)%s\)" % (
                nm, " \\+ %d" % d if d > 0 else " - %d" % -d if d < 0 else "")), bool(o.access & 2), d, _value(lf, idx[i.address], i) or
                       (more and _stored(lf, idx[i.address], i, text))))
        pos, spans = 0, []
        for pat, wr, d, val in at:
            hit = None
            if val and wr:
                for m in pat.finditer(text, pos):
                    if re.match(r" = [^;\n]*\b%s\b[ )]*;" % val, text[m.end():m.end() + 80]) and \
                            text[text.rfind("\n", 0, m.start()) + 1:m.start()].strip() == "":
                        hit = m
                        break
            if hit is not None:
                spans.append((hit, d))
                continue
            if val and not wr:                         # (the load the instruction is, not the first of that place)
                vm = re.search(r"(?m)^ +%s = [^\n]*;$" % val, text[pos:])
                if vm and pat.search(text, pos + vm.start(), pos + vm.end()):
                    pos += vm.start()
            for m in pat.finditer(text, pos):
                le = text.find("\n", m.end())
                line = text[text.rfind("\n", 0, m.start()) + 1:le]
                before = line[:m.start() - text.rfind("\n", 0, m.start()) - 1]
                st = before.strip() == "" and re.match(r" (?:[-+|&^*]|<<|>>)?= ", text[m.end():m.end() + 5])
                if bool(st) == wr or (st and wr):
                    hit = m
                    break
            if hit is None:
                spans = None
                break
            if hit.group(2).count("(") != hit.group(2).count(")"):
                spans = None
                break
            spans.append((hit, d))
        if not spans or any(spans[k][0].start() >= spans[k + 1][0].start() for k in range(len(spans) - 1)):
            continue
        ls = text.rfind("\n", 0, spans[0][0].start()) + 1
        ind = re.match(r"\s*", text[ls:]).group(0)
        if any(l.strip() and not l.startswith(ind) for l in text[ls:spans[-1][0].end()].split("\n")) or re.search(
                r"(?m)^%s\}" % ind, text[ls:spans[-1][0].end()]):
            continue                                   # (they leave the block the pointer is made in)
        if text[ls:].lstrip().startswith(("}", "else", "case", "while")) or "{" not in text[:ls]:
            continue
        n += 1
        lo = min(d for _m, d in spans)
        b = spans[0][0].group(2)
        new = text
        for m, d in reversed(spans):
            new = new[:m.start()] + "*(%s*)(op%d%s)" % (m.group(1), n, " + %d" % (d - lo) if d > lo else "") + new[m.end():]
        text = new[:ls] + "%schar* op%d = (char*)(%s)%s;\n" % (ind, n, b, " + %d" % lo if lo > 0 else " - %d" % -lo
                                                              if lo < 0 else "") + new[ls:]
    return text


def argument_order(lf):
    """(values computed in an argument's place, values computed ahead of the arguments): webs whose instruction and a
    push were both ready at one priority, so that the order they stand in is the source's (check's ties). After the
    push: the value is an argument written where it is passed. Before it: computed first."""
    idx = {i.address: k for k, i in enumerate(lf.ins)}
    tg = {i.operands[0].imm for i in lf.ins if i.mnemonic.startswith("j") and i.operands and
          i.operands[0].type == X.X86_OP_IMM}
    taken = any(i.mnemonic == "lea" and "esp" in i.op_str for i in lf.ins)
    inplace, ahead = set(), set()

    def web(n):
        w = [r for r in n.writes if r in GPR and r not in ("esp", "ebp")]
        return lf.var_written(idx[n.i.address], w[0]) if len(w) == 1 and n.i.mnemonic in ("lea", "add", "mov", "xor") \
            else None
    for seg, how in segments(lf.ins, tg):
        if how != "call" or len(seg) < 2:
            continue
        ns = build(lf.md, seg, taken)
        for q, k in check(ns)[0]:
            a, b = ns[q], ns[k]
            if b.i.mnemonic == "push" and a.i.mnemonic == "lea":
                inplace.add(web(a))
            elif a.i.mnemonic == "push" and b.i.mnemonic in ("lea", "add"):
                ahead.add(web(b))
    return inplace - ahead - {None}, ahead - {None}
