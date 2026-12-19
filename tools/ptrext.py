#!/usr/bin/env python3
"""ptrext.py: how far a function reaches through each pointer it is given, and which bytes of its own frame can be
reached through an address it took. For tools/judge.py --linked: a frame slot no taken address reaches is a private
variable (a spill), not memory.

  python3 tools/ptrext.py c2.dll --conv work/ltcgconv/c2.dll.json --out work/c2judge/link/ext_orig.json
  (tools/linkside.py writes both files; `show VA` with --out's file prints one entry)

Per function {"args": {place: bytes}, "frame": [[offset, bytes, instruction that takes the address, instructions that use it]], "loads": {offset: instructions reading it directly},
"wild": [stores through a register that may hold a frame address]}; a place is a register or `s4` (first stack dword), a
frame offset is relative to esp at entry; bytes -1: not bounded above (-2: nor below) (stored somewhere, indexed, returned, passed to an
unknown callee). Forward data flow over the decoded function: which registers and frame slots may hold which pointer
plus constant (None: any constant upwards, "any": either way); every access through one extends it, every call extends it by what the callee does with that place."""
import argparse, collections, json, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import capstone
from capstone import x86
import ltcgconv
from image import ROOT
from ltcgconv import SUB, md, target

INF, ALL = -1, -2
NOTHING = frozenset()
ERR = collections.Counter()
MAXSET = 12


IMPORTS = {}                                               # import slot -> bytes its function pops; set per image


def import_pops(img):
    """{import address table slot: bytes the function pops}. Our link's map has the decorated names (`__imp__X@N`); the
    original has plain ones: a Win32 name's @N is read off the SDK's import libraries, the C runtime and mspdb80 are
    cdecl."""
    mp = os.path.join(os.path.dirname(img.path), "probe.map")
    if os.path.basename(img.path) == "probe.dll" and os.path.exists(mp):
        out = {}
        for m in re.finditer(r"__imp_(\S+)\s+([0-9a-f]{8})", open(mp, encoding="latin-1").read()):
            n = re.fullmatch(r"[_@]\w+@(\d+)", m.group(1))
            out[int(m.group(2), 16)] = int(n.group(1)) if n else 0
        return out
    std = {}
    lib = os.path.join(ROOT, "work", "toolchain", "vs2005-trace", "SDK", "Lib")
    for f in ("Kernel32.Lib", "Ole32.Lib", "OleAut32.Lib", "User32.Lib", "AdvAPI32.Lib"):
        f = os.path.join(lib, f)
        if os.path.exists(f):
            for m in re.finditer(rb"__imp__(\w+)@(\d+)\0", open(f, "rb").read()):
                std[m.group(1).decode()] = int(m.group(2))
    out = {}
    for va, n in img.imports.items():
        dll, name = n.split("!", 1)
        if dll.startswith(("msvcr", "mspdb")):
            out[va] = 0
        elif name in std:
            out[va] = std[name]
    return out


def shift(s, k):
    return frozenset((p, o + k if isinstance(o, int) else o) for p, o in s)


class Flow:
    def __init__(self, fn, conv, ext, entry_depth=0):
        self.fn, self.conv, self.ext = fn, conv, ext
        self.out = {}                                      # pointer -> bytes reached
        self.lost = False
        self.saved = {}                                    # frame offset of a pushed frame pointer -> its value
        self.cb, self.deps = set(), set()                  # (parameter, offset, the parameter that is a function it
                                                           # is passed to, place there); callbacks looked up
        self.uses = collections.defaultdict(set)           # frame address -> accesses through it, calls it goes to
        self.wild = set()                                  # stores through a register that may hold a frame address
        self.loads = collections.defaultdict(set)          # frame offset -> instructions that read it directly

    def reach(self, s, off, size):
        for p, o in s:
            old = self.out.get(p, 0)
            if o == "any" or size == ALL or isinstance(o, int) and off is not None and o + off < 0 or old == ALL:
                self.out[p] = ALL
            elif o is None or off is None or size == INF or old == INF:
                self.out[p] = INF
            else:
                self.out[p] = max(old, o + off + size)

    def given(self, i, R, S, mem):
        """The functions an indirect call may run when all are known by name ("fn:address") or are what one of our
        parameters points to, else None. (No cdecl: a callback is __fastcall or __stdcall.)"""
        o = i.operands[0]
        if o.type == x86.X86_OP_REG:
            s = R.get(SUB.get(md.reg_name(o.reg)), NOTHING)
        else:
            k = mem(o)
            s = S.get(k[1], NOTHING) if k[0] == "f" else NOTHING
        ins = next(b for b in self.fn.blocks.values() if i.address in [x.address for x in b])
        k = [x.address for x in ins].index(i.address) + 1
        if k < len(ins) and ins[k].mnemonic == "add" and ins[k].op_str.startswith("esp"):
            return None
        return s if s and all(isinstance(p, str) and o == 0 for p, o in s) else None

    def callback(self, s, f, place):
        """The pointers s are passed as `place` to the functions f."""
        s = frozenset((p, o) for p, o in s if not str(p).startswith("fn:"))
        if not s:
            return
        if not f:
            self.lose(s)
        for p, o in f:
            if isinstance(p, str) and p.startswith("fn:") and not p.startswith("fn:imp:") and o == 0:
                self.deps.add(int(p[3:], 16))
                e = self.ext.get(p[3:])
                x = INF if e is None or e.get("lost") or e.get("cb") else e["args"].get(place, 0)
                if x:
                    self.reach(s, 0, x)
            elif isinstance(p, str) and o == 0:
                for q, k in s:
                    if isinstance(q, str) and isinstance(k, int):
                        self.cb.add((q, k, p, place))
                    else:
                        self.lose([(q, k)])
            else:
                self.lose(s)

    def lose(self, s):
        for p, _ in s:
            if self.out.get(p) != ALL:
                self.out[p] = INF

    def run(self):
        fn = self.fn
        c = self.conv.get("%08x" % fn.va) or {}
        regs = {r: frozenset([(r, 0)]) for r in c.get("args", [])}
        slots = {4 * k: frozenset([("s%d" % (4 * k), 0)]) for k in range(1, c.get("pops", 0) // 4 + 1)}
        self.cdecl = not c.get("pops")
        states = {fn.va: (regs, slots, 0, None)}           # registers, frame slots, esp, ebp (a frame offset or None)
        todo = [fn.va]
        n = 0
        while todo:
            b = todo.pop()
            n += 1
            if n > 4000:
                self.lost = True
                return
            st = self.block(b, states[b])
            if st is None:
                continue
            for t in fn.succ.get(b, []):
                old = states.get(t)
                if old is None:
                    states[t] = st
                    todo.append(t)
                    continue
                if old[2] != st[2]:
                    self.lost = True                       # the stack depth is not one number: give up
                    return
                new = (self.join(old[0], st[0]), self.join(old[1], st[1]), old[2], old[3] if old[3] == st[3] else None)
                if new != old:
                    states[t] = new
                    todo.append(t)

    @staticmethod
    def join(a, b):
        if a == b:
            return a
        r = dict(a)
        for k, v in b.items():
            s = r.get(k, NOTHING) | v
            if len(s) > MAXSET:
                down = {p for p, o in s if o == "any" or isinstance(o, int) and o < 0}
                s = frozenset((p, "any" if p in down else None) for p, _ in s)
            r[k] = s
        return r

    def block(self, b, st):
        R, S, esp, ebp = dict(st[0]), dict(st[1]), st[2], st[3]
        reg = lambda n: SUB.get(md.reg_name(n)) if n else None

        def mem(o):
            """(frame offset, None) of a frame operand, else (None, base pointers, displacement or None, size)."""
            m, sz = o.mem, o.size
            rb = md.reg_name(m.base) if m.base else None
            idx = m.index != 0
            disp = m.disp
            if rb == "esp" or rb == "ebp" and ebp is not None:
                off = (esp if rb == "esp" else ebp) + disp
                if idx:
                    return ("fidx", off, reg(m.index), sz)
                return ("f", off, None, sz)
            return ("m", (R.get(reg(m.base), NOTHING), R.get(reg(m.index), NOTHING), idx), disp, sz)

        def use(s):
            for p, _ in s:
                if isinstance(p, tuple):
                    self.uses[p].add(i.address)

        def touch(o):
            k, a, d, sz = mem(o)
            if k == "f":
                if o.access & capstone.CS_AC_READ:
                    self.loads[a].add(i.address)
                return
            if k == "fidx":                                # an array of ours, indexed: its extent is not known
                self.lose([(("f", a, i.address), 0)])
                return
            base, ix, has = a
            use(base | ix)
            if o.access & capstone.CS_AC_WRITE and any(isinstance(p, tuple) for p, _ in base | ix):
                self.wild.add(i.address)
            self.reach(base, None if has else d, sz)
            self.reach(ix, None, sz)

        for i in self.fn.blocks[b]:
            mn, ops, g = i.mnemonic, i.operands, set(i.groups)
            if capstone.CS_GRP_CALL in g or (mn == "jmp" and target(i) is not None and not self.fn.inside(target(i))):
                t = target(i)
                for o in ops:
                    if o.type == x86.X86_OP_MEM:
                        touch(o)
                c = self.conv.get("%08x" % t) if t is not None else None
                base = esp if capstone.CS_GRP_CALL in g else esp + 4
                # (the argument dwords lie at esp: the return address is not pushed yet)
                pushed = sorted(k for k in S if base <= k)
                if base != esp:                            # a tail jump: the callee reads our stack parameters in place
                    for k in range(c["pops"] // 4 if c and (c["pops"] or c["sym"].startswith("@")) else 12):
                        self.loads[base + 4 * k].add(i.address)
                if c and (c["pops"] or c["sym"].startswith("@")):
                    e = self.ext.get("%08x" % t)
                    places = [(r, R.get(r, NOTHING)) for r in c["args"]] + \
                        [("s%d" % (4 * k + 4), S.get(base + 4 * k, NOTHING)) for k in range(c["pops"] // 4)]
                    for pl, s in places:
                        if not s:
                            continue
                        use(s)
                        x = INF if e is None or e.get("lost") else e["args"].get(pl, 0)
                        if x:
                            self.reach(s, 0, x)
                    for p, o, f, pl in (e or {}).get("cb", ()):   # it hands p on to the function it is given as f
                        at = dict(places)
                        self.callback(shift(at.get(p, NOTHING), o), at.get(f, NOTHING), pl)
                    pops = c["pops"]
                elif t is None and self.given(i, R, S, mem):   # a call of a function it was given
                    pops = self.indirect_pops(i, b)
                    for pl, s in [(r, R.get(r, NOTHING)) for r in ("ecx", "edx")] + [
                            ("s%d" % (4 * k + 4), S.get(base + 4 * k, NOTHING)) for k in range(pops // 4)]:
                        use(s)
                        self.callback(s, self.given(i, R, S, mem), pl)
                else:                                      # unknown: ecx, edx and every dword above esp it may take
                    pops = 0
                    imp = self.imported(i, R, S, mem) if t is None else None
                    for r in ("ecx", "edx"):
                        self.lose(R.get(r, NOTHING))
                    for r in set(c["args"]) - {"ecx", "edx"} if c else ():   # a C++ method or a cdecl function whose
                        s = R.get(r, NOTHING)              # arguments the link put in other registers
                        e = self.ext.get("%08x" % t)
                        x = INF if e is None or e.get("lost") else e["args"].get(r, 0)
                        if s and x:
                            use(s)
                            self.reach(s, 0, x)
                    for k in pushed[:12]:
                        if k < 0:
                            self.lose(S.get(k, NOTHING))
                    if imp is not None:                    # an import, by name
                        pops = imp
                    elif c is None and t is None:          # through a pointer: who pops is read off the next add
                        pops = self.indirect_pops(i, b)
                    elif c is not None:
                        pops = c["pops"]
                clob = set(c["clobbers"]) | {"eax", "ecx", "edx"} - set(c.get("keeps", [])) if c else {"eax", "ecx", "edx"}
                for r in clob:
                    R.pop(r, None)
                if pops is None:
                    self.lost = True
                    return None
                for k in [k for k in S if esp <= k < esp + pops]:
                    S.pop(k)
                esp += pops
                if capstone.CS_GRP_CALL not in g:
                    return None
                continue
            if capstone.CS_GRP_RET in g:
                self.lose(R.get("eax", NOTHING))
                return None
            if mn == "push":
                o = ops[0]
                v = NOTHING
                if o.type == x86.X86_OP_REG:
                    v = R.get(reg(o.reg), NOTHING)
                elif o.type == x86.X86_OP_MEM:
                    touch(o)
                    k = mem(o)
                    v = S.get(k[1], NOTHING) if k[0] == "f" else NOTHING
                else:
                    v = self.named(o)
                esp -= 4
                S[esp] = v
                if o.type == x86.X86_OP_REG and md.reg_name(o.reg) == "ebp" and ebp is not None:
                    self.saved[esp] = ebp                  # the frame pointer put away: ebp serves as a plain register
                continue
            if mn == "pop":
                if ops[0].type == x86.X86_OP_REG:
                    r = reg(ops[0].reg)
                    R[r] = S.get(esp, NOTHING)
                    if r == "ebp":
                        ebp = self.saved.get(esp)
                S.pop(esp, None)
                esp += 4
                continue
            if mn == "leave":
                if ebp is None:
                    self.lost = True
                    return None
                esp, ebp = ebp + 4, None
                continue
            names = [md.reg_name(o.reg) if o.type == x86.X86_OP_REG else None for o in ops]
            if names[:1] == ["esp"]:
                if mn in ("sub", "add") and ops[1].type == x86.X86_OP_IMM:
                    esp += ops[1].imm if mn == "add" else -ops[1].imm
                elif mn == "and":
                    esp &= ops[1].imm | ~0xffffffff if ops[1].imm >= 0 else ops[1].imm
                elif mn == "mov" and names[1] == "ebp" and ebp is not None:
                    esp = ebp
                elif mn == "lea" and ops[1].mem.base and md.reg_name(ops[1].mem.base) == "ebp" and ebp is not None:
                    esp = ebp + ops[1].mem.disp
                elif mn == "lea" and md.reg_name(ops[1].mem.base) == "esp" and not ops[1].mem.index:
                    esp += ops[1].mem.disp
                else:
                    self.lost = True
                    return None
                continue
            if mn == "mov" and names == ["ebp", "esp"]:
                ebp = esp
                R.pop("ebp", None)
                continue
            if names[:1] == ["ebp"] and mn not in ("cmp", "test"):
                ebp = None
            if mn.split()[0] in ("rep", "repe", "repne") or re.match(r"(movs|stos|cmps|scas|lods)[bwd]$", mn):
                self.lose(R.get("esi", NOTHING) | R.get("edi", NOTHING))
                for r in ("esi", "edi", "ecx"):
                    R.pop(r, None)
                continue
            if mn == "lea" and ops[0].type == x86.X86_OP_REG:
                k, a, d, sz = mem(ops[1])
                r = reg(ops[0].reg)
                if k == "f":
                    R[r] = frozenset([(("f", a, i.address), 0)])
                elif k == "fidx":
                    R[r] = frozenset([(("f", a, i.address), None)])
                else:
                    base, ix, has = a
                    R[r] = (shift(base, d) if not has else frozenset((p, None) for p, _ in base)) | \
                        frozenset((p, None) for p, _ in ix)
                continue
            for o in ops:
                if o.type == x86.X86_OP_MEM:
                    touch(o)
            if mn == "mov" and len(ops) == 2:
                a, c = ops
                if c.type == x86.X86_OP_REG:
                    v = R.get(reg(c.reg), NOTHING) if md.reg_name(c.reg) != "esp" else frozenset([(("f", esp, i.address), 0)])
                elif c.type == x86.X86_OP_MEM:
                    k = mem(c)
                    v = S.get(k[1], NOTHING) if k[0] == "f" and c.size == 4 else NOTHING
                    if not c.mem.base and not c.mem.index and c.mem.disp & 0xffffffff in IMPORTS:
                        v = frozenset([("fn:imp:%d" % IMPORTS[c.mem.disp & 0xffffffff], 0)])
                else:
                    v = self.named(c)
                if a.size < 4:                             # a byte or word is no pointer, and one written into a
                    v = NOTHING                            # register leaves none there (`mov dx, [..]`, then a store of dx)
                if a.type == x86.X86_OP_REG:
                    R[reg(a.reg)] = v
                else:
                    k = mem(a)
                    if k[0] == "f":
                        if a.size == 4:
                            S[k[1]] = v
                    else:
                        self.lose(v)                       # the pointer itself is stored in memory
                continue
            if mn == "xchg":
                for o in ops:
                    if o.type == x86.X86_OP_REG:
                        self.lose(R.get(reg(o.reg), NOTHING))
                        R.pop(reg(o.reg), None)
                continue
            if mn in ("cmp", "test", "nop") or capstone.CS_GRP_JUMP in g:
                continue
            if mn in ("inc", "dec") and ops[0].type == x86.X86_OP_REG and ops[0].size == 4:
                r = reg(ops[0].reg)
                R[r] = shift(R.get(r, NOTHING), 1 if mn == "inc" else -1)
                continue
            if mn in ("add", "sub") and ops[0].type == x86.X86_OP_REG and ops[1].type == x86.X86_OP_IMM:
                r = reg(ops[0].reg)
                k = ops[1].imm - (1 << 32) if ops[1].imm >= 1 << 31 else ops[1].imm
                R[r] = shift(R.get(r, NOTHING), k if mn == "add" else -k)
                continue
            r_, w_ = ltcgconv.Func.access(i)
            if mn == "xor" and len(ops) == 2 and names[0] and names[0] == names[1]:
                v = NOTHING
            else:
                v = NOTHING
                for q in r_:
                    v |= frozenset((p, "any") for p, _ in R.get(q, NOTHING))
                if ops and ops[0].type == x86.X86_OP_MEM and v and mn in ("add", "or", "sub", "xor", "and"):
                    src = R.get(reg(ops[1].reg), NOTHING) if ops[1].type == x86.X86_OP_REG else NOTHING
                    self.lose(src)
            for w in w_:
                R[w] = v
        return R, S, esp, ebp

    def imported(self, i, R, S, mem):
        """Bytes popped by an indirect call of an import, through its slot or a register or local loaded from it."""
        o = i.operands[0]
        if o.type == x86.X86_OP_MEM and not o.mem.base and not o.mem.index:
            return IMPORTS.get(o.mem.disp & 0xffffffff)
        if o.type == x86.X86_OP_REG:
            s = R.get(SUB.get(md.reg_name(o.reg)), NOTHING)
        else:
            k = mem(o)
            s = S.get(k[1], NOTHING) if k[0] == "f" else NOTHING
        n = {p[7:] for p, _ in s if isinstance(p, str) and p.startswith("fn:imp:")}
        return int(n.pop()) if len(n) == 1 and len(s) == 1 else None

    def named(self, o):
        """An immediate that is a function's address."""
        k = "%08x" % (o.imm & 0xffffffff) if o.type == x86.X86_OP_IMM else ""
        return frozenset([("fn:" + k, 0)]) if k in self.ext else NOTHING

    def indirect_pops(self, i, b):
        """Bytes an indirect call pops: 0 when an `add esp, N` follows it, else every dword pushed since (unknown when
        the pushes are not in its block)."""
        ins = self.fn.blocks[b]
        k = next(n for n, x in enumerate(ins) if x.address == i.address)
        if k + 1 < len(ins) and ins[k + 1].mnemonic == "add" and ins[k + 1].op_str.startswith("esp"):
            return 0
        n = 0
        for x in reversed(ins[:k]):
            if x.mnemonic == "push":
                n += 4
            elif x.mnemonic == "call" or x.mnemonic == "pop" or x.op_str.startswith("esp,"):
                break
        return n


class Copies:
    """Which registers and frame dwords are known to hold the same value, or a constant, where paths join: a forward
    must-analysis (partitions, refined until stable). `same()`: {block: {place: the place that stands for it, or
    ["c", constant]}}; a place is a register or `s<frame offset>`. One side keeps a variable in a register and its
    slot at once, the other in the slot alone; judge.py then knows the two copies are one value."""

    def __init__(self, fn, conv, e):
        self.fn, self.conv = fn, conv
        self.frame = None if e["lost"] else e["frame"]
        self.after = {}

    def reachable(self, x):
        if x not in self.after:
            b = next(b for b, ins in self.fn.blocks.items() if any(i.address == x for i in ins))
            seen, todo = set(), [b]
            while todo:
                for n in self.fn.succ.get(todo.pop(), []):
                    if n not in seen:
                        seen.add(n)
                        todo.append(n)
            self.after[x] = {i.address for n in seen for i in self.fn.blocks[n]} | \
                {i.address for i in self.fn.blocks[b] if i.address > x}
        return self.after[x]

    def spoil(self, V, at):
        """A call or a store through a pointer: every slot an address taken so far reaches may have changed."""
        if self.frame is None:
            cover = [(-(1 << 30), 1)]
        else:
            cover = [(o, o + n if n >= 0 else (1 if o <= 0 else 1 << 30)) for o, n, x, _ in self.frame
                     if n == -2 or at in self.reachable(x)]
            if any(f[1] == -2 for f in self.frame):
                cover = [(-(1 << 30), 1 << 30)]
        for k in [k for k in V if isinstance(k, int) and any(lo - 4 < k < hi for lo, hi in cover)]:
            del V[k]

    @staticmethod
    def name(b, V, key):
        cls = {}
        for k in sorted(V, key=str):
            cls.setdefault(key(k), k)
        return {k: V[k] if V[k][0] == "c" and key(k)[-1] == V[k] else ("e", b, cls[key(k)]) for k in V}

    def run(self):
        fn = self.fn
        V = {r: ("i", r) for r in ("eax", "ecx", "edx", "ebx", "esi", "edi", "ebp")}
        V.update({4 * k: ("i", 4 * k) for k in range(1, 20)})
        states, todo, n = {fn.va: (V, 0, None)}, [fn.va], 0
        while todo:
            b = todo.pop()
            n += 1
            st = self.block(b, states[b]) if n < 20000 else None
            if n >= 20000:
                return {}
            if st is None:
                continue
            for t in fn.succ.get(b, []):
                old = states.get(t)
                if old is None:
                    V = self.name(t, st[0], lambda k: (st[0][k],))
                    states[t] = (V, st[1], st[2])
                    todo.append(t)
                    continue
                if old[1] != st[1]:
                    return {}
                both = {k: v for k, v in old[0].items() if k in st[0]}
                V = self.name(t, both, lambda k: (old[0][k], st[0][k]))
                new = (V, st[1], st[2] if st[2] == old[2] else None)
                if new != old:
                    states[t] = new
                    todo.append(t)
        pred = collections.Counter(t for b in fn.succ for t in set(fn.succ[b]))
        out, place = {}, lambda k: k if isinstance(k, str) else "s%d" % k
        for b, (V, _, _) in states.items():
            if pred[b] < 2 and b != fn.va:
                continue
            cls = {}
            for k in sorted(V, key=lambda k: (isinstance(k, str), k) if isinstance(k, str) else (False, str(k))):
                cls.setdefault(V[k], k)
            m = {place(k): list(v) if v[0] == "c" else place(cls[v]) for k, v in V.items()
                 if v[0] == "c" or cls[v] != k}
            if m and b != fn.va:
                out[str(b)] = m
        return out

    def block(self, b, st):
        V, esp, ebp = dict(st[0]), st[1], st[2]
        reg = lambda n: SUB.get(md.reg_name(n)) if n else None

        def slot(o):
            """The frame offset of a memory operand, None when it is no frame operand, "x" when indexed."""
            rb = md.reg_name(o.mem.base) if o.mem.base else None
            if rb == "esp" or rb == "ebp" and ebp is not None:
                return "x" if o.mem.index else (esp if rb == "esp" else ebp) + o.mem.disp
            return None

        def wipe(off, size):
            for k in [k for k in V if isinstance(k, int) and off - 4 < k < off + size]:
                del V[k]

        def value(o, at):
            if o.type == x86.X86_OP_IMM:
                if i.imm_offset and at + i.imm_offset in self.fn.img.relocs:
                    return ("v", at)                       # an address: another number in each link
                return ("c", o.imm & 0xffffffff)
            if o.type == x86.X86_OP_REG:
                r = reg(o.reg)
                if o.size == 4 and r in V:
                    return V[r]
            elif o.type == x86.X86_OP_MEM and o.size == 4:
                s = slot(o)
                if isinstance(s, int):
                    return V.setdefault(s, ("l", at, s))
            return ("v", at)

        for i in self.fn.blocks[b]:
            mn, ops, g, at = i.mnemonic, i.operands, set(i.groups), i.address
            if capstone.CS_GRP_CALL in g:
                t = target(i)
                c = self.conv.get("%08x" % t) if t is not None else None
                pops = c["pops"] if c else Flow.indirect_pops(self, i, b) if t is None else 0
                self.spoil(V, at)
                for r in (set(c["clobbers"]) | {"eax", "ecx", "edx"} - set(c.get("keeps", [])) if c
                          else {"eax", "ecx", "edx"}):
                    V[r] = ("v", at, r)
                for k in [k for k in V if isinstance(k, int) and (k < esp + pops or k < 0 and V[k][0] == "c" or
                                                                  k in self.pushed)]:
                    del V[k]                               # (the callee owns its argument dwords)
                esp += pops
                continue
            if capstone.CS_GRP_RET in g:
                return None
            if mn == "push":
                v = value(ops[0], at)
                esp -= 4
                wipe(esp, 4)
                V[esp] = v
                self.pushed.add(esp)
                continue
            if mn == "pop" and ops[0].type == x86.X86_OP_REG:
                r = reg(ops[0].reg)
                V[r] = V.get(esp, ("v", at))
                if r == "ebp":
                    ebp = None
                esp += 4
                continue
            names = [md.reg_name(o.reg) if o.type == x86.X86_OP_REG else None for o in ops]
            if mn == "leave":
                return None
            if names[:1] == ["esp"] and mn not in ("cmp", "test"):
                if mn in ("sub", "add") and ops[1].type == x86.X86_OP_IMM:
                    esp += ops[1].imm if mn == "add" else -ops[1].imm
                elif mn == "and":
                    esp &= ops[1].imm | ~0xffffffff if ops[1].imm >= 0 else ops[1].imm
                elif mn == "mov" and names[1] == "ebp" and ebp is not None:
                    esp = ebp
                elif mn == "lea" and md.reg_name(ops[1].mem.base) == "esp" and not ops[1].mem.index:
                    esp += ops[1].mem.disp
                elif mn == "lea" and md.reg_name(ops[1].mem.base) == "ebp" and ebp is not None:
                    esp = ebp + ops[1].mem.disp
                else:
                    return None
                for k in [k for k in V if isinstance(k, int) and k < esp]:
                    del V[k]
                continue
            if mn == "mov" and names == ["ebp", "esp"]:
                ebp = esp
                V.pop("ebp", None)
                continue
            if mn == "mov" and len(ops) == 2 and ops[0].size == 4:
                v = value(ops[1], at)
                if names[0]:
                    if reg(ops[0].reg) == "ebp":
                        ebp = None
                    V[reg(ops[0].reg)] = v
                    continue
                s = slot(ops[0])
                if isinstance(s, int):
                    wipe(s, 4)
                    V[s] = v
                    continue
            r_, w_ = ltcgconv.Func.access(i)
            if mn == "xor" and len(ops) == 2 and names[0] and names[0] == names[1] and ops[0].size == 4:
                V[reg(ops[0].reg)] = ("c", 0)
                continue
            if mn == "or" and names[0] and ops[0].size == 4 and ops[1].type == x86.X86_OP_IMM and \
                    ops[1].imm & 0xffffffff == 0xffffffff:
                V[reg(ops[0].reg)] = ("c", 0xffffffff)
                continue
            for o in ops:
                if o.type == x86.X86_OP_MEM and o.access & capstone.CS_AC_WRITE or \
                        o.type == x86.X86_OP_MEM and mn.startswith("f"):
                    s = slot(o)
                    if isinstance(s, int):
                        wipe(s, max(o.size, 4))
                    else:
                        self.spoil(V, at)
                        if s == "x":
                            for k in [k for k in V if isinstance(k, int)]:
                                del V[k]
            if mn.split()[0] in ("rep", "repe", "repne") or re.match(r"(movs|stos)[bwd]$", mn):
                self.spoil(V, at)
            for w in w_:
                V[w] = ("v", at, w)
                if w == "ebp":
                    ebp = None
        return V, esp, ebp


def analyse(img, conv):
    rows = [r for r in img.rows if r.get("flags") == "function" and r.get("size")]
    IMPORTS.clear()
    IMPORTS.update(import_pops(img))
    _c, funcs, _r = ltcgconv.table(img)                    # (it also finds the functions that never return)
    callers = collections.defaultdict(set)
    for va, f in funcs.items():
        for ins in f.blocks.values():
            for i in ins:
                t = target(i)
                if t in funcs and t != va and i.mnemonic in ("call", "jmp"):
                    callers[t].add(va)
    lib = {r["va"] for r in rows if "\\utc\\" not in (r.get("obj") or "").lower()}
    ext = {"%08x" % va: dict(args={}, frame=[], lost=va in lib) for va in funcs}
    todo = collections.deque(va for va in funcs if va not in lib)
    queued = set(todo)
    while todo:
        va = todo.popleft()
        queued.discard(va)
        fl = Flow(funcs[va], conv, ext)
        try:
            fl.run()
        except (IndexError, KeyError, TypeError, AttributeError):
            fl.lost = True
        new = dict(args={p: n for p, n in fl.out.items() if isinstance(p, str) and not p.startswith("fn:")},
                   frame=sorted([p[1], n, p[2], sorted(fl.uses[p])] for p, n in fl.out.items() if isinstance(p, tuple)), lost=fl.lost,
                   cb=sorted(fl.cb), wild=sorted(fl.wild), loads={str(o): sorted(s) for o, s in fl.loads.items()})
        for d in fl.deps:
            callers[d].add(va)
        k = "%08x" % va
        if new != ext[k]:
            up = new["args"] != ext[k]["args"] or new["lost"] != ext[k]["lost"] or \
                new["cb"] != ext[k].get("cb")
            ext[k] = new
            if up:
                for c in callers[va]:
                    if c not in queued and c not in lib:
                        queued.add(c)
                        todo.append(c)
    for va, f in funcs.items():
        if va not in lib:
            c = Copies(f, conv, ext["%08x" % va])
            c.pushed = set()
            try:
                ext["%08x" % va]["same"] = c.run()
            except (IndexError, KeyError, TypeError, AttributeError) as e:
                ext["%08x" % va]["same"] = {}
                ERR[repr(e)] += 1
    if ERR:
        print("copies:", dict(ERR))
    return ext


def main():
    ap = argparse.ArgumentParser(usage=__doc__)
    ap.add_argument("binary")
    ap.add_argument("--conv", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    from image import Image
    if a.binary.lower() == "c2.dll":
        img = Image("c2.dll")
    else:
        import linkside
        img = linkside.probe_image(a.binary)
    ext = analyse(img, json.load(open(a.conv)))
    json.dump(ext, open(a.out, "w"), indent=0, sort_keys=True)
    fr = [f[1] for e in ext.values() for f in e["frame"]]
    print("%d functions, %d given up; %d frame addresses taken, %d bounded; %d pointer arguments bounded, %d not -> %s" % (
        len(ext), sum(e["lost"] for e in ext.values()), len(fr), sum(n >= 0 for n in fr),
        sum(n >= 0 for e in ext.values() for n in e["args"].values()),
        sum(n < 0 for e in ext.values() for n in e["args"].values()), a.out))


if __name__ == "__main__":
    main()
