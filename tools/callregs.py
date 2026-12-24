"""callregs.py: what a function's own code says of its registers: which it is given a value in, and which it returns one in.

  entry_reads(img, va)   the registers among eax ecx edx ebx esi edi that some path reads before it writes them: the
                         registers it takes arguments in, whatever convention cl gave it. The calls and tail jumps it makes
                         count: a callee's own such registers are read there, where this function left them alone.
  edx_wanted(img, va)    does a call of the function, anywhere in the image, read the edx it comes back with?
  sets_edx(img, va)      does every path to a `ret` that sets eax set edx after its last call too (`cdq; ret`,
                         `mov edx, [eax+4]; mov eax, [eax]; ret`)? Then a caller that reads edx reads the high half of an
                         8-byte result. True / False.

What is no read: a save (_saves), `push ecx` (a dword of room: lift2il's callee_ecx
judges those), `xor r, r`, `or r, -1`, the fillers `mov edi, edi` and `lea ebx, [ebx]`, and the upper bytes a byte write
leaves in place (`mov al, [p]; push eax` pushes a byte). An indirect call or jump reads nothing here: its target is
not known."""
import re

REGS = ("eax", "ecx", "edx", "ebx", "esi", "edi")
WIDE = {"ax": "eax", "cx": "ecx", "dx": "edx", "bx": "ebx", "si": "esi", "di": "edi"}
LOW = {"al": "eax", "cl": "ecx", "dl": "edx", "bl": "ebx"}
HIGH = {"ah": "eax", "ch": "ecx", "dh": "edx", "bh": "ebx"}
SAVED = ("ebx", "esi", "edi", "ebp")
_FILL = re.compile(r"^(e\w\w), (?:\1|\[\1(?: \+ (?:0x)?0+)?\])$")


def unit(name):
    """(register, "l" / "h") a register name stands for: the low byte stands for the whole"""
    if name in HIGH:
        return HIGH[name], "h"
    r = LOW.get(name) or WIDE.get(name) or name
    return (r, "l") if r in REGS else None


def body(img, va, limit=0x1800, most=900):
    """The function's instructions as its jumps reach them: {address: (instruction, [the next ones], where a jump out of
    the function goes or None)}. The bool: every path was followed (no jump table, nothing that does not decode)."""
    import capstone.x86 as X
    out, todo, whole = {}, [va], True
    while todo:
        a = todo.pop()
        while a not in out:
            part = img.insns(a, 0x60)
            if not part or len(out) > most:
                whole = False
                break
            stop = False
            for i in part:
                if i.address in out:
                    stop = True
                    break
                m = i.mnemonic
                nx, far = [i.address + i.size], None
                if m == "ret" or m == "int3":
                    nx = []
                elif m[0] == "j" and i.operands:
                    t = i.operands[0]
                    if t.type == X.X86_OP_IMM:
                        t = t.imm & 0xFFFFFFFF
                        inside = va <= t < va + limit and not (m == "jmp" and _apart(img, i, t))
                        nx = ([] if m == "jmp" else nx) + ([t] if inside else [])
                        far = None if inside else t
                        if inside:
                            todo.append(t)
                    elif m == "jmp":
                        nx, whole = [], False if t.type == X.X86_OP_MEM and t.mem.index else whole
                out[i.address] = (i, nx, far)
                if not nx or m == "jmp":
                    stop = True
                    break
                a = i.address + i.size
            if stop:
                break
    return out, whole


def _apart(img, i, t):
    """Does the `jmp t` at i leave its function for one behind it: padding between them (`jmp f; int3 ..`)?"""
    if t < i.address:
        return False
    b = img.insns(i.address + i.size, 1) if t > i.address + i.size else None
    return bool(b) and b[0].mnemonic == "int3"


def _saves(img, code):
    """The registers whose `push` keeps the caller's value: popped in front of a `ret`, or changed by the function (or kept
    by a frame set up through fs:[0], whose pops are another function's). A `push esi` of a function that never changes
    esi passes it on."""
    out = {i.op_str for i, _n, _f in code.values() if i.mnemonic == "pop" and i.op_str in SAVED}
    order = sorted(code)
    for n, a in enumerate(order):
        i = code[a][0]
        if "fs:[0]" in i.op_str:
            return set(REGS) | {"ebp"}
        if i.mnemonic == "ret":
            while n and (code[order[n - 1]][0].mnemonic == "pop" or code[order[n - 1]][0].op_str == "esp, ebp" or
                         code[order[n - 1]][0].mnemonic == "leave"):
                n -= 1
                out.add(code[order[n]][0].op_str)
        elif i.mnemonic not in ("push", "pop", "call"):
            for r, _h in _effects(img, i, ())[1]:
                if r in SAVED:
                    out.add(r)
    return out


def _effects(img, i, popped):
    """(units read, units written) by one instruction, but for what a call's or jump's target does"""
    import capstone.x86 as X
    m, ops = i.mnemonic, i.operands
    if m.startswith(("pusha", "popa")):
        return set(), set()
    if m in ("push", "pop") and ops and ops[0].type == X.X86_OP_REG:
        r = i.op_str
        if m == "push" and (r in popped or r == "ecx"):
            return set(), set()
    if m in ("mov", "lea") and _FILL.match(i.op_str):
        return set(), set()
    rd, wr = i.regs_access()
    R = {unit(img.md.reg_name(x)) for x in rd} - {None}
    W = {unit(img.md.reg_name(x)) for x in wr} - {None}
    if m in ("test", "cmp"):                                  # (capstone misses one of them, and calls the other written)
        R |= {unit(img.md.reg_name(o.reg)) for o in ops if o.type == X.X86_OP_REG} - {None}
        W = set()
    elif len(ops) == 2 and ops[0].type == X.X86_OP_REG:
        d = unit(img.md.reg_name(ops[0].reg))
        if m in ("xor", "sub", "sbb") and ops[1].type == X.X86_OP_REG and ops[0].reg == ops[1].reg:
            R -= {d}
        if m in ("or", "and") and ops[1].type == X.X86_OP_IMM and ops[0].size == 4 and \
                ops[1].imm & 0xFFFFFFFF == (0xFFFFFFFF if m == "or" else 0):
            R -= {d}
        if m.startswith("cmov") and d:
            R.add(d)
            W -= {d}
    if m == "cdq":
        W -= {("eax", "l")}
    if m == "lock cmpxchg":
        R.add(("eax", "l"))
    byte = {unit(img.md.reg_name(o.reg)) for o in ops if o.type == X.X86_OP_REG and o.size == 1}
    W |= {(r, "h") for r, h in W if h == "l" and (r, h) not in byte}          # (a whole register: its second byte too)
    return R, W


def dead_store(code, a):
    """Is what the mov at a stores in the frame overwritten by the next instruction? (it reads nothing then)"""
    i, nx, _far = code[a]
    j = code.get(nx[0], (None,))[0] if len(nx) == 1 else None
    return i.mnemonic == "mov" and j is not None and j.mnemonic == "mov" and i.operands[0].type == 3 and i.operands[1].type == 1 and \
        i.op_str.split(", ")[0] == j.op_str.split(", ")[0] and "esp" in i.op_str and j.operands[1].type != 3


def entry_reads(img, va, deep=4):
    cache = img.__dict__.setdefault("_entry_reads", {})
    if va in cache:
        return cache[va]
    cache[va] = frozenset()                                   # (a recursive call adds nothing)
    try:
        code, _whole = body(img, va)
    except Exception:
        return cache[va]
    popped = _saves(img, code)
    gen, kill = {}, {}
    cut = False
    for a, (i, _nx, far) in code.items():
        R, W = _effects(img, i, popped)
        if dead_store(code, a):
            R = set()
        t = far
        if i.mnemonic == "call":
            W = W | {(r, h) for r in ("eax", "ecx", "edx") for h in "lh"}
            t = i.operands[0].imm & 0xFFFFFFFF if i.operands[0].type == 2 else None
        if t is not None:
            if deep:
                R = R | {(r, "l") for r in entry_reads(img, t, deep - 1)}
            else:
                cut = True
        gen[a], kill[a] = R, W
    live = {a: set(g) for a, g in gen.items()}
    order, changed = sorted(code, reverse=True), True
    while changed:
        changed = False
        for a in order:
            new = set(gen[a])
            for n in code[a][1]:
                new |= live.get(n, set()) - kill[a]
            if new != live[a]:
                live[a], changed = new, True
    got = frozenset(r for r, _h in live.get(va, ()))
    if cut and not got:
        del cache[va]                                         # (asked from nearer it may say more)
        return got
    cache[va] = got
    return got


def sets_edx(img, va):
    cache = img.__dict__.setdefault("_sets_edx", {})
    if va in cache:
        return cache[va]
    cache[va] = False
    try:
        code, whole = body(img, va)
    except Exception:
        return False
    if not whole or not code:
        return False
    import capstone.x86 as X
    #   state before each instruction: which of eax / edx holds a value this function put there ("both", or less), over
    #   every path: the meet is the weakest
    state, todo, rets = {va: frozenset()}, [va], []
    while todo:
        a = todo.pop()
        if a not in code:
            return False
        i, nx, far = code[a]
        s = set(state[a])
        _R, W = _effects(img, i, ())
        if i.mnemonic == "call":
            t = i.operands[0].imm & 0xFFFFFFFF if i.operands[0].type == X.X86_OP_IMM else None
            s = {"eax", "edx"} if t is not None and t != va and sets_edx(img, t) else {"eax"}
        elif far is not None and i.mnemonic == "jmp":
            rets.append(far != va and sets_edx(img, far))
            continue
        else:
            s |= {r for r, _h in W if r in ("eax", "edx")}
        if i.mnemonic == "ret":
            rets.append("edx" in s and "eax" in s)
        for n in nx:
            new = frozenset(s) if n not in state else state[n] & s
            if n not in state or new != state[n]:
                state[n] = new
                todo.append(n)
    cache[va] = bool(rets) and all(rets)
    return cache[va]


def sites(img, va):
    """The addresses of the image's `call va`"""
    got = img.__dict__.get("_call_sites")
    if got is None:
        import callees
        secs = list(callees.code_sections(img)) if getattr(img, "pe", None) is not None else []      # (a function's bytes alone)
        spans = [(a, a + len(c)) for a, c in secs]
        got = {}
        for a, c in secs:
            for x in re.finditer(rb"\xe8(?=(.{4}))", c, re.S):
                t = (a + x.start() + 5 + int.from_bytes(x.group(1), "little")) & 0xFFFFFFFF
                if any(lo <= t < hi for lo, hi in spans):
                    got.setdefault(t, []).append(a + x.start())
        img._call_sites = got
    return got.get(va, ())


def edx_wanted(img, va, most=40):
    for a in sites(img, va)[:most]:
        for i in (img.insns(a + 5, 0x60) or ())[:24]:
            if i.mnemonic in ("call", "ret", "jmp", "int3"):
                break
            R, W = _effects(img, i, ())
            if ("edx", "l") in R:
                return True
            if ("edx", "l") in W:
                break
    return False
