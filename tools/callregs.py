"""callregs.py: what a function's own code says of its registers: which it is given a value in, and which it returns one in.

  entry_reads(img, va)   the registers among eax ecx edx ebx esi edi that some path reads before it writes them: the
                         registers it takes arguments in, whatever convention cl gave it. The calls and tail jumps it makes
                         count: a callee's own such registers are read there, where this function left them alone.
  returns64(img, va)     does the function return 8 bytes in edx:eax? Its own code first (sets_edx, edx_for_return), then
                         what its callers read (edx_wanted). True / False.
  edx_wanted(img, va)    does a call of the function, anywhere in the image, read the edx it comes back with?
  sets_edx(img, va)      does every path to a `ret` that sets eax set edx after its last call too (`cdq; ret`,
                         `mov edx, [eax+4]; mov eax, [eax]; ret`)? Then a caller that reads edx reads the high half of an
                         8-byte result. True / False / None: only if a call whose callee cannot be read sets it.
  writes(img, va, r)     does a call of the function change register r? True / False / None when that cannot be seen. A call
                         through a pointer or an import changes eax, ecx and edx: cl knows no better.

What is no read: a save (_saves), a `push ecx` that makes room (_ecx_passed; one in front of the first branch counts as
that: lift2il's callee_ecx judges those), `xor r, r`, `or r, -1`, the fillers `mov edi, edi` and `lea ebx, [ebx]`, and the upper bytes a byte write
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


def body(img, va, limit=0x1800, most=5000):
    """The function's instructions as its jumps reach them: {address: (instruction, [the next ones], where a jump out of
    the function goes or None)}. The bool: every path was followed (each jump table read, nothing that does not decode)."""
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
                        if m != "jmp" and va + limit <= t < va + 0x10000 and limit < 0x10000:
                            return body(img, va, 0x10000, 20000)     # (a branch stays in its function: a long one)
                        inside = va <= t < va + limit and not (m == "jmp" and _apart(img, i, t))
                        nx = ([] if m == "jmp" else nx) + ([t] if inside else [])
                        far = None if inside else t
                        if inside:
                            todo.append(t)
                    elif m == "jmp":
                        nx = []
                        if t.type == X.X86_OP_MEM and t.mem.index:
                            nx = table(img, i, va, limit)
                            todo += nx
                            whole = whole and bool(nx)
                out[i.address] = (i, nx, far)
                if not nx or m == "jmp":
                    stop = True
                    break
                a = i.address + i.size
            if stop:
                break
    return out, whole


def table(img, i, va, limit=0x1800):
    """The places the table jump i (`jmp dword ptr [r*4 + T]`) of the function at va goes to: the dwords from T on that
    are addresses of the function's code, in either order of code and table. [] when there is no such table."""
    m = i.operands[0].mem
    if m.base or m.scale != 4 or not getattr(img, "off", None):
        return []
    import calleefacts
    out, a, most = [], m.disp & 0xFFFFFFFF, calleefacts.cases(img, i)
    while len(out) < most:
        o = img.off(a)
        t = int.from_bytes(img.data[o:o + 4], "little") if o is not None else 0
        if va + limit <= t < va + 0x40000:                     # (a function longer than what is read here)
            return []
        if not va <= t < va + limit or a in out:               # (the table's end: padding, code, another function's address)
            break
        out.append(t)
        a += 4
    return sorted(set(out))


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


def _room_back(code):
    """Does the function give room on the stack back in front of a ret (`add esp, 8`, `pop ecx`, `mov esp, ebp`, `leave`), or
    has it no ret to tell by? If not, each dword it pushed and no pop of a saved register takes went to a call."""
    pre = {}
    for a, (_i, nx, _far) in code.items():
        for n in nx:
            pre.setdefault(n, a)
    rets = [a for a, (i, _nx, _far) in code.items() if i.mnemonic == "ret"]
    for a in rets:
        a = pre.get(a)
        while a is not None:
            i = code[a][0]
            if i.mnemonic == "leave" or i.op_str.startswith("esp, ") or i.mnemonic == "pop" and i.op_str in ("eax", "ecx", "edx"):
                return True
            if i.mnemonic in ("push", "call") or i.mnemonic[0] == "j" and i.mnemonic != "jmp":
                break
            a = pre.get(a)
    return not rets


def _reaches_call(code, a):
    """Can the dword pushed at a still lie there at a call? Not when a pop takes it first (`push ecx; ..; cpuid; ..; pop ecx`
    around inline assembly), nor in a function that saves ecx itself and calls nothing (__chkstk)."""
    seen, todo = set(), [(n, 0) for n in code[a][1]]
    while todo:
        n, d = todo.pop()
        if (n, d) in seen or n not in code or len(seen) > 4000:
            continue
        seen.add((n, d))
        i, nx, _far = code[n]
        if i.mnemonic == "call" or i.mnemonic == "jmp" and not nx:
            return True
        if i.mnemonic == "pop":
            if not d:
                continue
            d -= 1
        d += i.mnemonic == "push"
        todo += [(x, d) for x in nx]
    return False


def _ecx_passed(code, va):
    """The places of `push ecx` that push ecx's value: behind the function's first branch or call (in front of it one makes
    room for a local, unless nothing gives that back: `mov eax, [edi]; push 2; push ecx; mov ecx, edi; call [eax+48]; ret`,
    Spore 00e4efb0; not behind a `sub esp`, which made all of it), with nothing stored to that dword before the next call (`push ecx; fstp dword ptr [esp]`)."""
    first, a = set(), va
    while a in code and a not in first:
        first.add(a)
        i, nx, _far = code[a]
        a = nx[0] if len(nx) == 1 and i.mnemonic != "call" and not (i.mnemonic == "sub" and i.op_str.startswith("esp, ")) else None
    out = set()
    if any(code[a][0].mnemonic == "push" and code[a][0].op_str == "ecx" for a in first) and not _room_back(code):
        first = set()
    for a, (i, nx, _far) in code.items():
        if i.mnemonic == "push" and i.op_str == "ecx" and a not in first:
            n, room = nx[0] if nx else None, False
            for _ in range(8):
                j = code.get(n)
                if j is None or j[0].mnemonic in ("push", "pop", "call", "ret") or j[0].mnemonic[0] == "j":
                    break
                room = room or j[0].op_str.endswith(", esp") or bool(re.match(r"\w+ ptr \[esp\]", j[0].op_str)) and j[0].mnemonic not in ("cmp", "test", "fld")
                n = j[1][0] if j[1] else None
            if not room and _reaches_call(code, a):
                out.add(a)
    return out


def _effects(img, i, popped):
    """(units read, units written) by one instruction, but for what a call's or jump's target does. (Kept with the
    instruction: not to be changed.)"""
    if i.mnemonic == "push" and (i.op_str in popped or i.op_str == "ecx") or i.mnemonic in ("pushal", "popal"):
        return frozenset(), frozenset()
    got = i.__dict__.get("_callregs_effects")
    if got is None:
        got = i.__dict__["_callregs_effects"] = tuple(map(frozenset, _effects_of(img, i)))
    return got


def _effects_of(img, i):
    import capstone.x86 as X
    m, ops = i.mnemonic, i.operands
    if m.startswith(("pusha", "popa")):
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
        if m in ("or", "and") and ops[1].type == X.X86_OP_IMM and (ops[1].imm + (m == "or")) % (1 << 8 * ops[0].size) == 0:
            R -= {d}
        if m.startswith("cmov") and d:
            R.add(d)
            W -= {d}
    if m == "cdq":
        W -= {("eax", "l")}
    if m == "cpuid":
        R -= {("ecx", "l"), ("ecx", "h")}                     # (the subleaf, where the function sets it: no argument)
    if m == "lock cmpxchg":
        R.add(("eax", "l"))
    byte = {unit(img.md.reg_name(o.reg)) for o in ops if o.type == X.X86_OP_REG and o.size == 1}
    W |= {(r, "h") for r, h in W if h == "l" and (r, h) not in byte}          # (a whole register: its second byte too)
    return R, W


def once(name, meanwhile):
    """f(img, va) asked once per function. A cycle of calls that comes back to a function still being asked gets `meanwhile`,
    and what rests on that is not kept (it would be the answer of whoever asked first, another one in another order)."""
    def deco(f):
        def g(img, va):
            st = img.__dict__.setdefault(name, {"done": {}, "busy": {}, "low": 99})
            done, busy = st["done"], st["busy"]
            if va in done:
                return done[va]
            if va in busy or len(busy) > 8:
                st["low"] = min(st["low"], busy.get(va, -1))
                return meanwhile
            busy[va] = at = len(busy)
            before, st["low"] = st["low"], 99
            try:
                got = f(img, va)
            finally:
                del busy[va]
                low, st["low"] = st["low"], min(before, st["low"] if st["low"] < at else 99)
            if low >= at:
                done[va] = got
            return got
        g.__doc__ = f.__doc__
        return g
    return deco


def dead_store(code, a):
    """Is what the mov at a stores in the frame overwritten by the next instruction? (it reads nothing then)"""
    i, nx, _far = code[a]
    j = code.get(nx[0], (None,))[0] if len(nx) == 1 else None
    return i.mnemonic == "mov" and j is not None and j.mnemonic == "mov" and i.operands[0].type == 3 and i.operands[1].type == 1 and \
        i.op_str.split(", ")[0] == j.op_str.split(", ")[0] and "esp" in i.op_str and j.operands[1].type != 3


def entry_reads(img, va):
    cache = img.__dict__.setdefault("_entry_reads", {})
    if va not in cache:
        cache[va] = frozenset(r for r in REGS if _entry_read(img, va, r))
    return cache[va]


def _entry_read(img, va, r):
    """Does r as the caller left it reach a read, in the function at va or in one it calls before r is written? The calls
    are followed level by level, so the answer does not depend on what was asked before: eax, ecx and edx through any
    number that is found in practice (a call ends them, so few are), the others, which nearly every function leaves
    alone, through 4."""
    seen, level = {va}, [va]
    for _n in range(16 if r in ("eax", "ecx", "edx") else 5):
        below = []
        for a in level:
            read, calls = _entry_walk(img, a, r)
            if read:
                return True
            below += calls
        level = [t for t in dict.fromkeys(below) if t not in seen]
        seen.update(level)
        if not level or len(seen) > 400:
            break
    return False


def entry_to_pointer(img, va, r):
    """Does r as the caller left it reach a call or a tail jump through a register or a field, in the function at va or in one
    it calls: a function that may read it (`mov eax, [esp+4]; call eax`)? A switch's jump is none, nor `call [import]`."""
    seen, level = {va}, [va]
    for _n in range(16):
        below = []
        for a in level:
            code, own = _entry_own(img, a)
            done, todo = set(), [a]
            while todo:
                x = todo.pop()
                if x in done or x not in own:
                    continue
                done.add(x)
                i, nx = code[x][0], code[x][1]
                if (i.mnemonic == "call" or i.mnemonic == "jmp" and not nx) and i.operands and (
                        i.operands[0].type == 1 or i.operands[0].type == 3 and i.operands[0].mem.base):
                    return True
                if own[x][2] is not None:
                    below.append(own[x][2])
                if (r, "l") not in own[x][1]:
                    todo += nx
        level = [t for t in dict.fromkeys(below) if t not in seen]
        seen.update(level)
        if not level or len(seen) > 400:
            break
    return bool(level)


def _entry_walk(img, va, r):
    """(is r read in the function's own code before it is written, the functions called with it still there)"""
    cache = img.__dict__.setdefault("_entry_walk", {})
    if (va, r) in cache:
        return cache[va, r]
    code, own = _entry_own(img, va)
    seen, todo, calls = set(), [(va, frozenset("lh"))], {}
    while todo:
        a, left = todo.pop()
        if (a, left) in seen or a not in own:
            continue
        seen.add((a, left))
        R, W, t = own[a]
        if any((r, h) in R for h in left):
            cache[va, r] = True, ()
            return cache[va, r]
        if t is not None and "l" in left:
            calls[t] = True
        left = frozenset(h for h in left if (r, h) not in W)
        if left:
            todo += [(n, left) for n in code[a][1]]
    cache[va, r] = False, tuple(sorted(calls))
    return cache[va, r]


def bounded(img, name, most):
    """The memo `name` of img for what keeps a function's code: emptied at `most` functions. A run over 6,000 functions held
    3 GB of decoded instructions."""
    cache = img.__dict__.setdefault(name, {})
    if len(cache) >= most:
        cache.clear()
    return cache


def _entry_own(img, va):
    """(the code, {address: (reads, writes, the function called there)})"""
    cache = img.__dict__.setdefault("_entry_own", {})
    if va in cache:
        return cache[va]
    cache = bounded(img, "_entry_own", 200)
    try:
        code, _whole = body(img, va)
    except Exception:
        cache[va] = {}, {}
        return cache[va]
    popped = _saves(img, code)
    pushed = _ecx_passed(code, va)
    own = {}
    for a, (i, _nx, far) in code.items():
        R, W = _effects(img, i, popped)
        if dead_store(code, a):
            R = set()
        if a in pushed:
            R = R | {("ecx", "l")}
        t = far
        if i.mnemonic == "call":
            W = W | {(r, h) for r in ("eax", "ecx", "edx") for h in "lh"}
            t = i.operands[0].imm & 0xFFFFFFFF if i.operands[0].type == 2 else None
            if t is not None and hasattr(img, "is_code"):
                import ehtables
                if ehtables.runtime_prolog(img, t):           # (__SEH_prolog and its like change eax alone)
                    W, t = W - {(r, h) for r in ("ecx", "edx") for h in "lh"}, None
        own[a] = R, W, t if t != va else None                 # (a recursive call adds nothing)
    for a in _kept_at_entry(code, own, va):
        own[a] = frozenset(), own[a][1], own[a][2]
    cache[va] = code, own
    return cache[va]


def _kept_at_entry(code, own, va):
    """The pushes before the first jump or call whose register a pop there gives its value back, which is then written before
    it is read (`push eax; push ecx; ..; cpuid; ..; pop ecx; pop eax` around inline assembly): no reads of an argument."""
    line, a = [], va
    while a in code and code[a][0].mnemonic[0] != "j" and code[a][0].mnemonic not in ("call", "ret"):
        line.append(a)
        if len(code[a][1]) != 1 or len(line) > 60:
            break
        a = code[a][1][0]
    got, st = set(), []
    for a in line:
        i = code[a][0]
        if i.mnemonic == "push":
            st.append(a)
        elif i.op_str.startswith("esp") or i.mnemonic == "pop" and not st:
            st = []
        elif i.mnemonic == "pop":
            b, r = st.pop(), i.op_str
            if code[b][0].op_str != r or r not in REGS:
                continue
            todo, seen = list(code[a][1]), set()
            while todo:
                x = todo.pop()
                if x in seen or x not in own:
                    continue
                seen.add(x)
                if own[x][2] is not None or any(q == r for q, _h in own[x][0]):
                    break                                     # (or it goes on to a call that may read it)
                if (r, "l") not in own[x][1] or (r, "h") not in own[x][1]:
                    todo += code[x][1]
            else:
                got.add(b)
    return got


def _ends(img, va):
    """Where the eax and the edx come from that the function ends with: ({end: (writes of eax, writes of edx)}, a write's
    address each, "entry" where there is none; the writes of edx something in the function reads; its code). None when a path
    cannot be followed."""
    cache = img.__dict__.setdefault("_ends", {})
    if va not in cache:
        try:
            code, whole = body(img, va)
        except Exception:
            code, whole = {}, False
        got = _ends_of(img, va, code) if whole and code else None
        bounded(img, "_ends", 200)[va] = got
        return got
    return cache[va]


def _ends_of(img, va, code):
    import capstone.x86 as X
    none = frozenset()
    state, todo, read, half, ends = {va: (frozenset(["entry"]),) * 2}, [va], set(), set(), {}
    while todo:
        a = todo.pop()
        i, nx, far = code.get(a, (None, (), None))
        if i is None:
            return None
        m, s = i.mnemonic, list(state[a])
        R, W = _effects(img, i, ())
        if m == "call" or m == "jmp" and (far is not None or not nx):
            t = i.operands[0].imm & 0xFFFFFFFF if i.operands[0].type == X.X86_OP_IMM else None
            if any(d != "entry" and d not in read and code[d][0].mnemonic != "call" for d in s[1]) and (
                    t is None or "edx" in entry_reads(img, t)):
                read |= s[1]                                  # (or may: a call through a pointer)
            s = [frozenset([a])] * 2
            if m == "jmp":
                ends[a] = s
        else:
            if any(r == "edx" for r, _h in R):
                read |= s[1]
            if any(r == "eax" for r, _h in R):
                half |= s[0]
            for n, r in enumerate(("eax", "edx")):
                if (r, "h") in W and not (m == "cdq" and r == "eax"):
                    s[n] = frozenset([a])
                elif (r, "l") in W:
                    s[n] = s[n] | {a}
        if m == "ret":
            ends[a] = s
        for n in nx:
            old = state.get(n, (none, none))
            new = (s[0] | old[0], s[1] | old[1])
            if n not in state or new != old:
                state[n] = new
                todo.append(n)
    # (`rdtsc; mov [m], eax`: the low half was all it was for)
    read |= {a for a in half if a != "entry" and code[a][0].mnemonic in ("rdtsc", "rdmsr", "rdpmc")}
    return {a: tuple(s) for a, s in ends.items()}, read, code


def _target(i):
    """the function a call or jump names, None through a pointer"""
    return i.operands[0].imm & 0xFFFFFFFF if i.operands[0].type == 2 else None


@once("_sets_edx", None)                                      # (a function that calls itself: as its other paths say)
def sets_edx(img, va):
    E = _ends(img, va)
    least = True
    if not E or not E[0] or any("entry" in s for ends in E[0].values() for s in ends):
        least = False
    else:
        ends, _read, code = E
        for a in sorted({a for _x, d in ends.values() for a in d}):
            i = code[a][0]
            if i.mnemonic in ("call", "jmp"):
                t = _target(i)
                got = None if t is None or t == va else sets_edx(img, t)
                least = False if got is False else least if got else None
                if least is False:
                    break
    return least


def edx_for_return(img, va):
    """Is the edx that reaches the function's rets there for its caller? "own": some instruction puts a value there that
    nothing in the function reads, which no compiler does for less than a result (`mov edx, [m+4]`, `cdq`, `adc edx, 0`, a
    one-operand mul or imul; not the remainder a division leaves). "passed": at every ret edx and eax both are what one
    callee that returns 8 bytes, or one rdtsc / rdmsr / rdpmc, left there. None: neither."""
    E = _ends(img, va)
    if not E:
        return None
    ends, read, code = E

    def tested(a):
        """Is the instruction there for its flags (`dec edx; je`: cl /O1's switch counts its operand down)?"""
        seen, todo = set(), list(code[a][1]) if code[a][0].mnemonic in ("dec", "inc", "sub", "add", "and", "or", "xor") else []
        while todo:
            q = todo.pop()
            if q in seen or q not in code:
                continue
            seen.add(q)
            m = code[q][0].mnemonic
            if m[0] == "j" and m != "jmp" or m.startswith(("set", "cmov")) or m in ("adc", "sbb"):
                return True
            if m in ("mov", "lea", "push", "pop", "jmp", "movzx", "movsx"):
                todo += code[q][1]
        return False

    def own(a):
        i = code[a][0]
        m, ops = i.mnemonic, i.operands
        if a in read:
            return False
        if m in ("mul", "imul") and len(ops) == 1:            # (`mul r; seto cl`: operator new[]'s overflow check)
            return ops[0].size == 4 and not any(x.mnemonic in ("seto", "setno", "jo", "jno") for x in
                                                img.insns(a + i.size, 0x10)[:4])
        if tested(a):
            return False
        return m == "cdq" or m != "pop" and bool(ops) and ops[0].type == 1 and img.md.reg_name(ops[0].reg) == "edx"

    def passed(a):
        i = code[a][0]
        return a not in read and (i.mnemonic in ("rdtsc", "rdmsr", "rdpmc") or i.mnemonic in ("call", "jmp") and
                                  _target(i) not in (None, va) and returns64(img, _target(i)))
    def byte(a):
        """`mov al, 1`, `xor al, al`, `sete al`: a bool"""
        i = code[a][0]
        ops = i.operands
        return (i.mnemonic in ("mov", "xor", "sub") or i.mnemonic.startswith("set")) and bool(ops) and ops[0].type == 1 and \
            img.md.reg_name(ops[0].reg) == "al" and (i.mnemonic not in ("xor", "sub") or ops[0].reg == ops[1].reg)
    # (an instruction may be left without a reader, `add edx, 14h`, the high half of a test of flags: what the other ends have
    # there tells. A callee's leftovers are nobody's result, nor is an edx beside a bool)
    if any(own(a) for _x, d in ends.values() for a in d if a != "entry") and not any(
            code[a][0].mnemonic in ("call", "jmp") and not passed(a) for _x, d in ends.values() for a in d if a != "entry") and not any(
            byte(a) for x, _d in ends.values() for a in x if a != "entry"):
        return "own"
    return "passed" if ends and all(x == d and all(a != "entry" and passed(a) for a in d) for x, d in ends.values()) else None


@once("_returns64", False)
def returns64(img, va):
    s = sets_edx(img, va)
    if s is False:
        return False
    got = s and edx_for_return(img, va)
    if got == "passed":                                       # (or it calls a function whose result it does not want)
        import callers
        got = callers.returns(img, va) not in ("void", "byte")
    return bool(got) or edx_wanted(img, va)


def writes(img, va, r, deep=12):
    """Does the function at va, or one it calls, write r? None: cannot tell (a call through a pointer, or too deep)"""
    cache = img.__dict__.setdefault("_writes", {})
    if (va, r) not in cache:
        seen, level, got = {va}, [va], False
        while level and got is not True:
            here = [_writes(img, a, r) for a in level]
            got = True if any(g for g, _s in here) else None if any(g is None for g, _s in here) else got
            level = [t for t in dict.fromkeys(t for _g, s in here for t in s) if t not in seen]
            seen.update(level)
            deep -= 1
            if level and deep < 0 and got is False:
                got = None
            if deep < 0:
                break
        cache[va, r] = got
    return cache[va, r]


def _writes(img, va, r):
    """(does the code at va itself write r, the functions it calls)"""
    cache = img.__dict__.setdefault("_writes_own", {})
    if (va, r) in cache:
        return cache[va, r]
    try:
        code, whole = body(img, va, 0x2000, 3000)
    except Exception:
        code, whole = {}, False
    first = code.get(va, (None,))[0]
    kept = first is not None and first.mnemonic == "push" and first.op_str == r and any(
        i.mnemonic == "pop" and i.op_str == r for i, _n, _f in code.values())       # (__chkstk: `push ecx; ..; pop ecx`)
    subs, got = [], False if whole and code else None
    for i, nx, far in code.values():
        if i.mnemonic == "call" or i.mnemonic == "jmp" and (far is not None or not nx):
            t = i.operands[0].imm & 0xFFFFFFFF if i.operands[0].type == 2 else None
            if t is None:
                got = got if r not in ("eax", "ecx", "edx") else None if i.mnemonic == "jmp" and i.operands[0].type == 3 and \
                    i.operands[0].mem.index else True
                if got:
                    break
            elif t != va:
                subs.append(t)
        elif not kept and i.mnemonic != "push" and any(x == r for x, _h in _effects(img, i, ())[1]):
            got = True
            break
    cache[va, r] = got, subs
    return cache[va, r]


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
        seen, todo = set(), [a + 5]
        while todo and len(seen) < 60:
            a = todo.pop()
            for i in (img.insns(a, 0x60) or ())[:24]:
                m = i.mnemonic
                if i.address in seen or m in ("call", "ret", "int3"):
                    break
                seen.add(i.address)
                if m[0] == "j":
                    # (not back to a loop's head, where edx is what the loop left there or nothing: `or edi, -1; or edx, edi`)
                    if i.operands and i.operands[0].type == 2 and (i.operands[0].imm & 0xFFFFFFFF) > i.address:
                        todo.append(i.operands[0].imm & 0xFFFFFFFF)
                    if m == "jmp":
                        break
                    continue
                R, W = _effects(img, i, ())
                if ("edx", "l") in R or ("edx", "h") in R:
                    return True
                if ("edx", "l") in W or m == "cdq":
                    break
    return False
