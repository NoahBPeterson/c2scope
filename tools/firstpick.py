"""firstpick.py: which version of a lift goes first (il2c_lift.unit's last step).

unit() writes some hundreds of versions of a function and lbench compiles them in order until one matches. The order
was the order the rules were written in; a solved function matched at about its 40th version (median). Each rule here
moves versions to the front when the original's machine code (lf.ins), or the shape the lifter read from it, says
that this version is the source's. Nothing is added or removed: order(vs, ..) returns the same versions.

A rule is (name, why, function). The function gets the versions and the evidence and returns the indexes to put first
(best first), or nothing. L2C_FIRSTPICK=0 turns the file off, L2C_FP_<NAME>=0 one rule. L2C_FP_LOG=FILE appends one
JSON line per function: the rules that fired and the first version before and after (how often each rule fires).
"""
import json
import os
import textre as re


# off unless asked for (L2C_FP_<NAME>=1): nest lost 9 first matches on the small benchmark for 1; framepad moved no
# match on the small benchmark or the 1,000 learning functions (its one known gain, 008a76e0, is outside both)
TRIAL = {"nest", "framepad"}


def _on(name):
    return os.environ.get("L2C_FP_" + name.upper(), "0" if name in TRIAL else "1") == "1"


def tags(name):
    """The steps a version's name lists: 'regs+keepread>bump>nest' -> ['regs', 'keepread', 'bump', 'nest']."""
    return re.split(r"[+>]", name)


def last(name):
    return tags(name)[-1]


class Ev:
    """What the original's instructions show, each computed once."""

    def __init__(self, lf):
        self.lf = lf
        self.ins = list(getattr(lf, "ins", None) or [])
        self._c = {}

    def code(self, va):
        """May va be a function's address? (True where the image does not say)"""
        img = getattr(self.lf, "img", None)
        try:
            return img.is_code(va) if hasattr(img, "is_code") else True
        except Exception:
            return True

    def get(self, key, fn):
        if key not in self._c:
            try:
                self._c[key] = fn(self.ins)
            except Exception:
                self._c[key] = None
        return self._c[key]


# ---- /Od -------------------------------------------------------------------------------------------------------

def xadd_pointer_first(ins):
    """How many `lock xadd [p], r` have r's constant loaded after p was computed (`mov ecx, [ebp+8]; add ecx, 4;
    mov edx, 1; lock xadd [ecx], edx`), and how many the other way round. cl /Od evaluates a call's arguments right
    to left, so _InterlockedExchangeAdd(p, 1) loads the 1 first; _InterlockedIncrement(p) has only p and makes its 1
    last."""
    after = before = 0
    for k, i in enumerate(ins):
        if i.mnemonic not in ("lock xadd", "xadd") and not (i.mnemonic == "lock" and "xadd" in i.op_str):
            continue
        ops = [x.strip() for x in i.op_str.replace("xadd", "").split(",")]
        if len(ops) != 2:
            continue
        r = ops[1]
        p = ins[k - 1] if k else None
        if p is not None and p.mnemonic in ("mov", "or") and p.op_str.replace(" ", "") in (
                "%s,1" % r, "%s,0xffffffff" % r, "%s,-1" % r):
            after += 1
        else:
            before += 1
    return after, before


def od_incr(vs, ev):
    """/Od: `lock xadd` with its 1 loaded last is _InterlockedIncrement / Decrement (incr), not ExchangeAdd(p, 1)."""
    got = ev.get("xadd", xadd_pointer_first)
    if not got or not got[0] or got[1]:
        return []
    return [k for k, (n, _t) in enumerate(vs) if "incr" in tags(n)]


def od_newt(vs, ev):
    """/Od: a pointer tested, constructed and copied to a temporary nobody reads, with the 0 stored on the other
    side: the lifter reads this shape only where cl /Od left the temporary of `p ? (ctor, p) : 0` (new_temps)."""
    return [k for k, (n, _t) in enumerate(vs) if "newt" in tags(n)]


OD_RULES = [("incr", od_incr), ("newt", od_newt)]


# ---- /O2: what the instructions show -----------------------------------------------------------------------------

SAVED = ("ebx", "esi", "edi", "ebp")
R32 = ("eax", "ecx", "edx") + SAVED
LOW = {"ebx": "bl", "eax": "al", "ecx": "cl", "edx": "dl"}
JCC = ("je", "jne", "jl", "jle", "jg", "jge", "jb", "jbe", "ja", "jae", "js", "jns", "jp", "jnp", "jo", "jno")


def _ops(i):
    return [x.strip() for x in i.op_str.split(",")]


def _epilogue_after(ins, k):
    """Is ins[k+1..] only pops / stack adjustment up to a ret?"""
    for j in ins[k + 1:k + 8]:
        if j.mnemonic == "ret":
            return True
        if j.mnemonic == "pop" or j.mnemonic in ("add", "mov", "lea") and _ops(j)[0] == "esp" or j.mnemonic == "leave":
            continue
        return False
    return False


def zero_saved_returned(ins):
    """The saved registers that are cleared with `xor r, r` and whose value (or r + k) goes to eax right before a
    return: `int r = 0; .. return r;`, one result variable (codegen.md "A zero in a callee-saved register held over
    calls and returned"). Returns written `return 0;` each get their own `xor eax, eax`."""
    zeroed = {_ops(i)[0] for i in ins if i.mnemonic == "xor" and len(_ops(i)) == 2 and _ops(i)[0] == _ops(i)[1] and
              _ops(i)[0] in SAVED}
    out = set()
    for k, i in enumerate(ins):
        o = _ops(i)
        if len(o) != 2 or o[0] not in ("eax", "al") or not _epilogue_after(ins, k):
            continue
        for r in zeroed:
            if i.mnemonic == "mov" and o[1] in (r, LOW.get(r)) or i.mnemonic == "lea" and re.match(
                    r"^\[%s [-+] (?:0x)?[0-9a-f]+\]$" % r, o[1]):
                out.add(r)
    return sorted(out)


def mov_under_flags(ins):
    """How often a register is set between a compare and its jump, and set again right after the jump, which skips
    only that (`test al, al; mov eax, A; jne L; mov eax, B; L:`): c2's code for `if (c) x = A; else x = B;`. With
    `x = A; if (!c) x = B;` in the source the first store stands before the compare's own operands are made."""
    n = 0
    for k, c in enumerate(ins):
        if c.mnemonic not in ("test", "cmp"):
            continue
        q, regs = k + 1, set()
        while q < len(ins) and q <= k + 4 and ins[q].mnemonic in ("mov", "lea"):
            if "[" not in _ops(ins[q])[0]:
                regs.add(_ops(ins[q])[0])
            q += 1
        if not regs or q + 2 >= len(ins) or ins[q].mnemonic not in JCC:
            continue
        m2, t = ins[q + 1], ins[q + 2]
        if m2.mnemonic not in ("mov", "lea", "xor") or _ops(m2)[0] not in regs:
            continue
        try:
            if ins[q].operands[0].imm != t.address:
                continue
        except Exception:
            continue
        n += 1
    return n


def setcc_and1(ins):
    """How often a flag byte made by setcc is masked with 1 later (`setne bl; ..; and bl, 1`): `bool ok = true;
    ok &= a; ok &= b;` (codegen.md 2d). A plain `a && b` or `a & b` of two compares needs no mask."""
    n = 0
    for k, i in enumerate(ins):
        if not i.mnemonic.startswith("set"):
            continue
        r = _ops(i)[0]
        for j in ins[k + 1:k + 12]:
            if j.mnemonic == "and" and _ops(j) == [r, "1"]:
                n += 1
                break
            if j.mnemonic in ("ret", "jmp") or _ops(j) and _ops(j)[0] == r and j.mnemonic in ("mov", "xor", "set"):
                break
    return n


def ret_before_push(ins):
    """How many returns stand before the last push that saves a register (`cmp; je L; xor al, al; ret 8; L: push
    esi`): the early `return` was written before the code that needs the register, as a statement of its own
    (codegen.md: "push ebx / push edi after the first tests instead of at the top: early returns")."""
    saves = []
    written = set()
    for k, i in enumerate(ins):
        o = _ops(i)
        if i.mnemonic == "push" and o[0] in SAVED and o[0] not in written and \
                any(j.mnemonic == "pop" and _ops(j)[0] == o[0] for j in ins[k + 1:]):
            saves.append(k)
        elif i.mnemonic in ("mov", "lea", "xor", "add", "sub", "pop", "movzx", "movsx", "and", "or") and o and o[0] in SAVED:
            written.add(o[0])
    if not saves:
        return 0
    return sum(1 for k, i in enumerate(ins) if i.mnemonic == "ret" and k < saves[-1])


def sub_from_memory_reread(ins):
    """How often `sub r, [b + K]` is followed by another read of [b + K] with b unchanged and no call between
    (`mov edx, [ecx+18h]; sub edx, [ecx+14h]; ..; mov eax, [ecx+14h]`): `end - begin` came from an inlined size(),
    and begin is read again where the source names it again. With begin in a variable c2 loads it once and
    subtracts the register."""
    n = 0
    for k, i in enumerate(ins):
        if i.mnemonic != "sub":
            continue
        o = _ops(i)
        m = re.match(r"^dword ptr \[(e\w\w) \+ (0x[0-9a-f]+|\d+)\]$", o[1]) if len(o) == 2 else None
        if not m or m.group(1) in ("esp", "ebp"):
            continue
        b = m.group(1)
        for j in ins[k + 1:k + 40]:
            oj = _ops(j)
            if j.mnemonic in ("call", "ret", "jmp") or oj and oj[0] == b and j.mnemonic not in ("cmp", "test", "push"):
                break
            if len(oj) == 2 and oj[1] == o[1] and j.mnemonic in ("mov", "cmp", "add", "sub"):
                n += 1
                break
    return n


def repeated_code_immediates(ins):
    """The 32-bit constants stored to memory (or pushed) as immediates more than once: {value: count}. A function's
    address used several times is kept in a register by c2; the same address as an immediate each time is several
    functions that the linker folded into one (/OPT:ICF, codegen.md 2d)."""
    c = {}
    for i in ins:
        o = _ops(i)
        m = None
        if i.mnemonic == "mov" and len(o) == 2 and "[" in o[0]:
            m = re.match(r"^0x([0-9a-f]{6,8})$", o[1])
        elif i.mnemonic == "push" and o:
            m = re.match(r"^0x([0-9a-f]{6,8})$", o[0])
        if m:
            c[int(m.group(1), 16)] = c.get(int(m.group(1), 16), 0) + 1
    return {v: n for v, n in c.items() if n > 1}


def load_then_saved(ins):
    """The loads from memory (not the frame) into eax / ecx / edx whose value is then copied to a saved register in
    the same block, before any call (`mov ecx, [g]; ..; mov esi, ecx`): [(operand, is it a fixed address)]. One
    variable that lives across a call is loaded straight into its saved register. A scratch register first means the
    source read the place more than once: c2 joined the reads, and the first read's short life got the scratch
    register (regalloc.md 6: expression temporaries take eax, ecx, edx)."""
    out = []
    for k, i in enumerate(ins):
        o = _ops(i)
        if i.mnemonic != "mov" or len(o) != 2 or o[0] not in ("eax", "ecx", "edx") or "[" not in o[1] or \
                "esp" in o[1] or "ebp" in o[1]:
            continue
        for j in ins[k + 1:k + 10]:
            oj = _ops(j)
            if j.mnemonic in ("call", "ret") or j.mnemonic.startswith("j"):
                break
            if j.mnemonic == "mov" and len(oj) == 2 and oj[1] == o[0] and oj[0] in SAVED:
                out.append((o[1], bool(re.match(r"^dword ptr \[0x[0-9a-f]+\]$", o[1]))))
                break
            if oj and oj[0] == o[0] and j.mnemonic not in ("cmp", "test", "push"):
                break
    return out


def right_operand_loaded_last(ins):
    """`mov A, [m1]; mov B, [m2]; sub A, B` with B read again afterwards: [(m2, is it a fixed address)]. c2 loads a
    subtraction's operands left one first when both are read in the expression. A value the source had put in a
    variable before the statement would have been loaded before the left operand; loaded after it and still used
    later, it was read in the expression and again later (c2 joined the reads)."""
    out = []
    for k in range(len(ins) - 2):
        a, b, c = ins[k:k + 3]
        oa, ob, oc = _ops(a), _ops(b), _ops(c)
        if a.mnemonic != "mov" or b.mnemonic != "mov" or c.mnemonic != "sub" or len(oa) != 2 or len(ob) != 2:
            continue
        if oa[0] not in R32 or ob[0] not in R32 or "[" not in oa[1] or "[" not in ob[1] or "esp" in ob[1] or \
                "ebp" in ob[1] or oa[0] == ob[0] or oa[0] in ob[1] or oc != [oa[0], ob[0]]:
            continue
        for j in ins[k + 3:k + 16]:
            oj = _ops(j)
            if j.mnemonic == "ret" or j.mnemonic == "call" and ob[0] not in SAVED:
                break
            if j.mnemonic == "call":
                continue
            if any(ob[0] in o for o in oj[1:]) or oj and ob[0] in oj[0] and (
                    j.mnemonic in ("cmp", "test", "push") or "[" in oj[0]):
                out.append((ob[1], bool(re.match(r"^dword ptr \[0x[0-9a-f]+\]$", ob[1]))))
                break
            if oj and oj[0] == ob[0]:
                break
    return out


def frame_gaps(text):
    """The bytes between the function's locals that nothing in it touches, as the frame version's structure pads
    them (l2c_nest.frame_struct). c2 packs separate locals without gaps (frame.md): bytes left between them belong
    to objects the locals are parts of, so they are members at fixed places, not variables of their own."""
    m = re.search(r"struct il2c_fr0 \{\n(.*?)\n\};", text, re.S)
    return sum(int(n) for n in re.findall(r"char pad\d+\[(\d+)\]", m.group(1))) if m else 0


def early_return_joined(ins):
    """How many backward jumps go to a return block that an `if` just before it skips (`jne L; or eax, -1; ret; L:
    ..; jne back`): the source returned there, early, and returned the same again further down. c2 keeps the first
    return where the source has it and joins the later one to it; one return at the end would stand at the end."""
    at = {i.address: k for k, i in enumerate(ins)}
    n = 0
    for i in ins:
        if not (i.mnemonic.startswith("j") and i.op_str.startswith("0x")):
            continue
        t = int(i.op_str, 16)
        if t >= i.address or not at.get(t):
            continue
        p = ins[at[t] - 1]
        if not (p.mnemonic in JCC and p.op_str.startswith("0x") and int(p.op_str, 16) > t):
            continue
        for j in ins[at[t]:at[t] + 7]:
            if j.mnemonic == "ret":
                n += 1
                break
            if j.mnemonic.startswith("j") or j.mnemonic == "call":
                break
    return n


def eax_not_a_value(ins):
    """eax is zeroed and stored from (`xor eax, eax; mov [ecx], eax`: a constant c2 keeps in a register), or only its
    low byte is loaded (`mov al, [esp + 12]`): what it holds at the ret is not a value the source returned."""
    zero = any(i.mnemonic == "xor" and _ops(i) == ["eax", "eax"] for i in ins)
    for i in ins:
        o = _ops(i)
        if i.mnemonic == "mov" and len(o) == 2:
            if zero and "[" in o[0] and o[1] in ("eax", "ax", "al"):
                return True
            if o[0] in ("al", "ax"):
                return True
    return False


def self_sub(ins):
    """How often a register is copied and the copy's source subtracted from it (`mov eax, esi; sub eax, esi`): two
    reads of one field that c2 joined after it had made the subtraction (structfix `samediff`)."""
    return sum(1 for k in range(len(ins) - 1) if ins[k].mnemonic == "mov" and ins[k + 1].mnemonic == "sub" and
               _ops(ins[k]) == _ops(ins[k + 1]) and "[" not in ins[k].op_str and _ops(ins[k])[0] != _ops(ins[k])[1])


def _with(vs, tag, near=3, plain=True, own=True):
    """The versions that are one of the first `near` versions with `tag` as their last step (a rule's reading on a
    late rewrite is not what the evidence is about): the first version's own before the others, each group in the
    list's order; plain: also the plain reading's."""
    heads = {n for n, _t in vs[:near]} | ({"plain", "regs"} if plain else set())
    got = [k for k, (n, _t) in enumerate(vs) if n.endswith("+" + tag) and n[:-len(tag) - 1] in heads or n == tag]
    return sorted(got, key=lambda k: (vs[k][0] != vs[0][0] + "+" + tag, k)) if own else got


def o2_result(vs, ev):
    """`xor esi, esi` held and returned: the versions with one result variable (structfix `result`)."""
    return _with(vs, "result") if ev.get("zsr", zero_saved_returned) else []


def o2_ifelse(vs, ev):
    """A register set under the flags and again behind the jump: the two-armed assignment (ilshape `ifelse`)."""
    return _with(vs, "ifelse") if ev.get("muf", mov_under_flags) else []


def o2_okchain(vs, ev):
    """`setne bl; and bl, 1`: the `ok &= ..` chain (structfix `okchain`)."""
    return _with(vs, "okchain") if ev.get("sa1", setcc_and1) else []


def o2_vsize(vs, ev):
    """`sub r, [b + K]` and [b + K] read again: `v.size()` of an inlined member (memberptr `vsize`)."""
    return _with(vs, "vsize", 1, False) if ev.get("smr", sub_from_memory_reread) else []


def o2_folded(vs, ev):
    """A function's address as an immediate several times: the versions that name each use's function apart
    (`folded`), where the addresses they split are the repeated ones."""
    rep = ev.get("rci", repeated_code_immediates) or {}
    out = []
    for k in _with(vs, "folded", 1, False):       # (the first version's own: another one lacks its other steps, 0081a350)
        split = {int(x, 16) for x in re.findall(r"\bFUN_([0-9a-f]{8})_icf\d+\b", vs[k][1])}
        if split and split <= set(rep):
            out.append(k)
    return out


def o2_reread(vs, ev):
    """A load into a scratch register copied to a saved one: the versions that read the place again at each use
    (callfold `gread` for a fixed address, else ilcopy `again`, structfix `keepread`)."""
    got = ev.get("lts", load_then_saved)
    if not got:
        return []
    out = _with(vs, "gread", own=False) if any(g for _o, g in got) else []
    return out + _with(vs, "again") + _with(vs, "keepread")


def o2_samediff(vs, ev):
    """`mov eax, esi; sub eax, esi`: the field read twice (structfix `samediff`)."""
    return _with(vs, "samediff", 1, False) if ev.get("ssub", self_sub) else []


def o2_nest(vs, ev):
    """A return before the last register is saved: nothing made before that test is used after it, or its register
    would have been saved first. So the values used later were written where they are used: the nested reading."""
    return [k for k, (n, _t) in enumerate(vs[:14]) if n == "nest"][:1] if ev.get("rbp", ret_before_push) else []


def o2_leafvalue(vs, ev):
    """No call in the function: the reading that returns what eax holds at each ret (unit's `+value`), where the
    lifter found such a value. eax is the first scratch register, so in a function without calls the value sits there
    whether the source returned it or not: returning it costs nothing if the source was void and fixes the
    registers if it was not (codegen.md: "One parameter stays in eax to every ret of a void function without
    calls"). Not when eax is a zero kept for stores or a byte moved through al: that is no value of the source's
    (Spore 00697a10, 00629380)."""
    if any(i.mnemonic == "call" for i in ev.ins) or ev.get("eaxnv", eax_not_a_value):
        return []
    return [k for k in _with(vs, "value", own=False) if vs[k][0] == "plain+value"][:1]


def o2_suborder(vs, ev):
    """A subtraction's right operand loaded after the left one and used again: read in place at each use (`gread`
    for a fixed address, else `again`, `keepread`). Spore's 41-byte destructors of global strings (013bd710):
    `mpEnd - mpBegin` with mpBegin tested and freed afterwards."""
    got = ev.get("rol", right_operand_loaded_last)
    if not got:
        return []
    if any(g for _o, g in got):
        return _with(vs, "gread", own=False)
    return _with(vs, "again") + _with(vs, "keepread")


def o2_framepad(vs, ev):
    """Unused bytes between the locals: the versions with the locals as members of one structure first."""
    k = next((k for k, (n, _t) in enumerate(vs) if n == "frame"), None)
    if k is None or not frame_gaps(vs[k][1]):
        return []
    return [j for j, (n, _t) in enumerate(vs) if n == "frame" or n.startswith(("frame-", "frametop"))]


def o2_earlyret(vs, ev):
    """A return placed early and jumped back to: the versions with every return written where it happens (degoto's
    `tails`)."""
    if not ev.get("erj", early_return_joined):
        return []
    return [k for k, (n, _t) in enumerate(vs) if n in ("tails+tidy", "tails")]


# in order of trust: where several fire, the first one's versions go first
O2_RULES = [("earlyret", o2_earlyret), ("suborder", o2_suborder), ("result", o2_result), ("ifelse", o2_ifelse),
            ("okchain", o2_okchain), ("folded", o2_folded), ("reread", o2_reread), ("samediff", o2_samediff),
            ("vsize", o2_vsize), ("framepad", o2_framepad), ("leafvalue", o2_leafvalue), ("nest", o2_nest)]


# what a rule waits for: rule -> (its evidence, what it looks for with it: the last steps of the versions' names)
_WANTS = {
    "earlyret": lambda ev: {"tails"} if ev.get("erj", early_return_joined) else (),
    "suborder": lambda ev: _places(ev.get("rol", right_operand_loaded_last), False),
    "result": lambda ev: {"result"} if ev.get("zsr", zero_saved_returned) else (),
    "ifelse": lambda ev: {"ifelse"} if ev.get("muf", mov_under_flags) else (),
    "okchain": lambda ev: {"okchain"} if ev.get("sa1", setcc_and1) else (),
    "folded": lambda ev: {"folded"} if any(ev.code(v) for v in ev.get("rci", repeated_code_immediates) or ()) else (),
    "reread": lambda ev: _places(ev.get("lts", load_then_saved), True),
    "samediff": lambda ev: {"samediff"} if ev.get("ssub", self_sub) else (),
    "vsize": lambda ev: {"vsize"} if ev.get("smr", sub_from_memory_reread) else (),
    "leafvalue": lambda ev: () if any(i.mnemonic == "call" for i in ev.ins) or ev.get("eaxnv", eax_not_a_value)
    else {"value"},
}
# the steps il2c_lift.unit's structfix stage may still write, and those its last one (_wider) may
STRUCTFIX = {"result", "okchain", "folded", "again", "keepread", "samediff"}
WIDER = {"gread", "ifelse"}


def _places(got, both):
    if not got:
        return ()
    fixed = any(g for _o, g in got)
    return ({"gread"} if fixed else set()) | (set() if fixed and not both else {"again", "keepread"})


def wanted(lf):
    """The last steps of the names order() may put first for this function's code; None: a rule that does not say (it
    needs every version). With none of them still to come, the first answer is known (il2c_lift.unit, FIRST): the
    stages after only add versions at the end. A new rule adds its line to _WANTS, or the first answer waits for
    every version."""
    ev, out = Ev(lf), set()
    for name, _fn in O2_RULES:
        if _on(name):
            if name not in _WANTS:
                return None
            out |= set(_WANTS[name](ev))
    return out


def _apply(rules, vs, ev, va):
    fired, front = [], []
    for name, fn in rules:
        if not _on(name):
            continue
        try:
            got = [k for k in fn(vs, ev) or [] if 0 <= k < len(vs)]
        except Exception:
            got = []
        if got:
            fired.append(name)
            front.append(got)
    if not front:
        _log(va, [], vs, vs)
        return vs
    # the first rule's versions, then the next rule's, each in the order its rule gave; then everything as it was
    votes = {}
    for rank, got in enumerate(front):
        for pos, k in enumerate(got):
            v = votes.setdefault(k, [0, rank, pos])
            v[0] += 1
    first = sorted(votes, key=lambda k: (votes[k][1], votes[k][2]))
    out = [vs[k] for k in first] + [v for k, v in enumerate(vs) if k not in votes]
    _log(va, fired, vs, out)
    return out


def _log(va, fired, old, new):
    path = os.environ.get("L2C_FP_LOG")
    if not path:
        return
    try:
        with open(path, "a") as f:
            f.write(json.dumps(dict(va="%08x" % va, fired=fired, n=len(old), old=old[0][0], new=new[0][0],
                                    moved=old[0][1] != new[0][1])) + "\n")
    except Exception:
        pass


def order(vs, lf, va, flags=None):
    """An /O2 function's versions, those the machine code speaks for first."""
    if os.environ.get("L2C_FIRSTPICK", "1") != "1" or len(vs) < 2:
        return vs
    return _apply(O2_RULES, vs, Ev(lf), va)


def od(text, lf, va):
    """An /Od function's (text, lifter) with its versions ordered the same way; the text is the first version's."""
    if os.environ.get("L2C_FIRSTPICK", "1") != "1":
        return text, lf
    at = "goto_variants" if getattr(lf, "goto_shapes", None) else "alt_variants"      # (the list lbench takes)
    vs = getattr(lf, at, None)
    if vs and len(vs) > 1 and vs[0][1] == text:
        new = _apply(OD_RULES, list(vs), Ev(lf), va)
        setattr(lf, at, new)
        return new[0][1], lf
    return text, lf
