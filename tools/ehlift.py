"""ehlift.py: a function with exception handling lifted whole: its body, its handlers, and what runs when an exception passes.

lift2il.py reads one stretch of code with one entry. A function with try blocks is several: the body, each catch handler (a
funclet: ebp is the function's, esp is not, no register has a value), and for each object alive somewhere the funclet that
destroys it. Each is lifted by a Lifter of its own that starts with the function's ebp, so all of them name the same frame
slots; the parts then follow the body in the IL:

  I <va> OPEHFRAME    ; kind=c++ to=-1,0,.. slot=N            the states: what each unwinds to; the state's frame slot
  I <a> OPEHUNWIND    ; state=N[,N] esp=N                the code from here to its OPRET runs when state N is left by an exception
  I <a> OPEHCATCH     ; try=N n=N low= high= chigh= adj= type= [obj=N] esp=  a handler of the try block with states low..high,
                                                         caught object (or its address, adj & 8) at the frame offset obj;
                                                         esp: where the lift has the stack at its start (its frame alone)
  I <a> OPGOTO        ; s0=L<x> eh=resume                a handler's end: the function goes on at L<x>
  I <a> OPGOTO        ; s0=L<x> eh=into                  (in a handler) it goes on in another handler's code
  I <a> OPEHSTATE     <- N                               (in the body too) the state is N from here on
  I <a> OPASSIGN ..   ; eh=home                          (in the body) a value kept in the frame for a funclet alone

and for __try OPEHFRAME kind=seh to=<enclosing levels> info=<the frame slot of the exception pointers>, and
  I <a> OPEHFILTER    ; level=N esp=N                    the filter of level N: its OPRET says 1 (take it), 0 or -1
  I <a> OPEHFINALLY   ; level=N[,N] esp=N                the __finally block, as an exception runs it (without an exception
                                                         the body goes through its own copy of the code)
  I <a> OPEHEXCEPT    ; level=N s0=L<x>                  the __except block: the body's code at L<x>
  I <a> OPEHLEAVE     <- N                               (in the body) the __finally blocks out to level N run here
What an exception does with them (the C runtime's __CxxFrameHandler): the try blocks are tried in the order of their
numbers; one is entered when the state is in low..high. The states are then left one by one down to low, the handler runs
with the state high + 1, and the function goes on where the handler says."""
import collections, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import ehtables, lift2il
from ehtables import imm, s32
from lift2il import Unsupported


class PartOf(Unsupported):
    """the code asked for is a part of another function: covered when that one lifts"""
    def __init__(self, va, why=""):
        super().__init__("part of %08x%s" % (va, why and " (%s)" % why))
        self.parent = va


def plain(il):
    """the IL without what this file adds: the body as lift2il alone gives it"""
    out = []
    for l in il:
        if " OPEHFRAME " in l:
            break
        if not l.endswith("eh=home"):
            out.append(l)
    return out


def masked(img, ins, mask, va):
    """The byte offsets (from va) of the addresses in the instructions `ins`: the list's own mask where it has one, else
    the relocation table, else every 4-byte operand that is an address of the image."""
    out = set(mask or ())
    end = max(b + max(sz, 1) for b, sz, _r in img.secs)
    for i in ins:
        for off, size, v in ((i.disp_offset, i.disp_size, i.disp), (i.imm_offset, i.imm_size, i.operands[-1].imm if i.operands and i.operands[
                -1].type == 2 else None)):
            if not off or size != 4 or v is None or i.mnemonic[0] == "j" or i.mnemonic == "call" and i.operands[0].type == 2:
                continue
            a = i.address + off
            v &= 0xFFFFFFFF
            if img.reloc_at(a) if img.relocs else img.base + 0x1000 <= v < end and img.off(v) is not None:
                out |= {a - va + k for k in range(4)}
    return out


def flow(img, code, heads, at, va, fin=()):
    """the addresses of `code` reached from `at` without entering another head. A call right before a __finally block
    (fin: where they start) does not come back: nothing falls into one."""
    import callregs
    out, todo = set(), list(at)
    L = ehtables._tools(img)
    while todo:
        a = todo.pop()
        while a in code and a not in out and (a not in heads or a in at):
            out.add(a)
            i = code[a]
            m, nx = i.mnemonic, i.address + i.size
            if m == "ret":
                break
            if m[0] == "j":
                if imm(i) is not None:
                    todo.append(imm(i))
                elif i.operands[0].type == 3 and i.operands[0].mem.index:
                    todo += callregs.table(img, i, va, ehtables.REACH)
                if m == "jmp":
                    break
            if m == "call" and (imm(i) is not None and L.throws(imm(i)) or nx in fin):
                break
            a = nx
    return out


def ends(img, ins):
    """indices of the instructions behind which nothing runs: a throw, a call at the end of its stretch"""
    L, at = ehtables._tools(img), {i.address for i in ins}
    return {k for k, i in enumerate(ins) if i.mnemonic == "call" and imm(i) is not None and L.throws(imm(i)) or
            i.mnemonic not in ("ret", "jmp") and i.address + i.size not in at}


class Part(lift2il.Lifter):
    """one handler or funclet"""
    def __init__(self, parent, head, ins, esp, resumes=()):
        self.parent, self.up = parent, parent.eh["node"] + 12
        off = head - parent.va
        mask = masked(parent.img, ins, None, ins[0].address) if parent.mask is None or not all(
            0 <= i.address - parent.va < parent.listed for i in ins) else {m - (ins[0].address - parent.va) for m in parent.mask}
        self.asis = list(ins)
        goes = {}
        ins = self.close(parent.img, head, ins, goes)
        super().__init__(parent.img, ins[0].address, ins[-1].address + ins[-1].size - ins[0].address, mask, ins=ins)
        self.start = (esp, self.up)
        self.resumes = set(resumes)
        self.flow_end = ends(parent.img, self.ins)
        at = {i.address: k for k, i in enumerate(self.ins)}
        self.eh_goto = {at[a]: t for a, t in goes.items()}
        heads = getattr(parent, "heads", ())
        for k, i in enumerate(self.ins):                     # (two handlers with one end)
            if i.mnemonic == "jmp" and imm(i) in heads and imm(i) not in at:
                self.eh_goto[k] = imm(i)
                self.eh_into.add(k)
        self.flow_end |= set(self.eh_goto)
        self.falls = {i.address: i.address + i.size for i in self.ins if i.mnemonic not in ("ret", "jmp") and
                      i.address + i.size in heads and i.address + i.size not in at}

    def close(self, img, head, ins, goes):
        """The instructions with the funclet's end made plain: a handler's `mov eax, L; ret` is one jump to L, a funclet's
        `jmp D` a call of D and a ret."""
        code = {i.address: i for i in ins}
        for i in ins:
            if i.mnemonic == "ret" and self.kind == "catch":
                to = ehtables._returned(code, i.address)
                if not to:
                    raise Unsupported("a handler's end that says nowhere to go on (%x)" % i.address)
                for d in [d for d in ins if d.mnemonic == "mov" and d.op_str.startswith("eax, 0x") and imm(d, 1) in to]:
                    a, tail = d.address + d.size, []         # nothing but jumps up to the ret: the mov is the end
                    while a in code and code[a].mnemonic not in ("ret",) and len(tail) < 40:
                        tail.append(code[a])
                        a = imm(code[a]) if code[a].mnemonic == "jmp" and imm(code[a]) is not None else a + code[a].size
                    if a not in code or any(t.mnemonic[0] == "j" and t.mnemonic != "jmp" or t.mnemonic == "call" for t in tail):
                        raise Unsupported("a handler's end of another shape (%x)" % d.address)
                    if all(t.mnemonic == "jmp" for t in tail):
                        goes[d.address] = imm(d, 1)
                    elif len(to) == 1 and all(t.mnemonic != "jmp" for t in tail):
                        goes[a] = imm(d, 1)
                        code[d.address] = next(img.md.disasm(b"\x0f\x1f\x44\0\0", d.address, 1))      # (a nop as long)
                    else:
                        raise Unsupported("a handler's end of another shape (%x)" % d.address)
        if self.kind == "catch":
            keep = self.reach(code, head, goes)
            return [code[a] for a in sorted(keep)]
        for i in ins:
            if i.mnemonic == "jmp" and imm(i) is not None and imm(i) not in code:
                q = next(img.md.disasm(b"\xe8" + (imm(i) - i.address - 5 & 0xFFFFFFFF).to_bytes(4, "little"), i.address, 1))
                code[i.address] = q
                r = next(img.md.disasm(b"\xc3", i.address + 1, 1))
                code[r.address] = r
        return [code[a] for a in sorted(code)]

    @staticmethod
    def reach(code, head, goes):
        out, todo = set(), [head]
        while todo:
            a = todo.pop()
            while a in code and a not in out:
                out.add(a)
                i = code[a]
                if a in goes or i.mnemonic == "ret":
                    break
                if i.mnemonic[0] == "j":
                    todo += [imm(i)] if imm(i) is not None else [t for t in code if i.operands[0].type == 3]
                    if i.mnemonic == "jmp":
                        break
                a += i.size
        return out

    def find_eh(self):
        self.eh = self.parent.eh
        self.eh_ins = {k for k, i in enumerate(self.ins) if i.mnemonic == "mov" and i.op_str == "dword ptr [ebp - 0x10], esp"}

    def prologue(self):
        return set(self.eh_ins)

    def leftover_eax(self):
        return self.kind == "finally"                         # (nobody reads what a finally block leaves there)

    def callers_read(self):
        return self.kind == "filter"


def part_class(kind):
    return type("Part_" + kind, (Part,), dict(kind=kind))


def number(lines, n):
    """the part's temporaries apart from the body's and the other parts'"""
    return [re.sub(r"(?<![\w?@$.])t(\d+)\b", lambda m: "t%d" % (int(m.group(1)) + 100000 * (n + 1)), l) for l in lines]


def lift_part(lf, kind, head, ins, esp, resumes, n, od):
    """-> (its IL lines without the header, the Part)"""
    cls = part_class(kind)
    p, il = lift2il.checked(lambda: cls(lf, head, ins, esp, resumes), od, False, values=False)
    if kind != "filter":
        il = [re.sub(r"^(I \S+ OPRET .*?<-) .*$", r"\1", l) for l in il]
    for l in il:
        m = re.search(r"(?<![\w?@$])_(this|ae\w\w)\b", l.split(" ; ")[0])
        if m:
            raise Unsupported("a handler reads %s, which has no value there (%s)" % (m.group(0), l.split()[1]))
    for a, to in p.falls.items():
        k = next((k for k, l in enumerate(il) if re.match(r"L ([0-9a-f]+)$", l) and int(l[2:], 16) > a), len(il))
        il.insert(k, "I %x OPGOTO 0 0 | <- s0:0 -> ; s0=L%x eh=into" % (a, to))
    if "L %x" % head not in il:
        il = ["L %x" % head] + il
    lf.args_read |= p.args_read
    for k, t in p.arg_types.items():
        lf.arg_types.setdefault(k, t)
    return number(il, n), p


def written_out(img, code, x):
    """The entry's call of a runtime prolog, and the calls of its epilog, as the instructions they stand for, at the
    addresses of what they replace. -> (code, what Lifter's `prolog` needs) or (code, None)"""
    call = next((a for a in sorted(code) if code[a].mnemonic == "call"), None)
    kind = ehtables.runtime_prolog(img, imm(code[call])) if call is not None and imm(code[call]) else None
    if not kind:
        return code, None
    code = dict(code)
    before = [a for a in sorted(code) if a < call]
    if kind == "eh1":
        first, room, saves = call - 5, 12, b""
        low = -min([o.mem.disp for i in code.values() for o in i.operands if o.type == 3 and o.mem.base and
                    img.md.reg_name(o.mem.base) == "ebp"] + [0])
        a = call + 5
        while a in code and code[a].op_str == "ecx" and code[a].mnemonic == "push" and room + 4 <= low:      # (locals)
            room += 4
            code[a] = next(img.md.disasm(b"\x90", a, 1))
            a += 1
    else:
        two = before[-2:]
        if len(two) < 2:
            raise Unsupported("EH: a runtime prolog called in another way")
        size = next((imm(code[a]) for a in two if code[a].mnemonic == "push" and imm(code[a]) is not None and (
            kind == "eh3" or a == two[0])), None)
        if size is None:
            raise Unsupported("EH: a runtime prolog called in another way")
        first, room, saves = two[0], size + (12 if kind == "eh3" else 16), b"\x53\x56\x57" + (b"\x50" if kind != "seh" else b"")
    H = next((imm(code[a], 1) for a in before if code[a].op_str.startswith("eax, 0x") and code[a].mnemonic == "mov"), None)
    end, more = call + 5, 0
    while len(saves) and end - first < 9 + len(saves) and room >= 128 and room - 128 <= 8:
        more, room = more + 1, room - 4                       # (`push ecx` for four of the bytes: the room is too short)
    b = b"\x55\x8b\xec" + b"\x51" * more + (b"\x83\xec" + bytes([room]) if room < 128 else b"\x81\xec" + room.to_bytes(4, "little")) + saves
    if len(b) > end - first:
        raise Unsupported("EH: a runtime prolog's call too short to write out")
    b += b"\x90" * (end - first - len(b))
    for a in [a for a in code if first <= a < end]:
        del code[a]
    made = list(img.md.disasm(b, first))
    code.update({i.address: i for i in made})
    skip = {i.address for i in made if i.mnemonic == "push" and i.op_str == "eax"}      # (the cookie)
    for a in sorted(code):
        i = code[a]
        if i.mnemonic in ("call", "jmp") and imm(i) is not None and i.size == 5 and ehtables.runtime_epilog(img, imm(i)):
            pops = (b"" if kind in ("eh1", "seh") else b"\x59") + b"\x5f\x5e\x5b\xc9"
            if i.mnemonic == "jmp":
                raise Unsupported("EH: a jump to a runtime epilog")
            for q in img.md.disasm(pops.rjust(5, b"\x90"), a):
                code[q.address] = q
                if q.mnemonic == "pop" and q.op_str == "ecx":
                    skip.add(q.address)
    return code, dict(kind=kind, stub=H if kind.startswith("eh") else None, skip=skip, made=[i.address for i in made if i.mnemonic != "nop"])


def regions(img, x, node_disp=-4):
    """{head: (its instructions, {places in it where a handler goes on})}; the body under x.va"""
    code, heads = getattr(x, "plain", x.code), set(x.heads)
    reg = {h: flow(img, code, heads, [h], x.va) for h in [x.va] + sorted(heads)}
    res = {h: set() for h in reg}
    tries = (x.tab or {}).get("tries", ()) if x.tab else ()
    slot = "ptr [ebp - 4], "

    def stored(h):
        out = set()
        for a in reg[h]:
            i = code[a]
            if i.mnemonic == "mov" and slot in i.op_str and imm(i, 1) is not None:
                v = imm(i, 1)
                out.add(-1 if v in (0xFF, 0xFFFFFFFF) else v)
            elif i.mnemonic == "and" and slot in i.op_str and imm(i, 1) == 0:
                out.add(0)
            elif i.mnemonic == "or" and slot in i.op_str and imm(i, 1) is not None:
                out.add(-1)
        return out

    def home(t):
        """the region a try block is written in"""
        have = [h for h in reg if any(t["low"] <= v <= t["high"] for v in stored(h))]
        if len(have) == 1:
            return have[0]
        up = [q for q in tries if q["high"] < t["low"] <= q["catch_high"]]
        if not up:
            return x.va
        q = max(up, key=lambda q: q["low"])
        hs = [c["handler"] for c in q["catches"]]
        both = [h for h in have if h in hs]
        if len(both) == 1 or len(hs) == 1:
            return (both or hs)[0]
        raise Unsupported("the handler a try block is in is not known")
    more = True
    while more:
        more = False
        for t in tries:
            to = {r for c in t["catches"] for r in x.resumes.get(c["handler"], ())}
            if not to:
                continue
            for r in to:
                inn = [h for h in reg if r in reg[h]]
                h = inn[0] if len(inn) == 1 else home(t)
                if r not in res[h]:
                    res[h].add(r)
                    new = flow(img, code, heads, [r], x.va) - reg[h]
                    reg[h] |= new
                    more = True
    seen = collections.Counter(a for r in reg.values() for a in r)
    if any(c > 1 for c in seen.values()):
        raise Unsupported("code that two handlers share at %x" % min(a for a, c in seen.items() if c > 1))
    return {h: ([code[a] for a in sorted(reg[h])], res[h]) for h in reg}


def seh_parts(img, x, code):
    """__try / __except / __finally: (the body's instructions, where its __except blocks start, {head: instructions} of
    the filters and finally blocks, the calls of a finally block that the body's code makes).
    An __except block is the body's code: it starts with `mov esp, [ebp - 0x18]`. A __finally block is a function to the
    C runtime when an exception passes, and is called by the code that leaves the __try: that call and the block's ret are
    made jumps, so the body has the block's code in it as the source did."""
    sc = x.tab["scopes"]
    if not sc:
        raise Unsupported("EH: a scope table that is not read")
    code = dict(code)
    exc = {h for _e, f, h in sc if f}
    fin = {h for _e, f, h in sc if not f}
    fil = {f for _e, f, h in sc if f}
    parts = {h: [code[a] for a in sorted(flow(img, code, exc | fil | fin, [h], x.va))] for h in fin | fil}
    within = {i.address: h for h in fin for i in parts[h]}
    for h in exc:
        i = code.get(h)
        if i is None or i.mnemonic != "mov" or i.op_str != "esp, dword ptr [ebp - 0x18]":
            raise Unsupported("EH: an __except block of another shape at %x" % h)
        code[h] = next(img.md.disasm(b"\x90" * i.size, h, 1))
        for q in range(1, i.size):
            code[h + q] = next(img.md.disasm(b"\x90", h + q, 1))
    todo, body, calls = [x.va] + sorted(exc), {}, {}
    while todo:
        at = todo.pop()
        for a in flow(img, code, fil, [at], x.va, fin):
            i = body[a] = code[a]
            if i.mnemonic == "call" and imm(i) in within:
                calls[a] = imm(i)
    for a, i in list(body.items()):
        # a jump to another function with the frame still up (`mov esp, [ebp - 0x18]; jmp terminate`): called, never left
        if i.mnemonic == "jmp" and imm(i) is not None and imm(i) not in x.code and i.size == 5:
            q = x.code.get(max((b for b in x.code if b < a), default=None))
            if q is not None and q.mnemonic not in ("leave", "pop") and not (q.mnemonic == "call" and imm(q) and
                                                                             ehtables.runtime_epilog(img, imm(q))):
                body[a] = next(img.md.disasm(b"\xe8" + (imm(i) - a - 5 & 0xFFFFFFFF).to_bytes(4, "little"), a, 1))
    back = {}
    for a, t in sorted(calls.items()):
        h = within[t]
        if h in back:
            raise Unsupported("a __finally block called from two places (%x)" % h)
        back[h] = a
        j = next(img.md.disasm(b"\xe9" + (t - a - 5 & 0xFFFFFFFF).to_bytes(4, "little"), a, 1))
        new = flow(img, code, fil, [t], x.va, fin)
        for q in new:
            if q in body and q != a:
                raise Unsupported("a __finally block the code before it runs into (%x)" % h)
        body[a] = j
        for q in sorted(new):
            i = body[q] = code[q]
            if i.mnemonic == "ret":
                body[q] = next(img.md.disasm(b"\xe9" + (a - q & 0xFFFFFFFF).to_bytes(4, "little"), q, 1))
            elif i.mnemonic == "call" and imm(i) in within:
                raise Unsupported("a __finally block inside another (%x)" % h)
    return [body[a] for a in sorted(body)], exc, parts, calls


def finish_seh(lf, il, x, parts, od):
    """the body's IL with the filters and the __finally blocks behind it"""
    lf.parts, eh, sc = [], lf.eh, x.tab["scopes"]
    up = eh["node"] + 12
    out = ["I %x OPEHFRAME 0 0 | <- ; kind=seh to=%s slot=%d info=%d" % (lf.va, ",".join(str(e) for e, _f, _h in sc),
                                                                        eh["state"], up - 20)]
    low = min([e for e, _b in lf.at.values()] + [eh["node"]])
    esp = (low - 0x1000) // 16 * 16 - 4
    for n, h in enumerate(sorted(parts)):
        kind = "filter" if any(f == h for _e, f, _h in sc) else "finally"
        lv = [k for k, (_e, f, q) in enumerate(sc) if (f if kind == "filter" else q if not f else None) == h]
        lines, p = lift_part(lf, kind, h, parts[h], esp, (), n, od)
        out.append("I %x OPEH%s 0 0 | <- ; level=%s esp=%d" % (h, kind.upper(), ",".join(map(str, lv)), esp))
        # (a __finally block's code is in the body too: the labels of this copy have a 1 before their eight digits)
        out += [re.sub(r"(^L |s0=L|:L|def=L)([0-9a-f]+)", lambda m: m[1] + "%x" % (int(m[2], 16) + (1 << 32)), l) for l in lines]
        lf.parts.append(p)
    for k, (_e, f, h) in enumerate(sc):
        if f:
            out.append("I %x OPEHEXCEPT 0 0 | <- ; level=%d s0=L%x" % (h, k, h))
            if "L %x" % h not in il:
                q = next((q for q, l in enumerate(il) if l == "I %x OPEHRESUME 0 0 | <-" % h), None)
                if q is None:
                    raise Unsupported("EH: an __except block that is not lifted (%x)" % h)
                il.insert(q, "L %x" % h)
    return leaves(lf.img, il) + out


def leaves(img, il):
    """`return` in a __try calls the C runtime to run the __finally blocks it leaves: `I a OPEHLEAVE <- N`, they run from the
    level the function is in out to N"""
    for k, l in enumerate(il):
        m = re.search(r" OPCALL 0 0 \| [^<]*<- \?FUN_([0-9a-f]{8})@@YAXXZ:1004 (.*?) ;", l)
        n = ehtables.runtime_unwind(img, int(m[1], 16)) if m else None
        if n is None:
            continue
        a, args = l.split()[1], [x.split(":")[0] for x in m[2].split()]
        set_ = {re.search(r"\| (t\d+):", q)[1]: q.split(" <- ")[1] for q in il[max(0, k - 8):k] if q.startswith("I %s OPARG " % a)}
        to = re.match(r"(-?\d+):", set_.get(args[n], "")) if len(args) == n + 1 else None
        if not to:
            raise Unsupported("EH: a __try left for a level that is not a constant (%s)" % a)
        for q in range(max(0, k - 8), k):
            if il[q].startswith("I %s OPARG " % a):
                il[q] = "I 0 OPNONE"
        il[k] = "I %s OPEHLEAVE 0 0 | <- %d:1004" % (a, max(-1, int(to[1])) if int(to[1]) < 1 << 31 else -1)
    return [l for l in il if l != "I 0 OPNONE"]


def runs(eh, tab, state):
    """the handlers and funclets that can run when an exception passes in `state` (None: any state): {address}"""
    states, tries = eh["states"], tab["tries"] if tab else ()
    out, seen, todo = set(), set(), [state] if state is not None else list(range(len(states)))
    while todo:
        q = todo.pop()
        if q in seen or not 0 <= q < len(states):
            continue
        seen.add(q)
        if states[q].get("at"):
            out.add(states[q]["at"])
        todo.append(states[q]["to"])
        for t in tries:
            if t["low"] <= q <= t["high"]:
                out |= {c["handler"] for c in t["catches"]}
                todo += range(t["high"] + 1, t["catch_high"] + 1)
    return out


def read_after(lf, il, x, a, n, body):
    """Is the frame slot n read after the instruction at a: on a way through the body's code, or in a handler or funclet
    (the lines from `body` on) that can run before the slot is written again?"""
    rd = re.compile(r"(?<![\w])%s:" % n)
    part, reads = None, set()
    for l in il[body:]:
        if re.search(r" OPEH(CATCH|UNWIND) ", l):
            part = int(l.split()[1], 16)
        elif rd.search(l.split(" <- ", 1)[-1]):
            reads.add(part)
    sets = {}                                             # state stores in the body: address -> state (None: not known)
    for l in il[:body]:
        m = re.match(r"I (\w+) OPEHSTATE 0 0 \| <- (\S+):", l)
        if m:
            sets[int(m[1], 16)] = int(m[2]) if re.match(r"-?\d+$", m[2]) else None
    back = x.resumes
    off = int(n[2:]) if n[1] == "a" else -int(n[2:])
    first = next(k for k, i in enumerate(lf.ins) if i.address == a)
    # (block, state, does the slot hold esp) from the entry on
    seen, todo = set(), [(0, -1, False)] + [(lf.bstart[r], None, False) for r in lf.resumes if r in lf.bstart]
    while todo:
        b, st, held = todo.pop()
        for q in lf.bl[b]:
            i = lf.ins[q]
            if held:
                if i.mnemonic == "call":
                    can = runs(lf.eh, x.tab, st)
                    if can & reads:
                        return True
                    for r in {lf.bstart[r] for h in can for r in back.get(h, ()) if r in lf.bstart}:
                        if (r, None, True) not in seen:
                            seen.add((r, None, True))
                            todo.append((r, None, True))
                if q in lf.at:
                    esp, ebp = lf.at[q]
                    base = {"esp": esp, "ebp": ebp if ebp is not None else 1 << 30}
                    hit = any(o.type == 3 and o.mem.base and not o.mem.index and
                              base.get(lf.md.reg_name(o.mem.base), 1 << 30) + o.mem.disp == off for o in i.operands)
                    if hit and (i.mnemonic != "mov" or i.operands[1].type == 3):
                        return True
                    if hit and q != first:
                        held = False
            if q == first:
                held = True
            if i.address in sets:
                st = sets[i.address]
        for t in lf.succ[b]:
            if (t, st, held) not in seen:
                seen.add((t, st, held))
                todo.append((t, st, held))
    return False


def finish(lf, il, x, reg, od):
    """the body's IL with the parts behind it"""
    img, eh = lf.img, lf.eh
    lf.parts = []
    il = [l.replace("_u_esp:1004", "0:1004") + (" ; eh=esp" if " ; " not in l else " eh=esp") if re.search(
        r"\| _[al]\d+:1004 <- _u_esp:1004", l) else l for l in il]
    to = [s["to"] for s in eh["states"]]
    out = ["I %x OPEHFRAME 0 0 | <- ; kind=c++ to=%s slot=%d" % (lf.va, ",".join(map(str, to)) or "-", eh["state"])]
    low = min([e for e, _b in lf.at.values()] + [eh["node"]])
    esp = (low - 0x1000) // 16 * 16 - 4
    n = 0
    for t, tr in enumerate(x.tab["tries"] if x.tab else ()):
        for c, h in enumerate(tr["catches"]):
            ins, res = reg[h["handler"]]
            deep = sum(q["high"] < tr["low"] <= q["catch_high"] for q in x.tab["tries"])     # handlers it is written in
            sp = esp - 0x400 * deep
            lines, p = lift_part(lf, "catch", h["handler"], ins, sp, res, n, od)
            n += 1
            obj = " obj=%d" % (eh["node"] + 12 + h["disp"]) if h["disp"] else ""
            out.append("I %x OPEHCATCH 0 0 | <- ; try=%d n=%d low=%d high=%d chigh=%d adj=%x type=%s%s esp=%d" % (
                h["handler"], t, c, tr["low"], tr["high"], tr["catch_high"], h["adj"], h["type"] or "...", obj, sp))
            out += lines
            lf.parts.append(p)
    by = collections.OrderedDict()
    for s, st in enumerate(eh["states"]):
        if st.get("at"):
            by.setdefault(st["at"], []).append(s)
    esp -= 0x400 * 16
    for a, ss in by.items():
        code = {}
        todo = [a]
        while todo:                                           # (a funclet jumps only forward, inside itself or to a destructor)
            for i in img.insns(todo.pop(), 0x100):
                if i.address in code:
                    break
                code[i.address] = i
                if i.mnemonic[0] == "j" and imm(i) is not None and 0 < imm(i) - i.address < 0x100 and i.mnemonic != "jmp":
                    todo.append(imm(i))
                if i.mnemonic in ("ret", "jmp", "int3"):
                    break
        lines, p = lift_part(lf, "unwind", a, [code[q] for q in sorted(code)], esp, (), n, od)
        n += 1
        out.append("I %x OPEHUNWIND 0 0 | <- ; state=%s esp=%d" % (a, ",".join(map(str, ss)), esp))
        out += lines
        lf.parts.append(p)
    il += out
    for k in [k for k, l in enumerate(il) if l.endswith("eh=esp")]:
        # `mov [slot], esp`: cl notes where it builds an object passed by value. No code reads it unless the constructor
        # is one whose cleanup it writes out
        n = re.search(r"\| (_[al]\d+):", il[k])[1]
        if read_after(lf, il, x, int(il[k].split()[1], 16), n, len(il) - len(out)):
            raise Unsupported("EH: the stack pointer kept in the frame is read")
        il[k] = "I 0 OPNONE"
    return [l for l in il if l != "I 0 OPNONE"]


def run(img, va, size, mask, partial, od):
    """run_checked for a function whose tables are read here: (Lifter, IL). None: nothing of this file's concern."""
    n, x = ehtables.whole(img, va, size)
    body = None
    if n > size:
        mask = masked(img, [i for a, i in x.code.items() if a >= va + size], mask, va) if mask is not None else None
    lf = None
    x.plain, pro = written_out(img, x.code, x)
    seh = x.tab and x.tab["kind"] == "seh" and not partial
    if seh:
        ins, res, parts, inner = seh_parts(img, x, x.plain)
        body_at = {i.address for i in ins} | set(x.heads)

        def body():
            lf = lift2il.Lifter(img, va, n, mask, ins=ins, prolog=pro)
            lf.listed, lf.heads = size, set(x.heads)
            lf.asis = [x.code[a] for a in sorted(x.code) if a in body_at or a not in x.plain]
            lf.resumes, lf.flow_end, lf.inner = set(res), ends(img, lf.ins), sorted(inner)
            return lf
    elif x.heads and x.tab["kind"] == "c++" or pro:
        reg = regions(img, x)
        ins, res = reg[va]
        body_at = {i.address for i in ins}

        def body():
            lf = lift2il.Lifter(img, va, n, mask, ins=ins, prolog=pro)
            lf.listed, lf.heads = size, set(x.heads)
            lf.asis = [x.code[a] for a in sorted(x.code) if a in body_at or a not in x.plain]
            lf.resumes, lf.flow_end = set(res), ends(img, lf.ins)
            return lf
    else:
        reg = {}

        def body():
            lf = lift2il.Lifter(img, va, n, mask, partial=partial)
            lf.listed = size
            return lf
    try:
        lf, il = lift2il.checked(body, od, partial)
    except Unsupported as ex:
        if x.shared and "a piece of a function" in str(ex):
            raise Unsupported("it goes on at %x, in code that other hand-written functions run too" % x.shared[0])
        raise
    lf.extent = x
    if seh:
        il = finish_seh(lf, il, x, parts, od)
    elif lf.eh and not partial:
        il = finish(lf, il, x, reg, od)
    return lf, il
