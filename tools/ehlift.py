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

and for SEH OPEHFRAME kind=seh to=<enclosing levels>, OPEHFILTER / OPEHFINALLY / OPEHEXCEPT with level=N.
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


def flow(img, code, heads, at, va):
    """the addresses of `code` reached from `at` without entering another head"""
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
            if m == "call" and imm(i) is not None and L.throws(imm(i)):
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
        return False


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


def regions(img, x, node_disp=-4):
    """{head: (its instructions, {places in it where a handler goes on})}; the body under x.va"""
    code, heads = x.code, set(x.heads)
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
        if any(re.search(r"(?<![\w])%s:" % n, l.split(" <- ", 1)[-1]) for l in il):
            raise Unsupported("EH: the stack pointer kept in the frame is read")
        il[k] = None
    return [l for l in il if l]


def run(img, va, size, mask, partial, od):
    """run_checked for a function whose tables are read here: (Lifter, IL). None: nothing of this file's concern."""
    n, x = ehtables.whole(img, va, size)
    body = None
    if n > size:
        mask = masked(img, [i for a, i in x.code.items() if a >= va + size], mask, va) if mask is not None else None
    if x.heads and x.tab["kind"] == "c++":
        reg = regions(img, x)
        ins, res = reg[va]

        def body():
            lf = lift2il.Lifter(img, va, n, mask, ins=ins)
            lf.listed, lf.heads = size, set(x.heads)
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
    if lf.eh and not partial:
        il = finish(lf, il, x, reg, od)
    return lf, il
