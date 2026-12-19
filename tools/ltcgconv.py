#!/usr/bin/env python3
"""Calling conventions of an /LTCG binary's functions, read off the original code.

usage: ltcgconv.py c2.dll [--out work/ltcgconv/c2.dll.json] [--show SYM|VA ...] [--custom]

Under /LTCG the code generator may give a function nothing outside the program reaches a custom convention:
arguments in registers its decorated name doesn't promise (eax, esi, edi, ...), and callers that keep values in
registers it is known not to touch. Neither is written in the source; both follow from the whole program. This
tool reads them back from the original, per function:

  args      registers read before they are written on some path from the entry (backward liveness over the
            function's control flow, found by recursive descent from the entry; jump tables are followed)
  clobbers  registers written on some path and not restored (a register pushed in the entry block and popped
            again is saved, not clobbered)
  pops      bytes the function's `ret N` pops

A leading `push ecx` reserves stack and is not counted as a use of ecx (an approximation: a fastcall function
that stores its ecx argument that way and only reads it back from the stack is missed). Calls to functions that
never return end a block (what follows them is often a jump table). A call counts as reading its callee's args and writing its callee's clobbers; a jump to another function as a call
followed by a return. Summaries are computed for all functions together and repeated until none changes (args and
clobbers only grow). Imports and indirect calls are taken as standard: they read no register and clobber eax, ecx,
edx. Library functions (objects outside the compiler's utc build tree: the CRT, delay-load helpers) are taken as
standard and not analysed. esp is not tracked; ebp is.

`custom` marks a function whose args or clobbers differ from what its decorated name promises: @f@N (fastcall)
reads at most ecx and edx and pops N-8, _f@N (stdcall) reads none and pops N, _f (cdecl) reads none and pops nothing,
and every standard function may clobber eax, ecx, edx.
Clobbering fewer of those is not custom by itself (callers can't rely on it without IPRA), so `keeps` lists them
apart: registers among eax/ecx/edx the function leaves intact, which IPRA lets callers keep values in.
"""
import argparse, collections, json, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import capstone
from capstone import x86
from image import Image, ROOT

REGS = ["eax", "ecx", "edx", "ebx", "esi", "edi", "ebp"]
SAVED = {"ebx", "esi", "edi", "ebp"}
SCRATCH = {"eax", "ecx", "edx"}
SUB = {}
for full, parts in {"eax": "al ah ax", "ecx": "cl ch cx", "edx": "dl dh dx", "ebx": "bl bh bx", "esi": "si sil",
                    "edi": "di dil", "ebp": "bp bpl"}.items():
    SUB[full] = full
    for p in parts.split():
        SUB[p] = full

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md.detail = True


def regset(cs_regs):
    out = set()
    for r in cs_regs:
        n = SUB.get(md.reg_name(r))
        if n:
            out.add(n)
    return out


NORETURN = set()        # vas of functions that never return (filled by main(); calls to them end a block)


class Func:
    def __init__(self, img, row):
        self.va, self.size, self.sym = row["va"], row["size"], row["symbol"]
        self.img = img
        self.blocks = {}          # start -> list of insns
        self.succ = {}            # start -> [starts]
        self.calls = []           # (block start, insn index, target va or None)
        self.ok = True
        self.over = False         # more registers look like arguments than the declared bytes allow
        self._decode()

    def inside(self, a):
        return self.va <= a < self.va + self.size

    def _decode(self):
        img, todo, seen_insn, leaders = self.img, [self.va], {}, {self.va}
        while todo:
            a = todo.pop()
            while self.inside(a) and a not in seen_insn:
                try:
                    i = next(md.disasm(img.read(a, 16), a))
                except StopIteration:
                    self.ok = False
                    break
                seen_insn[a] = i
                g = set(i.groups)
                nxt = a + i.size
                if capstone.CS_GRP_RET in g:
                    break
                if capstone.CS_GRP_CALL in g and target(i) in NORETURN:
                    break                    # what follows a call to exit/_fatal is data (a jump table) or padding
                if capstone.CS_GRP_JUMP in g:
                    op = i.operands[0]
                    tg = []
                    if op.type == x86.X86_OP_IMM:
                        tg = [op.imm]
                    elif op.type == x86.X86_OP_MEM and op.mem.base == 0 and op.mem.scale == 4:
                        t = op.mem.disp & 0xffffffff
                        while True:      # jump table: dwords pointing into the function
                            try:
                                d = int.from_bytes(img.read(t, 4), "little")
                            except Exception:
                                break
                            if d == 0 and t == op.mem.disp & 0xffffffff:
                                t += 4           # an unreachable case 0: its entry is left null
                                continue
                            if not self.inside(d):
                                break
                            tg.append(d)
                            t += 4
                        if not tg:
                            self.ok = False
                    for t in tg:
                        if self.inside(t):
                            leaders.add(t)
                            todo.append(t)
                    if i.mnemonic == "jmp":
                        break
                    leaders.add(nxt)
                a = nxt
        if not seen_insn:
            self.ok = False
            return
        order = sorted(seen_insn)
        cur = None
        for a in order:
            if a in leaders or cur is None or a != prev_end:
                cur = a
                self.blocks[cur] = []
            self.blocks[cur].append(seen_insn[a])
            prev_end = a + seen_insn[a].size
        # successors
        for s, ins in self.blocks.items():
            last = ins[-1]
            g = set(last.groups)
            out = []
            if capstone.CS_GRP_RET in g or (capstone.CS_GRP_CALL in g and target(last) in NORETURN):
                pass
            elif capstone.CS_GRP_JUMP in g:
                op = last.operands[0]
                if op.type == x86.X86_OP_IMM:
                    if self.inside(op.imm):
                        out.append(op.imm)
                elif op.type == x86.X86_OP_MEM and op.mem.base == 0 and op.mem.scale == 4:
                    t = op.mem.disp & 0xffffffff
                    while True:
                        try:
                            d = int.from_bytes(self.img.read(t, 4), "little")
                        except Exception:
                            break
                        if d == 0 and t == op.mem.disp & 0xffffffff:
                            t += 4
                            continue
                        if not self.inside(d):
                            break
                        out.append(d)
                        t += 4
                if last.mnemonic != "jmp":
                    out.append(last.address + last.size)
            else:
                out.append(last.address + last.size)
            self.succ[s] = [o for o in out if o in self.blocks]
        self.pops = 0
        for ins in self.blocks.values():
            last = ins[-1]
            if capstone.CS_GRP_RET in set(last.groups) and last.operands:
                self.pops = last.operands[0].imm
        # saved registers: ebx/esi/edi/ebp pushed and popped again (in the entry block, or after an early-exit test:
        # the code generator may test first and save later)
        pushes = {i.op_str for ins in self.blocks.values() for i in ins if i.mnemonic == "push"}
        pops = {i.op_str for ins in self.blocks.values() for i in ins if i.mnemonic == "pop"}
        self.saved = SAVED & pushes & pops
        if not any(capstone.CS_GRP_RET in set(ins[-1].groups) for ins in self.blocks.values()):
            written = set()                  # no return (calls exit): its saves are never popped
            for i in self.blocks[self.va]:
                if i.mnemonic == "push" and i.op_str in SAVED and i.op_str not in written:
                    self.saved.add(i.op_str)
                written |= self.access(i)[1]

    @staticmethod
    def access(i):
        if i.mnemonic in ("lea", "mov") and len(i.operands) == 2 and i.operands[0].type == x86.X86_OP_REG:
            a, b = i.operands
            if (b.type == x86.X86_OP_MEM and i.mnemonic == "lea" and b.mem.base == a.reg and b.mem.index == 0
                    and b.mem.disp == 0) or (b.type == x86.X86_OP_REG and b.reg == a.reg):
                return set(), set()          # alignment padding (lea ebx,[ebx]; mov edi,edi): a no-op
        try:
            r, w = i.regs_access()
        except capstone.CsError:
            return set(), set()
        r, w = regset(r), regset(w)
        if i.mnemonic in ("xor", "sub", "sbb") and len(i.operands) == 2 and i.operands[0].type == x86.X86_OP_REG \
                and i.operands[1].type == x86.X86_OP_REG and i.operands[0].reg == i.operands[1].reg:
            r -= regset([i.operands[0].reg]) if i.mnemonic != "sbb" else set()
        if i.mnemonic in ("or", "and") and len(i.operands) == 2 and i.operands[0].type == x86.X86_OP_REG \
                and i.operands[0].size == 4 and i.operands[1].type == x86.X86_OP_IMM \
                and i.operands[1].imm & 0xffffffff == (0xffffffff if i.mnemonic == "or" else 0):
            r -= regset([i.operands[0].reg])          # or eax, -1 / and eax, 0: a constant, not a use
        return r, w


def target(i):
    op = i.operands[0] if i.operands else None
    if op is not None and op.type == x86.X86_OP_IMM:
        return op.imm
    return None


def exits(f, last):
    """Does a block ending in `last` leave the function normally (a return, or a jump elsewhere that returns)?"""
    if capstone.CS_GRP_RET in set(last.groups):
        return True
    if last.mnemonic != "jmp":
        return False
    t = target(last)
    if t is not None:
        return not f.inside(t) and t not in NORETURN
    op = last.operands[0]
    # an indirect jump that is not a jump table (jmp [__imp_x], jmp eax): a tail call through a pointer
    return not (op.type == x86.X86_OP_MEM and op.mem.base == 0 and op.mem.scale == 4)


def entry_push_is_argument(ins):
    """`push ecx` first, then a call whose cleanup takes more dwords than were pushed since: it is that call's argument
    (p2malloc: push ecx; call [malloc]; add esp, 4)."""
    n = 0
    for k, i in enumerate(ins[1:], 1):
        if i.mnemonic == "push":
            n += 1
        elif i.mnemonic == "call":
            nx = ins[k + 1] if k + 1 < len(ins) else None
            m = re.match(r"esp, (0x[0-9a-f]+|\d+)$", nx.op_str) if nx is not None and nx.mnemonic == "add" else None
            return bool(m) and int(m.group(1), 0) // 4 > n
        elif i.mnemonic in ("pop", "sub", "add") and "esp" in i.op_str or i.mnemonic == "pop":
            return False
    return False


def analyse(fn, summ, detail=None):
    """(args, clobbers) of fn given callee summaries summ {va: (args, clobbers)}. detail: a dict that gets the
    per-block use, defs and live_in sets (for --why)."""
    use, defs = {}, {}
    for s, ins in fn.blocks.items():
        u, d = set(), set()
        for k, i in enumerate(ins):
            g = set(i.groups)
            is_call = capstone.CS_GRP_CALL in g
            tail = capstone.CS_GRP_JUMP in g and i.mnemonic == "jmp" and target(i) is not None and not fn.inside(target(i))
            if is_call or tail:
                t = target(i)
                ca, cc = summ.get(t, (set(), set(SCRATCH))) if t is not None else (set(), set(SCRATCH))
                r, w = Func.access(i)          # memory operand registers of an indirect call
                r -= {"esp"}
                u |= (r | ca) - d
                d |= cc
                continue
            if i.mnemonic == "push" and i.op_str in fn.saved:
                continue                     # a save, not a use
            if s == fn.va and k == 0 and i.mnemonic == "push" and i.op_str == "ecx" and not entry_push_is_argument(ins):
                continue                     # `push ecx` first: 4 bytes of stack for a local, not a use of ecx
            if fn.over and i.mnemonic == "push" and i.op_str == "ecx" and "ecx" not in d:
                continue                     # the same, after an early exit: see over_declared
            if i.mnemonic == "pop" and i.op_str in fn.saved:
                continue                     # a restore, not a clobber
            r, w = Func.access(i)
            u |= r - d
            d |= w
        use[s], defs[s] = u, d
    live_in = {s: set() for s in fn.blocks}
    changed = True
    while changed:
        changed = False
        for s in sorted(fn.blocks, reverse=True):
            out = set()
            for t in fn.succ[s]:
                out |= live_in[t]
            new = use[s] | (out - defs[s])
            if new != live_in[s]:
                live_in[s] = new
                changed = True
    if detail is not None:
        detail.update(use=use, defs=defs, live_in=live_in)
    args = live_in.get(fn.va, set()) & set(REGS)
    clob = set()
    for d in defs.values():
        clob |= d
    clob = (clob & set(REGS)) - fn.saved
    return args, clob


def promised(sym):
    if sym.startswith("@"):
        return {"ecx", "edx"}
    return set()


def promised_pops(sym):
    """bytes a standard function of this decoration pops: fastcall @f@N pops N-8 or 0 (two dword args in
    registers; a larger first argument is not handled), stdcall _f@N pops N, cdecl none. None: not known."""
    m = re.match(r"^@.*@(\d+)$", sym)
    if m:
        return max(0, int(m.group(1)) - 8)
    m = re.match(r"^_.*@(\d+)$", sym)
    if m:
        return int(m.group(1))
    if sym.startswith("_"):
        return 0
    return None


def all_popped(f):
    """The callee pops every declared byte: no parameter is in a register."""
    m = re.match(r"^@.*@(\d+)$", f.sym or "")
    return m is not None and f.pops == int(m.group(1))


def over_declared(f, args):
    """More arguments than the decoration's bytes: one of them is a scratch `push ecx` further down."""
    m = re.match(r"^@.*@(\d+)$", f.sym or "")
    return m is not None and 4 * len(args) + f.pops > int(m.group(1))


def table(img):
    """({va: convention}, the decoded functions, the rows) of an image (tools/linkside.py: also of our own link)."""
    NORETURN.clear()
    rows = [r for r in img.rows if r.get("flags") == "function" and r.get("size")]
    def decode():
        out = {}
        for r in rows:
            f = Func(img, r)
            if f.ok and f.blocks:
                out[f.va] = f
        return out
    funcs = decode()
    # functions with no path to a return (exit, _fatal, and those that end in a call to one): until none is added
    while True:
        nr = {va for va, f in funcs.items()
              if not any(exits(f, ins[-1]) for ins in f.blocks.values())}
        nr |= {r["va"] for r in rows if r["symbol"] in ("_exit", "__exit", "_abort", "__amsg_exit")}
        if nr <= NORETURN:
            break
        NORETURN.update(nr)
        funcs = decode()
    print("%d functions never return" % len(NORETURN), file=sys.stderr)
    # library code (the CRT, delay-load helpers: objects from outside the compiler's own build tree) was not
    # compiled with the program: it has the standard convention. Its bodies are not analysed: some read every
    # register on purpose (__report_gsfailure captures a CONTEXT record), which would poison every caller.
    lib = {r["va"] for r in rows if "\\utc\\" not in (r.get("obj") or "").lower()}
    # c2's floating-point library (_FM*: hand-written assembly, cdecl) saves registers by pushing them, not uses
    lib |= {r["va"] for r in rows if re.match(r"__FM", r["symbol"] or "")}
    one = lambda sym: re.fullmatch(r"@.*@[0-4]", sym or "") is not None     # one dword: ecx only
    summ = {va: ((promised(funcs[va].sym) - ({"edx"} if one(funcs[va].sym) else set()), set(SCRATCH)) if va in lib
                 else (set(), set())) for va in funcs}
    # Two fixpoints, in this order. Clobbers depend only on callees' clobbers (they only grow). Arguments depend on
    # callees' arguments (more of them: more live) and on their clobbers (more of them: fewer live), so they are
    # computed with the clobbers final, starting from none and never carried over: a register read after a call is
    # live at entry only while the call is not yet known to clobber it (an earlier union kept such registers for
    # good: RestrictToReg got eax).
    for phase in ("clobbers", "args"):
        for it in range(50):
            changed = 0
            for va in sorted(set(funcs) - lib):
                ar, cl = analyse(funcs[va], summ)
                if phase == "args" and not funcs[va].over and over_declared(funcs[va], ar):
                    funcs[va].over = True
                    ar, cl = analyse(funcs[va], summ)
                if all_popped(funcs[va]):                  # nothing is left for a register: what reads one is a
                    ar = set()                             # scratch push or a variable set on some paths only
                new = (summ[va][0], cl | summ[va][1]) if phase == "clobbers" else (ar, summ[va][1])
                if new != summ[va]:
                    summ[va] = new
                    changed += 1
            print("%s pass %d: %d changed" % (phase, it + 1, changed), file=sys.stderr)
            if not changed:
                break
    out = {}
    for va, f in funcs.items():
        ar, cl = summ[va]
        pr = promised(f.sym)
        out["%08x" % va] = dict(sym=f.sym, args=sorted(ar, key=REGS.index), clobbers=sorted(cl, key=REGS.index),
                                pops=f.pops, keeps=sorted(SCRATCH - cl, key=REGS.index),
                                custom=bool((ar - pr) or (cl - SCRATCH) or
                                            (promised_pops(f.sym) not in (None, f.pops))))
    return out, funcs, rows


def run(img, path):
    out, _f, _r = table(img)
    json.dump(out, open(path, "w"), indent=0, sort_keys=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("binary")
    ap.add_argument("--out")
    ap.add_argument("--show", nargs="*", default=[])
    ap.add_argument("--custom", action="store_true", help="list the custom-convention functions")
    ap.add_argument("--check-exports", action="store_true",
                    help="soundness check: exported functions must have the standard convention")
    a = ap.parse_args()
    img = Image(a.binary)
    out, funcs, rows = table(img)
    path = a.out or os.path.join(ROOT, "work", "ltcgconv", os.path.basename(img.path).lower() + ".json")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    json.dump(out, open(path, "w"), indent=0, sort_keys=True)
    n = len(out)
    nc = sum(v["custom"] for v in out.values())
    nk = sum(bool(v["keeps"]) for v in out.values())
    print("%d functions (%d of %d decoded); custom convention: %d; keep some of eax/ecx/edx intact: %d -> %s"
          % (n, len(funcs), len(rows), nc, nk, os.path.relpath(path, ROOT)))
    for k in a.show:
        r = img.func(int(k, 16) if re.fullmatch(r"[0-9a-fA-F]{8}", k) else k)
        v = out.get("%08x" % r["va"]) if r else None
        print(k, json.dumps(v))
    if a.check_exports:
        img.pe.parse_data_directories()
        ex = {img.base + e.address for e in getattr(img.pe, "DIRECTORY_ENTRY_EXPORT").symbols}
        bad = [(va, v) for va, v in out.items() if int(va, 16) in ex and v["custom"]]
        print("exported: %d analysed, %d custom" % (sum(int(va, 16) in ex for va in out), len(bad)))
        for va, v in bad[:20]:
            print("  ", va, v["sym"], "args", v["args"], "clobbers", v["clobbers"], "pops", v["pops"])
    if a.custom:
        for va, v in sorted(out.items()):
            if v["custom"]:
                print(va, v["sym"], "args", ",".join(v["args"]) or "-", "clobbers", ",".join(v["clobbers"]) or "-",
                      "pops", v["pops"])


if __name__ == "__main__":
    main()
