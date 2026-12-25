#!/usr/bin/env python3
"""Count how often each basic block, branch direction and jump-table target of chosen c2.dll functions runs while
the compiler compiles ordinary code.  Doc: docs/c2/c2count.md

usage: c2count.py setup [--c2 BUILD]               copy the stock toolchain's VC/Bin to work/c2count/<build>/, patch
                                                   its c2.dll's entry to load c2count.dll, build c2count.dll
       c2count.py plan FUNC.. [--csv functions.csv] [--list FILE] --out PLANDIR
                                                   decode the functions (FUNC: VA, VA:SIZE, VA:SIZE+COLDVA:SIZE..)
                                                   and write PLANDIR/plan.bin (the counted copies) and plan.json
       c2count.py run --plan PLANDIR --out OUTDIR [--verify] [--mix NAME] -- CL ARGS..
                                                   one cl compile with the counting compiler; --verify also compiles
                                                   with the stock compiler and requires the same object bytes
       c2count.py batch --plan PLANDIR --out OUTDIR [--mix NAME=FLAGS].. [--jobs N] [--verify] SRC..
                                                   every SRC under every option mix (default O1 and O2); a mix with
                                                   /GL compiles /GL and links /LTCG (c2 runs in link.exe)
       c2count.py report --plan PLANDIR OUTDIR.. [--func F] [--by-mix] [--json FILE] [--check]
                                                   per block hits, per branch taken / not taken, per jump table the
                                                   hits of each target, summed over every count file under OUTDIR;
                                                   --check: flow conservation (block hits = entries + incoming edges)
       c2count.py counts --plan PLANDIR OUTDIR.. --va VA --func DECORATED --asm BUILD.asm --log COUNTSMAP.log
                         [--mix M] [--map auto|code|approx|line] [--strict S] [--loops LOG] [--json FILE]
                                                   a c2force `counts` line for the function: each branch of the
                                                   original mapped to c2's counter by the counter's place in the final
                                                   code of a `countsmap FUNC` compile (byte-exact: exactly; not
                                                   byte-exact: by an approximate block alignment); docs/c2/c2count.md
                                                   "From counts to a counts line"

The counting compiler is work/c2count/<build>/ (VC/Bin copied from work/toolchain/c2-<build>, INCLUDE, LIB and SDK
linked). Its c2.dll differs from the stock one only in the entry-point cave (tools/c2trace.py cave), which loads
c2count.dll; without C2COUNT_PLAN in the environment c2count.dll does nothing. The default build is 17.00.61030-x64
(VC/bin/x86_amd64/c2.dll, the x86-hosted compiler for x64, image base 0x10000000); --c2 picks another x86-hosted c2.
"""
import argparse, collections, concurrent.futures, glob, hashlib, json, os, re, shutil, struct, subprocess, sys
import tempfile, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
if "C2_BUILD" not in os.environ and "--c2" not in sys.argv[1:sys.argv.index("--") if "--" in sys.argv else None]:
    os.environ["C2_BUILD"] = "17.00.61030-x64"
import c2build                       # takes --c2 BUILD out of sys.argv
import capstone
from capstone import x86 as cx

ROOT = c2build.ROOT
BUILD = c2build.name()
CDIR = os.path.join(ROOT, "work", "c2count", BUILD)        # the counting toolchain
STOCK = c2build.toolchain() if c2build.table() else os.path.join(ROOT, "work", "toolchain", "vs2005")
DLL_C = os.path.join(os.path.dirname(os.path.abspath(__file__)), "c2count_dll.c")
SAVEALL = os.environ.get("C2COUNT_SAVEALL", "")   # debugging: pushfd / popfd around every counter
BARE = os.environ.get("C2COUNT_BARE") == "1"    # debugging: the copies without counter code (all counts 0)
PLAN_MAGIC, OUT_MAGIC = 0x50433243, 0x4f433243
STATUS = {0: "ok", 1: "c2.dll not at its image base (old c2count.dll)",
          2: "a patch site's bytes differ from the plan (another c2.dll? nothing counted)", 3: "plan unreadable"}


# ----------------------------------------------------------------------------------------------------------- setup

def setup():
    import c2trace
    src = c2build.tcpath(STOCK, "VC", "Bin")
    c2 = os.path.join(src, "c2.dll")
    if c2build.table() and c2build.sha256(c2) != c2build.get("c2_sha256"):
        sys.exit("%s is not c2.dll %s" % (c2, BUILD))
    binp = os.path.join(CDIR, "VC", "Bin")
    os.makedirs(binp, exist_ok=True)
    for n in os.listdir(src):                  # real copies: wine looks for c2.dll beside the cl.exe it started
        s, d = os.path.join(src, n), os.path.join(binp, n)
        if n.lower() in ("c2.dll", "c2trace.dll") or os.path.exists(d):
            continue
        (shutil.copytree if os.path.isdir(s) else shutil.copy2)(s, d)
    for part in (("VC", "INCLUDE"), ("VC", "LIB"), ("SDK",)):
        d = os.path.join(CDIR, *part)
        if not os.path.lexists(d):
            os.symlink(os.path.realpath(c2build.tcpath(STOCK, *part)), d)
    c2trace._replace(os.path.join(binp, "c2.dll"), c2trace.patch_c2(open(c2, "rb").read(), "c2count.dll"))
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
        s = os.path.join(d, "c2count.c")
        shutil.copy(DLL_C, s)
        db, root = c2trace.dll_builder()
        env = {"C2_BUILD": db} if db else None
        cl = ["/nologo", "/O2", "/GS-", "/LD", "/W3", s, "/Fo" + os.path.join(d, "c2count.obj"),
              "/Fe" + os.path.join(d, "c2count.dll")]
        cl += ["/link", "/NODEFAULTLIB", "/ENTRY:DllMain", kernel32_lib(c2trace, env, d)]
        rc, out = c2trace.run_tool(cl, trace=False, extra_env=env)
        if rc or not os.path.isfile(os.path.join(d, "c2count.dll")):
            sys.exit(out)
        c2trace._replace(os.path.join(binp, "c2count.dll"), open(os.path.join(d, "c2count.dll"), "rb").read())
    print("counting compiler: %s (c2.dll entry -> cave loading c2count.dll)" % os.path.relpath(CDIR, ROOT))


K32 = ("CloseHandle@4", "CreateFileA@28", "DisableThreadLibraryCalls@4", "FlushInstructionCache@12",
       "GetCurrentProcess@0", "GetCurrentProcessId@0", "GetTickCount@0", "GetEnvironmentVariableA@12",
       "GetFileSize@8", "GetModuleHandleA@4", "ReadFile@20", "VirtualAlloc@16", "VirtualProtect@16", "WriteFile@20")


def kernel32_lib(c2trace, env, d):
    """An import library for the kernel32 functions c2count_dll.c uses (Visual C++ 2012 from the ISO has no Windows
    SDK): `link /LIB /DEF`, then each import record marked "undecorate" (c2trace.kernel32_lib does the same)."""
    dfile, out = os.path.join(d, "k32.def"), os.path.join(d, "k32.lib")
    open(dfile, "w").write("LIBRARY kernel32.dll\nEXPORTS\n" + "".join("  %s\n" % x for x in K32))
    rc, txt = c2trace.run_tool(["--tool", "link", "/LIB", "/nologo", "/MACHINE:X86", "/DEF:" + dfile, "/OUT:" + out],
                               trace=False, extra_env=env)
    if rc or not os.path.isfile(out):
        sys.exit("lib /DEF for kernel32 failed:\n" + txt)
    b = bytearray(open(out, "rb").read())
    i = 8
    while i + 60 <= len(b):
        size, m = int(b[i + 48:i + 58].decode().strip()), i + 60
        if b[m:m + 4] == b"\0\0\xff\xff":
            w = int.from_bytes(b[m + 18:m + 20], "little")
            b[m + 18:m + 20] = ((w & ~(7 << 2)) | (3 << 2)).to_bytes(2, "little")
        i = m + size + (size & 1)
    open(out, "wb").write(bytes(b))
    return out


# ------------------------------------------------------------------------------------------------------ the image

class Image:
    def __init__(self, path):
        import pefile
        self.pe = pefile.PE(path, fast_load=True)
        self.base = self.pe.OPTIONAL_HEADER.ImageBase
        self.data = open(path, "rb").read()
        self.secs = [(self.base + s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData,
                      s.Name.rstrip(b"\0").decode()) for s in self.pe.sections]
        self.pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"]])
        self.relocs = {e.rva + self.base for blk in getattr(self.pe, "DIRECTORY_ENTRY_BASERELOC", [])
                       for e in blk.entries if e.type == 3}     # HIGHLOW: a 32-bit absolute address at this VA

    def sec(self, va):
        for a, vs, rp, rs, n in self.secs:
            if a <= va < a + vs:
                return n
        return None

    def read(self, va, n):
        for a, vs, rp, rs, nm in self.secs:
            if a <= va < a + vs:
                o = va - a
                return self.data[rp + o:rp + min(o + n, rs)].ljust(n, b"\0")
        raise ValueError("%x is in no section" % va)

    def branch_targets(self):
        """{target VA: [source VA]} of every rel32 call, jmp and jcc pattern in .text (a byte scan, not a decode: a
        target is used only where it is an instruction boundary of the decoded function)."""
        if getattr(self, "_bt", None) is None:
            self._bt = {}
            for a, vs, rp, rs, nm in self.secs:
                if nm != ".text":
                    continue
                d = self.data[rp:rp + min(vs, rs)]
                for m in re.finditer(rb"[\xe8\xe9]|\x0f[\x80-\x8f]", d):
                    o = m.end()
                    if o + 4 > len(d):
                        continue
                    t = (a + o + 4 + struct.unpack_from("<i", d, o)[0]) & 0xffffffff
                    if a <= t < a + vs:
                        self._bt.setdefault(t, []).append(a + m.start())
        return self._bt

    def u32(self, va):
        return struct.unpack("<I", self.read(va, 4))[0]


STOPS = ("ret", "retn", "retf", "int3", "hlt", "ud2", "iret", "iretd")   # last word: `rep ret` is a return
REG32 = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"]
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
MD.detail = True
NOPS = (b"\x90", b"\xcc", b"\x8b\xff", b"\x8b\xc0", b"\x8d\x49\x00", b"\x8d\x40\x00", b"\x8d\x64\x24\x00",
        b"\x8d\xa4\x24\x00\x00\x00\x00", b"\x8d\x9b\x00\x00\x00\x00", b"\x8d\xa4\x24\x00\x00\x00\x00")
FLAG_KILL = {"cmp", "test", "add", "sub", "and", "or", "xor", "neg", "imul", "mul", "bt", "bsf", "bsr", "cmpxchg",
             "xadd", "comisd", "comiss", "ucomisd", "ucomiss", "fcomi", "fcomip", "fucomi", "fucomip", "sahf",
             "popfd", "call"}
FLAG_READ_MN = {"adc", "sbb", "pushfd", "pushf", "lahf", "rcl", "rcr", "into", "salc", "cmc"}


def flags_read(i):
    m = i.mnemonic
    if m in FLAG_READ_MN or m.startswith("set") or m.startswith("cmov") or m.startswith("fcmov"):
        return True
    if m.startswith("j") and m != "jmp":
        return True
    try:
        if i.eflags & (cx.X86_EFLAGS_TEST_OF | cx.X86_EFLAGS_TEST_SF | cx.X86_EFLAGS_TEST_ZF | cx.X86_EFLAGS_TEST_PF
                       | cx.X86_EFLAGS_TEST_CF | cx.X86_EFLAGS_TEST_AF | cx.X86_EFLAGS_TEST_DF):
            return m not in ("cld", "std", "movsb", "movsd", "movsw", "stosb", "stosd", "stosw", "lodsb", "lodsd",
                             "cmpsb", "cmpsd", "scasb", "scasd") and not m.startswith("rep")
    except Exception:
        pass
    return False


def flags_killed(i):
    """True when `i` writes all of CF ZF SF OF PF (and reads none first): flags are dead before it."""
    return i.mnemonic in FLAG_KILL and not flags_read(i)


class Block:
    def __init__(self, start):
        self.start, self.insns, self.kind, self.succ, self.target = start, [], None, [], None
        self.table = None          # [(slot, target)] for a table jump
        self.live = True           # flags live at the head

    @property
    def end(self):
        return self.insns[-1].address + self.insns[-1].size


class Func:
    def __init__(self, img, va, size, cold=(), name=None, extra=()):
        self.img, self.va, self.name = img, va, name or "f_%08x" % va
        self.extra = sorted(extra)     # more entry points: other code jumps or calls into the function there
        self.ranges = [(va, va + size)] + [(c, c + n) for c, n in cold]
        for a, b in self.ranges:
            if img.sec(a) != ".text" or img.sec(b - 1) != ".text":
                raise ValueError("%s: %x..%x is not in c2.dll's .text" % (self.name, a, b))
        self.notes, self.blocks, self.tables = [], {}, {}
        self.decode()

    def inr(self, a):
        return any(x <= a < y for x, y in self.ranges)

    def range_end(self, a):
        for x, y in self.ranges:
            if x <= a < y:
                return y

    def insn(self, a):
        i = next(MD.disasm(self.img.read(a, 16), a, 1), None)
        if i is None:
            raise ValueError("%s: no instruction decodes at %x" % (self.name, a))
        return i

    def table_at(self, i, walk):
        """(table VA, [targets]) for `jmp dword ptr [idx*4 + T]`, else None. The size: entries that point into the
        function, cut to the bound of a `cmp idx, N` / `ja` before it in the same walk when there is one."""
        if len(i.operands) != 1 or i.operands[0].type != cx.X86_OP_MEM:
            return None
        m = i.operands[0].mem
        if m.base or not m.index or m.scale != 4 or m.segment:
            return None
        t, idx = m.disp & 0xffffffff, MD.reg_name(m.index)
        bound, btab = None, None                   # bound: the dword table's size; btab: (byte table VA, size)
        want = idx
        seq = list(walk[-12:])
        while len(seq) < 12:                       # the bound check is often in the block before (cmp; ja)
            p = self.ends.get(seq[0].address)
            if p is None:                          # or before a jump to the head of this code (an earlier descent's)
                js = self.prev_jumps.get(seq[0].address, [])
                p = js[0] if len(js) == 1 else None
                if p is None:
                    break
            seq.insert(0, p)
        # walking back from the jump: `cmp idx, N` directly followed by `ja` (N + 1 slots) or `jae` (N) bounds the
        # table, if nothing in between writes idx; `movzx idx, byte ptr [r + B]` switches to the byte table B's index r
        for k in range(len(seq) - 1, -1, -1):
            p, ops = seq[k], seq[k].operands
            nx = seq[k + 1] if k + 1 < len(seq) else None
            if p.mnemonic == "cmp" and len(ops) == 2 and ops[0].type == cx.X86_OP_REG and \
                    MD.reg_name(ops[0].reg) == want and ops[1].type == cx.X86_OP_IMM:
                if nx is None or nx.mnemonic not in ("ja", "jae"):
                    break
                n = (ops[1].imm & 0xffffffff) + (1 if nx.mnemonic == "ja" else 0)
                if btab is None:
                    bound = n
                else:
                    btab = (btab[0], n)
                    bound = max(self.img.read(btab[0], n)) + 1
                break
            if p.mnemonic == "movzx" and ops[0].type == cx.X86_OP_REG and MD.reg_name(ops[0].reg) == want and \
                    ops[1].type == cx.X86_OP_MEM and ops[1].size == 1 and btab is None:
                mm = ops[1].mem                    # movzx idx, byte ptr [r + B]: the byte table B indexed by r
                r = mm.index or mm.base
                if not r or (mm.index and mm.base):
                    break
                btab, want = (mm.disp & 0xffffffff, None), MD.reg_name(r)
                continue
            try:
                wr = {MD.reg_name(r) for r in p.regs_access()[1]}
            except Exception:
                wr = {"?"}
            if want in wr or "?" in wr or want is None:
                break                              # idx changed after its check (`dec eax`): no bound
        out = []
        while bound is None or len(out) < bound:
            v = self.img.u32(t + 4 * len(out))
            inside = self.inr(v)
            if bound is None and (not inside or (out and (t + 4 * len(out)) in self.starts_seen)):
                break                              # no bound: the entries that point into the function
            if not inside:
                if self.img.sec(v) != ".text":
                    self.notes.append("table at %x: the bound says %d entries, entry %d is %x (not code): %d kept"
                                      % (t, bound, len(out), v, len(out)))
                    break
                self.notes.append("table at %x: slot %d goes to %x, outside the function's ranges (a cold piece "
                                  "missing from the list?): counted as an edge, its code not" % (t, len(out), v))
            out.append(v)
        if bound is None:
            self.notes.append("table at %x: no bound found before the jump; %d entries (those that point into the "
                              "function)" % (t, len(out)))
        if btab and btab[1]:
            self.bytetabs.append(btab)
        self.exact[i.address] = bound is not None and len(out) == bound
        return t, out

    def descend(self, barrier, first=False):
        """One recursive descent from the entry and every table target. A walk stops at `barrier` bytes (tables found
        by an earlier descent: code after a call that does not return can run into them). first: the tables are not
        known yet, so a walk that meets what cannot be code stops there and sets `self.cut` instead of raising; the
        next descent raises if knowing the tables did not explain it."""
        self.cut = False
        self.starts_seen, self.bytetabs, self.tables, self.ends, self.jumps = set(), [], {}, {}, {}
        self.exact = {}                # table jump -> its size is the bound check's (else the copy guards the index)
        code, leaders, todo, walks_end = {}, {self.va} | set(self.extra), [self.va] + list(self.extra), {}
        tabbytes = set()
        while todo:
            a = todo.pop()
            if a in code:
                leaders.add(a)
                continue
            walk = []
            while True:
                if not self.inr(a) or (a in barrier and walk):
                    walks_end[walk[-1].address] = ("out", a)
                    break
                if a in code:                           # ran into decoded code: a join
                    leaders.add(a)
                    break
                i = self.insn(a)
                if any(x in code for x in range(a + 1, a + i.size)) or any(
                        x in barrier for x in range(a + 1, a + i.size)):
                    if first:
                        self.cut = True
                        break
                    raise ValueError("%s: overlapping decode at %x" % (self.name, a))
                code[a] = i
                self.ends[a + i.size] = i
                walk.append(i)
                self.starts_seen.add(a)
                m, nx = i.mnemonic, a + i.size
                if m in ("loop", "loope", "loopne", "jecxz", "jcxz"):
                    if first:
                        self.cut = True
                        break
                    raise ValueError("%s: %s at %x is not supported" % (self.name, m, a))
                if m == "jmp" or (m.startswith("j") and len(i.operands) == 1):
                    op = i.operands[0]
                    if op.type == cx.X86_OP_IMM:
                        t = op.imm & 0xffffffff
                        if self.inr(t):
                            leaders.add(t)
                            todo.append(t)
                            self.jumps.setdefault(t, []).append(i)
                        if m != "jmp":
                            leaders.add(nx)
                            todo.append(nx)
                        break
                    tb = self.table_at(i, walk) if m == "jmp" else None
                    if tb:
                        self.tables[a] = tb
                        tabbytes.update(range(tb[0], tb[0] + 4 * len(tb[1])))
                        for bt, bn in self.bytetabs:
                            tabbytes.update(range(bt, bt + bn))
                        for t in tb[1]:
                            if self.inr(t):
                                leaders.add(t)
                                todo.append(t)
                    break
                if m.split()[-1] in STOPS:
                    break
                a = nx
        return code, leaders, walks_end, tabbytes

    def decode(self):
        """Recursive descent (again with the tables as barriers when code ran into one), then blocks split at every
        leader."""
        barrier, self.prev_jumps = set(), {}
        for k in range(5):
            code, leaders, walks_end, tabbytes = self.descend(barrier, first=k == 0)
            again = self.cut or any(x in tabbytes for a, i in code.items() for x in range(a, a + i.size))
            if not again and k == 0 and self.tables and any("no bound" in n for n in self.notes):
                again = True                       # once more, with the jumps known (a bound check before a jump)
            if not again:
                break
            barrier |= tabbytes
            self.prev_jumps = self.jumps
            self.notes = []
        else:
            raise ValueError("%s: code and table bytes overlap" % self.name)
        self.code = code
        order = sorted(code)
        blocks, cur, prev_end = {}, None, True
        for a in order:
            i = code[a]
            if prev_end or a in leaders or cur is None or cur.end != a:
                cur = blocks[a] = Block(a)
            cur.insns.append(i)
            m = i.mnemonic
            prev_end = (m.startswith("j") or m.split()[-1] in STOPS
                        or a in walks_end)
        # classify block ends
        for b in blocks.values():
            i = b.insns[-1]
            m, nx = i.mnemonic, i.address + i.size
            if i.address in self.tables:
                b.kind, b.table = "table", list(enumerate(self.tables[i.address][1]))
            elif m == "jmp" and i.operands[0].type == cx.X86_OP_IMM:
                b.kind, b.target = "jmp", i.operands[0].imm & 0xffffffff
            elif m.startswith("j") and m != "jmp":
                b.kind, b.target, b.succ = "jcc", i.operands[0].imm & 0xffffffff, [nx]
            elif m == "jmp":
                b.kind = "ijmp"
            elif m.split()[-1] in STOPS:
                b.kind = "stop"
            elif i.address in walks_end:
                b.kind, b.target = "out", nx           # falls out of the function's ranges (a call that does not return)
            else:
                b.kind, b.succ = "fall", [nx]
        self.blocks = blocks
        # gaps: bytes of the ranges that are neither code nor a table (padding is fine; anything else is reported)
        cov = set(tabbytes)
        datastarts = set()             # byte index tables (movzx r, byte ptr [r + T]) in the function's ranges
        for a, i in code.items():
            cov.update(range(a, a + i.size))
            if i.mnemonic == "movzx" and i.operands[1].type == cx.X86_OP_MEM and i.operands[1].size == 1:
                d = i.operands[1].mem.disp & 0xffffffff
                if self.inr(d):
                    datastarts.add(d)
        for x, y in self.ranges:
            a = x
            while a < y:
                if a in cov:
                    a += 1
                    continue
                e = a
                while e < y and e not in cov:
                    e += 1
                g = self.img.read(a, e - a)
                k = 2 if g[:1] == b"\xeb" and a + 2 + g[1] == e else 0    # a dead `jmp short` over padding
                while k < len(g):
                    for n in sorted(NOPS, key=len, reverse=True):
                        if g.startswith(n, k):
                            k += len(n)
                            break
                    else:
                        break
                if k < len(g) and a not in datastarts and a - k not in datastarts:
                    self.notes.append("gap %x..%x not reached from the entry (%d bytes, not padding): not counted"
                                      % (a, e, e - a))
                a = e
        self.liveness()
        e = self.blocks.get(self.va)
        if e is None or (e.end - e.start < 5 and not _entry_ok(self, e)):
            raise ValueError("%s: entry block is %d bytes and the function sets up an exception frame or ends there: "
                             "no room for the 5-byte jmp" % (self.name, e.end - e.start if e else 0))

    def succs(self, b):
        """Successor addresses of block b (inside or outside the function)."""
        if b.kind == "jcc":
            return [b.target] + b.succ
        if b.kind in ("jmp", "out"):
            return [b.target]
        if b.kind == "fall":
            return b.succ
        if b.kind == "table":
            return [t for _, t in b.table]
        return []

    def liveness(self):
        """Flags live at each block head (least fixpoint; a successor outside the function counts as live). A counter
        at a head where the flags are live is wrapped in pushfd / popfd."""
        local = {}
        for a, b in self.blocks.items():
            st = None                                  # None: passes through
            for i in b.insns:
                if flags_read(i):
                    st = True
                    break
                if flags_killed(i):
                    st = False
                    break
            if st is None and b.kind in ("stop",):
                st = False
            local[a] = st
        live = {a: bool(local[a]) for a in self.blocks}
        changed = True
        while changed:
            changed = False
            for a, b in self.blocks.items():
                if local[a] is not None or live[a]:
                    continue
                if b.kind == "ijmp" or any(s not in self.blocks or live[s] for s in self.succs(b)):
                    live[a] = changed = True
        for a, b in self.blocks.items():
            b.live = live[a]

    def live_at(self, a):
        return self.blocks[a].live if a in self.blocks else True


# --------------------------------------------------------------------------------------------------------- emitter

class Asm:
    def __init__(self):
        self.b = bytearray()
        self.labels, self.fix, self.abs, self.rel, self.c2abs = {}, [], [], [], []

    def here(self):
        return len(self.b)

    def label(self, k):
        assert k not in self.labels, k
        self.labels[k] = len(self.b)

    def rel32_label(self, k):                  # a rel32 to a label of the blob
        self.fix.append((len(self.b), k))
        self.b += b"\0\0\0\0"

    def rel32_abs(self, va):                   # a rel32 to an absolute c2 VA (the DLL makes it relative)
        self.rel.append(len(self.b))
        self.b += struct.pack("<I", va)

    def abs32_label(self, k, add=0):           # an absolute address of a label of the blob
        self.fix.append((len(self.b), ("abs", k, add)))
        self.abs.append(len(self.b))
        self.b += b"\0\0\0\0"

    def resolve(self):
        for off, k in self.fix:
            if isinstance(k, tuple) and k[0] == "abs":
                struct.pack_into("<I", self.b, off, self.labels[k[1]] + k[2])
            else:
                struct.pack_into("<i", self.b, off, self.labels[k] - (off + 4))


def build_plan(funcs):
    """The counted copies of `funcs` in one blob, the counter list and the head patches."""
    A = Asm()
    counters = []                               # (kind, func, va, extra)
    patches = []                                # (va, label, original 5 bytes)

    def counter(desc, save):
        counters.append(desc)
        k = len(counters) - 1
        if BARE:
            return k
        save = save or SAVEALL == "1" or desc[0] in SAVEALL.split(",")
        if save:
            A.b += b"\x9c"                                    # pushfd
        A.b += b"\xf0\x83\x05"; A.abs32_label("CNT", 8 * k); A.b += b"\x01"     # lock add dword [c], 1
        A.b += b"\x73\x07"                                    # jnc +7
        A.b += b"\xf0\xff\x05"; A.abs32_label("CNT", 8 * k + 4)                 # lock inc dword [c+4]
        if save:
            A.b += b"\x9d"                                    # popfd
        return k

    def goto(f, t):
        if t in f.blocks:
            A.b += b"\xe9"; A.rel32_label(("B", f.va, t))
        else:
            A.b += b"\xe9"; A.rel32_abs(t)

    out_funcs = []
    for f in funcs:
        layout = sorted(f.blocks)
        stubs = []
        fj = {"name": f.name, "va": f.va, "ranges": f.ranges, "notes": list(f.notes), "blocks": [], "patched": []}
        entry = f.blocks.get(f.va)
        if entry is None or entry.end - entry.start < 5:
            # the entry block is too short for a jmp: the 5 bytes would cover the next block's head
            n = sum(i.size for i in entry.insns) if entry else 0
            if entry is None or not _entry_ok(f, entry):
                raise ValueError("%s: entry block is %d bytes, a jmp needs 5" % (f.name, n))
        for k, a in enumerate(layout):
            b = f.blocks[a]
            A.label(("B", f.va, a))
            bc = counter(("block", f.name, a, None), b.live)
            bj = {"va": a, "end": b.end, "kind": b.kind, "hits": bc, "succ": f.succs(b)}
            for i in b.insns[:-1] if b.kind in ("jcc", "jmp", "table") else b.insns:
                emit_insn(A, f, i)
            i = b.insns[-1]
            nxt = layout[k + 1] if k + 1 < len(layout) else None
            if b.kind == "jcc":
                cc = (i.bytes[1] - 0x80) if i.bytes[0] == 0x0f else (i.bytes[0] - 0x70)
                A.b += bytes([0x0f, 0x80 + cc]); A.rel32_label(("T", f.va, i.address))
                bj["jcc"] = i.address
                bj["taken_to"] = b.target
                bj["nt"] = counter(("nt", f.name, i.address, None), f.live_at(b.succ[0]))
                stubs.append(("T", i.address, b.target))
                if b.succ[0] != nxt:
                    goto(f, b.succ[0])
            elif b.kind in ("jmp", "out"):
                goto(f, b.target)
            elif b.kind == "fall":
                if b.succ[0] != nxt:
                    goto(f, b.succ[0])
            elif b.kind == "table":
                d = i.disp_offset if hasattr(i, "disp_offset") else None
                if not d:
                    raise ValueError("%s: table jump at %x: no displacement offset" % (f.name, i.address))
                bs = bytes(i.bytes)
                if any(i.address + k in f.img.relocs for k in list(range(d)) + list(range(d + 4, i.size))):
                    raise ValueError("%s: table jump at %x has another relocated field" % (f.name, i.address))
                if not f.exact.get(i.address):
                    # the table's size is a guess: an index past the counted slots takes the original table
                    # (pushfd; cmp idx, n; jae L; popfd; jmp [new + idx*4]; L: popfd; jmp [old + idx*4])
                    r = REG32.index(MD.reg_name(i.operands[0].mem.index))
                    A.b += b"\x9c\x81" + bytes([0xf8 + r]) + struct.pack("<I", len(b.table))
                    A.b += b"\x0f\x83"; A.rel32_label(("G", f.va, i.address)); A.b += b"\x9d"
                    bj["guarded"] = True
                A.b += bs[:d]; A.abs32_label(("TBL", f.va, i.address)); A.b += bs[d + 4:]
                if not f.exact.get(i.address):
                    A.label(("G", f.va, i.address))
                    A.b += b"\x9d"
                    emit_insn(A, f, i)
                bj["table"] = i.address
                bj["slots"] = []
                for s, t in b.table:
                    stubs.append(("S", (i.address, s), t))
                    bj["slots"].append([s, t, None])
            fj["blocks"].append(bj)
        # edge stubs: the taken side of each jcc, each table slot
        bjx = {x["va"]: x for x in fj["blocks"]}
        for kind, key, t in stubs:
            A.label((kind, f.va, key))
            if kind == "T":
                c = counter(("taken", f.name, key, t), f.live_at(t))
                [x for x in fj["blocks"] if x.get("jcc") == key][0]["taken"] = c
            else:
                c = counter(("slot", f.name, key[0], key[1]), f.live_at(t))
                [x for x in fj["blocks"] if x.get("table") == key[0]][0]["slots"][key[1]][2] = c
            goto(f, t)
        # external-entry stubs and the head patches (blocks of 5 bytes or more)
        covered = 0
        for a in layout:
            b = f.blocks[a]
            ln = b.end - a
            if a < covered:
                fj["notes"].append("block %x: its head is under the entry's jmp (entered only from inside)" % a)
                continue
            if ln < 5 and not (a == f.va and _entry_ok(f, b)):
                continue
            covered = a + 5
            A.label(("X", f.va, a))
            c = counter(("ext", f.name, a, None), b.live)
            bjx[a]["ext"] = c
            A.b += b"\xe9"; A.rel32_label(("B", f.va, a))
            patches.append((a, ("X", f.va, a), f.img.read(a, 5)))
            fj["patched"].append(a)
        out_funcs.append(fj)
    # tables
    while len(A.b) % 4:
        A.b += b"\xcc"
    for f in funcs:
        for ja, (tva, targets) in sorted(f.tables.items()):
            A.label(("TBL", f.va, ja))
            for s in range(len(targets)):
                A.abs32_label(("S", f.va, (ja, s)))
    while len(A.b) % 8:
        A.b += b"\0"
    A.label("CNT")                  # the counters are not in the blob: c2count.dll allocates them on pages of their
    cnt_off = len(A.b)              # own and points every address at or past cnt_off there
    A.resolve()
    for fj in out_funcs:
        for bj in fj["blocks"]:
            bj["copy"] = A.labels[("B", fj["va"], bj["va"])]
    return A, counters, patches, cnt_off, out_funcs


def _entry_ok(f, b):
    """An entry block shorter than 5 bytes still takes the jmp when the 5 bytes stay inside the hot range and the
    function sets up no exception frame (no fs:[0] access): the heads it covers are then entered only by the
    function's own jumps, which all run in the counted copy. Those heads are not patched themselves."""
    if b.start + 5 > f.range_end(b.start):
        return False
    return not any("fs:" in i.op_str for i in f.code.values())


def emit_insn(A, f, i):
    m = i.mnemonic
    if m == "call" and i.operands[0].type == cx.X86_OP_IMM:
        A.b += b"\xe8"; A.rel32_abs(i.operands[0].imm & 0xffffffff)
        return
    if m == "jmp" and i.address in f.tables and i.operands[0].type == cx.X86_OP_MEM:
        A.b += bytes(i.bytes)      # the original table jump (an index past the counted slots), its table relocated
        for k in range(i.size):
            if i.address + k in f.img.relocs:
                A.c2abs.append(len(A.b) - i.size + k)
        return
    if (m.startswith("j") and m != "jmp") or m.startswith("loop") or (m == "jmp" and i.operands[0].type == cx.X86_OP_IMM):
        raise ValueError("%s: a branch mid-block at %x" % (f.name, i.address))
    at = len(A.b)
    A.b += bytes(i.bytes)          # x86-32 has no ip-relative operands: every other instruction moves unchanged
    for k in range(i.size):        # an absolute c2 address in it (a .reloc entry) moves with c2's load address
        if i.address + k in f.img.relocs:
            A.c2abs.append(at + k)


def write_plan(funcs, outdir, base):
    A, counters, patches, cnt_off, fj = build_plan(funcs)
    patches.sort()
    for (a, _, _), (b, _, _) in zip(patches, patches[1:]):
        assert b >= a + 5, "overlapping patches at %x and %x" % (a, b)
    body = bytes(A.b)
    tail = b"".join(struct.pack("<I", o) for o in A.abs + A.rel + A.c2abs)
    relocs = funcs[0].img.relocs if funcs else set()
    for va, lab, orig in patches:          # bytes that hold a relocated address are not compared (mask bit set)
        mask = sum(1 << k for k in range(5) if any(r <= va + k < r + 4 for r in range(va - 3, va + 5) if r in relocs))
        tail += struct.pack("<II", va, A.labels[lab]) + orig + bytes([mask]) + b"\0\0"
    pid = int(hashlib.sha256(body + tail).hexdigest()[:8], 16)
    hdr = struct.pack("<10I", PLAN_MAGIC, pid, base, len(body), len(A.abs), len(A.rel), len(patches), cnt_off,
                      len(counters), len(A.c2abs))
    os.makedirs(outdir, exist_ok=True)
    open(os.path.join(outdir, "plan.bin"), "wb").write(hdr + body + tail)
    meta = {"plan_id": pid, "build": BUILD, "n_counters": len(counters), "counters": counters, "functions": fj}
    json.dump(meta, open(os.path.join(outdir, "plan.json"), "w"), indent=0)
    return meta


def parse_funcs(args, img):
    """FUNC specs -> [(va, size, [(cold, size)], name)]. A bare VA takes its size and cold pieces from --csv
    (MSVC-2012-Decomp's data/functions.csv: va,size,cold,...,names)."""
    rows = {}
    if args.csv:
        import csv
        for r in csv.DictReader(open(args.csv)):
            cold = [(int(c.split(":")[0], 16), int(c.split(":")[1])) for c in (r.get("cold") or "").split() if c]
            nm = (r.get("names") or "").split()
            rows[int(r["va"], 16)] = (int(r["size"]), cold, nm[0] if nm else None)
    specs = list(args.funcs)
    if args.list:
        for line in open(args.list):
            w = line.split()
            if w and not w[0].startswith("#"):
                specs.append(w[0])
    out = []
    for s in specs:
        parts = s.split("+")
        va, _, sz = parts[0].partition(":")
        va = int(va, 16)
        cold = [(int(p.split(":")[0], 16), int(p.split(":")[1], 0)) for p in parts[1:]]
        name = None
        if not sz:
            if va not in rows:
                sys.exit("%x: no size given and not in --csv" % va)
            sz, c2, name = rows[va]
            cold = cold or c2
        out.append((va, int(sz, 0) if isinstance(sz, str) else sz, cold, name))
    return out


def stock_c2():
    """The stock c2.dll the plan decodes (the counted DLL's untouched copy), with a clear error when it is missing."""
    p = os.path.join(STOCK, "VC", "Bin", "c2.dll")
    if not os.path.exists(p):
        sys.exit("c2count: no stock c2.dll at %s: set up the %s toolchain first (`uv run tools/c2build.py setup --c2 %s`;"
                 " for 17.00 stage it with tools/c2stage_vs2012.py, docs/c2/port-1700.md)" % (p, BUILD, BUILD))
    return p


def cmd_plan(args):
    img = Image(stock_c2())
    funcs, bad = [], []
    bt = img.branch_targets()
    specs = parse_funcs(args, img)
    decoded = {}
    for va, size, cold, name in specs:
        try:
            decoded[va] = Func(img, va, size, cold, name)
        except ValueError as e:
            bad.append(str(e))
    # entries from outside: a jump or call from other code to an instruction of a function that is not one of its
    # block heads becomes a block head (its own counter, and a patched head when it has 5 bytes); a jump from another
    # listed function's decoded code to bytes no descent reached becomes another root (shared cold pieces)
    allcode = {}
    for f in decoded.values():
        for a, i in f.code.items():
            if i.mnemonic in ("call", "jmp") or i.mnemonic.startswith("j"):
                if i.operands and i.operands[0].type == cx.X86_OP_IMM:
                    allcode.setdefault(i.operands[0].imm & 0xffffffff, []).append((f, a))
    for va, size, cold, name in specs:
        f = decoded.get(va)
        if f is None:
            continue
        extra = set()
        for x, y in f.ranges:
            for t in range(x, y):
                if t in f.blocks:
                    continue
                if t in f.code and any(not f.inr(src) for src in bt.get(t, ())):
                    extra.add(t)
                elif t not in f.code and any(g is not f for g, _ in allcode.get(t, ())):
                    extra.add(t)
        if extra:
            try:
                decoded[va] = Func(img, va, size, cold, name, extra)
                decoded[va].notes.append("entered from other functions at %s" % " ".join("%x" % t for t in sorted(extra)))
            except ValueError as e:
                bad.append(str(e))
                del decoded[va]
    for va, size, cold, name in specs:
        f = decoded.get(va)
        if f is None:
            continue
        clash = [g for g in funcs if any(x < d and c < y for x, y in f.ranges for c, d in g.ranges)]
        if clash:
            bad.append("%s: its ranges overlap %s's (shared code: plan one of them)" % (f.name, clash[0].name))
            continue
        funcs.append(f)
        nj = sum(1 for b in f.blocks.values() if b.kind == "jcc")
        print("%08x %-50s blocks %3d jcc %3d tables %d%s" % (va, f.name[:50], len(f.blocks), nj, len(f.tables),
                                                            "".join("\n    note: " + n for n in f.notes)))
    for b in bad:
        print("skipped: " + b)
    meta = write_plan(funcs, args.out, img.base)
    print("plan %08x: %d functions, %d counters -> %s" % (meta["plan_id"], len(funcs), meta["n_counters"],
                                                          os.path.join(args.out, "plan.bin")))


# ------------------------------------------------------------------------------------------------------- compiling

def msvc_env(counting, plan=None, out=None):
    e = dict(os.environ)
    e["VS8_ROOT"] = CDIR if counting else STOCK
    e["MSVC_REMOTE"] = "0"
    if counting and plan:
        import msvc
        e["C2COUNT_PLAN"] = msvc.winpath(os.path.abspath(os.path.join(plan, "plan.bin")))
        e["C2COUNT_OUT"] = msvc.winpath(os.path.abspath(out))
    else:
        e.pop("C2COUNT_PLAN", None)
        e.pop("C2COUNT_OUT", None)
    return e


def run_msvc(tool, args, env, timeout=1800):
    p = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "msvc.py")] + ([] if tool == "cl" else
                       ["--tool", tool]) + list(args), env=env, stdin=subprocess.DEVNULL, capture_output=True,
                       text=True, errors="replace", timeout=timeout)
    return p.returncode, p.stdout + p.stderr


def coff_same(a, b):
    """Object (or image) bytes equal up to the COFF / PE time stamp and the PE checksum."""
    x, y = bytearray(open(a, "rb").read()), bytearray(open(b, "rb").read())
    if len(x) != len(y):
        return False
    for z in (x, y):
        if z[:2] == b"MZ":
            pe = struct.unpack_from("<I", z, 0x3c)[0]
            z[pe + 8:pe + 12] = b"\0" * 4
            z[pe + 24 + 64:pe + 24 + 68] = b"\0" * 4
            # the debug directory's stamp, when there is one, follows the same rule (not used by the batch links)
        else:
            z[4:8] = b"\0" * 4
    return x == y


def compile_one(src, flags, plan, out, verify, work, mix):
    """One source under one mix: counted compile (and link for /GL), optional stock compile to compare."""
    os.makedirs(work, exist_ok=True)
    base = os.path.splitext(os.path.basename(src))[0]
    gl = any(f.upper() == "/GL" for f in flags)
    obj = os.path.join(work, base + ".obj")
    res = {"src": src, "mix": mix, "ok": True, "same": None, "secs": 0.0, "stock_secs": None}
    def build(counting):
        e = msvc_env(counting, plan, out)
        t = time.time()
        rc, txt = run_msvc("cl", ["/nologo", "/c"] + list(flags) + [src, "/Fo" + obj], e)
        prod = obj
        if rc == 0 and gl:
            dll = os.path.join(work, base + ".dll")
            rc, txt2 = run_msvc("link", ["/nologo", "/LTCG", "/DLL", "/NOENTRY", "/NODEFAULTLIB", "/FORCE:UNRESOLVED",
                                         "/MACHINE:X64", obj, "/OUT:" + dll], e)
            txt += txt2
            rc = 0 if os.path.isfile(dll) else rc or 1
            prod = dll
        return rc, txt, time.time() - t, prod
    if verify:
        rc, txt, secs, prod = build(False)
        if rc:
            return dict(res, ok=False, err=txt[-2000:])
        ref = prod + ".stock"
        os.replace(prod, ref)
        res["stock_secs"] = secs
    rc, txt, secs, prod = build(True)
    res["secs"] = secs
    if rc:
        return dict(res, ok=False, err=txt[-2000:])
    if verify:
        res["same"] = coff_same(ref, prod)
    return res


def cmd_run(args):
    os.makedirs(args.out, exist_ok=True)
    flags = [a for a in args.cl if not a.lower().endswith((".c", ".cpp", ".cc", ".cxx"))]
    srcs = [a for a in args.cl if a not in flags]
    for s in srcs:
        r = compile_one(os.path.abspath(s), flags, args.plan, args.out, args.verify,
                        tempfile.mkdtemp(prefix="c2count-"), args.mix or "run")
        print(_res_line(r))


def _res_line(r):
    t = "%s [%s] %.1fs" % (os.path.basename(r["src"]), r["mix"], r["secs"])
    if r.get("stock_secs") is not None:
        t += " (stock %.1fs)" % r["stock_secs"]
    if not r["ok"]:
        return t + " FAILED\n" + r.get("err", "")
    if r["same"] is not None:
        t += " output %s" % ("identical" if r["same"] else "DIFFERS")
    return t


DEFAULT_MIXES = ["O1=/O1", "O2=/O2"]


def cmd_batch(args):
    mixes = [m.split("=", 1) for m in (args.mix or DEFAULT_MIXES)]
    jobs = []
    for name, fl in mixes:
        od = os.path.join(args.out, name)
        os.makedirs(od, exist_ok=True)
        for s in args.srcs:
            jobs.append((os.path.abspath(s), fl.split() + (args.flags.split() if args.flags else []), args.plan, od,
                         args.verify, tempfile.mkdtemp(prefix="c2count-"), name))
    t0, res = time.time(), []
    with concurrent.futures.ThreadPoolExecutor(args.jobs) as ex:
        for r in ex.map(lambda j: compile_one(*j), jobs):
            print(_res_line(r), flush=True)
            res.append(r)
    ok = [r for r in res if r["ok"]]
    same = [r for r in ok if r["same"]]
    print("batch: %d compiles, %d ok%s, %.0fs" % (len(res), len(ok), (", %d identical to stock, %d differ" % (
        len(same), len([r for r in ok if r["same"] is False]))) if args.verify else "", time.time() - t0))
    if args.verify and ok:
        a, b = sum(r["secs"] for r in ok), sum(r["stock_secs"] for r in ok)
        print("time: counted %.1fs, stock %.1fs (x%.2f)" % (a, b, a / b if b else 0))
    json.dump(res, open(os.path.join(args.out, "batch-%d.json" % int(time.time())), "w"), indent=1)


# --------------------------------------------------------------------------------------------------------- report

def load_counts(plan, dirs):
    """{mix: [n_counters sums]}, files, problems. The mix is the count file's directory name."""
    meta = json.load(open(os.path.join(plan, "plan.json")))
    sums, nfiles, bad = {}, collections.Counter(), []
    for d in dirs:
        for p in glob.glob(os.path.join(d, "**", "c2count-*.bin"), recursive=True):
            b = open(p, "rb").read()
            mg, pid, n, st = struct.unpack_from("<4I", b)
            if mg != OUT_MAGIC or pid != meta["plan_id"]:
                bad.append("%s: another plan" % p)
                continue
            if st:
                bad.append("%s: %s" % (p, STATUS.get(st, st)))
                continue
            mix = os.path.basename(os.path.dirname(p))
            v = struct.unpack_from("<%dQ" % n, b, 16)
            s = sums.setdefault(mix, [0] * n)
            for k in range(n):
                s[k] += v[k]
            nfiles[mix] += 1
    return meta, sums, nfiles, bad


def func_report(fj, c, check=True):
    """Lines for one function from counter vector c; plus the conservation problems."""
    lines, probs = [], []
    blocks = {b["va"]: b for b in fj["blocks"]}
    inflow = collections.Counter()
    for b in fj["blocks"]:
        h = c[b["hits"]]
        if b["kind"] == "jcc":
            inflow[b["taken_to"]] += c[b["taken"]]
            inflow[b["succ"][1] if len(b["succ"]) > 1 else b["succ"][-1]] += c[b["nt"]]
        elif b["kind"] in ("jmp", "fall", "out"):
            inflow[b["succ"][0]] += h
        elif b["kind"] == "table":
            for s, t, k in b["slots"]:
                inflow[t] += c[k]
    entry = c[blocks[fj["va"]]["ext"]] if "ext" in blocks.get(fj["va"], {}) else None
    lines.append("%s %08x  entries %s" % (fj["name"], fj["va"], entry))
    for b in fj["blocks"]:
        h = c[b["hits"]]
        ext = c[b["ext"]] if "ext" in b else 0
        t = "  block %08x..%08x hits %-10d" % (b["va"], b["end"], h)
        if ext and b["va"] != fj["va"]:
            t += " (from outside %d)" % ext
        if b["kind"] == "jcc":
            tk, nt = c[b["taken"]], c[b["nt"]]
            t += " jcc %08x taken %d not-taken %d" % (b["jcc"], tk, nt)
            if tk + nt != h:
                probs.append("%08x: hits %d != taken %d + not taken %d (left mid-block: exception / no return)" % (
                    b["va"], h, tk, nt))
        elif b["kind"] == "table":
            per = collections.Counter()
            for s, tg, k in b["slots"]:
                per[tg] += c[k]
            t += " table %08x: " % b["table"] + " ".join("%08x:%d" % (tg, n) for tg, n in sorted(per.items()))
        elif b["kind"] in ("jmp", "out"):
            t += " -> %08x" % b["succ"][0]
        elif b["kind"] == "stop":
            t += " (ret)"
        lines.append(t)
        if check:
            want = inflow[b["va"]] + ext
            if want != h:
                probs.append("%08x: hits %d, entries %d + incoming edges %d = %d (an edge from a block counts that "
                             "block's hits: a thread that never leaves a predecessor, or an exception, makes it differ)"
                             % (b["va"], h, ext, inflow[b["va"]], want))
    return lines, probs


def cmd_report(args):
    meta, sums, nfiles, bad = load_counts(args.plan, args.dirs)
    for b in bad[:20]:
        print("# skipped " + b)
    if not sums:
        sys.exit("no count files for plan %08x under %s" % (meta["plan_id"], " ".join(args.dirs)))
    total = [sum(v[k] for v in sums.values()) for k in range(meta["n_counters"])]
    views = [("all", total)] + (sorted(sums.items()) if args.by_mix else [])
    print("# plan %08x, %s; count files: %s" % (meta["plan_id"], meta["build"],
                                                 ", ".join("%s %d" % kv for kv in sorted(nfiles.items()))))
    nprob, js = 0, {}
    for fj in meta["functions"]:
        if args.func and args.func.lower() not in fj["name"].lower() and args.func.lower() != "%x" % fj["va"]:
            continue
        for vname, c in views:
            lines, probs = func_report(fj, c, args.check)
            print(("[%s] " % vname) + lines[0])
            print("\n".join(lines[1:]))
            if args.check and vname == "all":
                for p in probs:
                    print("  CHECK " + p)
                nprob += len(probs)
            js.setdefault(fj["name"], {})[vname] = {"va": fj["va"], "blocks": [
                dict(va=b["va"], end=b["end"], hits=c[b["hits"]], ext=c[b["ext"]] if "ext" in b else None,
                     **({"jcc": b["jcc"], "taken": c[b["taken"]], "not_taken": c[b["nt"]], "target": b["taken_to"]}
                        if b["kind"] == "jcc" else {}),
                     **({"table": b["table"], "slots": [[s, t, c[k]] for s, t, k in b["slots"]]}
                        if b["kind"] == "table" else {})) for b in fj["blocks"]]}
    if args.check:
        print("# check: %s" % ("flow conserved in every block" if not nprob else "%d block(s) off" % nprob))
    if args.json:
        json.dump(js, open(args.json, "w"), indent=1)


def cmd_show(args):
    """The counted copy of one function next to nothing: its blob disassembled at blob offsets, block heads marked."""
    meta = json.load(open(os.path.join(args.plan, "plan.json")))
    raw = open(os.path.join(args.plan, "plan.bin"), "rb").read()
    hdr = struct.unpack_from("<10I", raw)
    blob = raw[40:40 + hdr[3]]
    fns = [f for f in meta["functions"] if args.func.lower() in f["name"].lower() or args.func.lower() == "%x" % f["va"]]
    allstarts = sorted(b["copy"] for f in meta["functions"] for b in f["blocks"])
    for f in fns:
        heads = {b["copy"]: b["va"] for b in f["blocks"]}
        lo = min(heads)
        later = [x for x in allstarts if x > max(heads)]
        hi = later[0] if later else hdr[7]
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        print("%s %08x" % (f["name"], f["va"]))
        for i in md.disasm(blob[lo:hi], lo):
            if i.address in heads:
                print("  ; block %08x" % heads[i.address])
            print("  %06x %-24s %s %s" % (i.address, i.bytes.hex(), i.mnemonic, i.op_str))


# ----------------------------------------------------------------------------------------- counts lines (c2force)
LST_INSN = re.compile(r"^  ([0-9a-f]{5,8})\t")
LST_LINE = re.compile(r"^; (\d+)\s+:")
LST_LABEL = re.compile(r"^(\$\w+@\w+):")
ROW = re.compile(r"counter (\S+) branch L(\d+)#(\d+) @(\d+),@(\d+) status \S+ taken->L(\d+) falls->L(\d+)")


LST_BYTES = re.compile(r"^\t([0-9a-f]{2}(?: [0-9a-f]{2})*)(?:\t|$)")


def read_listing(path, func):
    """The function's instructions in a /FAs listing: [[piece, offset, text, source line, bytes]], {label: index}.
    Piece 0 is the function, 1.. the pieces after each `; Scenario dead code` mark (the cold section). bytes: the
    listing's (a relocated field is 00)."""
    out, labels, inside, piece, line, last = [], {}, False, 0, None, None
    for ln in open(path, encoding="latin-1"):
        ln = ln.rstrip("\r\n")
        if not inside:
            inside = ln.startswith(func + " PROC")
            continue
        if ln.startswith(func + " ENDP"):
            break
        if ln.startswith("; Scenario dead code"):
            piece += 1
            last = None
            continue
        m = LST_LINE.match(ln)
        if m:
            line = int(m.group(1))
            last = None
            continue
        m = LST_LABEL.match(ln)
        if m:
            labels[m.group(1)] = len(out)
            last = None
            continue
        m = LST_INSN.match(ln)
        parts = ln.split("\t")
        if m:
            text = " ".join(x.strip() for x in parts[2:] if x.strip())
            hx = parts[1].split() if len(parts) > 1 else []
            out.append([piece, int(m.group(1), 16), text, line, bytes(int(x, 16) for x in hx
                                                                   if re.fullmatch(r"[0-9a-f]{2}", x))])
            last = out[-1]
            continue
        m = LST_BYTES.match(ln)
        if last is not None and m:          # a long instruction's further bytes (and its text, when the first line
            last[4] += bytes(int(x, 16) for x in m.group(1).split())   # had none)
            text = " ".join(x.strip() for x in parts[2:] if x.strip())
            if text and not last[2]:
                last[2] = text
        else:
            last = None
    return out, labels


# c2's condition codes: in the IL when the counters are made (counter rows' cc, low 5 bits: 1 ==, 2 !=, 3 <, 4 >,
# 5 <=, 6 >=; signed or unsigned by the operands' type) and on the final jcc (countsjump's cc, low 4 bits: the x86
# encoding, 4 e, 5 ne, c l / 2 b, f g / 7 a, e le / 6 be, d ge / 3 ae). x86 cc ^ 1 is its negation. Read off the
# sample's byte-exact builds (2026-12-20), where the target label decided the arm.
CC_IL2X86 = {1: (4,), 2: (5,), 3: (0xc, 2), 4: (0xf, 7), 5: (0xe, 6), 6: (0xd, 3)}
CC_SWAP = {0xc: 0xf, 0xf: 0xc, 0xe: 0xd, 0xd: 0xe, 2: 7, 7: 2, 6: 3, 3: 6}     # the operands swapped
ROWX = re.compile(r" cc ([0-9a-f]+) lab ([0-9a-f]+)\s*$")
JUMP = re.compile(r"# c2force countsjump (\S+) i(\d+) cc ([0-9a-f]+) to ([0-9a-f]+)(?: @(\d+) sub (\d+)(?: own (\S+))?)?")


def fname_is(name, func):
    return name == func or name == "_" + func or "_" + name == func


def read_rows(log, func):
    """The counter rows of FUNC in a countslog / countsmap log: [{line, k, a, taken, falls, cc, lab}], loop test ids,
    and the final code (countscode, countsjump) if the log has it: ([lengths], {label: instruction index},
    {instruction index: jump})."""
    rows, loops, toks, jumps = [], set(), [], {}
    for ln in open(log, encoding="latin-1"):
        m = re.search(r"counts (\S+) filled: loop test L\d+ @(\d+)", ln)
        if m and fname_is(m.group(1), func):
            loops.add(int(m.group(2)))
        m = ROW.search(ln)
        if m and fname_is(m.group(1), func):
            x = ROWX.search(ln)
            r = dict(line=int(m.group(2)), k=int(m.group(3)), a=int(m.group(4)), taken=int(m.group(6)),
                     falls=int(m.group(7)), cc=int(x.group(1), 16) if x else None, lab=int(x.group(2), 16) if x else None)
            if all(q["a"] != r["a"] for q in rows):      # countslog lists them again at each point it is reached
                rows.append(r)
            continue
        m = re.match(r"# c2force countscode\+? (\S+)(.*)", ln)
        if m and fname_is(m.group(1), func):
            toks += m.group(2).split()
            continue
        m = JUMP.match(ln)
        if m and fname_is(m.group(1), func):
            mine = m.group(5) and (not m.group(7) or fname_is(m.group(7), func))   # an inlined helper numbers its own
            jumps[int(m.group(2))] = dict(i=int(m.group(2)), cc=int(m.group(3), 16), to=int(m.group(4), 16),
                                          c=int(m.group(5)) if mine else None,
                                          sub=int(m.group(6)) if mine else None,
                                          own=m.group(7) if m.group(5) and not mine else None)
    lens, labpos = [], {}
    for t in toks:
        if t[0] == "l":
            labpos[int(t[1:], 16)] = len(lens)
        elif t[0] != "p":
            lens.append(int(t))
    return rows, loops, (lens, labpos, jumps) if toks else None


def pair_code(lens, ins):
    """Final instruction tuples onto the listing's instructions, in order, by length (a listing `npad` is the
    encoder's alignment, no tuple): [listing index per tuple], or (None, why)."""
    out, j = [], 0
    for i, n in enumerate(lens):
        if n == 0:
            out.append(None)
            continue
        while j < len(ins) and len(ins[j][4]) != n and ins[j][2].startswith("npad"):
            j += 1
        if j >= len(ins) or len(ins[j][4]) != n:
            return None, "tuple %d (%d bytes) against listing instruction %s" % (
                i, n, "%d (%s, %d bytes)" % (j, ins[j][2], len(ins[j][4])) if j < len(ins) else "none (the end)")
        out.append(j)
        j += 1
    rest = [k for k in ins[j:] if not k[2].startswith("npad")]
    if rest:
        return None, "%d listing instruction(s) after the last tuple (%s)" % (len(rest), rest[0][2])
    return out, None


def orient(row, jump, labpos, jumps, texts):
    """+1: the final jcc's taken arm is the counter row's taken arm, -1: its falls arm, 0: not known; and the rule.
    The condition codes decide first (the row's IL code against the jcc's x86 code, either signedness), then the
    target label tuple: the jcc goes to the row's label (+1), or the label follows the jcc or a `jcc; jmp label` pair
    (-1). On MSVC-2012-Decomp's 90-function sample, in byte-exact builds the label and the codes agreed at all 120
    jcc both decided; in builds that were not, they disagreed at 3 of 280, and the codes were right each time (c2
    reuses a label tuple at another place)."""
    xs, y = CC_IL2X86.get((row.get("cc") or 0) & 0x1f), jump["cc"] & 0xf
    if xs is not None:
        same = set(xs) | {CC_SWAP.get(x, x) for x in xs}
        if y in same:
            return 1, "cc"
        if y ^ 1 in same:
            return -1, "cc"
    if row.get("lab") is None:
        return 0, "no target label in the counter row"
    if jump["to"] == row["lab"]:
        return 1, "label"
    if labpos.get(row["lab"]) == jump["i"] + 1:
        return -1, "label"
    nj = jumps.get(jump["i"] + 1)
    if nj and texts.get(jump["i"] + 1, "").startswith("jmp") and nj["to"] == row["lab"]:
        return -1, "label"
    return 0, "condition codes %x and %x do not pair" % (row.get("cc") or 0, jump["cc"])


def place_of(fj, ins):
    """original VA -> (piece, offset) and back, for a listing whose code is the original's: the hot range at 0, the
    cold pieces one after another in one cold piece (or one piece each, if the listing has as many)."""
    ncold = max([p for p, *_r in ins] or [0])
    lo, hi = fj["ranges"][0]
    starts, cum = [], 0
    for x, y in fj["ranges"][1:]:
        starts.append((x, y, cum))
        cum += y - x

    def place(v):
        if lo <= v < hi:
            return (0, v - lo)
        for k, (x, y, base) in enumerate(starts):
            if x <= v < y:
                return (1, base + v - x) if ncold <= 1 else (1 + k, v - x)
        return None

    def va(piece, off):
        if piece == 0:
            return lo + off if off < hi - lo else None
        for k, (x, y, base) in enumerate(starts):
            if ncold <= 1 and base <= off < base + y - x:
                return x + off - base
            if ncold > 1 and piece == 1 + k and off < y - x:
                return x + off
        return None
    return place, va


def same_code(img, fj, ins, va):
    """[listing indices whose bytes are not the original's at their place]. Not compared: a relocated field (an
    absolute address, at one of c2.dll's base relocations; the listing has the addend) and a rel32 (a call, or a jump
    into the other section: the listing has 00 or the section-relative placeholder)."""
    bad = []
    for k, (p, o, _t, _l, by) in enumerate(ins):
        v = va(p, o)
        if v is None:
            bad.append(k)
            continue
        orig = img.read(v, len(by))
        skip = set()
        for r in range(v - 3, v + len(by)):
            if r in img.relocs:
                skip.update(range(r - v, r - v + 4))
        if by[:1] in (b"\xe8", b"\xe9") and len(by) == 5 or by[:1] == b"\x0f" and len(by) == 6 and 0x80 <= by[1] <= 0x8f:
            skip.update(range(len(by) - 4, len(by)))
        if any(b != c for q, (b, c) in enumerate(zip(by, orig)) if q not in skip and b):   # 00: a fixup (fs:__tls_array)
            bad.append(k)
    return bad


def map_lines(fj, c, rows, loops, ins, labels, unmapped):
    """The line-based fallback (a log without countscode): each branch of the original against the counter rows by
    source line and the lines of its two arms. -> {counter id: [(branch, orientation, jump-back)]}, branches, delta."""
    place, _va = place_of(fj, ins)
    at = {(p, o): k for k, (p, o, *_r) in enumerate(ins)}

    def tline(op):
        k = labels.get(op.split()[-1])
        return ins[k][3] if k is not None and k < len(ins) else None
    jccs = []
    for b in fj["blocks"]:
        if b["kind"] != "jcc":
            continue
        k = at.get(place(b["jcc"]) or ())
        T, F = c[b["taken"]], c[b["nt"]]
        if k is None or not ins[k][2].startswith("j") or ins[k][2].startswith("jmp"):
            unmapped.append("jcc %08x (taken %d / %d): no jcc at that place in the listing (%s)" % (
                b["jcc"], T, F, ins[k][2] if k is not None else "no instruction there"))
            continue
        nxt = ins[k + 1][3] if k + 1 < len(ins) and ins[k + 1][0] == ins[k][0] else None
        jccs.append(dict(va=b["jcc"], to=b["taken_to"], T=T, F=F, line=ins[k][3], tl=tline(ins[k][2]), fl=nxt))
    if not jccs:
        return {}, 0, 0

    def fits(j, r, d):
        """+-2: both arms, +-1: one arm (+: the jcc's taken arm is the row's taken arm), 0: no."""
        if j["line"] is None or j["line"] - d != r["line"]:
            return 0
        t, f = (j["tl"] or 0) - d, (j["fl"] or 0) - d
        if (t, f) == (r["taken"], r["falls"]) and t != f:
            return 2
        if (t, f) == (r["falls"], r["taken"]) and t != f:
            return -2
        if t == r["taken"] and t != r["falls"] or f == r["falls"] and f != r["taken"]:
            return 1                         # one arm only (a rotated loop's copy enters the body elsewhere)
        if t == r["falls"] and t != r["taken"] or f == r["taken"] and f != r["falls"]:
            return -1
        return 0
    deltas = collections.Counter(j["line"] - r["line"] for j in jccs for r in rows if j["line"] is not None)
    if not deltas:
        for j in jccs:
            unmapped.append("jcc %08x (taken %d / %d): no counter row (by line)" % (j["va"], j["T"], j["F"]))
        return {}, len(jccs), 0
    d = max(deltas, key=lambda x: (sum(any(fits(j, r, x) for r in rows) for j in jccs), deltas[x]))
    hits = collections.defaultdict(list)
    for j in jccs:
        hit = [(r, fits(j, r, d)) for r in rows if fits(j, r, d)]
        if any(abs(o) == 2 for _r, o in hit):
            hit = [(r, o) for r, o in hit if abs(o) == 2]       # both arms fit before one arm
        if not hit and j["to"] <= j["va"] and j["line"] is not None:
            # a rotated loop's bottom test: the listing gives it the line of the code before it, so only its arms
            # are compared, with the loop tests' rows
            hit = [(r, o) for r in rows if r["a"] in loops
                   for o in [fits(dict(j, line=r["line"] + d), r, d)] if abs(o) == 2]
        if len(hit) != 1:
            unmapped.append("jcc %08x (taken %d / %d) at source line %s (L%s): %s" % (
                j["va"], j["T"], j["F"], j["line"], j["line"] - d if j["line"] else "?",
                "no counter row with these arms" if not hit else "%d counter rows fit (%s)" % (
                    len(hit), ", ".join("L%d#%d" % (r["line"], r["k"]) for r, _ in hit))))
            continue
        r, o = hit[0]
        hits[r["a"]].append((dict(T=j["T"], F=j["F"], va=j["va"]), 1 if o > 0 else -1, j["to"] <= j["va"]))
    return hits, len(jccs), d


def map_code(fj, c, rows, final, ins, img, unmapped, notes):
    """Each branch of the original placed by the counters' places in the final code (countsmap / countslog with
    countscode): the build is byte-exact, so the original's branch at offset X is the final jcc at X, and that jcc's
    PROBEINFO names its counter. -> {counter id: [(branch, orientation, jump-back)]}, branches, mapped, or None (the
    listing is not the original's code: see map_approx)."""
    lens, labpos, jumps = final
    pairs, why = pair_code(lens, ins)
    if pairs is None:
        return None, "the final code does not line up with the listing: " + why
    place, va = place_of(fj, ins)
    bad = same_code(img, fj, ins, va)
    if bad:
        k = bad[0]
        return None, "the listing is not the original's code (%d of %d instructions differ, first %s at +%x: %s)" % (
            len(bad), len(ins), "cold piece %d" % ins[k][0] if ins[k][0] else "hot", ins[k][1], ins[k][2])
    rowof = {r["a"]: r for r in rows}
    texts = {i: ins[j][2] for i, j in enumerate(pairs) if j is not None}
    at_ins = {j: i for i, j in enumerate(pairs) if j is not None}
    hits, mapped, nj = collections.defaultdict(list), 0, 0
    for b in fj["blocks"]:
        if b["kind"] != "jcc":
            continue
        nj += 1
        T, F = c[b["taken"]], c[b["nt"]]
        pl = place(b["jcc"])
        k = next((k for k, x in enumerate(ins) if pl and (x[0], x[1]) == pl), None)
        i = at_ins.get(k)
        jp = jumps.get(i) if i is not None else None
        what = "jcc %08x (taken %d / %d)" % (b["jcc"], T, F)
        if jp is None:
            unmapped.append("%s: no jump tuple at its place in the final code (%s)" % (
                what, ins[k][2] if k is not None else "no instruction there"))
            continue
        if jp.get("own"):
            unmapped.append("%s: a counter of the inlined helper %s (its own counts line)" % (what, jp["own"]))
            continue
        if jp["c"] is None:
            unmapped.append("%s: c2 made this jcc after the counters, it has none (%s: a switch lowered to compares, "
                            "or a test c2 added)" % (what, ins[k][2]))
            continue
        a = jp["c"] - 2 * (jp["sub"] or 0)
        r = rowof.get(a)
        if r is None:
            unmapped.append("%s: %s" % (what, "a compare c2 made from a switch (its probe is the switch's range check, "
                                        "counter 0: a switch@L key)" if jp["c"] == 0 else
                                        "its counter @%d has no counter row" % jp["c"]))
            continue
        o, rule = orient(r, jp, labpos, jumps, texts)
        if not o:
            unmapped.append("%s, L%d#%d: which arm is taken is not known (%s)" % (what, r["line"], r["k"], rule))
            continue
        back = labpos.get(jp["to"], 1 << 30) <= i
        hits[jp["c"]].append((dict(T=T, F=F, va=b["jcc"], rule=rule, i=i), o, back))
        mapped += 1
    return (hits, nj, mapped), None


def cmd_counts(args):
    """One c2force `counts` line for a function from its counts, through the counters' places in a build of its source
    (docs/c2/c2count.md "From counts to a counts line")."""
    meta, sums, nfiles, bad = load_counts(args.plan, args.dirs)
    if not sums:
        sys.exit("no count files for plan %08x under %s" % (meta["plan_id"], " ".join(args.dirs)))
    c = sums.get(args.mix) if args.mix else [sum(v[k] for v in sums.values()) for k in range(meta["n_counters"])]
    if c is None:
        sys.exit("no mix %s (mixes: %s)" % (args.mix, " ".join(sorted(sums))))
    va = int(args.va, 16)
    fj = next((f for f in meta["functions"] if f["va"] == va), None)
    if not fj:
        sys.exit("%08x is not in the plan" % va)
    rows, loops, final = read_rows(args.log, args.func)
    if args.loops:                   # a `counts ... fill` compile's log: the loop tests fill marked (same numbering)
        loops |= read_rows(args.loops, args.func)[1]
    ins, labels = read_listing(args.asm, args.func)
    if not ins:
        sys.exit("%s has no %s PROC" % (args.asm, args.func))
    blocks = {b["va"]: b for b in fj["blocks"]}
    entry = c[blocks[fj["va"]]["ext"]]
    unmapped, notes, how, d = [], [], None, None
    njcc = sum(1 for b in fj["blocks"] if b["kind"] == "jcc")
    if not rows and njcc and final is None:
        sys.exit("no `branch` counter rows for %s in %s (compile with `countsmap %s`, or `counts %s entry=1 fill` "
                 "and `countslog %s`)" % (args.func, args.log, args.func, args.func, args.func))
    res = None
    if final is not None and args.map in ("auto", "code", "approx"):
        img = Image(stock_c2())
        why = "--map approx"
        if args.map != "approx":
            res, why = map_code(fj, c, rows, final, ins, img, unmapped, notes)
            how = "by the counters' places in the byte-exact build"
        if res is None and args.map in ("auto", "approx"):
            PLANDIR[:] = [args.plan]
            unmapped.clear()
            res, why2 = map_approx(fj, c, rows, final, ins, labels, img, unmapped, notes, args.strict)
            if res is not None:
                how = "by an approximate alignment with a build that is not byte-exact (%s)" % why
            why = why2 or why
        if res is None:
            if args.map in ("code", "approx"):
                sys.exit("%08x: %s" % (va, why))
            notes.append("not mapped by the counters' places: %s; by source lines instead" % why)
            unmapped.clear()
    elif final is None and args.map in ("code", "approx"):
        sys.exit("%s has no countscode for %s (a tracer from 2026-12-20 on; compile with `countsmap %s`)" % (
            args.log, args.func, args.func))
    if res is None:
        hits, nj, d = map_lines(fj, c, rows, loops, ins, labels, unmapped)
        res = (hits, nj, sum(len(v) for v in hits.values()))
        how = "by source line (listing line = L + %d)" % d if d is not None else "by source line"
    hits, nj, mapped = res
    keys, bis = [], []
    nline = collections.Counter(r["line"] for r in rows)

    def oriented(xs):
        return (sum(j["T"] if o > 0 else j["F"] for j, o, _b in xs), sum(j["F"] if o > 0 else j["T"] for j, o, _b in xs))
    for r in rows:
        a = r["a"]
        js, guard = hits.get(a, []), hits.get(a + 2, [])
        name = "L%d#%d" % (r["line"], r["k"]) if nline[r["line"]] > 1 else "L%d" % r["line"]
        back = [x for x in js if x[2]]
        if guard or (len(js) > 1 and len(back) == 1 and (a in loops or not how.startswith("by source"))):
            # a rotated loop: the bottom test jumps back (later visits, @ID / @ID+1); the guard above the loop
            # (first visits, @ID+2 / @ID+3), its copies summed. countsmap's unprofiled build has the guard on the
            # test's own counter (sub 0), a profiled one on its sub 1 (@ID+2)
            first = guard or [x for x in js if x is not back[0]]
            later = js if guard else back
            for xs, n in ((later, 0), (first, 2)):
                if xs:
                    t, f = oriented(xs)
                    keys += ["@%d=%d" % (a + n, t), "@%d=%d" % (a + n + 1, f)]
            continue
        if len(js) == 1:
            t, f = oriented(js)
            keys.append("%s=%d/%d" % (name, t, f))
            if a in loops and not js[0][2]:
                bis.append("bi@%d.0=0:0:0" % a)  # a loop test the original keeps as one copy: the `alt` line
        elif js:
            # copies of one branch (an unrolled loop's body, tail duplication): one counter counts them all
            t, f = oriented(js)
            keys.append("%s=%d/%d" % (name, t, f))
            notes.append("%s: %d copies of the branch in the original (%s), summed" % (
                name, len(js), ", ".join("%08x" % x[0]["va"] for x in js)))
        else:
            unmapped.append("L%d#%d (@%d): no branch of the original (folded, merged or made by c2 later); fill "
                            "derives it" % (r["line"], r["k"], a))
    for b in fj["blocks"]:
        if b["kind"] == "table":
            per = collections.Counter()
            for _s, tg, k in b["slots"]:
                per[tg] += c[k]
            unmapped.append("table %08x: %s (give switch@L<line>=VAL:CNT by the case values)" % (
                b["table"], " ".join("%08x:%d" % kv for kv in sorted(per.items()))))
    print("# %s %08x: %d of %d branches of the original mapped %s" % (args.func, va, mapped, nj, how))
    if not entry:
        notes.append("the function never ran in these counts (entry 0): the line says every block is dead")
    for u in notes:
        print("# note: " + u)
    for u in unmapped:
        print("# unmapped: " + u)
    line = "counts %s entry=%d fill%s" % (args.func, entry, "".join(" " + k for k in keys))
    if bis:
        # A loop test the original keeps unrotated, and `fill` marks as rotatable: c2 may rotate it under the line
        # (then bi@ID.0=0:0:0, the instrumented build's record for an unrotated loop, keeps it as written) or keep it
        # anyway (then the record changes other code). Which one, only a compile says: the alternative line has them.
        print("# alt: %s%s" % (line, "".join(" " + k for k in bis)))
    print(line)
    if args.json:
        json.dump(dict(va="%08x" % va, func=args.func, how=how, branches=nj, mapped=mapped, line=line, notes=notes,
                       unmapped=unmapped, map={"%08x" % j["va"]: dict(counter=k, orientation=o, sim=j.get("sim"),
                                                                       rule=j.get("rule"))
                                               for k, xs in hits.items() for j, o, _b in xs},
                       candidates=APPROX_CANDIDATES),
                  open(args.json, "w"), indent=1)


# ---------------------------------------------------------------- approximate: a build that is not byte-exact
NEG = {"je": "jne", "jne": "je", "jl": "jge", "jge": "jl", "jg": "jle", "jle": "jg", "jb": "jae", "jae": "jb",
       "ja": "jbe", "jbe": "ja", "js": "jns", "jns": "js", "jp": "jnp", "jnp": "jp", "jo": "jno", "jno": "jo"}
LST_WORDS = {"SHORT", "DWORD", "WORD", "BYTE", "QWORD", "TBYTE", "PTR", "OFFSET", "FLAT", "NEAR", "FAR"}


def _ops(i, side, text, img):
    """One instruction as a token that does not depend on registers, frame offsets or relocated values."""
    m = i.mnemonic
    if m == "call":
        if side == "o":
            op = i.operands[0]
            if op.type == cx.X86_OP_IMM:
                return "call " + NAMES.get(op.imm & 0xffffffff, "?")
            return "call m"
        w = [x for x in re.split(r"[\s,]+", text)[1:] if x and x not in LST_WORDS]
        if not w or "[" in w[0] or w[0].startswith("__imp_"):
            return "call m"
        if not KNOWN:
            KNOWN.update(NAMES.values())
        return "call " + (w[0] if w[0] in KNOWN else "?")   # a callee the plan does not name is "?" on both sides
    if m.startswith("j"):
        return "jmp" if m == "jmp" else "jcc"
    glob = side == "u" and bool(re.search(r"(?:^|[\s,\[])(?!_\w*\$)[?_A-Za-z][\w?@$]*[?@]\w*|OFFSET", text)) or \
        side == "u" and bool(re.search(r"PTR _\w*[^$\w]|PTR _\w+$", text))
    out = []
    for op in i.operands:
        if op.type == cx.X86_OP_REG:
            out.append("r")
        elif op.type == cx.X86_OP_IMM:
            v = op.imm & 0xffffffff
            out.append("g" if glob or (side == "o" and img.sec(v)) else "%x" % v)
        elif op.type == cx.X86_OP_MEM:
            mm, d = op.mem, op.mem.disp & 0xffffffff
            base = MD.reg_name(mm.base) if mm.base else ""
            if base in ("esp", "ebp"):
                out.append("f")
            elif glob or (side == "o" and img.sec(d)) or (not mm.base and not mm.index):
                out.append("m[g]")
            else:
                out.append("m[%s%x]" % ("i" if mm.index else "", d))
        else:
            out.append("?")
    return m + " " + ",".join(out)


NAMES = {}
KNOWN = set()


def our_blocks(ins, labels):
    """Our listing's basic blocks: [dict(first, last, succ, kind, toks, cc)], {listing index: block}."""
    lab2i = labels
    starts = {0} | {k for k in lab2i.values() if k < len(ins)}
    for k, x in enumerate(ins):
        mn = x[2].split()[0] if x[2] else ""
        if mn.startswith("j") or mn.startswith("ret") or mn == "int":
            starts.add(k + 1)
        if k and ins[k - 1][0] != x[0]:
            starts.add(k)
    starts = sorted(x for x in starts if x < len(ins))
    blk, at = [], {}
    for n, a in enumerate(starts):
        b = starts[n + 1] if n + 1 < len(starts) else len(ins)
        for k in range(a, b):
            at[k] = n
        blk.append(dict(first=a, last=b - 1))
    for n, b in enumerate(blk):
        x = ins[b["last"]]
        w = x[2].split()
        mn = w[0] if w else ""
        nxt = n + 1 if n + 1 < len(blk) and ins[blk[n + 1]["first"]][0] == x[0] else None
        tgt = lab2i.get(w[-1]) if w else None
        tb = at.get(tgt) if tgt is not None else None
        if mn == "DD":                       # a jump table's entries (after the code that uses them)
            b["kind"], b["succ"] = "data", []
        elif mn == "jmp":
            b["kind"], b["succ"] = ("jmp", [tb]) if tb is not None else ("table", [])
            m = re.search(r"(\$\w+@\w+)\[", x[2]) if tb is None else None
            k = lab2i.get(m.group(1)) if m else None
            while k is not None and k < len(ins) and ins[k][2].startswith("DD"):   # the table's targets, index order
                b["succ"].append(at.get(lab2i.get(ins[k][2].split()[-1])))
                k += 1
        elif mn.startswith("j"):
            b["kind"], b["succ"], b["cc"] = "jcc", [tb, nxt], mn
        elif mn.startswith("ret") or mn == "int" or mn == "call" and nxt is None:
            b["kind"], b["succ"] = "stop", []
        else:
            b["kind"], b["succ"] = "fall", [nxt] if nxt is not None else []
    return blk, at


def map_approx(fj, c, rows, final, ins, labels, img, unmapped, notes, strict=0.6):
    """A build that is not the original's code (an open function, or another block order): the original's CFG and
    ours aligned approximately. Anchors: the entry, then blocks that alone on each side hold one call target or one
    constant; from each matched pair the successors, a jcc's two either way round (scored by their similarity and by
    the condition: the same jcc or its negation). A branch is mapped when its block's similarity is at least `strict`
    and its orientation is decided (successor scores apart, or the condition agrees). -> as map_code."""
    import seqmatch
    lens, labpos, jumps = final
    pairs, why = pair_code(lens, ins)
    if pairs is None:
        return None, "the final code does not line up with the listing: " + why
    if not NAMES:
        meta = json.load(open(os.path.join(PLANDIR[0], "plan.json")))
        NAMES.update({f["va"]: f["name"] for f in meta["functions"]})
    ub, uat = our_blocks(ins, labels)
    for b in ub:
        toks = []
        for k in range(b["first"], b["last"] + 1):
            p, o, t, _l, by = ins[k]
            i = next(MD.disasm(by, o, 1), None) if by else None
            if i is not None and not t.startswith(("npad", "DD")):
                toks.append(_ops(i, "u", t, img))
        b["toks"] = toks
    ob = {}
    for b in fj["blocks"]:
        toks, last = [], None
        for i in MD.disasm(img.read(b["va"], b["end"] - b["va"]), b["va"]):
            if i.address >= b["end"]:
                break
            if i.bytes in NOPS:
                continue
            toks.append(_ops(i, "o", "", img))
            last = i
        succ = list(b["succ"]) if b["kind"] not in ("jcc", "table") else \
            [t for _s, t, _k in sorted(b.get("slots", []))] if b["kind"] == "table" else [b["taken_to"], next((x for x in b["succ"] if x != b["taken_to"]), b["taken_to"])]
        ob[b["va"]] = dict(b, toks=toks, osucc=succ, cc=last.mnemonic if last is not None and b["kind"] == "jcc" else None)
    cache = {}

    def sim(u, o):
        if u is None or o is None or o not in ob:
            return 0.0
        k = (u, o)
        if k not in cache:
            a, b = ub[u]["toks"], ob[o]["toks"]
            cache[k] = seqmatch.SequenceMatcher(None, a, b, autojunk=False).ratio() if a or b else 1.0
        return cache[k]

    def thru_u(u, n=0):          # through blocks that are only a jmp (c2 keeps or drops them by layout)
        while u is not None and n < 8 and ub[u]["kind"] == "jmp" and ub[u]["first"] == ub[u]["last"]:
            u, n = ub[u]["succ"][0], n + 1
        return u

    def thru_o(o, n=0):
        while o in ob and n < 8 and ob[o]["kind"] == "jmp" and len(ob[o]["toks"]) == 1:
            o, n = ob[o]["osucc"][0], n + 1
        return o
    match, rev, todo, jmap = {}, {}, [], {}

    def one_u(u):                # the single successor of a block that only falls or jumps on
        return thru_u(ub[u]["succ"][0]) if u is not None and ub[u]["kind"] in ("fall", "jmp") and ub[u]["succ"] else None

    def one_o(o):
        return thru_o(ob[o]["osucc"][0]) if o in ob and ob[o]["kind"] in ("fall", "jmp") and ob[o]["osucc"] else None

    def pair(u, o, why):
        u, o = thru_u(u), thru_o(o)
        if u is None or o not in ob or u in match or o in rev:
            return
        if why != "entry" and sim(u, o) < 0.5:
            # a block one side has and the other has not (split, merged or added): the pair one block further on
            # either side when that one is clearly more alike
            best = max(((sim(x, y), x, y) for x, y in ((one_u(u), o), (u, one_o(o)))
                        if x is not None and y in ob and x not in match and y not in rev), default=None)
            if best is not None and best[0] >= sim(u, o) + 0.3:
                u, o = best[1], best[2]
        match[u], rev[o] = o, u
        todo.append((u, o))
    pair(0, fj["va"], "entry")
    feats_u, feats_o = collections.defaultdict(set), collections.defaultdict(set)

    def feats(toks):
        out = set()
        for t in toks:
            if t.startswith("call ") and not t.endswith((" m", " ?")):
                out.add(t)
            for x in re.findall(r"(?<![\w\[])([0-9a-f]+)(?=,|$)|m\[i?([0-9a-f]+)\]", t.split(" ", 1)[-1]):
                v = x[0] or x[1]
                if v and int(v, 16) > 2:
                    out.add("%s:%s" % (t.split()[0], v))
        return out
    for u, b in enumerate(ub):
        for f in feats(b["toks"]):
            feats_u[f].add(u)
    for o, b in ob.items():
        for f in feats(b["toks"]):
            feats_o[f].add(o)
    anchors = sorted(((sim(next(iter(feats_u[f])), next(iter(feats_o[f]))), next(iter(feats_u[f])),
                       next(iter(feats_o[f]))) for f in feats_u if len(feats_u[f]) == 1 and len(feats_o.get(f, ())) == 1),
                     reverse=True)
    while True:
        while todo:
            u, o = todo.pop(0)
            bu, bo = ub[u], ob[o]
            su = [thru_u(x) for x in bu["succ"]]
            so = [thru_o(x) for x in bo["osucc"]]
            if bu["kind"] == "jcc" and bo["kind"] == "jcc" and len(su) == 2 and len(so) == 2:
                def sc(a, b):
                    if a in match:
                        return 2.0 if match[a] == b else -2.0
                    if b in rev:
                        return -2.0
                    return sim(a, b)
                s1, s2 = sc(su[0], so[0]) + sc(su[1], so[1]), sc(su[0], so[1]) + sc(su[1], so[0])
                ccv = 1 if bu.get("cc") == bo["cc"] else -1 if NEG.get(bu.get("cc")) == bo["cc"] else 0
                d = 1 if s1 > s2 else -1 if s2 > s1 else ccv
                jmap[u] = dict(o=o, d=d, margin=abs(s1 - s2), cc=ccv, sim=sim(u, o))
                if d > 0:
                    pair(su[0], so[0], "taken"); pair(su[1], so[1], "falls")
                elif d < 0:
                    pair(su[0], so[1], "taken"); pair(su[1], so[0], "falls")
            elif len(su) == 1 and len(so) == 1:
                pair(su[0], so[0], "next")
            elif bu["kind"] == "table" and bo["kind"] == "table" and len(su) == len(so):
                for x, y in zip(su, so):          # the same switch: its cases by index
                    pair(x, y, "case")
            elif su and so:                   # shapes differ: each successor to its most similar, if clear
                for x in su:
                    best = max(so, key=lambda y: sim(x, y))
                    if sim(x, best) >= 0.7:
                        pair(x, best, "similar")
        added = False
        for s0, u, o in anchors:
            if s0 >= 0.5 and u not in match and o not in rev:
                pair(u, o, "anchor")
                added = True
                break
        if not added and not todo:
            break
    texts = {i: ins[j][2] for i, j in enumerate(pairs) if j is not None}
    at_ins = {j: i for i, j in enumerate(pairs) if j is not None}
    rowof = {r["a"]: r for r in rows}
    hits, mapped, nj = collections.defaultdict(list), 0, 0
    byo = {v["o"]: (u, v) for u, v in jmap.items()}
    for b in fj["blocks"]:
        if b["kind"] != "jcc":
            continue
        nj += 1
        T, F = c[b["taken"]], c[b["nt"]]
        what = "jcc %08x (taken %d / %d)" % (b["jcc"], T, F)
        if b["va"] not in byo:
            unmapped.append("%s: %s" % (what, "its block is not matched to one of ours" if b["va"] not in rev else
                                        "its block is matched to our block %d, which does not end in a jcc" % rev[b["va"]]))
            continue
        u, v = byo[b["va"]]
        # sure: similar enough, and the arms' match agrees with the condition (the same jcc or its negation); when
        # the conditions do not pair (another compare), the arms' scores must be clearly apart. A condition that
        # contradicts the arms is never sure (on the sample both such cases were wrong).
        sure = v["d"] and v["sim"] >= strict and (v["cc"] == v["d"] or v["cc"] == 0 and v["margin"] >= 0.5)
        i = at_ins.get(ub[u]["last"])
        jp = jumps.get(i) if i is not None else None
        if jp is not None and jp["c"] is not None and rowof.get(jp["c"] - 2 * (jp["sub"] or 0)) is not None and v["d"]:
            o1 = orient(rowof[jp["c"] - 2 * (jp["sub"] or 0)], jp, labpos, jumps, texts)[0]
            if o1:                           # every candidate, sure or not, for --json (measuring --strict)
                APPROX_CANDIDATES.append(dict(va="%08x" % b["jcc"], counter=jp["c"], orientation=o1 * v["d"],
                                              sim=round(v["sim"], 3), margin=round(v["margin"], 3), cc=v["cc"],
                                              d=v["d"], sure=bool(sure)))
        if not sure:
            unmapped.append("%s: matched to our jcc at %s+%x with similarity %.2f, arms %s (margin %.2f, condition %s)"
                            ": not sure enough" % (what, "cold" if ins[ub[u]["last"]][0] else "", ins[ub[u]["last"]][1],
                                                   v["sim"], {1: "same", -1: "swapped", 0: "?"}[v["d"]], v["margin"],
                                                   {1: "same", -1: "negated", 0: "differs"}[v["cc"]]))
            continue
        if jp is None or jp["c"] is None:
            unmapped.append("%s: our matching jcc (%s) has %s" % (what, ins[ub[u]["last"]][2],
                            "a counter of the inlined helper " + jp["own"] if jp and jp["own"] else "no counter"))
            continue
        r = rowof.get(jp["c"] - 2 * (jp["sub"] or 0))
        if r is None:
            unmapped.append("%s: %s" % (what, "a compare c2 made from a switch (counter 0: a switch@L key)"
                                        if jp["c"] == 0 else "its counter @%d has no counter row" % jp["c"]))
            continue
        o1, rule = orient(r, jp, labpos, jumps, texts)
        if not o1:
            unmapped.append("%s, L%d#%d: which arm is taken is not known (%s)" % (what, r["line"], r["k"], rule))
            continue
        back = b["taken_to"] <= b["jcc"]
        hits[jp["c"]].append((dict(T=T, F=F, va=b["jcc"], rule=rule, i=i, sim=v["sim"]), o1 * v["d"], back))
        mapped += 1
    notes.append("approximate: %d of our %d blocks matched to %d of the original's %d" % (
        len(match), len(ub), len(rev), len(ob)))
    return (hits, nj, mapped), None


PLANDIR = []
APPROX_CANDIDATES = []


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = ap.add_subparsers(dest="cmd", required=True)
    sp.add_parser("setup")
    p = sp.add_parser("plan")
    p.add_argument("funcs", nargs="*")
    p.add_argument("--csv")
    p.add_argument("--list")
    p.add_argument("--out", required=True)
    p = sp.add_parser("run")
    p.add_argument("--plan", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--verify", action="store_true")
    p.add_argument("--mix")
    p.add_argument("cl", nargs=argparse.REMAINDER)
    p = sp.add_parser("batch")
    p.add_argument("--plan", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--mix", action="append", help="NAME=FLAGS (repeatable; default O1=/O1 O2=/O2)")
    p.add_argument("--flags", help="flags added to every mix")
    p.add_argument("--jobs", type=int, default=4)
    p.add_argument("--verify", action="store_true")
    p.add_argument("srcs", nargs="+")
    p = sp.add_parser("show")
    p.add_argument("--plan", required=True)
    p.add_argument("func")
    p = sp.add_parser("report")
    p.add_argument("--plan", required=True)
    p.add_argument("dirs", nargs="+")
    p.add_argument("--func")
    p.add_argument("--by-mix", action="store_true")
    p.add_argument("--check", action="store_true")
    p.add_argument("--json")
    p = sp.add_parser("counts")
    p.add_argument("--plan", required=True)
    p.add_argument("dirs", nargs="+")
    p.add_argument("--va", required=True, help="the original function's VA (in the plan)")
    p.add_argument("--func", required=True, help="its decorated name in the forced build")
    p.add_argument("--asm", required=True, help="the /FAs listing of the compile --log logs (byte-exact "
                   "with the original for --map code)")
    p.add_argument("--log", required=True, help="the c2trace log of a compile with `countsmap FUNC` (and "
                   "`speed FUNC off`): the counter rows and the final code (countscode, countsjump); a `counts` + "
                   "`countslog` log has the rows only (then --map line)")
    p.add_argument("--mix", help="one mix's counts (an OUTDIR subdirectory name); default all summed")
    p.add_argument("--loops", help="the log of a `counts FUNC entry=1 fill` + `countslog FUNC` compile: its `filled: "
                   "loop test` lines say which branches are loop tests (a loop the original keeps unrotated then gets "
                   "bi@ID.0=0:0:0 on a second, `# alt:` line); a countsmap log has none")
    p.add_argument("--json", help="also write the mapping (original branch -> counter, orientation) and the line")
    p.add_argument("--strict", type=float, default=0.6, help="approximate mapping: the least block similarity "
                   "(0..1) a branch's block needs to be mapped (default 0.6)")
    p.add_argument("--map", choices=("auto", "code", "approx", "line"), default="auto",
                   help="code: by the counters' places in the final code (the listing is the original's code); "
                   "approx: by an approximate block alignment (any listing); line: by source lines; auto (default): "
                   "code, approx when the listing's code differs, line when the log has no final code")
    a = ap.parse_args()
    if a.cmd == "run" and a.cl and a.cl[0] == "--":
        a.cl = a.cl[1:]
    {"setup": lambda a: setup(), "plan": cmd_plan, "run": cmd_run, "batch": cmd_batch, "report": cmd_report, "show": cmd_show,
     "counts": cmd_counts}[a.cmd](a)


if __name__ == "__main__":
    main()
